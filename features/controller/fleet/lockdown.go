// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package fleet

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/pkg/cache"
	"github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TamperStateSender delivers the data-free TamperState signal to a connected
// steward. The control plane provider satisfies it.
type TamperStateSender interface {
	SendTamperState(ctx context.Context, stewardID string, locked bool) error
}

// How long OnReport waits before it tells a steward that still reports the lock once
// more that it is not locked. A steward told so retries a latch file that it could not
// remove, which it does by itself once an hour. A steward that reports only a refused
// pull has no latch: it connects again, and its next pull can be refused as well.
const (
	releaseRepeatInterval        = time.Hour
	refusalReleaseRepeatInterval = 5 * time.Minute
)

// Lockdown is the single place that decides whether a steward is locked down,
// and the single place that tells a steward its current tamper state.
//
// The decision is read from the steward store on every call. It is not cached,
// so there is no stale window and another controller node sees a transition on
// its next call. Consumers (the command gate, the data-plane gate, the reporting
// gate) take it through a one-method interface declared on their side.
type Lockdown struct {
	store  business.StewardStore
	logger logging.Logger
	sender atomic.Pointer[TamperStateSender]
	// released holds the stewards that OnReport told not long ago that they are not
	// locked. It only paces: a restart may tell one again.
	released *cache.Cache
	// sends holds one stewardSends for each steward that this node was asked to tell its
	// state, or to answer. Entries stay for the life of the process.
	sends sync.Map
}

// stewardSends orders what this node tells one steward. Its lock is held from the read
// of the status to the send, so a TamperState never follows one that was read later.
type stewardSends struct {
	sync.Mutex
	// unproven is set when the last TamperState this node sent, or tried to send, was a
	// lock after a failed lookup, and OnReport has not read the steward as tampered
	// since. A refused pull does not set it.
	unproven bool
}

// lockSends returns the stewardSends of the steward, locked.
func (l *Lockdown) lockSends(stewardID string) *stewardSends {
	v, _ := l.sends.LoadOrStore(stewardID, &stewardSends{})
	s := v.(*stewardSends)
	s.Lock()
	return s
}

// NewLockdown builds the predicate over the durable steward store.
func NewLockdown(store business.StewardStore, logger logging.Logger) *Lockdown {
	return &Lockdown{store: store, logger: logger, released: newReleasedCache(nil)}
}

func newReleasedCache(clock cache.Clock) *cache.Cache {
	return cache.NewCache(cache.CacheConfig{Name: "tamper-released", DefaultTTL: releaseRepeatInterval, Clock: clock})
}

// SetSender binds the control plane that carries TamperState. The sender is
// built after the connect hooks, so it is bound late. Until it is set, sends fail.
func (l *Lockdown) SetSender(s TamperStateSender) {
	if s == nil {
		l.sender.Store(nil)
		return
	}
	l.sender.Store(&s)
}

// IsLockedDown reports whether the steward is locked down. It fails closed: any
// failure to establish the status (no store, unknown steward, store error)
// returns true together with the error.
func (l *Lockdown) IsLockedDown(ctx context.Context, stewardID string) (bool, error) {
	status, err := l.status(ctx, stewardID)
	return err != nil || status == business.StewardStatusTampered, err
}

// status reads the durable status of the steward.
func (l *Lockdown) status(ctx context.Context, stewardID string) (business.StewardStatus, error) {
	if l == nil || l.store == nil {
		return "", errors.New("steward store unavailable")
	}
	record, err := l.store.GetSteward(ctx, stewardID)
	if err != nil {
		return "", fmt.Errorf("read steward status: %w", err)
	}
	if record == nil {
		return "", errors.New("steward record missing")
	}
	return record.Status, nil
}

// OnConnect sends the steward its current tamper state as its control stream
// registers. A lookup error is sent as locked. It satisfies the provider's
// on-connect hook; an error is logged by the caller and does not close the stream.
func (l *Lockdown) OnConnect(ctx context.Context, stewardID string) error {
	return l.send(ctx, stewardID)
}

// NotifyLocked tells a steward that is connected now that it is locked, also when its
// status cannot be read. When the status reads as not locked it sends nothing.
func (l *Lockdown) NotifyLocked(ctx context.Context, stewardID string) error {
	s := l.lockSends(stewardID)
	defer s.Unlock()
	locked, err := l.IsLockedDown(ctx, stewardID)
	if !locked {
		return nil
	}
	return l.sendState(ctx, s, stewardID, locked, err)
}

// NotifyTransition re-sends the tamper state to a steward that is connected now, so a
// live steward need not reconnect to learn of a restore or a return to trusted.
func (l *Lockdown) NotifyTransition(ctx context.Context, stewardID string) error {
	return l.send(ctx, stewardID)
}

// OnReport compares the lock that a connected steward reports in a heartbeat with the
// durable status, and answers with TamperState{locked: false} when the steward is not
// locked. A restore handled by another controller node reaches the steward this way:
// that node does not hold its control stream, this one does.
//
// OnReport sends only when it read the status as active or registered. That is enough to
// answer a refused pull, whatever the pull was refused for. A lock that this node sent
// after a failed lookup is not answered, until a later OnConnect or NotifyTransition has
// read the status, or OnReport has read the steward as tampered.
//
// A steward that keeps reporting the lock is told again only after an interval.
func (l *Lockdown) OnReport(ctx context.Context, stewardID string, reasons []types.HealthReason) error {
	code := reportedLock(reasons)
	if code == "" {
		return nil
	}
	s := l.lockSends(stewardID)
	defer s.Unlock()
	status, err := l.status(ctx, stewardID)
	if err != nil {
		return err
	}
	switch status {
	case business.StewardStatusTampered:
		// Its restore has to be told from here on.
		s.unproven = false
		l.forgetReleases(stewardID)
	case business.StewardStatusActive, business.StewardStatusRegistered:
		if !s.unproven {
			return l.release(ctx, stewardID, code)
		}
	}
	return nil
}

// releaseRepeat is the interval of OnReport for each reason that says that a steward
// holds itself locked because of the controller: it was told so, or a pull was refused.
var releaseRepeat = map[string]time.Duration{
	types.ReasonCodeTamperLocked: releaseRepeatInterval,
	interfaces.LockedDownReason:  refusalReleaseRepeatInterval,
}

// reportedLock returns the first reason code that is in releaseRepeat, or "".
func reportedLock(reasons []types.HealthReason) string {
	for _, r := range reasons {
		if _, ok := releaseRepeat[r.Code]; ok {
			return r.Code
		}
	}
	return ""
}

// release tells a steward that reports code that it is not locked, unless it was told
// so for that code within the last interval.
func (l *Lockdown) release(ctx context.Context, stewardID, code string) error {
	if _, told := l.released.Get(releaseKey(stewardID, code)); told {
		return nil
	}
	if err := l.tell(ctx, stewardID, false); err != nil {
		return err
	}
	return l.released.Set(releaseKey(stewardID, code), true, releaseRepeat[code])
}

func releaseKey(stewardID, code string) string { return code + " " + stewardID }

func (l *Lockdown) forgetReleases(stewardID string) {
	for code := range releaseRepeat {
		l.released.Delete(releaseKey(stewardID, code))
	}
}

func (l *Lockdown) send(ctx context.Context, stewardID string) error {
	s := l.lockSends(stewardID)
	defer s.Unlock()
	locked, err := l.IsLockedDown(ctx, stewardID)
	return l.sendState(ctx, s, stewardID, locked, err)
}

// sendState tells the steward the result of IsLockedDown, which is locked for a
// lookup error. The caller holds s.
func (l *Lockdown) sendState(ctx context.Context, s *stewardSends, stewardID string, locked bool, err error) error {
	s.unproven = err != nil
	if err != nil && l.logger != nil {
		l.logger.Warn("tamper state lookup failed, reporting locked",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	if locked {
		l.forgetReleases(stewardID)
	}
	return l.tell(ctx, stewardID, locked)
}

func (l *Lockdown) tell(ctx context.Context, stewardID string, locked bool) error {
	sp := l.sender.Load()
	if sp == nil {
		return errors.New("tamper state sender not bound")
	}
	if err := (*sp).SendTamperState(ctx, stewardID, locked); err != nil {
		return fmt.Errorf("send tamper state: %w", err)
	}
	return nil
}
