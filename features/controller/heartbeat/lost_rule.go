// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package heartbeat

import (
	"context"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	// DefaultStewardOfflineTimeout is the silence after which a steward is offline: the
	// default of Config.StewardOfflineTimeout, and the silence a durable record must
	// show before it may become lost (RecordSilent).
	DefaultStewardOfflineTimeout = 60 * time.Second

	// lostSweepGrace is how long a node must be up before LostSweep changes a record:
	// the 5-minute cap of the steward's reconnect backoff (maxBackoff in
	// cmd/steward/main.go) plus the offline threshold. A restart of a single node, or
	// of the whole cluster, therefore does not show the fleet as lost while its
	// stewards reconnect.
	lostSweepGrace = 5*time.Minute + DefaultStewardOfflineTimeout

	lostSweepInterval = 30 * time.Second
)

// RecordSilent reports whether rec may be marked lost at now: its status is active or
// registered, and the last heartbeat it holds is older than
// DefaultStewardOfflineTimeout. A record with no heartbeat is judged by its LastSeen.
//
// It is the one rule for writing lost. The record holds the heartbeats of every
// controller node, so a node that a steward left does not mark it, and a steward that
// no running node has heard from is still judged.
func RecordSilent(rec *business.StewardRecord, now time.Time) bool {
	if rec == nil {
		return false
	}
	switch rec.Status {
	case business.StewardStatusActive, business.StewardStatusRegistered:
	default:
		return false
	}
	last := rec.LastHeartbeatAt
	if last.IsZero() {
		last = rec.LastSeen
	}
	return now.Sub(last) > DefaultStewardOfflineTimeout
}

// LostSweepConfig configures a LostSweep.
type LostSweepConfig struct {
	Store business.StewardStore
	// HasLeadership gates every pass in a cluster (pass ha.Manager.HasLeadership); nil
	// is a single node, which always sweeps.
	HasLeadership func() bool
	Logger        logging.Logger

	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// StartedAt is when this node came up, the start of the grace; zero means the time
	// of NewLostSweep.
	StartedAt time.Time
	// Interval is the time between passes; zero means lostSweepInterval.
	Interval time.Duration
}

// LostSweep marks active stewards lost when their durable record is silent
// (RecordSilent). Service judges only stewards that sent this node a heartbeat; the
// sweep covers those that were silent before this node started, or whose serving node
// stopped.
type LostSweep struct {
	cfg    LostSweepConfig
	cancel context.CancelFunc
	done   chan struct{}
}

// NewLostSweep creates a sweep. Start runs it in the background.
func NewLostSweep(cfg LostSweepConfig) *LostSweep {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.StartedAt.IsZero() {
		cfg.StartedAt = cfg.Now()
	}
	if cfg.Interval == 0 {
		cfg.Interval = lostSweepInterval
	}
	return &LostSweep{cfg: cfg}
}

// Start runs a pass every Interval until ctx is cancelled or Stop is called.
// Call it once.
func (l *LostSweep) Start(ctx context.Context) {
	ctx, l.cancel = context.WithCancel(ctx)
	l.done = make(chan struct{})
	go func() {
		defer close(l.done)
		l.cfg.Logger.Info("Lost sweep started", "interval", l.cfg.Interval, "grace", lostSweepGrace)
		defer l.cfg.Logger.Info("Lost sweep stopped")
		ticker := time.NewTicker(l.cfg.Interval)
		defer ticker.Stop()
		for ctx.Err() == nil { // a pass that ran into Stop is the last one
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if _, err := l.Sweep(ctx); err != nil && ctx.Err() == nil {
				l.cfg.Logger.Warn("Lost sweep failed", "error", logging.SanitizeLogValue(err.Error()))
			}
		}
	}()
}

// Stop ends the loop and waits, bounded by ctx, for a running pass to end.
func (l *LostSweep) Stop(ctx context.Context) error {
	if l.cancel == nil {
		return nil
	}
	l.cancel()
	select {
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Sweep runs one pass and returns how many records it marked lost. It does nothing
// within lostSweepGrace of the node's start, and nothing more once the node has no leadership. A record
// that cannot be read or written is logged and left for the next pass.
func (l *LostSweep) Sweep(ctx context.Context) (int, error) {
	if l.cfg.Now().Sub(l.cfg.StartedAt) <= lostSweepGrace {
		return 0, nil
	}
	if !l.leads() {
		return 0, nil
	}
	active, err := l.cfg.Store.ListStewardsByStatus(ctx, business.StewardStatusActive)
	if err != nil {
		return 0, fmt.Errorf("list active stewards: %w", err)
	}
	marked := 0
	for _, rec := range active {
		if ctx.Err() != nil {
			return marked, ctx.Err()
		}
		if !l.leads() { // lost during a long pass: the new leader sweeps
			return marked, nil
		}
		if RecordSilent(rec, l.cfg.Now()) && l.markLost(ctx, rec.ID) {
			marked++
		}
	}
	return marked, nil
}

func (l *LostSweep) leads() bool {
	return l.cfg.HasLeadership == nil || l.cfg.HasLeadership()
}

// markLost reads the record again before it writes, so that a heartbeat which arrived
// since the pass listed the fleet keeps the steward active.
func (l *LostSweep) markLost(ctx context.Context, stewardID string) bool {
	rec, err := l.cfg.Store.GetSteward(ctx, stewardID)
	if err == nil && !RecordSilent(rec, l.cfg.Now()) {
		return false
	}
	var moved bool
	if err == nil {
		moved, err = l.cfg.Store.TransitionStewardStatus(ctx, stewardID, business.StewardStatusLost, business.StewardStatusActive)
	}
	if err != nil {
		l.cfg.Logger.Warn("Lost sweep: failed to mark a silent steward lost",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	if moved {
		l.cfg.Logger.Warn("Steward record silent past the offline threshold, marked lost",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"last_heartbeat", rec.LastHeartbeatAt)
	}
	return moved
}
