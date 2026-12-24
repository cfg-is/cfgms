// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"errors"
	"sync"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/tenant"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// errNoPushDeliveryGate leaves config push rows pending while no gate is wired.
var errNoPushDeliveryGate = errors.New("no push delivery gate configured")

// PendingDeliveryDrainHook drains a reconnecting steward's durable outbox
// backlog (Issue #3757) immediately on connect, rather than waiting for some
// unrelated future dispatch to notice the pending row.
//
// Identity scoping (ADR-031 Decision 3, Issue #3764, Security review round 2):
// OnConnect's stewardID argument is the mTLS-authenticated CN of the
// connecting steward, supplied by the transport layer on every successful
// ControlChannel registration — never a value a client can otherwise choose.
// This hook resolves that steward's CURRENT tenant from stewardStore itself and
// the tenant's ancestors from the tenant hierarchy, and passes that chain to
// CommandStore.ListPendingDeliveries with the ID. A steward reconnecting can
// therefore never trigger delivery of, or receive, another steward's pending rows:
// the ID it is scoped by is the one the mTLS handshake proved it is, not one it
// supplies in a request.
//
// A send does not prove that the steward got the command. A sync_config row therefore
// stays pending after it is sent here, until the steward confirms it, and is sent again
// on each later connect (config_sync_delivery.go). Of the config syncs that belong to no
// push only the newest is sent, for all of them. A row of any other type is sent once.
type PendingDeliveryDrainHook struct {
	commandStore business.CommandStore
	stewardStore business.StewardStore
	tenants      tenant.TenantPathGetter
	logger       logging.Logger

	floorSent *FloorSentTracker

	mu        sync.RWMutex
	publisher *commands.Publisher
	resolver  SigningResolutionSource
	pushGate  PushDeliveryGate
}

// PushDeliveryGate decides whether a config push may still be delivered to a
// steward after the request that made it (ADR-025). stewardTenant is the steward's
// current tenant. An empty detail means the push may be sent, a delivery detail
// code (business.DeliveryDetailPush...) means it is refused for good, and an error
// means the question could not be decided: the caller sends nothing and keeps the
// delivery pending. *api.Server satisfies it.
type PushDeliveryGate interface {
	PushDeliveryRefusal(ctx context.Context, pushID, stewardTenant string) (detail string, err error)
}

// SigningResolutionSource reports how a steward's connection resolves for
// signing. *commands.CapabilityResolver satisfies it.
type SigningResolutionSource interface {
	Resolve(ctx context.Context, stewardID string) commands.Resolution
}

// NewPendingDeliveryDrainHook constructs the hook. tenants is the tenant hierarchy
// the ancestors of a steward's tenant are read from; without it OnConnect fails and
// every row stays pending. publisher may be nil at
// construction time — commands.Publisher is constructed later in the same
// init-cycle break service.NewSigningRotationService's SetPublisher
// documents — and must be supplied via SetPublisher before this hook does
// anything; until then OnConnect is a no-op.
func NewPendingDeliveryDrainHook(commandStore business.CommandStore, stewardStore business.StewardStore, tenants tenant.TenantPathGetter, publisher *commands.Publisher, logger logging.Logger) *PendingDeliveryDrainHook {
	return &PendingDeliveryDrainHook{
		commandStore: commandStore,
		stewardStore: stewardStore,
		tenants:      tenants,
		publisher:    publisher,
		logger:       logger,
		floorSent:    NewFloorSentTracker(),
	}
}

// SetSigningResolver injects the resolver the hook asks, before it publishes a
// row, whether the row will be signed at the floor profile of a connection that
// can still declare late. Without one no row is tracked.
func (h *PendingDeliveryDrainHook) SetSigningResolver(r SigningResolutionSource) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.resolver = r
}

func (h *PendingDeliveryDrainHook) currentResolver() SigningResolutionSource {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.resolver
}

// FloorSent returns the tracker of the rows this hook published in the floor
// form. The late-declaration replay and the rejection recorder share it.
func (h *PendingDeliveryDrainHook) FloorSent() *FloorSentTracker {
	if h == nil {
		return nil
	}
	return h.floorSent
}

// SetPublisher injects the command publisher once it has been constructed.
func (h *PendingDeliveryDrainHook) SetPublisher(p *commands.Publisher) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.publisher = p
}

// SetPushDeliveryGate injects the gate a config push row must pass before it is
// sent. Without one no config push row is sent; it stays pending.
func (h *PendingDeliveryDrainHook) SetPushDeliveryGate(g PushDeliveryGate) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pushGate = g
}

func (h *PendingDeliveryDrainHook) currentPushGate() PushDeliveryGate {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.pushGate
}

func (h *PendingDeliveryDrainHook) currentPublisher() *commands.Publisher {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.publisher
}

// OnConnect implements the StewardOnConnectHook contract
// (OnConnect(ctx, stewardID) error).
func (h *PendingDeliveryDrainHook) OnConnect(ctx context.Context, stewardID string) error {
	if h == nil || h.commandStore == nil || h.stewardStore == nil {
		return nil
	}
	publisher := h.currentPublisher()
	if publisher == nil {
		return nil
	}

	record, err := h.stewardStore.GetSteward(ctx, stewardID)
	if err != nil || record == nil || record.TenantID == "" {
		// No resolvable tenant for this steward: ListPendingDeliveries requires
		// one and fails closed without it (business.ErrCommandTenantIDRequired).
		// Nothing can be drained safely, so this is not treated as an error.
		return nil
	}

	pending, err := h.listPending(ctx, stewardID, record.TenantID)
	if err != nil {
		h.warnNotListed(stewardID, err)
		return err
	}

	resolver := h.currentResolver()
	for _, send := range h.planDrain(ctx, stewardID, record.TenantID, pending) {
		h.drainRow(ctx, publisher, resolver, stewardID, record.TenantID, send)
	}
	return nil
}

// plannedSend is a pending row to send and the command ID it goes out under.
type plannedSend struct {
	rec       *business.CommandRecord
	commandID string
}

// planDrain returns the sends for pending, in its order (oldest first). A sync_config may
// have been sent before, so it goes out under a new command ID; every other type keeps the
// row's ID. Of the config syncs that belong to no push only the newest is sent: the
// others get its command ID as their detail, before anything is sent.
func (h *PendingDeliveryDrainHook) planDrain(ctx context.Context, stewardID, stewardTenant string, pending []*business.CommandRecord) []plannedSend {
	// admitPush sends no such row that carries another tenant's label.
	shared := func(rec *business.CommandRecord) bool {
		return isOwnConfigSync(rec) && rec.TenantID == stewardTenant
	}
	var carrier plannedSend
	for _, rec := range pending {
		if shared(rec) {
			carrier.rec = rec
		}
	}
	if carrier.rec != nil {
		carrier.commandID = RepeatCommandID(carrier.rec.ID)
	}

	sends := make([]plannedSend, 0, len(pending))
	for _, rec := range pending {
		switch {
		case rec == carrier.rec:
			sends = append(sends, carrier)
		case shared(rec):
			h.recordCovered(ctx, stewardID, rec, carrier.commandID)
		case isConfigSync(rec):
			sends = append(sends, plannedSend{rec, RepeatCommandID(rec.ID)})
		default:
			sends = append(sends, plannedSend{rec, rec.ID})
		}
	}
	return sends
}

// recordCovered notes on a pending config sync row that command commandID is sent for it.
// Without the note the row stays pending and the next connect sends or covers it again.
func (h *PendingDeliveryDrainHook) recordCovered(ctx context.Context, stewardID string, rec *business.CommandRecord, commandID string) {
	err := setDelivery(ctx, h.commandStore, rec, business.DeliveryStatusPending, business.DeliveryDetailCoveredByPrefix+commandID)
	if err != nil && h.logger != nil {
		h.logger.Warn("pending-delivery drain: failed to record the command that covers a config sync",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"command_id", logging.SanitizeLogValue(rec.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// listPending returns the steward's pending rows labelled with its current tenant,
// stewardTenant, or one of that tenant's ancestors. When the hierarchy cannot be read
// nothing is listed: the own tenant alone would hide the rows an ancestor owes.
func (h *PendingDeliveryDrainHook) listPending(ctx context.Context, stewardID, stewardTenant string) ([]*business.CommandRecord, error) {
	chain, err := tenant.AncestorChain(ctx, h.tenants, stewardTenant)
	if err != nil {
		return nil, err
	}
	return h.commandStore.ListPendingDeliveries(ctx, stewardID, chain)
}

func (h *PendingDeliveryDrainHook) warnNotListed(stewardID string, err error) {
	if h.logger != nil {
		h.logger.Warn("pending-delivery drain: failed to list pending deliveries",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// drainRow sends one pending row to the steward, whose current tenant is
// stewardTenant, unless it is a config push row that may not be sent.
func (h *PendingDeliveryDrainHook) drainRow(ctx context.Context, publisher *commands.Publisher, resolver SigningResolutionSource, stewardID, stewardTenant string, send plannedSend) {
	if h.admitPush(ctx, stewardID, stewardTenant, send.rec) {
		h.redeliver(ctx, publisher, resolver, stewardID, send)
	}
}

// PushDeliveryID returns the ID of the push rec delivers, or "" when rec is not a
// config push delivery row: a sync_config command whose payload names the push it
// belongs to.
func PushDeliveryID(rec *business.CommandRecord) string {
	if rec.Type != string(controlplaneTypes.CommandSyncConfig) {
		return ""
	}
	pushID, _ := rec.Payload["push_id"].(string)
	return pushID
}

// admitPush reports whether rec may be sent to the steward, whose current tenant is
// stewardTenant. Only a config push row is asked about. A refused row is ended
// terminally with the gate's detail code; a row the gate could not decide, or for
// which no gate is wired, stays pending for the next drain.
//
// Only a config push targets the stewards below its label. Any other row is meant for
// a steward of the labelled tenant itself, so one that carries an ancestor's label was
// written before the steward was in its current tenant: it is not sent and stays pending.
func (h *PendingDeliveryDrainHook) admitPush(ctx context.Context, stewardID, stewardTenant string, rec *business.CommandRecord) bool {
	pushID := PushDeliveryID(rec)
	if pushID == "" {
		return rec.TenantID == stewardTenant
	}
	detail, err := "", errNoPushDeliveryGate
	if gate := h.currentPushGate(); gate != nil {
		detail, err = gate.PushDeliveryRefusal(ctx, pushID, stewardTenant)
	}
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("pending-delivery drain: could not decide whether a config push may be sent, leaving pending",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"command_id", logging.SanitizeLogValue(rec.ID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return false
	}
	if detail == "" {
		return true
	}
	h.rejectPush(ctx, stewardID, rec, detail)
	return false
}

// rejectPush ends a pending config push row the gate refused. It is not sent now, but an
// earlier send may have reached the steward without a confirmation.
func (h *PendingDeliveryDrainHook) rejectPush(ctx context.Context, stewardID string, rec *business.CommandRecord, detail string) {
	if h.logger != nil {
		h.logger.Info("pending-delivery drain: config push not sent, refused after the request",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"command_id", logging.SanitizeLogValue(rec.ID),
			"delivery_detail", logging.SanitizeLogValue(detail))
	}
	if err := h.commandStore.UpdateDeliveryStatus(ctx, rec.ID, business.DeliveryStatusRejected, detail); err != nil && h.logger != nil {
		h.logger.Warn("pending-delivery drain: failed to record refused config push",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"command_id", logging.SanitizeLogValue(rec.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// redeliver publishes one pending row and records it sent (MarkSent). A failed publish
// leaves the row pending for the next drain.
func (h *PendingDeliveryDrainHook) redeliver(ctx context.Context, publisher *commands.Publisher, resolver SigningResolutionSource, stewardID string, send plannedSend) {
	rec := send.rec
	tracked := h.trackIfFloor(ctx, resolver, stewardID, rec.ID)
	if pubErr := publisher.PublishCommandWithID(ctx, send.commandID, stewardID, controlplaneTypes.CommandType(rec.Type), rec.Payload); pubErr != nil {
		if tracked {
			// Not sent on this connection, so there is no floor-form command to recover from.
			h.floorSent.Untrack(stewardID, rec.ID)
		}
		if errors.Is(pubErr, commands.ErrCommandTypeUnsupportedByPeer) {
			// The connection will never handle this type, so leaving the row
			// pending would only retry it on every reconnect. End it terminally.
			h.rejectUnsupported(ctx, stewardID, rec)
			return
		}
		if h.logger != nil {
			h.logger.Warn("pending-delivery drain: redelivery attempt failed, leaving pending",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"command_id", logging.SanitizeLogValue(rec.ID),
				"error", logging.SanitizeLogValue(pubErr.Error()))
		}
		return
	}
	// A late declaration may already have marked this row refused for its
	// signing form; that outcome stands, so nothing is written over it.
	h.floorSent.WriteUnlessRefused(stewardID, rec.ID, func() {
		if _, updErr := MarkSent(ctx, h.commandStore, rec); updErr != nil && h.logger != nil {
			h.logger.Warn("pending-delivery drain: failed to record the send",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"command_id", logging.SanitizeLogValue(rec.ID),
				"error", logging.SanitizeLogValue(updErr.Error()))
		}
	})
}

// rejectUnsupported ends a pending row whose command type the steward's
// connection does not handle: it is rejected with the controller-assigned detail,
// which is terminal, and the command was never sent.
func (h *PendingDeliveryDrainHook) rejectUnsupported(ctx context.Context, stewardID string, rec *business.CommandRecord) {
	if h.logger != nil {
		h.logger.Info("pending-delivery drain: command not sent, steward does not support its type",
			"event", EventCommandNotSentPeerUnsupported,
			"steward_id", logging.SanitizeLogValue(stewardID),
			"command_id", logging.SanitizeLogValue(rec.ID),
			"command_type", logging.SanitizeLogValue(rec.Type))
	}
	err := h.commandStore.UpdateDeliveryStatus(ctx, rec.ID, business.DeliveryStatusRejected, business.DeliveryDetailCommandTypeUnsupportedByPeer)
	if err != nil && h.logger != nil {
		h.logger.Warn("pending-delivery drain: failed to record unsupported command type",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"command_id", logging.SanitizeLogValue(rec.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// trackIfFloor records row id in the floor-sent tracker when the publisher is
// about to sign it in v1 for a connection that has declared nothing yet. It is
// recorded before the publish, so a late declaration that lands while the row is
// in flight still finds it.
func (h *PendingDeliveryDrainHook) trackIfFloor(ctx context.Context, resolver SigningResolutionSource, stewardID, id string) bool {
	if resolver == nil {
		return false
	}
	res := resolver.Resolve(ctx, stewardID)
	if !res.Undeclared || res.Version != controlplaneTypes.SigningPayloadV1 || res.ConnectionID == "" {
		return false
	}
	h.floorSent.Track(stewardID, res.ConnectionID, id)
	return true
}

const (
	// maxFloorSentPerConnection bounds the row IDs tracked for one connection;
	// the oldest is dropped first.
	maxFloorSentPerConnection = 1024
	// maxFloorSentConnections bounds the stewards tracked; the one tracked
	// longest ago is dropped first.
	maxFloorSentConnections = 4096
)

// FloorSentTracker remembers, in memory and per connection, the outbox rows the
// drain hook published while the connection was settled at the floor profile
// (signed v1). It holds row IDs, also for a command sent under a repeat's ID. Only the
// drain hook has a delivery row for a command it sends during the grace; every other
// command sent in v1 has none and needs no entry.
//
// The memory is safe to lose: it only exists to relabel rows of a connection that
// declares late, and a connection that ended is not going to.
type FloorSentTracker struct {
	mu    sync.Mutex
	sets  map[string]*floorSentSet
	order []string
}

type floorSentSet struct {
	connectionID string
	refused      map[string]bool // row ID -> the late declaration already marked it
	fifo         []string
}

// NewFloorSentTracker returns an empty tracker.
func NewFloorSentTracker() *FloorSentTracker {
	return &FloorSentTracker{sets: make(map[string]*floorSentSet)}
}

// Track records that row id is being sent to the steward's connection in the
// floor form. A connection other than the one already tracked replaces its set.
func (t *FloorSentTracker) Track(stewardID, connectionID, id string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	set, ok := t.sets[stewardID]
	if !ok || set.connectionID != connectionID {
		if !ok {
			t.order = append(t.order, stewardID)
			for len(t.order) > maxFloorSentConnections {
				delete(t.sets, t.order[0])
				t.order = t.order[1:]
			}
		}
		set = &floorSentSet{connectionID: connectionID, refused: make(map[string]bool)}
		t.sets[stewardID] = set
	}
	if _, dup := set.refused[id]; dup {
		return
	}
	set.refused[id] = false
	set.fifo = append(set.fifo, id)
	for len(set.fifo) > maxFloorSentPerConnection {
		delete(set.refused, set.fifo[0])
		set.fifo = set.fifo[1:]
	}
}

// Untrack drops a row that was never sent.
func (t *FloorSentTracker) Untrack(stewardID, id string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if set, ok := t.sets[stewardID]; ok {
		delete(set.refused, id)
	}
}

// ConnectionOf returns the connection row id was sent to in the floor form, and
// false when the row is not tracked.
func (t *FloorSentTracker) ConnectionOf(stewardID, id string) (connectionID string, ok bool) {
	if t == nil {
		return "", false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	set, found := t.sets[stewardID]
	if !found {
		return "", false
	}
	if _, tracked := set.refused[id]; !tracked {
		return "", false
	}
	return set.connectionID, true
}

// WriteUnlessRefused runs write unless the late declaration already marked row
// id, holding the tracker's lock so the two writers cannot interleave.
func (t *FloorSentTracker) WriteUnlessRefused(stewardID, id string, write func()) {
	if t == nil {
		write()
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if set, ok := t.sets[stewardID]; ok && set.refused[id] {
		return
	}
	write()
}

// RefuseAll calls mark once for every row not yet marked that was sent in the
// floor form on connectionID, and remembers it as marked. A set that belongs to
// another connection is left alone. The lock is held across mark, so a rejection
// recorder asking ConnectionOf waits for the marking to finish and then sees the
// outcome on the row.
func (t *FloorSentTracker) RefuseAll(stewardID, connectionID string, mark func(id string)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	set, ok := t.sets[stewardID]
	if !ok || (connectionID != "" && set.connectionID != connectionID) {
		return
	}
	for _, id := range set.fifo {
		if refused, tracked := set.refused[id]; !tracked || refused {
			continue
		}
		mark(id)
		set.refused[id] = true
	}
}
