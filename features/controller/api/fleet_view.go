// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/cfgis/cfgms/features/controller/service"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The fleet list used to be answered entirely from ControllerService's
// in-process steward map. That map is populated only by the registrations and
// reconnections THIS node handled, so in a cluster a steward actively
// heartbeating through one node was invisible on every other node — including
// the elected leader — while its row sat in the shared backend the whole time
// (measured live, story #3096, runbook §6 finding F4).
//
// The two sources are authoritative for different things, so the fix composes
// them rather than replacing one with the other:
//
//   - the durable StewardStore is authoritative for EXISTENCE, identity and
//     last-known status across the cluster;
//   - the local in-process map is authoritative for LIVE state on this node —
//     DNA, metrics and the heartbeat this node is actually receiving.
//
// A steward attached to a peer node therefore appears in the list with its
// durable facts and without fabricated liveness, which is exactly the
// distinction an operator needs.

// fleetRecords returns the cluster-wide steward set for a caller, keyed by
// steward ID, drawn from the durable store and filtered to the caller's tenant
// subtree.
//
// Tenant scoping uses the same isWithinTenantScope rule as handleGetSteward, so
// a scoped caller sees only its own subtree. That scoping is NEW to the
// unfiltered list path: it was previously safe to omit only because the
// in-process map was node-local, and reading the shared store without it would
// hand a tenant-scoped caller the entire cluster's fleet.
//
// Returns ok=false when no durable store is wired, which is the OSS
// composite-backend case; callers then fall back to the node-local view rather
// than reporting an empty fleet.
func (s *Server) fleetRecords(ctx context.Context, callerTenant string) (map[string]*business.StewardRecord, bool) {
	store := s.stewardStore
	if store == nil {
		return nil, false
	}
	records, err := store.ListStewards(ctx)
	if err != nil {
		// Degrade to the node-local view rather than serving an empty fleet: a
		// partial answer that says so is more useful to an operator than a
		// confident lie, and this path also runs on every dashboard poll.
		s.logger.Error("Failed to list stewards from durable store; falling back to node-local view",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, false
	}
	out := make(map[string]*business.StewardRecord, len(records))
	// Resolve the caller's subtree once: one walk, not one ancestry lookup per record.
	var subtree tenantSubtreeSet
	if callerTenant != "" {
		subtree = s.tenantSubtreeIDs(ctx, callerTenant)
	}
	for _, rec := range records {
		if rec == nil || (callerTenant != "" && !subtree.Contains(rec.TenantID)) {
			continue
		}
		out[rec.ID] = rec
	}
	return out, true
}

// fleetStewardInfo is GetStewardInfo with the steward's status and last heartbeat as the
// fleet knows them (service.FleetStatus, StewardInfo.UseRecordedHeartbeat).
func (s *Server) fleetStewardInfo(ctx context.Context, stewardID string) (*service.StewardInfo, bool) {
	info, ok := s.controllerService.GetStewardInfo(stewardID)
	if ok {
		rec := s.durableStewardRecord(ctx, stewardID)
		info.Status = service.FleetStatus(info.Status, info.LastContact, rec)
		info.UseRecordedHeartbeat(rec)
	}
	return info, ok
}

// durableStewardRecord fetches one steward from the durable store, or nil when
// there is no store, no such record, or the lookup fails. Used as the
// cluster-wide fallback when a steward is not attached to this node. A caller that
// must tell a failed lookup from a missing record uses readStewardRecord.
func (s *Server) durableStewardRecord(ctx context.Context, stewardID string) *business.StewardRecord {
	rec, err := s.readStewardRecord(ctx, stewardID)
	if err != nil {
		return nil
	}
	return rec
}

// readStewardRecord fetches one steward from the durable store. The record is nil
// with a nil error when there is no store or no such record. A lookup that fails is
// logged here and returned as an error.
func (s *Server) readStewardRecord(ctx context.Context, stewardID string) (*business.StewardRecord, error) {
	store := s.stewardStore
	if store == nil {
		return nil, nil
	}
	rec, err := store.GetSteward(ctx, stewardID)
	if err == nil {
		return rec, nil
	}
	// ErrStewardNotFound is the ordinary "no such steward" answer and is not
	// worth logging on a lookup path; anything else is a real store problem.
	if errors.Is(err, business.ErrStewardNotFound) {
		return nil, nil
	}
	s.logger.Error("Durable steward lookup failed",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"error", logging.SanitizeLogValue(err.Error()))
	return nil, err
}

// recordLastSeen is the last_seen of a steward known from its durable record alone: its
// last heartbeat, or its registration when it has sent none. The record's LastSeen is not
// used: a change of status sets it, so it would show the loss of a lost steward.
func recordLastSeen(rec *business.StewardRecord) time.Time {
	if rec.LastHeartbeatAt.IsZero() {
		return rec.RegisteredAt
	}
	return rec.LastHeartbeatAt
}

// writeStewardFromDurableRecord answers GET /stewards/{id} for a steward that
// exists in the shared backend but is not attached to this node.
//
// It reports connection_state "disconnected" and zero active sessions, which is
// accurate rather than pessimistic: the connection registry is per-node, so this
// node genuinely has no session with it. What it must NOT do is 404, which is
// what made a steward attached to a peer look non-existent (Issue #3480).
func (s *Server) writeStewardFromDurableRecord(w http.ResponseWriter, r *http.Request, rec *business.StewardRecord) {
	// 404 rather than 403 for a tenant-scoped caller: never disclose existence across
	// tenants. A boundary-subject root caller gets the crossing challenge instead
	// (Issue #4715).
	if !s.authorizeRecordRead(w, r, rec.TenantID, "GET /api/v1/stewards/{id}", func() {
		s.logger.Info("Cross-tenant steward get refused (durable record)",
			"steward_tenant", logging.SanitizeLogValue(rec.TenantID))
		s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
	}) {
		return
	}

	info := StewardInfo{
		ID:              rec.ID,
		TenantID:        rec.TenantID,
		Version:         rec.Version,
		Status:          string(rec.Status),
		LastSeen:        recordLastSeen(rec),
		Hidden:          rec.Hidden,
		ConnectionState: "disconnected",
		ActiveSessions:  0,

		KeyProtectionLevel: rec.KeyProtectionLevel,
		KeyAlgorithm:       effectiveKeyAlgorithm(rec.KeyAlgorithm),
		HealthReasons:      healthReasonsFromRecord(rec),
		Removal:            agentRemovalViewOf(rec),
	}
	setLauncherView(&info, business.LauncherReportOf(rec))
	setNeverConnected(&info, rec)
	s.attachTamperCodesTo(r.Context(), &info)
	if rec.TenantID == "" {
		// The compliance reads refuse such a record: it does not say who may read it.
		info.Compliance = &StewardComplianceInfo{Error: complianceUnavailable}
	} else {
		info.Compliance = s.stewardDetailCompliance(r, stewardFromRecord(rec))
	}
	s.writeSuccessResponse(w, info)
}

// effectiveKeyAlgorithm maps a stored empty key algorithm to "ed25519", the
// algorithm every record created before ecdsa-p256 support used (ADR-011
// Amendment 3).
func effectiveKeyAlgorithm(stored string) string {
	if stored == "" {
		return "ed25519"
	}
	return stored
}

// healthReasonsFromRecord converts the reasons a durable record shows
// (StewardRecord.ShownHealthReasons) to their API form. Returns nil for an empty set.
func healthReasonsFromRecord(rec *business.StewardRecord) []HealthReasonInfo {
	return healthReasonInfos(rec.ShownHealthReasons())
}

// healthReasonInfos converts stored reasons to their API form, re-applying the per-field
// caps so an over-long value can never leave the controller even if it reached the store
// by another path. Returns nil for an empty set.
func healthReasonInfos(records []business.HealthReasonRecord) []HealthReasonInfo {
	if len(records) == 0 {
		return nil
	}
	in := make([]controlplaneTypes.HealthReason, len(records))
	for i, r := range records {
		in[i] = controlplaneTypes.HealthReason{Component: r.Component, Code: r.Code, Message: r.Message}
	}
	capped := controlplaneTypes.TruncateHealthReasons(in)
	out := make([]HealthReasonInfo, len(capped))
	for i, r := range capped {
		out[i] = HealthReasonInfo{Component: r.Component, Code: r.Code, Message: r.Message}
	}
	return out
}

// connectionUnknownMessage is the message of the connection.unknown health reason.
const connectionUnknownMessage = "The steward has not reported why its control connection is not open."

// setNeverConnected marks a view whose status is "registered" and whose durable record
// rec has had no connection: it sets NeverConnected, clears ConnectedAt and makes one health
// reason that of the control connection: the reported connection failure, with its time as
// LastAttemptAt, or connection.unknown when none was reported. A view in another status
// does not show a reported failure. It must run after the view has its final status and the
// record's health reasons.
func setNeverConnected(info *StewardInfo, rec *business.StewardRecord) {
	if !rec.NeverConnected() {
		return
	}
	failure, reported := rec.ConnectionFailure()
	neverConnected := info.Status == string(business.StewardStatusRegistered)
	if !neverConnected && !reported {
		return
	}
	info.HealthReasons = slices.DeleteFunc(info.HealthReasons, func(r HealthReasonInfo) bool {
		return r.Component == controlplaneTypes.ComponentControlConnection
	})
	if !neverConnected {
		return
	}
	info.ConnectedAt = time.Time{}
	info.NeverConnected = &NeverConnectedInfo{
		RegisteredAt:   rec.RegisteredAt,
		WaitingSeconds: max(int64(time.Since(rec.RegisteredAt)/time.Second), 0),
	}
	if !reported {
		info.HealthReasons = append(info.HealthReasons, HealthReasonInfo{
			Component: controlplaneTypes.ComponentControlConnection,
			Code:      controlplaneTypes.ReasonCodeConnectionUnknown,
			Message:   connectionUnknownMessage,
		})
		return
	}
	info.NeverConnected.LastAttemptAt = &failure.At
	info.HealthReasons = append(info.HealthReasons, healthReasonInfos([]business.HealthReasonRecord{failure})...)
}

// attachRecordFacts fills HealthReasons, Removal and NeverConnected on each
// already-tenant-scoped list row from the durable store with one batch read. Rows
// outside the list are never looked up, so a scoped caller sees them only for stewards
// it may read. A missing or failing store leaves the rows without them rather than
// failing the list.
func (s *Server) attachRecordFacts(ctx context.Context, list []StewardInfo) {
	store := s.stewardStore
	if store == nil || len(list) == 0 {
		return
	}
	records, err := store.ListStewards(ctx)
	if err != nil {
		s.logger.Warn("Failed to read steward records for list",
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}
	byID := make(map[string]*business.StewardRecord, len(records))
	for _, rec := range records {
		if rec != nil {
			byID[rec.ID] = rec
		}
	}
	for i := range list {
		if rec, ok := byID[list[i].ID]; ok {
			list[i].HealthReasons = healthReasonsFromRecord(rec)
			list[i].Removal = agentRemovalViewOf(rec)
			setNeverConnected(&list[i], rec)
		}
	}
}
