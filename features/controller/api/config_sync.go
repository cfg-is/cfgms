// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// syncStewardConfig delivers a steward's current effective configuration after an
// edit that changes it (tag or role change): it records a durable sync_config
// CommandRecord and sends it as a config upload does (deliverConfigUpdate). A failed
// delivery is logged and the record is left pending; it never fails the caller's
// request, since the edit that prompted the sync is already stored. It is a no-op when
// either the command store or the command publisher is not configured.
func (s *Server) syncStewardConfig(ctx context.Context, stewardID, tenantID, issuedBy string) {
	s.mu.RLock()
	store := s.commandStore
	s.mu.RUnlock()
	if store == nil || s.commandPublisher == nil {
		return
	}

	rec := newEffectiveSyncRecord(issuedBy, stewardID, tenantID)
	if err := store.CreateCommandRecord(ctx, rec); err != nil {
		s.logger.Warn("Failed to durably record effective-config sync",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	s.deliverConfigUpdate(ctx, rec, stewardID, logging.SanitizeLogValue(stewardID))
}

// newEffectiveSyncRecord is newConfigUpdateRecord for an edit that is no write of the
// steward's own configuration (a tag or role change). Its ID says so.
func newEffectiveSyncRecord(issuedBy, stewardID, tenantID string) *business.CommandRecord {
	rec := newConfigUpdateRecord(issuedBy, stewardID, tenantID)
	rec.ID = "cfg-effective-" + stewardID + "-" + uuid.NewString()
	return rec
}

// SyncStewardConfigForWorkflow is syncStewardConfig for a workflow step that changed
// the configuration of stewardID in tenantID. It does nothing when the steward is known to
// be in another tenant: that configuration is not the one it runs.
func (s *Server) SyncStewardConfigForWorkflow(ctx context.Context, tenantID, stewardID string) {
	if current, known := s.controllerService.TenantForDevice(stewardID); known && current != tenantID {
		s.logger.Debug("Config sync after a workflow step skipped: the steward is in another tenant",
			"steward_id", logging.SanitizeLogValue(stewardID), "tenant_id", logging.SanitizeLogValue(tenantID))
		return
	}
	s.syncStewardConfig(ctx, stewardID, tenantID, "workflow")
}

// syncStewardsMatchingRoleSelectors syncs every steward in tenantID whose configuration
// can change with a role edit: it matches any of the given selectors (the new selector
// and/or the replaced or deleted one; an empty one is none). The stewards are those of the
// whole fleet, also the ones attached to another controller node: the command publisher
// forwards their command to that node. A steward that can never act on a command again
// (fleet.Reachable) gets none. The records are written before it returns and the commands
// are sent in the background (deliverConfigRecords).
//
// A steward whose match cannot be decided is logged and gets no sync. It gets the role edit
// at a later scheduled configuration check, when its configuration can be resolved.
func (s *Server) syncStewardsMatchingRoleSelectors(ctx context.Context, tenantID, issuedBy string, selectors ...string) {
	if s.controllerService == nil {
		return
	}
	s.mu.RLock()
	hasStore := s.commandStore != nil
	s.mu.RUnlock()
	if !hasStore || s.commandPublisher == nil {
		return
	}
	// The stewards are chosen even if the client has gone: the edit is stored.
	ctx = context.WithoutCancel(ctx)
	var records []*business.CommandRecord
	for _, stewardID := range s.stewardsMatchingRoleSelectors(ctx, tenantID, selectors) {
		records = append(records, newEffectiveSyncRecord(issuedBy, stewardID, tenantID))
	}
	s.deliverConfigRecords(ctx, tenantID, records)
}

// stewardsMatchingRoleSelectors returns the stewards syncStewardsMatchingRoleSelectors
// syncs. It logs one WARN for all the stewards whose match cannot be decided.
func (s *Server) stewardsMatchingRoleSelectors(ctx context.Context, tenantID string, selectors []string) []string {
	selectors = slices.DeleteFunc(slices.Clone(selectors), func(expr string) bool { return expr == "" })
	var matching, undecided []string
	var undecidedErr error
	// Unscoped, system-internal read: the tenant filter below is the authoritative
	// scope (role fragments only apply within the role's own tenant).
	for _, st := range s.controllerService.ListFleetStewards(ctxkeys.WithSystem(ctx)) {
		if st.TenantID != tenantID || !fleet.Reachable(st.Status) {
			continue
		}
		matched, err := s.controllerService.StewardMatchesSelector(ctx, tenantID, st.ID, selectors...)
		if err != nil {
			undecided, undecidedErr = append(undecided, st.ID), err
			s.logger.Debug("Role selector could not be evaluated for a steward",
				"steward_id", logging.SanitizeLogValue(st.ID), "error", logging.SanitizeLogValue(err.Error()))
		}
		if matched {
			matching = append(matching, st.ID)
		}
	}
	if len(undecided) > 0 {
		s.logger.Warn("A role edit sent no config sync to stewards for which its selector could not be evaluated",
			"tenant_id", logging.SanitizeLogValue(tenantID), "stewards", len(undecided),
			"example_steward_id", logging.SanitizeLogValue(undecided[len(undecided)-1]),
			"example_error", logging.SanitizeLogValue(undecidedErr.Error()))
	}
	return matching
}
