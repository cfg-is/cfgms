// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"time"

	"github.com/google/uuid"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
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

	rec := &business.CommandRecord{
		ID:             "cfg-effective-" + stewardID + "-" + uuid.NewString(),
		Type:           string(controlplaneTypes.CommandSyncConfig),
		StewardID:      stewardID,
		TenantID:       tenantID,
		IssuedAt:       time.Now().UTC(),
		IssuedBy:       issuedBy,
		DeliveryStatus: business.DeliveryStatusPending,
	}
	if err := store.CreateCommandRecord(ctx, rec); err != nil {
		s.logger.Warn("Failed to durably record effective-config sync",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	s.deliverConfigUpdate(ctx, rec, stewardID, logging.SanitizeLogValue(stewardID))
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

// syncStewardsMatchingRoleSelectors syncs every steward in tenantID whose selector
// match changes with a role edit: it matches any of the given selectors (the new
// selector and/or the replaced or deleted one). Matches are evaluated first via the
// controller's role-selector evaluator, and only matching stewards are published to.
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
	// Unscoped, system-internal read: the tenant filter below is the authoritative
	// scope (role fragments only apply within the role's own tenant).
	for _, st := range s.controllerService.ListFleetStewards(ctxkeys.WithSystem(ctx)) {
		if st.TenantID != tenantID {
			continue
		}
		for _, expr := range selectors {
			if expr == "" {
				continue
			}
			matched, err := s.controllerService.StewardMatchesSelector(ctx, st.ID, expr)
			if err != nil {
				s.logger.Warn("Skipping role selector that could not be evaluated during effective-config sync",
					"error", logging.SanitizeLogValue(err.Error()))
				continue
			}
			if matched {
				s.syncStewardConfig(ctx, st.ID, tenantID, issuedBy)
				break
			}
		}
	}
}
