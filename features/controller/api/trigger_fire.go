// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// The fire-time check for workflow triggers (ADR-036 Amendment 3, point 3, Epic #6490).
// AuthorizeTriggerFire is the ONE place a trigger or schedule is allowed to start a
// run; the controller's WorkflowTrigger (trigger.Firer) asks it on every fire from the
// cron scheduler, a webhook, the SIEM processor and the run-now route. It fails closed.

// triggerFireAuditAction is the audit action of every trigger fire.
const triggerFireAuditAction = "trigger.fire"

// Errors of loadPublishedVersion.
var (
	errPinnedVersionNotFound    = errors.New("pinned workflow version not found")
	errPinnedVersionNotVerified = errors.New("pinned workflow version is not published")
)

// loadPublishedVersion loads exactly version of name from tenantID's workflow store,
// verifies its stored Publication now and returns it with its current canonical content
// hash (the hash the Publication covers, workflow.CanonicalWorkflowHash). It is the one
// "load version X and verify its Publication" step of both the trigger set-up check
// (which pins the hash) and the fire-time check (which compares it). An unparsable
// version or a missing one is errPinnedVersionNotFound; a version without a Publication,
// whose Publication no longer verifies or whose content cannot be hashed is
// errPinnedVersionNotVerified.
func (s *Server) loadPublishedVersion(ctx context.Context, store cfgconfig.ConfigStore, tenantID, name, version string) (*workflow.VersionedWorkflow, string, error) {
	sv, err := workflow.ParseSemanticVersion(version)
	if err != nil || store == nil {
		return nil, "", errPinnedVersionNotFound
	}
	vw, err := workflow.NewWorkflowStore(store, tenantID).GetWorkflow(ctx, name, *sv)
	if err != nil || vw == nil {
		return nil, "", errPinnedVersionNotFound
	}
	if vw.Publication == nil || s.VerifyWorkflowPublication(ctx, tenantID, vw) != nil {
		return nil, "", errPinnedVersionNotVerified
	}
	hash, err := workflow.CanonicalWorkflowHash(vw)
	if err != nil {
		return nil, "", errPinnedVersionNotVerified
	}
	return vw, hash, nil
}

func fireRefused(reason string) *trigger.FireRefusal {
	return &trigger.FireRefusal{Reason: reason}
}

// AuthorizeTriggerFire implements trigger.FireAuthorizer. The checks run in this order
// and the first that fails refuses the fire: the trigger is active; it has an owner; it
// has a pinned version; the owner's account exists and is enabled (a deleted or
// disabled owner stops the trigger); the owner still holds workflow:execute in each
// target tenant (a tenant it lost is dropped, and with none left the fire is refused);
// the pinned version exists, its Publication verifies now and its content is the content
// pinned at set-up. The trigger and the owner's account are the ones stored now: the
// caller (trigger.Firer) re-reads the trigger, and the account is read from the durable
// store, never from this node's cache.
func (s *Server) AuthorizeTriggerFire(ctx context.Context, trig *trigger.Trigger) (*trigger.FirePlan, *trigger.FireRefusal) {
	if trig == nil || trig.TenantID == "" {
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	if refusal := fireStateRefusal(trig); refusal != nil {
		return nil, refusal
	}
	acct, refusal := s.fireOwner(ctx, trig)
	if refusal != nil {
		return nil, refusal
	}
	plan := &trigger.FirePlan{OwnerTenant: trig.TenantID}
	plan.Targets, plan.Dropped, refusal = s.fireTargets(ctx, acct, trig)
	if refusal != nil {
		return plan, refusal
	}
	if len(plan.Targets) == 0 {
		return plan, fireRefused(trigger.FireReasonOwnerLostAccess)
	}

	// ---------------------------------------------------------------------------
	// SET-UP-GRANT PERMISSION CHECK GOES HERE, AND ONLY HERE.
	// Another epic adds "the set-up-grant permission check" exactly at this point:
	// after the owner check above and before the version check below. It must not be
	// added anywhere else; this function is the one fire-time authorization point.
	// ---------------------------------------------------------------------------

	vw, refusal := s.firePinnedVersion(ctx, trig)
	if refusal != nil {
		return plan, refusal
	}
	plan.Version = vw
	return plan, nil
}

// fireStateRefusal checks what the trigger itself records: active, owned, pinned. A
// scope or authority this slice does not run fails closed.
func fireStateRefusal(trig *trigger.Trigger) *trigger.FireRefusal {
	switch {
	case trig.Status != trigger.TriggerStatusActive:
		return fireRefused(trigger.FireReasonTriggerNotActive)
	case trig.Owner == "":
		return fireRefused(trigger.FireReasonOwnerUnknown)
	case trig.WorkflowVersion == "" || trig.WorkflowHash == "":
		// No pinned version, or one whose content was never pinned by a set-up check.
		return fireRefused(trigger.FireReasonNoPinnedVersion)
	case trig.EffectiveScopeMode() != trigger.ScopeModeOwn || trig.EffectiveAuthorityKind() != trigger.AuthorityOwner:
		// Set-up refuses these (supportedSetup); a stored one is not run.
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	return nil
}

// ownerMissingStopAfter is how long an owner's account record must have been missing,
// fire after fire, before a fire stops the trigger. A stop needs a person to undo it, and
// some secret stores skip records they cannot read while listing, so an outage can look
// like a deleted account for one read; a refusal costs one run, a stop costs every run
// until someone claims or enables the trigger.
const ownerMissingStopAfter = 5 * time.Minute

// fireOwner reads the owner's account fresh from the durable store. A store that is not
// wired or a read error refuses without stopping. A disabled account stops the trigger at
// once. No record refuses with owner_deleted and stops the trigger only when the stored
// last fire shows the owner missing continuously for ownerMissingStopAfter.
func (s *Server) fireOwner(ctx context.Context, trig *trigger.Trigger) (*account, *trigger.FireRefusal) {
	ownerID := trig.Owner
	acct, err := s.loadAccountByIDFresh(ctx, ownerID)
	if err != nil {
		s.logger.Warn("Trigger fire: owner account lookup failed",
			"owner", logging.RedactedID(ownerID), "error", logging.SanitizeLogValue(err.Error()))
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	if acct == nil {
		return nil, &trigger.FireRefusal{Reason: trigger.FireReasonOwnerDeleted, Stop: ownerMissingLongEnough(trig.LastFire, time.Now())}
	}
	if acct.Disabled {
		return nil, &trigger.FireRefusal{Reason: trigger.FireReasonOwnerDisabled, Stop: true}
	}
	return acct, nil
}

// ownerMissingLongEnough reports whether last records the owner missing since at least
// ownerMissingStopAfter before now.
func ownerMissingLongEnough(last *trigger.FireRecord, now time.Time) bool {
	return last != nil && last.Outcome == trigger.FireOutcomeRefused && last.Reason == trigger.FireReasonOwnerDeleted &&
		!last.Since.IsZero() && now.Sub(last.Since) >= ownerMissingStopAfter
}

// fireTargets returns the tenants this fire runs in and the ones dropped. This slice
// targets only the trigger's own tenant. A root tenant that cannot be resolved refuses.
func (s *Server) fireTargets(ctx context.Context, acct *account, trig *trigger.Trigger) ([]string, []trigger.FireDroppedTenant, *trigger.FireRefusal) {
	held, err := s.ownerMayRunIn(ctx, acct, trig.TenantID)
	if err != nil {
		return nil, nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	if held {
		return []string{trig.TenantID}, nil, nil
	}
	return nil, []trigger.FireDroppedTenant{{Tenant: trig.TenantID, Reason: trigger.FireReasonOwnerLostAccess}}, nil
}

// ownerMayRunIn reports whether acct may own a trigger run in tenantID: the set-up check
// and the fire-time check both apply it. It is accountHoldsPermissionIn for
// workflow:execute plus the root-tenant rule: an account that is not root-scope but
// lives in the root tenant holds no standing reach below it, so for any other tenant it
// needs an active ADR-025 crossing exactly as a root-scope account does. Publish does not
// apply this rule. A root tenant that cannot be resolved is errRootTenantUnresolved.
func (s *Server) ownerMayRunIn(ctx context.Context, acct *account, tenantID string) (bool, error) {
	if acct == nil || acct.Disabled || rootAgentSession(acct) {
		return false, nil
	}
	if !acct.RootScope {
		root := s.rootTenantID(ctx)
		if root == "" {
			return false, errRootTenantUnresolved
		}
		if acct.TenantID == root && tenantID != root &&
			s.authorizeRootScopedTenantAccess(ctx, acct.ID, tenantID) != tenantAuthAllowed {
			return false, nil
		}
	}
	return s.accountHoldsPermissionIn(ctx, acct, triggerSetupPermission, tenantID), nil
}

// firePinnedVersion loads and verifies the pinned version from the trigger's tenant.
func (s *Server) firePinnedVersion(ctx context.Context, trig *trigger.Trigger) (*workflow.VersionedWorkflow, *trigger.FireRefusal) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	if h == nil || h.configStore == nil {
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	vw, hash, err := s.loadPublishedVersion(ctx, h.configStore, trig.TenantID, trig.WorkflowName, trig.WorkflowVersion)
	switch {
	case errors.Is(err, errPinnedVersionNotVerified):
		return nil, fireRefused(trigger.FireReasonVersionNotVerified)
	case err != nil:
		return nil, fireRefused(trigger.FireReasonVersionNotFound)
	case hash != trig.WorkflowHash:
		// The version was changed in place since it was pinned (and published again):
		// it is not the content the owner pinned.
		return nil, fireRefused(trigger.FireReasonVersionNotVerified)
	}
	return vw, nil
}

// AuditTriggerFire implements trigger.FireAuditor: trigger.fire under the trigger's
// tenant and under each target tenant that differs. A started fire is a success naming
// the owner, authority, version, targets, dropped tenants and execution ids; a refused
// or failed one is DENIED with the reason, and stopped: true when it stopped the
// trigger. The audit user is the owner when known, with user type API (the run is
// started by a trigger, not a person); an ownerless trigger is audited as "system".
func (s *Server) AuditTriggerFire(ctx context.Context, trig *trigger.Trigger, rec trigger.FireRecord, stopped bool) error {
	if s.auditManager == nil {
		return errors.New("audit manager unavailable")
	}
	details := triggerAuditDetails(trig, rec.Reason)
	details["outcome"] = logging.SanitizeLogValue(rec.Outcome)
	details["targets"] = joinSanitized(rec.Targets)
	details["dropped"] = joinDropped(rec.Dropped)
	details["execution_ids"] = joinSanitized(rec.ExecutionIDs)
	result := business.AuditResultSuccess
	severity := business.AuditSeverityMedium
	if rec.Outcome != trigger.FireOutcomeStarted {
		result, severity = business.AuditResultDenied, business.AuditSeverityHigh
		if stopped {
			details["stopped"] = true
		}
	}
	user, userType := "system", business.AuditUserTypeSystem
	if trig.Owner != "" {
		user, userType = logging.SanitizeLogValue(trig.Owner), business.AuditUserTypeAPI
	}
	tenants := []string{trig.TenantID}
	for _, t := range rec.Targets {
		if t != trig.TenantID {
			tenants = append(tenants, t)
		}
	}
	for _, tenantID := range tenants {
		b := audit.NewEventBuilder().
			Tenant(logging.SanitizeLogValue(tenantID)).
			Type(business.AuditEventAuthorization).
			Action(triggerFireAuditAction).
			User(user, userType).
			Resource("trigger", logging.SanitizeLogValue(trig.ID), logging.SanitizeLogValue(trig.Name)).
			Result(result).
			Severity(severity).
			Details(details).
			Detail("trigger_tenant", logging.SanitizeLogValue(trig.TenantID))
		if err := s.auditManager.RecordEvent(ctx, b); err != nil {
			return err
		}
	}
	return nil
}

func joinSanitized(ids []string) string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, logging.SanitizeLogValue(id))
	}
	return strings.Join(out, ",")
}

// joinDropped renders dropped tenants as "tenant=reason" pairs.
func joinDropped(dropped []trigger.FireDroppedTenant) string {
	out := make([]string, 0, len(dropped))
	for _, d := range dropped {
		out = append(out, logging.SanitizeLogValue(d.Tenant)+"="+logging.SanitizeLogValue(d.Reason))
	}
	return strings.Join(out, ",")
}
