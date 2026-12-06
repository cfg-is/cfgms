// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/tenant"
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
		return plan, fireRefused(noTargetReason(plan.Dropped))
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
	case trig.EffectiveAuthorityKind() != trigger.AuthorityOwner:
		// Set-up refuses a grant authority (supportedSetup); a stored one is not run.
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

// noTargetReason is the refusal of a fire that kept no target: owner_lost_access when
// every tenant was dropped for that reason, else no_target.
func noTargetReason(dropped []trigger.FireDroppedTenant) string {
	for _, d := range dropped {
		if d.Reason != trigger.FireReasonOwnerLostAccess {
			return trigger.FireReasonNoTarget
		}
	}
	return trigger.FireReasonOwnerLostAccess
}

// fireTargets resolves the trigger's scope into the tenants this fire runs in, read now,
// and the ones it drops: a tenant that no longer exists, is not active or is no longer in
// the trigger tenant's subtree (tenant_unavailable), one the owner may no longer run in
// (owner_lost_access), and under clients the candidates past the first
// workflow.MaxRunFanoutTargets by tenant ID (over_limit). A listing error, an unknown
// stored scope mode, a scope beyond the own tenant for a root owner or a root-tenant
// trigger, and a root tenant that cannot be resolved refuse the fire. The tenant set
// never comes from the event payload, the trigger's variables or workflow inputs.
func (s *Server) fireTargets(ctx context.Context, acct *account, trig *trigger.Trigger) ([]string, []trigger.FireDroppedTenant, *trigger.FireRefusal) {
	unavailable := fireRefused(trigger.FireReasonAuthorizationUnavailable)
	if trig.EffectiveScopeMode() != trigger.ScopeModeOwn && !s.wideScopeAllowed(ctx, acct, trig) {
		return nil, nil, unavailable
	}
	candidates, dropped, err := s.scopeCandidates(ctx, trig)
	if err != nil {
		return nil, nil, unavailable
	}
	if len(candidates) > workflow.MaxRunFanoutTargets {
		for _, c := range candidates[workflow.MaxRunFanoutTargets:] {
			dropped = append(dropped, trigger.FireDroppedTenant{Tenant: c, Reason: trigger.FireReasonOverLimit})
		}
		candidates = candidates[:workflow.MaxRunFanoutTargets]
	}
	var targets []string
	for _, c := range candidates {
		reason, err := s.fireTargetDecision(ctx, acct, trig.TenantID, c)
		if err != nil {
			return nil, nil, unavailable
		}
		if reason != "" {
			dropped = append(dropped, trigger.FireDroppedTenant{Tenant: c, Reason: reason})
			continue
		}
		targets = append(targets, c)
	}
	return targets, dropped, nil
}

// wideScopeAllowed reports whether a scope beyond the trigger's own tenant may run: not
// for a root-scope owner, an owner whose account lives in the root tenant, or a trigger
// of the root tenant (a run set never spans MSPs), and not when the root tenant cannot
// be resolved.
func (s *Server) wideScopeAllowed(ctx context.Context, acct *account, trig *trigger.Trigger) bool {
	root := s.rootTenantID(ctx)
	return root != "" && !acct.RootScope && acct.TenantID != root && trig.TenantID != root
}

// fireTargetDecision decides one candidate tenant: "" to run it, else the drop reason.
// An error means the decision could not be made.
func (s *Server) fireTargetDecision(ctx context.Context, acct *account, triggerTenant, id string) (string, error) {
	if s.tenantManager == nil {
		return "", errors.New("tenant manager is not wired")
	}
	if reason, err := s.fireTenantState(ctx, triggerTenant, id); err != nil || reason != "" {
		return reason, err
	}
	held, err := s.ownerMayRunIn(ctx, acct, id)
	if err != nil {
		return "", err
	}
	if !held {
		return trigger.FireReasonOwnerLostAccess, nil
	}
	return "", nil
}

// fireTenantState decides whether candidate id may be a target as a tenant: "" when it
// exists, is active and lies in triggerTenant's subtree, tenant_unavailable when it is
// positively gone, not active or outside. A read error of the tenant tree is returned and
// refuses the whole fire; it is never a drop.
func (s *Server) fireTenantState(ctx context.Context, triggerTenant, id string) (string, error) {
	data, err := s.tenantManager.GetTenant(ctx, id)
	switch {
	case errors.Is(err, tenant.ErrTenantNotFound) || (err == nil && data == nil):
		return trigger.FireReasonTenantUnavailable, nil
	case err != nil:
		return "", err
	case data.Status != business.TenantStatusActive:
		return trigger.FireReasonTenantUnavailable, nil
	case id == triggerTenant:
		return "", nil
	}
	inside, err := s.tenantManager.IsTenantAncestor(ctx, triggerTenant, id)
	if err != nil || inside {
		return "", err
	}
	return trigger.FireReasonTenantUnavailable, nil
}

// scopeCandidates is the tenants a scope names: the trigger's tenant for own, the stored
// list for tenants and the active direct children of the trigger's tenant, read now, for
// clients, whose inactive children are returned as dropped (tenant_unavailable). Any
// other mode (a stored value this release does not know) is an error.
func (s *Server) scopeCandidates(ctx context.Context, t *trigger.Trigger) ([]string, []trigger.FireDroppedTenant, error) {
	switch t.EffectiveScopeMode() {
	case trigger.ScopeModeOwn:
		return []string{t.TenantID}, nil, nil
	case trigger.ScopeModeTenants:
		return append([]string(nil), t.Scope.Tenants...), nil, nil
	case trigger.ScopeModeClients:
		active, inactive, err := s.directChildren(ctx, t.TenantID)
		var dropped []trigger.FireDroppedTenant
		for _, id := range inactive {
			dropped = append(dropped, trigger.FireDroppedTenant{Tenant: id, Reason: trigger.FireReasonTenantUnavailable})
		}
		return active, dropped, err
	}
	return nil, nil, errUnknownScopeMode
}

// errUnknownScopeMode is a stored scope mode this release does not run.
var errUnknownScopeMode = errors.New("unknown trigger scope mode")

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
// tenant and under each target tenant that differs, each naming the fan-out id of a
// fan-out fire. A started fire is a success naming the owner, authority, version,
// targets, dropped tenants, failed targets and execution ids; a refused or failed one is
// DENIED with the reason, and stopped: true when it stopped the trigger. Each dropped
// tenant also gets its own DENIED trigger.fire, under the trigger's tenant only (never
// under a tenant the owner may no longer act in), naming the tenant and the reason. The
// audit user is the owner when known, with user type API (the run is started by a
// trigger, not a person); an ownerless trigger is audited as "system".
func (s *Server) AuditTriggerFire(ctx context.Context, trig *trigger.Trigger, rec trigger.FireRecord, stopped bool) error {
	if s.auditManager == nil {
		return errors.New("audit manager unavailable")
	}
	details, result, severity := fireAuditDetails(trig, rec, stopped)
	if err := s.recordTriggerFireEvent(ctx, trig, trig.TenantID, result, severity, details); err != nil {
		return err
	}
	for _, run := range rec.Runs {
		if run.Tenant == trig.TenantID {
			continue
		}
		if err := s.recordTriggerFireEvent(ctx, trig, run.Tenant, targetResult(run), business.AuditSeverityMedium, targetAuditDetails(trig, rec, run)); err != nil {
			return err
		}
	}
	return s.auditDroppedTenants(ctx, trig, rec)
}

// targetAuditDetails is the trigger.fire copy under one target tenant: the trigger, the
// workflow and version, the fan-out id and that tenant's own run and outcome, and
// nothing about any other tenant.
func targetAuditDetails(trig *trigger.Trigger, rec trigger.FireRecord, run trigger.FireRun) map[string]interface{} {
	d := map[string]interface{}{
		"trigger_id":       logging.SanitizeLogValue(trig.ID),
		"workflow_name":    logging.SanitizeLogValue(trig.WorkflowName),
		"workflow_version": logging.SanitizeLogValue(trig.WorkflowVersion),
		"outcome":          trigger.FireOutcomeStarted,
	}
	if rec.FanoutID != "" {
		d["fanout_id"] = logging.SanitizeLogValue(rec.FanoutID)
	}
	if run.ExecutionID != "" {
		d["execution_id"] = logging.SanitizeLogValue(run.ExecutionID)
	}
	if run.ErrorReason != "" {
		d["outcome"], d["reason"] = trigger.FireOutcomeFailed, logging.SanitizeLogValue(run.ErrorReason)
	}
	return d
}

// targetResult is the audit result of one target's run.
func targetResult(run trigger.FireRun) business.AuditResult {
	if run.ErrorReason != "" {
		return business.AuditResultFailure
	}
	return business.AuditResultSuccess
}

// fireAuditDetails is the details, result and severity of a fire's trigger.fire event.
func fireAuditDetails(trig *trigger.Trigger, rec trigger.FireRecord, stopped bool) (map[string]interface{}, business.AuditResult, business.AuditSeverity) {
	details := triggerAuditDetails(trig, rec.Reason)
	details["outcome"] = logging.SanitizeLogValue(rec.Outcome)
	details["targets"] = joinSanitized(rec.Targets)
	details["dropped"] = joinDropped(rec.Dropped)
	details["execution_ids"] = joinSanitized(rec.ExecutionIDs)
	details["failed_targets"] = joinSanitized(failedTargets(rec.Runs))
	if rec.FanoutID != "" {
		details["fanout_id"] = logging.SanitizeLogValue(rec.FanoutID)
	}
	if rec.Outcome == trigger.FireOutcomeStarted {
		return details, business.AuditResultSuccess, business.AuditSeverityMedium
	}
	if stopped {
		details["stopped"] = true
	}
	return details, business.AuditResultDenied, business.AuditSeverityHigh
}

// auditDroppedTenants writes one denied trigger.fire per dropped tenant, under the
// trigger's tenant only, naming the tenant and the reason.
func (s *Server) auditDroppedTenants(ctx context.Context, trig *trigger.Trigger, rec trigger.FireRecord) error {
	for _, d := range rec.Dropped {
		dropped := triggerAuditDetails(trig, d.Reason)
		dropped["tenant"] = logging.SanitizeLogValue(d.Tenant)
		if rec.FanoutID != "" {
			dropped["fanout_id"] = logging.SanitizeLogValue(rec.FanoutID)
		}
		if err := s.recordTriggerFireEvent(ctx, trig, trig.TenantID, business.AuditResultDenied, business.AuditSeverityHigh, dropped); err != nil {
			return err
		}
	}
	return nil
}

// recordTriggerFireEvent writes one trigger.fire event under tenantID.
func (s *Server) recordTriggerFireEvent(ctx context.Context, trig *trigger.Trigger, tenantID string, result business.AuditResult, severity business.AuditSeverity, details map[string]interface{}) error {
	user, userType := "system", business.AuditUserTypeSystem
	if trig.Owner != "" {
		user, userType = logging.SanitizeLogValue(trig.Owner), business.AuditUserTypeAPI
	}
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
	return s.auditManager.RecordEvent(ctx, b)
}

// failedTargets lists the tenants of runs whose start failed.
func failedTargets(runs []trigger.FireRun) []string {
	var out []string
	for _, r := range runs {
		if r.ErrorReason != "" {
			out = append(out, r.Tenant)
		}
	}
	return out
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
