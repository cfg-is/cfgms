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
// disabled owner stops the trigger); under owner authority the owner still holds
// workflow:execute in each target tenant, and under grant authority the bound grant, read
// fresh, is usable and its reach replaces the owner's workflow:execute (a tenant outside
// it is dropped, and with none left the fire is refused); for a set-up grant, the rule
// still allows each granted permission and the owner still holds it in each target (a
// tenant that fails is dropped, and with none left the fire is refused);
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
	grant, refusal := s.fireGrant(ctx, trig)
	if refusal != nil {
		return nil, refusal
	}
	plan := &trigger.FirePlan{OwnerTenant: trig.TenantID}
	plan.Targets, plan.Dropped, refusal = s.fireTargets(ctx, acct, grant, trig)
	if refusal != nil {
		return plan, refusal
	}
	if refusal := narrowTargets(ctx, plan); refusal != nil {
		return plan, refusal
	}
	if refusal := s.fireSetupAndVersion(ctx, acct, trig, grant, plan); refusal != nil {
		return plan, refusal
	}
	return plan, nil
}

// fireSetupAndVersion runs the set-up-grant check of the one fire-time point (after
// the owner check, before the version check; ADR-036 Amendment 3, no other place checks
// it), then the pinned-version check, and records both on plan.
func (s *Server) fireSetupAndVersion(ctx context.Context, acct *account, trig *trigger.Trigger, grant *AutomationGrant, plan *trigger.FirePlan) *trigger.FireRefusal {
	setupGrant, refusal := s.fireSetupGrant(ctx, acct, trig, plan)
	if refusal != nil {
		return refusal
	}
	plan.SetupGrant = setupGrant

	vw, refusal := s.firePinnedVersion(ctx, trig)
	if refusal != nil {
		return refusal
	}
	if refusal := s.setGrantStarter(ctx, plan, trig, grant, vw); refusal != nil {
		return refusal
	}
	plan.Version = vw
	return nil
}

// narrowTargets narrows plan to the event's mapped tenant when ctx carries one, and
// refuses a plan with no target left.
func narrowTargets(ctx context.Context, plan *trigger.FirePlan) *trigger.FireRefusal {
	if eventTenant, ok := trigger.EventTenant(ctx); ok {
		if refusal := narrowToEventTenant(plan, eventTenant); refusal != nil {
			return refusal
		}
	}
	if len(plan.Targets) == 0 {
		return fireRefused(noTargetReason(plan.Dropped))
	}
	return nil
}

// setGrantStarter requires vw approved for automation for every target of a
// grant-authority plan and sets the grant starter: each target runs as a restricted grant
// run bound to the grant. Owner authority (grant nil) is left unchanged.
func (s *Server) setGrantStarter(ctx context.Context, plan *trigger.FirePlan, trig *trigger.Trigger, grant *AutomationGrant, vw *workflow.VersionedWorkflow) *trigger.FireRefusal {
	if grant == nil {
		return nil
	}
	if refusal := s.fireApprovedForAutomation(ctx, trig, vw, plan.Targets); refusal != nil {
		return refusal
	}
	plan.Starter = &grantFireStarter{s: s, engine: s.workflowEngineOrNil(), grant: grant, trig: trig, version: vw, firedAt: time.Now()}
	return nil
}

// workflowEngineOrNil is the workflow engine of the wired workflow handler, or nil.
func (s *Server) workflowEngineOrNil() *workflow.Engine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.workflowHandler == nil {
		return nil
	}
	return s.workflowHandler.engine
}

// narrowToEventTenant narrows plan to the tenant trusted ingress mapped the event to. It
// must be one of the resolved targets (in scope, available, and in the owner's or the
// grant's reach); otherwise the fire is refused with event_tenant_outside_scope.
func narrowToEventTenant(plan *trigger.FirePlan, eventTenant string) *trigger.FireRefusal {
	for _, t := range plan.Targets {
		if t == eventTenant {
			plan.Targets, plan.Dropped = []string{eventTenant}, nil
			return nil
		}
	}
	plan.Targets, plan.Dropped = nil, nil
	return fireRefused(trigger.FireReasonEventTenantOutsideScope)
}

// fireGrant reads the bound grant fresh from the grant store for a grant-authority
// trigger (nil, nil for owner authority). No store or a read error refuses without a
// stop; a revoked or expired grant stops the trigger; a missing grant record refuses
// and stops only after it has been missing for missingStopAfter.
func (s *Server) fireGrant(ctx context.Context, trig *trigger.Trigger) (*AutomationGrant, *trigger.FireRefusal) {
	if trig.EffectiveAuthorityKind() != trigger.AuthorityGrant {
		return nil, nil
	}
	store := s.grantStoreOrNil()
	if store == nil || trig.Authority.GrantTenant == "" || trig.Authority.GrantID == "" {
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	grant, err := store.Get(ctx, trig.Authority.GrantTenant, trig.Authority.GrantID)
	if refusal := grantStateRefusal(trig, grant, err); refusal != nil {
		return nil, refusal
	}
	return grant, nil
}

// grantStateRefusal decides the grant read for trig: nil when it is the bound grant and
// usable, else the refusal (a missing record stops only after missingStopAfter).
func grantStateRefusal(trig *trigger.Trigger, grant *AutomationGrant, err error) *trigger.FireRefusal {
	switch {
	case errors.Is(err, ErrGrantNotFound):
		return &trigger.FireRefusal{Reason: trigger.FireReasonGrantUnavailable,
			Stop: missingLongEnough(trig.LastFire, trigger.FireReasonGrantUnavailable, time.Now())}
	case err != nil || grant == nil:
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	case grant.ID != trig.Authority.GrantID || grant.TenantID != trig.Authority.GrantTenant:
		// The record read is not the grant the trigger is bound to.
		return fireRefused(trigger.FireReasonGrantUnavailable)
	case grant.Revoked():
		return &trigger.FireRefusal{Reason: trigger.FireReasonGrantRevoked, Stop: true}
	case grant.ExpiredAt(time.Now()):
		return &trigger.FireRefusal{Reason: trigger.FireReasonGrantExpired, Stop: true}
	}
	return nil
}

// fireApprovedForAutomation requires vw approved for automation now, as the grant
// workflow route evaluates it, for each target run tenant with the trigger's tenant as
// the owner of the version.
func (s *Server) fireApprovedForAutomation(ctx context.Context, trig *trigger.Trigger, vw *workflow.VersionedWorkflow, targets []string) *trigger.FireRefusal {
	env, err := s.automationWorkflowEnv()
	if err != nil {
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	for _, target := range targets {
		d, err := env.evaluator.EvaluateWorkflow(ctx, target, vw, trig.TenantID)
		if err != nil {
			return fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
		if d.State != ContentDecisionApproved {
			return fireRefused(trigger.FireReasonVersionNotApproved)
		}
	}
	return nil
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
	case trig.EffectiveAuthorityKind() != trigger.AuthorityOwner && trig.EffectiveAuthorityKind() != trigger.AuthorityGrant:
		// An authority kind this release does not know is not run.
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
		return nil, &trigger.FireRefusal{Reason: trigger.FireReasonOwnerDeleted, Stop: missingLongEnough(trig.LastFire, trigger.FireReasonOwnerDeleted, time.Now())}
	}
	if acct.Disabled {
		return nil, &trigger.FireRefusal{Reason: trigger.FireReasonOwnerDisabled, Stop: true}
	}
	return acct, nil
}

// missingLongEnough reports whether last records a refusal with reason (an owner or a
// grant record missing) whose since lies at least ownerMissingStopAfter before now.
func missingLongEnough(last *trigger.FireRecord, reason string, now time.Time) bool {
	return last != nil && last.Outcome == trigger.FireOutcomeRefused && last.Reason == reason &&
		!last.Since.IsZero() && now.Sub(last.Since) >= ownerMissingStopAfter
}

// noTargetReason is the refusal of a fire that kept no target: the one reason every
// tenant was dropped for when it is owner_lost_access, setup_grant_permission_lost or
// setup_grant_not_allowed, else no_target.
func noTargetReason(dropped []trigger.FireDroppedTenant) string {
	if len(dropped) == 0 {
		return trigger.FireReasonOwnerLostAccess
	}
	reason := dropped[0].Reason
	switch reason {
	case trigger.FireReasonOwnerLostAccess, trigger.FireReasonSetupGrantPermissionLost, trigger.FireReasonSetupGrantNotAllowed:
	default:
		return trigger.FireReasonNoTarget
	}
	for _, d := range dropped[1:] {
		if d.Reason != reason {
			return trigger.FireReasonNoTarget
		}
	}
	return reason
}

// fireTargets resolves the trigger's scope into the tenants this fire runs in, read now,
// and the ones it drops: a tenant that no longer exists, is not active or is no longer in
// the trigger tenant's subtree (tenant_unavailable), one the owner may no longer run in
// (owner_lost_access), and under clients the candidates past the first
// workflow.MaxRunFanoutTargets by tenant ID (over_limit). A listing error, an unknown
// stored scope mode, a scope beyond the own tenant for a root owner or a root-tenant
// trigger, and a root tenant that cannot be resolved refuse the fire. The tenant set
// never comes from the event payload, the trigger's variables or workflow inputs.
func (s *Server) fireTargets(ctx context.Context, acct *account, grant *AutomationGrant, trig *trigger.Trigger) ([]string, []trigger.FireDroppedTenant, *trigger.FireRefusal) {
	unavailable := fireRefused(trigger.FireReasonAuthorizationUnavailable)
	candidates, dropped, refusal := s.scopeTargetCandidates(ctx, acct, trig)
	if refusal != nil {
		return nil, nil, refusal
	}
	var targets []string
	for _, c := range candidates {
		reason, err := s.fireTargetDecision(ctx, acct, grant, trig.TenantID, c)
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

// scopeTargetCandidates is the scope part of fireTargets: the tenants the trigger's
// scope names, read now, cut to the first workflow.MaxRunFanoutTargets, and the ones
// dropped before any per-tenant decision (an inactive client, over_limit). A scope that
// may not run or cannot be listed refuses (authorization_unavailable). The set-up grant
// rule after the fire (setupGrantScopeReason) resolves the scope through it as well.
func (s *Server) scopeTargetCandidates(ctx context.Context, acct *account, trig *trigger.Trigger) ([]string, []trigger.FireDroppedTenant, *trigger.FireRefusal) {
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
	return candidates, dropped, nil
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
func (s *Server) fireTargetDecision(ctx context.Context, acct *account, grant *AutomationGrant, triggerTenant, id string) (string, error) {
	if s.tenantManager == nil {
		return "", errors.New("tenant manager is not wired")
	}
	if reason, err := s.fireTenantState(ctx, triggerTenant, id); err != nil || reason != "" {
		return reason, err
	}
	if grant != nil {
		return s.grantReachDecision(ctx, grant, id)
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

// grantReachDecision decides a target under grant authority: the grant's reach (its
// tenant's subtree) takes the place of the owner's workflow:execute. A target outside it
// is dropped (outside_grant_reach); an ancestry read error is returned.
func (s *Server) grantReachDecision(ctx context.Context, grant *AutomationGrant, id string) (string, error) {
	if id == grant.TenantID {
		return "", nil
	}
	inside, err := s.tenantManager.IsTenantAncestor(ctx, grant.TenantID, id)
	if err != nil {
		return "", err
	}
	if !inside {
		return trigger.FireReasonOutsideGrantReach, nil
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
	return s.accountMayActIn(ctx, acct, triggerSetupPermission, tenantID)
}

// accountMayActIn is ownerMayRunIn for any permission: enabled, not a root agent, the
// permission in tenantID, and the root-tenant rule.
func (s *Server) accountMayActIn(ctx context.Context, acct *account, permission, tenantID string) (bool, error) {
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
	return s.accountHoldsPermissionIn(ctx, acct, permission, tenantID), nil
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
	if trig.Authority != nil && trig.Authority.GrantID != "" {
		d["grant_id"] = logging.SanitizeLogValue(trig.Authority.GrantID)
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
	switch {
	case trig.EffectiveAuthorityKind() == trigger.AuthorityGrant && trig.Authority.GrantID != "":
		// A grant-authority fire acts as the grant.
		user, userType = logging.SanitizeLogValue(trig.Authority.GrantID), business.AuditUserTypeAPI
	case trig.Owner != "":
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
