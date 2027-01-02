// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Set-up checks for workflow triggers (ADR-036 Amendment 3 points 1, 4, 6 and 8,
// Epic #6490). The trigger manager calls triggerSetupAuthorizer before it stores a
// created, changed or claimed trigger, and triggerSetupAuditor to record every set-up
// action. Only the set-up half lives here; the fire-time check is trigger_fire.go.

// triggerSetupPermission is the permission a person must hold in every tenant a
// trigger's scope names.
const triggerSetupPermission = "workflow:execute"

// errScopeUnavailable is the one answer for a scope tenant that is unknown, outside the
// trigger's tenant or outside the caller's reach: it never says which.
var errScopeUnavailable = trigger.ErrScopeUnavailable

// triggerSetupAuthorizer implements trigger.SetupAuthorizer over the server's
// accounts, tenant tree, automation grants and workflow store.
type triggerSetupAuthorizer struct {
	s *Server
	h *WorkflowHandler
	// now is the clock grant expiry is judged against.
	now func() time.Time
}

func newTriggerSetupAuthorizer(s *Server, h *WorkflowHandler) *triggerSetupAuthorizer {
	return &triggerSetupAuthorizer{s: s, h: h, now: time.Now}
}

func setupForbidden(reason, message string) error {
	return trigger.NewSetupError(trigger.ErrSetupForbidden, reason, message)
}

// AuthorizeTriggerSetup allows action on proposed only for a person who may hold its
// scope, authority and pinned version. stored is nil on create.
func (a *triggerSetupAuthorizer) AuthorizeTriggerSetup(ctx context.Context, action trigger.SetupAction, proposed, stored *trigger.Trigger) error {
	return a.authorizeSetup(ctx, action, proposed, stored)
}

// authorizeSetup is the full set-up check: the person, the owner rule of an update, the
// scope, the authority and the pinned version.
func (a *triggerSetupAuthorizer) authorizeSetup(ctx context.Context, action trigger.SetupAction, proposed, stored *trigger.Trigger) error {
	p, acct, err := a.person(ctx)
	if err != nil {
		return err
	}
	if err := checkSetupOwnerRule(ctx, action, stored); err != nil {
		return err
	}
	if err := a.checkScope(ctx, p, acct, proposed); err != nil {
		return err
	}
	if err := a.checkAuthority(ctx, p, acct, proposed); err != nil {
		return err
	}
	if err := a.checkVersion(ctx, proposed); err != nil {
		return err
	}
	return a.checkOwner(ctx, acct, proposed)
}

// checkSetupOwnerRule requires, for an update, that the caller is the stored trigger's owner.
func checkSetupOwnerRule(ctx context.Context, action trigger.SetupAction, stored *trigger.Trigger) error {
	if action != trigger.SetupActionUpdate {
		return nil
	}
	caller, _ := ctx.Value(ctxkeys.UserIDKey).(string)
	if stored == nil || stored.Owner == "" || caller == "" || stored.Owner != caller {
		return trigger.NewSetupError(trigger.ErrNotTriggerOwner, "not_owner",
			"only the trigger's owner can change it; claim the trigger first")
	}
	return nil
}

// checkOwner refuses an owner the fire-time check would refuse at once: the owner
// account must pass ownerMayRunIn (enabled, not a root agent, workflow:execute in the
// trigger's tenant, the root-tenant rule) for the trigger's tenant.
func (a *triggerSetupAuthorizer) checkOwner(ctx context.Context, acct *account, t *trigger.Trigger) error {
	ok, err := a.s.ownerMayRunIn(ctx, acct, t.TenantID)
	if err != nil || !ok {
		return setupForbidden("permission_missing", "the trigger's owner must hold workflow:execute in the trigger's tenant")
	}
	return nil
}

// person returns the acting principal and its live account when the caller is a
// person's session: a web session, a cfg CLI session or an admin certificate bound to
// an account, whose account is enabled. Every other principal is refused.
func (a *triggerSetupAuthorizer) person(ctx context.Context) (*Principal, *account, error) {
	notPerson := setupForbidden("not_a_person", "only a person's session can set up a trigger")
	p, _ := ctx.Value(principalContextKey).(*Principal)
	if p == nil || !p.AccountBound {
		return nil, nil, notPerson
	}
	switch p.Channel {
	case AuthChannelWebCookie, AuthChannelCfgBearer, AuthChannelMTLS:
	default:
		return nil, nil, notPerson
	}
	// The same fresh durable read the fire-time check uses, never this node's cache, so
	// set-up and fire cannot disagree about the account.
	acct, err := a.s.loadAccountByIDFresh(ctx, p.ID)
	if err != nil || acct == nil || acct.Disabled {
		return nil, nil, notPerson
	}
	return p, acct, nil
}

// errScopeRootUnsupported refuses a scope beyond the trigger's own tenant for a
// root-scope owner, an owner whose account lives in the root tenant, or a trigger in the
// root tenant: a run set never spans MSPs (as the manual fan-out's FANOUT_UNAVAILABLE).
var errScopeRootUnsupported = trigger.NewSetupError(trigger.ErrSetupInvalid, "scope_root_unsupported",
	"a trigger of the root tenant, or owned by a root account, runs in its own tenant only")

// checkScope applies the scope rules. The caller holds workflow:execute; the trigger's
// own tenant and every tenant the scope names (for clients: every current active direct
// child of the trigger's tenant) exists, lies in the trigger tenant's subtree and passes
// ownerMayRunIn for the caller's account. Any tenant that fails refuses the whole set-up
// with the one errScopeUnavailable, which never says which tenant or why. A scope beyond
// the own tenant is refused for root owners and root-tenant triggers.
func (a *triggerSetupAuthorizer) checkScope(ctx context.Context, p *Principal, acct *account, t *trigger.Trigger) error {
	if !a.s.hasPermission(p, triggerSetupPermission) {
		return setupForbidden("permission_missing", "workflow:execute is required in every tenant a trigger names")
	}
	if a.s.tenantManager == nil {
		return setupForbidden("tenants_unavailable", "tenant data is not available")
	}
	if err := a.checkTriggerTenantReach(ctx, acct, t.TenantID); err != nil {
		return err
	}
	if t.EffectiveScopeMode() == trigger.ScopeModeOwn {
		return nil
	}
	return a.checkWideScope(ctx, acct, t)
}

// checkWideScope checks a scope beyond the trigger's own tenant: not for root owners or a
// root-tenant trigger, and every tenant it names passes checkScopeTenant.
func (a *triggerSetupAuthorizer) checkWideScope(ctx context.Context, acct *account, t *trigger.Trigger) error {
	root := a.s.rootTenantID(ctx)
	if root == "" {
		return setupForbidden("tenants_unavailable", "tenant data is not available")
	}
	if acct.RootScope || acct.TenantID == root || t.TenantID == root {
		return errScopeRootUnsupported
	}
	candidates, _, err := a.s.scopeCandidates(ctx, t)
	if err != nil {
		return setupForbidden("tenants_unavailable", "tenant data is not available")
	}
	for _, id := range candidates {
		if err := a.checkScopeTenant(ctx, acct, t.TenantID, id); err != nil {
			return err
		}
	}
	return nil
}

// checkTriggerTenantReach checks that the trigger's own tenant exists and is inside the
// caller's reach: its account tenant's subtree, or for a root-scope account or an account
// of the root tenant, the root tenant itself or a tenant under an active ADR-025
// crossing. The owner's permission there is checkOwner's (permission_missing).
func (a *triggerSetupAuthorizer) checkTriggerTenantReach(ctx context.Context, acct *account, id string) error {
	if _, err := a.s.tenantManager.GetTenant(ctx, id); err != nil {
		return errScopeUnavailable
	}
	root := a.s.rootTenantID(ctx)
	if acct.RootScope || (root != "" && acct.TenantID == root && id != root) {
		if a.s.authorizeRootScopedTenantAccess(ctx, acct.ID, id) != tenantAuthAllowed {
			return errScopeUnavailable
		}
		return nil
	}
	if !a.s.tenantSubtreeContains(ctx, acct.TenantID, id) {
		return errScopeUnavailable
	}
	return nil
}

// checkScopeTenant checks one tenant a scope names against the trigger's tenant and the
// caller's account. Every failure is the same errScopeUnavailable.
func (a *triggerSetupAuthorizer) checkScopeTenant(ctx context.Context, acct *account, triggerTenant, id string) error {
	// The stored tenant's id must equal the given string exactly: no case, space, path or
	// realm variant of an id is accepted.
	if data, err := a.s.tenantManager.GetTenant(ctx, id); err != nil || data == nil || data.ID != id {
		return errScopeUnavailable
	}
	if !a.s.tenantSubtreeContains(ctx, triggerTenant, id) {
		return errScopeUnavailable
	}
	if ok, err := a.s.ownerMayRunIn(ctx, acct, id); err != nil || !ok {
		return errScopeUnavailable
	}
	return nil
}

// errGrantUnavailable is the one answer for a grant that is unknown, outside the
// caller's reach, revoked or expired, or that the caller may not bind: it never says
// which, so it does not reveal whether a grant id exists.
var errGrantUnavailable = trigger.NewSetupError(trigger.ErrGrantUnavailable, "grant_unavailable",
	"the automation grant is not available for this trigger")

// grantBindPermission is the permission that creates automation grants: binding a trigger
// to a grant hands the grant's authority to a schedule, so it needs the same right.
const grantBindPermission = "automation-grant:create"

// checkAuthority applies the grant rules: the grant exists in the trigger's tenant or one
// of its ancestors, is neither revoked nor expired, every tenant of the scope lies in the
// grant tenant's subtree, and the caller holds automation-grant:create with a reach
// covering the grant's tenant. On success it records the grant's tenant on t
// (Authority.GrantTenant). Every refusal is the one errGrantUnavailable.
func (a *triggerSetupAuthorizer) checkAuthority(ctx context.Context, p *Principal, acct *account, t *trigger.Trigger) error {
	if t.EffectiveAuthorityKind() != trigger.AuthorityGrant {
		return nil
	}
	grant := a.findGrant(ctx, t)
	if grant == nil || grant.Revoked() || grant.ExpiredAt(a.now()) || !a.s.hasPermission(p, grantBindPermission) {
		return errGrantUnavailable
	}
	if ok, err := a.s.accountMayActIn(ctx, acct, grantBindPermission, grant.TenantID); err != nil || !ok {
		return errGrantUnavailable
	}
	if !a.scopeInsideGrant(ctx, t, grant) {
		return errGrantUnavailable
	}
	auth := *t.Authority
	auth.GrantTenant = grant.TenantID
	t.Authority = &auth
	return nil
}

// scopeInsideGrant reports whether every tenant of t's scope lies in the grant tenant's
// subtree.
func (a *triggerSetupAuthorizer) scopeInsideGrant(ctx context.Context, t *trigger.Trigger, grant *AutomationGrant) bool {
	candidates, _, err := a.s.scopeCandidates(ctx, t)
	if err != nil {
		return false
	}
	for _, id := range candidates {
		if !a.s.tenantSubtreeContains(ctx, grant.TenantID, id) {
			return false
		}
	}
	return true
}

// findGrant returns the grant t names when it belongs to the trigger's tenant or one of
// its ancestors, or nil.
func (a *triggerSetupAuthorizer) findGrant(ctx context.Context, t *trigger.Trigger) *AutomationGrant {
	store := a.s.grantStoreOrNil()
	if store == nil || a.s.tenantManager == nil {
		return nil
	}
	path, err := a.s.tenantManager.GetTenantPath(ctx, t.TenantID)
	if err != nil {
		return nil
	}
	for _, tenantID := range path {
		g, err := store.Get(ctx, tenantID, t.Authority.GrantID)
		if err == nil && g != nil && g.TenantID == tenantID {
			return g
		}
	}
	return nil
}

// errSetupCallsOtherWorkflows refuses a set-up that pins a version calling other
// workflows its Publication does not bind (callsUnbound): a run calls each workflow at
// the version its publication binds, and without bindings a called workflow would run
// at the latest version of its name.
var errSetupCallsOtherWorkflows = trigger.NewSetupError(trigger.ErrSetupInvalid, trigger.FireReasonCallsOtherWorkflows,
	"the pinned workflow version calls other workflows its publication does not bind; publish it again to bind the workflows it calls")

// errSetupCalledVersionNotVerified refuses a set-up that pins a version a workflow it
// calls no longer holds for: the bound version is gone, changed or no longer verifies.
var errSetupCalledVersionNotVerified = setupForbidden(trigger.FireReasonVersionNotVerified,
	"a workflow the pinned version calls is no longer published at the version its publication binds; publish it again")

// errSetupCalledVersionsUnavailable refuses a set-up whose pinned version's bound
// workflows could not be read: the check could not be made (503,
// authorization_unavailable), as the other start routes answer it.
var errSetupCalledVersionsUnavailable = trigger.NewSetupError(trigger.ErrSetupCheckUnavailable, trigger.FireReasonAuthorizationUnavailable,
	"the workflows the pinned version calls could not be read; try again shortly")

// errSetupPinnedVersionUnavailable is errSetupCalledVersionsUnavailable for the pinned
// version itself (errPinnedVersionUnreadable).
var errSetupPinnedVersionUnavailable = trigger.NewSetupError(trigger.ErrSetupCheckUnavailable, trigger.FireReasonAuthorizationUnavailable,
	"the pinned workflow version could not be read; try again shortly")

// withPublication is a copy of the set-up refusal err that carries state (why the pinned
// version does not verify and which called workflows to publish first) and says it after
// its own message. The trigger's set-up acts in the tenant that holds the pinned version,
// so the state names the called workflows. A state that is nil or verifies, or an err
// that is not a *trigger.SetupError, leaves err as it is.
func withPublication(err error, state *workflow.PublicationState) error {
	var se *trigger.SetupError
	if state == nil || state.Verifies || !errors.As(err, &se) {
		return err
	}
	c := *se
	c.Message, c.Publication = se.Message+". "+state.Message, state
	return &c
}

// checkVersion requires a pinned version of the trigger's workflow, stored in the
// trigger's tenant, whose publication verifies now, that binds every workflow it calls
// (loadPinnedVersion), each bound version holding at every depth (boundCallsRefusal, the
// fire-time check), and whose run inputs the trigger's variables hold
// (checkTriggerRunInputs); for a grant authority it must also be approved for
// automation (the versions it calls need only verify).
func (a *triggerSetupAuthorizer) checkVersion(ctx context.Context, t *trigger.Trigger) error {
	vw, owner, err := a.loadPinnedVersion(ctx, t)
	if err != nil {
		return err
	}
	if refusal := a.s.boundCallsRefusal(ctx, vw, owner); refusal != nil {
		if refusal.Reason == trigger.FireReasonVersionNotVerified {
			return withPublication(errSetupCalledVersionNotVerified, refusal.Publication)
		}
		return errSetupCalledVersionsUnavailable
	}
	if err := checkTriggerRunInputs(t, vw); err != nil {
		return err
	}
	if t.EffectiveAuthorityKind() != trigger.AuthorityGrant {
		return nil
	}
	return a.checkApprovedForAutomation(ctx, t, vw, owner)
}

// checkTriggerRunInputs refuses a trigger of a version whose script steps read run inputs
// (a script's one-step workflow) when its stored variables are not run inputs the engine
// admits at start: the required targets missing, a param_<name> the script version does
// not declare, or a value that is not a literal. Only the stored variables set these
// inputs at a fire (the event data never does), so a trigger the engine would refuse at
// every fire is refused at set-up. A version whose script steps read no run inputs is not
// checked here.
func checkTriggerRunInputs(t *trigger.Trigger, vw *workflow.VersionedWorkflow) error {
	if workflow.RunInputSnapshot(vw.Workflow, nil) == nil {
		return nil
	}
	resolved, err := vw.ResolveInputs(t.Variables)
	if err == nil {
		err = workflow.CheckRunInputs(vw.Workflow, resolved)
	}
	if err == nil {
		err = checkTriggerTargets(vw.Workflow, resolved)
	}
	if err != nil {
		return trigger.NewSetupError(trigger.ErrSetupInvalid, "inputs_invalid", err.Error())
	}
	return nil
}

// checkTriggerTargets parses each stored device selector a script step reads with the
// parser the step uses (selector.Parse) and refuses one that does not parse or names a
// tenant: a step selects devices inside its run tenant only, and refuses both at run.
func checkTriggerTargets(w workflow.Workflow, values map[string]interface{}) error {
	var bad []workflow.InputFieldError
	for _, name := range workflow.RunTargetInputs(w) {
		expr, _ := values[name].(string)
		_, tenantPath, err := selector.Parse(expr)
		switch {
		case err != nil:
			bad = append(bad, workflow.InputFieldError{Field: name, Message: "is not a device selector"})
		case tenantPath != "":
			bad = append(bad, workflow.InputFieldError{Field: name, Message: "names a tenant; it selects devices inside each run tenant only"})
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return &workflow.InputsError{Fields: bad}
}

// loadPinnedVersion loads the exact pinned version from the trigger's tenant store,
// verifies its publication and pins its content hash on t (WorkflowHash), through the
// same loadPublishedVersion the fire-time check uses. It returns the version and the
// tenant that owns it (for a script-run workflow, the tenant whose library holds the
// script).
func (a *triggerSetupAuthorizer) loadPinnedVersion(ctx context.Context, t *trigger.Trigger) (*workflow.VersionedWorkflow, string, error) {
	if t.WorkflowVersion == "" {
		return nil, "", trigger.NewSetupError(trigger.ErrSetupInvalid, "not_pinned", "a pinned workflow_version is required")
	}
	if _, err := workflow.ParseSemanticVersion(t.WorkflowVersion); err != nil {
		return nil, "", trigger.NewSetupError(trigger.ErrSetupInvalid, "version_invalid", "workflow_version must be an exact semantic version")
	}
	if a.h == nil || a.h.configStore == nil {
		return nil, "", errors.New("workflow store not available")
	}
	vw, hash, owner, err := a.s.loadPublishedVersion(ctx, a.h.configStore, t.TenantID, t.WorkflowName, t.WorkflowVersion)
	switch {
	case errors.Is(err, errPinnedVersionCallsUnbound):
		return nil, "", withPublication(errSetupCallsOtherWorkflows, a.s.pinnedPublicationState(ctx, t, a.s.publicationLookup()))
	case errors.Is(err, errPinnedVersionNotVerified):
		return nil, "", setupForbidden("version_not_published", "the pinned workflow version is not published")
	case errors.Is(err, errPinnedVersionUnreadable):
		a.s.logger.Error("Trigger set-up: the pinned workflow version could not be checked",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, "", errSetupPinnedVersionUnavailable
	case err != nil:
		return nil, "", trigger.NewSetupError(trigger.ErrSetupInvalid, "version_not_found", "the pinned workflow version was not found")
	}
	t.WorkflowHash = hash
	return vw, owner, nil
}

// checkApprovedForAutomation requires vw to be approved for automation the way an
// automation grant's workflow run requires (ContentApprovalEvaluator.EvaluateWorkflow),
// evaluated against owner, the tenant that owns the version.
func (a *triggerSetupAuthorizer) checkApprovedForAutomation(ctx context.Context, t *trigger.Trigger, vw *workflow.VersionedWorkflow, owner string) error {
	notApproved := trigger.NewSetupError(trigger.ErrSetupInvalid, "version_not_approved", "the pinned workflow version is not approved for automation")
	env, err := a.s.automationWorkflowEnv()
	if err != nil {
		return notApproved
	}
	d, err := env.evaluator.EvaluateWorkflow(ctx, t.TenantID, vw, owner)
	if err != nil {
		return notApproved
	}
	if d.State != ContentDecisionApproved {
		// Only a safe, actionable reason reaches the caller (workflow.CallerApprovalReason):
		// the header line to add, or that no approval exists for this exact content.
		reason := workflow.CallerApprovalReason(d.Reason)
		if reason == workflow.ApprovalReasonNotApproved {
			return notApproved
		}
		return trigger.NewSetupError(trigger.ErrSetupInvalid, "version_not_approved", "the pinned workflow version is not approved for automation: "+reason)
	}
	return nil
}

// triggerSetupAuditor implements trigger.SetupAuditor with the server's audit manager.
type triggerSetupAuditor struct{ s *Server }

// RecordTriggerSetup files the event under the trigger's tenant and, for a success or a
// settled event, one copy under each other tenant the action affects (affectedTenants). A
// refused action is filed only under the trigger's tenant: its scope may name tenants the
// caller had no right to. When the affected tenants cannot be read, an action that can
// still be refused is not recorded and the error refuses it; a settled one is recorded
// under the trigger's tenant and the affected tenants that were read.
func (a *triggerSetupAuditor) RecordTriggerSetup(ctx context.Context, ev trigger.SetupAuditEvent) error {
	if a.s.auditManager == nil {
		return errors.New("audit manager unavailable")
	}
	var copies []setupAuditCopy
	var readErr error
	if ev.Settled || ev.Result == trigger.SetupAuditSuccess {
		copies, readErr = a.affectedTenants(ctx, ev)
	}
	if readErr != nil && !ev.Settled {
		return readErr
	}
	if err := a.record(ctx, ev, ev.Trigger.TenantID, triggerAuditDetails(ev.Trigger, ev.Reason)); err != nil {
		return err
	}
	for _, c := range copies {
		if err := a.record(ctx, ev, c.tenantID, copyDetails(ev, c.inScope)); err != nil {
			return err
		}
	}
	return readErr
}

// copyDetails is what ev's copy under an affected tenant says. It never names another
// tenant of the scope. The copy of a failure also holds the reason, and no in_scope when the
// change was not made (ev.NotMade). The reasons are explained in docs/api/rest-api.md.
func copyDetails(ev trigger.SetupAuditEvent, inScope bool) map[string]interface{} {
	d := map[string]interface{}{
		"trigger_id": logging.SanitizeLogValue(ev.Trigger.ID),
		"owner":      logging.SanitizeLogValue(ev.Trigger.Owner),
	}
	if ev.Result == trigger.SetupAuditFailure {
		d["reason"] = logging.SanitizeLogValue(ev.Reason)
	}
	if !ev.NotMade {
		d["in_scope"] = inScope
	}
	return d
}

// record files ev with details under tenantID.
func (a *triggerSetupAuditor) record(ctx context.Context, ev trigger.SetupAuditEvent, tenantID string, details map[string]interface{}) error {
	t := ev.Trigger
	actor, _ := ctx.Value(ctxkeys.UserIDKey).(string)
	return a.s.auditManager.RecordEvent(ctx, audit.NewEventBuilder().
		Tenant(logging.SanitizeLogValue(tenantID)).
		Type(business.AuditEventConfiguration).
		Action(ev.Action).
		User(logging.SanitizeLogValue(actor), business.AuditUserTypeHuman).
		Resource("trigger", logging.SanitizeLogValue(t.ID), logging.SanitizeLogValue(t.Name)).
		Result(setupAuditResult(ev.Result)).
		Severity(business.AuditSeverityHigh).
		Details(details).
		Detail("trigger_tenant", logging.SanitizeLogValue(t.TenantID)))
}

// setupAuditCopy is a tenant a set-up change affects, other than the trigger's own.
type setupAuditCopy struct {
	tenantID string
	// inScope is false for a tenant the change took out of the trigger's scope.
	inScope bool
}

// affectedTenants is the tenants other than the trigger's own that ev's change affects:
// those the trigger's scope covers, and those only the scope it replaced covered. With an
// error it returns the ones that could be read.
func (a *triggerSetupAuditor) affectedTenants(ctx context.Context, ev trigger.SetupAuditEvent) ([]setupAuditCopy, error) {
	ctx, cancel := auditReadContext(ctx)
	defer cancel()
	covered, err := a.s.coveredTenants(ctx, ev.Trigger)
	copies := make([]setupAuditCopy, 0, len(covered))
	for _, id := range covered {
		copies = append(copies, setupAuditCopy{tenantID: id, inScope: true})
	}
	bothClients := ev.Previous != nil && ev.Previous.EffectiveScopeMode() == trigger.ScopeModeClients &&
		ev.Trigger.EffectiveScopeMode() == trigger.ScopeModeClients
	if ev.Previous == nil || bothClients {
		return copies, err
	}
	before, beforeErr := a.s.coveredTenants(ctx, ev.Previous)
	for _, id := range before {
		if !slices.Contains(covered, id) {
			copies = append(copies, setupAuditCopy{tenantID: id})
		}
	}
	return copies, errors.Join(err, beforeErr)
}

// auditReadTimeout bounds auditReadContext.
const auditReadTimeout = 10 * time.Second

// auditReadContext is the context the tenants an audited action affects are read with. It
// holds nothing of the caller: a run that acts through the relay is locked to its own
// tenant (ctxkeys.WithExactTenantLock) and would find none of the others. It ends after
// auditReadTimeout, or after half the time ctx has left, so a slow read leaves time to
// write the records.
func auditReadContext(ctx context.Context) (context.Context, context.CancelFunc) {
	limit := auditReadTimeout
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)/2)
	}
	return context.WithTimeout(context.Background(), limit)
}

// coveredTenants is the tenants t's scope covers now, without t's own tenant: the direct
// children for clients, the listed ones for tenants. A suspended tenant is covered, since
// the trigger runs there once it is active again. A listed tenant that is gone or has left
// the subtree of t's tenant is not, as at a fire. A scope mode this release does not know
// covers none, and a trigger of the root tenant covers only its own tenant. With an error
// it returns the ones that could be read.
func (s *Server) coveredTenants(ctx context.Context, t *trigger.Trigger) ([]string, error) {
	if t.EffectiveScopeMode() == trigger.ScopeModeOwn || t.TenantID == s.rootTenantID(ctx) {
		return nil, nil
	}
	if t.EffectiveScopeMode() == trigger.ScopeModeClients {
		active, inactive, err := s.directChildren(ctx, t.TenantID)
		return append(active, inactive...), err
	}
	return s.othersInSubtree(ctx, t.TenantID, t.ScopeTenants())
}

// othersInSubtree is the tenants of ids that lie below tenantID now, without tenantID
// itself. With an error it returns the ones that could be read.
func (s *Server) othersInSubtree(ctx context.Context, tenantID string, ids []string) ([]string, error) {
	var inSubtree []string
	var errs error
	for _, id := range ids {
		if id == tenantID {
			continue
		}
		inside, err := s.tenantSubtreeContainsErr(ctx, tenantID, id)
		if err != nil && !errors.Is(err, tenant.ErrTenantNotFound) {
			errs = errors.Join(errs, err)
		}
		if inside {
			inSubtree = append(inSubtree, id)
		}
	}
	return inSubtree, errs
}

// setupAuditResult is the audit result of a set-up event's result: success, failure (an
// action that could not be completed, as a revocation that could not be written), else denied.
func setupAuditResult(result string) business.AuditResult {
	switch result {
	case trigger.SetupAuditSuccess:
		return business.AuditResultSuccess
	case trigger.SetupAuditFailure:
		return business.AuditResultFailure
	}
	return business.AuditResultDenied
}

// triggerAuditDetails names the owner or grant, the scope, the pinned version and the
// refusal reason of t. Every value is sanitized.
func triggerAuditDetails(t *trigger.Trigger, reason string) map[string]interface{} {
	sanitized := make([]string, 0, len(t.ScopeTenants()))
	for _, id := range t.ScopeTenants() {
		sanitized = append(sanitized, logging.SanitizeLogValue(id))
	}
	d := map[string]interface{}{
		"trigger_id": logging.SanitizeLogValue(t.ID),
		"owner":      logging.SanitizeLogValue(t.Owner),
		// Not "authority": the audit manager redacts values whose key looks like a
		// credential name, and the record must show owner versus grant.
		"runs_as":          logging.SanitizeLogValue(string(t.EffectiveAuthorityKind())),
		"scope_mode":       logging.SanitizeLogValue(string(t.EffectiveScopeMode())),
		"scope_tenants":    strings.Join(sanitized, ","),
		"workflow_name":    logging.SanitizeLogValue(t.WorkflowName),
		"workflow_version": logging.SanitizeLogValue(t.WorkflowVersion),
	}
	if t.Authority != nil && t.Authority.GrantID != "" {
		d["grant_id"] = logging.SanitizeLogValue(t.Authority.GrantID)
	}
	if reason != "" {
		d["reason"] = logging.SanitizeLogValue(reason)
	}
	return d
}

// triggerSetupInstaller is the part of the trigger manager the server installs the
// set-up seams on.
type triggerSetupInstaller interface {
	SetSetupAuthorizer(trigger.SetupAuthorizer)
	SetSetupAuditor(trigger.SetupAuditor)
}

// installTriggerSetup wires the trigger answers' pinned publication state and who sees
// called workflow names in them on h's trigger API, and installs the set-up authorizer and auditor on h's trigger
// manager, if it accepts them.
func (s *Server) installTriggerSetup(h *WorkflowHandler) {
	if h == nil || h.triggerManager == nil {
		return
	}
	if h.triggerAPI != nil {
		// Each enabled trigger in the list and get says when its pinned version is missing,
		// and else shows that version's publication state, other than for a script's one-step
		// workflow or a pinned version that cannot be read. Called workflows are named only to
		// a caller that may read them.
		h.triggerAPI.SetPinnedVersion(s.pinnedVersionFor)
		h.triggerAPI.SetNamesWorkflows(s.triggerNamesWorkflows)
	}
	if inst, ok := h.triggerManager.(triggerSetupInstaller); ok {
		inst.SetSetupAuthorizer(newTriggerSetupAuthorizer(s, h))
		inst.SetSetupAuditor(&triggerSetupAuditor{s: s})
	}
}
