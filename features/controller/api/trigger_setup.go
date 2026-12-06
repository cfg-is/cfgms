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
var errScopeUnavailable = trigger.NewSetupError(trigger.ErrScopeTenantUnavailable, "scope_tenant_unavailable",
	"a tenant in the scope is not available")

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
	if err := supportedSetup(proposed); err != nil {
		return err
	}
	return a.authorizeSetup(ctx, action, proposed, stored)
}

// supportedSetup refuses what the fire path does not run yet: a scope other than the
// trigger's own tenant, and a grant authority.
func supportedSetup(t *trigger.Trigger) error {
	// The next slice of Epic #6490 lifts this guard together with the fire path: until
	// the fire-time check targets more than the trigger's own tenant, no other scope
	// may be set up.
	if t.EffectiveScopeMode() != trigger.ScopeModeOwn {
		return trigger.NewSetupError(trigger.ErrSetupInvalid, "scope_unsupported",
			"only scope mode own is supported")
	}
	// The next slice of Epic #6490 lifts this guard together with the fire path: until
	// the fire-time check runs under an automation grant, a trigger runs on its owner's
	// authority only.
	if t.EffectiveAuthorityKind() != trigger.AuthorityOwner {
		return trigger.NewSetupError(trigger.ErrSetupInvalid, "authority_unsupported",
			"only authority kind owner is supported")
	}
	return nil
}

// authorizeSetup is the full set-up check: the person, the owner rule of an update, the
// scope, the authority and the pinned version.
func (a *triggerSetupAuthorizer) authorizeSetup(ctx context.Context, action trigger.SetupAction, proposed, stored *trigger.Trigger) error {
	p, acct, err := a.person(ctx)
	if err != nil {
		return err
	}
	if action == trigger.SetupActionUpdate {
		caller, _ := ctx.Value(ctxkeys.UserIDKey).(string)
		if stored == nil || stored.Owner == "" || caller == "" || stored.Owner != caller {
			return trigger.NewSetupError(trigger.ErrNotTriggerOwner, "not_owner",
				"only the trigger's owner can change it; claim the trigger first")
		}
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

// checkScope applies the scope rules: every named tenant is the trigger's tenant or a
// descendant, exists, and is inside the caller's reach, and the caller holds
// workflow:execute. A scope never spans MSPs.
func (a *triggerSetupAuthorizer) checkScope(ctx context.Context, p *Principal, acct *account, t *trigger.Trigger) error {
	if !a.s.hasPermission(p, triggerSetupPermission) {
		return setupForbidden("permission_missing", "workflow:execute is required in every tenant a trigger names")
	}
	if a.s.tenantManager == nil {
		return setupForbidden("tenants_unavailable", "tenant data is not available")
	}
	mode := t.EffectiveScopeMode()
	if acct.RootScope && mode == trigger.ScopeModeDescendants {
		return setupForbidden("scope_root_descendants", "a root-scope account cannot use scope mode descendants; a scope never spans MSPs")
	}
	root := a.s.rootTenantID(ctx)
	// The trigger's own tenant must be inside the caller's reach too, whatever the
	// scope names (its runs act there for own and descendants scopes).
	if err := a.checkScopeTenant(ctx, p, acct, t.TenantID, t.TenantID, root); err != nil {
		return err
	}
	return a.checkScopeList(ctx, p, acct, t, root)
}

// checkScopeList checks every tenant the scope names and that together they sit under
// at most one MSP; a root-scope account may not name an MSP tenant itself.
func (a *triggerSetupAuthorizer) checkScopeList(ctx context.Context, p *Principal, acct *account, t *trigger.Trigger, root string) error {
	explicit := t.EffectiveScopeMode() == trigger.ScopeModeTenants
	msps := map[string]struct{}{}
	for _, id := range t.ScopeTenants() {
		if err := a.checkScopeTenant(ctx, p, acct, t.TenantID, id, root); err != nil {
			return err
		}
		msp, isMSP := a.mspOf(ctx, root, id)
		if acct.RootScope && isMSP && explicit {
			return setupForbidden("scope_names_msp", "a scope cannot name an MSP tenant; a scope never spans MSPs")
		}
		if msp != "" {
			msps[msp] = struct{}{}
		}
	}
	if len(msps) > 1 {
		return setupForbidden("scope_spans_msps", "a scope never spans MSPs")
	}
	return nil
}

// checkScopeTenant checks one scope tenant id against the trigger's tenant and the
// caller's reach. Every failure is the same errScopeUnavailable.
func (a *triggerSetupAuthorizer) checkScopeTenant(ctx context.Context, p *Principal, acct *account, triggerTenant, id, root string) error {
	if _, err := a.s.tenantManager.GetTenant(ctx, id); err != nil {
		return errScopeUnavailable
	}
	if !a.s.tenantSubtreeContains(ctx, triggerTenant, id) {
		return errScopeUnavailable
	}
	if acct.RootScope {
		if a.s.authorizeRootScopedTenantAccess(ctx, p.ID, id) != tenantAuthAllowed {
			return errScopeUnavailable
		}
		return nil
	}
	if !a.s.tenantSubtreeContains(ctx, acct.TenantID, id) {
		return errScopeUnavailable
	}
	// An account of the root tenant that is not root-scope names a tenant other than
	// the root tenant only through an active ADR-025 crossing.
	if root != "" && acct.TenantID == root && id != root &&
		a.s.authorizeRootScopedTenantAccess(ctx, p.ID, id) != tenantAuthAllowed {
		return errScopeUnavailable
	}
	return nil
}

// mspOf returns the MSP tenant (a direct child of root) id lies under, and whether id
// is itself that MSP tenant. It returns "" for the root tenant and outside a rooted tree.
func (a *triggerSetupAuthorizer) mspOf(ctx context.Context, root, id string) (string, bool) {
	if root == "" || id == root {
		return "", false
	}
	path, err := a.s.tenantManager.GetTenantPath(ctx, id)
	if err != nil || len(path) < 2 || path[0] != root {
		return "", false
	}
	return path[1], path[1] == id
}

// checkAuthority applies the grant rules: the named grant exists in the trigger's
// tenant or one of its ancestors that is inside the caller's reach, and is neither
// revoked nor expired. That is both "the grant is in the caller's subtree" and "the
// trigger's tenant is within the grant's reach".
func (a *triggerSetupAuthorizer) checkAuthority(ctx context.Context, p *Principal, acct *account, t *trigger.Trigger) error {
	if t.EffectiveAuthorityKind() != trigger.AuthorityGrant {
		return nil
	}
	refused := setupForbidden("grant_unavailable", "the automation grant is not available for this trigger")
	store := a.s.grantStoreOrNil()
	if store == nil {
		return refused
	}
	path, err := a.s.tenantManager.GetTenantPath(ctx, t.TenantID)
	if err != nil {
		return refused
	}
	candidates := a.reachable(ctx, p, acct, path)
	if len(candidates) == 0 {
		return refused
	}
	grants, err := store.List(ctx, candidates)
	if err != nil {
		a.s.logger.Error("Trigger set-up: grant lookup failed", "error", logging.SanitizeLogValue(err.Error()))
		return refused
	}
	if !usableGrant(grants, t.Authority.GrantID, a.now()) {
		return refused
	}
	return nil
}

// reachable returns the ids the caller may act in: inside its account tenant's
// subtree, or for a root-scope account the ones the ADR-025 crossing rule allows.
func (a *triggerSetupAuthorizer) reachable(ctx context.Context, p *Principal, acct *account, ids []string) []string {
	var out []string
	for _, id := range ids {
		if acct.RootScope {
			if a.s.authorizeRootScopedTenantAccess(ctx, p.ID, id) == tenantAuthAllowed {
				out = append(out, id)
			}
		} else if a.s.tenantSubtreeContains(ctx, acct.TenantID, id) {
			out = append(out, id)
		}
	}
	return out
}

// usableGrant reports whether grants holds grantID unrevoked and unexpired at now.
func usableGrant(grants []*AutomationGrant, grantID string, now time.Time) bool {
	for _, g := range grants {
		if g != nil && g.ID == grantID && !g.Revoked() && !g.ExpiredAt(now) {
			return true
		}
	}
	return false
}

// checkVersion requires a pinned version of the trigger's workflow, stored in the
// trigger's tenant, whose publication verifies now; for a grant authority it must also
// be approved for automation.
func (a *triggerSetupAuthorizer) checkVersion(ctx context.Context, t *trigger.Trigger) error {
	vw, err := a.loadPinnedVersion(ctx, t)
	if err != nil {
		return err
	}
	if t.EffectiveAuthorityKind() != trigger.AuthorityGrant {
		return nil
	}
	return a.checkApprovedForAutomation(ctx, t, vw)
}

// loadPinnedVersion loads the exact pinned version from the trigger's tenant store,
// verifies its publication and pins its content hash on t (WorkflowHash), through the
// same loadPublishedVersion the fire-time check uses.
func (a *triggerSetupAuthorizer) loadPinnedVersion(ctx context.Context, t *trigger.Trigger) (*workflow.VersionedWorkflow, error) {
	if t.WorkflowVersion == "" {
		return nil, trigger.NewSetupError(trigger.ErrSetupInvalid, "not_pinned", "a pinned workflow_version is required")
	}
	if _, err := workflow.ParseSemanticVersion(t.WorkflowVersion); err != nil {
		return nil, trigger.NewSetupError(trigger.ErrSetupInvalid, "version_invalid", "workflow_version must be an exact semantic version")
	}
	if a.h == nil || a.h.configStore == nil {
		return nil, errors.New("workflow store not available")
	}
	vw, hash, err := a.s.loadPublishedVersion(ctx, a.h.configStore, t.TenantID, t.WorkflowName, t.WorkflowVersion)
	switch {
	case errors.Is(err, errPinnedVersionNotVerified):
		return nil, setupForbidden("version_not_published", "the pinned workflow version is not published")
	case err != nil:
		return nil, trigger.NewSetupError(trigger.ErrSetupInvalid, "version_not_found", "the pinned workflow version was not found")
	}
	t.WorkflowHash = hash
	return vw, nil
}

// checkApprovedForAutomation requires vw to be approved for automation the way an
// automation grant's workflow run requires (ContentApprovalEvaluator.EvaluateWorkflow).
func (a *triggerSetupAuthorizer) checkApprovedForAutomation(ctx context.Context, t *trigger.Trigger, vw *workflow.VersionedWorkflow) error {
	notApproved := setupForbidden("version_not_approved", "the pinned workflow version is not approved for automation")
	env, err := a.s.automationWorkflowEnv()
	if err != nil {
		return notApproved
	}
	d, err := env.evaluator.EvaluateWorkflow(ctx, t.TenantID, vw, t.TenantID)
	if err != nil || d.State != ContentDecisionApproved {
		return notApproved
	}
	return nil
}

// triggerSetupAuditor implements trigger.SetupAuditor with the server's audit manager.
type triggerSetupAuditor struct{ s *Server }

// RecordTriggerSetup files the event under the trigger's tenant and, for a successful
// action, one copy under each tenant an explicit tenants scope names. A refused action
// is filed only under the trigger's tenant: its scope may name tenants the caller had
// no right to.
func (a *triggerSetupAuditor) RecordTriggerSetup(ctx context.Context, ev trigger.SetupAuditEvent) error {
	if a.s.auditManager == nil {
		return errors.New("audit manager unavailable")
	}
	t := ev.Trigger
	tenants := []string{t.TenantID}
	if ev.Result == trigger.SetupAuditSuccess && t.EffectiveScopeMode() == trigger.ScopeModeTenants {
		for _, id := range t.Scope.Tenants {
			if id != t.TenantID {
				tenants = append(tenants, id)
			}
		}
	}
	actor, _ := ctx.Value(ctxkeys.UserIDKey).(string)
	result := business.AuditResultSuccess
	if ev.Result != trigger.SetupAuditSuccess {
		result = business.AuditResultDenied
	}
	details := triggerAuditDetails(t, ev.Reason)
	for _, tenantID := range tenants {
		b := audit.NewEventBuilder().
			Tenant(logging.SanitizeLogValue(tenantID)).
			Type(business.AuditEventConfiguration).
			Action(ev.Action).
			User(logging.SanitizeLogValue(actor), business.AuditUserTypeHuman).
			Resource("trigger", logging.SanitizeLogValue(t.ID), logging.SanitizeLogValue(t.Name)).
			Result(result).
			Severity(business.AuditSeverityHigh).
			Details(details).
			Detail("trigger_tenant", logging.SanitizeLogValue(t.TenantID))
		if err := a.s.auditManager.RecordEvent(ctx, b); err != nil {
			return err
		}
	}
	return nil
}

// triggerAuditDetails names the owner or grant, the scope, the pinned version and the
// refusal reason of t. Every value is sanitized.
func triggerAuditDetails(t *trigger.Trigger, reason string) map[string]interface{} {
	sanitized := make([]string, 0, len(t.ScopeTenants()))
	for _, id := range t.ScopeTenants() {
		sanitized = append(sanitized, logging.SanitizeLogValue(id))
	}
	d := map[string]interface{}{
		"trigger_id":       logging.SanitizeLogValue(t.ID),
		"owner":            logging.SanitizeLogValue(t.Owner),
		"authority":        logging.SanitizeLogValue(string(t.EffectiveAuthorityKind())),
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

// installTriggerSetup installs the set-up authorizer and auditor on h's trigger
// manager, if it accepts them.
func (s *Server) installTriggerSetup(h *WorkflowHandler) {
	if h == nil || h.triggerManager == nil {
		return
	}
	if inst, ok := h.triggerManager.(triggerSetupInstaller); ok {
		inst.SetSetupAuthorizer(newTriggerSetupAuthorizer(s, h))
		inst.SetSetupAuditor(&triggerSetupAuditor{s: s})
	}
}
