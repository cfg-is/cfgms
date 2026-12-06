// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Manual-run tenant targeting (ADR-036 Amendment 3 point 7). The read and run routes
// of a workflow — list, get, execute, the execution list and get, and cancel — let a
// tenant-scoped caller name one tenant in its own subtree with ?tenant= and act there
// with its own permissions. A caller whose scope tenant is the root tenant needs the
// same ADR-025 crossing a root-scoped caller needs for any other tenant. A workflow
// name resolves along the chain from that tenant up to the caller's scope tenant;
// nothing above the caller's scope tenant is consulted. In a targeted request a name
// held by more than one tenant of the chain is ambiguous until ?origin= names the
// holder. The write routes and the trigger routes keep resolving the caller's own
// tenant (workflowStoreForRequest) and ignore ?tenant= for such a caller.

const (
	// workflowRunAuditAction is the audit action of a manual workflow run, and of a
	// run refused for its ?tenant=.
	workflowRunAuditAction = "workflow.run"
	// workflowTargetRefusedAuditAction is the audit action of a read or cancel
	// refused for its ?tenant=.
	workflowTargetRefusedAuditAction = "workflow.target_refused"

	// workflowTargetRoute names the workflow routes in tenant-access denial logs.
	workflowTargetRoute = "/api/v1/workflows"
)

// SetTargetTenantResolution wires how a tenant-scoped caller's ?tenant= on the read and
// run routes is resolved: selectTarget refuses a tenant the caller may not act in
// (writing the response) and returns the stored tenant ID and the ceiling of its
// name-resolution chain; chain builds that chain from a run tenant up to a ceiling
// tenant. While unset, such a caller can still name its own tenant and is refused any
// other.
func (h *WorkflowHandler) SetTargetTenantResolution(
	selectTarget func(w http.ResponseWriter, r *http.Request, requested string) (target, ceiling string, ok bool),
	chain func(ctx context.Context, runTenant, ceilingTenant string) ([]string, error),
) {
	h.selectTargetTenantFn = selectTarget
	h.libraryChainFn = chain
}

// workflowRunScope is the tenant a read or run request acts in, the tenant that
// bounds workflow-name resolution for it, and the holder the request names with
// ?origin=. The ceiling is the caller's scope tenant for a tenant-scoped caller, and
// the tenant itself for a root caller and for a caller whose scope tenant is the root
// tenant (their selected tenant passed the ADR-025 crossing and resolves names in
// that tenant only).
type workflowRunScope struct {
	tenant  string
	ceiling string
	origin  string
	// targeted is true when a tenant-scoped caller named a tenant other than its own.
	targeted bool
}

// inherits reports whether names resolve along a chain longer than the tenant itself.
func (rs workflowRunScope) inherits() bool { return rs.tenant != rs.ceiling }

// workflowChain is the name-resolution chain of rs, nearest first.
func (h *WorkflowHandler) workflowChain(ctx context.Context, rs workflowRunScope) ([]string, error) {
	if h.libraryChainFn == nil {
		return nil, errors.New("workflow tenant chain is not wired")
	}
	return h.libraryChainFn(ctx, rs.tenant, rs.ceiling)
}

// resolveWorkflow returns the latest version of name held by one tenant of rs's chain
// and the tenant that owns it (workflow.ResolveLatestInherited: the holder rs.origin
// names, or the only holder when it is the caller's own scope tenant; anything else is
// ambiguous). For a one-element chain it reads the tenant's own store, as the routes
// always have; an origin other than that tenant is not found.
func (h *WorkflowHandler) resolveWorkflow(ctx context.Context, rs workflowRunScope, name string) (*workflow.VersionedWorkflow, string, error) {
	vw, owner, err := h.resolveHolder(ctx, rs, name)
	if err == nil && rs.inherits() && rs.origin == "" && owner != rs.ceiling {
		// A targeted request without origin uses a single holder only when it is the
		// caller's own scope tenant: a workflow held only by the target or a tenant
		// between them is named with origin, never picked silently.
		return nil, "", &workflow.AmbiguousWorkflowError{Holders: []string{owner}}
	}
	return vw, owner, err
}

// resolveHolder is the plain resolution resolveWorkflow builds on: the holder origin
// names, or the only holder of the chain, or an *AmbiguousWorkflowError naming every
// holder.
func (h *WorkflowHandler) resolveHolder(ctx context.Context, rs workflowRunScope, name string) (*workflow.VersionedWorkflow, string, error) {
	if !rs.inherits() {
		if rs.origin != "" && rs.origin != rs.tenant {
			return nil, "", workflow.ErrWorkflowNotFound
		}
		vw, err := workflow.NewWorkflowStore(h.configStore, rs.tenant).GetLatestWorkflow(ctx, name)
		return vw, rs.tenant, err
	}
	chain, err := h.workflowChain(ctx, rs)
	if err != nil {
		return nil, "", err
	}
	return workflow.ResolveLatestInherited(ctx, h.configStore, chain, name, rs.origin)
}

// sendResolveError answers a failed resolveWorkflow: a name several tenants of the
// chain hold is a 409 naming them (all are inside the caller's subtree), anything
// else the 404 an unknown workflow gets.
func (h *WorkflowHandler) sendResolveError(w http.ResponseWriter, name string, err error) {
	var ambiguous *workflow.AmbiguousWorkflowError
	if errors.As(err, &ambiguous) {
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{
			"error":   "the workflow name does not resolve to the caller's own tenant alone; name the tenant whose workflow is meant with ?origin=",
			"code":    "WORKFLOW_NAME_AMBIGUOUS",
			"holders": ambiguous.Holders,
		})
		return
	}
	h.sendError(w, http.StatusNotFound, fmt.Sprintf("workflow %q not found", name))
}

// listWorkflows lists the workflows of rs: for a one-element chain the tenant's own,
// and for a targeted request every holder's entry of every tenant of the chain.
func (h *WorkflowHandler) listWorkflows(ctx context.Context, rs workflowRunScope) ([]workflow.InheritedWorkflow, error) {
	if !rs.inherits() {
		own, err := workflow.NewWorkflowStore(h.configStore, rs.tenant).ListWorkflows(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]workflow.InheritedWorkflow, 0, len(own))
		for _, vw := range own {
			out = append(out, workflow.InheritedWorkflow{Workflow: vw, OwnerTenant: rs.tenant})
		}
		return out, nil
	}
	chain, err := h.workflowChain(ctx, rs)
	if err != nil {
		return nil, err
	}
	return workflow.ListInherited(ctx, h.configStore, chain)
}

// executionHolders returns the tenants whose workflow name the request may mean: the
// holder origin names, else every holder of name on rs's chain (for a one-element
// chain, the tenant itself when it holds the name). An execution is visible to the
// request only when the tenant that owns its definition is one of them, so creating a
// workflow of the same name never reveals another tenant's runs. checked is false
// while no config store is wired: there is nothing to check against.
func (h *WorkflowHandler) executionHolders(ctx context.Context, rs workflowRunScope, name string) (holders []string, checked bool) {
	if h.configStore == nil {
		return nil, false
	}
	_, owner, err := h.resolveHolder(ctx, rs, name)
	var ambiguous *workflow.AmbiguousWorkflowError
	switch {
	case err == nil:
		return []string{owner}, true
	case errors.As(err, &ambiguous):
		return ambiguous.Holders, true
	}
	return nil, true
}

// executionVisible reports whether ex is a run of name whose definition owner
// (WorkflowExecution.DefinitionTenant: the record's owner tenant, else the run
// tenant, which is what a run recorded before the run record was) is one of holders.
func executionVisible(ex *workflow.WorkflowExecution, name string, holders []string, checked bool) bool {
	return ex.WorkflowName == name && (!checked || slices.Contains(holders, ex.DefinitionTenant()))
}

// workflowOrigin names the holder of a workflow a targeted list or get returned.
// Both fields are omitted in the caller's own scope tenant.
type workflowOrigin struct {
	OriginTenant string `json:"origin_tenant,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

// originOf is the origin of a workflow owner holds: none in a one-element chain;
// in a targeted request always the holder, marked inherited when it is not the
// target tenant itself.
func originOf(rs workflowRunScope, owner string) workflowOrigin {
	if !rs.inherits() || owner == "" {
		return workflowOrigin{}
	}
	return workflowOrigin{OriginTenant: owner, Inherited: owner != rs.tenant}
}

// workflowView is the get response: the stored definition and, for an inherited
// workflow, its origin.
type workflowView struct {
	*workflow.VersionedWorkflow
	workflowOrigin
}

// manualRun is one manual run: the tenant it acts in, the version that runs and the
// tenant that owns that version.
type manualRun struct {
	scope workflowRunScope
	vw    *workflow.VersionedWorkflow
	owner string
}

// foreignOwner is the owner tenant when it is not the run tenant, else "".
func (m manualRun) foreignOwner() string {
	if m.owner == m.scope.tenant {
		return ""
	}
	return m.owner
}

// record is the run record of a manual run by principal: it acts with the caller's own
// permissions.
func (m manualRun) record(principal *Principal) workflow.RunRecord {
	return workflow.RunRecord{
		StartedBy:   runInitiatorFor(principal),
		Authority:   workflow.RunAuthorityCaller,
		Version:     m.vw.SemanticVersion.String(),
		OwnerTenant: m.foreignOwner(),
	}
}

// runInitiatorFor names the principal that starts a manual run: an API key, or else a
// person (web, CLI or certificate session).
func runInitiatorFor(p *Principal) workflow.RunInitiator {
	kind := workflow.RunInitiatorUser
	if p.Channel == AuthChannelAPIKey {
		kind = workflow.RunInitiatorAPIKey
	}
	return workflow.RunInitiator{Kind: kind, ID: p.ID}
}

// requireActingPrincipal is Server.requireActingPrincipal for the workflow handler: it
// returns the principal a run is recorded under, or writes the same 401
// AUTHENTICATION_REQUIRED and returns false.
func (h *WorkflowHandler) requireActingPrincipal(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	principal, ok := actingPrincipal(r)
	if !ok {
		h.sendJSON(w, http.StatusUnauthorized, ErrorResponse{
			Error:     &APIError{Code: "AUTHENTICATION_REQUIRED", Message: "Authentication required"},
			Timestamp: time.Now().UTC(),
		})
	}
	return principal, ok
}

// startManualRun starts run's version in the run tenant with the caller's record,
// audits the start and answers it.
func (h *WorkflowHandler) startManualRun(w http.ResponseWriter, r *http.Request, principal *Principal, run manualRun, values map[string]interface{}) {
	// The engine takes the execution's authenticated tenant from ctxkeys.TenantID,
	// and tenant-scoped steps act on exactly that tenant (Issue #4338): the run
	// tenant, never the tenant that owns the version. ExecuteWorkflow is
	// asynchronous and derives the execution's context from this one, and the
	// server cancels the request context as soon as the handler returns — so the
	// execution keeps the request's values (tenant, identity) but not its
	// cancellation (Issue #4658).
	execCtx := context.WithValue(context.WithoutCancel(r.Context()), ctxkeys.TenantID, run.scope.tenant)
	// Say which stored version this run is, and which tenant owns it: a script step
	// runs outside an automation grant only when that version carries a Publication
	// the engine verifies at start, and a Publication binds the owner tenant.
	execCtx = workflow.WithExecutingVersionOwnedBy(execCtx, run.vw, run.foreignOwner())
	execCtx = workflow.WithRunRecord(execCtx, run.record(principal))

	execution, err := h.engine.ExecuteWorkflow(execCtx, run.vw.Workflow, values)
	h.auditManualRun(r.Context(), principal, run, execution, err)
	if err != nil {
		h.refuseManualRunStart(w, run.vw.Name, err)
		return
	}
	h.sendJSON(w, http.StatusAccepted, map[string]interface{}{
		"execution_id":  execution.ID,
		"workflow_name": execution.WorkflowName,
		"status":        execution.GetStatus(),
		"start_time":    execution.StartTime,
		"tenant_id":     execution.TenantID,
		"run_record":    execution.Record,
	})
}

// refuseManualRunStart answers a start the engine refused: invalid inputs are a 400
// naming the fields, anything else a 500.
func (h *WorkflowHandler) refuseManualRunStart(w http.ResponseWriter, name string, err error) {
	if inputErr, ok := workflow.AsInputsError(err); ok {
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error":  "invalid workflow inputs",
			"fields": inputErr.Fields,
		})
		return
	}
	if errors.Is(err, workflow.ErrExecutingVersionOwnerMismatch) {
		// Fail closed without naming either tenant: the version's owner and the run
		// record's owner differ, so the start was refused before any step.
		h.logger.Warn("Workflow start refused: executing version owner mismatch", "name", logging.SanitizeLogValue(name))
		h.sendJSON(w, http.StatusForbidden, map[string]interface{}{"error": "workflow start refused", "code": "START_REFUSED"})
		return
	}
	h.logger.Error("Failed to execute workflow", "name", logging.SanitizeLogValue(name), "error", logging.SanitizeLogValue(err.Error()))
	h.sendError(w, http.StatusInternalServerError, "failed to start workflow execution")
}

// auditManualRun records one workflow.run event under the run tenant: who started it,
// the workflow, version and owner tenant, the execution and the result.
func (h *WorkflowHandler) auditManualRun(ctx context.Context, principal *Principal, run manualRun, execution *workflow.WorkflowExecution, startErr error) {
	details := map[string]interface{}{
		"workflow_name":    logging.SanitizeLogValue(run.vw.Name),
		"workflow_version": run.vw.SemanticVersion.String(),
		"permissions_of":   string(workflow.RunAuthorityCaller),
		"started_by_kind":  string(runInitiatorFor(principal).Kind),
	}
	if owner := run.foreignOwner(); owner != "" {
		details["owner_tenant"] = owner
	}
	if execution != nil {
		details["execution_id"] = execution.ID
	}
	result := business.AuditResultSuccess
	if startErr != nil {
		result = business.AuditResultFailure
		details["reason"] = "start_refused"
	}
	h.recordWorkflowAudit(ctx, workflowRunAuditAction, run.scope.tenant, principal, run.vw.Name, result, details)
}

// auditRefusedTarget records a denied action (workflow.run for execute,
// workflow.target_refused for the reads and cancel) under the caller's own tenant for
// a ?tenant= the caller may not act in. The requested value is sanitized, and the
// entry is the same whether or not that tenant exists.
func (h *WorkflowHandler) auditRefusedTarget(r *http.Request, action string) {
	callerTenant, _ := callerOwnTenant(r.Context())
	principal, _ := actingPrincipal(r)
	name := mux.Vars(r)["id"]
	h.recordWorkflowAudit(r.Context(), action, callerTenant, principal, name, business.AuditResultDenied, map[string]interface{}{
		"workflow_name":    logging.SanitizeLogValue(name),
		"requested_tenant": logging.SanitizeLogValue(r.URL.Query().Get("tenant")),
		"reason":           "target_tenant_refused",
	})
}

// recordWorkflowAudit records one workflow audit event. principal is nil only for a
// request that reached a read route unauthenticated (tests); the actor is then empty.
func (h *WorkflowHandler) recordWorkflowAudit(ctx context.Context, action, tenantID string, principal *Principal, name string, result business.AuditResult, details map[string]interface{}) {
	if h.auditManager == nil {
		return
	}
	actor := ""
	if principal != nil {
		actor = principal.ID
	}
	safeName := logging.SanitizeLogValue(name)
	resourceID := safeName
	if resourceID == "" {
		// The list route names no workflow; the audit record needs a resource ID.
		resourceID = "workflows"
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventAuthorization).
		Action(action).
		User(actor, principalAuditUserType(principal)).
		Resource("workflow", resourceID, safeName).
		Result(result).
		Severity(business.AuditSeverityMedium).
		Details(details)
	if err := h.auditManager.RecordEvent(ctx, b); err != nil {
		h.logger.Warn("Failed to emit workflow audit event",
			"name", safeName,
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// selectWorkflowTargetTenant resolves the ?tenant= a tenant-scoped caller names on a
// workflow read or run route and returns the stored tenant ID and the ceiling of its
// name-resolution chain. It first decides whether the caller lives in the root tenant
// (callerInRootTenant); when that cannot be decided it fails closed with 503 and
// reads nothing else. The target decision is workflowTargetDecision's. Allowed: the
// tenant must exist. Needs a crossing: the ADR-025 crossing challenge, exactly as a
// root-scoped caller gets it. Every other refusal — outside the subtree, unknown,
// empty — writes the same 404 an unknown tenant gets from selectAuthorizedTenant, so
// the answer says nothing about whether the tenant exists.
func (s *Server) selectWorkflowTargetTenant(w http.ResponseWriter, r *http.Request, requested string) (string, string, bool) {
	own := callerTenantScope(r).Path()
	inRoot, err := s.callerInRootTenant(r.Context(), own)
	if err != nil {
		s.logger.Error("Workflow target refused: the caller's tenant could not be resolved",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Tenant resolution is temporarily unavailable", "SERVICE_UNAVAILABLE")
		return "", "", false
	}
	if requested != "" {
		switch s.workflowTargetDecision(r, inRoot, requested) {
		case tenantAuthAllowed:
			stored, err := s.tenantManager.GetTenant(r.Context(), requested)
			if err == nil && stored != nil && stored.ID != "" {
				return stored.ID, workflowChainCeiling(inRoot, own, stored.ID), true
			}
		case tenantAuthNeedsCrossing:
			s.writeTenantCrossingChallenge(w, requested)
			return "", "", false
		}
	}
	s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
	return "", "", false
}

// callerInRootTenant decides from the caller's own tenant record whether a
// tenant-scoped caller lives in the root tenant: its tenant has no parent and is the
// tenant the deployment resolves as root. It fails closed: a missing tenant manager, a
// failed or empty lookup of the caller's tenant, and a parentless tenant the root
// lookup does not confirm (the lookup failed, or several tenants have no parent) are
// errors, never "not root" — so a failing root lookup cannot send a root-tenant caller
// down the ordinary subtree path, where every tenant is a descendant.
func (s *Server) callerInRootTenant(ctx context.Context, own string) (bool, error) {
	if s.tenantManager == nil {
		return false, errors.New("tenant manager is not wired")
	}
	rec, err := s.tenantManager.GetTenant(ctx, own)
	if err != nil {
		return false, fmt.Errorf("caller tenant lookup failed: %w", err)
	}
	if rec == nil || rec.ID == "" {
		return false, errors.New("caller tenant lookup returned no tenant")
	}
	if rec.ParentID != "" {
		return false, nil
	}
	if s.rootTenantID(ctx) != rec.ID {
		return false, errors.New("the root tenant could not be confirmed")
	}
	return true, nil
}

// workflowTargetDecision decides whether a tenant-scoped caller may act in target. A
// caller in the root tenant (an API key minted with no tenant, an account created in
// the root tenant) is held to ADR-025 Decision 1 like a root-scoped caller: root
// itself is allowed, a tenant below root needs an active crossing that admits the
// principal, anything else is denied. Every other caller may act in its own subtree
// (tenantAccessForScope).
func (s *Server) workflowTargetDecision(r *http.Request, inRoot bool, target string) tenantAuthDecision {
	ctx := r.Context()
	if inRoot {
		principalID := ""
		if principal, ok := actingPrincipal(r); ok {
			principalID = principal.ID
		}
		return s.authorizeRootScopedTenantAccess(ctx, principalID, target)
	}
	return s.tenantAccessForScope(ctx, callerTenantScope(r), target, workflowTargetRoute)
}

// workflowChainCeiling is the tenant a target's name-resolution chain stops at: the
// caller's scope tenant, except for a caller in the root tenant, whose target resolves
// names in that tenant only, as a root-scoped caller's does.
func workflowChainCeiling(inRoot bool, own, target string) string {
	if inRoot {
		return target
	}
	return own
}

// workflowLibraryChain is tenant.LibraryChain over the server's tenant manager.
func (s *Server) workflowLibraryChain(ctx context.Context, runTenant, ceilingTenant string) ([]string, error) {
	if s.tenantManager == nil {
		return nil, errors.New("tenant manager is not wired")
	}
	return tenant.LibraryChain(ctx, s.tenantManager, runTenant, ceilingTenant)
}
