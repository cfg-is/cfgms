// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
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
// name resolves along the chain from that tenant up to the caller's scope tenant, and
// above the caller's scope tenant up to the root tenant only through share records: an
// ancestor of the caller holds a name there only when it shares it, and holds exactly
// the pinned version (handlers_workflows_share.go). In a targeted request a name held by
// more than one tenant of the chain is ambiguous until ?origin= names the holder. The
// write routes, the share routes and the trigger routes keep resolving the caller's own
// tenant (workflowStoreForRequest) and ignore ?tenant= for such a caller.

const (
	// workflowRunAuditAction is the audit action of a manual workflow run, and of a
	// run refused for its ?tenant=.
	workflowRunAuditAction = "workflow.run"
	// workflowTargetRefusedAuditAction is the audit action of a read or cancel
	// refused for its ?tenant=.
	workflowTargetRefusedAuditAction = "workflow.target_refused"

	// workflowTargetRoute names the workflow routes in a tenant-access denial log of a
	// request no route was matched for.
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
	// caller is the scope tenant of a tenant-scoped caller, and "" for a root-scoped
	// caller. The ancestors of this tenant hold names for the request through share
	// records; a caller in the root tenant has none, a root-scoped caller none either.
	caller string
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

// errWorkflowAncestorsUnavailable marks a name resolution that could not read the
// caller's ancestors (the tenant tree), as opposed to a name nobody holds.
var errWorkflowAncestorsUnavailable = errors.New("the caller's ancestors could not be read")

// lookupChain is the name-resolution chain of rs: its own part (the tenant itself, or for
// a targeted request the chain up to the caller's scope tenant) and the caller's
// ancestors, which hold names only through share records.
func (h *WorkflowHandler) lookupChain(ctx context.Context, rs workflowRunScope) (workflow.LookupChain, error) {
	own := []string{rs.tenant}
	if rs.inherits() {
		var err error
		if own, err = h.workflowChain(ctx, rs); err != nil {
			return workflow.LookupChain{}, err
		}
	}
	shared, err := h.sharedAncestors(ctx, rs)
	if err != nil {
		return workflow.LookupChain{}, fmt.Errorf("%w: %w", errWorkflowAncestorsUnavailable, err)
	}
	return workflow.LookupChain{Own: own, Shared: shared}, nil
}

// resolveWorkflow returns the version of name the request means and the tenant that owns
// it. In the tenant's own request without origin, the single holder among the tenant and
// the ancestors that share the name is used, and several (the tenant and a sharing
// ancestor included) are ambiguous. Every other request is resolveHolder's: the holder origin
// names, or the only holder of the chain when that is the caller's own scope tenant or a
// sharing ancestor above it; anything else is ambiguous.
func (h *WorkflowHandler) resolveWorkflow(ctx context.Context, rs workflowRunScope, name string) (*workflow.InheritedWorkflow, error) {
	if rs.origin != "" {
		return h.resolveHolder(ctx, rs, name)
	}
	if !rs.inherits() {
		// In the tenant's own request every holder counts: the tenant itself and each
		// ancestor that shares the name. A name held by both is ambiguous until origin
		// names one; neither is preferred.
		return h.resolveHolder(ctx, rs, name)
	}
	return h.resolveTargeted(ctx, rs, name)
}

// resolveTargeted resolves name in a targeted request without origin. A share above the
// caller never changes what the chain inside the caller's subtree resolves to: when any
// tenant from the target up to the caller's own tenant holds the name, slice 2's rule
// decides exactly as without the share (a single holder is used only when it is the
// caller's own scope tenant; a workflow held only by the target or a tenant between them
// is named with origin, never picked silently). Only when no tenant of that part holds
// the name is a lone sharing ancestor used.
func (h *WorkflowHandler) resolveTargeted(ctx context.Context, rs workflowRunScope, name string) (*workflow.InheritedWorkflow, error) {
	chain, err := h.lookupChain(ctx, rs)
	if err != nil {
		return nil, err
	}
	found, err := h.resolveInChain(ctx, workflow.LookupChain{Own: chain.Own}, name, "")
	switch {
	case err == nil && found.OwnerTenant != rs.ceiling:
		return nil, &workflow.AmbiguousWorkflowError{Holders: []string{found.OwnerTenant}}
	case !errors.Is(err, workflow.ErrWorkflowNotFound) || len(chain.Shared) == 0:
		return found, err
	}
	return h.resolveInChain(ctx, workflow.LookupChain{Shared: chain.Shared}, name, "")
}

// resolveHolder is the plain resolution over rs's whole chain: the holder origin names,
// or the only holder of the chain, or an *AmbiguousWorkflowError naming every holder.
func (h *WorkflowHandler) resolveHolder(ctx context.Context, rs workflowRunScope, name string) (*workflow.InheritedWorkflow, error) {
	chain, err := h.lookupChain(ctx, rs)
	if err != nil {
		return nil, err
	}
	return h.resolveInChain(ctx, chain, name, rs.origin)
}

// resolveInChain is workflow.ResolveLatestInChain over the handler's stores; a
// script-run name (workflow.ScriptRunWorkflowPrefix) is never found in them. A chain of
// the tenant alone, with nothing shared to it, reads the tenant's own store directly, as
// the routes always have (resolveOwnTenant).
func (h *WorkflowHandler) resolveInChain(ctx context.Context, chain workflow.LookupChain, name, origin string) (*workflow.InheritedWorkflow, error) {
	if strings.HasPrefix(name, workflow.ScriptRunWorkflowPrefix) {
		// A script-run workflow is derived from the script library (deriveScriptRun); a
		// stored version of the name, received by sync or planted, is never read.
		return nil, workflow.ErrWorkflowNotFound
	}
	if len(chain.Own) == 1 && len(chain.Shared) == 0 {
		return h.resolveOwnTenant(ctx, chain.Own[0], name, origin)
	}
	return workflow.ResolveLatestInChain(ctx, h.configStore, h.shareStore(), chain, name, origin)
}

// resolveOwnTenant resolves name in tenantID's own store: its latest version, or
// workflow.ErrWorkflowNotFound when it holds none or origin names another tenant.
func (h *WorkflowHandler) resolveOwnTenant(ctx context.Context, tenantID, name, origin string) (*workflow.InheritedWorkflow, error) {
	if origin != "" && origin != tenantID {
		return nil, workflow.ErrWorkflowNotFound
	}
	store := workflow.NewWorkflowStore(h.configStore, tenantID)
	versions, err := store.ListWorkflowVersions(ctx, name)
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, workflow.ErrWorkflowNotFound
	}
	vw, err := store.GetLatestWorkflow(ctx, name)
	if err != nil {
		return nil, err
	}
	return &workflow.InheritedWorkflow{Workflow: vw, OwnerTenant: tenantID}, nil
}

// sendResolveError answers a failed resolveWorkflow: a name several tenants of the
// chain hold is a 409 naming them (all are inside the caller's subtree or its
// ancestors, which the caller knows), anything else the 404 an unknown workflow gets.
func (h *WorkflowHandler) sendResolveError(w http.ResponseWriter, name string, err error) {
	if errors.Is(err, errWorkflowAncestorsUnavailable) {
		// The tenant tree could not be read, so it is not known what the caller's
		// ancestors share: say so instead of answering "not found" for a workflow that
		// may well exist.
		h.logger.Error("Workflow resolution unavailable: the caller's ancestors could not be read",
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusServiceUnavailable, "tenant resolution is temporarily unavailable")
		return
	}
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

// listWorkflows lists the workflows of rs: every holder's entry of every tenant of its
// own chain (for a one-element chain, the tenant's own), and one entry per workflow each
// ancestor of the caller shares.
func (h *WorkflowHandler) listWorkflows(ctx context.Context, rs workflowRunScope) ([]workflow.InheritedWorkflow, error) {
	chain, err := h.lookupChain(ctx, rs)
	if err != nil {
		return nil, err
	}
	if len(chain.Own) == 1 && len(chain.Shared) == 0 {
		// The tenant alone, with nothing shared to it: its own store, as always.
		own, err := workflow.NewWorkflowStore(h.configStore, rs.tenant).ListWorkflows(ctx)
		out := make([]workflow.InheritedWorkflow, 0, len(own))
		for _, vw := range own {
			out = append(out, workflow.InheritedWorkflow{Workflow: vw, OwnerTenant: rs.tenant})
		}
		return out, err
	}
	return workflow.ListInChain(ctx, h.configStore, h.shareStore(), chain)
}

// nameHolders is who holds a workflow name for one request: the holders, and the
// tenants of the request's chain that hold names only through share records (the
// caller's ancestors). checked is false while no config store is wired: there is nothing
// to check against.
type nameHolders struct {
	tenants []string
	shared  []string
	checked bool
}

// executionHolders returns the tenants whose workflow name the request may mean: the
// holder origin names, else every holder of name on rs's chain, including an ancestor
// that shares it. An execution is visible to the request only when the tenant that
// owns its definition is one of them (executionVisible), so creating a workflow of the
// same name never reveals another tenant's runs.
func (h *WorkflowHandler) executionHolders(ctx context.Context, rs workflowRunScope, name string) nameHolders {
	if h.configStore == nil {
		return nameHolders{}
	}
	if scriptID, ok := scriptRunID(name); ok {
		return h.scriptRunHolders(ctx, rs, scriptID)
	}
	chain, err := h.lookupChain(ctx, rs)
	if err != nil {
		h.logger.Warn("Workflow execution holders could not be resolved", "error", logging.SanitizeLogValue(err.Error()))
		return nameHolders{checked: true}
	}
	found, err := h.resolveInChain(ctx, chain, name, rs.origin)
	holders := nameHolders{shared: chain.Shared, checked: true}
	var ambiguous *workflow.AmbiguousWorkflowError
	switch {
	case err == nil:
		holders.tenants = []string{found.OwnerTenant}
	case errors.As(err, &ambiguous):
		holders.tenants = ambiguous.Holders
	}
	return holders
}

// scriptRunHolders is who holds the script-run workflow of scriptID for rs: the
// tenant whose library holds the script for rs's tenant (its one-step workflow is
// derived from that library and runs under that owner), never a workflow store.
func (h *WorkflowHandler) scriptRunHolders(ctx context.Context, rs workflowRunScope, scriptID string) nameHolders {
	holders := nameHolders{checked: true}
	if h.scriptRuns == nil {
		return holders
	}
	owner, err := h.scriptRuns.scriptRunOwner(ctx, rs, scriptID)
	var ambiguous *workflow.AmbiguousWorkflowError
	switch {
	case err == nil && owner != "":
		holders.tenants = []string{owner}
	case errors.As(err, &ambiguous):
		// Several libraries hold the id: a run of any of them is the request's to see,
		// as for a workflow name several tenants hold.
		holders.tenants = ambiguous.Holders
	}
	return holders
}

// executionVisible reports whether ex, a run in rs's tenant, is a run of name the
// request may see. Its definition owner (WorkflowExecution.DefinitionTenant: the record's
// owner tenant, else the run tenant, which is what a run recorded before the run record
// was) must be one of the holders; a holder that holds the name only through a share
// record shows only the runs started through the share (RunRecord.Shared), never a run
// its own operators started in the tenant. A run started through a share whose owner no
// longer shares the name stays visible to its run tenant's own requests
// (sharedRunStaysVisible).
func executionVisible(ex *workflow.WorkflowExecution, name string, holders nameHolders, rs workflowRunScope) bool {
	if ex.WorkflowName != name {
		return false
	}
	if !holders.checked {
		return true
	}
	owner := ex.DefinitionTenant()
	viaShare := ex.Record != nil && ex.Record.Shared
	if slices.Contains(holders.tenants, owner) {
		return viaShare || !slices.Contains(holders.shared, owner)
	}
	return viaShare && sharedRunStaysVisible(owner, holders, rs)
}

// sharedRunStaysVisible decides for a run started through a share whose owner is not a
// holder for the request (the owner unshared the name, or shares another holder's name):
// it stays visible to a request in the tenant the caller itself is scoped to when the
// owner is an ancestor of that tenant and the request names the owner with ?origin=, or
// names no origin and no tenant holds the name. A targeted request never sees it.
func sharedRunStaysVisible(owner string, holders nameHolders, rs workflowRunScope) bool {
	if rs.targeted || rs.caller == "" || rs.tenant != rs.caller || !slices.Contains(holders.shared, owner) {
		return false
	}
	return rs.origin == owner || (rs.origin == "" && len(holders.tenants) == 0)
}

// workflowOrigin names the holder of a workflow a list or get returned. OriginTenant and
// Inherited are omitted for the tenant's own workflow in its own request. A workflow an
// ancestor shares also carries the pinned version and is read-only for the request. A
// workflow the request's own tenant shares carries its share (Shared).
type workflowOrigin struct {
	OriginTenant  string             `json:"origin_tenant,omitempty"`
	Inherited     bool               `json:"inherited,omitempty"`
	SharedVersion string             `json:"shared_version,omitempty"`
	ReadOnly      bool               `json:"read_only,omitempty"`
	Shared        *workflowShareView `json:"shared,omitempty"`
}

// originOf is the origin of a workflow a holder holds for rs. A workflow held through a
// share record is always marked: its owner, inherited, the pinned version and read-only.
// Otherwise there is none in a one-element chain, and in a targeted request always the
// holder, marked inherited when it is not the target tenant itself. ownShares are the
// share records of rs's own tenant by name; the tenant's own entry carries its share.
func originOf(rs workflowRunScope, held workflow.InheritedWorkflow, ownShares map[string]*workflow.WorkflowShare) workflowOrigin {
	owner := held.OwnerTenant
	if held.Share != nil {
		return workflowOrigin{OriginTenant: owner, Inherited: true, SharedVersion: held.Share.Version, ReadOnly: true}
	}
	var origin workflowOrigin
	if rs.inherits() && owner != "" {
		origin = workflowOrigin{OriginTenant: owner, Inherited: owner != rs.tenant}
	}
	if owner == rs.tenant && held.Workflow != nil {
		origin.Shared = shareViewOf(ownShares[held.Workflow.Name])
	}
	return origin
}

// workflowView is the get response: the stored definition and, for an inherited
// workflow, its origin.
type workflowView struct {
	*workflow.VersionedWorkflow
	workflowOrigin
}

// manualRun is one manual run: the tenant it acts in, the version that runs, the tenant
// that owns that version and, for a version run through its owner's share, the record.
type manualRun struct {
	scope workflowRunScope
	vw    *workflow.VersionedWorkflow
	owner string
	share *workflow.WorkflowShare
	// fanoutID names the fan-out that starts this run, one of its runs per tenant.
	fanoutID string
	// vs is the library script version of a run of a script-run workflow (nil for
	// any other run): what a run signature is rebuilt from.
	vs *script.VersionedScript
	// runSignature is the person's verified signature over this run of vs
	// (admitRunSignature); the run's origin records it.
	runSignature *business.RunSignature
}

// foreignOwner is the owner tenant when it is not the run tenant, else "".
func (m manualRun) foreignOwner() string {
	if m.owner == m.scope.tenant {
		return ""
	}
	return m.owner
}

// record is the run record of a manual run by principal, whose own permissions authorized
// the start.
func (m manualRun) record(principal *Principal, checkedAt time.Time) workflow.RunRecord {
	return workflow.RunRecord{
		StartedBy:   runInitiatorFor(principal),
		Authority:   workflow.RunAuthorityCaller,
		Version:     m.vw.SemanticVersion.String(),
		OwnerTenant: m.foreignOwner(),
		Shared:      m.share != nil,
		FanoutID:    m.fanoutID,
		Origin:      m.origin(principal, checkedAt),
	}
}

// origin is the run's origin (manualRunOrigin); a person's origin also records the
// verified run signature.
func (m manualRun) origin(principal *Principal, checkedAt time.Time) *business.RunOrigin {
	o := manualRunOrigin(principal, m.scope.tenant, checkedAt)
	if o != nil && o.Kind == business.RunOriginPerson && m.runSignature != nil {
		o.RunSignature = m.runSignature
	}
	return o
}

// manualRunOrigin is the origin of a person's manual run (Epic #6900): the account of
// an account-bound principal or the API key, re-checked while the run is live. A
// credential with neither (an admin certificate with no account) has no durable
// record to re-check: the run names no origin, and its relay serves nothing. admitted
// is the run tenant the request's tenant targeting admitted: a key with no tenant of
// its own records it, and may act only there while the run is live. checkedAt is when
// the run's start check began: the run's start.
func manualRunOrigin(p *Principal, admitted string, checkedAt time.Time) *business.RunOrigin {
	o := &business.RunOrigin{ID: p.ID, StartedAt: checkedAt.UTC()}
	switch {
	case p.Channel == AuthChannelRelay:
		// A workflow a script starts through the relay is part of the run whose grant
		// the script holds: it carries that run's origin (and its start), so it stops
		// when the origin is revoked. A relay principal without one is an origin that
		// is not known, which fails closed.
		if p.RunOrigin == nil {
			return &business.RunOrigin{Kind: business.RunOriginPerson}
		}
		return cloneRunOrigin(p.RunOrigin)
	case p.Channel == AuthChannelAPIKey:
		o.Kind = business.RunOriginAPIKey
		if p.TenantID == "" {
			o.Tenant = admitted
		}
	case p.AccountBound:
		o.Kind = business.RunOriginPerson
	default:
		return nil
	}
	return o
}

// cloneRunOrigin returns a deep copy of o, nil for nil.
func cloneRunOrigin(o *business.RunOrigin) *business.RunOrigin {
	if o == nil {
		return nil
	}
	c := *o
	c.By = cloneRunOrigin(o.By)
	return &c
}

// runInitiatorFor names the principal that starts a manual run: an API key, a script
// run's call through the steward relay, or else a person (web, CLI or certificate
// session).
func runInitiatorFor(p *Principal) workflow.RunInitiator {
	kind := workflow.RunInitiatorUser
	switch p.Channel {
	case AuthChannelAPIKey:
		kind = workflow.RunInitiatorAPIKey
	case AuthChannelRelay:
		kind = workflow.RunInitiatorRelay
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
	execution, err := h.launchManualRun(r.Context(), principal, run, values)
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

// SetRunStartCheck wires the one start check of a run (Server.authorizeRunStart).
func (h *WorkflowHandler) SetRunStartCheck(check func(ctx context.Context, start runStart) (*runStartPlan, *trigger.FireRefusal)) {
	h.runStartFn = check
}

// runStartRefusedError is a manual start the one start check refused; reason is its
// refusal reason, shared says the run was of a version an ancestor shares, and
// approvalPending tells a version_not_approved refusal whose version awaits an approval
// apart from one that is denied, and approvalReason is that decision's reason.
type runStartRefusedError struct {
	reason          string
	shared          bool
	approvalPending bool
	approvalReason  string
	// publication says why the version does not verify (publicationAnswer): with the
	// called workflows' names when the run acts in the tenant that holds the version
	// (for a start through the relay, when its run's authority may also list workflows
	// there, namesCalledWorkflows), otherwise without them, and nil for a run through a
	// share.
	publication *workflow.PublicationState
}

func (e *runStartRefusedError) Error() string { return "workflow start refused: " + e.reason }

// checkManualStart asks the one start check whether principal may start run: the person
// is the origin, the run tenant is the one the request's tenant targeting admitted, and a
// version run through its owner's share is pinned to the shared content. Without a wired
// check the start is refused.
func (h *WorkflowHandler) checkManualStart(ctx context.Context, principal *Principal, run manualRun) *runStartRefusedError {
	if h.runStartFn == nil {
		return &runStartRefusedError{reason: trigger.FireReasonAuthorizationUnavailable}
	}
	content := runContent{vw: run.vw, owner: run.owner}
	if content.owner == "" {
		content.owner = run.scope.tenant
	}
	if run.share != nil {
		content.pinnedHash = run.share.ContentHash
	}
	plan, refusal := h.runStartFn(ctx, runStart{origin: runOriginPerson, person: principal, tenant: run.scope.tenant, content: content})
	if refusal != nil {
		refused := &runStartRefusedError{reason: refusal.Reason, shared: run.share != nil}
		if refusal.Publication != nil {
			refused.publication = publicationAnswer(refusal.Publication, run.share != nil,
				h.namesCalledWorkflows(ctx, principal, content.owner, run.scope.tenant))
		}
		if plan != nil && refusal.Reason == trigger.FireReasonVersionNotApproved {
			refused.approvalPending = plan.approval.State == ContentDecisionPending
			refused.approvalReason = plan.approval.Reason
		}
		return refused
	}
	return nil
}

// launchManualRun passes the one start check (checkManualStart), then starts run's
// version in the run tenant with the caller's record, and audits the start under the run
// tenant. ctx is the request context. It returns the execution, which for a start the
// engine refused is the failed execution it recorded (or nil), and the error: a
// *runStartRefusedError for a start the start check refused, which never reaches the
// engine, and for one the engine refuses at admission (admissionRefusal), answered the
// same way.
func (h *WorkflowHandler) launchManualRun(ctx context.Context, principal *Principal, run manualRun, values map[string]interface{}) (*workflow.WorkflowExecution, error) {
	// The run starts when its start check begins (Epic #6900): a disable that lands
	// between the check and the engine start then still ends the run.
	checkedAt := time.Now().UTC()
	if refused := h.checkManualStart(ctx, principal, run); refused != nil {
		h.auditManualRun(ctx, principal, run, nil, refused)
		return nil, refused
	}
	// The engine takes the execution's authenticated tenant from ctxkeys.TenantID,
	// and tenant-scoped steps act on exactly that tenant (Issue #4338): the run
	// tenant, never the tenant that owns the version. ExecuteWorkflow is
	// asynchronous and derives the execution's context from this one, and the
	// server cancels the request context as soon as the handler returns — so the
	// execution keeps the request's values (tenant, identity) but not its
	// cancellation (Issue #4658).
	execCtx := context.WithValue(context.WithoutCancel(ctx), ctxkeys.TenantID, run.scope.tenant)
	// Say which stored version this run is, and which tenant owns it: a script step
	// runs outside an automation grant only when that version carries a Publication
	// the engine verifies at start, and a Publication binds the owner tenant.
	execCtx = workflow.WithExecutingVersionOwnedBy(execCtx, run.vw, run.foreignOwner())
	execCtx = workflow.WithRunRecord(execCtx, run.record(principal, checkedAt))

	execution, err := h.engine.ExecuteWorkflow(execCtx, run.vw.Workflow, values)
	err = admissionRefusal(run, err)
	h.auditManualRun(ctx, principal, run, execution, err)
	return execution, err
}

// admissionRefusal turns the engine's refusal of a calling version whose publication no
// longer verifies at admission (workflow.ErrCallingVersionNotVerified) into the start
// check's version_not_verified refusal, so it is audited and answered as the check
// answers it: 409 SHARED_VERSION_NOT_VERIFIED for a run through a share, else 409
// WORKFLOW_PUBLICATION_NOT_VERIFIED. Any other error is returned as it is.
func admissionRefusal(run manualRun, err error) error {
	if errors.Is(err, workflow.ErrCallingVersionNotVerified) {
		return &runStartRefusedError{reason: trigger.FireReasonVersionNotVerified, shared: run.share != nil}
	}
	return err
}

// refuseManualRunStart answers a refused start: one the start check refused
// (manualStartRefusal), invalid inputs as a 400 naming the fields, a version permission
// list refusal, a script-run workflow whose script version the engine found
// unpublished at start as a 409 VERSION_NOT_PUBLISHED, anything else a 500. A calling
// version whose publication the engine found no longer verifying at admission arrives
// as the start check's refusal (admissionRefusal).
func (h *WorkflowHandler) refuseManualRunStart(w http.ResponseWriter, name string, err error) {
	var refused *runStartRefusedError
	if errors.As(err, &refused) {
		h.logger.Warn("Workflow start refused by the start check", "name", logging.SanitizeLogValue(name),
			"reason", logging.SanitizeLogValue(refused.reason))
		status, body := manualStartRefusal(refused)
		h.sendJSON(w, status, body)
		return
	}
	if inputErr, ok := workflow.AsInputsError(err); ok {
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error":  "invalid workflow inputs",
			"fields": inputErr.Fields,
		})
		return
	}
	if status, refused, ok := stepPermissionRefusal(err); ok {
		// The version's permission list does not allow a step: the start is refused
		// before any step, naming the step and the permission it needs.
		h.logger.Warn("Workflow start refused by the version's permission list", "name", logging.SanitizeLogValue(name),
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendJSON(w, status, refused)
		return
	}
	if errors.Is(err, workflow.ErrScriptStepNotRestricted) && strings.HasPrefix(name, workflow.ScriptRunWorkflowPrefix) {
		// The engine re-decided the script version's publication at start and it no
		// longer holds: the same answer the route gives before the start.
		h.logger.Warn("Script run refused: the script version is not published", "name", logging.SanitizeLogValue(name))
		h.sendJSON(w, http.StatusConflict, scriptRunNotPublishedBody())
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

// SetWorkflowListCheck wires whether the authority of a run may list workflows in a
// tenant (Server.originMayListWorkflowsIn): a start a script asks through the relay names
// called workflows only when it may.
func (h *WorkflowHandler) SetWorkflowListCheck(check func(ctx context.Context, origin business.RunOrigin, tenantID string) bool) {
	h.mayListWorkflowsFn = check
}

// namesCalledWorkflows reports whether a refused start by principal, run in runTenant,
// may name the called workflows of owner, the tenant that holds the version: only when
// the run acts in owner, and, for a start a script asks through the relay, only when the
// authority of the run the script belongs to may list workflows in owner
// (mayListWorkflowsFn); the relay token is held by a script on a managed host.
func (h *WorkflowHandler) namesCalledWorkflows(ctx context.Context, principal *Principal, owner, runTenant string) bool {
	return namesCalledWorkflowsTo(ctx, principal, owner, runTenant, h.mayListWorkflowsFn)
}

// namesCalledWorkflowsTo is namesCalledWorkflows with mayList deciding whether a run's
// authority may list workflows in a tenant; a nil mayList names nothing to the relay.
func namesCalledWorkflowsTo(ctx context.Context, principal *Principal, owner, runTenant string,
	mayList func(ctx context.Context, origin business.RunOrigin, tenantID string) bool) bool {
	if owner != runTenant {
		return false
	}
	if principal == nil || principal.Channel != AuthChannelRelay {
		return true
	}
	return principal.RunOrigin != nil && mayList != nil && mayList(ctx, *principal.RunOrigin, owner)
}

// triggerNamesWorkflows is the trigger.NamesWorkflowsFunc: whether an answer to r about
// a trigger may name the workflows called by the versions of the trigger's tenant. It
// may, except for a script on the relay whose run's authority may not list workflows in
// that tenant (namesCalledWorkflowsTo), and for a request with no principal. The
// authority is read fresh, once per tenant per answer.
func (s *Server) triggerNamesWorkflows(r *http.Request) func(tenantID string) bool {
	principal, _ := actingPrincipal(r)
	named := map[string]bool{}
	return func(tenantID string) bool {
		if principal == nil {
			return false
		}
		may, known := named[tenantID]
		if !known {
			may = namesCalledWorkflowsTo(r.Context(), principal, tenantID, tenantID, s.originMayListWorkflowsIn)
			named[tenantID] = may
		}
		return may
	}
}

// publicationAnswer is the publication state a refused start may answer its caller:
// none for a run through a share (shared), whose client is never told why the owner's
// version failed; state as it is when the caller may see the called workflows it names
// (named: it acts in the tenant that holds the version, where they are held too, and,
// for a grant start or a start through the relay, the run's authority may list
// workflows there); else state without names (workflow.PublicationState.WithoutNames).
func publicationAnswer(state *workflow.PublicationState, shared, named bool) *workflow.PublicationState {
	switch {
	case state == nil || shared:
		return nil
	case named:
		return state
	}
	return state.WithoutNames()
}

// withPublicationBody adds the "publication" field to body and makes its "error" the
// state's message, when refused carries a state.
func withPublicationBody(refused *runStartRefusedError, body map[string]interface{}) map[string]interface{} {
	if refused.publication != nil && !refused.publication.Verifies {
		body["error"], body["publication"] = refused.publication.Message, refused.publication
	}
	return body
}

// manualStartRefusal is the answer to a manual start the start check refused. Every
// definite refusal has its own status and code; 503 START_CHECK_UNAVAILABLE is only for a
// check that could not be made (authorization_unavailable):
//   - 403 START_NOT_PERMITTED: the caller may not trigger the workflow in the run tenant;
//   - 403 OUTSIDE_GRANT_REACH: a start a script of a grant's run asks through the relay
//     in a run tenant that is unavailable or outside the grant's reach;
//   - 409 SHARED_VERSION_NOT_VERIFIED: a shared version whose content no longer verifies
//     (or is not the content shared);
//   - 409 WORKFLOW_PUBLICATION_NOT_VERIFIED: a version of the caller's own library chain
//     that carries a publication which no longer verifies, or a version it binds that no
//     longer holds; "publication" says why and "error" is its message
//     (publicationAnswer);
//   - 409 APPROVAL_PENDING or 403 CONTENT_NOT_APPROVED: a start under an automation
//     grant of a version not approved for automation (automationApprovalRefusal);
//   - 409 WORKFLOW_CALLS_OTHER_WORKFLOWS: a start under an automation grant (a start a
//     script of a grant's run asks through the relay) of a version that calls other
//     workflows its publication does not bind, with "publication" as above; 409
//     WORKFLOW_NOT_SHAREABLE for such a
//     shared version (a run calls each workflow at the version its publication binds);
//   - 403 RUN_ORIGIN_ENDED: a start a script asks through the relay for a run whose
//     trigger or automation grant was revoked, expired, removed, disabled or set up
//     again since the run started;
//   - 403 START_REFUSED, with the reason: any other definite refusal.
func manualStartRefusal(refused *runStartRefusedError) (int, map[string]interface{}) {
	switch refused.reason {
	case trigger.FireReasonAuthorizationUnavailable:
		return http.StatusServiceUnavailable, map[string]interface{}{"error": "the workflow start could not be checked", "code": "START_CHECK_UNAVAILABLE"}
	case runStartReasonNotPermitted:
		return http.StatusForbidden, map[string]interface{}{"error": "you may not start this workflow in this tenant", "code": "START_NOT_PERMITTED"}
	case trigger.FireReasonTenantUnavailable, trigger.FireReasonOutsideGrantReach:
		return http.StatusForbidden, map[string]interface{}{"error": "the run tenant is unavailable or outside the automation grant's reach",
			"code": "OUTSIDE_GRANT_REACH"}
	case trigger.FireReasonVersionNotVerified:
		if !refused.shared {
			return http.StatusConflict, withPublicationBody(refused,
				map[string]interface{}{"error": msgPublicationNotVerified, "code": errCodePublicationNotVerified})
		}
		return http.StatusConflict, map[string]interface{}{"error": "the shared workflow version is no longer published by its owner tenant",
			"code": errCodeSharedVersionNotVerified}
	case trigger.FireReasonVersionNotApproved:
		status, message, code := automationApprovalRefusal(refused.approvalPending, refused.approvalReason)
		return status, map[string]interface{}{"error": message, "code": code}
	case trigger.FireReasonCallsOtherWorkflows:
		if refused.shared {
			return http.StatusConflict, map[string]interface{}{"error": msgWorkflowNotShareable, "code": errCodeWorkflowNotShareable}
		}
		return http.StatusConflict, withPublicationBody(refused,
			map[string]interface{}{"error": msgCallsOtherWorkflows, "code": errCodeCallsOtherWorkflows})
	case trigger.FireReasonGrantRevoked, trigger.FireReasonGrantExpired, trigger.FireReasonGrantUnavailable,
		trigger.FireReasonTriggerNotActive, runReasonTriggerDeleted, runReasonTriggerReclaimed, runReasonTriggerSetUpAgain:
		return http.StatusForbidden, map[string]interface{}{"error": "the run that asks acts under a trigger or automation grant that no longer allows it",
			"code": "RUN_ORIGIN_ENDED", "reason": refused.reason}
	}
	return http.StatusForbidden, map[string]interface{}{"error": "workflow start refused", "code": "START_REFUSED", "reason": refused.reason}
}

// stepPermissionRefusal is the answer to a start the version's permission list
// refused (403 STEP_NOT_PERMITTED), or whose list could not be read (503
// STEP_PERMISSIONS_UNAVAILABLE, without the store's error), and whether err is one.
func stepPermissionRefusal(err error) (int, map[string]interface{}, bool) {
	var refusal *workflow.StepPermissionError
	switch {
	case errors.As(err, &refusal):
		body := map[string]interface{}{"error": refusal.Error(), "code": "STEP_NOT_PERMITTED",
			"step": refusal.Path, "step_type": string(refusal.Type)}
		if refusal.Permission != "" {
			body["permission"] = refusal.Permission
		}
		return http.StatusForbidden, body, true
	case errors.Is(err, workflow.ErrStepPermissionsUnavailable):
		return http.StatusServiceUnavailable, map[string]interface{}{
			"error": "workflow start refused: the version's permission list could not be read",
			"code":  "STEP_PERMISSIONS_UNAVAILABLE"}, true
	}
	return 0, nil, false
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
	if run.share != nil {
		details["shared"] = true
	}
	if run.fanoutID != "" {
		details["fanout_id"] = run.fanoutID
	}
	if execution != nil {
		details["execution_id"] = execution.ID
	}
	result := business.AuditResultSuccess
	var refused *runStartRefusedError
	switch {
	case errors.As(startErr, &refused):
		result = business.AuditResultDenied
		details["reason"] = refused.reason
		if run.share != nil && refused.reason == trigger.FireReasonVersionNotVerified {
			// Under the run tenant: never why the owner's version failed.
			details["reason"], details["detail"] = errCodeSharedVersionNotVerified, sharedRunNotVerifiedDetail
		}
	case startErr != nil:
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
// workflow read or run route, or on the run list, and returns the stored tenant ID and the ceiling of its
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
	switch stored, decision := s.workflowTarget(r, inRoot, requested); decision {
	case tenantAuthAllowed:
		return stored, workflowChainCeiling(inRoot, own, stored), true
	case tenantAuthNeedsCrossing:
		s.writeTenantCrossingChallenge(w, requested)
		return "", "", false
	}
	s.writeTenantNotFound(w)
	return "", "", false
}

// writeTenantNotFound writes the 404 an unknown tenant gets from selectAuthorizedTenant:
// the one answer to every refused target, so it says nothing about whether the tenant
// exists.
func (s *Server) writeTenantNotFound(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
}

// workflowTarget is the decision on one requested tenant for a tenant-scoped caller whose
// root-tenant question inRoot is already decided: allowed with the stored tenant ID (the
// tenant must exist), a needed ADR-025 crossing, or denied — outside the subtree, unknown
// or empty alike.
func (s *Server) workflowTarget(r *http.Request, inRoot bool, requested string) (string, tenantAuthDecision) {
	if requested == "" {
		return "", tenantAuthDenied
	}
	decision := s.workflowTargetDecision(r, inRoot, requested)
	if decision != tenantAuthAllowed {
		return "", decision
	}
	stored, err := s.tenantManager.GetTenant(r.Context(), requested)
	if err != nil || stored == nil || stored.ID == "" {
		return "", tenantAuthDenied
	}
	return stored.ID, tenantAuthAllowed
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
	route := matchedRouteTemplate(r)
	if route == "" {
		route = workflowTargetRoute
	}
	return s.tenantAccessForScope(ctx, callerTenantScope(r), target, route)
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
