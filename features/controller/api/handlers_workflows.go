// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cache"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// WorkflowHandler handles workflow and trigger REST API requests.
// It bridges the controller REST layer with the workflow engine and trigger manager.
type WorkflowHandler struct {
	engine         *workflow.Engine
	configStore    cfgconfig.ConfigStore
	triggerManager trigger.TriggerManager
	triggerAPI     *trigger.APIHandler
	logger         logging.Logger
	// publicationStates keeps the publication states the workflow and trigger lists
	// show, and the detail a refusal adds, for a short time. It never decides a start.
	publicationStates *cache.Cache
	// mayListWorkflowsFn reports whether a run's authority may list workflows in a
	// tenant (SetWorkflowListCheck).
	mayListWorkflowsFn func(ctx context.Context, origin business.RunOrigin, tenantID string) bool
	fleetQuery         fleet.FleetQuery // Issue #609: fleet query for script dispatch targeting
	// requirePermFn gates workflow routes by permission. When nil, routes are ungated (test use only).
	// Wired from Server.requirePermission via SetRequirePermFn in SetWorkflowHandler (Issue #2725).
	requirePermFn func(resourceType, action string) func(http.Handler) http.Handler
	// rootTenantFn resolves the deployment's root tenant ("" when none) and
	// authorizeTenantFn applies ADR-025's crossing to a tenant a root-scoped caller
	// selects with ?tenant=. Both are wired from the Server in SetWorkflowHandler
	// (Issue #4576); while unset, a root-scoped caller is refused.
	rootTenantFn      func(ctx context.Context) string
	authorizeTenantFn func(w http.ResponseWriter, r *http.Request, tenantID string) (string, bool)
	// selectTargetTenantFn resolves a tenant-scoped caller's ?tenant= on the read and
	// run routes, and libraryChainFn builds the chain a workflow name resolves along
	// (handlers_workflows_target.go). Both are wired from the Server in
	// SetWorkflowHandler.
	selectTargetTenantFn func(w http.ResponseWriter, r *http.Request, requested string) (target, ceiling string, ok bool)
	libraryChainFn       func(ctx context.Context, runTenant, ceilingTenant string) ([]string, error)
	// ancestorsFn returns a tenant's ancestors nearest first, and verifyPublicationFn
	// re-verifies a version's Publication in the tenant that owns it. Both serve shared
	// workflows (handlers_workflows_share.go) and are wired from the Server in
	// SetWorkflowHandler. While ancestorsFn is unset nothing is shared with a request;
	// while verifyPublicationFn is unset nothing can be shared (a run through a share is
	// verified by the one start check, runStartFn).
	ancestorsFn         func(ctx context.Context, tenantID string) ([]string, error)
	verifyPublicationFn func(ctx context.Context, tenantID string, vw *workflow.VersionedWorkflow) error
	// auditManager records approval decisions (Issue #4610); nil disables auditing.
	auditManager *audit.Manager
	// holdsPermissionFn reports whether the request's principal holds a permission.
	// The approval decision checks the gate's own approver_permission with it, in
	// addition to the route's workflow:approve. While unset, a gate that names an
	// approver permission cannot be decided.
	holdsPermissionFn func(r *http.Request, permissionID string) bool
	// fanoutTargetsFn selects a fan-out's targets (handlers_workflows_fanout.go). It is
	// wired from the Server in SetWorkflowHandler; while unset a fan-out is refused.
	// runStartFn is the one start check of a run (Server.authorizeRunStart), wired from
	// the Server in SetWorkflowHandler. While unset, no manual run starts (fail closed).
	runStartFn func(ctx context.Context, start runStart) (*runStartPlan, *trigger.FireRefusal)
	// scriptRuns derives the one-step workflow of a library script version
	// (script-run-<id>, Epic #6900) from the script library; it is never read from the
	// workflow store (Server, wired in SetWorkflowHandler). While unset, a run of such a
	// name is refused.
	scriptRuns scriptRunDeriver
	// runSignatures verifies a person's run signature on a run now of a library
	// script (Server, wired in SetWorkflowHandler). While unset a request that
	// carries one is refused.
	runSignatures   runSignatureVerifier
	fanoutTargetsFn func(w http.ResponseWriter, r *http.Request, req fanoutTargetRequest) (fanoutTargetSet, fanoutTargetOutcome)
	fanoutRecheckFn func(r *http.Request, own, target string) bool
	// fanoutsStarting holds the caller tenants with a fan-out being started in this
	// process (claimFanoutSlot); it bounds work and holds no data.
	fanoutsStarting sync.Map
}

// NewWorkflowHandler creates a new WorkflowHandler.
func NewWorkflowHandler(
	engine *workflow.Engine,
	configStore cfgconfig.ConfigStore,
	triggerManager trigger.TriggerManager,
	logger logging.Logger,
) *WorkflowHandler {
	h := &WorkflowHandler{
		engine:         engine,
		configStore:    configStore,
		triggerManager: triggerManager,
		logger:         logger,

		publicationStates: workflow.NewPublicationStateStore(),
	}
	if triggerManager != nil {
		h.triggerAPI = trigger.NewAPIHandler(triggerManager)
	}
	return h
}

// SetFleetQuery sets the fleet query implementation used for script dispatch targeting (Issue #609).
// Must be called before workflow execution begins; propagated to script step executors at dispatch time.
func (h *WorkflowHandler) SetFleetQuery(q fleet.FleetQuery) {
	h.fleetQuery = q
}

// SetRequirePermFn wires the server's permission-check factory into WorkflowHandler so
// RegisterWorkflowRoutes can gate each route without importing the concrete Server type (Issue #2725).
func (h *WorkflowHandler) SetRequirePermFn(fn func(resourceType, action string) func(http.Handler) http.Handler) {
	h.requirePermFn = fn
}

// SetTenantResolution wires how a root-scoped caller's tenant is resolved
// (Issue #4576): rootTenant returns the deployment's root tenant, and authorize
// applies the tenant-crossing boundary to an explicitly selected tenant and
// returns its stored ID, writing the response and returning false when the
// caller may not use it.
func (h *WorkflowHandler) SetTenantResolution(
	rootTenant func(ctx context.Context) string,
	authorize func(w http.ResponseWriter, r *http.Request, tenantID string) (string, bool),
) {
	h.rootTenantFn = rootTenant
	h.authorizeTenantFn = authorize
}

// SetAuditManager wires the audit manager that records approval decisions (Issue #4610).
func (h *WorkflowHandler) SetAuditManager(m *audit.Manager) {
	h.auditManager = m
}

// SetPermissionCheck wires how the approval decision checks that the caller holds
// the approval gate's own approver_permission (Issue #4610).
func (h *WorkflowHandler) SetPermissionCheck(fn func(r *http.Request, permissionID string) bool) {
	h.holdsPermissionFn = fn
}

// RegisterWorkflowRoutes registers workflow CRUD and execution routes on the provided subrouter.
// Each route is wrapped with the permission gate set by SetRequirePermFn (Issue #2725).
//
// Fails closed (Issue #4316): a nil requirePermFn returns an error and registers no
// routes at all, instead of the previous behavior of silently registering every
// workflow route ungated. A misconfigured gate is a startup-time programming error —
// SetWorkflowHandler always calls SetRequirePermFn before this method in production —
// not a condition a live server should ever serve requests under. Callers that
// deliberately want ungated routes for a unit test must wire an explicit
// always-allow gate via SetRequirePermFn rather than relying on nil to mean that.
func (h *WorkflowHandler) RegisterWorkflowRoutes(router *mux.Router) error {
	gate := h.requirePermFn
	if gate == nil {
		return fmt.Errorf("workflow routes: no permission gate wired; call SetRequirePermFn before RegisterWorkflowRoutes")
	}
	h.registerShareRoutes(router, gate)
	wrap := func(action string, fn http.HandlerFunc) http.Handler {
		return gate("workflow", action)(fn)
	}
	router.Handle("", wrap("list", h.handleListWorkflows)).Methods("GET")
	router.Handle("", wrap("write", h.handleCreateWorkflow)).Methods("POST")
	// Approval and fan-out routes precede /{id} so "approvals" and "fanouts" are never
	// read as a workflow name. /validate precedes /{id} so "validate" is never read as a
	// workflow name.
	router.Handle("/validate", wrap("read", h.handleValidateWorkflow)).Methods("POST")
	router.Handle("/parse-yaml", wrap("read", h.handleParseWorkflowYAML)).Methods("POST")
	router.Handle("/render-yaml", wrap("read", h.handleRenderWorkflowYAML)).Methods("POST")
	router.Handle("/approvals", wrap("read", h.handleListApprovals)).Methods("GET")
	router.Handle("/approvals/{approval_id}/decision", wrap("approve", h.handleDecideApproval)).Methods("POST")
	h.registerFanoutRoutes(router, wrap)
	router.Handle("/{id}", wrap("read", h.handleGetWorkflow)).Methods("GET")
	router.Handle("/{id}", wrap("write", h.handleUpdateWorkflow)).Methods("PUT")
	router.Handle("/{id}", wrap("write", h.handleDeleteWorkflow)).Methods("DELETE")
	router.Handle("/{id}/execute", wrap("execute", h.handleExecuteWorkflow)).Methods("POST")
	router.Handle("/{id}/executions", wrap("read", h.handleGetWorkflowExecutions)).Methods("GET")
	router.Handle("/{id}/executions/{exec_id}", wrap("read", h.handleGetExecution)).Methods("GET")
	router.Handle("/{id}/executions/{exec_id}/cancel", wrap("cancel", h.handleCancelExecution)).Methods("POST")
	return nil
}

// NewRegistrationApprovalHook creates a RegistrationApprovalHook backed by this handler's
// workflow engine and config store. If the engine or config store are unavailable it
// returns an AlwaysApproveHook so the controller always has a valid (if permissive) hook.
func (h *WorkflowHandler) NewRegistrationApprovalHook(logger logging.Logger) RegistrationApprovalHook {
	if h.engine == nil || h.configStore == nil {
		return &AlwaysApproveHook{}
	}
	return NewWorkflowApprovalHook(h.engine, h.configStore, logger)
}

// RegisterTriggerRoutes registers trigger management routes on the provided subrouter.
// gate builds the permission check for a route: "create" for POST, "update" for PUT
// /{id} and POST /{id}/claim, "manage" for the other eight.
// Every trigger route runs behind triggerTenantMiddleware, so the trigger manager
// scopes to the same tenant the workflow routes resolve (Issue #4640).
func (h *WorkflowHandler) RegisterTriggerRoutes(router *mux.Router, gate func(resourceType, action string) func(http.Handler) http.Handler) {
	if h.triggerAPI == nil {
		return
	}
	// Each route runs the permission gate for its own action first, then the tenant
	// resolution, then the workflow:execute check: the order every trigger route has
	// had since the gate was a subrouter middleware, so a caller without a fresh tap
	// still meets the step-up challenge before the workflow:execute refusal.
	h.triggerAPI.RegisterGatedRoutes(router, func(action string, next http.Handler) http.Handler {
		return gate("trigger", action)(h.triggerTenantMiddleware(h.triggerWorkflowExecuteMiddleware(next)))
	})
}

// triggerNeedsWorkflowExecute reports whether a trigger route starts or arms a
// workflow run and so needs workflow:execute on top of trigger:manage: creating a
// trigger, re-targeting or re-scheduling one (PUT), claiming one (ADR-036
// Amendment 3: the claimant takes over its runs) and running one on demand.
// Enable is a presence-tap route but does not name a new target, so it is not
// listed; delete, disable and the reads de-escalate or change nothing.
func triggerNeedsWorkflowExecute(method, pathTemplate string) bool {
	switch method {
	case http.MethodPost:
		return strings.HasSuffix(pathTemplate, "/triggers") || strings.HasSuffix(pathTemplate, "/triggers/{id}/execute") ||
			strings.HasSuffix(pathTemplate, "/triggers/{id}/claim")
	case http.MethodPut:
		return strings.HasSuffix(pathTemplate, "/triggers/{id}")
	}
	return false
}

// triggerWorkflowExecuteMiddleware requires the caller to hold workflow:execute
// for the trigger routes that create, re-target or run a trigger. A trigger is a
// persistent way to run a workflow later, so holding trigger:manage alone must not
// be enough to start one. The permission is the caller's, resolved through the same
// tenant chain triggerTenantMiddleware and the tenant-isolation check already
// enforced. The refusal never looks up the named workflow, so its body is the same
// whether or not the workflow exists and reveals nothing about other tenants. It
// fails closed while no permission check is wired and when the matched route
// cannot be read for a mutating method.
//
// It runs after requirePermission, so a caller who lacks workflow:execute has
// already spent a presence tap.
func (h *WorkflowHandler) triggerWorkflowExecuteMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gated := false
		route := mux.CurrentRoute(r)
		var tmpl string
		if route != nil {
			tmpl, _ = route.GetPathTemplate()
		}
		if tmpl == "" {
			gated = r.Method == http.MethodPost || r.Method == http.MethodPut
		} else {
			gated = triggerNeedsWorkflowExecute(r.Method, tmpl)
		}
		if gated && (h.holdsPermissionFn == nil || !h.holdsPermissionFn(r, "workflow:execute")) {
			h.logger.Warn("Trigger request refused: caller lacks workflow:execute")
			h.sendError(w, http.StatusForbidden, "forbidden: workflow:execute is required to create, change or run a trigger")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// triggerTenantMiddleware resolves the tenant a trigger request operates on
// exactly as the workflow routes do — a tenant-scoped caller's own tenant; for a
// root-scoped caller the deployment's root tenant or a ?tenant= that passes the
// ADR-025 crossing — and hands it to the trigger manager as ctxkeys.TenantID
// (Issue #4640). The trigger manager scopes every operation to that value, and a
// root-scoped caller's own context carries none, so before this every trigger
// operation refused root admins with "tenant context required". A trigger and the
// workflow it starts therefore always live in the same tenant.
func (h *WorkflowHandler) triggerTenantMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		store, ok := h.workflowStoreForRequest(w, r)
		if !ok {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxkeys.TenantID, store.TenantID())))
	})
}

// workflowStoreForRequest returns a WorkflowStore scoped to the caller's
// ctxkeys.TenantScope (Issue #4335), or writes a 404 and returns ok=false when the
// scope is unset: a request that lost its tenant scope must never be served from
// some default bucket another caller also uses.
//
// A root-scoped caller's workflows live in the deployment's root tenant, or in a
// tenant it selects with ?tenant=, subject to the ADR-025 crossing (Issue #4576).
// The store is never given an empty tenant: the config store requires one, so an
// empty tenant turned every root-scoped create into a 500. When no root tenant can
// be resolved the request is a 400 asking for ?tenant=.
//
// The write routes and the trigger routes use it as is. The read and run routes
// resolve through runScopeForRequest, which also lets a tenant-scoped caller name
// a descendant tenant; a run then executes in that tenant even when the version
// it runs is stored in an ancestor up to the caller's own tenant.
func (h *WorkflowHandler) workflowStoreForRequest(w http.ResponseWriter, r *http.Request) (*workflow.WorkflowStore, bool) {
	var tenantID string
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	switch {
	case scope.IsRoot(): //architecture:allow-root-scope -- root selects the tenant explicitly and the selection passes the ADR-025 crossing, or it is the root tenant itself
		resolved, ok := h.rootScopedTenant(w, r)
		if !ok {
			return nil, false
		}
		tenantID = resolved
	case scope.IsTenant() && scope.Path() != "":
		tenantID = scope.Path()
	default:
		h.logger.Warn("Workflow request refused: caller tenant scope is unset")
		h.sendError(w, http.StatusNotFound, "not found")
		return nil, false
	}
	return workflow.NewWorkflowStore(h.configStore, tenantID), true
}

// runScopeForRequest resolves the tenant a read or run route acts in, and the
// ?origin= the request names. A tenant-scoped caller that passes ?tenant= acts in
// that tenant when selectRunTarget admits it; a refused target is answered and
// audited under refusedAction. Every other request resolves exactly as
// workflowStoreForRequest does. It writes the response and returns ok=false when the
// request is refused.
func (h *WorkflowHandler) runScopeForRequest(w http.ResponseWriter, r *http.Request, refusedAction string) (workflowRunScope, bool) {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	values, named := r.URL.Query()["tenant"]
	origin := r.URL.Query().Get("origin")
	if !named || !scope.IsTenant() || scope.Path() == "" {
		store, ok := h.workflowStoreForRequest(w, r)
		if !ok {
			return workflowRunScope{}, false
		}
		rs := workflowRunScope{tenant: store.TenantID(), ceiling: store.TenantID(), origin: origin}
		if scope.IsTenant() {
			rs.caller = scope.Path()
		}
		return rs, true
	}
	target, ceiling, ok := h.selectRunTarget(w, r, scope.Path(), values, refusedAction)
	if !ok {
		return workflowRunScope{}, false
	}
	return workflowRunScope{tenant: target, ceiling: ceiling, origin: origin, targeted: target != scope.Path(), caller: scope.Path()}, true
}

// selectRunTarget resolves a tenant-scoped caller's ?tenant= (values) against its own
// scope tenant own. Its own tenant needs no lookup. Anything else goes through
// selectTargetTenantFn, which admits a descendant (and, for a caller whose scope
// tenant is the root tenant, only a tenant its ADR-025 crossing covers) and answers
// every refusal itself — a repeated parameter is refused like an empty value. A
// refusal is audited under refusedAction. It returns the target tenant and the
// ceiling of its name-resolution chain.
func (h *WorkflowHandler) selectRunTarget(w http.ResponseWriter, r *http.Request, own string, values []string, refusedAction string) (string, string, bool) {
	requested := ""
	if len(values) == 1 {
		requested = values[0]
	}
	if requested == own {
		return own, own, true
	}
	if h.selectTargetTenantFn == nil {
		h.logger.Error("Workflow request refused: target tenant resolution is not wired")
		h.sendError(w, http.StatusServiceUnavailable, "workflow tenant resolution not available")
		return "", "", false
	}
	target, ceiling, ok := h.selectTargetTenantFn(w, r, requested)
	if !ok {
		h.auditRefusedTarget(r, refusedAction)
	}
	return target, ceiling, ok
}

// executionScopeForRequest resolves the tenant whose executions the request reads:
// the tenant executions run under (runScopeForRequest), so a root-scoped caller reads
// the root tenant's runs rather than every tenant's and a tenant-scoped caller reads
// the tenant it names with ?tenant=. A ?tenant= is always resolved, and refused when
// it must be, before anything else, also while no config store is wired. It writes
// the response and returns ok=false when the request is refused.
func (h *WorkflowHandler) executionScopeForRequest(w http.ResponseWriter, r *http.Request) (workflowRunScope, bool) {
	if _, named := r.URL.Query()["tenant"]; h.configStore == nil && !named {
		tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
		return workflowRunScope{tenant: tenantID, ceiling: tenantID, origin: r.URL.Query().Get("origin")}, true
	}
	return h.runScopeForRequest(w, r, workflowTargetRefusedAuditAction)
}

// executionLookupFailed answers a failed GetExecution: not found (including another
// tenant's run) is a 404, a store failure is a 500.
func (h *WorkflowHandler) executionLookupFailed(w http.ResponseWriter, execID, logMsg, nameForLog, execIDForLog string, err error) {
	// err may embed execID (user-tainted) via engine format strings — sanitize before logging.
	safeErrStr := ""
	if err != nil {
		safeErrStr = logging.SanitizeLogValue(err.Error())
		safeErrStr = strings.ReplaceAll(safeErrStr, "\n", "_")
		safeErrStr = strings.ReplaceAll(safeErrStr, "\r", "_")
	}
	if err != nil && !errors.Is(err, workflow.ErrExecutionNotFound) {
		h.logger.Error("Execution lookup failed", "name", nameForLog, "exec_id", execIDForLog, "error", safeErrStr)
		h.sendError(w, http.StatusInternalServerError, "failed to retrieve execution")
		return
	}
	h.logger.Error(logMsg, "name", nameForLog, "exec_id", execIDForLog, "error", safeErrStr)
	h.sendError(w, http.StatusNotFound, fmt.Sprintf("execution %q not found", execID))
}

// rootScopedTenant resolves the tenant a root-scoped request operates on
// (Issue #4576): ?tenant= when given, after the crossing check, else the
// deployment's root tenant. It writes the response and returns false when the
// tenant is refused or cannot be resolved.
func (h *WorkflowHandler) rootScopedTenant(w http.ResponseWriter, r *http.Request) (string, bool) {
	if h.rootTenantFn == nil || h.authorizeTenantFn == nil {
		h.logger.Error("Workflow request refused: tenant resolution is not wired")
		h.sendError(w, http.StatusServiceUnavailable, "workflow tenant resolution not available")
		return "", false
	}
	if selected := r.URL.Query().Get("tenant"); selected != "" {
		// The stored tenant ID, not the request value, is what the store key and
		// the execution context carry.
		return h.authorizeTenantFn(w, r, selected)
	}
	if tenantID := h.rootTenantFn(r.Context()); tenantID != "" {
		return tenantID, true
	}
	h.sendError(w, http.StatusBadRequest,
		"tenant is required: no root tenant could be resolved, pass ?tenant=<id>")
	return "", false
}

// refuseFilesystemWorkflowReference writes a 400 and returns false when wf
// references a workflow by filesystem path anywhere in its definition (Issue
// #4638): composed workflows are referenced by workflow_name and resolved from
// the executing tenant's store, never from the controller's filesystem.
func (h *WorkflowHandler) refuseFilesystemWorkflowReference(w http.ResponseWriter, wf *workflow.Workflow) bool {
	found, err := workflow.ContainsFilesystemWorkflowReference(*wf)
	if err != nil {
		h.logger.Error("Failed to inspect workflow definition", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusBadRequest, "invalid workflow definition")
		return false
	}
	if found {
		h.sendError(w, http.StatusBadRequest, workflow.ErrFilesystemWorkflowReference.Error())
		return false
	}
	return true
}

// refuseScriptAPIKey writes a 400 and returns false when a script step of wf, at
// any depth, sets generate_api_key or api_key_ttl: a script run is never given an
// API key, so such a definition is not stored.
func (h *WorkflowHandler) refuseScriptAPIKey(w http.ResponseWriter, wf *workflow.Workflow) bool {
	key, err := workflow.ScriptAPIKeyFieldInDefinition(*wf)
	if err != nil {
		h.logger.Error("Failed to inspect workflow definition", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusBadRequest, "invalid workflow definition")
		return false
	}
	if key != "" {
		h.sendError(w, http.StatusBadRequest, workflow.ScriptAPIKeyRefusal(key).Error())
		return false
	}
	return true
}

// refuseNonLiteralOutboundDestination writes a 400 and returns false when an http,
// webhook or notify step of wf, at any depth, does not write the scheme, host and
// port of its URL literally (workflow.CheckOutboundDestinationInDefinition).
func (h *WorkflowHandler) refuseNonLiteralOutboundDestination(w http.ResponseWriter, wf *workflow.Workflow) bool {
	err := workflow.CheckOutboundDestinationInDefinition(*wf)
	if err == nil {
		return true
	}
	if !errors.Is(err, workflow.ErrOutboundDestinationNotLiteral) {
		h.logger.Error("Failed to inspect workflow definition", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusBadRequest, "invalid workflow definition")
		return false
	}
	h.sendError(w, http.StatusBadRequest, err.Error())
	return false
}

// refuseUnsupportedDefinition writes a 400 and returns false when wf holds content
// a stored definition may not carry: a filesystem workflow reference, a script
// step that sets an API key field, or an outbound step whose URL builds its scheme,
// host or port from a template. Create and update call it before storing.
func (h *WorkflowHandler) refuseUnsupportedDefinition(w http.ResponseWriter, wf *workflow.Workflow) bool {
	return h.refuseFilesystemWorkflowReference(w, wf) && h.refuseScriptAPIKey(w, wf) && h.refuseNonLiteralOutboundDestination(w, wf) && h.refuseUndeclaredRunInputs(w, wf)
}

// refuseUndeclaredRunInputs refuses a definition whose script step reads a run input
// (target_input, parameter_inputs) that is not a declared input of the workflow
// (workflow.CheckRunInputSteps), with 400 and the input names in fields.
func (h *WorkflowHandler) refuseUndeclaredRunInputs(w http.ResponseWriter, wf *workflow.Workflow) bool {
	inputErr, refused := workflow.AsInputsError(workflow.CheckRunInputSteps(*wf))
	if refused {
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid workflow inputs", "fields": inputErr.Fields})
	}
	return !refused
}

// admitScriptRunContent refuses a save of a workflow named with the reserved prefix
// workflow.ScriptRunWorkflowPrefix (409 SCRIPT_RUN_WORKFLOW_RESERVED): the one-step
// workflow of a script version is derived from the script library whenever it runs and
// is never stored. It writes the response and returns false on refusal.
func (h *WorkflowHandler) admitScriptRunContent(w http.ResponseWriter, _ *http.Request, _ *workflow.WorkflowStore, vw *workflow.VersionedWorkflow) bool {
	if !strings.HasPrefix(vw.Name, workflow.ScriptRunWorkflowPrefix) {
		return true
	}
	h.sendJSON(w, http.StatusConflict, scriptRunReservedBody())
	return false
}

// scriptRunReservedBody is the 409 answer to a save or publish of a workflow named with
// the reserved prefix workflow.ScriptRunWorkflowPrefix.
func scriptRunReservedBody() map[string]interface{} {
	return map[string]interface{}{
		"error": "a workflow named " + workflow.ScriptRunWorkflowPrefix + "<script id> is the one-step workflow of a library script version; it is derived from the script library, never saved or published; run it with POST /api/v1/workflows/" + workflow.ScriptRunWorkflowPrefix + "<script id>/execute",
		"code":  "SCRIPT_RUN_WORKFLOW_RESERVED"}
}

// workflowLastExecution is the most recent run of a workflow in the list summary.
type workflowLastExecution struct {
	ID        string                   `json:"id"`
	Status    workflow.ExecutionStatus `json:"status"`
	StartTime time.Time                `json:"start_time"`
}

// workflowListItem is one entry of the workflow list: the stored definition plus
// a summary of its triggers and latest run (Issue #4614). The summary fields are
// additive, so existing consumers of the definition are unaffected.
type workflowListItem struct {
	*workflow.VersionedWorkflow
	workflowOrigin
	TriggerCount        int                    `json:"trigger_count"`
	EnabledTriggerCount int                    `json:"enabled_trigger_count"`
	LastExecution       *workflowLastExecution `json:"last_execution"`
	// PublicationState says whether the entry's publication verifies now, its bound
	// versions included, and if not why (listPublicationState). It is absent for a version
	// with no publication and for an entry an ancestor shares.
	PublicationState *workflow.PublicationState `json:"publication_state,omitempty"`
}

// handleListWorkflows handles GET /api/v1/workflows
func (h *WorkflowHandler) handleListWorkflows(w http.ResponseWriter, r *http.Request) {
	if h.engine == nil || h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}

	rs, ok := h.runScopeForRequest(w, r, workflowTargetRefusedAuditAction)
	if !ok {
		return
	}
	workflows, err := h.listWorkflows(r.Context(), rs)
	if err != nil {
		h.logger.Error("Failed to list workflows", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to list workflows")
		return
	}

	// One trigger query and one execution scan serve every row. Both are scoped to
	// the tenant the request acts in, so another tenant's triggers and runs are
	// never counted.
	triggerCounts, enabledCounts := h.triggerCountsByWorkflow(r.Context(), rs.tenant)
	lastRuns := h.lastExecutionsByWorkflow(r.Context(), rs.tenant)
	ownShares, ok := h.ownSharesForList(r.Context(), w, rs)
	if !ok {
		return
	}

	lookup := h.listPublicationLookup()
	items := workflowListItems(rs, workflows, ownShares, func(entry workflow.InheritedWorkflow) workflowListItem {
		name := entry.Workflow.Name
		return workflowListItem{
			TriggerCount:        triggerCounts[name],
			EnabledTriggerCount: enabledCounts[name],
			LastExecution:       lastRuns.of(entry),
			PublicationState:    listPublicationState(r.Context(), rs, entry, lookup, h.publicationStates),
		}
	})

	h.sendJSON(w, http.StatusOK, map[string]interface{}{
		"workflows": items,
		"count":     len(items),
	})
}

// listPublicationLookup is the lookup one list answer checks publications with: the
// handler's config store and its publication verifier remembered for that answer
// (memoVerifier), so a version several entries bind is verified once. Its Verify is nil
// while no verifier is wired.
func (h *WorkflowHandler) listPublicationLookup() workflow.WorkflowBindingLookup {
	lookup := workflow.WorkflowBindingLookup{ConfigStore: h.configStore}
	if h.verifyPublicationFn != nil {
		lookup.Verify = memoVerifier(h.verifyPublicationFn)
	}
	return lookup
}

// listPublicationState is the publication state of a list entry
// (workflow.PublicationStateOf in the tenant that holds it): none for a version with no
// publication or an entry an ancestor shares; with the called workflows' names for an
// entry of the tenant the request acts in, without them for an entry an ancestor holds
// (workflow.PublicationState.WithoutNames), as a refused start answers.
func listPublicationState(ctx context.Context, rs workflowRunScope, entry workflow.InheritedWorkflow, lookup workflow.WorkflowBindingLookup, states *cache.Cache) *workflow.PublicationState {
	if entry.Share != nil || entry.Workflow == nil || entry.Workflow.Publication == nil {
		return nil
	}
	owner := entry.OwnerTenant
	if owner == "" {
		owner = rs.tenant
	}
	state := workflow.KeptPublicationState(states, publicationStateOfKind, owner, entry.Workflow, func() *workflow.PublicationState {
		return workflow.PublicationStateOf(ctx, owner, entry.Workflow, lookup)
	})
	return publicationAnswer(state, false, owner == rs.tenant)
}

// Kinds of state the handler's publicationStates keep (workflow.KeptPublicationState): workflow.PublicationStateOf of a list
// entry, and a trigger's pinned version as a fire finds it (pinnedVersionState).
const (
	publicationStateOfKind = "publication"
	pinnedVersionStateKind = "pinned"
)

// memoVerifier is verify remembered for one answer: a version, named by its tenant, name,
// version, current canonical content hash and Publication, is verified once. It is used
// by one goroutine.
func memoVerifier(verify workflow.CalledVersionVerifier) workflow.CalledVersionVerifier {
	type key struct{ tenant, name, version, contentHash, nonce, signature string }
	seen := map[key]error{}
	return func(ctx context.Context, tenantID string, vw *workflow.VersionedWorkflow) error {
		if vw == nil || vw.Publication == nil {
			return verify(ctx, tenantID, vw)
		}
		hash, err := workflow.CanonicalWorkflowHash(vw)
		if err != nil {
			return verify(ctx, tenantID, vw)
		}
		p := vw.Publication
		k := key{tenantID, vw.Name, vw.SemanticVersion.String(), hash, p.Nonce, p.Signature}
		if err, ok := seen[k]; ok {
			return err
		}
		err = verify(ctx, tenantID, vw)
		seen[k] = err
		return err
	}
}

// workflowListItems builds the list rows: each entry's definition as the caller may see
// it, its origin, and the summary counts summarize returns for it. The tenant's own entry
// next to a shared one of the same name names its holder, so the two can be told apart.
func workflowListItems(rs workflowRunScope, workflows []workflow.InheritedWorkflow, ownShares map[string]*workflow.WorkflowShare,
	summarize func(workflow.InheritedWorkflow) workflowListItem) []workflowListItem {
	sharedNames := map[string]bool{}
	for _, entry := range workflows {
		if entry.Share != nil {
			sharedNames[entry.Workflow.Name] = true
		}
	}
	items := make([]workflowListItem, 0, len(workflows))
	for _, entry := range workflows {
		wf := entry.Workflow
		// summarize reads the definition as stored (its publication state hashes it), so
		// it runs before the step IDs are assigned for the answer.
		item := summarize(entry)
		workflow.AssignStepIDs(wf.Steps)
		origin := originOf(rs, entry, ownShares)
		if entry.Share == nil && origin.OriginTenant == "" && sharedNames[wf.Name] {
			origin.OriginTenant = entry.OwnerTenant
		}
		item.VersionedWorkflow = sharedDefinitionView(entry)
		item.workflowOrigin = origin
		items = append(items, item)
	}
	return items
}

// triggerCountsByWorkflow returns per-workflow trigger totals and enabled
// (active) totals for the tenant, from a single ListTriggers call made with the
// tenant in context so the manager's own authorization applies. A missing manager
// or a failed query yields empty counts: the list stays usable without them.
func (h *WorkflowHandler) triggerCountsByWorkflow(ctx context.Context, tenantID string) (total, enabled map[string]int) {
	total, enabled = map[string]int{}, map[string]int{}
	if h.triggerManager == nil {
		return total, enabled
	}
	triggers, err := h.triggerManager.ListTriggers(context.WithValue(ctx, ctxkeys.TenantID, tenantID), nil)
	if err != nil {
		h.logger.Warn("Failed to list triggers for workflow summary", "error", logging.SanitizeLogValue(err.Error()))
		return total, enabled
	}
	for _, t := range triggers {
		if t.TenantID != tenantID {
			continue
		}
		total[t.WorkflowName]++
		if t.Status == trigger.TriggerStatusActive {
			enabled[t.WorkflowName]++
		}
	}
	return total, enabled
}

// lastRunKey groups a tenant's runs by the workflow they ran: the name, the tenant that
// owns the definition, and whether it was run through that tenant's share.
type lastRunKey struct {
	name     string
	owner    string
	viaShare bool
}

// lastRuns is the most recently started run per lastRunKey.
type lastRuns map[lastRunKey]*workflowLastExecution

// of returns the latest run of the workflow entry is: for an entry held through a share
// only the runs started through it, otherwise every run of its owner's definition. A run
// of another holder's workflow of the same name never shows on the entry.
func (l lastRuns) of(entry workflow.InheritedWorkflow) *workflowLastExecution {
	key := lastRunKey{name: entry.Workflow.Name, owner: entry.OwnerTenant, viaShare: true}
	latest := l[key]
	if entry.Share != nil {
		return latest
	}
	key.viaShare = false
	if own := l[key]; own != nil && (latest == nil || own.StartTime.After(latest.StartTime)) {
		latest = own
	}
	return latest
}

// lastExecutionsByWorkflow scans the tenant's executions once and returns the
// most recently started run per workflow (lastRunKey).
func (h *WorkflowHandler) lastExecutionsByWorkflow(ctx context.Context, tenantID string) lastRuns {
	last := lastRuns{}
	all, err := h.engine.ListExecutions(ctx, tenantID)
	if err != nil {
		h.logger.Warn("Failed to list executions for workflow summary", "error", logging.SanitizeLogValue(err.Error()))
		return last
	}
	for _, ex := range all {
		if ex.TenantID != tenantID {
			continue
		}
		key := lastRunKey{name: ex.WorkflowName, owner: ex.DefinitionTenant(), viaShare: ex.Record != nil && ex.Record.Shared}
		if cur, ok := last[key]; ok && !ex.StartTime.After(cur.StartTime) {
			continue
		}
		last[key] = &workflowLastExecution{ID: ex.ID, Status: ex.GetStatus(), StartTime: ex.StartTime}
	}
	return last
}

// CreateWorkflowRequest is the request body for creating a workflow.
type CreateWorkflowRequest struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Version     string                 `json:"version,omitempty"`
	Steps       []workflow.Step        `json:"steps"`
	Variables   map[string]interface{} `json:"variables,omitempty"`
	Inputs      []workflow.InputSpec   `json:"inputs,omitempty"`
	Timeout     time.Duration          `json:"timeout,omitempty"`
	// OnFailure and ErrorWorkflows are the workflow-level failure policy
	// (Issue #4577): dropping them stored a workflow that behaved differently
	// from the definition that was submitted.
	OnFailure      workflow.FailureAction         `json:"on_failure,omitempty"`
	ErrorWorkflows []workflow.ErrorWorkflowConfig `json:"error_workflows,omitempty"`
	// PreapprovedForAutomation is the request for unattended, grant-run use of the
	// saved version. It only asks: a verified Publication or the library mode still
	// decides approval. It is part of the version's canonical form.
	PreapprovedForAutomation bool `json:"preapproved_for_automation,omitempty"`
}

// versionedWorkflowFromRequest builds the version a create or update request describes,
// under name, or answers 400 and returns ok=false when the version, the input
// declarations or the definition are refused. Create and update share it so a field
// the request carries (the automation opt-in included) reaches the stored version on
// both routes.
func (h *WorkflowHandler) versionedWorkflowFromRequest(w http.ResponseWriter, name string, req *CreateWorkflowRequest) (*workflow.VersionedWorkflow, bool) {
	vw, err := workflow.SavedVersion(workflow.Workflow{
		Name:           name,
		Description:    req.Description,
		Version:        req.Version,
		Steps:          req.Steps,
		Variables:      req.Variables,
		Inputs:         req.Inputs,
		Timeout:        req.Timeout,
		OnFailure:      req.OnFailure,
		ErrorWorkflows: req.ErrorWorkflows,
	}, req.PreapprovedForAutomation)
	if err != nil {
		h.sendError(w, http.StatusBadRequest, fmt.Sprintf("invalid version format: %s", err))
		return nil, false
	}
	if err := workflow.ValidateInputSpecs(req.Inputs); err != nil {
		h.sendError(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	if !h.refuseUnsupportedDefinition(w, &vw.Workflow) {
		return nil, false
	}
	return vw, true
}

// handleCreateWorkflow handles POST /api/v1/workflows
func (h *WorkflowHandler) handleCreateWorkflow(w http.ResponseWriter, r *http.Request) {
	if h.engine == nil || h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}

	var req CreateWorkflowRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.sendError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	if req.Name == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name is required")
		return
	}
	if len(req.Steps) == 0 {
		h.sendError(w, http.StatusBadRequest, "workflow must have at least one step")
		return
	}

	vw, ok := h.versionedWorkflowFromRequest(w, req.Name, &req)
	if !ok {
		return
	}

	store, ok := h.workflowStoreForRequest(w, r)
	if !ok || !h.admitScriptRunContent(w, r, store, vw) {
		return
	}
	nameForLog := logging.SanitizeLogValue(req.Name)
	if err := store.StoreWorkflow(r.Context(), vw); err != nil {
		h.logger.Error("Failed to create workflow", "name", nameForLog, "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to create workflow")
		return
	}

	h.sendJSON(w, http.StatusCreated, vw)
}

// ValidateWorkflowResponse is the result of a dry-run validation (Issue #4612).
type ValidateWorkflowResponse struct {
	Valid  bool                       `json:"valid"`
	Issues []workflow.ValidationIssue `json:"issues"`
}

// handleValidateWorkflow handles POST /api/v1/workflows/validate. It validates
// the submitted definition and reports every issue; it saves and runs nothing.
func (h *WorkflowHandler) handleValidateWorkflow(w http.ResponseWriter, r *http.Request) {
	var req CreateWorkflowRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.sendError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	wf := workflow.Workflow{
		Name:           req.Name,
		Description:    req.Description,
		Version:        req.Version,
		Steps:          req.Steps,
		Variables:      req.Variables,
		Inputs:         req.Inputs,
		Timeout:        req.Timeout,
		OnFailure:      req.OnFailure,
		ErrorWorkflows: req.ErrorWorkflows,
	}
	issues := append(workflow.NewParser().ValidateWorkflowDetailed(wf), workflow.ScriptAPIKeyIssues(wf)...)
	issues = append(issues, workflow.OutboundDestinationIssues(wf)...)
	if req.Version != "" {
		if _, err := workflow.ParseSemanticVersion(req.Version); err != nil {
			issues = append(issues, workflow.ValidationIssue{Path: "version", Message: "invalid version format"})
		}
	}
	if issues == nil {
		issues = []workflow.ValidationIssue{}
	}
	h.sendJSON(w, http.StatusOK, ValidateWorkflowResponse{Valid: len(issues) == 0, Issues: issues})
}

// ParseYAMLResponse is the result of parsing a YAML workflow document (Issue #4613).
type ParseYAMLResponse struct {
	Workflow workflow.Workflow          `json:"workflow"`
	Valid    bool                       `json:"valid"`
	Issues   []workflow.ValidationIssue `json:"issues"`
	// PreapprovedForAutomation is the document's automation opt-in request.
	PreapprovedForAutomation bool `json:"preapproved_for_automation,omitempty"`
}

// readBoundedBody reads the request body up to maxStructuredRequestBodyBytes and
// answers 413 itself when the body is larger.
func (h *WorkflowHandler) readBoundedBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxStructuredRequestBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.sendError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			h.sendError(w, http.StatusBadRequest, "invalid request body")
		}
		return nil, false
	}
	return body, true
}

// handleParseWorkflowYAML handles POST /api/v1/workflows/parse-yaml. The body is
// the YAML document; the server parser is the authority. It stores nothing.
func (h *WorkflowHandler) handleParseWorkflowYAML(w http.ResponseWriter, r *http.Request) {
	body, ok := h.readBoundedBody(w, r)
	if !ok {
		return
	}
	parser := workflow.NewParser()
	wf, optIn, err := parser.ParseYAMLUnvalidatedWithOptIn(body)
	if err != nil {
		// The error text can quote document content, so it is neither returned nor logged.
		h.logger.Debug("workflow YAML rejected")
		h.sendError(w, http.StatusBadRequest, "invalid workflow YAML")
		return
	}

	issues := append(parser.ValidateWorkflowDetailed(wf), workflow.ScriptAPIKeyIssues(wf)...)
	issues = append(issues, workflow.OutboundDestinationIssues(wf)...)
	if issues == nil {
		issues = []workflow.ValidationIssue{}
	}
	h.sendJSON(w, http.StatusOK, ParseYAMLResponse{Workflow: wf, Valid: len(issues) == 0, Issues: issues, PreapprovedForAutomation: optIn})
}

// handleRenderWorkflowYAML handles POST /api/v1/workflows/render-yaml. The body
// is workflow JSON; the response is the canonical YAML text. It stores nothing.
func (h *WorkflowHandler) handleRenderWorkflowYAML(w http.ResponseWriter, r *http.Request) {
	body, ok := h.readBoundedBody(w, r)
	if !ok {
		return
	}
	var req CreateWorkflowRequest
	if err := json.Unmarshal(body, &req); err != nil {
		h.sendError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	out, err := workflow.NewParser().RenderYAMLWithOptIn(workflow.Workflow{
		Name:           req.Name,
		Description:    req.Description,
		Version:        req.Version,
		Steps:          req.Steps,
		Variables:      req.Variables,
		Inputs:         req.Inputs,
		Timeout:        req.Timeout,
		OnFailure:      req.OnFailure,
		ErrorWorkflows: req.ErrorWorkflows,
	}, req.PreapprovedForAutomation)
	if err != nil {
		h.logger.Debug("workflow YAML render rejected")
		h.sendError(w, http.StatusBadRequest, "workflow cannot be rendered as YAML")
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

// handleGetWorkflow handles GET /api/v1/workflows/{id}
func (h *WorkflowHandler) handleGetWorkflow(w http.ResponseWriter, r *http.Request) {
	if h.engine == nil || h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}

	name := mux.Vars(r)["id"]
	if name == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name is required")
		return
	}

	nameForLog := logging.SanitizeLogValue(name)
	rs, ok := h.runScopeForRequest(w, r, workflowTargetRefusedAuditAction)
	if !ok {
		return
	}
	found, err := h.resolveWorkflow(r.Context(), rs, name)
	if err != nil {
		h.logger.Error("Failed to get workflow", "name", nameForLog, "error", logging.SanitizeLogValue(err.Error()))
		h.sendResolveError(w, name, err)
		return
	}

	workflow.AssignStepIDs(found.Workflow.Steps)
	h.sendJSON(w, http.StatusOK, workflowView{VersionedWorkflow: sharedDefinitionView(*found), workflowOrigin: originOf(rs, *found, h.ownShareOf(r.Context(), rs, found))})
}

// handleUpdateWorkflow handles PUT /api/v1/workflows/{id}
func (h *WorkflowHandler) handleUpdateWorkflow(w http.ResponseWriter, r *http.Request) {
	if h.engine == nil || h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}

	name := mux.Vars(r)["id"]
	if name == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name is required")
		return
	}

	var req CreateWorkflowRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.sendError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	if len(req.Steps) == 0 {
		h.sendError(w, http.StatusBadRequest, "workflow must have at least one step")
		return
	}

	vw, ok := h.versionedWorkflowFromRequest(w, name, &req)
	if !ok {
		return
	}

	nameForLog := logging.SanitizeLogValue(name)
	store, ok := h.workflowStoreForRequest(w, r)
	if !ok || !h.admitScriptRunContent(w, r, store, vw) {
		return
	}
	if err := store.StoreWorkflow(r.Context(), vw); err != nil {
		h.logger.Error("Failed to update workflow", "name", nameForLog, "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to update workflow")
		return
	}

	h.sendJSON(w, http.StatusOK, vw)
}

// handleDeleteWorkflow handles DELETE /api/v1/workflows/{id}
func (h *WorkflowHandler) handleDeleteWorkflow(w http.ResponseWriter, r *http.Request) {
	if h.engine == nil || h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}

	name := mux.Vars(r)["id"]
	if name == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name is required")
		return
	}

	nameForLog := logging.SanitizeLogValue(name)
	store, ok := h.workflowStoreForRequest(w, r)
	if !ok {
		return
	}

	// Retrieve all versions to delete
	versions, err := store.ListWorkflowVersions(r.Context(), name)
	if err != nil {
		h.logger.Error("Failed to list workflow versions for deletion", "name", nameForLog, "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to delete workflow")
		return
	}
	if len(versions) == 0 {
		h.sendError(w, http.StatusNotFound, fmt.Sprintf("workflow %q not found", name))
		return
	}

	for _, vw := range versions {
		if err := store.DeleteWorkflow(r.Context(), name, vw.SemanticVersion); err != nil {
			versionForLog := logging.SanitizeLogValue(vw.SemanticVersion.String())
			h.logger.Error("Failed to delete workflow version", "name", nameForLog, "version", versionForLog, "error", logging.SanitizeLogValue(err.Error()))
			h.sendError(w, http.StatusInternalServerError, "failed to delete workflow")
			return
		}
	}

	h.sendJSON(w, http.StatusOK, map[string]interface{}{
		"deleted":  name,
		"versions": len(versions),
	})
}

// ExecuteWorkflowRequest is the request body for manually triggering a workflow.
type ExecuteWorkflowRequest struct {
	Variables map[string]interface{} `json:"variables,omitempty"`
	// Inputs are values for the workflow's declared inputs. They are merged
	// with Variables (an input wins on a name clash) and validated by the engine.
	Inputs map[string]interface{} `json:"inputs,omitempty"`
	// Version, when set, is the exact version the caller checked: the run is refused
	// unless it is the version the request resolves (the latest) and it carries a
	// Publication, so a client runs exactly the published version it checked.
	Version string `json:"version,omitempty"`
	// ContentHash, when set, is the canonical content hash of the version the caller read
	// (for a script-run workflow, the content_hash of GET run-workflow): the run is refused
	// (409 CONTENT_HASH_MISMATCH) unless the version the request resolves has exactly that
	// content, so a client never runs content other than what it showed.
	ContentHash string `json:"content_hash,omitempty"`
	// RunSignature is the caller's signature over this run now of a library script
	// (script-run-<id> only, Epic #6900), which every steward the run reaches
	// verifies before the script starts. A person's run now of a library script
	// requires it (requireRunSignature: it is that run's per-action proof, in place
	// of a presence tap); an API key's carries none. The run is refused, with
	// nothing started, unless it verifies as the caller's signature over exactly the
	// run this request starts (admitRunSignature).
	RunSignature *RunSignatureRequest `json:"run_signature,omitempty"`
}

// suppliedValues merges the request's variables and inputs into one map; an input
// wins on a name clash.
func (req ExecuteWorkflowRequest) suppliedValues() map[string]interface{} {
	supplied := make(map[string]interface{}, len(req.Variables)+len(req.Inputs))
	for k, v := range req.Variables {
		supplied[k] = v
	}
	for k, v := range req.Inputs {
		supplied[k] = v
	}
	return supplied
}

// handleExecuteWorkflow handles POST /api/v1/workflows/{id}/execute. The run acts in
// the tenant the request resolves (runScopeForRequest), where the caller may start it,
// runs the version the request resolves (resolveWorkflow: a holder's latest version, or
// the version an ancestor shares), and records who started it. A run with no acting
// principal is refused, and so is a version that carries a Publication which no longer
// verifies in its owner tenant (a shared version's always carries one).
func (h *WorkflowHandler) handleExecuteWorkflow(w http.ResponseWriter, r *http.Request) {
	if h.engine == nil || h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}

	name := mux.Vars(r)["id"]
	if name == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name is required")
		return
	}
	principal, ok := h.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	var req ExecuteWorkflowRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Body is optional; continue with empty variables
		req = ExecuteWorkflowRequest{}
	}

	rs, ok := h.runScopeForRequest(w, r, workflowRunAuditAction)
	if !ok {
		return
	}
	run, ok := h.resolveManualRun(w, r, principal, rs, name, &req)
	if !ok {
		return
	}
	if !h.admitPersonRunSignature(w, r, principal, name, &run, &req) {
		return
	}
	h.startManualRun(w, r, principal, run, req.suppliedValues())
}

// resolveManualRun resolves what a manual run of name in rs runs: for a script-run
// workflow (workflow.ScriptRunWorkflowPrefix) the one-step workflow of the exact script
// version the request names, derived from the library (resolveScriptRun), never a
// stored version; for any other name the version resolveWorkflow resolves, admitted
// (admitRunInputs, admitRequestedVersion, admitSharedRun); a content hash the request
// names must be the resolved version's (admitContentHash). It writes the refusal and
// returns false.
func (h *WorkflowHandler) resolveManualRun(w http.ResponseWriter, r *http.Request, principal *Principal, rs workflowRunScope, name string, req *ExecuteWorkflowRequest) (manualRun, bool) {
	if !h.admitRunInputs(w, req) {
		return manualRun{}, false
	}
	run, ok := h.resolveManualContent(w, r, principal, rs, name, req)
	if !ok || !h.admitContentHash(w, run.vw, req.ContentHash) {
		return manualRun{}, false
	}
	return run, true
}

// resolveManualContent is the content resolveManualRun resolves, admitted. It writes the
// refusal and returns false.
func (h *WorkflowHandler) resolveManualContent(w http.ResponseWriter, r *http.Request, principal *Principal, rs workflowRunScope, name string, req *ExecuteWorkflowRequest) (manualRun, bool) {
	if strings.HasPrefix(name, workflow.ScriptRunWorkflowPrefix) {
		return h.resolveScriptRun(w, r, rs, name, req.Version)
	}
	found, err := h.resolveWorkflow(r.Context(), rs, name)
	if err != nil {
		h.sendResolveError(w, name, err)
		return manualRun{}, false
	}
	if !h.admitRequestedVersion(w, r, found, req.Version) {
		return manualRun{}, false
	}
	run := manualRun{scope: rs, vw: found.Workflow, owner: found.OwnerTenant, share: found.Share}
	return run, h.admitSharedRun(w, r, principal, run)
}

// admitContentHash refuses a run whose request names a content hash (want != "") other
// than the canonical content hash of vw, the version it resolved: 409
// CONTENT_HASH_MISMATCH, nothing starts. It writes the response and returns false.
func (h *WorkflowHandler) admitContentHash(w http.ResponseWriter, vw *workflow.VersionedWorkflow, want string) bool {
	if want == "" {
		return true
	}
	if got, err := workflow.CanonicalWorkflowHash(vw); err == nil && got == want {
		return true
	}
	h.sendJSON(w, http.StatusConflict, map[string]interface{}{
		"error": "the workflow content is not the content the request names; read it again", "code": "CONTENT_HASH_MISMATCH"})
	return false
}

// reservedRunInput is the execution variable a run step sets to the run it starts;
// a caller never supplies it, so a client reading it always reads the step's value.
const reservedRunInput = "run_id"

// admitRunInputs refuses a request that supplies the reserved run_id as an input or
// variable (400, as an invalid input). It writes the response and returns false on
// refusal.
func (h *WorkflowHandler) admitRunInputs(w http.ResponseWriter, req *ExecuteWorkflowRequest) bool {
	if _, supplied := req.suppliedValues()[reservedRunInput]; supplied {
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid workflow inputs",
			"fields": []workflow.InputFieldError{{Field: reservedRunInput, Message: "is reserved"}}})
		return false
	}
	return true
}

// admitRequestedVersion refuses a run that names an exact version (version != "")
// other than the resolved one: 400 INVALID_VERSION for a version that does not
// parse, 404 VERSION_NOT_FOUND for one the owner does not hold, 409
// VERSION_NOT_LATEST for one that is not the latest, and 409 VERSION_NOT_PUBLISHED
// when the latest carries no Publication (the engine verifies the Publication it
// carries at start). It writes the response and returns false on refusal.
func (h *WorkflowHandler) admitRequestedVersion(w http.ResponseWriter, r *http.Request, found *workflow.InheritedWorkflow, version string) bool {
	if version == "" {
		return true
	}
	sv, err := workflow.ParseSemanticVersion(version)
	switch {
	case err != nil:
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "version is not a semantic version", "code": "INVALID_VERSION"})
	case found.Workflow.SemanticVersion.String() == sv.String() && found.Workflow.Publication == nil:
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{"error": "the version is not published", "code": "VERSION_NOT_PUBLISHED"})
	case found.Workflow.SemanticVersion.String() == sv.String():
		return true
	case !h.ownerHoldsVersion(r.Context(), found, *sv):
		h.sendJSON(w, http.StatusNotFound, map[string]interface{}{"error": "the version is not present", "code": "VERSION_NOT_FOUND"})
	default:
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{"error": "the version is not the latest version", "code": "VERSION_NOT_LATEST"})
	}
	return false
}

// ownerHoldsVersion reports whether the tenant that owns found holds version sv of it.
func (h *WorkflowHandler) ownerHoldsVersion(ctx context.Context, found *workflow.InheritedWorkflow, sv workflow.SemanticVersion) bool {
	vw, err := workflow.NewWorkflowStore(h.configStore, found.OwnerTenant).GetWorkflow(ctx, found.Workflow.Name, sv)
	return err == nil && vw != nil
}

// handleGetWorkflowExecutions handles GET /api/v1/workflows/{id}/executions
func (h *WorkflowHandler) handleGetWorkflowExecutions(w http.ResponseWriter, r *http.Request) {
	if h.engine == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}

	name := mux.Vars(r)["id"]
	if name == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name is required")
		return
	}

	nameForLog := logging.SanitizeLogValue(name)
	rs, ok := h.executionScopeForRequest(w, r)
	if !ok {
		return
	}
	all, err := h.engine.ListExecutions(r.Context(), rs.tenant)
	if err != nil {
		h.logger.Error("Failed to list workflow executions", "name", nameForLog, "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to retrieve executions")
		return
	}

	executions, ok := h.visibleExecutions(w, r, rs, name, all)
	if !ok {
		return
	}

	h.sendJSON(w, http.StatusOK, map[string]interface{}{
		"executions": executions,
		"count":      len(executions),
	})
}

// visibleExecutions filters all to the runs of name the request may read
// (executionVisible): runs whose definition owner is a holder of the name for the
// request, and the runs started through a share its owner has since withdrawn.
//
// Tenant isolation (Issue #4316): in the caller's own tenant a name the request cannot
// resolve is refused with 403 when runs of that name exist and none of them is visible,
// and answers an empty list when none exist, as before. In a targeted request both cases answer the 404 an unknown
// workflow gets, so the answer says nothing about runs in the target tenant. It writes
// the response and returns false when the request is refused.
func (h *WorkflowHandler) visibleExecutions(w http.ResponseWriter, r *http.Request, rs workflowRunScope, name string, all []*workflow.WorkflowExecution) ([]*workflow.WorkflowExecution, bool) {
	holders := h.executionHolders(r.Context(), rs, name)
	unresolved := holders.checked && len(holders.tenants) == 0
	if unresolved && rs.targeted {
		h.sendError(w, http.StatusNotFound, fmt.Sprintf("workflow %q not found", name))
		return nil, false
	}
	visible := []*workflow.WorkflowExecution{}
	named := false
	for _, ex := range all {
		named = named || ex.WorkflowName == name
		if executionVisible(ex, name, holders, rs) {
			visible = append(visible, ex)
		}
	}
	if unresolved && named && len(visible) == 0 {
		h.logger.Error("Tenant isolation check failed for workflow executions list", "name", logging.SanitizeLogValue(name))
		h.sendError(w, http.StatusForbidden, "access denied")
		return nil, false
	}
	return visible, true
}

// routeExecution is the execution a by-ID execution route acts on and the execution
// ID it was looked up by.
type routeExecution struct {
	execution *workflow.WorkflowExecution
	execID    string
}

// lookupRouteExecution loads the execution {exec_id} of workflow {id} in the tenant the
// request acts in, for the get and cancel routes. The workflow must resolve for that
// tenant along the same chain the run resolved it (tenant isolation). notFoundLog and
// isolationLog are the route's log messages. It writes the response and returns false
// when the request is refused.
func (h *WorkflowHandler) lookupRouteExecution(w http.ResponseWriter, r *http.Request, notFoundLog, isolationLog string) (*routeExecution, bool) {
	if h.engine == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return nil, false
	}

	vars := mux.Vars(r)
	name := vars["id"]
	execID := vars["exec_id"]

	if name == "" || execID == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name and execution ID are required")
		return nil, false
	}

	// Sequential-reassignment form required for CodeQL's ReplaceSanitizer to recognise
	// these values as sanitized (logging.SanitizeLogValue alone is not modelled by CodeQL).
	nameForLog := logging.SanitizeLogValue(name)
	nameForLog = strings.ReplaceAll(nameForLog, "\n", "_")
	nameForLog = strings.ReplaceAll(nameForLog, "\r", "_")
	execIDForLog := logging.SanitizeLogValue(execID)
	execIDForLog = strings.ReplaceAll(execIDForLog, "\n", "_")
	execIDForLog = strings.ReplaceAll(execIDForLog, "\r", "_")

	rs, ok := h.executionScopeForRequest(w, r)
	if !ok {
		return nil, false
	}
	execution, err := h.engine.GetExecution(r.Context(), rs.tenant, execID)
	if err != nil || execution == nil {
		h.executionLookupFailed(w, execID, notFoundLog, nameForLog, execIDForLog, err)
		return nil, false
	}

	if execution.WorkflowName != name {
		h.sendError(w, http.StatusNotFound, fmt.Sprintf("execution %q not found for workflow %q", execID, name))
		return nil, false
	}

	// Tenant isolation: the run's definition owner must be a holder of the name for
	// this request, so a same-named workflow of another tenant does not reach it.
	if !executionVisible(execution, name, h.executionHolders(r.Context(), rs, name), rs) {
		h.logger.Error(isolationLog, "name", nameForLog, "exec_id", execIDForLog)
		h.sendError(w, http.StatusForbidden, "access denied")
		return nil, false
	}
	return &routeExecution{execution: execution, execID: execID}, true
}

// handleGetExecution handles GET /api/v1/workflows/{id}/executions/{exec_id}
func (h *WorkflowHandler) handleGetExecution(w http.ResponseWriter, r *http.Request) {
	found, ok := h.lookupRouteExecution(w, r, "Execution not found", "Tenant isolation check failed for execution get")
	if !ok {
		return
	}
	h.sendJSON(w, http.StatusOK, found.execution)
}

// refuseCancel answers a cancel the engine did not do.
func (h *WorkflowHandler) refuseCancel(w http.ResponseWriter, workflowName, execID string, cancelErr error) {
	switch {
	case errors.Is(cancelErr, workflow.ErrExecutionNotFound):
		// A record read from the store has no live owner on this node: only the node
		// running the execution can cancel it.
		h.sendError(w, http.StatusNotFound, fmt.Sprintf("execution %q not found", execID))
	case errors.Is(cancelErr, workflow.ErrExecutionEnded):
		h.sendError(w, http.StatusConflict, "execution is already in a terminal state")
	case errors.Is(cancelErr, business.ErrApprovalAlreadyDecided):
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{
			"error": "the approval of the execution was decided or has expired; read the execution again",
			"code":  "EXECUTION_NOT_WAITING",
		})
	default:
		// Sequential-reassignment form required for CodeQL's ReplaceSanitizer to
		// recognise these values as sanitized, as in lookupRouteExecution.
		nameForLog := logging.SanitizeLogValue(workflowName)
		nameForLog = strings.ReplaceAll(nameForLog, "\n", "_")
		nameForLog = strings.ReplaceAll(nameForLog, "\r", "_")
		execIDForLog := logging.SanitizeLogValue(execID)
		execIDForLog = strings.ReplaceAll(execIDForLog, "\n", "_")
		execIDForLog = strings.ReplaceAll(execIDForLog, "\r", "_")
		h.logger.Error("Failed to cancel execution", "name", nameForLog, "exec_id", execIDForLog,
			"error", logging.SanitizeLogValue(cancelErr.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to cancel execution")
	}
}

// handleCancelExecution handles POST /api/v1/workflows/{id}/executions/{exec_id}/cancel
func (h *WorkflowHandler) handleCancelExecution(w http.ResponseWriter, r *http.Request) {
	// Pre-check existence before acting. CancelExecution returns nil for already-terminal
	// executions (it skips the cancel when Cancel func is nil) and a plain error string for
	// not-found — neither signal is suitable for HTTP status mapping, so we gate here.
	// Cross-tenant cancellation is refused by the lookup's tenant isolation check.
	found, ok := h.lookupRouteExecution(w, r, "Execution not found for cancel", "Tenant isolation check failed for execution cancel")
	if !ok {
		return
	}
	execution, execID := found.execution, found.execID

	// Reject already-terminal executions before calling CancelExecution.
	status := execution.GetStatus()
	if status == workflow.StatusCompleted || status == workflow.StatusFailed || status == workflow.StatusCancelled {
		h.sendError(w, http.StatusConflict, "execution is already in a terminal state")
		return
	}

	if cancelErr := h.engine.CancelExecution(execID); cancelErr != nil {
		h.refuseCancel(w, execution.WorkflowName, execID, cancelErr)
		return
	}

	h.sendJSON(w, http.StatusOK, map[string]interface{}{
		"cancelled": execID,
	})
}

// approvalView is the API shape of a workflow approval. It never carries the
// checkpoint reference or resume-claim state.
type approvalView struct {
	ApprovalID         string     `json:"approval_id"`
	WorkflowName       string     `json:"workflow_name"`
	ExecutionID        string     `json:"execution_id"`
	StepID             string     `json:"step_id"`
	StepName           string     `json:"step_name"`
	Message            string     `json:"message"`
	ApproverPermission string     `json:"approver_permission,omitempty"`
	RequestedBy        string     `json:"requested_by,omitempty"`
	Status             string     `json:"status"`
	RequestedAt        time.Time  `json:"requested_at"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	DecidedBy          string     `json:"decided_by,omitempty"`
	DecidedAt          *time.Time `json:"decided_at,omitempty"`
	Justification      string     `json:"justification,omitempty"`
}

func toApprovalView(a *business.WorkflowApproval) approvalView {
	v := approvalView{
		ApprovalID:         a.ApprovalID,
		WorkflowName:       a.WorkflowName,
		ExecutionID:        a.ExecutionID,
		StepID:             a.StepID,
		StepName:           a.StepName,
		Message:            a.Message,
		ApproverPermission: a.ApproverPermission,
		RequestedBy:        a.RequestedBy,
		Status:             a.Status,
		RequestedAt:        a.RequestedAt,
		DecidedBy:          a.DecidedBy,
		Justification:      a.Justification,
	}
	if !a.ExpiresAt.IsZero() {
		v.ExpiresAt = &a.ExpiresAt
	}
	if !a.DecidedAt.IsZero() {
		v.DecidedAt = &a.DecidedAt
	}
	return v
}

// ApprovalDecisionRequest is the body of POST /api/v1/workflows/approvals/{approval_id}/decision.
type ApprovalDecisionRequest struct {
	Decision      string `json:"decision"` // "approve" or "reject"
	Justification string `json:"justification"`
}

// maxApprovalDecisionBody bounds the decision request body.
const maxApprovalDecisionBody = 16 << 10

// approvalStore returns the engine's approval store, writing a 503 when the
// engine or its store is not available.
func (h *WorkflowHandler) approvalStore(w http.ResponseWriter) (business.ApprovalStore, bool) {
	if h.engine == nil || h.engine.ApprovalStore() == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow approvals not available")
		return nil, false
	}
	return h.engine.ApprovalStore(), true
}

// handleListApprovals handles GET /api/v1/workflows/approvals: the pending approvals of
// the caller's tenant, or of the tenant a tenant-scoped caller names with ?tenant=, oldest
// first. The tenant is resolved exactly as on the read and run routes
// (runScopeForRequest): the caller's own tenant or a descendant, the unknown-tenant 404
// for anything else, the ADR-025 crossing for a caller in the root tenant, and a refusal
// audited as workflow.target_refused under the caller's tenant. An approval is filed under
// the tenant its run executes in, so the operator who started a run in a client tenant
// lists and decides its approval this way.
func (h *WorkflowHandler) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	store, ok := h.approvalStore(w)
	if !ok {
		return
	}
	rs, ok := h.runScopeForRequest(w, r, workflowTargetRefusedAuditAction)
	if !ok {
		return
	}
	tenantID := rs.tenant
	pending, err := store.ListPending(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("Failed to list workflow approvals", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to list approvals")
		return
	}
	views := make([]approvalView, 0, len(pending))
	for _, a := range pending {
		views = append(views, toApprovalView(a))
	}
	h.sendJSON(w, http.StatusOK, map[string]interface{}{
		"approvals": views,
		"total":     len(views),
	})
}

// handleDecideApproval handles POST /api/v1/workflows/approvals/{approval_id}/decision.
// The route gate has already required workflow:approve at strong assurance. Here the
// approval is looked up only in the caller's tenant, or the tenant it names with
// ?tenant= (resolved as for the list), so a foreign approval is a 404; the gate's own
// approver_permission is checked, the run's initiator is refused, and the decision is
// recorded with a compare-and-set before the run is resumed.
func (h *WorkflowHandler) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	store, ok := h.approvalStore(w)
	if !ok {
		return
	}
	rs, ok := h.runScopeForRequest(w, r, workflowTargetRefusedAuditAction)
	if !ok {
		return
	}
	tenantID := rs.tenant
	approvalID := mux.Vars(r)["approval_id"]

	req, status, ok := h.decodeApprovalDecision(w, r)
	if !ok {
		return
	}
	rec, err := store.GetApproval(r.Context(), tenantID, approvalID)
	if err != nil {
		if errors.Is(err, business.ErrApprovalNotFound) {
			h.sendError(w, http.StatusNotFound, "approval not found")
			return
		}
		h.logger.Error("Failed to load workflow approval", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to load approval")
		return
	}
	principalID, ok := h.admitDecider(w, r, rec)
	if !ok {
		return
	}

	justification := strings.TrimSpace(req.Justification)
	at := time.Now().Truncate(time.Microsecond) // as every store keeps it
	err = store.DecideApproval(r.Context(), tenantID, approvalID, status, principalID, justification, at)
	// A caller who hangs up now does not keep a recorded decision out of the audit log.
	recorded, done := context.WithTimeout(context.WithoutCancel(r.Context()), decisionRecordTimeout)
	defer done()
	if err != nil && !decisionLanded(recorded, store, rec, principalID, status, at) {
		h.refuseDecision(w, err)
		return
	}
	h.emitApprovalDecisionAudit(recorded, rec, req.Decision, principalID, justification)

	h.resumeDecided(w, r, rec, req.Decision)
}

// decisionRecordTimeout bounds the read and the audit of a decision after its write.
const decisionRecordTimeout = 10 * time.Second

// decisionLanded reports whether a store holds a decision whose write answered an error. The
// run then goes by that decision, so it is audited and answered as made.
func decisionLanded(ctx context.Context, store business.ApprovalStore, rec *business.WorkflowApproval, principalID, status string, at time.Time) bool {
	cur, err := store.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
	return err == nil && cur.Status == status && cur.DecidedBy == principalID && cur.DecidedAt.Equal(at)
}

// resumeDecided resumes the run of rec after its decision was recorded, and answers the
// decision. The decision is durable: a resume that does not start now is not a failed
// decision, and engine recovery tries it again while the run can be resumed. The run of an
// approval that a controller of an earlier release left pending can be cancelled already:
// nothing resumes then, and the answer is a 409 that says so.
func (h *WorkflowHandler) resumeDecided(w http.ResponseWriter, r *http.Request, rec *business.WorkflowApproval, decision string) {
	exec, err := h.engine.ResumeFromApproval(r.Context(), rec.TenantID, rec.ApprovalID)
	if errors.Is(err, workflow.ErrRunOver) {
		h.logger.Warn("Decision on the approval of a workflow run that is over; nothing is resumed",
			"approval_id", logging.SanitizeLogValue(rec.ApprovalID),
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusConflict, "the run of this approval was cancelled or has ended; nothing is resumed")
		return
	}
	var executionStatus string
	if err != nil {
		h.logger.Warn("Workflow run was not resumed with the decision; recovery tries again while it can be resumed",
			"approval_id", logging.SanitizeLogValue(rec.ApprovalID),
			"error", logging.SanitizeLogValue(err.Error()))
	} else if exec != nil {
		executionStatus = string(exec.GetStatus())
	}
	h.sendJSON(w, http.StatusOK, map[string]interface{}{
		"approval_id":      rec.ApprovalID,
		"decision":         decision,
		"execution_id":     rec.ExecutionID,
		"resumed":          err == nil,
		"execution_status": executionStatus,
	})
}

// decodeApprovalDecision reads the decision body and maps the decision to the approval
// status it records. It writes a 400 and returns false for a body it cannot read or a
// decision other than "approve" and "reject".
func (h *WorkflowHandler) decodeApprovalDecision(w http.ResponseWriter, r *http.Request) (ApprovalDecisionRequest, string, bool) {
	var req ApprovalDecisionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxApprovalDecisionBody)).Decode(&req); err != nil {
		h.sendError(w, http.StatusBadRequest, "invalid request body")
		return req, "", false
	}
	switch req.Decision {
	case "approve":
		return req, business.ApprovalStatusApproved, true
	case "reject":
		return req, business.ApprovalStatusRejected, true
	}
	h.sendError(w, http.StatusBadRequest, `decision must be "approve" or "reject"`)
	return req, "", false
}

// admitDecider checks that the caller may decide rec: it holds the gate's own
// approver_permission, it is a named principal, the gate has not lapsed (even before
// ExpireDue swept it), and it did not start the run. It returns the principal ID, or
// writes the refusal and returns false.
func (h *WorkflowHandler) admitDecider(w http.ResponseWriter, r *http.Request, rec *business.WorkflowApproval) (string, bool) {
	if rec.ApproverPermission != "" && (h.holdsPermissionFn == nil || !h.holdsPermissionFn(r, rec.ApproverPermission)) {
		h.sendError(w, http.StatusForbidden, "caller lacks the permission this approval requires")
		return "", false
	}
	principalID, _ := r.Context().Value(ctxkeys.UserIDKey).(string)
	if principalID == "" {
		h.sendError(w, http.StatusForbidden, "decision requires an identified principal")
		return "", false
	}
	if !rec.ExpiresAt.IsZero() && !time.Now().Before(rec.ExpiresAt) {
		h.sendError(w, http.StatusConflict, "approval has expired")
		return "", false
	}
	if principalID == rec.RequestedBy {
		h.sendJSON(w, http.StatusForbidden, map[string]interface{}{
			"error": "the principal that started a run cannot approve it",
			"code":  "SELF_APPROVAL",
		})
		return "", false
	}
	return principalID, true
}

// refuseDecision answers a decision the store did not record: already decided is a 409,
// a vanished approval a 404, anything else a 500.
func (h *WorkflowHandler) refuseDecision(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, business.ErrApprovalAlreadyDecided):
		h.sendError(w, http.StatusConflict, "approval already decided")
	case errors.Is(err, business.ErrApprovalNotFound):
		h.sendError(w, http.StatusNotFound, "approval not found")
	default:
		h.logger.Error("Failed to record workflow approval decision", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to record decision")
	}
}

// emitApprovalDecisionAudit records who decided which approval, how, and why.
func (h *WorkflowHandler) emitApprovalDecisionAudit(ctx context.Context, rec *business.WorkflowApproval, decision, principalID, justification string) {
	if h.auditManager == nil {
		return
	}
	b := audit.NewEventBuilder().
		Tenant(rec.TenantID).
		Type(business.AuditEventAuthorization).
		Action("workflow.approval_decided").
		User(principalID, business.AuditUserTypeHuman).
		Resource("workflow_approval", logging.SanitizeLogValue(rec.ApprovalID), logging.SanitizeLogValue(rec.WorkflowName)).
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityMedium).
		Details(map[string]interface{}{
			"approval_id":   logging.SanitizeLogValue(rec.ApprovalID),
			"execution_id":  logging.SanitizeLogValue(rec.ExecutionID),
			"decision":      decision,
			"justification": logging.SanitizeLogValue(justification),
			"requested_by":  logging.SanitizeLogValue(rec.RequestedBy),
		})
	if err := h.auditManager.RecordEvent(ctx, b); err != nil {
		h.logger.Warn("Failed to emit approval decision audit event",
			"approval_id", logging.SanitizeLogValue(rec.ApprovalID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// sendJSON writes a JSON response with the given status code.
func (h *WorkflowHandler) sendJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		h.logger.Error("Failed to encode JSON response", "error", err)
	}
}

// sendError writes a JSON error response. A 503 (the request cannot be decided now)
// carries the code SERVICE_UNAVAILABLE, as the permission gate's own 503 does.
func (h *WorkflowHandler) sendError(w http.ResponseWriter, status int, message string) {
	body := map[string]interface{}{"error": message}
	if status == http.StatusServiceUnavailable {
		body["code"] = errCodeServiceUnavailable
	}
	h.sendJSON(w, status, body)
}

// errCodeServiceUnavailable is the code of a 503 answer: the request cannot be
// decided now (a store, the tenant tree or a verifier could not be read).
const errCodeServiceUnavailable = "SERVICE_UNAVAILABLE"
