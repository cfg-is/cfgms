// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// MSP-wide runs (ADR-036 Amendment 3 point 6, Epic #6490). A tenant-scoped caller runs
// its own tenant's workflow across several tenants of its subtree at once:
//
//	POST /api/v1/workflows/{id}/fanout          {"tenants":[...]} or {"all_clients":true}
//	GET  /api/v1/workflows/fanouts              the caller tenant's fan-outs, newest first
//	GET  /api/v1/workflows/fanouts/{fanout_id}  one fan-out with each run's live status
//
// A fan-out is one run per target tenant, each started through the same path as a
// targeted manual run (launchManualRun) and locked to that tenant alone; no run acts in
// two tenants. Every target is decided before anything starts, with the decision a
// targeted run gets (Server.workflowTarget); one refused target refuses the whole request
// with the unknown-tenant 404. A caller in the root tenant and a root-scoped caller cannot
// fan out: a run set never spans MSPs. The fan-out record (workflow.RunFanoutStore) is
// written under the caller's tenant before the first run starts and after each target is
// attempted.

const (
	// workflowFanoutAuditAction is the audit action of a fan-out, recorded under the
	// caller's tenant, and of a fan-out refused for its targets.
	workflowFanoutAuditAction = "workflow.fanout"

	// maxWorkflowFanoutBody bounds the fan-out request body. Its inputs and variables are
	// copied into every run (up to workflow.MaxRunFanoutTargets durable copies).
	maxWorkflowFanoutBody = 256 << 10

	// maxFanoutAuditRequested bounds the requested tenant values a denied fan-out records;
	// requested_count carries the full count. maxFanoutAuditValueBytes bounds each recorded
	// value (a tenant ID is a short token); a longer one is cut on a rune boundary and ends
	// with fanoutAuditTruncatedMark.
	maxFanoutAuditRequested  = 50
	maxFanoutAuditValueBytes = 128
	fanoutAuditTruncatedMark = "...(truncated)"

	// fanoutWriteTimeout replaces the server-wide write timeout for a fan-out response:
	// the runs start inside the request, one after another, which can outlast it.
	fanoutWriteTimeout = 5 * time.Minute

	// maxWorkflowFanoutList bounds the fan-out list.
	maxWorkflowFanoutList = 100

	errCodeFanoutUnavailable   = "FANOUT_UNAVAILABLE"
	errCodeFanoutInProgress    = "FANOUT_IN_PROGRESS"
	errCodeInvalidFanoutTarget = "INVALID_FANOUT_TARGETS"

	// fanoutReasonStartRefused is the reason code of a target whose start the engine
	// refused, and fanoutReasonTargetUnavailable of a target the caller may no longer act
	// in when its turn to start comes (it gets no run).
	fanoutReasonStartRefused      = "start_refused"
	fanoutReasonTargetUnavailable = "target_unavailable"
)

// WorkflowFanoutRequest is the body of POST /api/v1/workflows/{id}/fanout: exactly one of
// Tenants (explicit tenant IDs) and AllClients (every active direct child tenant of the caller's
// tenant), and the inputs and variables every run gets, as on execute.
type WorkflowFanoutRequest struct {
	Tenants    *[]string              `json:"tenants,omitempty"`
	AllClients *bool                  `json:"all_clients,omitempty"`
	Variables  map[string]interface{} `json:"variables,omitempty"`
	Inputs     map[string]interface{} `json:"inputs,omitempty"`
}

// fanoutTargetRequest is the target part of a fan-out request.
type fanoutTargetRequest struct {
	tenants    []string
	allClients bool
}

// fanoutTargetSet is a resolved fan-out: the caller's scope tenant, the stored target
// tenant IDs in request order, and the requested values (deduplicated) for the audit.
type fanoutTargetSet struct {
	caller    string
	targets   []string
	requested []string
}

// fanoutTargetOutcome is how target selection ended.
type fanoutTargetOutcome int

const (
	// fanoutTargetsResolved: every target may be acted in.
	fanoutTargetsResolved fanoutTargetOutcome = iota
	// fanoutTargetsUnavailable: the caller is root-scoped or lives in the root tenant.
	fanoutTargetsUnavailable
	// fanoutTargetsInvalid: no target, or more than workflow.MaxRunFanoutTargets.
	fanoutTargetsInvalid
	// fanoutTargetsRefused: a target is outside the caller's subtree or unknown; the
	// unknown-tenant 404 is written.
	fanoutTargetsRefused
	// fanoutTargetsAnswered: another refusal (503) is written.
	fanoutTargetsAnswered
)

// fanoutStarter starts one target's run: launchManualRun in production.
type fanoutStarter func(ctx context.Context, principal *Principal, run manualRun, values map[string]interface{}) (*workflow.WorkflowExecution, error)

// SetFanoutTargetResolution wires how a fan-out's targets are selected
// (Server.selectFanoutTargets) and how one target is decided again when its run starts
// and when the follow route reads it (Server.fanoutTargetStillAllowed). While either is
// unset, a fan-out is refused with 503 and the follow route reads no live state.
func (h *WorkflowHandler) SetFanoutTargetResolution(
	selectTargets func(w http.ResponseWriter, r *http.Request, req fanoutTargetRequest) (fanoutTargetSet, fanoutTargetOutcome),
	stillAllowed func(r *http.Request, own, target string) bool,
) {
	h.fanoutTargetsFn = selectTargets
	h.fanoutRecheckFn = stillAllowed
}

// fanoutTargetAllowed decides target again for a caller scoped to own.
func (h *WorkflowHandler) fanoutTargetAllowed(r *http.Request, own, target string) bool {
	return h.fanoutRecheckFn != nil && h.fanoutRecheckFn(r, own, target)
}

// registerFanoutRoutes registers the fan-out routes on the workflow subrouter. They must
// precede /{id}, so "fanouts" is never read as a workflow name. Starting a fan-out is
// workflow:execute, exactly as /{id}/execute; the reads are workflow:read.
func (h *WorkflowHandler) registerFanoutRoutes(router *mux.Router, wrap func(action string, fn http.HandlerFunc) http.Handler) {
	router.Handle("/fanouts", wrap("read", h.handleListFanouts)).Methods(http.MethodGet)
	router.Handle("/fanouts/{fanout_id}", wrap("read", h.handleGetFanout)).Methods(http.MethodGet)
	router.Handle("/{id}/fanout", wrap("execute", h.handleFanoutWorkflow)).Methods(http.MethodPost)
}

// fanoutStore is the fan-out record store over the handler's config store.
func (h *WorkflowHandler) fanoutStore() *workflow.RunFanoutStore {
	return workflow.NewRunFanoutStore(h.configStore, h.logger)
}

// newFanoutID returns a random fan-out ID: "fo_" and 128 random bits in hex.
func newFanoutID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "fo_" + hex.EncodeToString(b[:]), nil
}

// handleFanoutWorkflow handles POST /api/v1/workflows/{id}/fanout.
func (h *WorkflowHandler) handleFanoutWorkflow(w http.ResponseWriter, r *http.Request) {
	h.serveFanout(w, r, h.launchManualRun)
}

// serveFanout starts a fan-out: the caller's own latest version of {id}, one run per
// target through start. Every refusal happens before anything starts: 401 without an
// acting principal, 400 for the body and the target count, 409 FANOUT_UNAVAILABLE for a
// root-scoped or root-tenant caller, the unknown-tenant 404 for a target outside the
// caller's subtree, 404 (or 409 for an ambiguous name, as on execute) for a workflow the
// caller's tenant does not hold, 400 for inputs invalid for every run. A target whose
// start is then refused is recorded as refused and does not stop the others.
func (h *WorkflowHandler) serveFanout(w http.ResponseWriter, r *http.Request, start fanoutStarter) {
	name, principal, ok := h.beginFanout(w, r)
	if !ok {
		return
	}
	req, ok := h.decodeFanoutRequest(w, r)
	if !ok {
		return
	}
	set, ok := h.selectFanout(w, r, principal, name, req)
	if !ok {
		return
	}
	release, ok := h.claimFanoutSlot(w, r, principal, name, set.caller)
	if !ok {
		return
	}
	// The guard is released once the starts are done and the record is stored, before
	// the response is written, so a client that stalls on reading its answer holds no
	// colleague off; the deferred call covers a refusal and a panic. It runs once.
	var releaseOnce sync.Once
	releaseGuard := func() { releaseOnce.Do(release) }
	defer releaseGuard()
	plan, ok := h.planFanout(w, r, principal, name, set, req)
	if !ok {
		return
	}
	h.runFanout(r.WithContext(context.WithoutCancel(r.Context())), plan, start)
	releaseGuard()
	h.sendJSON(w, http.StatusAccepted, fanoutStartResponse{
		FanoutID: plan.record.ID, WorkflowName: plan.record.WorkflowName, Version: plan.record.Version,
		OriginTenant: plan.record.OriginTenant, StartedAt: plan.record.StartedAt, Targets: plan.record.Targets,
	})
}

// beginFanout moves the response's write deadline (the runs start inside the request,
// and the wrappers in front of the handler unwrap to the connection) and checks what
// every fan-out needs first: the engine and its wiring, a workflow name and an acting
// principal. It writes the refusal and returns false otherwise.
func (h *WorkflowHandler) beginFanout(w http.ResponseWriter, r *http.Request) (string, *Principal, bool) {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(fanoutWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		h.logger.Warn("Could not extend the write deadline for a workflow fan-out", "error", logging.SanitizeLogValue(err.Error()))
	}
	if h.engine == nil || h.configStore == nil || h.fanoutTargetsFn == nil || h.fanoutRecheckFn == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return "", nil, false
	}
	name := mux.Vars(r)["id"]
	if name == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name is required")
		return "", nil, false
	}
	principal, ok := h.requireActingPrincipal(w, r)
	return name, principal, ok
}

// fanoutStartResponse is the 202 answer to a fan-out: each target in request order (for
// all_clients, by tenant ID) with its outcome.
type fanoutStartResponse struct {
	FanoutID     string                     `json:"fanout_id"`
	WorkflowName string                     `json:"workflow_name"`
	Version      string                     `json:"version"`
	OriginTenant string                     `json:"origin_tenant"`
	StartedAt    time.Time                  `json:"started_at"`
	Targets      []workflow.RunFanoutTarget `json:"targets"`
}

// decodeFanoutRequest reads the fan-out body strictly: one JSON object, no unknown
// field, and exactly one of tenants and all_clients (true). It writes a 400 otherwise; a
// body with the wrong target shape is audited as a denied fan-out.
func (h *WorkflowHandler) decodeFanoutRequest(w http.ResponseWriter, r *http.Request) (*WorkflowFanoutRequest, bool) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWorkflowFanoutBody))
	dec.DisallowUnknownFields()
	var req WorkflowFanoutRequest
	err := dec.Decode(&req)
	if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("more than one JSON value")
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.sendError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			h.sendError(w, http.StatusBadRequest, "invalid JSON payload")
		}
		return nil, false
	}
	if (req.Tenants == nil) == (req.AllClients == nil) || (req.AllClients != nil && !*req.AllClients) {
		principal, _ := actingPrincipal(r)
		h.auditRefusedFanout(r, principal, mux.Vars(r)["id"], nil, "invalid_targets")
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error": `name the target tenants with exactly one of "tenants" and "all_clients": true`,
			"code":  errCodeInvalidFanoutTarget,
		})
		return nil, false
	}
	return &req, true
}

// targets is the target part of req.
func (req *WorkflowFanoutRequest) targets() fanoutTargetRequest {
	if req.Tenants != nil {
		return fanoutTargetRequest{tenants: *req.Tenants}
	}
	return fanoutTargetRequest{allClients: true}
}

// selectFanout selects the targets of req through fanoutTargetsFn and answers what it
// refuses: 409 for a caller that cannot fan out, 400 for a target count out of bounds,
// and, for a refused target, the 404 fanoutTargetsFn wrote plus one denied audit event
// under the caller's tenant. Nothing has started when it returns false.
func (h *WorkflowHandler) selectFanout(w http.ResponseWriter, r *http.Request, principal *Principal, name string, req *WorkflowFanoutRequest) (fanoutTargetSet, bool) {
	set, outcome := h.fanoutTargetsFn(w, r, req.targets())
	switch outcome {
	case fanoutTargetsResolved:
		return set, true
	case fanoutTargetsUnavailable:
		h.auditRefusedFanout(r, principal, name, nil, "fanout_unavailable")
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{
			"error": "a fan-out runs across the tenants below the caller's own tenant; name one tenant at a time with ?tenant= on execute",
			"code":  errCodeFanoutUnavailable,
		})
	case fanoutTargetsInvalid:
		h.auditRefusedFanout(r, principal, name, set.requested, "invalid_targets")
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error": "a fan-out needs between 1 and 200 target tenants",
			"code":  errCodeInvalidFanoutTarget,
		})
	case fanoutTargetsRefused:
		h.auditRefusedFanout(r, principal, name, set.requested, "target_tenant_refused")
	}
	return fanoutTargetSet{}, false
}

// fanoutPlan is a fan-out ready to start: the acting principal, the version every run
// runs (owned by the caller's tenant), the values every run gets, and the record.
type fanoutPlan struct {
	principal *Principal
	caller    string
	vw        *workflow.VersionedWorkflow
	values    map[string]interface{}
	record    *workflow.RunFanout
}

// planFanout resolves the workflow — the caller's own tenant's latest version of name,
// exactly what a targeted run with ?origin=<caller tenant> resolves — checks the inputs
// once for every run, and stores the record with every target pending before anything
// starts. It writes the refusal and returns false otherwise.
func (h *WorkflowHandler) planFanout(w http.ResponseWriter, r *http.Request, principal *Principal, name string, set fanoutTargetSet, req *WorkflowFanoutRequest) (*fanoutPlan, bool) {
	found, err := h.resolveInChain(r.Context(), workflow.LookupChain{Own: []string{set.caller}}, name, set.caller)
	if err != nil {
		h.sendResolveError(w, name, err)
		return nil, false
	}
	values := ExecuteWorkflowRequest{Variables: req.Variables, Inputs: req.Inputs}.suppliedValues()
	if _, err := found.Workflow.ResolveInputs(values); err != nil {
		h.auditRefusedFanout(r, principal, name, set.targets, "invalid_inputs")
		h.refuseManualRunStart(w, name, err)
		return nil, false
	}
	id, err := newFanoutID()
	if err != nil {
		h.logger.Error("Failed to generate a workflow fan-out id", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to start workflow fan-out")
		return nil, false
	}
	record := &workflow.RunFanout{
		ID: id, WorkflowName: found.Workflow.Name, Version: found.Workflow.SemanticVersion.String(), OriginTenant: set.caller,
		StartedBy: runInitiatorFor(principal), StartedAt: time.Now().UTC(), State: workflow.RunFanoutStarting,
		Targets: make([]workflow.RunFanoutTarget, 0, len(set.targets)),
	}
	for _, target := range set.targets {
		record.Targets = append(record.Targets, workflow.RunFanoutTarget{TenantID: target, Status: workflow.RunFanoutTargetPending})
	}
	if err := h.fanoutStore().Put(r.Context(), record); err != nil {
		h.logger.Error("Failed to store the workflow fan-out record", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to start workflow fan-out")
		return nil, false
	}
	return &fanoutPlan{principal: principal, caller: set.caller, vw: found.Workflow, values: values, record: record}, true
}

// runFanout starts one run per target, one after another, each locked to its target
// tenant: the version the caller's tenant owns, the caller's run record with the fan-out
// ID, audited by workflow.run under the target. Each target is decided again right before
// its start (fanoutTargetAllowed): one the caller may no longer act in is recorded refused
// with target_unavailable and gets no run. The record is stored after each attempt, so a
// controller that stops midway leaves the attempted targets recorded and the rest
// pending, and finally marked complete; a failed store write is logged and never stops
// the remaining targets. workflow.fanout is recorded under the caller's tenant last. r
// carries a context detached from the client's cancellation.
func (h *WorkflowHandler) runFanout(r *http.Request, plan *fanoutPlan, start fanoutStarter) {
	ctx := r.Context()
	store := h.fanoutStore()
	for i := range plan.record.Targets {
		target := &plan.record.Targets[i]
		if !h.fanoutTargetAllowed(r, plan.caller, target.TenantID) {
			target.Status, target.Reason = workflow.RunFanoutTargetRefused, fanoutReasonTargetUnavailable
			h.logger.Warn("Workflow fan-out target is no longer available; not started",
				"fanout_id", logging.RedactedID(plan.record.ID),
				"tenant_id", logging.RedactedID(target.TenantID))
			h.storeFanoutProgress(ctx, store, plan.record)
			continue
		}
		run := manualRun{
			scope: workflowRunScope{tenant: target.TenantID, ceiling: plan.caller, origin: plan.caller,
				targeted: target.TenantID != plan.caller, caller: plan.caller},
			vw: plan.vw, owner: plan.caller, fanoutID: plan.record.ID,
		}
		execution, err := start(ctx, plan.principal, run, deepCopyValues(plan.values))
		recordFanoutOutcome(target, execution, err)
		if err != nil {
			h.logger.Warn("Workflow fan-out target start refused",
				"fanout_id", logging.RedactedID(plan.record.ID),
				"tenant_id", logging.RedactedID(target.TenantID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		h.storeFanoutProgress(ctx, store, plan.record)
	}
	plan.record.State = workflow.RunFanoutComplete
	h.storeFanoutProgress(ctx, store, plan.record)
	h.auditFanout(ctx, plan)
}

// deepCopyValues copies values down to every nested object and array (the shapes a
// decoded JSON body holds), so no run shares any map or slice with another run running
// at the same time.
func deepCopyValues(values map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(values))
	for k, v := range values {
		out[k] = deepCopyValue(v)
	}
	return out
}

// deepCopyValue copies one decoded JSON value; scalars are returned as they are.
func deepCopyValue(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		return deepCopyValues(t)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, e := range t {
			out[i] = deepCopyValue(e)
		}
		return out
	}
	return v
}

// claimFanoutSlot lets one fan-out at a time be started per caller tenant in this
// controller process: a second request while one is starting answers 409
// FANOUT_IN_PROGRESS, is audited as denied and starts nothing. The guard bounds work in
// this process only; it holds no data. It returns the release function.
func (h *WorkflowHandler) claimFanoutSlot(w http.ResponseWriter, r *http.Request, principal *Principal, name, caller string) (func(), bool) {
	if _, busy := h.fanoutsStarting.LoadOrStore(caller, struct{}{}); busy {
		h.auditRefusedFanout(r, principal, name, nil, "fanout_in_progress")
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{
			"error": "a fan-out of this tenant is being started; try again when it has answered",
			"code":  errCodeFanoutInProgress,
		})
		return nil, false
	}
	return func() { h.fanoutsStarting.Delete(caller) }, true
}

// recordFanoutOutcome sets target's outcome from its start: started with the execution,
// or refused with a reason code and the failed execution the engine recorded, if any.
func recordFanoutOutcome(target *workflow.RunFanoutTarget, execution *workflow.WorkflowExecution, err error) {
	if execution != nil {
		target.ExecutionID = execution.ID
	}
	if err == nil {
		target.Status = workflow.RunFanoutTargetStarted
		return
	}
	target.Status = workflow.RunFanoutTargetRefused
	target.Reason = fanoutReasonStartRefused
}

// storeFanoutProgress stores record, logging a failure.
func (h *WorkflowHandler) storeFanoutProgress(ctx context.Context, store *workflow.RunFanoutStore, record *workflow.RunFanout) {
	if err := store.Put(ctx, record); err != nil {
		h.logger.Error("Failed to update the workflow fan-out record",
			"fanout_id", logging.RedactedID(record.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// auditFanout records one workflow.fanout event under the caller's tenant: the actor, the
// workflow and version, and each target with its outcome. It is a success when every
// target started.
func (h *WorkflowHandler) auditFanout(ctx context.Context, plan *fanoutPlan) {
	targets := make([]interface{}, 0, len(plan.record.Targets))
	result := business.AuditResultSuccess
	for _, t := range plan.record.Targets {
		entry := map[string]interface{}{"tenant_id": t.TenantID, "status": string(t.Status)}
		if t.ExecutionID != "" {
			entry["execution_id"] = t.ExecutionID
		}
		if t.Reason != "" {
			entry["reason"] = t.Reason
			result = business.AuditResultFailure
		}
		targets = append(targets, entry)
	}
	h.recordWorkflowAudit(ctx, workflowFanoutAuditAction, plan.caller, plan.principal, plan.vw.Name, result, map[string]interface{}{
		"fanout_id":        plan.record.ID,
		"workflow_name":    logging.SanitizeLogValue(plan.vw.Name),
		"workflow_version": plan.record.Version,
		"permissions_of":   string(workflow.RunAuthorityCaller),
		"started_by_kind":  string(plan.record.StartedBy.Kind),
		"targets":          targets,
	})
}

// auditRefusedFanout records a denied workflow.fanout under the caller's own tenant for a
// fan-out refused for its targets. The requested values are sanitized, and the entry
// never says which of them exist.
func (h *WorkflowHandler) auditRefusedFanout(r *http.Request, principal *Principal, name string, requested []string, reason string) {
	callerTenant, _ := callerOwnTenant(r.Context())
	if callerTenant == "" && h.rootTenantFn != nil {
		// A root-scoped caller carries no tenant; its refusal is filed under the root tenant.
		callerTenant = h.rootTenantFn(r.Context())
	}
	listed := requested
	if len(listed) > maxFanoutAuditRequested {
		listed = listed[:maxFanoutAuditRequested]
	}
	safe := make([]interface{}, 0, len(listed))
	for _, v := range listed {
		safe = append(safe, boundedAuditValue(logging.SanitizeLogValue(v)))
	}
	h.recordWorkflowAudit(r.Context(), workflowFanoutAuditAction, callerTenant, principal, name, business.AuditResultDenied, map[string]interface{}{
		"workflow_name":     logging.SanitizeLogValue(name),
		"requested_tenants": safe,
		"requested_count":   len(requested),
		"reason":            reason,
	})
}

// boundedAuditValue is v cut to maxFanoutAuditValueBytes on a rune boundary, ending with
// fanoutAuditTruncatedMark when it was cut.
func boundedAuditValue(v string) string {
	if len(v) <= maxFanoutAuditValueBytes {
		return v
	}
	cut := maxFanoutAuditValueBytes - len(fanoutAuditTruncatedMark)
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut] + fanoutAuditTruncatedMark
}

// fanoutCallerTenant is the scope tenant of a tenant-scoped caller, the only tenant whose
// fan-out records it reads.
func fanoutCallerTenant(r *http.Request) (string, bool) {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if !scope.IsTenant() || scope.Path() == "" {
		return "", false
	}
	return scope.Path(), true
}

// fanoutExecutionView is the live state of one target's execution.
type fanoutExecutionView struct {
	Status    workflow.ExecutionStatus `json:"status"`
	StartTime time.Time                `json:"start_time"`
	EndTime   *time.Time               `json:"end_time,omitempty"`
	Error     string                   `json:"error,omitempty"`
}

// fanoutTargetView is one target of a fan-out with the live state of its execution.
type fanoutTargetView struct {
	workflow.RunFanoutTarget
	Execution *fanoutExecutionView `json:"execution,omitempty"`
}

// fanoutView is a fan-out record with each target's live execution state.
type fanoutView struct {
	*workflow.RunFanout
	Targets []fanoutTargetView `json:"targets"`
}

// handleGetFanout handles GET /api/v1/workflows/fanouts/{fanout_id}: the caller tenant's
// fan-out record and, per target with an execution, that execution's live state read in
// the target tenant. Another tenant's record, a malformed ID and an unknown ID all answer
// the same 404; the ID shape is checked before any store read.
func (h *WorkflowHandler) handleGetFanout(w http.ResponseWriter, r *http.Request) {
	if h.engine == nil || h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}
	notFound := func() { h.sendError(w, http.StatusNotFound, "workflow fan-out not found") }
	id := mux.Vars(r)["fanout_id"]
	own, ok := fanoutCallerTenant(r)
	if !ok || !workflow.ValidRunFanoutID(id) {
		notFound()
		return
	}
	record, err := h.fanoutStore().Get(r.Context(), own, id)
	if errors.Is(err, workflow.ErrRunFanoutNotFound) {
		notFound()
		return
	}
	if err != nil {
		h.logger.Error("Failed to read workflow fan-out", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to read workflow fan-out")
		return
	}
	view := fanoutView{RunFanout: record, Targets: make([]fanoutTargetView, 0, len(record.Targets))}
	for _, t := range record.Targets {
		tv := fanoutTargetView{RunFanoutTarget: t}
		if h.fanoutTargetAllowed(r, own, t.TenantID) {
			tv.Execution = h.fanoutExecution(r.Context(), record.ID, t)
		}
		view.Targets = append(view.Targets, tv)
	}
	h.sendJSON(w, http.StatusOK, view)
}

// fanoutExecution reads the live state of target's execution in the target tenant. It is
// shown only when the execution is that fan-out's run in that tenant; a missing or
// unreadable execution is omitted.
func (h *WorkflowHandler) fanoutExecution(ctx context.Context, fanoutID string, target workflow.RunFanoutTarget) *fanoutExecutionView {
	if target.ExecutionID == "" {
		return nil
	}
	ex, err := h.engine.GetExecution(ctx, target.TenantID, target.ExecutionID)
	if err != nil || ex == nil || ex.TenantID != target.TenantID || ex.Record == nil || ex.Record.FanoutID != fanoutID {
		if err != nil && !errors.Is(err, workflow.ErrExecutionNotFound) {
			h.logger.Warn("Workflow fan-out execution could not be read",
				"fanout_id", logging.RedactedID(fanoutID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return nil
	}
	return &fanoutExecutionView{Status: ex.GetStatus(), StartTime: ex.StartTime, EndTime: ex.GetEndTime(), Error: ex.GetError()}
}

// handleListFanouts handles GET /api/v1/workflows/fanouts: the caller tenant's fan-out
// records, newest first, at most maxWorkflowFanoutList, without live state. A caller
// without a tenant scope has none.
func (h *WorkflowHandler) handleListFanouts(w http.ResponseWriter, r *http.Request) {
	if h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return
	}
	records := []*workflow.RunFanout{}
	if own, ok := fanoutCallerTenant(r); ok {
		listed, err := h.fanoutStore().List(r.Context(), own, maxWorkflowFanoutList)
		if err != nil {
			h.logger.Error("Failed to list workflow fan-outs", "error", logging.SanitizeLogValue(err.Error()))
			h.sendError(w, http.StatusInternalServerError, "failed to list workflow fan-outs")
			return
		}
		records = listed
	}
	h.sendJSON(w, http.StatusOK, map[string]interface{}{"fanouts": records, "count": len(records)})
}

// selectFanoutTargets selects a fan-out's targets for the request's caller. Only a
// tenant-scoped caller that does not live in the root tenant may fan out
// (fanoutTargetsUnavailable otherwise); when the root question cannot be decided it fails
// closed with 503, as a targeted run does. The candidates are the named tenants,
// deduplicated in request order, or every active direct child of the caller's tenant
// sorted by ID; between 1 and workflow.MaxRunFanoutTargets of them (fanoutTargetsInvalid
// otherwise). Each is then decided as a targeted run's ?tenant= is (workflowTarget): one
// refusal writes the unknown-tenant 404 for the whole request.
func (s *Server) selectFanoutTargets(w http.ResponseWriter, r *http.Request, req fanoutTargetRequest) (fanoutTargetSet, fanoutTargetOutcome) {
	own, ok := fanoutCallerTenant(r)
	if !ok {
		return fanoutTargetSet{}, fanoutTargetsUnavailable
	}
	inRoot, err := s.callerInRootTenant(r.Context(), own)
	if err != nil {
		s.logger.Error("Workflow fan-out refused: the caller's tenant could not be resolved",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Tenant resolution is temporarily unavailable", "SERVICE_UNAVAILABLE")
		return fanoutTargetSet{}, fanoutTargetsAnswered
	}
	if inRoot {
		return fanoutTargetSet{}, fanoutTargetsUnavailable
	}
	candidates, err := s.fanoutCandidates(r.Context(), own, req)
	if err != nil {
		s.logger.Error("Workflow fan-out refused: the client tenants could not be listed",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Tenant resolution is temporarily unavailable", "SERVICE_UNAVAILABLE")
		return fanoutTargetSet{}, fanoutTargetsAnswered
	}
	set := fanoutTargetSet{caller: own, requested: candidates}
	if len(candidates) == 0 || len(candidates) > workflow.MaxRunFanoutTargets {
		return set, fanoutTargetsInvalid
	}
	targets, ok := s.decideFanoutTargets(r, own, candidates)
	if !ok {
		s.writeTenantNotFound(w)
		return set, fanoutTargetsRefused
	}
	set.targets = targets
	return set, fanoutTargetsResolved
}

// fanoutCandidates is the named tenants deduplicated in request order, or every active
// direct child of own sorted by ID.
func (s *Server) fanoutCandidates(ctx context.Context, own string, req fanoutTargetRequest) ([]string, error) {
	if !req.allClients {
		return dedupe(req.tenants), nil
	}
	if s.tenantManager == nil {
		return nil, errors.New("tenant manager is not wired")
	}
	children, err := s.tenantManager.ListTenants(ctx, &business.TenantFilter{ParentID: own})
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(children))
	for _, child := range children {
		// Only an active client is a target of all_clients: a suspended (or otherwise
		// non-active) client gets no run and is not listed.
		if child != nil && child.ID != "" && child.Status == business.TenantStatusActive {
			ids = append(ids, child.ID)
		}
	}
	sort.Strings(ids)
	return dedupe(ids), nil
}

// decideFanoutTargets decides every candidate for a caller scoped to own that does not
// live in the root tenant: its own tenant needs no lookup, as in selectRunTarget; any
// other must be allowed by workflowTarget. It returns the stored IDs, deduplicated in
// order, or false at the first refusal.
func (s *Server) decideFanoutTargets(r *http.Request, own string, candidates []string) ([]string, bool) {
	targets := make([]string, 0, len(candidates))
	for _, c := range candidates {
		stored := own
		if c != own {
			var decision tenantAuthDecision
			if stored, decision = s.workflowTarget(r, false, c); decision != tenantAuthAllowed {
				return nil, false
			}
		}
		if !slices.Contains(targets, stored) {
			targets = append(targets, stored)
		}
	}
	return targets, true
}

// fanoutTargetStillAllowed decides one target of a fan-out started by a caller scoped to
// own again, with the decision the fan-out made when it was requested
// (decideFanoutTargets): its own tenant needs no lookup; any other target must still be
// allowed by workflowTarget, under the same stored ID.
func (s *Server) fanoutTargetStillAllowed(r *http.Request, own, target string) bool {
	if target == own {
		return true
	}
	stored, decision := s.workflowTarget(r, false, target)
	return decision == tenantAuthAllowed && stored == target
}

// dedupe returns values without repeats, in first-seen order.
func dedupe(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
