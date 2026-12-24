// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	automationActionWorkflowRun = "automation.workflow.run"

	// automationArtifactKindExecution is the artifact kind under which a run records
	// the workflow executions it started.
	automationArtifactKindExecution = "workflow_execution"

	// automationWorkflowBodyMaxBytes bounds the request body of a workflow start.
	automationWorkflowBodyMaxBytes = 64 << 10
	// automationWorkflowMaxInputs bounds how many inputs one start may supply.
	automationWorkflowMaxInputs = 64
	// automationWorkflowInputMaxLen bounds the encoded size of one input value.
	automationWorkflowInputMaxLen = 4096
)

// AutomationWorkflowRunRequest starts one workflow version. Version is required: there
// is no "latest" for a grant. Inputs are the values for the workflow's declared inputs
// and nothing else; the restricted mode, the run, the grant and the ceiling are never
// request fields (an unknown field is refused).
type AutomationWorkflowRunRequest struct {
	Version string                 `json:"version"`
	Inputs  map[string]interface{} `json:"inputs"`
}

// AutomationWorkflowRunResponse describes the execution a grant started. OwnerTenant is
// the tenant whose library holds the workflow; it differs from TenantID for an inherited
// workflow, while the execution itself belongs to TenantID.
type AutomationWorkflowRunResponse struct {
	ExecutionID  string `json:"execution_id"`
	TenantID     string `json:"tenant_id"`
	OwnerTenant  string `json:"owner_tenant"`
	WorkflowName string `json:"workflow_name"`
	Version      string `json:"version"`
	ApprovalHash string `json:"approval_hash"`
	Status       string `json:"status"`
}

// workflowRunEvidence is what the audit record of a workflow call names: the workflow
// as far as it was resolved and evaluated when the call ended.
type workflowRunEvidence struct {
	name         string
	version      string
	approvalHash string
	owner        string
}

func (e *workflowRunEvidence) details() []auditDetail {
	return []auditDetail{
		{Key: "workflow_name", Value: e.name},
		{Key: "workflow_version", Value: e.version},
		{Key: "approval_hash", Value: e.approvalHash},
		{Key: "workflow_owner_tenant", Value: e.owner},
	}
}

// automationWorkflowEnv is what the workflow routes need from the server.
type automationWorkflowEnv struct {
	handler   *WorkflowHandler
	evaluator *ContentApprovalEvaluator
}

// workflowHandlerOrNil returns the wired workflow handler, or nil while the workflow
// engine is not wired.
func (s *Server) workflowHandlerOrNil() *WorkflowHandler {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.workflowHandler
}

// automationWorkflowEnv gathers the engine, the workflow store and the approval
// evaluator the workflow routes depend on. An error means a dependency is not wired.
func (s *Server) automationWorkflowEnv() (*automationWorkflowEnv, error) {
	h := s.workflowHandlerOrNil()
	if h == nil || h.engine == nil || h.configStore == nil {
		return nil, errors.New("the workflow engine is not wired")
	}
	if s.tenantManager == nil {
		return nil, errors.New("tenant manager is not wired")
	}
	ev, err := NewContentApprovalEvaluator(s.ContentApprovalStore(),
		NewConfigServiceTrustedKeyResolver(s.configService))
	if err != nil {
		return nil, err
	}
	return &automationWorkflowEnv{handler: h, evaluator: ev.WithWorkflowPublicationVerifier(s.VerifyWorkflowPublication).WithScriptRunResolver(s.ResolveScriptRunVersion)}, nil
}

// auditWorkflowCall records one outcome of a workflow route under the grant, run and
// event, naming the workflow evidence.
func (s *Server) auditWorkflowCall(ctx context.Context, run *RunBinding, result business.AuditResult, ev *workflowRunEvidence, extra ...auditDetail) {
	details := append(ev.details(), extra...)
	s.emitAutomationAudit(ctx, run.GrantID, run.ID, run.TenantID, run.GrantTenantID, run.EventRef,
		automationActionWorkflowRun, result, details...)
}

// refuseWorkflowRun audits a refused workflow start with its reason and answers it.
func (s *Server) refuseWorkflowRun(w http.ResponseWriter, r *http.Request, run *RunBinding, ev *workflowRunEvidence, status int, message, code, reason string) {
	s.auditWorkflowCall(r.Context(), run, business.AuditResultDenied, ev,
		auditDetail{Key: "reason", Value: reason}, auditDetail{Key: "code", Value: code})
	s.writeErrorResponse(w, status, message, code)
}

// workflowRunGuard is the run guard handed to the engine: the run is live and its grant
// is neither revoked nor expired. The engine calls it before every step, so a revocation
// or an end reaches a running workflow at its next step. It re-reads the durable stores
// on every call.
func (s *Server) workflowRunGuard(run *RunBinding) workflow.RunGuard {
	return func(ctx context.Context) error { return s.automationRunGuard(ctx, run.ID, run.GrantID) }
}

// ResumeRunGuard rebuilds the run guard of a grant-bound run that resumes after an
// approval gate (workflow.WithResumeGuard): the same guard the start used, over the
// automation run and grant the run was bound to. The stored run must be the run the
// checkpoint names: opened in the approval's tenant, by the grant, whose tenant is the
// ceiling the checkpoint carries. The automation run must still be open (its lifetime is
// MaxAutomationRunLifetime) and the grant valid, or the first step of the resumed tail is
// refused. It refuses to build a guard when the automation stores are not wired.
func (s *Server) ResumeRunGuard(ctx context.Context, run workflow.RestrictedRun, tenantID string) (workflow.RunGuard, error) {
	if s.grantStoreOrNil() == nil || s.automationRunStore() == nil {
		return nil, errors.New("automation stores are not wired")
	}
	stored, err := s.automationRunStore().findByID(ctx, run.RunID)
	if err != nil || stored.TenantID != tenantID || stored.GrantTenantID != run.Ceiling || stored.GrantID != run.GrantID {
		return nil, errors.New("the checkpoint's automation run does not match the stored run")
	}
	return func(ctx context.Context) error { return s.automationRunGuard(ctx, run.RunID, run.GrantID) }, nil
}

// EndResumedRun ends the automation run a grant-bound execution belonged to once its
// resumed tail reached a terminal status or its approval failed
// (workflow.WithRunBindingEnd), so the run stops holding one of its grant's open-run
// slots. Only a run a trigger opened is ended here: the client of a REST-route run owns
// that run and ends it itself. Ending an ended run changes nothing; a failure is logged
// and the binding still expires after MaxAutomationRunLifetime.
func (s *Server) EndResumedRun(ctx context.Context, run workflow.RestrictedRun) {
	store := s.automationRunStore()
	if store == nil {
		return
	}
	stored, err := store.Get(ctx, run.Ceiling, run.RunID)
	if err != nil || stored.EventSource != triggerEventSource {
		return
	}
	if _, err := store.End(ctx, run.Ceiling, run.RunID); err != nil {
		s.logger.Warn("Resumed grant run binding could not be ended", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// handleAutomationPostWorkflowRun handles
// POST /api/v1/automation/runs/{run_id}/workflows/{name}.
//
// It is the grant counterpart of handleExecuteWorkflow and a separate path on purpose:
// handleExecuteWorkflow runs the latest version for an operator, unrestricted, under the
// operator's tenant. This route has no operator; the version must be named, it is
// resolved once through the run tenant's library chain (run tenant first, up to the
// ceiling of the grant), evaluated under the owner tenant's mode and records, and the
// object that was evaluated is the object that runs. The execution is always
// restricted: the only engine entry point used here is the restricted one.
func (s *Server) handleAutomationPostWorkflowRun(w http.ResponseWriter, r *http.Request) {
	run := automationRunFromContext(r.Context())
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if run == nil || principal == nil {
		s.writeErrorResponse(w, http.StatusForbidden, "The automation run does not permit this request", "AUTOMATION_RUN_DENIED")
		return
	}
	ev := &workflowRunEvidence{name: mux.Vars(r)["name"]}
	env, runs, ok := s.requireWorkflowRunServices(w, r, run, ev)
	if !ok {
		return
	}
	req, ok := s.decodeAutomationWorkflowRun(w, r, run, ev)
	if !ok {
		return
	}
	res, ok := s.resolveGrantWorkflow(w, r, run, env, req, ev)
	if !ok {
		return
	}
	decision, ok := s.requireGrantStart(w, r, run, env, res, ev)
	if !ok {
		return
	}
	inputs, ok := s.grantWorkflowInputs(w, r, run, res.vw, req.Inputs, ev)
	if !ok {
		return
	}
	s.startGrantWorkflow(w, r, run, env, runs, res, decision, inputs, ev)
}

// requireWorkflowRunServices answers 503 and audits the refusal when a service the
// start needs is not wired. Otherwise it returns the workflow environment and the run
// store it checked, which the start must use: the server's grant store may be cleared
// after this check.
func (s *Server) requireWorkflowRunServices(w http.ResponseWriter, r *http.Request, run *RunBinding, ev *workflowRunEvidence) (*automationWorkflowEnv, *AutomationRunStore, bool) {
	runs := s.automationRunStore()
	if runs == nil {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusServiceUnavailable, "Workflow service not available", "SERVICE_UNAVAILABLE", "run_service_unavailable")
		return nil, nil, false
	}
	env, err := s.automationWorkflowEnv()
	if err != nil {
		s.logger.Error("Automation workflow run: dependencies are not wired", "error", logging.SanitizeLogValue(err.Error()))
		s.refuseWorkflowRun(w, r, run, ev, http.StatusServiceUnavailable, "Workflow service not available", "SERVICE_UNAVAILABLE", "dependencies_unavailable")
		return nil, nil, false
	}
	return env, runs, true
}

// validWorkflowPathSegment reports whether v can name a workflow or a version: not
// empty, no path separator and no parent reference.
func validWorkflowPathSegment(v string) bool {
	return v != "" && !strings.ContainsAny(v, `/\`) && !strings.Contains(v, "..")
}

// decodeAutomationWorkflowRun reads and validates the request body. The version is
// required and must be an exact semantic version; "latest" and an empty version are
// refused.
func (s *Server) decodeAutomationWorkflowRun(w http.ResponseWriter, r *http.Request, run *RunBinding, ev *workflowRunEvidence) (*AutomationWorkflowRunRequest, bool) {
	if !validWorkflowPathSegment(ev.name) {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusBadRequest, "workflow name is not valid", "INVALID_REQUEST", "workflow_name_invalid")
		return nil, false
	}
	var req AutomationWorkflowRunRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, automationWorkflowBodyMaxBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST", "malformed_body")
		return nil, false
	}
	ev.version = req.Version
	if req.Version == "" {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusBadRequest, "version is required", "MISSING_VERSION", "version_missing")
		return nil, false
	}
	if _, err := workflow.ParseSemanticVersion(req.Version); err != nil {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusBadRequest, "version is not a valid workflow version", "INVALID_VERSION", "version_invalid")
		return nil, false
	}
	return &req, true
}

// workflowResolved is the one resolution a start is evaluated, executed and audited on.
type workflowResolved struct {
	vw    *workflow.VersionedWorkflow
	owner string
}

// resolveGrantWorkflow loads the exact version through the inheriting resolver, once.
// The chain is the run tenant's, capped at the tenant of the grant record the run was
// begun under (RunBinding.GrantTenantID, fixed when the run began and re-read from the
// grant on every call by requireAutomationRun); nothing in the request can move it. A
// workflow of any tenant outside the chain is not found.
func (s *Server) resolveGrantWorkflow(w http.ResponseWriter, r *http.Request, run *RunBinding, env *automationWorkflowEnv, req *AutomationWorkflowRunRequest, ev *workflowRunEvidence) (*workflowResolved, bool) {
	chain, err := s.libraryChain(r.Context(), run)
	if err != nil {
		s.logger.Error("Automation workflow run: library chain failed", "error", logging.SanitizeLogValue(err.Error()))
		s.refuseWorkflowRun(w, r, run, ev, http.StatusServiceUnavailable, "Authorization data is temporarily unavailable", "SERVICE_UNAVAILABLE", "library_chain_failed")
		return nil, false
	}
	vw, owner, err := workflow.ResolveInherited(r.Context(), env.handler.configStore, chain, ev.name, req.Version)
	if err != nil {
		if errors.Is(err, workflow.ErrWorkflowNotFound) {
			s.refuseWorkflowRun(w, r, run, ev, http.StatusNotFound, "Workflow not found", "WORKFLOW_NOT_FOUND", "workflow_not_found")
			return nil, false
		}
		s.logger.Error("Automation workflow run: workflow resolution failed", "error", logging.SanitizeLogValue(err.Error()))
		s.refuseWorkflowRun(w, r, run, ev, http.StatusServiceUnavailable, "Authorization data is temporarily unavailable", "SERVICE_UNAVAILABLE", "workflow_resolution_failed")
		return nil, false
	}
	if vw == nil {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusNotFound, "Workflow not found", "WORKFLOW_NOT_FOUND", "workflow_not_found")
		return nil, false
	}
	ev.version, ev.owner = vw.SemanticVersion.String(), owner
	return &workflowResolved{vw: vw, owner: owner}, true
}

// requireGrantStart passes the start through the one start check (authorizeRunStart)
// with the grant as its origin: the grant, read now, is neither revoked nor expired, the
// run tenant exists, is active and lies in its reach, and the exact resolved version is approved for
// automation, evaluated for the run tenant under the owner tenant's mode and records. A
// pending outcome asks for approval and never falls back to an older approved version; a
// denied outcome and every failure refuse the start; a version that calls other
// workflows its Publication does not bind is refused 409 WORKFLOW_CALLS_OTHER_WORKFLOWS,
// and one a bound version of which no longer holds 409 WORKFLOW_PUBLICATION_NOT_VERIFIED
// (the versions it calls need no approval of their own, only to verify). It returns the
// approving decision and whether the start may go on.
func (s *Server) requireGrantStart(w http.ResponseWriter, r *http.Request, run *RunBinding, env *automationWorkflowEnv, res *workflowResolved, ev *workflowRunEvidence) (Decision, bool) {
	plan, refusal := s.authorizeRunStart(r.Context(), runStart{origin: runOriginGrant, grantTenant: run.GrantTenantID,
		grantID: run.GrantID, tenant: run.TenantID, content: runContent{vw: res.vw, owner: res.owner}, env: env})
	if plan != nil {
		ev.approvalHash = plan.approval.ApprovalHash
	}
	if refusal == nil {
		return plan.approval, true
	}
	switch refusal.Reason {
	case trigger.FireReasonVersionNotApproved:
		pending := plan.approval.State == ContentDecisionPending
		status, message, code := automationApprovalRefusal(pending, plan.approval.Reason)
		reason := "content_not_approved"
		if pending {
			reason = "approval_pending"
		}
		s.refuseWorkflowRun(w, r, run, ev, status, message, code, reason)
	case trigger.FireReasonAuthorizationUnavailable:
		s.refuseWorkflowRun(w, r, run, ev, http.StatusServiceUnavailable,
			"Authorization data is temporarily unavailable", "SERVICE_UNAVAILABLE", "start_check_unavailable")
	case trigger.FireReasonCallsOtherWorkflows:
		// A grant run calls a workflow only at the version the approved version's
		// Publication binds; this version binds none.
		s.refusePublication(w, r, run, ev, msgCallsOtherWorkflows, errCodeCallsOtherWorkflows, refusal,
			s.grantPublicationAnswer(r.Context(), run, res.owner, refusal.Publication))
	case trigger.FireReasonVersionNotVerified:
		// The version's publication, or a workflow it calls at the version it binds, no
		// longer holds.
		s.refusePublication(w, r, run, ev, msgCalledVersionNotVerified, errCodePublicationNotVerified, refusal,
			s.grantPublicationAnswer(r.Context(), run, res.owner, refusal.Publication))
	default:
		// The grant is revoked, expired or gone, or the run tenant is unavailable or
		// outside its reach.
		s.refuseWorkflowRun(w, r, run, ev, http.StatusForbidden,
			"The automation run does not permit this request", "AUTOMATION_RUN_DENIED", refusal.Reason)
	}
	return Decision{}, false
}

// grantPublicationAnswer is the publication state a refused grant start answers
// (publicationAnswer): the called workflows are named only when the run acts in owner,
// the tenant that holds the version, and the grant's authority may list workflows there
// (originMayListWorkflowsIn); otherwise the state carries no names. The run token is
// held by a script, which is told no more than the grant's creator may read.
func (s *Server) grantPublicationAnswer(ctx context.Context, run *RunBinding, owner string, state *workflow.PublicationState) *workflow.PublicationState {
	if state == nil {
		return nil
	}
	named := owner == run.TenantID && s.originMayListWorkflowsIn(ctx,
		business.RunOrigin{Kind: business.RunOriginGrant, ID: run.GrantID, Tenant: run.GrantTenantID}, owner)
	return publicationAnswer(state, false, named)
}

// workflowListPermission is the permission the workflow list route
// (GET /api/v1/workflows) requires.
const workflowListPermission = "workflow:list"

// originMayListWorkflowsIn reports whether the authority of a run started by origin may
// list workflows in tenantID now (workflowListPermission), read fresh: a person or an
// API key itself (personMayActIn); a trigger's owner; an automation grant's creator. An
// account that is gone or disabled, a grant that cannot be read, an origin of another
// kind and a failed read all answer false.
func (s *Server) originMayListWorkflowsIn(ctx context.Context, origin business.RunOrigin, tenantID string) bool {
	switch origin.Kind {
	case business.RunOriginPerson, business.RunOriginAPIKey:
		p, refusal := s.runningPerson(ctx, origin)
		if refusal != nil {
			return false
		}
		ok, err := s.personMayActIn(ctx, p, workflowListPermission, tenantID, "")
		return err == nil && ok
	case business.RunOriginTrigger:
		return s.accountMayListWorkflowsIn(ctx, origin.Owner, tenantID)
	case business.RunOriginGrant:
		store := s.grantStoreOrNil()
		if store == nil {
			return false
		}
		g, err := store.Get(ctx, origin.Tenant, origin.ID)
		if err != nil || g == nil {
			return false
		}
		return s.accountMayListWorkflowsIn(ctx, g.CreatedBy, tenantID)
	}
	return false
}

// accountMayListWorkflowsIn reports whether account id, read fresh, may list workflows in
// tenantID now (accountMayActIn).
func (s *Server) accountMayListWorkflowsIn(ctx context.Context, id, tenantID string) bool {
	acct, err := s.loadAccountByIDFresh(ctx, id)
	if err != nil || acct == nil {
		return false
	}
	ok, err := s.accountMayActIn(ctx, acct, workflowListPermission, tenantID)
	return err == nil && ok
}

// refusePublication answers and audits, with 409 and code, a grant start the start
// check refused for its publication (refusal): when state is set, the message is the
// state's and error.details.publication carries it (grantPublicationAnswer); else
// message.
func (s *Server) refusePublication(w http.ResponseWriter, r *http.Request, run *RunBinding, ev *workflowRunEvidence, message, code string, refusal *trigger.FireRefusal, state *workflow.PublicationState) {
	if state == nil || state.Verifies {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusConflict, message, code, refusal.Reason)
		return
	}
	s.auditWorkflowCall(r.Context(), run, business.AuditResultDenied, ev,
		auditDetail{Key: "reason", Value: refusal.Reason}, auditDetail{Key: "code", Value: code})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	s.encodeJSONBody(w, ErrorResponse{Error: &APIError{Code: code, Message: state.Message,
		Details: map[string]interface{}{"publication": state}}, Timestamp: time.Now().UTC()}, "error")
}

// automationApprovalRefusal is the answer to a start under an automation grant of a
// version not approved for automation, on the grant workflow route and on a manual start
// a script of a grant's run asks through the relay: 409 APPROVAL_PENDING when the
// version awaits an approval, else 403 CONTENT_NOT_APPROVED. reason is the
// decision's; only the missing opt-in is added to the message, because no approval
// resolves it and the caller has to be told what does.
func automationApprovalRefusal(pending bool, reason string) (status int, message, code string) {
	status, message, code = http.StatusForbidden, "This workflow version is not approved for automation", "CONTENT_NOT_APPROVED"
	if pending {
		status, message, code = http.StatusConflict, "This workflow version awaits approval", "APPROVAL_PENDING"
	}
	if workflow.IsAutomationOptInMissingReason(reason) {
		message = "This workflow version is not approved for automation: " + reason
	}
	return status, message, code
}

// grantWorkflowInputs validates the inputs of a start against the workflow's declared
// inputs. The request is attacker-influenced, so only declared inputs are accepted, the
// count and the encoded size of each value are capped, and the engine's own typed check
// (type, enum options, required) runs before anything starts. A refusal names the field,
// never the value.
func (s *Server) grantWorkflowInputs(w http.ResponseWriter, r *http.Request, run *RunBinding, vw *workflow.VersionedWorkflow, raw map[string]interface{}, ev *workflowRunEvidence) (map[string]interface{}, bool) {
	reason, message := checkWorkflowInputBounds(vw, raw)
	if reason != "" {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusBadRequest, message, "INPUT_REFUSED", reason)
		return nil, false
	}
	if _, err := vw.ResolveInputs(raw); err != nil {
		if inputErr, ok := workflow.AsInputsError(err); ok {
			s.auditWorkflowCall(r.Context(), run, business.AuditResultDenied, ev,
				auditDetail{Key: "reason", Value: "inputs_invalid"}, auditDetail{Key: "code", Value: "INVALID_INPUTS"},
				auditDetail{Key: "fields", Value: inputFieldNames(inputErr)})
			s.writeErrorResponse(w, http.StatusBadRequest, "The workflow inputs are not valid: "+inputFieldNames(inputErr), "INVALID_INPUTS")
			return nil, false
		}
		s.refuseWorkflowRun(w, r, run, ev, http.StatusBadRequest, "The workflow inputs are not valid", "INVALID_INPUTS", "inputs_invalid")
		return nil, false
	}
	return raw, true
}

// checkWorkflowInputBounds returns why the supplied inputs are refused, or "" reason.
func checkWorkflowInputBounds(vw *workflow.VersionedWorkflow, raw map[string]interface{}) (reason, message string) {
	if len(raw) > automationWorkflowMaxInputs {
		return "inputs_too_many", "Too many inputs"
	}
	declared := make(map[string]bool, len(vw.Inputs))
	for _, spec := range vw.Inputs {
		declared[spec.Name] = true
	}
	for name, value := range raw {
		if !declared[name] {
			return "input_undeclared", "An input is not declared by the workflow"
		}
		encoded, err := json.Marshal(value)
		if err != nil || len(encoded) > automationWorkflowInputMaxLen {
			return "input_too_large", "An input value is too large"
		}
	}
	return "", ""
}

// inputFieldNames lists the inputs a validation error names, never their values.
func inputFieldNames(e *workflow.InputsError) string {
	names := make([]string, 0, len(e.Fields))
	for _, f := range e.Fields {
		names = append(names, f.Field+" "+f.Message)
	}
	return strings.Join(names, "; ")
}

// startGrantWorkflow starts the evaluated object as a restricted execution under the
// run tenant and the run's guard, records the execution against the run so the read
// routes show it, and answers. The workflow handed to the engine is res.vw.Workflow, the
// very object that was evaluated: there is no second load between the two.
func (s *Server) startGrantWorkflow(w http.ResponseWriter, r *http.Request, run *RunBinding, env *automationWorkflowEnv, runs *AutomationRunStore, res *workflowResolved, decision Decision, inputs map[string]interface{}, ev *workflowRunEvidence) {
	// The run record names the grant, the pinned version and the owner tenant of an
	// inherited version; the engine drops the owner when it is the run tenant.
	// The run is the owner's stored version: it is held to that version's permission
	// list (Epic #6900), and the engine verifies its Publication at start when the
	// version calls other workflows, so they run at the versions that Publication binds.
	listCtx := workflow.WithExecutingVersionOwnedBy(r.Context(), res.vw, res.owner)
	exec, err := s.startGrantRun(listCtx, env.handler.engine, runs, run, res.vw.Workflow, workflow.RunRecord{
		StartedBy:   workflow.RunInitiator{Kind: workflow.RunInitiatorAutomationGrant, ID: run.GrantID},
		Authority:   workflow.RunAuthorityGrant,
		Version:     res.vw.SemanticVersion.String(),
		OwnerTenant: res.owner,
		Origin:      &business.RunOrigin{Kind: business.RunOriginGrant, ID: run.GrantID, Tenant: run.GrantTenantID},
	}, inputs)
	if errors.Is(err, errGrantArtifactRecord) {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusInternalServerError, "Failed to start workflow", "INTERNAL_ERROR", "artifact_record_failed")
		return
	}
	if err != nil {
		s.refuseWorkflowStart(w, r, run, ev, err)
		return
	}
	s.auditWorkflowCall(r.Context(), run, business.AuditResultSuccess, ev,
		auditDetail{Key: "execution_id", Value: exec.ID},
		auditDetail{Key: "method", Value: string(decision.Method)})
	s.writeResponse(w, http.StatusAccepted, AutomationWorkflowRunResponse{
		ExecutionID: exec.ID, TenantID: run.TenantID, OwnerTenant: res.owner, WorkflowName: ev.name,
		Version: ev.version, ApprovalHash: decision.ApprovalHash, Status: string(exec.GetStatus()),
	})
}

// errGrantArtifactRecord is a grant run whose execution could not be recorded on the
// run binding; the execution was cancelled.
var errGrantArtifactRecord = errors.New("grant run artifact record failed")

// startGrantRun is the one start of a restricted workflow run under a grant run binding,
// shared by the grant workflow route and a grant-bound trigger. The execution keeps
// ctx's values but not its cancellation and always runs under the run binding's tenant
// (Issue #4658), never a tenant taken from a request or payload. It runs restricted
// (read plus pre-approved content, the grant tenant as ceiling) with the run guard, and
// is recorded as an artifact of the binding on runs, the run store the caller read and
// checked once; an execution that cannot be recorded is cancelled (errGrantArtifactRecord).
func (s *Server) startGrantRun(ctx context.Context, engine *workflow.Engine, runs *AutomationRunStore, run *RunBinding, wf workflow.Workflow, record workflow.RunRecord, inputs map[string]interface{}) (*workflow.WorkflowExecution, error) {
	if s.runExecutionQueue != nil {
		s.registerAutomationQueueGuards()
	}
	execCtx := context.WithValue(context.WithoutCancel(ctx), ctxkeys.TenantID, run.TenantID)
	execCtx = workflow.WithRunRecord(execCtx, record)
	exec, err := engine.ExecuteRestrictedWorkflowWithOptions(execCtx, wf, inputs,
		workflow.RestrictedRun{RunID: run.ID, GrantID: run.GrantID, Ceiling: run.GrantTenantID},
		workflow.RestrictedOptions{RunGuard: s.workflowRunGuard(run)})
	if err != nil {
		return exec, err
	}
	if err := runs.RecordArtifact(ctx, run.ID, automationArtifactKindExecution, exec.ID); err != nil {
		s.logger.Error("Automation workflow run: artifact record failed", "error", logging.SanitizeLogValue(err.Error()))
		// An execution the grant cannot read back must not run: stop it.
		if cerr := engine.CancelExecution(exec.ID); cerr != nil {
			s.logger.Error("Automation workflow run: cancel after artifact failure failed", "error", logging.SanitizeLogValue(cerr.Error()))
		}
		return nil, errGrantArtifactRecord
	}
	return exec, nil
}

// refuseWorkflowStart answers a start the engine refused. A step the version's
// permission list does not allow is forbidden; a calling version whose publication no
// longer verifies at admission is 409 WORKFLOW_PUBLICATION_NOT_VERIFIED
// (version_not_verified), as the start check answers; anything else is an internal
// error.
func (s *Server) refuseWorkflowStart(w http.ResponseWriter, r *http.Request, run *RunBinding, ev *workflowRunEvidence, err error) {
	if errors.Is(err, workflow.ErrStepNotPermitted) {
		// The version's permission list does not allow a step (Epic #6900).
		s.refuseWorkflowRun(w, r, run, ev, http.StatusForbidden,
			"The workflow version's permission list does not allow one of its steps", "STEP_NOT_PERMITTED", "step_not_permitted")
		return
	}
	if errors.Is(err, workflow.ErrStepPermissionsUnavailable) {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusServiceUnavailable,
			"The workflow version's permission list cannot be read", "SERVICE_UNAVAILABLE", "step_permissions_unavailable")
		return
	}
	if inputErr, ok := workflow.AsInputsError(err); ok {
		s.refuseWorkflowRun(w, r, run, ev, http.StatusBadRequest,
			"The workflow inputs are not valid: "+inputFieldNames(inputErr), "INVALID_INPUTS", "inputs_invalid")
		return
	}
	if errors.Is(err, workflow.ErrCallingVersionNotVerified) {
		// The engine verified the calling version's own Publication again at admission
		// and it no longer verifies.
		s.refuseWorkflowRun(w, r, run, ev, http.StatusConflict, msgPublicationNotVerified, errCodePublicationNotVerified,
			trigger.FireReasonVersionNotVerified)
		return
	}
	s.logger.Error("Automation workflow run: start failed", "error", logging.SanitizeLogValue(err.Error()))
	s.refuseWorkflowRun(w, r, run, ev, http.StatusInternalServerError, "Failed to start workflow", "INTERNAL_ERROR", "start_failed")
}

// automationScriptApprover is the approver the script step of a restricted execution
// asks before it queues a library script. It answers by calling the script evaluator
// (story #5838) for the exact version the step names, resolved through the library
// chain of the run tenant capped at the ceiling carried by the execution's
// RestrictedRun, which the start route took from the grant record. Approving a workflow
// does not approve the scripts its steps name: each one is judged here, under its own
// owner tenant's mode and records.
type automationScriptApprover struct{ s *Server }

// AutomationScriptApprover returns the approver to install on the script step executor
// of the workflow engine (ScriptStepExecutor.SetApprover). Until it is installed a
// script step of a restricted execution fails closed with nothing queued.
func (s *Server) AutomationScriptApprover() workflow.ScriptApprover {
	return &automationScriptApprover{s: s}
}

// Approve implements workflow.ScriptApprover. It never approves on an error: the
// returned decision is denied together with the error.
func (a *automationScriptApprover) Approve(ctx context.Context, runTenant, ceiling, id, version string) (workflow.ScriptApprovalDecision, error) {
	denied := workflow.ScriptApprovalDecision{State: workflow.ScriptApprovalDenied}
	if runTenant == "" || ceiling == "" || id == "" || version == "" {
		denied.Reason = "the step does not name a pinned script for a run tenant"
		return denied, nil
	}
	env, err := a.s.automationScriptEnv()
	if err != nil {
		return denied, err
	}
	vs, owner, err := a.resolve(ctx, env, runTenant, ceiling, id, version)
	if err != nil {
		return denied, err
	}
	if vs == nil {
		denied.Reason = "script not found"
		return denied, nil
	}
	d, err := env.evaluator.Evaluate(ctx, runTenant, vs, owner)
	if err != nil {
		return denied, err
	}
	return a.decision(ctx, vs, owner, d), nil
}

// resolve loads the exact version through the library chain of the run tenant, capped
// at the ceiling. A script that is not in the chain, or that has no version, resolves to
// nil rather than to an error.
func (a *automationScriptApprover) resolve(ctx context.Context, env *automationScriptEnv, runTenant, ceiling, id, version string) (*script.VersionedScript, string, error) {
	chain, err := tenant.LibraryChain(ctx, a.s.tenantManager, runTenant, ceiling)
	if err != nil {
		return nil, "", err
	}
	vs, owner, err := env.repo.ResolveInherited(ctx, chain, id, version)
	if errors.Is(err, script.ErrScriptNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		return nil, "", nil
	}
	return vs, owner, nil
}

// decision turns the evaluator's decision for the resolved script into the pin the
// queue binds the command to. A pending change is recorded and announced to the owner
// tenant, as the script route does.
func (a *automationScriptApprover) decision(ctx context.Context, vs *script.VersionedScript, owner string, d Decision) workflow.ScriptApprovalDecision {
	out := workflow.ScriptApprovalDecision{
		State: workflow.ScriptApprovalDenied, Reason: d.Reason,
		OwnerTenant: owner, Version: vs.Metadata.Version.String(), ApprovalHash: d.ApprovalHash,
	}
	switch d.State {
	case ContentDecisionApproved:
		out.State = workflow.ScriptApprovalApproved
	case ContentDecisionPending:
		out.State = workflow.ScriptApprovalPending
		if err := a.s.RecordPendingAndNotify(ctx, owner, vs, d); err != nil {
			a.s.logger.Warn("Automation workflow script step: pending change could not be recorded",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	return out
}
