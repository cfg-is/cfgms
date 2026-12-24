// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// defaultApprovalLease is how long a node's claim on resuming a decided approval
// holds before another node may re-claim it. It must exceed the longest run of
// steps after a gate: a claim that outlives its lease while the steps are still
// running lets a second node run them again.
const defaultApprovalLease = 10 * time.Minute

// approvalCheckpointVersion is bumped when approvalCheckpoint changes shape.
const approvalCheckpointVersion = 1

// approvalStoreTimeout bounds each store or secrets call made outside a request.
const approvalStoreTimeout = 30 * time.Second

// EngineOption configures optional Engine collaborators at construction.
type EngineOption func(*Engine)

// WithApprovalStore gives the engine the durable store for approval gates.
func WithApprovalStore(store business.ApprovalStore) EngineOption {
	return func(e *Engine) { e.approvalStore = store }
}

// WithApprovalLease sets how long a resume claim holds before it can be re-claimed.
func WithApprovalLease(lease time.Duration) EngineOption {
	return func(e *Engine) {
		if lease > 0 {
			e.approvalLease = lease
		}
	}
}

// WithNodeID names this engine in resume claims. Distinct controller nodes must use
// distinct IDs; the default is unique per engine.
func WithNodeID(nodeID string) EngineOption {
	return func(e *Engine) {
		if nodeID != "" {
			e.nodeID = nodeID
		}
	}
}

// ApprovalStore returns the engine's approval store, or nil when none is configured.
func (e *Engine) ApprovalStore() business.ApprovalStore { return e.approvalStore }

func defaultApprovalNodeID() string {
	host, _ := os.Hostname()
	return fmt.Sprintf("%s-%d-%d", host, os.Getpid(), executionIDCounter.Add(1))
}

// awaitingApprovalError is returned by the approval step to unwind the step loop
// without being treated as a failure. The run is then suspended by
// suspendAtApprovalGate.
type awaitingApprovalError struct {
	stepID string
}

func (a *awaitingApprovalError) Error() string {
	return "awaiting approval at step " + a.stepID
}

func isAwaitingApproval(err error) bool {
	var a *awaitingApprovalError
	return errors.As(err, &a)
}

// approvalCheckpoint is the run state held, encrypted, in the secrets provider
// while a run waits at a gate. It carries workflow variables and step outputs,
// which may include credentials, so it is never logged and never written to the
// approval store.
type approvalCheckpoint struct {
	Version          int                   `json:"version"`
	Workflow         Workflow              `json:"workflow"`
	GateIndex        int                   `json:"gate_index"`
	GateStepID       string                `json:"gate_step_id"`
	Variables        map[string]any        `json:"variables"`
	StepResults      map[string]StepResult `json:"step_results"`
	CompletedStepIDs []string              `json:"completed_step_ids"`
	StartTime        time.Time             `json:"start_time"`
	// RunRecord is the record of the suspended run, restored on resume. A checkpoint
	// written before the field existed resumes with no record.
	RunRecord *RunRecord `json:"run_record,omitempty"`
	// RunOrigin is the origin the run record names, stored beside it (RunRecord.Origin
	// is never encoded with the record). A checkpoint without it resumes a run whose
	// record names no origin.
	RunOrigin *business.RunOrigin `json:"run_origin,omitempty"`
	// PermissionSource names the version whose permission list governs the run, so
	// the resume reads the list again; the list itself is never kept. A checkpoint
	// without it resumes under the received rule.
	PermissionSource *stepPermsSource `json:"permission_source,omitempty"`
	// RunInputs is the execution's admitted run-input snapshot, restored on resume.
	RunInputs map[string]interface{} `json:"run_inputs,omitempty"`
	// Restricted is the grant binding of a grant-bound run (RunID, GrantID, Ceiling),
	// so its resume stays bound to the grant: its script steps run under the same
	// approver and ceiling, its run guard is rebuilt by the controller, and the grant
	// is checked as the run's origin before every step. A checkpoint without it
	// resumes an unbound run.
	Restricted *RestrictedRun `json:"restricted,omitempty"`
	// Bounds is what that run had consumed of its bounds when it suspended, so the tail
	// continues the same budget (steps, loop iterations and wall time used).
	Bounds *RestrictedBudget `json:"bounds,omitempty"`
	// NoScripts is true for a run whose script steps are refused although it is
	// grant-bound (a nested run that inherits the binding, which only an engine
	// without the controller's ComposedWorkflowCheck starts): restored on resume.
	NoScripts bool `json:"no_scripts,omitempty"`
	// CallsBound is true for a run whose verified Publication bound the workflows it
	// calls, and WorkflowBindings are those bindings. On resume they hold only when the
	// run record's version, read again from the tenant that owns it, still verifies
	// with the same bindings (restoreCallBindings); otherwise every call of the tail is
	// refused. A checkpoint without them resumes a run whose calls are not bound.
	CallsBound       bool              `json:"calls_bound,omitempty"`
	WorkflowBindings []WorkflowBinding `json:"workflow_bindings,omitempty"`
}

func approvalID(executionID, stepID string) string {
	return "appr-" + executionID + "-" + stepID
}

func checkpointKey(tenantID, approvalID string) string {
	return tenantID + "/workflow-approvals/" + approvalID + "/checkpoint"
}

// executeApprovalStep validates the gate and unwinds the step loop. The gate is
// persisted by suspendAtApprovalGate, which has the workflow snapshot.
func (e *Engine) executeApprovalStep(step Step) error {
	if e.approvalStore == nil || e.secrets == nil {
		return fmt.Errorf("approval steps require an approval store and a secrets provider")
	}
	if step.ID == "" || strings.Contains(step.ID, ".") {
		return fmt.Errorf("approval steps must be top-level")
	}
	if step.Approval == nil || step.Approval.Timeout <= 0 {
		return fmt.Errorf("approval step requires a configuration with a positive timeout")
	}
	return &awaitingApprovalError{stepID: step.ID}
}

// suspendAtApprovalGate checkpoints the run at the gate it just reached, records a
// pending approval, and leaves the execution in StatusAwaitingApproval. No goroutine
// is held afterwards. Any failure to persist fails the run: a gate that cannot be
// resumed must not look like a waiting run.
func (e *Engine) suspendAtApprovalGate(execution *WorkflowExecution, workflow Workflow) {
	if err := e.persistApprovalGate(execution, workflow); err != nil {
		e.failExecution(execution, fmt.Errorf("approval gate could not be recorded: %w", err))
		return
	}
	execution.SetStatus(StatusAwaitingApproval)
	e.persistExecution(execution)
	execution.Cancel() // releases the execution context; nothing runs until a decision
	e.logger.WithTenant(execution.TenantID).Info("Workflow execution awaiting approval",
		"execution_id", execution.ID,
		"workflow", logging.SanitizeLogValue(workflow.Name))
}

// topLevelApprovalGate returns the index of the top-level approval step gateStepID
// in workflow, or an error when it is not one.
func topLevelApprovalGate(workflow Workflow, gateStepID string) (int, error) {
	for i := range workflow.Steps {
		if workflow.Steps[i].ID == gateStepID && workflow.Steps[i].Approval != nil {
			return i, nil
		}
	}
	return -1, fmt.Errorf("approval gate %q is not a top-level step", gateStepID)
}

func (e *Engine) persistApprovalGate(execution *WorkflowExecution, workflow Workflow) error {
	if execution.TenantID == "" {
		return fmt.Errorf("approval steps require a tenant context")
	}
	gateStepID := execution.GetCurrentStep()
	gateIndex, err := topLevelApprovalGate(workflow, gateStepID)
	if err != nil {
		return err
	}
	gate := workflow.Steps[gateIndex]

	results := execution.GetStepResults()
	completed := make([]string, 0, len(results))
	for id, r := range results {
		if r.Status == StatusCompleted {
			completed = append(completed, id)
		}
	}
	payload, err := json.Marshal(approvalCheckpoint{
		Version:          approvalCheckpointVersion,
		Workflow:         workflow,
		GateIndex:        gateIndex,
		GateStepID:       gateStepID,
		Variables:        execution.GetVariables(),
		StepResults:      results,
		CompletedStepIDs: completed,
		StartTime:        execution.StartTime,
		RunRecord:        copyRunRecord(execution.Record),
		RunOrigin:        storedOrigin(execution.Record),
		RunInputs:        execution.RunInputs,
		PermissionSource: stepPermsSourceOf(execution),
		Restricted:       execution.Restricted,
		Bounds:           budgetOf(execution),
		NoScripts:        execution.noScripts,
		CallsBound:       execution.callsBound,
		WorkflowBindings: execution.boundCalls,
	})
	if err != nil {
		return fmt.Errorf("checkpoint could not be encoded: %w", err)
	}

	id := approvalID(execution.ID, gateStepID)
	ref := checkpointKey(execution.TenantID, id)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(execution.Context), approvalStoreTimeout)
	defer cancel()
	if err := e.secrets.StoreSecret(ctx, &secretsif.SecretRequest{
		Key:         ref,
		Value:       string(payload),
		CreatedBy:   "workflow-engine",
		TenantID:    execution.TenantID,
		Description: "workflow approval checkpoint",
	}); err != nil {
		return fmt.Errorf("checkpoint could not be stored: %w", err)
	}

	requestedBy, _ := execution.Context.Value(ctxkeys.UserIDKey).(string)
	now := time.Now()
	record := &business.WorkflowApproval{
		ApprovalID:         id,
		TenantID:           execution.TenantID,
		WorkflowName:       workflow.Name,
		ExecutionID:        execution.ID,
		StepID:             gateStepID,
		StepName:           gate.Name,
		Message:            gate.Approval.Message,
		ApproverPermission: gate.Approval.ApproverPermission,
		RequestedBy:        requestedBy,
		Status:             business.ApprovalStatusPending,
		RequestedAt:        now,
		ExpiresAt:          now.Add(gate.Approval.Timeout),
		CheckpointRef:      ref,
	}
	if err := e.approvalStore.CreateApproval(ctx, record); err != nil {
		e.deleteCheckpoint(ref)
		return fmt.Errorf("approval could not be stored: %w", err)
	}
	return nil
}

// failExecution ends execution as failed with cause. Variable state is deliberately
// not attached: checkpoint contents are never surfaced.
func (e *Engine) failExecution(execution *WorkflowExecution, cause error) {
	wfErr := NewWorkflowError(ErrorCodeStepExecution, cause.Error(), execution.GetCurrentStep(), StepTypeApproval, nil)
	execution.Finish(StatusFailed, time.Now(), wfErr.Error(), wfErr)
	e.persistExecution(execution)
	e.logger.WithTenant(execution.TenantID).Warn("Workflow execution failed",
		"execution_id", execution.ID,
		"error", logging.SanitizeLogValue(cause.Error()))
}

func (e *Engine) deleteCheckpoint(ref string) {
	if ref == "" || e.secrets == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), approvalStoreTimeout)
	defer cancel()
	if err := e.secrets.DeleteSecret(ctx, ref); err != nil {
		e.logger.Warn("Approval checkpoint could not be deleted",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// ResumeFromApproval resumes the run behind a decided approval. tenantID is the
// tenant of the stored approval record: callers read it from the record, never from
// the request. It claims the approval (compare-and-set with a lease) so two nodes
// cannot both resume it, rebuilds the execution from the checkpoint under the same
// ExecutionID, and runs the steps after the gate in the background. The run's
// context derives from the engine, not from ctx, so it outlives the caller's
// request; workflow.Timeout is not re-armed. A rejected approval fails the run,
// unless the gate step says on_failure: continue.
//
// It returns business.ErrApprovalAlreadyClaimed when another claim is live and
// business.ErrApprovalNotDecided while the approval is pending or expired.
func (e *Engine) ResumeFromApproval(ctx context.Context, tenantID, approvalID string) (*WorkflowExecution, error) {
	if e.approvalStore == nil || e.secrets == nil {
		return nil, fmt.Errorf("approval store is not configured")
	}
	if e.baseCtx.Err() != nil {
		return nil, fmt.Errorf("engine is shut down")
	}
	rec, err := e.approvalStore.GetApproval(ctx, tenantID, approvalID)
	if err != nil {
		return nil, err
	}

	// A claim by this node's own in-flight resume is not a stale claim.
	flightKey := tenantID + "/" + approvalID
	e.mutex.Lock()
	if _, busy := e.resuming[flightKey]; busy {
		e.mutex.Unlock()
		return nil, business.ErrApprovalAlreadyClaimed
	}
	e.resuming[flightKey] = struct{}{}
	e.mutex.Unlock()
	release := func() {
		e.mutex.Lock()
		delete(e.resuming, flightKey)
		e.mutex.Unlock()
	}

	if err := e.approvalStore.ClaimResume(ctx, tenantID, approvalID, e.nodeID, time.Now(), e.approvalLease); err != nil {
		release()
		return nil, err
	}

	cp, err := e.loadCheckpoint(ctx, rec)
	if err != nil {
		defer release()
		e.failUnrestorable(rec, err)
		return nil, fmt.Errorf("checkpoint cannot be restored: %w", err)
	}

	guard, guardErr := e.resumeGuard(ctx, cp, rec.TenantID)
	execution := e.restoredExecution(rec, cp, guard)
	e.restoreCallBindings(ctx, execution, cp)

	workflow := cp.Workflow
	AssignStepIDs(workflow.Steps)
	gate := workflow.Steps[cp.GateIndex]
	tail := workflow.Steps[cp.GateIndex+1:]

	var failure error
	execution.StepResults[cp.GateStepID], failure = decideGateResult(execution.StepResults[cp.GateStepID], rec, gate)
	failure = firstError(failure, guardErr)
	if failure == nil {
		failure = e.resumeStepPermissions(ctx, execution, cp.PermissionSource, workflow, tail)
	}

	e.mutex.Lock()
	e.executions[execution.ID] = execution
	e.mutex.Unlock()
	e.persistExecution(execution)

	if failure != nil {
		e.failExecution(execution, failure)
		close(execution.Done)
		execution.Cancel()
		e.endGrantBinding(execution)
		e.finishResume(rec, release, true)
		return execution, nil
	}

	e.background.Add(1)
	go func() {
		defer e.background.Done()
		e.runWorkflowSteps(execution, workflow, tail, func() {
			// A run cut short by engine shutdown keeps its claim so the lease
			// lapses and another engine finishes it; anything else is done.
			e.endGrantBinding(execution)
			e.finishResume(rec, release, e.baseCtx.Err() == nil)
		})
	}()
	return execution, nil
}

// restoredExecution rebuilds the suspended run behind rec from its checkpoint, under
// the same ExecutionID, with a context derived from the engine so it outlives the
// caller's request. Tenant comes from the approval record; checkpointed variables
// never decide it. The run record comes back from the checkpoint, and the nested runs
// of the tail inherit it as the original run's did.
func (e *Engine) restoredExecution(rec *business.WorkflowApproval, cp *approvalCheckpoint, guard RunGuard) *WorkflowExecution {
	runCtx, cancel := context.WithCancel(e.baseCtx)
	runCtx = context.WithValue(runCtx, ctxkeys.TenantID, rec.TenantID)
	record := withStoredOrigin(cp.RunRecord, cp.RunOrigin)
	runCtx = withNestedRunRecord(withComposedWorkflowBudget(runCtx), record)
	// The resumed run checks its stored origin before every step of the tail.
	runCtx = e.withOriginGate(runCtx, cancel, record, rec.TenantID, false)
	// A grant-bound run resumes bound to its grant: the guard the controller rebuilt for
	// its automation run, and the budget it had left when it suspended.
	runCtx, releaseBounds, _ := bindGrantRun(runCtx, cancel, cp.Restricted, false, cp.Bounds.options(guard), cp.Bounds.used())

	execution := &WorkflowExecution{
		ID:           rec.ExecutionID,
		WorkflowName: cp.Workflow.Name,
		TenantID:     rec.TenantID,
		Record:       copyRunRecord(record),
		Restricted:   cp.Restricted,
		noScripts:    cp.NoScripts,
		RunInputs:    cp.RunInputs,
		Status:       StatusPending,
		StartTime:    cp.StartTime,
		StepResults:  cp.StepResults,
		Variables:    cp.Variables,
		Context:      runCtx,
		Cancel:       cancel,
		Done:         make(chan struct{}),
	}
	if execution.StepResults == nil {
		execution.StepResults = make(map[string]StepResult)
	}
	if execution.Variables == nil {
		execution.Variables = make(map[string]any)
	}
	execution.SetCurrentStep(cp.GateStepID)
	// The wall-time timer of a grant-bound run stops with the run.
	context.AfterFunc(runCtx, releaseBounds)
	return execution
}

// restoreCallBindings gives a resumed run whose checkpoint says its calls were bound
// (CallsBound) the same bindings again, only when they still hold: the run record's
// version, read again through the WorkflowVersionResolver from the tenant that owns
// the run's definition, is a version of the run's workflow, its Publication verifies now through the
// PublicationVerifier, and its workflow bindings are exactly the checkpoint's. Otherwise
// the run stays bound with no binding, so every call of the tail is refused.
func (e *Engine) restoreCallBindings(ctx context.Context, execution *WorkflowExecution, cp *approvalCheckpoint) {
	if !cp.CallsBound {
		return
	}
	execution.callsBound = true
	bindings, err := e.reverifiedBindings(ctx, execution)
	if err == nil && !slices.Equal(bindings, cp.WorkflowBindings) {
		err = errors.New("the version's workflow bindings are not the ones the run started with")
	}
	if err != nil {
		e.logger.Warn("Resumed run: its calls are refused, the bindings it started with no longer hold",
			"execution_id", logging.SanitizeLogValue(execution.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}
	execution.boundCalls = bindings
}

// reverifiedBindings reads the version execution's run record names from the tenant
// that owns its definition and returns its workflow bindings when its Publication
// verifies now.
func (e *Engine) reverifiedBindings(ctx context.Context, execution *WorkflowExecution) ([]WorkflowBinding, error) {
	e.mutex.RLock()
	exact := e.workflowVersionResolver
	e.mutex.RUnlock()
	switch {
	case exact == nil || e.publicationVerifier == nil:
		return nil, errors.New("no version resolver or publication verifier")
	case execution.Record == nil || execution.Record.Version == "":
		return nil, errors.New("the run record names no version")
	}
	owner := execution.DefinitionTenant()
	vw, err := exact(ctx, owner, execution.WorkflowName, execution.Record.Version)
	switch {
	case err != nil:
		return nil, err
	case vw == nil || vw.Name != execution.WorkflowName || vw.Publication == nil:
		return nil, errors.New("the run's version is not stored with a publication")
	}
	verifyCtx := context.WithValue(context.WithValue(ctx, ctxkeys.TenantID, execution.TenantID), publicationTenantKey{}, owner)
	if err := e.publicationVerifier(verifyCtx, vw); err != nil {
		return nil, err
	}
	return vw.Publication.WorkflowBindings, nil
}

// decideGateResult records the approval decision on the gate step's result. It
// returns the updated result and, when the approval was rejected and the gate
// does not say on_failure: continue, the error that fails the run.
func decideGateResult(gateResult StepResult, rec *business.WorkflowApproval, gate Step) (StepResult, error) {
	end := time.Now()
	gateResult.EndTime = &end
	if gateResult.Output == nil {
		gateResult.Output = make(map[string]any)
	}
	gateResult.Output["decided_by"] = rec.DecidedBy
	gateResult.Output["justification"] = rec.Justification

	if rec.Status == business.ApprovalStatusApproved {
		gateResult.Status = StatusCompleted
		gateResult.Output["approved"] = true
		return gateResult, nil
	}
	reason := fmt.Sprintf("approval rejected by %s", rec.DecidedBy)
	if rec.Justification != "" {
		reason += ": " + rec.Justification
	}
	gateResult.Status = StatusFailed
	gateResult.Error = reason
	gateResult.Output["approved"] = false
	if gate.OnFailure != ActionContinue {
		return gateResult, errors.New(reason)
	}
	return gateResult, nil
}

// finishResume releases the in-flight marker and, when the run finished, ends the
// approval's claim cycle and drops the checkpoint.
func (e *Engine) finishResume(rec *business.WorkflowApproval, release func(), finished bool) {
	defer release()
	if !finished {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), approvalStoreTimeout)
	defer cancel()
	if err := e.markResumedWithRetry(ctx, rec); err != nil {
		e.logger.Warn("Approval could not be marked resumed",
			"approval_id", logging.SanitizeLogValue(rec.ApprovalID),
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}
	e.deleteCheckpoint(rec.CheckpointRef)
}

// markResumedRetryBackoff is the first wait between MarkResumed attempts,
// doubled each time up to markResumedRetryMaxBackoff.
const (
	markResumedRetryBackoff    = 10 * time.Millisecond
	markResumedRetryMaxBackoff = 500 * time.Millisecond
)

// markResumedWithRetry marks rec resumed, retrying a failed store write until
// ctx ends. The run has already completed here; an unmarked approval is
// claimable again once its lease lapses, so one transient write failure (the
// flatfile provider's atomic rename on Windows does not retry internally)
// would otherwise run the tail a second time. A missing or undecided record
// can never succeed, so those errors return at once.
func (e *Engine) markResumedWithRetry(ctx context.Context, rec *business.WorkflowApproval) error {
	backoff := markResumedRetryBackoff
	for {
		err := e.approvalStore.MarkResumed(ctx, rec.TenantID, rec.ApprovalID, time.Now())
		if err == nil {
			return nil
		}
		if errors.Is(err, business.ErrApprovalNotFound) || errors.Is(err, business.ErrApprovalNotDecided) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > markResumedRetryMaxBackoff {
			backoff = markResumedRetryMaxBackoff
		}
	}
}

func (e *Engine) loadCheckpoint(ctx context.Context, rec *business.WorkflowApproval) (*approvalCheckpoint, error) {
	if rec.CheckpointRef == "" {
		return nil, fmt.Errorf("approval has no checkpoint reference")
	}
	secret, err := e.secrets.GetSecret(ctx, rec.CheckpointRef)
	if err != nil {
		return nil, fmt.Errorf("checkpoint unavailable: %w", err)
	}
	var cp approvalCheckpoint
	if err := json.Unmarshal([]byte(secret.Value), &cp); err != nil {
		return nil, fmt.Errorf("checkpoint unreadable: %w", err)
	}
	if cp.Version != approvalCheckpointVersion {
		return nil, fmt.Errorf("checkpoint version %d is not supported", cp.Version)
	}
	if cp.GateIndex < 0 || cp.GateIndex >= len(cp.Workflow.Steps) {
		return nil, fmt.Errorf("checkpoint gate index is out of range")
	}
	return &cp, nil
}

// failUnrestorable records the run as failed, with the reason, in the executions
// list, and ends the approval's claim cycle so recovery does not retry it forever.
func (e *Engine) failUnrestorable(rec *business.WorkflowApproval, cause error) {
	e.failRunOfApproval(rec, "approval checkpoint could not be restored: "+cause.Error())
	ctx, cancel := context.WithTimeout(context.Background(), approvalStoreTimeout)
	defer cancel()
	if err := e.approvalStore.MarkResumed(ctx, rec.TenantID, rec.ApprovalID, time.Now()); err != nil {
		e.logger.Warn("Approval could not be marked resumed",
			"approval_id", logging.SanitizeLogValue(rec.ApprovalID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// failRunOfApproval fails the run behind rec with reason. It updates the execution
// this node holds, or, after a restart when it holds none, records a failed
// execution from the approval record so the run stays visible.
func (e *Engine) failRunOfApproval(rec *business.WorkflowApproval, reason string) {
	e.mutex.Lock()
	execution, exists := e.executions[rec.ExecutionID]
	e.mutex.Unlock()

	if !exists {
		// The rebuilt execution replaces the stored one, so it must carry the stored
		// run record. When that record cannot be read the run is not rewritten: a
		// write without it would make a run another tenant owns look owned by the run
		// tenant for good.
		record, err := e.storedRunRecord(rec.TenantID, rec.ExecutionID)
		if err != nil {
			e.logger.Warn("Run of an approval not marked failed: its stored record could not be read",
				"execution_id", logging.SanitizeLogValue(rec.ExecutionID),
				"error", logging.SanitizeLogValue(err.Error()))
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		execution = &WorkflowExecution{
			ID:           rec.ExecutionID,
			WorkflowName: rec.WorkflowName,
			TenantID:     rec.TenantID,
			Record:       record,
			StartTime:    rec.RequestedAt,
			StepResults:  make(map[string]StepResult),
			Variables:    make(map[string]any),
			Context:      ctx,
			Cancel:       func() {},
			Done:         make(chan struct{}),
		}
		close(execution.Done)
		execution.SetCurrentStep(rec.StepID)
		e.mutex.Lock()
		e.executions[execution.ID] = execution
		e.mutex.Unlock()
		e.persistExecution(execution)
	} else if execution.GetStatus() != StatusAwaitingApproval && execution.GetStatus() != StatusPending {
		return
	}
	e.failExecution(execution, errors.New(reason))
	e.endBindingOfApproval(rec, execution)
}

// endBindingOfApproval ends the run binding of a run an approval failed (expired,
// rejected-unrestorable, checkpoint lost). The grant binding comes from the execution
// this node holds, else from the checkpoint when it can still be read.
func (e *Engine) endBindingOfApproval(rec *business.WorkflowApproval, execution *WorkflowExecution) {
	run := execution.Restricted
	if run == nil && e.endRunBinding != nil && e.secrets != nil {
		ctx, cancel := context.WithTimeout(context.Background(), approvalStoreTimeout)
		defer cancel()
		if cp, err := e.loadCheckpoint(ctx, rec); err == nil {
			run = cp.Restricted
		}
	}
	if run != nil && e.endRunBinding != nil {
		e.endRunBinding(context.Background(), *run)
	}
}

// RecoverApprovals expires approvals past their deadline and fails their runs, and
// resumes decided approvals nobody is resuming. Every node runs it at start and
// periodically; the store's compare-and-set decides which node acts on each approval.
func (e *Engine) RecoverApprovals(ctx context.Context) error {
	if e.approvalStore == nil {
		return nil
	}
	now := time.Now()
	var errs []error

	expired, err := e.approvalStore.ExpireDue(ctx, now)
	if err != nil {
		errs = append(errs, fmt.Errorf("expire due approvals: %w", err))
	}
	for _, rec := range expired {
		e.failRunOfApproval(rec, "approval timed out before a decision was made")
		e.deleteCheckpoint(rec.CheckpointRef)
	}

	unresumed, err := e.approvalStore.ListUnresumed(ctx, now, e.approvalLease)
	if err != nil {
		errs = append(errs, fmt.Errorf("list unresumed approvals: %w", err))
	}
	for _, rec := range unresumed {
		_, err := e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
		if err != nil && !errors.Is(err, business.ErrApprovalAlreadyClaimed) {
			e.logger.Warn("Approval could not be resumed",
				"approval_id", logging.SanitizeLogValue(rec.ApprovalID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	return errors.Join(errs...)
}

// StartApprovalRecovery runs RecoverApprovals once now and then every interval
// until the engine is shut down or ctx ends.
func (e *Engine) StartApprovalRecovery(ctx context.Context, interval time.Duration) {
	if e.approvalStore == nil || interval <= 0 {
		return
	}
	sweep := func() {
		if err := e.RecoverApprovals(ctx); err != nil {
			e.logger.Warn("Approval recovery sweep failed",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	sweep()
	e.background.Add(1)
	go func() {
		defer e.background.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-e.baseCtx.Done():
				return
			case <-ticker.C:
				sweep()
			}
		}
	}()
}

// Shutdown stops the approval sweep and cancels runs resumed from approvals. Their
// claims stay in the store, so another engine finishes them once the lease lapses.
func (e *Engine) Shutdown() {
	e.backgroundMu.Lock()
	e.baseCancel()
	e.backgroundMu.Unlock()
	e.background.Wait()
}

// startBackground adds a goroutine for Shutdown to wait for, which the caller then starts
// and ends with background.Done. It returns false once Shutdown has begun.
func (e *Engine) startBackground() bool {
	e.backgroundMu.Lock()
	defer e.backgroundMu.Unlock()
	if e.baseCtx.Err() != nil {
		return false
	}
	e.background.Add(1)
	return true
}

// budgetOf returns what a grant-bound execution has consumed of its bounds, or nil for
// an unbound one.
func budgetOf(execution *WorkflowExecution) *RestrictedBudget {
	if execution.Restricted == nil || execution.Context == nil {
		return nil
	}
	state := restrictedStateFrom(execution.Context)
	if state == nil {
		return nil
	}
	b := state.budget()
	return &b
}

// options returns the bounds a resumed tail runs under: the defaults, with guard as the
// run guard. The tail never takes bounds from the checkpoint, which is stored data.
func (b *RestrictedBudget) options(guard RunGuard) RestrictedOptions {
	return RestrictedOptions{RunGuard: guard}
}

// used returns what b recorded as consumed, never below zero; a nil budget consumed
// nothing.
func (b *RestrictedBudget) used() RestrictedBudget {
	if b == nil {
		return RestrictedBudget{}
	}
	return RestrictedBudget{Steps: max(b.Steps, 0), Iterations: max(b.Iterations, 0), Elapsed: max(b.Elapsed, 0)}
}

// ResumeGuardFunc rebuilds the run guard of a grant-bound run that resumes after an
// approval, from its grant binding. It must return an error when the automation run or
// grant cannot be found; the resume then fails closed.
type ResumeGuardFunc func(ctx context.Context, run RestrictedRun, tenantID string) (RunGuard, error)

// WithResumeGuard gives the engine the way to rebuild the run guard of a grant-bound run
// resumed from an approval checkpoint. Without it such a run fails closed on resume.
func WithResumeGuard(fn ResumeGuardFunc) EngineOption {
	return func(e *Engine) { e.resumeGuardFn = fn }
}

// errResumeUnbound is returned for a checkpoint whose grant binding does not match the
// run record it was stored with.
var errResumeUnbound = errors.New("the suspended run's grant binding does not match its run record")

// ErrResumeGuardUnavailable is returned when a grant-bound run cannot resume because its
// run guard could not be rebuilt.
var ErrResumeGuardUnavailable = errors.New("the suspended run's grant guard is not available")

// failingGuard is the guard of a resume that was refused: every step is refused.
func failingGuard(err error) RunGuard { return func(context.Context) error { return err } }

// resumeGuard cross-checks the grant binding a checkpoint carries against its run
// record and origin, and rebuilds the run guard. For an unbound run it returns nil. On
// any refusal it returns a guard that refuses every step with the error.
func (e *Engine) resumeGuard(ctx context.Context, cp *approvalCheckpoint, tenantID string) (RunGuard, error) {
	if cp.Restricted == nil {
		// A run record of grant authority with no grant binding is a binding that was lost.
		if cp.RunRecord != nil && cp.RunRecord.Authority == RunAuthorityGrant {
			return failingGuard(errResumeUnbound), errResumeUnbound
		}
		return nil, nil
	}
	if err := checkResumeBinding(cp); err != nil {
		return failingGuard(err), err
	}
	if e.resumeGuardFn == nil {
		return failingGuard(ErrResumeGuardUnavailable), ErrResumeGuardUnavailable
	}
	guard, err := e.resumeGuardFn(ctx, *cp.Restricted, tenantID)
	if err != nil || guard == nil {
		return failingGuard(ErrResumeGuardUnavailable), ErrResumeGuardUnavailable
	}
	return guard, nil
}

// checkResumeBinding requires a checkpoint with a grant binding to carry a run record of
// grant authority naming the same grant and an origin; an origin of the grant itself
// must name the same grant and the binding's tenant ceiling.
func checkResumeBinding(cp *approvalCheckpoint) error {
	rec, origin, run := cp.RunRecord, cp.RunOrigin, cp.Restricted
	if rec == nil || origin == nil || rec.Authority != RunAuthorityGrant || rec.GrantID == "" || rec.GrantID != run.GrantID {
		return errResumeUnbound
	}
	if origin.Kind == business.RunOriginGrant && (origin.ID != run.GrantID || origin.Tenant != run.Ceiling) {
		return errResumeUnbound
	}
	return nil
}

// firstError returns the first non-nil error of errs.
func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// WithRunBindingEnd gives the engine the function that ends the automation run a
// grant-bound execution belongs to. The engine calls it once a resumed grant-bound
// execution reaches a terminal status (a run that never suspended is ended by whoever
// started it), so the run no longer holds one of its grant's open-run slots.
func WithRunBindingEnd(fn func(ctx context.Context, run RestrictedRun)) EngineOption {
	return func(e *Engine) { e.endRunBinding = fn }
}

// endGrantBinding ends the run binding of a resumed grant-bound execution that reached
// a terminal status. A run cut short by shutdown, or suspended at another gate, keeps it.
func (e *Engine) endGrantBinding(execution *WorkflowExecution) {
	if e.endRunBinding == nil || execution.Restricted == nil || e.baseCtx.Err() != nil {
		return
	}
	switch execution.GetStatus() {
	case StatusCompleted, StatusFailed, StatusCancelled:
		e.endRunBinding(context.WithoutCancel(execution.Context), *execution.Restricted)
	}
}
