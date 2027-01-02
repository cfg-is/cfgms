// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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

// checkpointName begins the name of a checkpoint in the secrets provider. A name has no "/":
// the controller's provider stores it as a config name.
const checkpointName = "workflow-approval-"

// checkpointKey is the reference to the checkpoint of an approval: the tenant and the name, as
// GetSecret takes them. Earlier releases read it with GetSecret.
func checkpointKey(tenantID, approvalID string) string {
	return tenantID + "/" + checkpointName + approvalID
}

// tenantCheckpoint returns the provider and the name to address the checkpoint ref of tenantID
// with, when the provider takes the tenant apart from the name: a tenant ID can contain "/",
// which makes the reference ambiguous. ok is false for a provider that does not, and for a
// reference of an earlier release; both take the reference as it is.
func (e *Engine) tenantCheckpoint(tenantID, ref string) (acc secretsif.TenantSecretAccessor, name string, ok bool) {
	acc, ok = e.secrets.(secretsif.TenantSecretAccessor)
	name, inTenant := strings.CutPrefix(ref, tenantID+"/")
	return acc, name, ok && inTenant && strings.HasPrefix(name, checkpointName)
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
	waits := func() bool {
		execution.gateMu.Lock()
		defer execution.gateMu.Unlock()
		if execution.GetStatus().IsTerminal() {
			return false // cancelled before the gate: nothing is stored for a decision
		}
		approval, err := e.persistApprovalGate(execution, workflow)
		if err != nil {
			e.failExecution(execution, fmt.Errorf("approval gate could not be recorded: %w", err))
			execution.setOver() // stored at the end of the run: the approval can be there all the same
			return false
		}
		gate := &approvalGate{approval: approval}
		execution.gates = append(execution.gates, gate)
		execution.waitsFor.Store(gate)
		waits := execution.SetStatus(StatusAwaitingApproval)
		execution.unsettled.Store(!waits) // cancelled while the gate was stored
		return waits
	}()
	if !waits {
		return
	}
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

func (e *Engine) persistApprovalGate(execution *WorkflowExecution, workflow Workflow) (*business.WorkflowApproval, error) {
	if execution.TenantID == "" {
		return nil, fmt.Errorf("approval steps require a tenant context")
	}
	gateStepID := execution.GetCurrentStep()
	gateIndex, err := topLevelApprovalGate(workflow, gateStepID)
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("checkpoint could not be encoded: %w", err)
	}

	id := approvalID(execution.ID, gateStepID)
	ref := checkpointKey(execution.TenantID, id)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(execution.Context), approvalStoreTimeout)
	defer cancel()
	key := ref
	if _, name, ok := e.tenantCheckpoint(execution.TenantID, ref); ok {
		key = name
	}
	if err := e.secrets.StoreSecret(ctx, &secretsif.SecretRequest{
		Key:         key,
		Value:       string(payload),
		CreatedBy:   "workflow-engine",
		TenantID:    execution.TenantID,
		Description: "workflow approval checkpoint",
	}); err != nil {
		return nil, fmt.Errorf("checkpoint could not be stored: %w", err)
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
		e.deleteCheckpoint(record)
		return nil, fmt.Errorf("approval could not be stored: %w", err)
	}
	return record, nil
}

// approvalGate is an approval that can start steps of a run: the one the run waits for, or
// the one it was resumed from. It ties a cancel of the run to the stored approval, which is
// what every node reads.
type approvalGate struct {
	approval *business.WorkflowApproval
	resumed  bool // the run is the tail after the gate
	closed   bool // a cancel closed the approval: it starts nothing any more
	dropped  bool // the checkpoint behind a closed approval was deleted
}

// errRunContinued is the refusal of a cancel on a node that held a run while it waited, when
// the approval was decided or expired since: the node that took that step holds the run now.
var errRunContinued = fmt.Errorf("the run no longer waits here: %w", business.ErrApprovalAlreadyDecided)

// cancelMarkTimeout bounds how long a cancel tries to end the claim of the approval that the
// run was resumed from. The end of the run tries again, and then every recovery of this node.
const cancelMarkTimeout = 5 * time.Second

// overdueClaimWindow bounds one try of a recovery to end an overdue claim, and one read of a
// claim by a cancel.
const overdueClaimWindow = time.Second

// closeGates closes every approval of a run that is being cancelled, so that no node starts
// steps of the run after the cancel. A run that a shutdown ends does not come here: another
// node finishes it. The caller holds execution.gateMu.
func (e *Engine) closeGates(execution *WorkflowExecution) error {
	ended := execution.GetStatus().IsTerminal()
	for _, gate := range execution.gates {
		if gate.closed {
			continue
		}
		if err := e.closeGate(gate, ended); err != nil {
			return err
		}
		gate.closed = true
	}
	return nil
}

// dropCheckpoint deletes the checkpoint of the gate a cancelled run waited at, once. The
// caller holds execution.gateMu.
func (e *Engine) dropCheckpoint(execution *WorkflowExecution) {
	gate := execution.waitsFor.Load()
	if gate == nil || !gate.closed || gate.dropped {
		return
	}
	gate.dropped = true
	e.deleteCheckpoint(gate.approval)
}

// closeGate closes one approval. ended says that the run is cancelled already, not waiting.
func (e *Engine) closeGate(gate *approvalGate, ended bool) error {
	rec := gate.approval
	if gate.resumed {
		return e.endCancelledClaim(rec, ended)
	}
	ctx, cancel := context.WithTimeout(context.Background(), approvalStoreTimeout)
	defer cancel()
	err := e.approvalStore.DecideApproval(ctx, rec.TenantID, rec.ApprovalID, business.ApprovalStatusCancelled,
		"", "the run was cancelled", time.Now())
	if err == nil {
		return nil
	}
	if errors.Is(err, business.ErrApprovalAlreadyDecided) {
		return e.closeDecided(ctx, rec, ended)
	}
	if cur, getErr := e.approvalStore.GetApproval(ctx, rec.TenantID, rec.ApprovalID); getErr == nil && cur.Status == business.ApprovalStatusCancelled {
		return nil // the write landed, only its answer was lost
	}
	return errGateNotClosed(err)
}

// takenOver reports whether another node holds a live claim on the approval that a run at work
// here was resumed from, or ran its steps to their end: the claim of this node had lapsed. When
// that cannot be read, and when the claim of the other node has lapsed too, the run counts as
// this node's.
func (e *Engine) takenOver(execution *WorkflowExecution) bool {
	gate, status := execution.resumedFrom, execution.GetStatus()
	if gate == nil || status == StatusAwaitingApproval || status.IsTerminal() {
		return false
	}
	rec := gate.approval
	ctx, cancel := context.WithTimeout(context.Background(), overdueClaimWindow)
	defer cancel()
	cur, err := e.approvalStore.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
	if err != nil || cur.ResumeClaimedBy == "" || cur.ResumeClaimedBy == e.nodeID {
		return false
	}
	return !cur.ResumedAt.IsZero() || time.Since(cur.ResumeClaimedAt) < e.approvalLease
}

// letGoOf gives up this node's copy of a run that another node continues. From then on the
// stored state answers for the run.
func (e *Engine) letGoOf(execution *WorkflowExecution) {
	execution.letGo.Store(true)
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if e.executions[execution.ID] == execution {
		delete(e.executions, execution.ID)
	}
}

func errGateNotClosed(cause error) error {
	return fmt.Errorf("the approval of the run could not be closed: %w", cause)
}

// closeDecided is closeGate for an approval that is not pending any more.
func (e *Engine) closeDecided(ctx context.Context, rec *business.WorkflowApproval, ended bool) error {
	cur, err := e.approvalStore.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
	switch {
	case err != nil:
		return errGateNotClosed(err)
	case cur.Status == business.ApprovalStatusCancelled:
		return nil // an earlier try closed it and lost the answer
	case !ended:
		return errRunContinued
	}
	// Decided between the storing of the gate and this cancel. A claim shows that no other
	// node has the run.
	err = e.approvalStore.ClaimResume(ctx, rec.TenantID, rec.ApprovalID, e.nodeID, time.Now(), e.approvalLease)
	switch {
	case err == nil:
		return e.endCancelledClaim(rec, ended)
	case errors.Is(err, business.ErrApprovalNotDecided):
		return nil // expired: it starts nothing
	case errors.Is(err, business.ErrApprovalAlreadyClaimed):
		return errRunContinued
	}
	return errGateNotClosed(err)
}

// endCancelledClaim is endClaim for the approval of a run that is being cancelled. ended says
// that the run is stopped already, not waiting.
func (e *Engine) endCancelledClaim(rec *business.WorkflowApproval, ended bool) error {
	err := e.endClaim(rec, min(cancelMarkTimeout, e.claimEndWindow))
	switch {
	case err == nil:
		return nil
	case ended:
		return fmt.Errorf("the run was stopped, but its approval could not be closed: %w", err)
	}
	return fmt.Errorf("the run still waits: an earlier approval of it could not be closed: %w", err)
}

// endClaim ends the claim cycle of an approval whose steps are over, so that no node resumes
// the run from it. When the store fails for the whole window, it returns the error and keeps
// the approval in overdueClaims. An approval that is not decided has no claim to end.
func (e *Engine) endClaim(rec *business.WorkflowApproval, window time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), window)
	defer cancel()
	err := e.markResumedWithRetry(ctx, rec)
	if errors.Is(err, business.ErrApprovalNotDecided) {
		err = nil
	}
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if err != nil && !errors.Is(err, business.ErrApprovalNotFound) {
		e.overdueClaims[approvalKey(rec)] = rec
	} else {
		delete(e.overdueClaims, approvalKey(rec))
	}
	return err
}

// endOverdueClaims ends the claims that endClaim could not end. It stops at the first
// failure: the next recovery goes on.
func (e *Engine) endOverdueClaims() error {
	e.mutex.RLock()
	overdue := slices.Collect(maps.Values(e.overdueClaims))
	e.mutex.RUnlock()
	for _, rec := range overdue {
		if err := e.endClaim(rec, overdueClaimWindow); err != nil && !errors.Is(err, business.ErrApprovalNotFound) {
			return fmt.Errorf("end the claim of an approval whose steps are over: %w", err)
		}
		e.deleteCheckpoint(rec)
	}
	return nil
}

func approvalKey(rec *business.WorkflowApproval) string {
	return rec.TenantID + "/" + rec.ApprovalID
}

// tailIsDone reports whether no other node may finish a resumed run that ended here: true
// unless the shutdown of this node cut it short and no cancel had ended it. The status does
// not tell: a try step can swallow the interruption, and the run then ends as completed.
func (e *Engine) tailIsDone(execution *WorkflowExecution) bool {
	if e.baseCtx.Err() == nil {
		return true
	}
	execution.gateMu.Lock()
	defer execution.gateMu.Unlock()
	for _, gate := range execution.gates {
		if gate.resumed && gate.closed {
			return true
		}
	}
	return false
}

// continuedElsewhere reports whether a run that waits at a gate on this node has left the
// gate: its approval was decided or expired, and only the store has the state of the run. A
// decision whose resume has not started yet counts too. When that cannot be read, this
// node's copy stands.
func (e *Engine) continuedElsewhere(ctx context.Context, execution *WorkflowExecution) bool {
	if e.executionStore == nil || execution.GetStatus() != StatusAwaitingApproval {
		return false
	}
	gate := execution.waitsFor.Load()
	if gate == nil {
		return false
	}
	cur, err := e.approvalStore.GetApproval(ctx, gate.approval.TenantID, gate.approval.ApprovalID)
	return err == nil && cur.Status != business.ApprovalStatusPending
}

// continuedRuns is continuedElsewhere for the runs of one tenant, with one read of the
// approval store. It returns the IDs of the runs that have left their gate.
func (e *Engine) continuedRuns(ctx context.Context, tenantID string, held []*WorkflowExecution) map[string]bool {
	waiting := make(map[string]string) // approval ID -> execution ID
	for _, execution := range held {
		if gate := execution.waitsFor.Load(); gate != nil && execution.GetStatus() == StatusAwaitingApproval {
			waiting[gate.approval.ApprovalID] = execution.ID
		}
	}
	left := make(map[string]bool, len(waiting))
	if len(waiting) == 0 {
		return left
	}
	// Read after the runs: an approval stored since then is not taken for a decided one.
	pending, err := e.approvalStore.ListPending(ctx, tenantID)
	if err != nil {
		return left
	}
	for _, a := range pending {
		delete(waiting, a.ApprovalID)
	}
	for _, executionID := range waiting {
		left[executionID] = true
	}
	return left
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

func (e *Engine) deleteCheckpoint(rec *business.WorkflowApproval) {
	if rec.CheckpointRef == "" || e.secrets == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), approvalStoreTimeout)
	defer cancel()
	remove := func() error { return e.secrets.DeleteSecret(ctx, rec.CheckpointRef) }
	if acc, name, ok := e.tenantCheckpoint(rec.TenantID, rec.CheckpointRef); ok {
		remove = func() error { return acc.DeleteTenantSecret(ctx, rec.TenantID, name) }
	}
	if err := remove(); err != nil {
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
// It returns business.ErrApprovalAlreadyClaimed when another claim is live,
// business.ErrApprovalNotDecided while the approval is pending or expired, and
// ErrRunOver when a cancel ended the run or it came to its end.
func (e *Engine) ResumeFromApproval(ctx context.Context, tenantID, approvalID string) (*WorkflowExecution, error) {
	if e.approvalStore == nil || e.secrets == nil {
		return nil, fmt.Errorf("approval store is not configured")
	}
	// Taken before the claim: once Shutdown has begun the approval stays unclaimed for another
	// engine, and Shutdown waits for a resume that is already under way.
	if !e.startBackground() {
		return nil, fmt.Errorf("engine is shut down")
	}
	defer e.background.Done()
	rec, err := e.approvalStore.GetApproval(ctx, tenantID, approvalID)
	if err != nil {
		return nil, err
	}

	release, err := e.startResume(rec)
	if err != nil {
		return nil, err
	}
	if err := e.claimResume(ctx, rec); err != nil {
		release()
		return nil, err
	}

	cp, err := e.checkpointToResume(ctx, rec)
	if err != nil {
		defer release()
		return nil, err
	}

	guard, guardErr := e.resumeGuard(ctx, cp, rec.TenantID)
	execution := e.restoredExecution(rec, cp, guard)
	execution.resumedFrom = &approvalGate{approval: rec, resumed: true}
	execution.gates = []*approvalGate{execution.resumedFrom}
	e.restoreCallBindings(ctx, execution, cp)

	workflow := cp.Workflow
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
		e.finishResume(execution, rec, release, true)
		return execution, nil
	}

	e.background.Go(func() {
		e.runWorkflowSteps(execution, workflow, tail, func() { e.endTail(execution, rec, release) })
	})
	return execution, nil
}

// endTail is what the end of a resumed run does. A run cut short by engine shutdown keeps its
// claim, so the lease lapses and another engine finishes it. A run this node let go of belongs
// to another node with its claim and its grant binding.
func (e *Engine) endTail(execution *WorkflowExecution, rec *business.WorkflowApproval, release func()) {
	if execution.letGo.Load() || execution.unsettled.Load() {
		release()
		return
	}
	e.endGrantBinding(execution)
	e.finishResume(execution, rec, release, e.tailIsDone(execution))
}

// endCancelledTail is endTail for a run that a cancel ended while it stored its next
// gate, once the cancel has settled that no other node has the run. An approval that is not closed
// keeps its checkpoint until a recovery closes it.
func (e *Engine) endCancelledTail(execution *WorkflowExecution) {
	e.endGrantBinding(execution)
	if execution.resumedFrom != nil && execution.resumedFrom.closed {
		e.deleteCheckpoint(execution.resumedFrom.approval)
	}
}

// startResume marks a resume of rec as in flight on this node until release is called. A
// claim by this node's own in-flight resume is not a stale claim, nor is one whose steps are
// over here: both are business.ErrApprovalAlreadyClaimed.
func (e *Engine) startResume(rec *business.WorkflowApproval) (release func(), err error) {
	key := approvalKey(rec)
	e.mutex.Lock()
	defer e.mutex.Unlock()
	_, busy := e.resuming[key]
	if _, overdue := e.overdueClaims[key]; busy || overdue {
		return nil, business.ErrApprovalAlreadyClaimed
	}
	e.resuming[key] = struct{}{}
	return func() {
		e.mutex.Lock()
		defer e.mutex.Unlock()
		delete(e.resuming, key)
	}, nil
}

// claimResume claims the decided approval rec for this node. The approval of a run that is over
// is not claimed: its claim cycle ends and nothing is resumed. When that cannot be told now,
// nothing is claimed either and recovery tries again.
func (e *Engine) claimResume(ctx context.Context, rec *business.WorkflowApproval) error {
	over, err := e.runIsOver(ctx, rec)
	if err != nil {
		return fmt.Errorf("the state of the run could not be read: %w", err)
	}
	if !over {
		return e.approvalStore.ClaimResume(ctx, rec.TenantID, rec.ApprovalID, e.nodeID, time.Now(), e.approvalLease)
	}
	if err := e.approvalStore.MarkResumed(ctx, rec.TenantID, rec.ApprovalID, time.Now()); err != nil {
		return fmt.Errorf("%w; the approval could not be closed: %w", ErrRunOver, err)
	}
	e.endCheckpointBinding(rec)
	e.deleteCheckpoint(rec)
	return ErrRunOver
}

// checkpointToResume loads the checkpoint of the claimed approval rec. When it cannot be
// restored the run fails and the claim cycle of the approval ends. The claim cycle ends too,
// with business.ErrApprovalAlreadyClaimed, when an earlier claimer had got as far as a later
// gate: what is left of the run belongs to the approval of that gate.
func (e *Engine) checkpointToResume(ctx context.Context, rec *business.WorkflowApproval) (*approvalCheckpoint, error) {
	cp, err := e.loadCheckpoint(ctx, rec)
	if rec.ResumeClaimedBy != "" && errors.Is(err, errCheckpointNotRead) {
		// An earlier claimer can have got as far as a later gate, which only the checkpoint
		// tells. The claim lapses, and a later recovery tries again.
		return nil, err
	}
	if err != nil {
		e.failUnrestorable(rec, err)
		return nil, fmt.Errorf("checkpoint cannot be restored: %w", err)
	}
	AssignStepIDs(cp.Workflow.Steps)
	if rec.ResumeClaimedBy == "" {
		return cp, nil // rec was read before this claim: nobody ran the steps before
	}
	switch over, err := e.reachedLaterGate(ctx, rec, cp.Workflow.Steps[cp.GateIndex+1:]); {
	case err != nil:
		return nil, fmt.Errorf("the later approvals of the run could not be read: %w", err)
	case over:
		if e.endClaimLogged(rec, overdueClaimWindow) {
			e.deleteCheckpoint(rec)
		}
		return nil, business.ErrApprovalAlreadyClaimed
	}
	return cp, nil
}

// runIsOver reports whether the run behind rec has ended for good, so that no node resumes it.
// The stored run says so (executionPayload.Over). A node of an earlier release did not store
// that and left the approval of a run it cancelled pending: an approval that no node ever
// claimed tells its cancel from a shutdown, which leaves a waiting run waiting and cuts short
// only a run that was resumed.
func (e *Engine) runIsOver(ctx context.Context, rec *business.WorkflowApproval) (bool, error) {
	if e.executionStore == nil {
		return false, nil
	}
	stored, err := e.executionStore.Get(ctx, rec.TenantID, rec.ExecutionID)
	if errors.Is(err, business.ErrWorkflowExecutionNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if run, err := executionFromRecord(stored); err == nil && run.over && run.Status.IsTerminal() {
		return true, nil
	}
	if stored.Status != string(StatusCancelled) {
		return false, nil
	}
	// The claim is read again after the run: a node can have claimed and stopped since.
	cur, err := e.approvalStore.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
	return err == nil && cur.ResumeClaimedBy == "", err
}

// reachedLaterGate reports whether the run behind rec stored the approval of a gate after the
// one of rec. The steps up to that gate are then over, whatever became of the run since: it
// waits there, was continued from there, or has ended. steps are the steps after rec's gate.
func (e *Engine) reachedLaterGate(ctx context.Context, rec *business.WorkflowApproval, steps []Step) (bool, error) {
	for _, step := range steps {
		if step.Approval == nil {
			continue
		}
		_, err := e.approvalStore.GetApproval(ctx, rec.TenantID, approvalID(rec.ExecutionID, step.ID))
		if !errors.Is(err, business.ErrApprovalNotFound) {
			return err == nil, err
		}
	}
	return false, nil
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
// approval's claim cycle and drops the checkpoint. The end of the run is stored first: while
// the claim cannot be ended, the stored run tells every node that it is over.
func (e *Engine) finishResume(execution *WorkflowExecution, rec *business.WorkflowApproval, release func(), finished bool) {
	defer release()
	if !finished {
		return
	}
	if execution.setOver() {
		e.saveExecution(execution)
	}
	if e.endClaimLogged(rec, e.claimEndWindow) {
		e.deleteCheckpoint(rec)
	}
}

// endClaimLogged is endClaim for a caller that has nobody to tell: it logs a failure and
// reports whether the claim ended.
func (e *Engine) endClaimLogged(rec *business.WorkflowApproval, window time.Duration) bool {
	err := e.endClaim(rec, window)
	if err != nil {
		e.logger.Warn("Approval could not be marked resumed",
			"approval_id", logging.SanitizeLogValue(rec.ApprovalID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	return err == nil
}

// storeRetryBackoff is the first wait between attempts of retryStoreCall, doubled each
// time up to storeRetryMaxBackoff.
const (
	storeRetryBackoff    = 10 * time.Millisecond
	storeRetryMaxBackoff = 500 * time.Millisecond
)

// retryStoreCall calls a store until it succeeds, ctx ends, or it returns one of the final
// errors, which another attempt cannot change. It returns the last error.
func retryStoreCall(ctx context.Context, call func() error, final ...error) error {
	backoff := storeRetryBackoff
	for {
		err := call()
		if err == nil || slices.ContainsFunc(final, func(f error) bool { return errors.Is(err, f) }) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, storeRetryMaxBackoff)
	}
}

// markResumedWithRetry marks rec resumed, retrying a failed store write until
// ctx ends. The run has already completed here; an unmarked approval is
// claimable again once its lease lapses, so one transient write failure (the
// flatfile provider's atomic rename on Windows does not retry internally)
// would otherwise run the tail a second time. A missing or undecided record
// can never succeed, so those errors return at once.
func (e *Engine) markResumedWithRetry(ctx context.Context, rec *business.WorkflowApproval) error {
	return retryStoreCall(ctx, func() error {
		return e.approvalStore.MarkResumed(ctx, rec.TenantID, rec.ApprovalID, time.Now())
	}, business.ErrApprovalNotFound, business.ErrApprovalNotDecided)
}

func (e *Engine) readCheckpoint(ctx context.Context, rec *business.WorkflowApproval) (*secretsif.Secret, error) {
	if acc, name, ok := e.tenantCheckpoint(rec.TenantID, rec.CheckpointRef); ok {
		return acc.GetTenantSecret(ctx, rec.TenantID, name)
	}
	return e.secrets.GetSecret(ctx, rec.CheckpointRef)
}

// errCheckpointNotRead is a failed read of a checkpoint that may still be there.
var errCheckpointNotRead = errors.New("checkpoint unavailable")

func (e *Engine) loadCheckpoint(ctx context.Context, rec *business.WorkflowApproval) (*approvalCheckpoint, error) {
	if rec.CheckpointRef == "" {
		return nil, fmt.Errorf("approval has no checkpoint reference")
	}
	secret, err := e.readCheckpoint(ctx, rec)
	switch {
	case errors.Is(err, secretsif.ErrSecretNotFound), errors.Is(err, secretsif.ErrSecretExpired), errors.Is(err, secretsif.ErrSecretUndecryptable):
		return nil, fmt.Errorf("checkpoint unavailable: %w", err)
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errCheckpointNotRead, err)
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
	e.endClaimLogged(rec, overdueClaimWindow)
}

// failRunOfApproval fails the run behind rec with reason. It updates the execution
// this node holds, or, after a restart when it holds none, records a failed
// execution from the approval record so the run stays visible. An approval that expires was
// never claimed, so a run that is stored as ended then ended while it waited, and stays as it
// is. The run of a claimed approval can be stored as cancelled by a shutdown, and is failed.
func (e *Engine) failRunOfApproval(rec *business.WorkflowApproval, reason string) {
	execution := e.heldAtGate(rec)
	if execution == nil {
		var err error
		if execution, err = e.restoreToFail(rec); err != nil {
			e.logger.Warn("Run of an approval not marked failed: its stored record could not be read",
				"execution_id", logging.SanitizeLogValue(rec.ExecutionID),
				"error", logging.SanitizeLogValue(err.Error()))
			return
		}
		if execution == nil {
			e.endCheckpointBinding(rec)
			return
		}
	} else if status := execution.GetStatus(); status != StatusAwaitingApproval && status != StatusPending {
		return
	}
	e.failExecution(execution, errors.New(reason))
	e.endBindingOfApproval(rec, execution)
}

// heldAtGate returns the execution this node holds for the run behind rec, or nil. A copy that
// waits at another gate is old, since another node took the run on from there: it is nil too.
func (e *Engine) heldAtGate(rec *business.WorkflowApproval) *WorkflowExecution {
	e.mutex.RLock()
	execution := e.executions[rec.ExecutionID]
	e.mutex.RUnlock()
	if execution == nil || execution.GetStatus() != StatusAwaitingApproval {
		return execution
	}
	if gate := execution.waitsFor.Load(); gate != nil && gate.approval.ApprovalID != rec.ApprovalID {
		return nil
	}
	return execution
}

// restoreToFail rebuilds the run behind rec from its stored record, to be failed, and holds it
// on this node. It returns nil for a run that had ended before its approval expired. The
// rebuilt execution replaces the stored one, so it carries the stored run record and steps.
// When these cannot be read the run is not rewritten: a write without them would make a run
// another tenant owns look owned by the run tenant for good.
func (e *Engine) restoreToFail(rec *business.WorkflowApproval) (*WorkflowExecution, error) {
	stored, err := e.storedRun(rec.TenantID, rec.ExecutionID)
	switch {
	case err != nil:
		return nil, err
	case stored == nil:
		stored = &WorkflowExecution{Record: nil, StartTime: rec.RequestedAt, StepResults: make(map[string]StepResult)}
	case rec.Status == business.ApprovalStatusExpired && stored.Status.IsTerminal():
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	execution := &WorkflowExecution{
		ID:             rec.ExecutionID,
		WorkflowName:   rec.WorkflowName,
		TenantID:       rec.TenantID,
		Record:         stored.Record,
		StartTime:      stored.StartTime,
		StepResults:    stored.StepResults,
		ExecutionTrace: stored.ExecutionTrace,
		Variables:      make(map[string]any),
		Context:        ctx,
		Cancel:         func() {},
		Done:           make(chan struct{}),
	}
	close(execution.Done)
	execution.SetCurrentStep(rec.StepID)
	e.mutex.Lock()
	e.executions[execution.ID] = execution
	e.mutex.Unlock()
	return execution, nil
}

// endBindingOfApproval ends the run binding of a run an approval failed (expired,
// rejected-unrestorable, checkpoint lost). The grant binding comes from the execution
// this node holds, else from the checkpoint when it can still be read. A run that another run
// called leaves the binding to that run.
func (e *Engine) endBindingOfApproval(rec *business.WorkflowApproval, execution *WorkflowExecution) {
	switch {
	case execution.noScripts:
	case execution.Restricted == nil:
		e.endCheckpointBinding(rec)
	case e.endRunBinding != nil:
		e.endRunBinding(context.Background(), *execution.Restricted)
	}
}

// endCheckpointBinding ends the run binding the checkpoint of rec holds, for a run this node
// does not hold.
func (e *Engine) endCheckpointBinding(rec *business.WorkflowApproval) {
	if e.endRunBinding == nil || e.secrets == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), approvalStoreTimeout)
	defer cancel()
	if cp, err := e.loadCheckpoint(ctx, rec); err == nil && !cp.NoScripts && cp.Restricted != nil {
		e.endRunBinding(context.Background(), *cp.Restricted)
	}
}

// RecoverApprovals ends the claims this node could not end before, expires approvals past
// their deadline and fails their runs, and resumes decided approvals nobody is resuming. Every node runs it at start and
// periodically; the store's compare-and-set decides which node acts on each approval.
func (e *Engine) RecoverApprovals(ctx context.Context) error {
	if e.approvalStore == nil {
		return nil
	}
	now := time.Now()
	var errs []error
	if err := e.endOverdueClaims(); err != nil {
		errs = append(errs, err)
	}

	expired, err := e.approvalStore.ExpireDue(ctx, now)
	if err != nil {
		errs = append(errs, fmt.Errorf("expire due approvals: %w", err))
	}
	for _, rec := range expired {
		e.failRunOfApproval(rec, "approval timed out before a decision was made")
		e.deleteCheckpoint(rec)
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
// until the engine is shut down or ctx ends. Shutdown waits for a sweep that is under way;
// once it has begun no sweep starts.
func (e *Engine) StartApprovalRecovery(ctx context.Context, interval time.Duration) {
	if e.approvalStore == nil || interval <= 0 || !e.startBackground() {
		return
	}
	defer e.background.Done()
	sweep := func() {
		if err := e.RecoverApprovals(ctx); err != nil {
			e.logger.Warn("Approval recovery sweep failed",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	sweep()
	e.background.Go(func() {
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
	})
}

// Shutdown stops the approval sweep and cancels runs resumed from approvals. Their
// claims stay in the store, so another engine finishes them once the lease lapses.
func (e *Engine) Shutdown() {
	e.backgroundMu.Lock()
	e.baseCancel()
	e.backgroundMu.Unlock()
	e.background.Wait()
}

// startBackground adds work for Shutdown to wait for: a goroutine that the caller then starts,
// or the call that prepares one. The caller ends it with background.Done, and until then may
// start more with background.Go. It returns false once Shutdown has begun.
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
// execution reaches a terminal status, or one that waits at a gate is cancelled (a run that
// never suspended is ended by whoever started it), so the run no longer holds one of its grant's open-run slots.
func WithRunBindingEnd(fn func(ctx context.Context, run RestrictedRun)) EngineOption {
	return func(e *Engine) { e.endRunBinding = fn }
}

// endGrantBinding ends the run binding of a resumed grant-bound execution that reached
// a terminal status. A run cut short by shutdown, or suspended at another gate, keeps it.
func (e *Engine) endGrantBinding(execution *WorkflowExecution) {
	// noScripts marks a run another run started: the binding is that run's.
	if e.endRunBinding == nil || execution.Restricted == nil || execution.noScripts || e.baseCtx.Err() != nil {
		return
	}
	switch execution.GetStatus() {
	case StatusCompleted, StatusFailed, StatusCancelled:
		e.endRunBinding(context.WithoutCancel(execution.Context), *execution.Restricted)
	}
}
