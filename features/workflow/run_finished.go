// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

// FinishedRun is what the run-finished hook learns about an execution that reached a
// terminal state and was stored: where it ran, its final status and its run record. It
// carries no variables, inputs or error text.
type FinishedRun struct {
	TenantID     string
	ExecutionID  string
	WorkflowName string
	Status       ExecutionStatus
	Record       RunRecord
}

// WithRunFinishedHook calls fn once per execution that carries a run record, after its
// terminal snapshot (completed, failed or cancelled) is stored in the execution store:
// also for a run that finishes after an approval resume, a run an approval rejection
// fails, and a start the engine refused (status failed). fn runs on the goroutine that
// stored the snapshot and must not block. Without an execution store nothing is stored
// and fn is never called.
func WithRunFinishedHook(fn func(FinishedRun)) EngineOption {
	return func(e *Engine) { e.runFinished = fn }
}

// reportRunFinished calls the run-finished hook for execution, at most once.
func (e *Engine) reportRunFinished(execution *WorkflowExecution) {
	if e.runFinished == nil || execution.Record == nil || !execution.finishReported.CompareAndSwap(false, true) {
		return
	}
	e.runFinished(FinishedRun{
		TenantID:     execution.TenantID,
		ExecutionID:  execution.ID,
		WorkflowName: execution.WorkflowName,
		Status:       execution.GetStatus(),
		Record:       *copyRunRecord(execution.Record),
	})
}
