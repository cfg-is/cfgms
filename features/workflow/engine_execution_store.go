// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// DefaultExecutionRetention is how many terminal executions per tenant the engine
// keeps in the durable store; older ones are pruned after each terminal write.
const DefaultExecutionRetention = 1000

// executionStoreTimeout bounds each execution-store call so a slow store never
// stalls a run for long.
const executionStoreTimeout = 10 * time.Second

// storedRunRetryWindow bounds how long storedRun tries a failed read again. It is short: the
// approval sweep waits for it once for each run whose approval expired.
const storedRunRetryWindow = time.Second

const (
	// terminalSaveWindow is how long the engine goes on trying to store the last snapshot
	// of an execution, which no later one replaces. It is longer than a write can wait for
	// the lock of a single-node controller's database (sqlitefile.LockWait).
	terminalSaveWindow = 15 * time.Minute

	// terminalSavePause is the pause between two of these tries.
	terminalSavePause = 2 * time.Second
)

// ErrExecutionNotFound is returned when no execution with the id exists for the tenant,
// on this node or in the durable store.
var ErrExecutionNotFound = errors.New("execution not found")

// ErrExecutionEnded is returned by CancelExecution for an execution that completed or failed
// before the cancel.
var ErrExecutionEnded = errors.New("execution has already ended")

// ErrRunOver is returned by ResumeFromApproval for the approval of a run that was cancelled or
// has ended. The run is not resumed, now or later.
var ErrRunOver = errors.New("the run was cancelled or has ended")

// WithExecutionStore gives the engine the durable store execution history is written
// through to, which makes it readable from every controller node and across restarts.
// Without one, executions are node-local and lost on restart.
func WithExecutionStore(store business.WorkflowExecutionStore) EngineOption {
	return func(e *Engine) { e.executionStore = store }
}

// WithExecutionRetention sets how many terminal executions per tenant stay in the
// durable store (default DefaultExecutionRetention). A non-positive n is ignored.
func WithExecutionRetention(n int) EngineOption {
	return func(e *Engine) {
		if n > 0 {
			e.executionRetention = n
		}
	}
}

// executionPayload is the engine-owned JSON held in WorkflowExecutionRecord.Payload.
//
// Variables are deliberately absent: they carry values resolved at run time, which
// can be secrets (the approval checkpoint holding them goes to the secrets provider
// for that reason). For the same reason the variable snapshots that errors and trace
// entries attach are dropped by scrubExecutionPayload.
type executionPayload struct {
	CurrentStep    string                `json:"current_step,omitempty"`
	StepResults    map[string]StepResult `json:"step_results,omitempty"`
	ExecutionTrace []ExecutionStep       `json:"execution_trace,omitempty"`
	Error          string                `json:"error,omitempty"`
	ErrorDetails   *WorkflowError        `json:"error_details,omitempty"`
	// RunRecord is additive: a payload written before it existed loads with no
	// record, and a reader that predates it ignores the field.
	RunRecord *RunRecord `json:"run_record,omitempty"`
	// RunOrigin is the origin the run record names (RunRecord.Origin), stored beside
	// it because it is never part of an execution read. Additive like RunRecord. It
	// has no run signature: that names the parameter values of the run, which are left
	// out for the same reason as Variables.
	RunOrigin *business.RunOrigin `json:"run_origin,omitempty"`
	// Over says that no node continues the ended run (WorkflowExecution.over). Additive like
	// RunRecord.
	Over bool `json:"over,omitempty"`
}

// scrubErrorDetails returns a copy of err without variable state or stack frames,
// recursively through child errors.
func scrubErrorDetails(err *WorkflowError) *WorkflowError {
	if err == nil {
		return nil
	}
	c := *err
	c.VariableState = nil
	c.StackTrace = nil
	if len(err.ChildErrors) > 0 {
		c.ChildErrors = make([]*WorkflowError, len(err.ChildErrors))
		for i, child := range err.ChildErrors {
			c.ChildErrors[i] = scrubErrorDetails(child)
		}
	}
	return &c
}

func scrubStepResult(r StepResult) StepResult {
	r.ErrorDetails = scrubErrorDetails(r.ErrorDetails)
	if len(r.RetryAttempts) > 0 {
		attempts := make([]RetryAttempt, len(r.RetryAttempts))
		for i, a := range r.RetryAttempts {
			a.Error = scrubErrorDetails(a.Error)
			a.Variables = nil
			attempts[i] = a
		}
		r.RetryAttempts = attempts
	}
	return r
}

// scrubStepResults returns a copy of results with every error scrubbed.
func scrubStepResults(results map[string]StepResult) map[string]StepResult {
	if results == nil {
		return nil
	}
	out := make(map[string]StepResult, len(results))
	for k, r := range results {
		out[k] = scrubStepResult(r)
	}
	return out
}

// scrubTrace clears the variable snapshots of a trace the caller owns.
func scrubTrace(trace []ExecutionStep) []ExecutionStep {
	for i := range trace {
		trace[i].Variables = nil
	}
	return trace
}

// withoutRunSignature returns o without the person's run signature, on the origins
// behind it (By) too. o itself is the live run's and is not changed.
func withoutRunSignature(o *business.RunOrigin) *business.RunOrigin {
	if o == nil {
		return nil
	}
	c := *o
	c.RunSignature = nil
	c.By = withoutRunSignature(o.By)
	return &c
}

// errUnreadableStoredPayload does not quote the payload, which can hold a signature.
var errUnreadableStoredPayload = errors.New("the execution payload is not readable JSON")

// WithoutStoredRunSignature returns the stored execution payload without the person's run
// signature of its run origin and of the origins behind it (By). Every other field stays,
// one that this build does not know too. changed is false, and cleaned is payload itself,
// when there is nothing to remove.
func WithoutStoredRunSignature(payload []byte) (cleaned []byte, changed bool, err error) {
	if len(payload) == 0 {
		return payload, false, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return payload, false, errUnreadableStoredPayload
	}
	origin, changed, err := originWithoutSignature(fields["run_origin"])
	if err != nil || !changed {
		return payload, false, err
	}
	fields["run_origin"] = origin
	if cleaned, err = json.Marshal(fields); err != nil {
		return payload, false, errUnreadableStoredPayload
	}
	return cleaned, true, nil
}

// originWithoutSignature is WithoutStoredRunSignature for the JSON of one run origin.
func originWithoutSignature(origin json.RawMessage) (json.RawMessage, bool, error) {
	if len(origin) == 0 {
		return origin, false, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(origin, &fields); err != nil {
		return origin, false, errUnreadableStoredPayload
	}
	_, changed := fields["run_signature"]
	delete(fields, "run_signature")
	by, byChanged, err := originWithoutSignature(fields["by"])
	if err != nil {
		return origin, false, err
	}
	if byChanged {
		fields["by"] = by
	}
	if !changed && !byChanged {
		return origin, false, nil
	}
	cleaned, err := json.Marshal(fields)
	if err != nil {
		return origin, false, errUnreadableStoredPayload
	}
	return cleaned, true, nil
}

// WithoutStoredErrorValues returns the stored execution payload with the texts of its
// errors shortened at business.StoredErrorValueMarkers: the errors of the run and those of
// its steps and their retries, at any depth. Every other field stays, one that this build
// does not know too. changed is false, and cleaned is payload itself, when there is
// nothing to cut.
func WithoutStoredErrorValues(payload []byte) (cleaned []byte, changed bool, err error) {
	if len(payload) == 0 {
		return payload, false, nil
	}
	if !json.Valid(payload) {
		return payload, false, errUnreadableStoredPayload
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber() // keeps every digit
	var record map[string]any
	if err := decoder.Decode(&record); err != nil {
		return payload, false, errUnreadableStoredPayload
	}
	changed = shortenErrorFields(record)
	steps, _ := record["step_results"].(map[string]any)
	for _, step := range steps {
		if fields, ok := step.(map[string]any); ok && shortenErrorFields(fields) {
			changed = true
		}
	}
	if !changed {
		return payload, false, nil
	}
	if cleaned, err = json.Marshal(record); err != nil {
		return payload, false, errUnreadableStoredPayload
	}
	return cleaned, true, nil
}

// shortenErrorFields shortens the texts in the error fields of a run or a step result.
func shortenErrorFields(fields map[string]any) (changed bool) {
	for _, name := range []string{"error", "error_details", "retry_attempts"} {
		if value, ok := editTexts(fields[name], storedErrorInPresentForm); ok {
			fields[name], changed = value, true
		}
	}
	return changed
}

// editTexts returns value with edit made to every string in it, and whether one changed.
func editTexts(value any, edit func(string) (string, bool)) (edited any, changed bool) {
	switch v := value.(type) {
	case string:
		return edit(v)
	case map[string]any:
		for key, item := range v {
			if s, ok := editTexts(item, edit); ok {
				v[key], changed = s, true
			}
		}
	case []any:
		for i, item := range v {
			if s, ok := editTexts(item, edit); ok {
				v[i], changed = s, true
			}
		}
	}
	return value, changed
}

// buildExecutionRecord snapshots execution through its thread-safe getters.
func buildExecutionRecord(execution *WorkflowExecution) (*business.WorkflowExecutionRecord, error) {
	terminal := execution.snapshotTerminal()
	results := scrubStepResults(execution.GetStepResults())
	trace := scrubTrace(execution.GetExecutionTrace())
	payload, err := json.Marshal(executionPayload{
		CurrentStep:    execution.GetCurrentStep(),
		StepResults:    results,
		ExecutionTrace: trace,
		Error:          terminal.Error,
		ErrorDetails:   scrubErrorDetails(terminal.ErrorDetails),
		RunRecord:      execution.Record,
		RunOrigin:      withoutRunSignature(storedOrigin(execution.Record)),

		Over: terminal.Over,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal execution payload: %w", err)
	}
	rec := &business.WorkflowExecutionRecord{
		TenantID:     execution.TenantID,
		ExecutionID:  execution.ID,
		WorkflowName: execution.WorkflowName,
		Status:       string(terminal.Status),
		StartTime:    execution.StartTime.UTC(),
		Payload:      payload,
	}
	if end := terminal.EndTime; end != nil {
		rec.EndTime = end.UTC()
	}
	return rec, nil
}

// executionFromRecord rebuilds a read-only WorkflowExecution. It has no Context,
// Cancel or Done: a record from the store has no live owner on this node.
func executionFromRecord(rec *business.WorkflowExecutionRecord) (*WorkflowExecution, error) {
	var p executionPayload
	if len(rec.Payload) > 0 {
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return nil, fmt.Errorf("unreadable execution payload: %w", err)
		}
	}
	ex := &WorkflowExecution{
		ID:           rec.ExecutionID,
		WorkflowName: rec.WorkflowName,
		TenantID:     rec.TenantID,
		Status:       ExecutionStatus(rec.Status),
		StartTime:    rec.StartTime,
		CurrentStep:  p.CurrentStep,
		// A stored record is scrubbed on write; scrubbing again keeps a read of an
		// older or hand-written record to the same shape as a live read.
		StepResults:    scrubStepResults(p.StepResults),
		Variables:      make(map[string]interface{}),
		ExecutionTrace: scrubTrace(p.ExecutionTrace),
		Error:          p.Error,
		ErrorDetails:   scrubErrorDetails(p.ErrorDetails),
		Record:         withStoredOrigin(p.RunRecord, p.RunOrigin),

		over: p.Over,
	}
	if ex.StepResults == nil {
		ex.StepResults = make(map[string]StepResult)
	}
	if !rec.EndTime.IsZero() {
		end := rec.EndTime
		ex.EndTime = &end
	}
	return ex, nil
}

// persistExecution writes execution's current state through to the durable store, and
// prunes the tenant's history when the execution is terminal. A store failure is
// logged and never fails or blocks the run; a terminal snapshot is tried again in the
// background (retryTerminalSave). Snapshot and write are serialized per execution so an
// older snapshot cannot land after a newer one.
func (e *Engine) persistExecution(execution *WorkflowExecution) {
	if e.saveExecution(execution) {
		e.pruneExecutions(execution)
	}
}

// saveExecution writes the execution's current snapshot through to the store and
// reports whether it stored a terminal snapshot, so the caller can prune. It is the
// only part of a terminal write a Done waiter depends on. Every terminal snapshot of an
// execution passes here (a finished or failed run, a cancelled one, a run resumed after
// an approval, a refused start), so the run-finished hook is called here, once, or by
// retryTerminalSave.
func (e *Engine) saveExecution(execution *WorkflowExecution) bool {
	terminal, err := e.writeExecution(execution)
	if err != nil && execution != nil {
		e.logExecutionStoreFailure("save", execution.ID, err)
	}
	switch {
	case !terminal:
		return false
	case err != nil:
		e.retryTerminalSave(execution)
		return false
	}
	e.reportRunFinished(execution)
	return true
}

// retryTerminalSave stores the terminal snapshot of an execution in the background, after
// a first try failed. Shutdown waits for it: it then tries once more and gives up. After
// Shutdown nothing is started.
func (e *Engine) retryTerminalSave(execution *WorkflowExecution) {
	if !execution.terminalRetry.CompareAndSwap(false, true) {
		return
	}
	if !e.startBackground() {
		execution.terminalRetry.Store(false)
		return
	}
	go func() {
		defer e.background.Done()
		defer execution.terminalRetry.Store(false)
		err := errors.New("no time left")
		end := time.Now().Add(e.terminalSaveWindow)
		for last := false; !last && time.Now().Before(end); {
			select {
			case <-e.baseCtx.Done():
				last = true
			case <-time.After(e.terminalSavePause):
			}
			if _, err = e.writeExecution(execution); err == nil {
				e.reportRunFinished(execution)
				e.pruneExecutions(execution)
				return
			}
		}
		e.logger.Error("Workflow execution store: the last state of an execution was not stored",
			"execution_id", logging.SanitizeLogValue(execution.ID), "error", logging.SanitizeLogValue(err.Error()))
	}()
}

// writeExecution stores the snapshot and reports whether it is a terminal one.
func (e *Engine) writeExecution(execution *WorkflowExecution) (terminal bool, err error) {
	if e.executionStore == nil || execution == nil {
		return false, nil
	}
	execution.persistMu.Lock()
	defer execution.persistMu.Unlock()
	if execution.letGo.Load() || execution.unsettled.Load() {
		return false, nil
	}

	rec, err := buildExecutionRecord(execution)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), executionStoreTimeout)
	defer cancel()
	return business.IsTerminalWorkflowExecutionStatus(rec.Status), e.executionStore.Save(ctx, rec)
}

// pruneExecutions trims the tenant's retained terminal executions. Retention is
// housekeeping: it is kept off the path between a terminal Save and Done closing.
func (e *Engine) pruneExecutions(execution *WorkflowExecution) {
	ctx, cancel := context.WithTimeout(context.Background(), executionStoreTimeout)
	defer cancel()
	if _, err := e.executionStore.Prune(ctx, execution.TenantID, e.executionRetention); err != nil {
		e.logExecutionStoreFailure("prune", execution.ID, err)
	}
}

func (e *Engine) logExecutionStoreFailure(op, executionID string, err error) {
	e.logger.Warn("Workflow execution store write failed",
		"operation", op,
		"execution_id", logging.SanitizeLogValue(executionID),
		"error", logging.SanitizeLogValue(err.Error()))
}

// recordStepResult records a step's result and writes the execution through.
func (e *Engine) recordStepResult(execution *WorkflowExecution, key string, result StepResult) {
	execution.SetStepResult(key, result)
	e.persistExecution(execution)
}

// GetExecution returns a copy of the execution for (tenantID, executionID). A run this
// node owns answers from its live in-memory state, unless another node continued it after an
// approval; any other answers from the durable store, so a run is readable from every node
// and after a restart. An execution that belongs to another tenant is reported as not found.
func (e *Engine) GetExecution(ctx context.Context, tenantID, executionID string) (*WorkflowExecution, error) {
	e.mutex.RLock()
	execution, exists := e.executions[executionID]
	e.mutex.RUnlock()

	if exists && execution.TenantID == tenantID {
		if e.continuedElsewhere(ctx, execution) {
			if stored, err := e.storedExecution(ctx, tenantID, executionID); err == nil {
				return stored, nil
			}
		}
		return copyExecution(execution), nil
	}
	if e.executionStore == nil {
		return nil, fmt.Errorf("%w: %s", ErrExecutionNotFound, executionID)
	}
	return e.storedExecution(ctx, tenantID, executionID)
}

// storedExecution reads the execution from the durable store.
func (e *Engine) storedExecution(ctx context.Context, tenantID, executionID string) (*WorkflowExecution, error) {
	rec, err := e.executionStore.Get(ctx, tenantID, executionID)
	if errors.Is(err, business.ErrWorkflowExecutionNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrExecutionNotFound, executionID)
	}
	if err != nil {
		return nil, fmt.Errorf("read execution: %w", err)
	}
	return executionFromRecord(rec)
}

// storedRun returns the execution the durable store holds. No store and no such execution
// are (nil, nil). A failed read is tried again for a moment, until a shutdown at most: an
// approval expires once, so nothing reads the run for it later. A read that keeps failing
// and an undecodable payload are errors: the caller must then not write the execution, or
// the write would replace a record it could not see.
func (e *Engine) storedRun(tenantID, executionID string) (*WorkflowExecution, error) {
	if e.executionStore == nil {
		return nil, nil
	}
	window, stop := context.WithTimeout(e.baseCtx, storedRunRetryWindow)
	defer stop()
	var rec *business.WorkflowExecutionRecord
	err := retryStoreCall(window, func() (err error) {
		ctx, cancel := context.WithTimeout(context.Background(), executionStoreTimeout)
		defer cancel()
		rec, err = e.executionStore.Get(ctx, tenantID, executionID)
		return err
	}, business.ErrWorkflowExecutionNotFound)
	if errors.Is(err, business.ErrWorkflowExecutionNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read execution: %w", err)
	}
	return executionFromRecord(rec)
}

// ListExecutions returns tenantID's executions, newest first: the durable history
// plus any run this node owns, the live state winning for a run in both, except for one that
// another node continued after an approval.
func (e *Engine) ListExecutions(ctx context.Context, tenantID string) ([]*WorkflowExecution, error) {
	byID, err := e.storedExecutions(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	held := e.heldExecutions(tenantID)
	continued := e.continuedRuns(ctx, tenantID, held)
	for _, execution := range held {
		if byID[execution.ID] == nil || !continued[execution.ID] {
			byID[execution.ID] = copyExecution(execution)
		}
	}

	executions := make([]*WorkflowExecution, 0, len(byID))
	for _, ex := range byID {
		executions = append(executions, ex)
	}
	sort.Slice(executions, func(a, b int) bool {
		if !executions[a].StartTime.Equal(executions[b].StartTime) {
			return executions[a].StartTime.After(executions[b].StartTime)
		}
		return executions[a].ID > executions[b].ID
	})
	return executions, nil
}

// storedExecutions reads the durable history of tenantID, by execution ID. A record that
// cannot be decoded is logged and left out.
func (e *Engine) storedExecutions(ctx context.Context, tenantID string) (map[string]*WorkflowExecution, error) {
	byID := make(map[string]*WorkflowExecution)
	if e.executionStore == nil {
		return byID, nil
	}
	recs, err := e.executionStore.List(ctx, tenantID, "", 0)
	if err != nil {
		return nil, fmt.Errorf("list executions: %w", err)
	}
	for _, rec := range recs {
		ex, err := executionFromRecord(rec)
		if err != nil {
			e.logExecutionStoreFailure("decode", rec.ExecutionID, err)
			continue
		}
		byID[ex.ID] = ex
	}
	return byID, nil
}

// heldExecutions returns the executions of tenantID this node holds.
func (e *Engine) heldExecutions(tenantID string) []*WorkflowExecution {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	var held []*WorkflowExecution
	for _, execution := range e.executions {
		if execution.TenantID == tenantID {
			held = append(held, execution)
		}
	}
	return held
}

// copyExecution returns a copy of execution built from its thread-safe getters; status, end time
// and error fields come from one locked snapshot so a copy is never torn.
//
// The copy is what leaves the engine for readers (the REST handlers), so its errors and
// trace carry the same shape the durable store holds: no Go stack frames (function names and
// build-host source paths) and no variable snapshots. The engine's own execution keeps
// both, and its logging still reads them (WorkflowError.FullError).
func copyExecution(execution *WorkflowExecution) *WorkflowExecution {
	terminal := execution.snapshotTerminal()
	c := &WorkflowExecution{
		ID:             execution.ID,
		WorkflowName:   execution.WorkflowName,
		TenantID:       execution.TenantID,
		Status:         terminal.Status,
		StartTime:      execution.StartTime,
		EndTime:        terminal.EndTime,
		CurrentStep:    execution.GetCurrentStep(),
		StepResults:    scrubStepResults(execution.GetStepResults()),
		Variables:      scrubVariables(execution.GetVariables()),
		ExecutionTrace: scrubTrace(execution.GetExecutionTrace()),
		Error:          terminal.Error,
		ErrorDetails:   scrubErrorDetails(terminal.ErrorDetails),
		Record:         copyRunRecord(execution.Record),
		Context:        execution.Context,
		Cancel:         execution.Cancel,
	}
	return c
}
