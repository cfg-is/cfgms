// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// A run that fails keeps its stack trace and variable state on the engine's own object,
// while every execution that leaves the engine for a reader (GetExecution, ListExecutions)
// and every stored record carries neither. The engine's log has the stack trace and the
// names of the variables.
//
// Global logging state is process-wide: this test does not run in parallel and, like
// TestDebugAPI_SanitizesActionInLogFile, restores it on cleanup.
func TestEngineReads_ScrubErrorsButLogKeepsFullError(t *testing.T) {
	logDir := logToFile(t)

	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := NewEngine(NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithExecutionStore(store))
	t.Cleanup(e.Shutdown)

	shortDelay := Step{Name: "wait", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}
	exec, err := runEdited(e, execStoreCtx(executionTestTenant), Workflow{
		Name:      "scrub-wf",
		Variables: map[string]interface{}{"marker": "run-variable-value", "count": 48215577},
		Steps: []Step{
			{Name: "matched", Type: StepTypeSwitch, Switch: &SwitchConfig{Variable: "marker",
				Cases: []SwitchCase{{Value: "run-variable-value", Steps: []Step{shortDelay}}}}},
			{Name: "default", Type: StepTypeSwitch, Switch: &SwitchConfig{Expression: "${marker}", Default: []Step{shortDelay}}},
			{Name: "none", Type: StepTypeSwitch, Switch: &SwitchConfig{Variable: "marker",
				Cases: []SwitchCase{{Value: "another", Steps: []Step{shortDelay}}}}},
			{Name: "loop", Type: StepTypeFor, Steps: []Step{shortDelay},
				Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: "${count}", End: "${count}"}},
			{Name: "failing", Type: StepTypeFor, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: "${count}", End: "${count}"},
				Steps: []Step{{Name: "boom", Type: StepTypeTask, Module: "no-such-module"}}},
		},
	}, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 10*time.Second)
	assert.Contains(t, exec.GetError(), "for loop failed at iteration 1: ")
	require.Equal(t, StatusFailed, exec.GetStatus())

	// The engine's own object keeps both.
	own := exec.GetErrorDetails()
	require.NotNil(t, own)
	assert.NotEmpty(t, own.StackTrace)
	assert.NotEmpty(t, own.VariableState)

	// Readers get a copy without them, for the execution, its steps and its trace.
	got, err := e.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	listed, err := e.ListExecutions(context.Background(), executionTestTenant)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	for name, read := range map[string]*WorkflowExecution{"GetExecution": got, "ListExecutions": listed[0]} {
		require.NotNil(t, read.ErrorDetails, name)
		assert.Equal(t, own.Message, read.ErrorDetails.Message, name)
		assert.Equal(t, own.Code, read.ErrorDetails.Code, name)
		assertReadClean(t, read, name)
		for _, st := range read.ExecutionTrace {
			assert.Nil(t, st.Variables, name)
		}
	}

	// Reading the copy did not strip the engine's object.
	assert.NotEmpty(t, exec.GetErrorDetails().StackTrace)
	assert.NotEmpty(t, exec.GetErrorDetails().VariableState)

	// The engine's log still receives the full error, with the names of the variables. No
	// line of the run has the value of one.
	require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))
	found := false
	for _, entry := range readLogEntries(t, logDir) {
		line, err := json.Marshal(entry)
		require.NoError(t, err)
		assert.NotContains(t, string(line), "run-variable-value")
		assert.NotContains(t, string(line), "48215577")
		if entry["message"] != "Workflow execution failed" {
			continue
		}
		fields, _ := entry["fields"].(map[string]interface{})
		full, _ := fields["error"].(string)
		if strings.Contains(full, "Stack Trace") && strings.Contains(full, ".go:") && strings.Contains(full, "Variables: count, ") && strings.Contains(full, "marker") {
			found = true
		}
	}
	assert.True(t, found, "the failure log carries the stack trace and the variable names")

	// A restart over the same store reads the same error shape.
	e2 := NewEngine(NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithExecutionStore(store))
	t.Cleanup(e2.Shutdown)
	stored, err := e2.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	storedJSON, _ := json.Marshal(stored.ErrorDetails)
	liveJSON, _ := json.Marshal(got.ErrorDetails)
	assert.JSONEq(t, string(liveJSON), string(storedJSON))
}

// logToFile makes the process log to a file in the directory that it returns, until the
// end of the test.
func logToFile(t *testing.T) string {
	t.Helper()
	if manager := logging.GetGlobalLoggingManager(); manager != nil {
		_ = manager.Close()
	}
	logging.InitializeGlobalLoggerFactory("", "")
	logDir := t.TempDir()
	require.NoError(t, logging.InitializeGlobalLogging(&logging.LoggingConfig{
		Provider:      "file",
		Level:         "DEBUG",
		ServiceName:   "test-service",
		Component:     "workflow",
		AsyncWrites:   false,
		BatchSize:     1,
		FlushInterval: time.Second,
		Config: map[string]interface{}{
			"directory": logDir, "file_prefix": "test", "max_file_size": 1024 * 1024,
			"max_files": 5, "compress_rotated": false,
		},
	}))
	logging.InitializeGlobalLoggerFactory("test-service", "workflow")
	t.Cleanup(func() {
		if manager := logging.GetGlobalLoggingManager(); manager != nil {
			_ = manager.Close()
		}
		logging.InitializeGlobalLoggerFactory("", "")
	})
	return logDir
}

func assertCleanRead(t *testing.T, read *WorkflowExecution, where string) {
	t.Helper()
	assertReadClean(t, read, where)
}

// A fan-out whose worker fails keeps its errors as the "<step>_errors" run variable; a
// live read serves run variables, so those errors must carry no stack frames or variable
// snapshot, and stay usable as errors for later steps.
func TestEngineReads_FanOutErrorVariableCarriesNoStackTrace(t *testing.T) {
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := NewEngine(NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithExecutionStore(store))
	t.Cleanup(e.Shutdown)
	exec, err := runEdited(e, execStoreCtx(executionTestTenant), Workflow{
		Name:      "fan",
		Variables: map[string]interface{}{"items": []interface{}{"a"}, "secretish": "run-variable-value"},
		Steps: []Step{{Name: "fo", Type: StepTypeFanOut, FanOut: &FanOutConfig{
			DataSource:     "items",
			WorkerTemplate: Step{Name: "w", Type: StepTypeTask, Module: "no-such-module"},
		}}},
	}, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 10*time.Second)

	got, err := e.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	require.Equal(t, StatusFailed, got.Status)
	errs, ok := got.Variables["fo_errors"].([]error)
	require.True(t, ok, "the variable keeps its type")
	require.NotEmpty(t, errs)
	assert.Contains(t, errs[0].Error(), "MODULE_EXECUTION_FAILED", "the error text is kept")
	assertCleanRead(t, got, "GetExecution")
	listed, err := e.ListExecutions(context.Background(), executionTestTenant)
	require.NoError(t, err)
	assertCleanRead(t, listed[0], "ListExecutions")

	// The engine's own variable is the scrubbed one too: nothing holds the trace.
	own, _ := exec.GetVariable("fo_errors")
	body, _ := json.Marshal(own)
	assert.NotContains(t, string(body), "stack_trace")
}

// The error details handed to an error workflow become one of its run variables.
func TestEngineReads_ErrorWorkflowParameterCarriesNoStackTrace(t *testing.T) {
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(e.Shutdown)
	e.RegisterWorkflow(errorHandlerWorkflow)
	ctx := execStoreCtx(executionTestTenant)

	parent := &WorkflowExecution{ID: "parent-1", WorkflowName: "parent", TenantID: executionTestTenant, Variables: map[string]interface{}{}}
	parent.SetErrorDetails(NewWorkflowError(ErrorCodeStepExecution, "step failed", "s", StepTypeTask, nil).
		WithVariableState(map[string]interface{}{"secretish": "run-variable-value"}))
	require.NotEmpty(t, parent.GetErrorDetails().StackTrace)

	step := Step{Name: "handle", Type: StepTypeErrorWorkflow, ErrorWorkflow: &ErrorWorkflowConfig{
		WorkflowName: "test-error-handler", RecoveryAction: RecoveryActionContinue, Timeout: 5 * time.Second,
	}}
	require.NoError(t, e.executeErrorWorkflowStep(ctx, step, parent))

	listed, err := e.ListExecutions(context.Background(), executionTestTenant)
	require.NoError(t, err)
	require.NotEmpty(t, listed)
	found := false
	for _, read := range listed {
		if _, ok := read.Variables["error_details"]; ok {
			found = true
			assertCleanRead(t, read, "error workflow run")
			ed, ok := read.Variables["error_details"].(*WorkflowError)
			require.True(t, ok)
			assert.Equal(t, "step failed", ed.Message, "templates still read .message")
			assert.Equal(t, ErrorCodeStepExecution, ed.Code)
		}
	}
	assert.True(t, found, "the error workflow run received error_details")
}
