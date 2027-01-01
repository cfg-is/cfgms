// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	workflownodes "github.com/cfgis/cfgms/features/workflow/nodes"
	"github.com/cfgis/cfgms/pkg/logging"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// failingStepWorkflow fails at its only step: the module does not exist, so the engine
// records a WorkflowError with a captured stack trace and the variable state.
func failingStepWorkflow(name string) workflow.Workflow {
	return workflow.Workflow{
		Name:      name,
		Variables: map[string]interface{}{"marker": "run-variable-value"},
		Steps:     []workflow.Step{{Name: "boom", Type: workflow.StepTypeTask, Module: "no-such-module"}},
	}
}

// assertNoStackLeak fails when a response body carries a stack trace key, a Go source
// path or a variable snapshot of an error.
func assertNoStackLeak(t *testing.T, body string, where string) {
	t.Helper()
	var decoded interface{}
	require.NoError(t, json.Unmarshal([]byte(body), &decoded), where)
	walkNoLeakKeys(t, decoded, where)
	assert.NotContains(t, body, ".go:", where)
	assert.NotRegexp(t, `\.go\b|github\.com/cfgis`, body, where)
}

// walkNoLeakKeys fails on a stack_trace or variable_state key at any depth.
func walkNoLeakKeys(t *testing.T, v interface{}, where string) {
	t.Helper()
	switch x := v.(type) {
	case map[string]interface{}:
		for k, e := range x {
			assert.NotEqual(t, "stack_trace", k, where)
			assert.NotEqual(t, "variable_state", k, where)
			walkNoLeakKeys(t, e, where)
		}
	case []interface{}:
		for _, e := range x {
			walkNoLeakKeys(t, e, where)
		}
	}
}

func waitFailed(t *testing.T, e *workflow.Engine, tenant, id string) {
	t.Helper()
	require.Eventually(t, func() bool {
		ex, err := e.GetExecution(context.Background(), tenant, id)
		return err == nil && ex.GetStatus() == workflow.StatusFailed
	}, 10*time.Second, 10*time.Millisecond)
}

func getOK(t *testing.T, router http.Handler, path, tenant string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, withTenantContext(httptest.NewRequest(http.MethodGet, path, nil), tenant))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return rec.Body.String()
}

// A failed run read through the operator routes carries no Go stack trace and no variable
// snapshot, while the execution is still in the engine's memory and after a restart over
// the same store, and both reads return the same error shape. (That the engine's own log
// still receives the full error is asserted in features/workflow.)
func TestWorkflowHandler_ExecutionReads_CarryNoStackTrace(t *testing.T) {
	const tenant = "tenant-a"
	storage := pkgtesting.SetupTestStorage(t)
	execStore := storage.GetWorkflowExecutionStore()
	require.NotNil(t, execStore)

	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithExecutionStore(execStore), workflow.WithContentPermissionLookup(workflowStepPermissionsIn(storage.GetConfigStore())))
	t.Cleanup(engine.Shutdown)
	h := withStartCheck(NewWorkflowHandler(engine, storage.GetConfigStore(), nil, logging.NewNoopLogger()))
	router := newWorkflowRouter(h)

	wf := failingStepWorkflow("fails")
	rec := serveWorkflowJSON(t, h, http.MethodPost, "/workflows", tenant, map[string]any{"name": wf.Name, "variables": wf.Variables, "steps": wf.Steps})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	// A task step runs only in a version a person set a list on.
	setWorkflowPerms(t, storage.GetConfigStore(), tenant, storedWorkflow(t, storage.GetConfigStore(), tenant, "fails", "1.0.0"), "workflow:run-module")
	rec = serveWorkflowJSON(t, h, http.MethodPost, "/workflows/fails/execute", tenant, map[string]any{})
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	assertNoStackLeak(t, rec.Body.String(), "execute 202 body")
	var started struct {
		ExecutionID string `json:"execution_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &started))
	waitFailed(t, engine, tenant, started.ExecutionID)

	execPath := "/workflows/fails/executions/" + started.ExecutionID
	live := getOK(t, router, execPath, tenant)
	assertNoStackLeak(t, live, "live get")
	assert.Contains(t, live, `"error_details"`, "the error itself is still returned")
	assert.Contains(t, live, "no-such-module")
	liveList := getOK(t, router, "/workflows/fails/executions", tenant)
	assertNoStackLeak(t, liveList, "live list")

	// A restart: a new engine over the same store reads the stored record.
	restarted := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithExecutionStore(execStore))
	t.Cleanup(restarted.Shutdown)
	router2 := newWorkflowRouter(NewWorkflowHandler(restarted, storage.GetConfigStore(), nil, logging.NewNoopLogger()))
	stored := getOK(t, router2, execPath, tenant)
	assertNoStackLeak(t, stored, "stored get")
	assertNoStackLeak(t, getOK(t, router2, "/workflows/fails/executions", tenant), "stored list")

	// Same error shape: compare the error details and the step errors of both reads.
	shape := func(body string) map[string]any {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(body), &m))
		out := map[string]any{"error_details": m["error_details"], "error": m["error"]}
		steps, _ := m["step_results"].(map[string]any)
		for k, v := range steps {
			if sr, ok := v.(map[string]any); ok {
				out["step:"+k] = sr["error_details"]
			}
		}
		return out
	}
	assert.Equal(t, shape(stored), shape(live), "a live read and a stored read return the same error shape")
}

// The grant-side execution reads (single and list) carry no stack trace either, live and
// after a restart over the same execution store.
func TestAutomationWorkflowRun_ExecutionReadsCarryNoStackTrace(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	execStore := pkgtesting.SetupTestStorage(t).GetWorkflowExecutionStore()
	require.NotNil(t, execStore)

	newEngine := func() *workflow.Engine {
		executor := workflownodes.NewScriptStepExecutor(f.repo, script.NewExecutionMonitor())
		executor.SetApprover(f.srv.AutomationScriptApprover())
		e := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
			workflow.WithScriptStepExecutor(executor), workflow.WithExecutionStore(execStore))
		t.Cleanup(e.Shutdown)
		return e
	}
	f.engine = newEngine()
	f.srv.SetWorkflowHandler(NewWorkflowHandler(f.engine, f.trip, nil, logging.NewNoopLogger()))

	// The workflow is approved and its script is not, so the script step fails.
	f.setMode(t, runMSP, ApprovalModeApprove)
	f.publish(t, runMSP, wfRunScript, requestedBody, nil)
	f.approveWorkflow(t, runMSP, f.putWorkflow(t, runMSP, versionedWorkflow(t, wfRunName, "1.0.0", nil, f.scriptStep("collect", wfRunScript, "1.0.0"))))
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	started := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	ex := f.waitStatus(t, started.ExecutionID, finished)
	require.Equal(t, workflow.StatusFailed, ex.Status)
	require.NotNil(t, ex.ErrorDetails, "the failure carries error details")

	read := func(when string) {
		one := f.get(f.runPath(runID, "/executions/"+started.ExecutionID), f.cred)
		require.Equal(t, http.StatusOK, one.Code, one.Body.String())
		assertNoStackLeak(t, one.Body.String(), when+" get")
		assert.Contains(t, one.Body.String(), "error_details")
		list := f.get(f.runPath(runID, "/executions"), f.cred)
		require.Equal(t, http.StatusOK, list.Code, list.Body.String())
		assertNoStackLeak(t, list.Body.String(), when+" list")
		assert.Contains(t, list.Body.String(), started.ExecutionID)
	}
	read("live")

	f.engine = newEngine() // a restart over the same store
	f.srv.SetWorkflowHandler(NewWorkflowHandler(f.engine, f.trip, nil, logging.NewNoopLogger()))
	read("stored")
}

// A fan-out whose worker fails keeps its errors as a run variable; the operator read of
// the live execution must carry no stack frames or variable snapshot through it.
func TestWorkflowHandler_ExecutionRead_FanOutErrorsCarryNoStackTrace(t *testing.T) {
	const tenant = "tenant-a"
	h, configStore, engine := newTestWorkflowHandlerAndEngine(t)
	router := newWorkflowRouter(h)
	body := map[string]any{
		"name":      "fan",
		"variables": map[string]any{"items": []any{"a"}, "secretish": "run-variable-value"},
		"steps": []workflow.Step{{Name: "fo", Type: workflow.StepTypeFanOut, FanOut: &workflow.FanOutConfig{
			DataSource:     "items",
			WorkerTemplate: workflow.Step{Name: "w", Type: workflow.StepTypeTask, Module: "no-such-module"},
		}}},
	}
	require.Equal(t, http.StatusCreated, serveWorkflowJSON(t, h, http.MethodPost, "/workflows", tenant, body).Code)
	setWorkflowPerms(t, configStore, tenant, storedWorkflow(t, configStore, tenant, "fan", "1.0.0"), "workflow:run-module")
	rec := serveWorkflowJSON(t, h, http.MethodPost, "/workflows/fan/execute", tenant, map[string]any{})
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var started struct {
		ExecutionID string `json:"execution_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &started))
	waitFailed(t, engine, tenant, started.ExecutionID)

	live := getOK(t, router, "/workflows/fan/executions/"+started.ExecutionID, tenant)
	assert.Contains(t, live, "fo_errors")
	assertNoStackLeak(t, live, "live get")
	assertNoStackLeak(t, getOK(t, router, "/workflows/fan/executions", tenant), "live list")
}
