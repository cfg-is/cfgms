// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// workflowStep is a complete script step of a workflow execution on rollbackDevices.
func workflowStep() ScriptStep {
	return ScriptStep{
		Step:      scriptmodule.NewStepCapability(),
		Devices:   rollbackDevices(),
		TenantID:  "t",
		CreatedBy: "alice",
		ScriptRef: "s1",
		Shell:     scriptmodule.ShellBash,
		Params:    map[string]string{"p": "v"},
		Pin:       ScriptRunPin{OwnerTenant: "t", Version: "1.0.0", ApprovalHash: "h", ContentHash: "c", RequestedVersion: "1.0.0"},
		Workflow: &WorkflowOrigin{
			ExecutionID: "exec-1",
			Name:        "script-run-s1",
			ListVersion: &scriptmodule.ContentScopeWorkflow{OwnerTenant: "t", ID: "script-run-s1", Version: "1.0.0", ContentHash: "wf-hash"},
		},
	}
}

// A workflow script step creates one run record and one job per device: each queue
// entry carries the run and job ids, the script version pin and the workflow
// version whose list bounds the relay scope. It is not an operator run.
func TestStartScriptStep_WorkflowStepCreatesRunAndJobsPinnedToTheStep(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	runID, err := StartScriptStep(ctx, manager, queue, workflowStep())
	require.NoError(t, err)

	rec, err := manager.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, rec.Status)
	assert.Equal(t, "exec-1", rec.WorkflowExecutionID)
	assert.Equal(t, "script-run-s1", rec.WorkflowName)
	assert.Equal(t, "alice", rec.CreatedBy)
	assert.Equal(t, "1.0.0", rec.ScriptVersion)
	assert.Equal(t, "c", rec.ScriptHash)
	assert.Equal(t, 2, rec.JobCount)

	jobs, err := manager.ListRunJobs(ctx, runID)
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	byDevice := map[string]*JobRecord{}
	for _, j := range jobs {
		byDevice[j.DeviceID] = j
	}
	for _, dev := range []string{"device-001", "device-002"} {
		queued := queue.PeekForDevice(dev)
		require.Len(t, queued, 1)
		md := queued[0].Metadata
		assert.Equal(t, runID, md["workflow_run_id"])
		assert.Equal(t, byDevice[dev].JobID, md["job_id"])
		assert.Equal(t, byDevice[dev].ExecutionID, queued[0].ExecutionID)
		assert.Equal(t, "exec-1", md["workflow_execution_id"])
		assert.Equal(t, "t", md["tenant_id"])
		assert.Equal(t, "step", md[scriptmodule.MetaPinAPIScope], "the step's relay scope is decided from its content at dispatch")
		assert.Equal(t, "script-run-s1", md[scriptmodule.MetaPinWorkflowID])
		assert.Equal(t, "1.0.0", md[scriptmodule.MetaPinWorkflowVersion])
		assert.Equal(t, "wf-hash", md[scriptmodule.MetaPinWorkflowContentHash])
		assert.NotContains(t, md, scriptmodule.MetaOperatorPrincipal, "a workflow run is not operator-origin")
		assert.NotContains(t, md, "required_api_scope")
		assert.Equal(t, "v", queued[0].Parameters["p"])
	}
}

// A step without the step capability or a workflow execution is refused with
// ErrLibraryScriptNeedsStep (one way in, Epic #6900); an incomplete pin is refused
// too. Nothing is created or queued.
func TestStartScriptStep_RefusesAMalformedStepWithNothingCreated(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate    func(*ScriptStep)
		needsStep bool
	}{
		"no step capability": {func(s *ScriptStep) { s.Step = scriptmodule.StepCapability{} }, true},
		"no workflow":        {func(s *ScriptStep) { s.Workflow = nil }, true},
		"no execution id":    {func(s *ScriptStep) { s.Workflow.ExecutionID = "" }, true},
		"incomplete pin":     {func(s *ScriptStep) { s.Pin.ApprovalHash = "" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			manager := newTestSynthesisManager(t)
			queue := newTestExecutionQueue()
			step := workflowStep()
			wf := *step.Workflow
			step.Workflow = &wf
			tc.mutate(&step)
			_, err := StartScriptStep(context.Background(), manager, queue, step)
			require.Error(t, err)
			assert.Equal(t, tc.needsStep, errors.Is(err, scriptmodule.ErrLibraryScriptNeedsStep), "%v", err)
			runs, lerr := manager.store.ListRuns("t", 10, 0)
			require.NoError(t, lerr)
			assert.Empty(t, runs)
			assert.Empty(t, queue.PeekForDevice("device-001"))
		})
	}
}

// The workflow fields survive the store round trip on both run stores.
func TestRunStore_WorkflowOriginRoundTrips(t *testing.T) {
	store := newTestRunStore(t)
	rec := &RunRecord{RunID: "r1", TenantID: "t", Status: RunStatusPending, Filter: fleet.Filter{},
		WorkflowExecutionID: "exec-9", WorkflowName: "script-run-s9"}
	require.NoError(t, store.CreateRun(rec))
	got, err := store.GetRun("r1")
	require.NoError(t, err)
	assert.Equal(t, "exec-9", got.WorkflowExecutionID)
	assert.Equal(t, "script-run-s9", got.WorkflowName)

	b, err := toBusinessRun(rec)
	require.NoError(t, err)
	back := fromBusinessRun(b)
	assert.Equal(t, "exec-9", back.WorkflowExecutionID)
	assert.Equal(t, "script-run-s9", back.WorkflowName)
}

// Each device's parameters resolve from its own DNA, with the step's literal values
// taking priority, and an idempotent script's entries say so.
func TestStartScriptStep_ResolvesParamsPerDeviceAndMarksIdempotent(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	step := workflowStep()
	step.Devices = []fleet.StewardResult{
		{ID: "device-linux", TenantID: "t", DNAAttributes: map[string]string{"device.os": "linux"}},
		{ID: "device-windows", TenantID: "t", DNAAttributes: map[string]string{"device.os": "windows"}},
	}
	step.Params = map[string]string{"env": "prod"}
	step.ScriptMeta = &scriptmodule.ScriptMetadata{
		ID: "s1", Name: "s1", Version: &scriptmodule.Version{Major: 1}, Shell: scriptmodule.ShellBash,
		Platform: []string{"linux", "windows"}, Idempotent: true,
		Parameters: []scriptmodule.ScriptParameter{
			{Name: "os", Type: "string", DNAPath: "device.os"},
			{Name: "env", Type: "string", Required: true},
		},
	}

	_, err := StartScriptStep(context.Background(), manager, queue, step)
	require.NoError(t, err)

	for dev, os := range map[string]string{"device-linux": "linux", "device-windows": "windows"} {
		queued := queue.PeekForDevice(dev)
		require.Len(t, queued, 1)
		assert.Equal(t, os, queued[0].Parameters["os"])
		assert.Equal(t, "prod", queued[0].Parameters["env"])
		assert.Equal(t, true, queued[0].Metadata["idempotent"])
	}
}

// A device whose parameters cannot be resolved refuses the step before anything is
// created or queued.
func TestStartScriptStep_ResolveFailureCreatesNothing(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	step := workflowStep()
	step.Params = nil
	step.ScriptMeta = &scriptmodule.ScriptMetadata{Parameters: []scriptmodule.ScriptParameter{
		{Name: "os", Required: true, DNAPath: "os.name"},
	}}

	_, err := StartScriptStep(context.Background(), manager, queue, step)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "device-002")

	runs, lerr := manager.store.ListRuns("t", 10, 0)
	require.NoError(t, lerr)
	assert.Empty(t, runs, "no run may be created")
	assert.Empty(t, queue.PeekForDevice("device-001"), "nothing may be queued for the first device")
	assert.Empty(t, queue.PeekForDevice("device-002"))
}

func TestStartScriptStep_EnqueueFailureRollsBack(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newFailingQueue(2)

	_, err := StartScriptStep(context.Background(), manager, queue, workflowStep())
	assertRolledBack(t, manager, queue, err)
}

// Two runs of the same script and parameters for one device, pinned to different
// versions, are separate executions: both stay queued and each job record names
// the version its own queue entry delivers. The identical pin is de-duplicated.
func TestStartScriptStep_DifferentPinnedVersionsAreNotDeduplicated(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	stepFor := func(pin ScriptRunPin) ScriptStep {
		step := workflowStep()
		step.Devices = []fleet.StewardResult{{ID: "device-001", TenantID: "t"}}
		step.Pin = pin
		return step
	}
	pinV1 := ScriptRunPin{OwnerTenant: "t", Version: "1.0.0", ApprovalHash: "approval-v1", ContentHash: "content-v1"}
	pinV2 := ScriptRunPin{OwnerTenant: "t", Version: "1.1.0", ApprovalHash: "approval-v2", ContentHash: "content-v2"}

	runs := map[string]ScriptRunPin{}
	for _, pin := range []ScriptRunPin{pinV1, pinV2} {
		runID, err := StartScriptStep(ctx, manager, queue, stepFor(pin))
		require.NoError(t, err)
		runs[runID] = pin
	}
	require.Equal(t, 2, queue.GetQueueDepth("device-001"))

	byExecution := map[string]string{}
	for _, e := range queue.PeekForDevice("device-001") {
		byExecution[e.ExecutionID], _ = e.Metadata[scriptmodule.MetaPinVersion].(string)
	}
	for runID, pin := range runs {
		jobs, err := manager.ListRunJobs(ctx, runID)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		assert.Equal(t, pin.Version, jobs[0].ScriptVersion)
		assert.Equal(t, pin.ContentHash, jobs[0].ScriptHash)
		assert.Equal(t, pin.Version, byExecution[jobs[0].ExecutionID], "the entry of this job delivers the version the job names")
	}

	_, err := StartScriptStep(ctx, manager, queue, stepFor(pinV1))
	require.NoError(t, err)
	assert.Equal(t, 2, queue.GetQueueDepth("device-001"))
}
