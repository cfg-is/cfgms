// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// workflowStep is a complete script step of a workflow execution on rollbackDevices.
func workflowStep() ScriptStep {
	return ScriptStep{
		Devices:   rollbackDevices(),
		TenantID:  "t",
		CreatedBy: "alice",
		ScriptRef: "s1",
		Shell:     scriptmodule.ShellBash,
		Params:    map[string]string{"p": "v"},
		Pin:       ScriptRunPin{OwnerTenant: "t", Version: "1.0.0", ApprovalHash: "h", ContentHash: "c", RequestedVersion: "1.0.0"},
		Workflow: &WorkflowOrigin{
			ExecutionID: "exec-1",
			Name:        "script-run.s1",
			ListVersion: &scriptmodule.ContentScopeWorkflow{OwnerTenant: "t", ID: "script-run.s1", Version: "1.0.0", ContentHash: "wf-hash"},
		},
	}
}

// A workflow script step creates one run record and one job per device through the
// same code path as a direct run: each queue entry carries the run and job ids, the
// script version pin and the workflow version whose list bounds the relay scope. It
// is not an operator run.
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
	assert.Equal(t, "script-run.s1", rec.WorkflowName)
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
		assert.Equal(t, "script-run.s1", md[scriptmodule.MetaPinWorkflowID])
		assert.Equal(t, "1.0.0", md[scriptmodule.MetaPinWorkflowVersion])
		assert.Equal(t, "wf-hash", md[scriptmodule.MetaPinWorkflowContentHash])
		assert.NotContains(t, md, scriptmodule.MetaOperatorPrincipal, "a workflow run is not operator-origin")
		assert.NotContains(t, md, "required_api_scope")
		assert.Equal(t, "v", queued[0].Parameters["p"])
	}
}

func TestStartScriptStep_RefusesAMalformedStepWithNothingCreated(t *testing.T) {
	for name, mutate := range map[string]func(*ScriptStep){
		"no execution id":         func(s *ScriptStep) { s.Workflow.ExecutionID = "" },
		"guarded":                 func(s *ScriptStep) { s.Pin.GuardRunID, s.Pin.GuardGrantID = "r", "g" },
		"queued api scope":        func(s *ScriptStep) { s.RequiredAPIScope = []string{"steward:list"} },
		"incomplete pin":          func(s *ScriptStep) { s.Pin.ApprovalHash = "" },
		"half guard, no workflow": func(s *ScriptStep) { s.Workflow = nil; s.Pin.GuardRunID = "r" },
	} {
		t.Run(name, func(t *testing.T) {
			manager := newTestSynthesisManager(t)
			queue := newTestExecutionQueue()
			step := workflowStep()
			wf := *step.Workflow
			step.Workflow = &wf
			mutate(&step)
			_, err := StartScriptStep(context.Background(), manager, queue, step)
			require.Error(t, err)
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
		WorkflowExecutionID: "exec-9", WorkflowName: "script-run.s9"}
	require.NoError(t, store.CreateRun(rec))
	got, err := store.GetRun("r1")
	require.NoError(t, err)
	assert.Equal(t, "exec-9", got.WorkflowExecutionID)
	assert.Equal(t, "script-run.s9", got.WorkflowName)

	b, err := toBusinessRun(rec)
	require.NoError(t, err)
	back := fromBusinessRun(b)
	assert.Equal(t, "exec-9", back.WorkflowExecutionID)
	assert.Equal(t, "script-run.s9", back.WorkflowName)
}
