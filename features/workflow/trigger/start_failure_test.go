// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// engineStarter starts each target's own workflow on a real engine.
type engineStarter struct {
	engine    *workflow.Engine
	workflows map[string]workflow.Workflow
}

func (s engineStarter) StartRun(_ context.Context, target string, vars map[string]interface{}, _ string) (*workflow.WorkflowExecution, error) {
	wf := s.workflows[target]
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, target)
	ctx = workflow.WithExecutingVersion(ctx, &workflow.VersionedWorkflow{Workflow: wf, SemanticVersion: workflow.SemanticVersion{Major: 1}})
	return s.engine.ExecuteWorkflow(ctx, wf, vars)
}

// refusingEngine runs no version's list: every list that is read holds nothing, and the
// list of a workflow named unreadable cannot be read.
func refusingEngine(t *testing.T) *workflow.Engine {
	t.Helper()
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithContentPermissionLookup(func(_ context.Context, _, id, _, _ string) (bool, []string, error) {
			if id == "unreadable" {
				return false, nil, errors.New("store internals")
			}
			return true, nil, nil
		}))
	t.Cleanup(engine.Shutdown)
	return engine
}

func notifyWorkflow(name, step string) workflow.Workflow {
	return workflow.Workflow{Name: name, Version: "1.0.0", Steps: []workflow.Step{{Name: step, Type: workflow.StepTypeNotify}}}
}

func inputsWorkflow(name string) workflow.Workflow {
	return workflow.Workflow{Name: name, Version: "1.0.0",
		Inputs: []workflow.InputSpec{{Name: "region", Type: workflow.InputTypeEnum, Options: []string{"eu"}, Required: true}},
		Steps:  []workflow.Step{{Name: "pause", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{}}}}
}

func failedFire(t *testing.T, variables map[string]interface{}, workflows map[string]workflow.Workflow, targets ...string) FireRecord {
	t.Helper()
	mgr, _ := sqliteSetupManager(t)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	trig := scheduleTrigger("sf-1")
	require.NoError(t, mgr.CreateTrigger(ctx, trig))
	engine := refusingEngine(t)
	f := &Firer{Engine: engine, Recorder: mgr}
	plan := &FirePlan{Version: delayVersion(t, "wf", 0), Targets: targets,
		Starter: engineStarter{engine: engine, workflows: workflows}}
	held := *trig
	held.Variables = variables
	_, err := f.startPlan(context.Background(), &held, plan, nil, nil)
	require.Error(t, err)
	got, err := mgr.GetTrigger(ctx, "sf-1")
	require.NoError(t, err)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, FireOutcomeFailed, got.LastFire.Outcome)

	executions, err := mgr.GetTriggerExecutions(ctx, "sf-1", 0)
	require.NoError(t, err)
	require.Len(t, executions, len(targets))
	for i, e := range executions {
		assert.Equal(t, TriggerExecutionStatusFailed, e.Status, "a refused start is not a success")
		assert.Equal(t, got.LastFire.Runs[i].ErrorReason, e.Error)
		assert.Equal(t, got.LastFire.Runs[i].ExecutionID, e.WorkflowExecutionID)
	}
	return *got.LastFire
}

// TestStartFailure_SaysWhyAndNamesTheRun: a start the engine refuses is recorded with
// its reason, its own sentence where it has one, and the refused execution; the fire's
// reason is the one reason of its targets, else start_failed.
func TestStartFailure_SaysWhyAndNamesTheRun(t *testing.T) {
	t.Run("one reason", func(t *testing.T) {
		last := failedFire(t, nil, map[string]workflow.Workflow{
			"c1": notifyWorkflow("wf", "tell"), "c2": notifyWorkflow("wf", "tell")}, "c1", "c2")
		assert.Equal(t, FireReasonStepNotPermitted, last.Reason)
		for _, run := range last.Runs {
			assert.Equal(t, FireReasonStepNotPermitted, run.ErrorReason)
			assert.Equal(t, `step "tell" (type "notify") needs permission "workflow:notify", which is not on the workflow version's permission list`, run.ErrorDetail)
			assert.NotEmpty(t, run.ExecutionID)
		}
	})
	t.Run("different reasons", func(t *testing.T) {
		last := failedFire(t, map[string]interface{}{"region": "secret-value"}, map[string]workflow.Workflow{
			"c1": inputsWorkflow("wf"), "c2": notifyWorkflow("unreadable", "tell")}, "c1", "c2")
		assert.Equal(t, FireReasonStartFailed, last.Reason)
		assert.Equal(t, FireReasonInputsInvalid, last.Runs[0].ErrorReason)
		assert.Equal(t, "invalid workflow inputs: region: must be one of the declared options", last.Runs[0].ErrorDetail)
		assert.Equal(t, FireReasonStepPermissionsUnavailable, last.Runs[1].ErrorReason)
		assert.Empty(t, last.Runs[1].ErrorDetail)
	})
	t.Run("long detail", func(t *testing.T) {
		last := failedFire(t, nil, map[string]workflow.Workflow{"c1": notifyWorkflow("wf", strings.Repeat("é", 600))}, "c1")
		detail := last.Runs[0].ErrorDetail
		assert.LessOrEqual(t, len(detail), maxErrorDetailBytes)
		assert.Greater(t, len(detail), maxErrorDetailBytes-utf8.UTFMax)
		assert.True(t, utf8.ValidString(detail))
	})
}

// TestStartFailureOf: an unmarked error keeps no text of its own.
func TestStartFailureOf(t *testing.T) {
	reason, detail := startFailureOf(errors.New("internal address 10.0.0.1"))
	assert.Equal(t, FireReasonStartFailed, reason)
	assert.Empty(t, detail)
	reason, _ = startFailureOf(workflow.ErrCallingVersionNotVerified)
	assert.Equal(t, FireReasonVersionNotVerified, reason)
	reason, detail = startFailureOf(workflow.ErrScriptStepNotRestricted)
	assert.Equal(t, FireReasonVersionNotVerified, reason)
	assert.Empty(t, detail)
	reason, _ = startFailureOf(ErrGrantRunRefused)
	assert.Equal(t, FireReasonGrantRunRefused, reason)
}

// TestHistoryEntry_KeepsNoDetail: the history keeps each run's reason, not its sentence.
func TestHistoryEntry_KeepsNoDetail(t *testing.T) {
	last := FireRecord{Runs: []FireRun{{Tenant: "c1", ErrorReason: FireReasonStepNotPermitted, ErrorDetail: "sentence"}}}
	entry := historyEntry(last)
	assert.Empty(t, entry.Runs[0].ErrorDetail)
	assert.Equal(t, FireReasonStepNotPermitted, entry.Runs[0].ErrorReason)
	assert.Equal(t, "sentence", last.Runs[0].ErrorDetail, "the last fire keeps it")
}
