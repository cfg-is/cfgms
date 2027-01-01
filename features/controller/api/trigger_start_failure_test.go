// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
)

// TestTriggerFire_RefusedStartSaysWhyAndNamesTheRun: a fire the check allows and the
// engine refuses, because the version's permission list does not allow a step, says so in
// last_fire, lists a failed run that names the refused execution on the executions route
// and gives each fan-out target the same reason.
func TestTriggerFire_RefusedStartSaysWhyAndNamesTheRun(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	vw := publishTestWorkflow("2.0.0")
	vw.Steps = []workflow.Step{{Name: "tell", Type: workflow.StepTypeNotify}}
	f.publishVersion(t, vw)
	setWorkflowPerms(t, f.server.workflowHandler.configStore, tsMSPA,
		storedWorkflow(t, f.server.workflowHandler.configStore, tsMSPA, tsWF, "2.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("deny", "2.0.0", tenantsScope(scClient1, scClient2))))

	_, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: "deny"}, nil)
	require.ErrorIs(t, err, workflow.ErrStepNotPermitted)

	rec := f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers/deny", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got struct {
		LastFire trigger.FireRecord `json:"last_fire"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	last := got.LastFire
	assert.Equal(t, trigger.FireOutcomeFailed, last.Outcome)
	assert.Equal(t, trigger.FireReasonStepNotPermitted, last.Reason)
	require.Len(t, last.Runs, 2)
	for _, run := range last.Runs {
		assert.Equal(t, trigger.FireReasonStepNotPermitted, run.ErrorReason)
		assert.Contains(t, run.ErrorDetail, `step "tell"`)
		assert.Contains(t, run.ErrorDetail, "workflow:notify")
		exec, err := f.engine.GetExecution(context.Background(), run.Tenant, run.ExecutionID)
		require.NoError(t, err)
		assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	}

	rec = f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers/deny/executions", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var listed struct {
		Executions []trigger.TriggerExecution `json:"executions"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
	require.Len(t, listed.Executions, 2)
	for i, e := range listed.Executions {
		assert.Equal(t, trigger.TriggerExecutionStatusFailed, e.Status)
		assert.Equal(t, trigger.FireReasonStepNotPermitted, e.Error)
		assert.Equal(t, last.Runs[i].ExecutionID, e.WorkflowExecutionID)
	}
	assert.NotContains(t, rec.Body.String(), "publication")

	fan, err := workflow.NewRunFanoutStore(f.server.workflowHandler.configStore, nil).Get(context.Background(), tsMSPA, last.FanoutID)
	require.NoError(t, err)
	require.Len(t, fan.Targets, 2)
	for _, target := range fan.Targets {
		assert.Equal(t, workflow.RunFanoutTargetRefused, target.Status)
		assert.Equal(t, trigger.FireReasonStepNotPermitted, target.Reason)
	}
}
