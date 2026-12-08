// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// The set-up grant of a trigger's run (Epic #6621) rides the run record of the one run
// the trigger fires: persisted with it, never inherited by a nested run or a resumed run.
var setupGrantRecord = RunRecord{
	StartedBy:             RunInitiator{Kind: RunInitiatorTrigger, ID: "trig-1"},
	Authority:             RunAuthorityOwner,
	Version:               "1.0.0",
	SetupGrantPermissions: []string{"steward:list", "steward:move"},
	SetupGrantTriggerID:   "trig-1",
}

func TestRunRecord_SetupGrantPersistedOnTheFiredRunOnly(t *testing.T) {
	cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
	storeChild(t, NewWorkflowStore(cs, "client-1"), "child-step")
	path := filepath.Join(t.TempDir(), "cfgms.db")
	e := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	e.SetWorkflowResolver(NewStoreWorkflowResolver(cs))
	outer := Workflow{Name: "outer", Steps: []Step{{Name: "call", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: "child"}}}}

	exec := runToCompletion(t, e, runRecordCtx("client-1", setupGrantRecord), outer)
	require.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, setupGrantRecord.SetupGrantPermissions, exec.Record.SetupGrantPermissions)
	assert.Equal(t, "trig-1", exec.Record.SetupGrantTriggerID)

	// Read back through a second engine on the same durable store.
	reader := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	got, err := reader.GetExecution(context.Background(), "client-1", exec.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Record)
	assert.Equal(t, setupGrantRecord.SetupGrantPermissions, got.Record.SetupGrantPermissions)

	all, err := e.ListExecutions(context.Background(), "client-1")
	require.NoError(t, err)
	nestedSeen := false
	for _, ex := range all {
		if ex.WorkflowName != "child" {
			continue
		}
		nestedSeen = true
		require.NotNil(t, ex.Record)
		assert.Empty(t, ex.Record.SetupGrantPermissions, "a nested run does not inherit the set-up grant")
		assert.Empty(t, ex.Record.SetupGrantTriggerID, "nor the trigger it belongs to")
		assert.Equal(t, RunAuthorityOwner, ex.Record.Authority, "the rest of the record is inherited as before")
	}
	require.True(t, nestedSeen)
}

func TestRunRecord_SetupGrantNotSetByVariables(t *testing.T) {
	e := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db")))
	wf := Workflow{Name: "plain", Steps: []Step{delayStep("s", time.Millisecond)}}
	exec, err := e.ExecuteWorkflow(execStoreCtx("client-1"), wf, map[string]interface{}{
		"setup_grant_permissions": []interface{}{"config:push"},
		"SetupGrantPermissions":   []interface{}{"config:push"},
	})
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	assert.Nil(t, exec.Record, "variables never create a record or a grant")
}

func TestRunRecord_SetupGrantNotCarriedAcrossApprovalResume(t *testing.T) {
	h := newApprovalHarness(t)
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := h.engine(WithExecutionStore(store))
	rec := setupGrantRecord
	exec, approval := suspendWithRecord(t, h, e, rec)
	require.Equal(t, rec.SetupGrantPermissions, exec.Record.SetupGrantPermissions, "the run held it before the pause")
	cp, err := h.secrets.GetSecret(context.Background(), approval.CheckpointRef)
	require.NoError(t, err)
	assert.NotContains(t, cp.Value, "setup_grant_permissions", "the checkpoint does not store it")
	e.Shutdown()

	resumer := h.engine(WithExecutionStore(store))
	h.decide(approval, business.ApprovalStatusApproved)
	_, err = resumer.ResumeFromApproval(context.Background(), approvalTestTenant, approval.ApprovalID)
	require.NoError(t, err)
	eventually(t, "resumed run completes", func() bool { return execStatus(resumer, exec.ID) == StatusCompleted })
	got, err := resumer.GetExecution(context.Background(), approvalTestTenant, exec.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Record)
	assert.Empty(t, got.Record.SetupGrantPermissions, "a resumed run gets no set-up grant")
	assert.Equal(t, RunAuthorityOwner, got.Record.Authority)
}
