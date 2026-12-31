// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// TestInitializeWorkflowHandler_VerifiesPublicationInOwnerTenant drives the engine the
// composition root builds (initializeWorkflowHandler, the function New calls) with a
// version owned by another tenant: the controller's Publication check is asked about
// the owner tenant, not the execution's tenant. A run of the tenant's own version keeps
// asking about the execution's tenant. The check here is the scriptDeps entry point
// New fills with api.Server.VerifyWorkflowPublication; it records the tenant it is
// asked about and refuses, so nothing runs.
func TestInitializeWorkflowHandler_VerifiesPublicationInOwnerTenant(t *testing.T) {
	var asked []string
	errStop := errors.New("not published in this test")
	sm := pkgtesting.SetupTestStorage(t)
	_, triggers, engine, _ := initializeWorkflowHandler(sm, sm.GetTriggerStore(), nil, nil, logging.NewNoopLogger(), nil, nil, workflowScriptDeps{
		VerifyPublication: func(_ context.Context, tenantID string, _ *workflow.VersionedWorkflow) error {
			asked = append(asked, tenantID)
			return errStop
		},
	})
	require.NotNil(t, engine)
	t.Cleanup(engine.Shutdown)
	if triggers != nil {
		t.Cleanup(func() { _ = triggers.Stop(context.Background()) })
	}

	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "msp-owned", Steps: []workflow.Step{{Name: "collect", Type: workflow.StepTypeScript,
			Config: map[string]interface{}{"script_id": "inventory", "script_version": "1.0.0"}}}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
	clientCtx := context.WithValue(context.Background(), ctxkeys.TenantID, "client-1")

	ownedCtx := workflow.WithRunRecord(workflow.WithExecutingVersionOwnedBy(clientCtx, vw, "msp-a"),
		workflow.RunRecord{StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "msp-operator"},
			Authority: workflow.RunAuthorityCaller, Version: "1.0.0", OwnerTenant: "msp-a"})
	_, err := engine.ExecuteWorkflow(ownedCtx, vw.Workflow, nil)
	require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
	_, err = engine.ExecuteWorkflow(workflow.WithExecutingVersion(clientCtx, vw), vw.Workflow, nil)
	require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)

	assert.Equal(t, []string{"msp-a", "client-1"}, asked)
}

// TestInitializeWorkflowHandler_AuditsRunFinished: the engine the composition root builds
// records workflow.run.finished under the run's tenant when a run that carries a run record
// finishes, through RunAudit; a run with no record is not audited.
func TestInitializeWorkflowHandler_AuditsRunFinished(t *testing.T) {
	t.Parallel()
	sm := pkgtesting.SetupTestStorage(t)
	auditMgr, err := audit.NewManager(sm.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	_, triggers, engine, _ := initializeWorkflowHandler(sm, sm.GetTriggerStore(), nil, nil, logging.NewNoopLogger(), nil, nil, workflowScriptDeps{RunAudit: auditMgr})
	require.NotNil(t, engine)
	t.Cleanup(engine.Shutdown)
	if triggers != nil {
		t.Cleanup(func() { _ = triggers.Stop(context.Background()) })
	}

	wf := workflow.Workflow{Name: "quick", Steps: []workflow.Step{{Name: "wait", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Millisecond}}}}
	clientCtx := context.WithValue(context.Background(), ctxkeys.TenantID, "client-1")
	recorded := workflow.WithRunRecord(clientCtx, workflow.RunRecord{StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorAPIKey, ID: "key-1"},
		Authority: workflow.RunAuthorityCaller, Version: "1.0.0"})
	exec, err := engine.ExecuteWorkflow(recorded, wf, nil)
	require.NoError(t, err)
	plain, err := engine.ExecuteWorkflow(clientCtx, wf, nil)
	require.NoError(t, err)
	<-exec.Done
	<-plain.Done

	var finished []*business.AuditEntry
	require.Eventually(t, func() bool {
		require.NoError(t, auditMgr.Flush(context.Background()))
		entries, err := auditMgr.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "client-1"})
		require.NoError(t, err)
		finished = nil
		for _, e := range entries {
			if e.Action == "workflow.run.finished" {
				finished = append(finished, e)
			}
		}
		return len(finished) > 0
	}, 10*time.Second, 10*time.Millisecond)
	require.Len(t, finished, 1, "only the run with a record is audited")
	assert.Equal(t, exec.ID, finished[0].Details["execution_id"])
	assert.Equal(t, "completed", finished[0].Details["status"])
	assert.Equal(t, "key-1", finished[0].UserID)
}

// TestInitializeWorkflowHandler_ChecksEachCalledVersion: the engine the composition root
// builds holds each workflow a run calls to the controller's check
// (workflow.NewComposedWorkflowCheck over scriptDeps.VerifyPublication). In a person's own
// run the called version's Publication is verified in the tenant that owns the calling
// definition, and a refusal fails the call; a run of a trigger's owner calls nothing and
// the verifier is not asked. The verifier here records the tenant it is asked about and
// refuses.
func TestInitializeWorkflowHandler_ChecksEachCalledVersion(t *testing.T) {
	t.Parallel()
	var asked []string
	logger := &eventCapturingLogger{}
	sm := pkgtesting.SetupTestStorage(t)
	_, triggers, engine, _ := initializeWorkflowHandler(sm, sm.GetTriggerStore(), nil, nil, logger, nil, nil, workflowScriptDeps{
		VerifyPublication: func(_ context.Context, tenantID string, _ *workflow.VersionedWorkflow) error {
			asked = append(asked, tenantID)
			return errors.New("signer set-up revoked\nin this test")
		},
		ContentPermissions: func(context.Context, string, string, string, string) (bool, []string, error) {
			return true, workflow.StepPermissionIDs(), nil
		},
	})
	require.NotNil(t, engine)
	t.Cleanup(engine.Shutdown)
	if triggers != nil {
		t.Cleanup(func() { _ = triggers.Stop(context.Background()) })
	}
	require.NoError(t, workflow.NewWorkflowStore(sm.GetConfigStore(), "msp-a").StoreWorkflow(context.Background(), &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "child", Version: "1.0.0", Steps: []workflow.Step{{Name: "child-step", Type: workflow.StepTypeDelay,
			Delay: &workflow.DelayConfig{Duration: time.Millisecond}}}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
		Publication:     &workflow.Publication{ContentHash: "recorded"},
	}))
	outer := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "outer", Version: "1.0.0", Steps: []workflow.Step{{Name: "call", Type: workflow.StepTypeWorkflow,
			WorkflowCall: &workflow.WorkflowCallConfig{WorkflowName: "child"}}}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
	clientCtx := workflow.WithPermissionListOf(context.WithValue(context.Background(), ctxkeys.TenantID, "client-1"), outer, "msp-a")
	run := func(authority workflow.RunAuthority) *workflow.WorkflowExecution {
		t.Helper()
		exec, err := engine.ExecuteWorkflow(workflow.WithRunRecord(clientCtx, workflow.RunRecord{
			StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "msp-operator"},
			Authority: authority, Version: "1.0.0", OwnerTenant: "msp-a"}), outer.Workflow, nil)
		require.NoError(t, err)
		<-exec.Done
		return exec
	}

	own := run(workflow.RunAuthorityCaller)
	assert.Equal(t, workflow.StatusFailed, own.GetStatus())
	assert.Contains(t, own.GetError(), workflow.ErrCalledWorkflowNotVerified.Error())
	assert.Equal(t, []string{"msp-a"}, asked, "verified in the tenant that owns the calling definition")
	assert.NotContains(t, own.GetError(), "signer set-up revoked", "the step error run readers see names no cause")
	logged := logger.rendered("Called workflow version refused")
	require.Len(t, logged, 1, "the controller logs why the called version does not verify")
	assert.Contains(t, logged[0], "workflow=child")
	assert.Contains(t, logged[0], "tenant_id=msp-a")
	assert.Contains(t, logged[0], "signer set-up revoked")
	assert.NotContains(t, logged[0], "\n", "the logged cause is sanitized")

	owner := run(workflow.RunAuthorityOwner)
	assert.Equal(t, workflow.StatusFailed, owner.GetStatus())
	assert.Contains(t, owner.GetError(), workflow.ErrCalledWorkflowNotPinned.Error())
	assert.Equal(t, []string{"msp-a"}, asked, "a trigger's run calls nothing; the verifier is not asked")

	all, err := engine.ListExecutions(context.Background(), "client-1")
	require.NoError(t, err)
	for _, ex := range all {
		assert.NotEqual(t, "child", ex.WorkflowName, "nothing of the called workflow runs")
	}
}

// TestInitializeWorkflowHandler_StepDeliversTheConfigurationItChanged: the engine the
// composition root builds delivers a steward's configuration, through DeliverStewardConfig,
// after a set_ha_role and a move_resource_to_cluster step changed it.
func TestInitializeWorkflowHandler_StepDeliversTheConfigurationItChanged(t *testing.T) {
	t.Parallel()
	const tenantID, stewardID = "client-1", "steward-wf-deliver"
	sm := pkgtesting.SetupTestStorage(t)
	logger := logging.NewNoopLogger()
	configService := service.NewConfigurationServiceV2(logger, sm, nil)
	delivered := make(chan string, 4)
	_, triggers, engine, _ := initializeWorkflowHandler(sm, sm.GetTriggerStore(), nil, nil, logger, nil, configService, workflowScriptDeps{
		ContentPermissions: func(context.Context, string, string, string, string) (bool, []string, error) {
			return true, workflow.StepPermissionIDs(), nil
		},
		DeliverStewardConfig: func(_ context.Context, tenantID, stewardID string) { delivered <- tenantID + "/" + stewardID },
	})
	require.NotNil(t, engine)
	t.Cleanup(engine.Shutdown)
	if triggers != nil {
		t.Cleanup(func() { _ = triggers.Stop(context.Background()) })
	}
	require.NoError(t, configService.SetConfiguration(context.Background(), tenantID, stewardID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: stewardID},
		Resources: []stewardtypes.ResourceConfig{
			{Name: "vm-1", Module: "hyperv.vm", Config: map[string]interface{}{"memory_mb": 2048}},
		},
	}))

	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "promote", Version: "1.0.0", Steps: []workflow.Step{
			{Name: "role", Type: workflow.StepTypeSetHARole}, {Name: "move", Type: workflow.StepTypeMoveResourceToCluster},
		}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
	ctx := workflow.WithPermissionListOf(context.WithValue(context.Background(), ctxkeys.TenantID, tenantID), vw, tenantID)
	ctx = workflow.WithRunRecord(ctx, workflow.RunRecord{
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "operator"},
		Authority: workflow.RunAuthorityCaller, Version: "1.0.0", OwnerTenant: tenantID})
	exec, err := engine.ExecuteWorkflow(ctx, vw.Workflow, map[string]interface{}{
		"tenant_id": tenantID, "steward_id": stewardID, "vm_name": "vm-1", "cluster_name": "cluster-prod",
	})
	require.NoError(t, err)
	<-exec.Done
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	require.Len(t, delivered, 2, "one delivery per step that changed the configuration")
	for range 2 {
		assert.Equal(t, tenantID+"/"+stewardID, <-delivered)
	}
}

// TestServer_New_WorkflowStepLeavesADeliveryRecord: in the server New builds, a step that
// changed a steward's configuration leaves a delivery record for it, so a steward that is
// not connected gets the change on its next connect.
func TestServer_New_WorkflowStepLeavesADeliveryRecord(t *testing.T) {
	t.Parallel()
	const tenantID, stewardID = "client-1", "steward-wf-record"
	srv := serverstartCharBuild(t, logging.NewNoopLogger(), true)
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)
	require.NoError(t, srv.configService.SetConfiguration(ctx, tenantID, stewardID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: stewardID},
		Resources: []stewardtypes.ResourceConfig{
			{Name: "vm-1", Module: "hyperv.vm", Config: map[string]interface{}{"memory_mb": 2048}},
		},
	}))
	vw := storeEditedWorkflowVersion(t, srv, tenantID, workflow.Workflow{
		Name: "promote", Steps: []workflow.Step{{Name: "role", Type: workflow.StepTypeSetHARole}},
	}, "steward:write-config")

	ctx = workflow.WithRunRecord(workflow.WithPermissionListOf(ctx, vw, tenantID), workflow.RunRecord{
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "operator"},
		Authority: workflow.RunAuthorityCaller, Version: "1.0.0", OwnerTenant: tenantID})
	exec, err := srv.workflowEngine.ExecuteWorkflow(ctx, vw.Workflow, map[string]interface{}{
		"tenant_id": tenantID, "steward_id": stewardID, "vm_name": "vm-1", "cluster_name": "cluster-prod",
	})
	require.NoError(t, err)
	select {
	case <-exec.Done:
	case <-time.After(15 * time.Second):
		t.Fatal("the workflow did not finish")
	}
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())

	recs, err := srv.storageManager.GetCommandStore().ListPendingDeliveries(ctx, stewardID, []string{tenantID})
	require.NoError(t, err)
	require.Len(t, recs, 1)
	assert.Equal(t, "workflow", recs[0].IssuedBy)
}
