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
	_, triggers, engine, _ := initializeWorkflowHandler(sm, nil, nil, logging.NewNoopLogger(), nil, nil, workflowScriptDeps{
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
	sm := pkgtesting.SetupTestStorage(t)
	auditMgr, err := audit.NewManager(sm.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	_, triggers, engine, _ := initializeWorkflowHandler(sm, nil, nil, logging.NewNoopLogger(), nil, nil, workflowScriptDeps{RunAudit: auditMgr})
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
