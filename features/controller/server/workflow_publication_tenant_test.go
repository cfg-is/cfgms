// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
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
