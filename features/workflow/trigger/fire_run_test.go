// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
)

func delayVersion(t *testing.T, name string, delay time.Duration) *workflow.VersionedWorkflow {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion("1.0.0")
	require.NoError(t, err)
	return &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: name, Version: "1.0.0", Steps: []workflow.Step{
			{Name: "pause", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: delay}},
		}},
		SemanticVersion: *sv,
	}
}

func waitTerminal(t *testing.T, engine *workflow.Engine, tenant, id string) workflow.ExecutionStatus {
	t.Helper()
	var status workflow.ExecutionStatus
	require.Eventually(t, func() bool {
		execution, err := engine.GetExecution(context.Background(), tenant, id)
		require.NoError(t, err)
		status = execution.GetStatus()
		return status == workflow.StatusCompleted || status == workflow.StatusFailed || status == workflow.StatusCancelled
	}, 10*time.Second, 20*time.Millisecond)
	return status
}

// TestFirerStartRun_TenantRecordAndLifetime: a started run executes in the plan's target
// tenant (Issue #4640) whatever the payload names, carries the trigger/owner run record,
// outlives the starting call (Issue #4658) and is bounded by a shorter trigger timeout.
func TestFirerStartRun_TenantRecordAndLifetime(t *testing.T) {
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	f := &Firer{Engine: engine}
	trig := &Trigger{ID: "t1", TenantID: "acme-corp", WorkflowName: "short",
		Variables: map[string]interface{}{"tenant_id": "vendor-a"}}
	plan := &FirePlan{Version: delayVersion(t, "short", 300*time.Millisecond), OwnerTenant: "acme-corp", Targets: []string{"acme-corp"}}

	execution, err := f.startRun(trig, plan, "acme-corp", map[string]interface{}{"tenant_id": "vendor-b", "tenant": "vendor-b", "scope": "vendor-b"})
	require.NoError(t, err)
	assert.Equal(t, "acme-corp", execution.TenantID, "the payload and variables never move the run")
	require.NotNil(t, execution.Record)
	assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: "t1"}, execution.Record.StartedBy)
	assert.Equal(t, workflow.RunAuthorityOwner, execution.Record.Authority)
	assert.Equal(t, "1.0.0", execution.Record.Version)
	assert.Empty(t, execution.Record.OwnerTenant)
	assert.Equal(t, workflow.StatusCompleted, waitTerminal(t, engine, "acme-corp", execution.ID),
		"the execution must not inherit the starting call's cancellation")

	long := &FirePlan{Version: delayVersion(t, "long", 5*time.Second), OwnerTenant: "acme-corp", Targets: []string{"acme-corp"}}
	execution, err = f.startRun(&Trigger{ID: "t2", TenantID: "acme-corp", WorkflowName: "long", Timeout: 200 * time.Millisecond}, long, "acme-corp", nil)
	require.NoError(t, err)
	start := time.Now()
	assert.NotEqual(t, workflow.StatusCompleted, waitTerminal(t, engine, "acme-corp", execution.ID), "the trigger timeout must end the execution")
	assert.Less(t, time.Since(start), 4*time.Second)
}
