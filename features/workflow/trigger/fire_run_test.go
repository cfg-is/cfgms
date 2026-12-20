// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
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

	execution, err := f.startRun(trig, plan, "acme-corp", map[string]interface{}{"tenant_id": "vendor-b", "tenant": "vendor-b", "scope": "vendor-b"}, "")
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
	execution, err = f.startRun(&Trigger{ID: "t2", TenantID: "acme-corp", WorkflowName: "long", Timeout: 200 * time.Millisecond}, long, "acme-corp", nil, "")
	require.NoError(t, err)
	start := time.Now()
	assert.NotEqual(t, workflow.StatusCompleted, waitTerminal(t, engine, "acme-corp", execution.ID), "the trigger timeout must end the execution")
	assert.Less(t, time.Since(start), 4*time.Second)
}

// TestFirerStartRun_TriggerVariablesAreCopiedPerRun: a nested map in the trigger's
// variables is copied for each run: changing it after the starts reaches no run.
func TestFirerStartRun_TriggerVariablesAreCopiedPerRun(t *testing.T) {
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	f := &Firer{Engine: engine}
	nested := map[string]interface{}{"k": "original"}
	trig := &Trigger{ID: "v1", TenantID: "msp-a", WorkflowName: "short", Variables: map[string]interface{}{"cfg": nested}}
	plan := &FirePlan{Version: delayVersion(t, "short", 200*time.Millisecond), OwnerTenant: "msp-a", Targets: []string{"client-1", "client-2"}}

	first, err := f.startRun(trig, plan, "client-1", nil, "")
	require.NoError(t, err)
	second, err := f.startRun(trig, plan, "client-2", nil, "")
	require.NoError(t, err)
	nested["k"] = "changed after the starts"

	for _, exec := range []*workflow.WorkflowExecution{first, second} {
		cfg, ok := exec.GetVariables()["cfg"].(map[string]interface{})
		require.True(t, ok)
		assert.Equal(t, "original", cfg["k"], "each run holds its own copy")
	}
	a, _ := first.GetVariables()["cfg"].(map[string]interface{})
	b, _ := second.GetVariables()["cfg"].(map[string]interface{})
	a["k"] = "changed in one run's copy"
	assert.Equal(t, "original", b["k"], "two runs never share a nested map")
}

// planOnlyAuthorizer allows every fire with a fixed plan: it builds a plan without a
// starter, which a grant-authority trigger must never run with.
type planOnlyAuthorizer struct{ plan *FirePlan }

func (a planOnlyAuthorizer) AuthorizeTriggerFire(context.Context, *Trigger) (*FirePlan, *FireRefusal) {
	return a.plan, nil
}

// TestFirer_GrantTriggerWithoutStarterIsRefused: a grant-authority trigger whose plan has
// no starter is refused and nothing starts through the plain engine start.
func TestFirer_GrantTriggerWithoutStarterIsRefused(t *testing.T) {
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	plan := &FirePlan{Version: delayVersion(t, "w", time.Millisecond), OwnerTenant: "msp-a", Targets: []string{"msp-a"}}
	f := &Firer{Authorizer: planOnlyAuthorizer{plan: plan}, Engine: engine}
	trig := &Trigger{ID: "g", TenantID: "msp-a", WorkflowName: "w",
		Authority: &TriggerAuthority{Kind: AuthorityGrant, GrantID: "g1", GrantTenant: "msp-a"}}
	_, err := f.Fire(context.Background(), trig, nil)
	assert.Equal(t, FireReasonAuthorizationUnavailable, FireRefusalReason(err))
	execs, lerr := engine.ListExecutions(context.Background(), "msp-a")
	require.NoError(t, lerr)
	assert.Empty(t, execs, "nothing started")

	owner := &Trigger{ID: "o", TenantID: "msp-a", WorkflowName: "w"}
	_, err = f.Fire(context.Background(), owner, nil)
	require.NoError(t, err, "the same plan starts an owner-authority trigger")
}

// TestWithoutRunInputs: the event data of a fire never sets a run input of a script's
// one-step workflow (its targets or a param_<name>, declared or not); every other key of
// the data is kept, and a workflow whose script steps read no run inputs keeps all of it.
func TestWithoutRunInputs(t *testing.T) {
	v, err := script.ParseVersion("1.0.0")
	require.NoError(t, err)
	vw, err := workflow.BuildScriptRunWorkflow("msp-a", &script.VersionedScript{Metadata: &script.ScriptMetadata{
		ID: "probe", Version: v, Parameters: []script.ScriptParameter{{Name: "zone", Type: "string"}},
	}})
	require.NoError(t, err)
	event := func() map[string]interface{} {
		return map[string]interface{}{
			"targets": "all", "param_zone": "us", "param_other": "x",
			"webhook_ticket": "T-1", "trigger_type": "webhook", "header_x_event": "opened",
		}
	}
	assert.Equal(t, map[string]interface{}{"webhook_ticket": "T-1", "trigger_type": "webhook", "header_x_event": "opened"},
		withoutRunInputs(vw.Workflow, event()))
	assert.Equal(t, event(), withoutRunInputs(delayVersion(t, "plain", time.Millisecond).Workflow, event()),
		"a workflow without run inputs keeps the event data")
	assert.Empty(t, withoutRunInputs(vw.Workflow, map[string]interface{}{}))
}
