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
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

func TestSetupGrant_StructuralValidation(t *testing.T) {
	over := make([]string, MaxSetupGrantPermissions+1)
	for i := range over {
		over[i] = "a:b" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	cases := map[string]struct {
		grant     *SetupGrant
		authority *TriggerAuthority
		reason    string
	}{
		"none":           {nil, nil, ""},
		"empty list":     {&SetupGrant{}, nil, ""},
		"ok":             {&SetupGrant{Permissions: []string{"steward:list"}}, nil, ""},
		"too many":       {&SetupGrant{Permissions: over}, nil, SetupReasonGrantTooMany},
		"empty entry":    {&SetupGrant{Permissions: []string{""}}, nil, SetupReasonGrantPermissionBad},
		"malformed":      {&SetupGrant{Permissions: []string{"A B"}}, nil, SetupReasonGrantPermissionBad},
		"wildcard":       {&SetupGrant{Permissions: []string{"*"}}, nil, SetupReasonGrantPermissionBad},
		"duplicate":      {&SetupGrant{Permissions: []string{"a:b", "a:b"}}, nil, SetupReasonGrantPermissionBad},
		"with authority": {&SetupGrant{Permissions: []string{"a:b"}}, &TriggerAuthority{Kind: AuthorityGrant, GrantID: "g1"}, SetupReasonGrantWithAuthority},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := validateSetupFields(&Trigger{SetupGrant: tc.grant, Authority: tc.authority})
			if tc.reason == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrSetupInvalid)
			assert.Equal(t, tc.reason, setupReason(err))
		})
	}
}

func TestSetupGrant_ManagerWithoutAuthorizerRefusesAGrant(t *testing.T) {
	tm := NewControllerTriggerManager(nil, nil)
	ctx := context.WithValue(context.WithValue(context.Background(), ctxkeys.TenantID, "t1"), ctxkeys.UserIDKey, "u1")
	err := tm.CreateTrigger(ctx, &Trigger{ID: "g", Name: "g", Type: TriggerTypeManual, WorkflowName: "w",
		SetupGrant: &SetupGrant{Permissions: []string{"steward:list"}}})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSetupForbidden)
}

// grantAddedBeforeFire is the run-now path of the controller (the manager's
// WorkflowTrigger is a Firer) with one interleaving made deterministic: add runs after
// ExecuteTrigger has read its copy of the trigger and before the Firer reloads it.
type grantAddedBeforeFire struct {
	f   *Firer
	add func()
}

func (g grantAddedBeforeFire) TriggerWorkflow(ctx context.Context, trig *Trigger, data map[string]interface{}) (*workflow.WorkflowExecution, error) {
	if g.add != nil {
		g.add()
	}
	return g.f.Fire(ctx, trig, data)
}

func (grantAddedBeforeFire) ValidateTrigger(context.Context, *Trigger) error { return nil }

// TestSetupGrant_RunNowOwnerOnlyDecidedOnTheStoredTrigger: a set-up grant the owner adds
// between ExecuteTrigger's read and the fire never goes out with another person's run
// now. The owner-only decision is made on the trigger the Firer reloads from the store.
func TestSetupGrant_RunNowOwnerOnlyDecidedOnTheStoredTrigger(t *testing.T) {
	ownerNode, ts := sqliteSetupManager(t)
	ownerNode.SetSetupAuthorizer(allowAllAuthorizer{})
	aliceCtx := contextWithTenantAndPrincipal("tenant-a", "alice")
	bobCtx := contextWithTenantAndPrincipal("tenant-a", "bob")
	require.NoError(t, ownerNode.CreateTrigger(aliceCtx, manualTrigger("rn")))

	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	plan := &FirePlan{Version: delayVersion(t, "wf", time.Millisecond), OwnerTenant: "tenant-a", Targets: []string{"tenant-a"}}
	adapter := &grantAddedBeforeFire{}
	firingNode := NewControllerTriggerManager(nil, adapter)
	firingNode.SetPersistence(ts, newTestSecretStore(t))
	require.NoError(t, firingNode.Start(context.Background()))
	t.Cleanup(func() { _ = firingNode.Stop(context.Background()) })
	adapter.f = &Firer{Authorizer: planOnlyAuthorizer{plan: plan}, Recorder: firingNode, Engine: engine}
	adapter.add = func() {
		withGrant := manualTrigger("rn")
		withGrant.SetupGrant = &SetupGrant{Permissions: []string{"steward:list"}}
		require.NoError(t, ownerNode.UpdateTrigger(aliceCtx, withGrant))
	}

	te, err := firingNode.ExecuteTrigger(bobCtx, "rn", nil)
	require.Error(t, err)
	assert.Nil(t, te)
	assert.ErrorIs(t, err, ErrSetupForbidden)
	assert.Equal(t, SetupReasonGrantOwnerOnly, setupReason(err))
	execs, lerr := engine.ListExecutions(context.Background(), "tenant-a")
	require.NoError(t, lerr)
	assert.Empty(t, execs, "nothing started")

	adapter.add = nil
	te, err = firingNode.ExecuteTrigger(aliceCtx, "rn", nil)
	require.NoError(t, err, "the owner's run now fires")
	require.NotNil(t, te)
	assert.NotEmpty(t, te.WorkflowExecutionID)

	// A fire that is not a run now (schedule, webhook, SIEM) has no caller to check.
	stored, err := firingNode.GetTrigger(aliceCtx, "rn")
	require.NoError(t, err)
	_, err = adapter.f.Fire(context.Background(), stored, nil)
	require.NoError(t, err)
}
