// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	workflowtrigger "github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestWorkflowEngineAdapter_NilAuthorizerRefusesEveryFire: an adapter without the
// fire-time check starts nothing.
func TestWorkflowEngineAdapter_NilAuthorizerRefusesEveryFire(t *testing.T) {
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	adapter := &workflowEngineAdapter{engine: engine}
	exec, err := adapter.TriggerWorkflow(context.Background(), &workflowtrigger.Trigger{
		ID: "t", TenantID: "acme-corp", WorkflowName: "w", Owner: "o", WorkflowVersion: "1.0.0", Status: workflowtrigger.TriggerStatusActive,
	}, nil)
	assert.Nil(t, exec)
	assert.EqualError(t, err, "trigger fire refused: authorization_unavailable")
}

// TestComposition_TriggerFireGoesThroughTheControllerCheck: the controller built by New
// wires the trigger manager's adapter to the API server's fire-time check, the manager
// as recorder and the API server as auditor. An ownerless trigger is refused with
// owner_unknown; an owned, pinned trigger whose owner account does not exist is refused
// with owner_deleted outside the root tenant (a stop needs the owner missing for five
// minutes). Both are recorded on the trigger and audited.
func TestComposition_TriggerFireGoesThroughTheControllerCheck(t *testing.T) {
	t.Parallel()
	srv := servernewCharNewServer(t, approverWiringConfig(t), logging.NewNoopLogger())
	require.NotNil(t, srv.triggerManager)
	// The trigger lives in an MSP tenant below the root tenant: an owner with no account
	// and no deleted-account record cannot be shown not root-bound, so outside the root
	// tenant the fire is refused with owner_deleted.
	const tenantID = "fire-wiring-tenant"
	// Created through the tenant manager, which drops its cached root tenant.
	for _, req := range []*tenant.TenantRequest{{ID: "fire-wiring-root"}, {ID: tenantID, ParentID: "fire-wiring-root"}} {
		_, err := srv.tenantManager.CreateTenant(context.Background(), req)
		require.NoError(t, err)
	}
	require.Equal(t, "fire-wiring-root", srv.tenantManager.RootTenantID(context.Background()))

	// The controller's own store, which encrypts the configuration. A configuration written
	// past it is encrypted later, in the background.
	ts := srv.triggerStore
	require.NotNil(t, ts)
	now := time.Now().UTC().Truncate(time.Second)
	store := func(id, extra string) {
		payload := fmt.Sprintf(`{"v":2,"trigger":{"id":%q,"tenant_id":%q,"name":%q,"type":"manual","workflow_name":"wf"%s}}`, id, tenantID, id, extra)
		require.NoError(t, ts.StoreTrigger(context.Background(), &business.TriggerRecord{
			ID: id, TenantID: tenantID, Name: id, Type: "manual", Status: "active", WorkflowName: "wf",
			CreatedAt: now, UpdatedAt: now, ConfigPayload: []byte(payload),
		}))
	}
	store("ownerless", `,"created_by":"someone"`)
	store("gone-owner", `,"owner":"no-such-account","workflow_version":"1.0.0","workflow_hash":"pinned-content-hash"`)
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)

	// A run now with no authenticated person is refused for its caller before the
	// trigger is checked: nothing is recorded on the trigger.
	_, err := srv.triggerManager.ExecuteTrigger(ctx, "ownerless", nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, workflowtrigger.ErrSetupForbidden)
	got, err := srv.triggerManager.GetTrigger(ctx, "ownerless")
	require.NoError(t, err)
	assert.Nil(t, got.LastFire)

	// A schedule, webhook or SIEM fire reaches the same seam with no caller.
	fire := func(id string, data map[string]interface{}) error {
		trig, err := srv.triggerManager.GetTrigger(ctx, id)
		require.NoError(t, err)
		_, err = srv.triggerManager.WorkflowTrigger().TriggerWorkflow(ctx, trig, data)
		return err
	}
	err = fire("ownerless", map[string]interface{}{"tenant_id": "elsewhere"})
	assert.Equal(t, workflowtrigger.FireReasonOwnerUnknown, workflowtrigger.FireRefusalReason(err))
	got, err = srv.triggerManager.GetTrigger(ctx, "ownerless")
	require.NoError(t, err)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, workflowtrigger.FireReasonOwnerUnknown, got.LastFire.Reason)
	assert.Nil(t, got.Stopped)

	err = fire("gone-owner", nil)
	assert.Equal(t, workflowtrigger.FireReasonOwnerDeleted, workflowtrigger.FireRefusalReason(err))
	got, err = srv.triggerManager.GetTrigger(ctx, "gone-owner")
	require.NoError(t, err)
	assert.Nil(t, got.Stopped, "a first missing read refuses without stopping")
	require.NotNil(t, got.LastFire)
	assert.Equal(t, workflowtrigger.FireReasonOwnerDeleted, got.LastFire.Reason)

	require.NoError(t, srv.auditManager.Flush(context.Background()))
	entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	reasons := map[string][]interface{}{}
	for _, e := range entries {
		if e.Action == "trigger.fire" {
			assert.Equal(t, business.AuditResultDenied, e.Result)
			reasons[e.ResourceID] = append(reasons[e.ResourceID], e.Details["reason"])
		}
	}
	assert.ElementsMatch(t, []interface{}{"run_now_not_permitted", "owner_unknown"}, reasons["ownerless"])
	assert.Equal(t, []interface{}{"owner_deleted"}, reasons["gone-owner"])
}
