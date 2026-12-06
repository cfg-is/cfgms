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
// with owner_deleted (a stop needs the owner missing for five minutes). Both are recorded on the trigger and audited.
func TestComposition_TriggerFireGoesThroughTheControllerCheck(t *testing.T) {
	t.Setenv("CFGMS_SECRETS_REPO_PATH", t.TempDir())
	srv := servernewCharNewServer(t, approverWiringConfig(t), logging.NewNoopLogger())
	require.NotNil(t, srv.triggerManager)
	const tenant = "fire-wiring-tenant"
	mustCreateTenantForWiring(t, srv.storageManager.GetTenantStore(), tenant, tenant, "")

	ts := srv.storageManager.GetTriggerStore()
	require.NotNil(t, ts)
	now := time.Now().UTC().Truncate(time.Second)
	store := func(id, extra string) {
		payload := fmt.Sprintf(`{"v":2,"trigger":{"id":%q,"name":%q,"type":"manual","workflow_name":"wf"%s}}`, id, id, extra)
		require.NoError(t, ts.StoreTrigger(context.Background(), &business.TriggerRecord{
			ID: id, TenantID: tenant, Name: id, Type: "manual", Status: "active", WorkflowName: "wf",
			CreatedAt: now, UpdatedAt: now, ConfigPayload: []byte(payload),
		}))
	}
	store("ownerless", `,"created_by":"someone"`)
	store("gone-owner", `,"owner":"no-such-account","workflow_version":"1.0.0","workflow_hash":"pinned-content-hash"`)
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenant)

	_, err := srv.triggerManager.ExecuteTrigger(ctx, "ownerless", map[string]interface{}{"tenant_id": "elsewhere"})
	assert.Equal(t, workflowtrigger.FireReasonOwnerUnknown, workflowtrigger.FireRefusalReason(err))
	got, err := srv.triggerManager.GetTrigger(ctx, "ownerless")
	require.NoError(t, err)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, workflowtrigger.FireReasonOwnerUnknown, got.LastFire.Reason)
	assert.Nil(t, got.Stopped)

	_, err = srv.triggerManager.ExecuteTrigger(ctx, "gone-owner", nil)
	assert.Equal(t, workflowtrigger.FireReasonOwnerDeleted, workflowtrigger.FireRefusalReason(err))
	got, err = srv.triggerManager.GetTrigger(ctx, "gone-owner")
	require.NoError(t, err)
	assert.Nil(t, got.Stopped, "a first missing read refuses without stopping")
	require.NotNil(t, got.LastFire)
	assert.Equal(t, workflowtrigger.FireReasonOwnerDeleted, got.LastFire.Reason)

	require.NoError(t, srv.auditManager.Flush(context.Background()))
	entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenant})
	require.NoError(t, err)
	reasons := map[string]interface{}{}
	for _, e := range entries {
		if e.Action == "trigger.fire" {
			assert.Equal(t, business.AuditResultDenied, e.Result)
			reasons[e.ResourceID] = e.Details["reason"]
		}
	}
	assert.Equal(t, map[string]interface{}{"ownerless": "owner_unknown", "gone-owner": "owner_deleted"}, reasons)
}
