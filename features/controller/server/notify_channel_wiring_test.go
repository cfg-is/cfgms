// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// [REQUIRED TEST] The engine New builds holds a grant-bound run to its version's
// permission list and to nothing else: an unversioned (received) run of a notify step is
// refused before any step, and a version whose list allows notify starts whatever the
// destination (a destination nobody registered gets past start and is then stopped by
// the engine's own refusal of a loopback destination), as a scheduled run does.
func TestServer_New_GrantRunNotifyFollowsTheVersionList(t *testing.T) {
	t.Parallel()
	f := newApproverWiringFixture(t)

	const dest = "https://127.0.0.1:1/hook/unregistered"
	base := context.WithValue(context.Background(), ctxkeys.TenantID, approverWiringTenant)
	run := workflow.RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: "msp"}
	notify := workflow.Workflow{Name: "tell", Steps: []workflow.Step{{
		Name: "n", Type: workflow.StepTypeNotify, Notify: &workflow.NotifyConfig{URL: dest, Title: "t"},
	}}}

	// An unversioned run is received: its notify step is refused before any step.
	_, err := f.srv.workflowEngine.ExecuteRestrictedWorkflow(base, notify, nil, run)
	require.ErrorIs(t, err, workflow.ErrStepNotPermitted, "the engine New builds holds runs to the version's list")

	vw := storeEditedWorkflowVersion(t, f.srv, approverWiringTenant, notify)
	ctx := workflow.WithPermissionListOf(base, vw, approverWiringTenant)
	exec, err := f.srv.workflowEngine.ExecuteRestrictedWorkflow(ctx, vw.Workflow, nil, run)
	require.NoError(t, err, "a version whose list allows notify starts")
	select {
	case <-exec.Done:
	case <-time.After(15 * time.Second):
		t.Fatal("the workflow did not finish")
	}
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus(), "the loopback destination is stopped by the engine's HTTP client")
	assert.Contains(t, exec.GetError(), "notify request failed")
}

// storeEditedWorkflowVersion stores wf as version 1.0.0 in owner's workflow library
// and a permission list a person set on it (holding workflow:notify, which its notify
// step needs) in the store the server's
// engine reads lists from, bound to the version's approval hash, and returns the
// stored version. The record is the one PUT
// /api/v1/workflows/{id}/versions/{version}/permissions writes after its checks; the
// route itself needs a passkey tap, which this package cannot make.
func storeEditedWorkflowVersion(t *testing.T, srv *Server, owner string, wf workflow.Workflow) *workflow.VersionedWorkflow {
	t.Helper()
	ctx := context.Background()
	sv, err := workflow.ParseSemanticVersion("1.0.0")
	require.NoError(t, err)
	wf.Version = "1.0.0"
	store := workflow.NewWorkflowStore(srv.storageManager.GetConfigStore(), owner)
	require.NoError(t, store.StoreWorkflow(ctx, &workflow.VersionedWorkflow{Workflow: wf, SemanticVersion: *sv}))
	vw, err := store.GetWorkflow(ctx, wf.Name, *sv)
	require.NoError(t, err)
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	rec := api.ContentPermissionList{Kind: "workflow", ContentID: vw.Name, Version: "1.0.0",
		ApprovalHash: api.WorkflowApprovalHash(owner, vw.Name, "1.0.0", hash), Items: []string{"workflow:notify"},
		SetBy: "operator-1", SetAt: time.Now().UTC(), Revision: 1}
	data, err := json.Marshal(rec)
	require.NoError(t, err)
	privileges := srv.httpServer.PrivilegeStore()
	require.NotNil(t, privileges, "the permission list store must be wired")
	require.NoError(t, privileges.StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: owner, Namespace: "content-permissions-workflow", Name: vw.Name, Scope: "1.0.0"},
		Data: data, Format: cfgconfig.ConfigFormatJSON, UpdatedBy: rec.SetBy, Source: "content-permissions",
	}))
	edited, _, err := srv.httpServer.WorkflowStepPermissions(ctx, owner, vw.Name, "1.0.0", hash)
	require.NoError(t, err)
	require.True(t, edited, "the server's lookup reads the list")
	return vw
}
