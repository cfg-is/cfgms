// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// [REQUIRED TEST] The engine New builds carries the tenant notify channel resolver over
// the store the API server holds. A restricted run of a notify step is refused for a
// destination nobody registered, and gets past the channel check (and is then stopped by
// the engine's own refusal of a loopback destination) for one the run tenant registered:
// so the resolver is installed and reads the registry.
func TestServer_New_InstallsNotifyChannelResolver(t *testing.T) {
	f := newApproverWiringFixture(t)
	store := f.srv.httpServer.NotifyChannelStore()
	require.NotNil(t, store, "the notify channel store must be wired")

	const registered = "https://127.0.0.1:1/hook/registered"
	const unregistered = "https://127.0.0.1:1/hook/unregistered"
	_, err := store.Create(context.Background(), approverWiringTenant, "ops", registered, "operator-1")
	require.NoError(t, err)

	base := context.WithValue(context.Background(), ctxkeys.TenantID, approverWiringTenant)
	run := workflow.RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: "msp"}
	notify := func(url string) workflow.Workflow {
		return workflow.Workflow{Name: "tell", Steps: []workflow.Step{{
			Name: "n", Type: workflow.StepTypeNotify, Notify: &workflow.NotifyConfig{URL: url, Title: "t"},
		}}}
	}
	// A notify step runs only in a stored version a person set a permission list on
	// (Epic #6900): each run names such a version, read through the engine's lookup.
	edited := func(ctx context.Context, url string) (context.Context, workflow.Workflow) {
		vw := storeEditedWorkflowVersion(t, f.srv, approverWiringTenant, notify(url))
		return workflow.WithPermissionListOf(ctx, vw, approverWiringTenant), vw.Workflow
	}

	// An unversioned run is received: its notify step is refused before any step.
	_, err = f.srv.workflowEngine.ExecuteRestrictedWorkflow(base, notify(registered), nil, run)
	require.ErrorIs(t, err, workflow.ErrStepNotPermitted, "the engine New builds holds runs to the version's list")

	ctx, wf := edited(base, unregistered)
	_, err = f.srv.workflowEngine.ExecuteRestrictedWorkflow(ctx, wf, nil, run)
	var refused *workflow.RestrictedWorkflowError
	require.True(t, errors.As(err, &refused), "an unregistered destination is refused at start: %v", err)
	assert.Contains(t, refused.Error(), "not a tenant-configured channel")

	ctx, wf = edited(base, registered)
	exec, err := f.srv.workflowEngine.ExecuteRestrictedWorkflow(ctx, wf, nil, run)
	require.NoError(t, err, "a destination registered in the run tenant passes the channel check")
	select {
	case <-exec.Done:
	case <-time.After(15 * time.Second):
		t.Fatal("the workflow did not finish")
	}
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus(), "the loopback destination is stopped by the engine's HTTP client")
	assert.Contains(t, exec.GetError(), "notify request failed")

	// Another tenant's run does not see the channel.
	other := context.WithValue(context.Background(), ctxkeys.TenantID, "some-other-tenant")
	ctx, wf = edited(other, registered)
	_, err = f.srv.workflowEngine.ExecuteRestrictedWorkflow(ctx, wf, nil, run)
	require.True(t, errors.As(err, &refused), "the registry is per tenant: %v", err)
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
