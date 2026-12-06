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
	"github.com/cfgis/cfgms/pkg/ctxkeys"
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

	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, approverWiringTenant)
	run := workflow.RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: "msp"}
	notify := func(url string) workflow.Workflow {
		return workflow.Workflow{Name: "tell", Steps: []workflow.Step{{
			Name: "n", Type: workflow.StepTypeNotify, Notify: &workflow.NotifyConfig{URL: url, Title: "t"},
		}}}
	}

	_, err = f.srv.workflowEngine.ExecuteRestrictedWorkflow(ctx, notify(unregistered), nil, run)
	var refused *workflow.RestrictedWorkflowError
	require.True(t, errors.As(err, &refused), "an unregistered destination is refused at start: %v", err)
	assert.Contains(t, refused.Error(), "not a tenant-configured channel")

	exec, err := f.srv.workflowEngine.ExecuteRestrictedWorkflow(ctx, notify(registered), nil, run)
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
	_, err = f.srv.workflowEngine.ExecuteRestrictedWorkflow(other, notify(registered), nil, run)
	require.True(t, errors.As(err, &refused), "the registry is per tenant: %v", err)
}
