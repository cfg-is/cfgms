// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// startLibraryRun starts a person's run now of a script-run workflow on device,
// whose pinned content is allowed an API scope, and returns its execution id.
func (h *lockdownHarness) startLibraryRun(t *testing.T, device string) string {
	t.Helper()
	h.d.SetGrantManager(h.manager)
	h.q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) {
		return []string{"runs:read"}, nil
	})
	runID, err := run.StartScriptStep(context.Background(), h.manager, h.q, run.ScriptStep{
		Step: script.NewStepCapability(), Devices: []fleet.StewardResult{{ID: device, TenantID: "tenant-a"}},
		TenantID: "tenant-a", CreatedBy: "alice", ScriptRef: "lib-script", Shell: script.ShellBash,
		Pin:               h.libraryPin(t, "tenant-a", "lib-script"),
		Workflow:          &run.WorkflowOrigin{ExecutionID: "wf-exec-1", Name: "script-run-lib-script"},
		OperatorPrincipal: "alice", PersonRun: signedRun(device),
	})
	require.NoError(t, err)
	return h.onlyJob(t, runID).ExecutionID
}

// The premise of the two tests below: on an unlocked steward the same run gets a
// grant and names its scope.
func TestDispatcher_Lockdown_UnlockedLibraryRunGetsGrantAndScope(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "dev-open", controlplaneTypes.FeaturePersonRunVerified)
	execID := h.startLibraryRun(t, "dev-open")

	h.d.dispatchForDevice(context.Background(), "dev-open")

	require.Equal(t, 1, h.cp.sentCount())
	assert.Equal(t, []string{"runs:read"}, h.cp.lastSent().Command.Params["required_api_scope"])
	_, err := h.manager.LookupGrant("dev-open", execID)
	assert.NoError(t, err)
}

func TestDispatcher_Lockdown_LockedStewardGetsNoGrantAndNoScope(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "locked-lib", controlplaneTypes.FeatureLockedLibraryRun)
	h.pred.lock("locked-lib")
	execID := h.startLibraryRun(t, "locked-lib")

	h.d.dispatchForDevice(context.Background(), "locked-lib")

	require.Equal(t, 1, h.cp.sentCount())
	assert.NotContains(t, h.cp.lastSent().Command.Params, "required_api_scope")
	_, err := h.manager.LookupGrant("locked-lib", execID)
	assert.ErrorIs(t, err, run.ErrGrantNotFound)
}

func TestDispatcher_Lockdown_LockedStewardEndsALiveGrant(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "locked-lib", controlplaneTypes.FeatureLockedLibraryRun)
	execID := h.startLibraryRun(t, "locked-lib")
	// The grant an earlier send of this execution left live.
	require.NoError(t, h.manager.CreateGrant("locked-lib", "tenant-a", execID, []string{"runs:read"}, time.Minute, business.RunOrigin{}))
	h.pred.lock("locked-lib")

	h.d.dispatchForDevice(context.Background(), "locked-lib")

	require.Equal(t, 1, h.cp.sentCount())
	assert.NotContains(t, h.cp.lastSent().Command.Params, "required_api_scope")
	_, err := h.manager.LookupGrant("locked-lib", execID)
	assert.ErrorIs(t, err, run.ErrGrantConsumed)
}
