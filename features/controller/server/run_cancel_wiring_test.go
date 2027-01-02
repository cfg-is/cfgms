// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// TestStartupWiring_CancelRunFreesDevice builds and starts the controller with its
// own start-up code and cancels a run whose command is in flight. The device's next
// queued command is then sent. The test connects nothing itself, so it fails when New
// does not give the run manager the dispatcher as its device lock releaser.
func TestStartupWiring_CancelRunFreesDevice(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, _ := relayWiringStart(t, relayWiringConfig(t))
	id := capWiringRegister(t, srv)
	st := capWiringConnect(t, srv, id, grpcCP.New(grpcCP.ModeClient, grpcCP.WithStewardCapabilities(grpcCP.LocalCapabilities(id))))

	command := func(text string) (runID, executionID string) {
		runID, err := controllerrun.SynthesizeCommandRunForDevices(ctx, srv.runManager, srv.executionQueue,
			[]fleet.StewardResult{{ID: id, TenantID: capWiringTenant}}, capWiringTenant, "admin", fleet.Filter{},
			text, scriptmodule.ShellBash, nil, nil, nil, nil, "", time.Time{}, 10*time.Minute)
		require.NoError(t, err)
		jobs, err := srv.runManager.ListRunJobs(ctx, runID)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		return runID, jobs[0].ExecutionID
	}
	received := func() []string {
		var ids []string
		for _, cmd := range st.inbox.byType(controlplaneTypes.CommandExecuteScript) {
			executionID, _ := cmd.params["execution_id"].(string)
			ids = append(ids, executionID)
		}
		return ids
	}

	firstRun, first := command("echo first")
	srv.jobDispatcher.OnHeartbeat(id)
	require.Eventually(t, func() bool { return len(received()) == 1 }, capWiringWait, capWiringTick,
		"the first command is sent")
	_, second := command("echo second")

	require.NoError(t, srv.runManager.CancelRun(ctx, firstRun))
	// The cancel itself frees the lock when the start-up code connected the dispatcher.
	// Without that the lock is still held here, and only a later poll would free it.
	assert.False(t, srv.jobDispatcher.ReleaseDeviceForCancelledExecution(id, first), "the cancel already released the lock")
	srv.jobDispatcher.OnHeartbeat(id)
	require.Eventually(t, func() bool { return len(received()) == 2 }, capWiringWait, capWiringTick,
		"the next queued command is sent after the cancel")
	assert.Equal(t, []string{first, second}, received())
}
