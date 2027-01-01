// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestHeartbeatRegistryBridge_RecordsLauncherIdentity verifies the heartbeat
// bridge the controller subscribes on its control plane records a heartbeat's
// version and launcher identity on the registry entry and the durable steward
// record. The heartbeat travels through a real in-memory control plane.
func TestHeartbeatRegistryBridge_RecordsLauncherIdentity(t *testing.T) {
	ctx := context.Background()
	st := newFlatFileStewardStore(t)
	const id = "steward-bridge-l"
	sum := strings.Repeat("ab", 32)
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
		ID: id, TenantID: "test-tenant", Status: business.StewardStatusActive,
	}))

	svc := service.NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(st)
	require.NoError(t, svc.RegisterSteward(id, "test-tenant", "addr", "active"))

	bus := memory.NewBus()
	serverCP := memory.New(memory.ModeServer)
	require.NoError(t, serverCP.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, serverCP.Start(ctx))
	t.Cleanup(func() { _ = serverCP.Stop(context.Background()) })
	registerHeartbeatRegistryBridge(logging.NewNoopLogger(), serverCP, svc)

	clientCP := memory.New(memory.ModeClient)
	require.NoError(t, clientCP.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": id}))
	require.NoError(t, clientCP.Start(ctx))
	t.Cleanup(func() { _ = clientCP.Stop(context.Background()) })

	require.NoError(t, clientCP.SendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
		Version: "v2.0.1", LauncherVersion: "v1.4.0", LauncherSHA256: sum,
		LauncherChangeState: "committed", LauncherChangeVersion: "v1.4.0",
		LauncherDeclaredVersion: "v1.5.0", LauncherPlacementState: "failed",
		LauncherPlacementError: "launcher v1.5.0 is not published for linux/amd64\x07\x81",
	}))

	require.Eventually(t, func() bool {
		rec, err := st.GetSteward(ctx, id)
		return err == nil && rec.LauncherSHA256 == sum
	}, 5*time.Second, 10*time.Millisecond, "the durable record must receive the launcher identity")

	rec, err := st.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "v1.4.0", rec.LauncherVersion)
	assert.Equal(t, "committed", rec.LauncherChangeState)
	assert.Equal(t, "v1.4.0", rec.LauncherChangeVersion)
	assert.Equal(t, "v1.5.0", rec.LauncherDeclaredVersion)
	assert.Equal(t, "failed", rec.LauncherPlacementState)
	assert.Equal(t, "launcher v1.5.0 is not published for linux/amd64", rec.LauncherPlacementError,
		"the controller strips control characters and invalid UTF-8 from the steward-reported reason")
	assert.Equal(t, "v2.0.1", rec.Version)
	info, ok := svc.GetStewardInfo(id)
	require.True(t, ok)
	assert.Equal(t, "v1.4.0", info.LauncherVersion)
	assert.Equal(t, sum, info.LauncherSHA256)
	assert.Equal(t, "committed", info.LauncherChangeState)
	assert.Equal(t, "v1.4.0", info.LauncherChangeVersion)
	assert.Equal(t, "v1.5.0", info.LauncherDeclaredVersion)
	assert.Equal(t, "failed", info.LauncherPlacementState)
	assert.Equal(t, "launcher v1.5.0 is not published for linux/amd64", info.LauncherPlacementError)
	assert.Equal(t, "v2.0.1", info.Version)
}
