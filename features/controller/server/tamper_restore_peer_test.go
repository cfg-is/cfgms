// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/heartbeat"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// tamperNode is one controller node: its control plane, and its heartbeat service
// with the tamper relay the server wires.
type tamperNode struct {
	bus      *memory.Bus
	lockdown *fleet.Lockdown
}

func newTamperNode(t *testing.T, store business.StewardStore) *tamperNode {
	t.Helper()
	ctx := context.Background()
	logger := logging.NewNoopLogger()
	n := &tamperNode{bus: memory.NewBus(), lockdown: fleet.NewLockdown(store, logger)}
	cp := memory.New(memory.ModeServer)
	require.NoError(t, cp.Initialize(ctx, map[string]interface{}{"bus": n.bus}))
	require.NoError(t, cp.Start(ctx))
	t.Cleanup(func() { _ = cp.Stop(context.Background()) })
	n.lockdown.SetSender(cp)

	relay := &tamperAlarmRelay{lockdown: n.lockdown, logger: logger}
	apiServer := &api.Server{}
	apiServer.SetStewardStore(store)
	relay.Set(apiServer)
	svc, err := heartbeat.New(&heartbeat.Config{
		ControlPlane:        cp,
		OnHeartbeatReceived: newHeartbeatReceivedHook(nil, nil, nil, "node", relay.Handle, logger),
		Logger:              logger,
	})
	require.NoError(t, err)
	require.NoError(t, svc.Start(ctx))
	t.Cleanup(func() { _ = svc.Stop(context.Background()) })
	return n
}

// The operator restores a steward on node B while its control stream is on node A.
// B cannot reach it. A tells it, on the stream it already has, at its next heartbeat.
func TestTamperRestore_OnAnotherNodeReachesTheConnectedSteward(t *testing.T) {
	ctx := context.Background()
	const stewardID = "steward-restored-by-peer"
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, store.RegisterSteward(ctx, &business.StewardRecord{
		ID: stewardID, TenantID: "tenant-a", Hostname: stewardID, Platform: "linux",
		Status: business.StewardStatusTampered, RegisteredAt: time.Now(), LastSeen: time.Now(),
	}))
	a, b := newTamperNode(t, store), newTamperNode(t, store)

	told := make(chan bool, 16)
	steward := memory.New(memory.ModeClient)
	steward.SetInboundHooks(controlplaneInterfaces.InboundHooks{OnTamperState: func(locked bool) { told <- locked }})
	require.NoError(t, steward.Initialize(ctx, map[string]interface{}{"bus": a.bus, "steward_id": stewardID}))
	require.NoError(t, steward.Start(ctx))
	t.Cleanup(func() { _ = steward.Stop(context.Background()) })
	beat := func() {
		t.Helper()
		require.NoError(t, steward.SendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: stewardID, Status: controlplaneTypes.StatusDegraded, Timestamp: time.Now(),
			Reasons: []controlplaneTypes.HealthReason{{Component: "tamper", Code: controlplaneTypes.ReasonCodeTamperLocked}},
		}))
	}

	beat()
	assert.Never(t, func() bool { return len(told) > 0 }, 300*time.Millisecond, 10*time.Millisecond, "a locked steward is told nothing new")

	ok, err := store.TransitionStewardStatus(ctx, stewardID, business.StewardStatusActive, business.StewardStatusTampered)
	require.NoError(t, err)
	require.True(t, ok)
	require.Error(t, b.lockdown.NotifyTransition(ctx, stewardID), "node B does not hold the stream")

	beat()
	select {
	case locked := <-told:
		assert.False(t, locked)
	case <-time.After(10 * time.Second):
		t.Fatal("node A did not tell the steward that it is restored")
	}
	beat()
	assert.Never(t, func() bool { return len(told) > 0 }, 300*time.Millisecond, 10*time.Millisecond, "told once, not at every heartbeat")
}
