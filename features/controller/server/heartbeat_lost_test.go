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

	"github.com/cfgis/cfgms/features/controller/heartbeat"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/ha"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// addStewardSilentFor registers an active steward whose record holds a heartbeat that is
// silence old.
func addStewardSilentFor(t *testing.T, st business.StewardStore, id string, silence time.Duration) {
	t.Helper()
	require.NoError(t, st.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: id, TenantID: "test-tenant", Status: business.StewardStatusActive,
		LastHeartbeatAt: time.Now().Add(-silence),
	}))
}

func recordedStatus(t *testing.T, st business.StewardStore, id string) business.StewardStatus {
	t.Helper()
	rec, err := st.GetSteward(context.Background(), id)
	require.NoError(t, err)
	return rec.Status
}

// The node a steward left reports it silent about a minute later. The record, which holds
// the heartbeats a peer node received, decides whether that means lost.
func TestStaleCallback_RecordDecidesLost(t *testing.T) {
	st := newFlatFileStewardStore(t)
	callback := makeHeartbeatStatusChangeCallback(st, logging.NewNoopLogger())
	addStewardSilentFor(t, st, "moved-to-a-peer", 20*time.Second)
	addStewardSilentFor(t, st, "silent", heartbeat.DefaultStewardOfflineTimeout+time.Second)

	callback("moved-to-a-peer", false, heartbeat.StewardStatus{})
	callback("silent", false, heartbeat.StewardStatus{})

	assert.Equal(t, business.StewardStatusActive, recordedStatus(t, st, "moved-to-a-peer"))
	assert.Equal(t, business.StewardStatusLost, recordedStatus(t, st, "silent"))
}

// A read that fails writes nothing. The callback fires once per silence, so the sweep
// marks the record later.
func TestStaleCallback_ReadFailureIsLeftToTheSweep(t *testing.T) {
	st := newFlatFileStewardStore(t)
	addStewardSilentFor(t, st, "silent", time.Hour)
	failing := &controlCharStewardStore{StewardStore: st, getErr: errors.New("read failed")}

	makeHeartbeatStatusChangeCallback(failing, logging.NewNoopLogger())("silent", false, heartbeat.StewardStatus{})
	require.Equal(t, business.StewardStatusActive, recordedStatus(t, st, "silent"))

	marked, err := heartbeat.NewLostSweep(heartbeat.LostSweepConfig{
		Store: st, Logger: logging.NewNoopLogger(), StartedAt: time.Now().Add(-time.Hour),
	}).Sweep(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, marked)
	assert.Equal(t, business.StewardStatusLost, recordedStatus(t, st, "silent"))
}

// The server runs the sweep with its heartbeat service: Start starts it, and stopping the
// heartbeat services ends it.
func TestServer_RunsTheLostSweep(t *testing.T) {
	srv, rec := serverstartCharNewServer(t)
	require.NoError(t, srv.Start())
	require.Eventually(t, func() bool { return rec.containsAny("Lost sweep started") }, 10*time.Second, 5*time.Millisecond)
	require.False(t, rec.containsAny("Lost sweep stopped"))

	srv.stopCommandAndHeartbeatServices()
	assert.True(t, rec.containsAny("Lost sweep stopped"))
}

// The sweep judges the server's own store and is gated on lease-backed authority.
func TestServer_LostSweepConfig(t *testing.T) {
	storageManager := pkgtesting.SetupTestStorage(t)
	single := (&Server{storageManager: storageManager}).lostSweepConfig()
	assert.Same(t, storageManager.GetStewardStore(), single.Store)
	assert.Nil(t, single.HasLeadership, "a single node without an HA manager always sweeps")

	cfg := ha.DefaultConfig()
	cfg.Mode = ha.ClusterMode
	cfg.Node.ID = "lost-sweep-node-0001"
	manager, err := ha.NewManager(cfg, logging.NewNoopLogger(), nil)
	require.NoError(t, err)
	cluster := (&Server{storageManager: storageManager, haManager: manager}).lostSweepConfig()
	require.NotNil(t, cluster.HasLeadership)
	assert.False(t, cluster.HasLeadership(), "a cluster node that holds no lease does not sweep")
}

// A steward that reconnects in a running process sends its first heartbeat up to 30
// seconds later. The connect itself restarts the silence clock of its record, whether or
// not this node has an entry for it, so the sweep does not mark a connected steward lost.
func TestConnect_KeepsAStewardFromTheLostSweep(t *testing.T) {
	for name, c := range map[string]struct {
		status business.StewardStatus
		known  bool
	}{
		"lost, entry on this node":      {business.StewardStatusLost, true},
		"active, entry on this node":    {business.StewardStatusActive, true},
		"lost, no entry on this node":   {business.StewardStatusLost, false},
		"active, no entry on this node": {business.StewardStatusActive, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			st := newFlatFileStewardStore(t)
			require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
				ID: "back", TenantID: "test-tenant", Status: c.status, LastHeartbeatAt: time.Now().Add(-10 * time.Minute),
			}))
			addStewardSilentFor(t, st, "gone", 10*time.Minute)
			svc := service.NewControllerService(logging.NewNoopLogger())
			if c.known {
				require.NoError(t, svc.RegisterSteward("back", "test-tenant", "addr", "active"))
			}
			svc.SetStewardStore(st)

			svc.EnsureSteward("back", "test-tenant", "active")

			_, err := heartbeat.NewLostSweep(heartbeat.LostSweepConfig{
				Store: st, Logger: logging.NewNoopLogger(), StartedAt: time.Now().Add(-time.Hour),
			}).Sweep(ctx)
			require.NoError(t, err)
			assert.Equal(t, business.StewardStatusActive, recordedStatus(t, st, "back"))
			assert.Equal(t, business.StewardStatusLost, recordedStatus(t, st, "gone"))
		})
	}
}

// The tamper restore check reads the last heartbeat, so a connect does not change it.
func TestConnect_TamperedKeepsItsLastHeartbeat(t *testing.T) {
	for _, known := range []bool{true, false} {
		ctx := context.Background()
		st := newFlatFileStewardStore(t)
		last := time.Now().Add(-10 * time.Minute).UTC()
		require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
			ID: "tampered", TenantID: "test-tenant", Status: business.StewardStatusTampered, LastHeartbeatAt: last,
		}))
		svc := service.NewControllerService(logging.NewNoopLogger())
		if known {
			require.NoError(t, svc.RegisterSteward("tampered", "test-tenant", "addr", "active"))
		}
		svc.SetStewardStore(st)

		svc.EnsureSteward("tampered", "test-tenant", "active")

		rec, err := st.GetSteward(ctx, "tampered")
		require.NoError(t, err)
		assert.Equal(t, business.StewardStatusTampered, rec.Status, "known: %v", known)
		assert.True(t, rec.LastHeartbeatAt.Equal(last), "known: %v, last heartbeat %v, want %v", known, rec.LastHeartbeatAt, last)
	}
}
