// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package storage_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	migratestorage "github.com/cfgis/cfgms/pkg/migrate/storage"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// seedStewardTimes writes one steward that never connected and one registered steward that
// has a heartbeat time, both registered three days ago, and returns them as stored.
func seedStewardTimes(t *testing.T, mgr *interfaces.StorageManager) []*business.StewardRecord {
	t.Helper()
	ctx := context.Background()
	store := mgr.GetStewardStore()
	require.NoError(t, store.Initialize(ctx))

	// Milliseconds: every backend stores them exactly.
	registered := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Millisecond)
	waiting := &business.StewardRecord{
		ID: "steward-waiting", TenantID: "tenant-seed-1", DeviceID: "device-waiting",
		Status: business.StewardStatusRegistered, RegisteredAt: registered, LastSeen: registered,
		HealthReasons: []business.HealthReasonRecord{{
			Component: "control_connection", Code: "connection.no_answer", Message: "m",
			At: registered.Add(time.Minute),
		}},
	}
	connected := &business.StewardRecord{
		ID: "steward-connected", TenantID: "tenant-seed-1", DeviceID: "device-connected",
		Status: business.StewardStatusRegistered, RegisteredAt: registered,
		LastSeen: registered.Add(2 * time.Hour), LastHeartbeatAt: registered.Add(time.Hour),
	}

	var stored []*business.StewardRecord
	for _, rec := range []*business.StewardRecord{waiting, connected} {
		require.NoError(t, store.ImportSteward(ctx, rec))
		got, err := store.GetSteward(ctx, rec.ID)
		require.NoError(t, err)
		stored = append(stored, got)
	}
	require.True(t, stored[0].NeverConnected())
	require.False(t, stored[1].NeverConnected())
	return stored
}

// assertStewardTimes checks that mgr holds each steward with the status and times of want.
func assertStewardTimes(t *testing.T, mgr *interfaces.StorageManager, want []*business.StewardRecord) {
	t.Helper()
	for _, w := range want {
		got, err := mgr.GetStewardStore().GetSteward(context.Background(), w.ID)
		require.NoError(t, err, w.ID)
		assert.Equal(t, w.Status, got.Status, "%s status", w.ID)
		assert.True(t, w.RegisteredAt.Equal(got.RegisteredAt), "%s registered_at: want %s, got %s", w.ID, w.RegisteredAt, got.RegisteredAt)
		assert.True(t, w.LastSeen.Equal(got.LastSeen), "%s last_seen: want %s, got %s", w.ID, w.LastSeen, got.LastSeen)
		assert.True(t, w.LastHeartbeatAt.Equal(got.LastHeartbeatAt), "%s last_heartbeat_at: want %s, got %s", w.ID, w.LastHeartbeatAt, got.LastHeartbeatAt)
		assert.Equal(t, w.NeverConnected(), got.NeverConnected(), "%s never connected", w.ID)
		assert.Equal(t, len(w.ShownHealthReasons()), len(got.ShownHealthReasons()), "%s reasons", w.ID)
	}
}

// TestStorageMigrate_StewardKeepsTimes runs a migration between two OSS backends, twice, and
// then once more after both stewards changed in the source.
func TestStorageMigrate_StewardKeepsTimes(t *testing.T) {
	ctx := context.Background()
	src := newOSSManager(t)
	seedOSSManager(t, src)
	want := seedStewardTimes(t, src)
	dst := newOSSManager(t)

	m := migratestorage.NewStorageMigrator(src, dst)
	for range 2 {
		_, err := m.Run(ctx)
		require.NoError(t, err)
		assertStewardTimes(t, dst, want)
	}

	store := src.GetStewardStore()
	require.NoError(t, store.UpdateHeartbeat(ctx, want[0].ID, ""))
	require.NoError(t, store.UpdateStewardStatus(ctx, want[1].ID, business.StewardStatusLost))
	for i, w := range want {
		changed, err := store.GetSteward(ctx, w.ID)
		require.NoError(t, err)
		want[i] = changed
	}
	_, err := m.Run(ctx)
	require.NoError(t, err)
	assertStewardTimes(t, dst, want)
}

// TestStorageMigrate_ReenrolledDevice migrates a device that was deregistered and enrolled
// again: into an empty destination, and into one that still holds the first steward as live.
// The destination ends with both stewards, whichever ID the source lists first.
func TestStorageMigrate_ReenrolledDevice(t *testing.T) {
	for _, newID := range []string{"steward-a-new", "steward-z-new"} {
		t.Run(newID, func(t *testing.T) {
			ctx := context.Background()
			src, earlier, empty := newOSSManager(t), newOSSManager(t), newOSSManager(t)
			store := src.GetStewardStore()
			registered := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Millisecond)
			rec := func(id string, at time.Time) *business.StewardRecord {
				return &business.StewardRecord{
					ID: id, TenantID: "tenant-seed-1", DeviceID: "device-reenrolled",
					Status: business.StewardStatusRegistered, RegisteredAt: at, LastSeen: at,
				}
			}
			require.NoError(t, store.ImportSteward(ctx, rec("steward-m-old", registered)))
			_, err := migratestorage.NewStorageMigrator(src, earlier).Run(ctx)
			require.NoError(t, err)

			require.NoError(t, store.DeregisterSteward(ctx, "steward-m-old"))
			require.NoError(t, store.ImportSteward(ctx, rec(newID, registered.Add(time.Hour))))
			want, err := store.ListStewards(ctx)
			require.NoError(t, err)
			require.Len(t, want, 2)

			for _, dst := range []*interfaces.StorageManager{empty, earlier} {
				_, err := migratestorage.NewStorageMigrator(src, dst).Run(ctx)
				require.NoError(t, err)
				assertStewardTimes(t, dst, want)
			}
		})
	}
}
