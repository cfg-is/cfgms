// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestDatabaseStewardStore_ImportKeepsTimes needs the live PostgreSQL instance
// (newTestStewardStore skips it in short mode or when it is unreachable).
func TestDatabaseStewardStore_ImportKeepsTimes(t *testing.T) {
	store := newTestStewardStore(t)
	ctx := context.Background()
	registered := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Millisecond)

	rec := makeSampleSteward("sw-import", "tenant-import")
	rec.Status = business.StewardStatusRegistered
	rec.RegisteredAt = registered
	rec.LastSeen = registered.Add(2 * time.Hour)
	require.NoError(t, store.ImportSteward(ctx, rec))
	got, err := store.GetSteward(ctx, rec.ID)
	require.NoError(t, err)
	assert.True(t, rec.RegisteredAt.Equal(got.RegisteredAt), "registered_at: %s", got.RegisteredAt)
	assert.True(t, rec.LastSeen.Equal(got.LastSeen), "last_seen: %s", got.LastSeen)
	assert.True(t, got.NeverConnected())

	// The same steward again, now with a heartbeat time.
	rec.LastHeartbeatAt = registered.Add(time.Hour)
	require.NoError(t, store.ImportSteward(ctx, rec))
	got, err = store.GetSteward(ctx, rec.ID)
	require.NoError(t, err)
	assert.True(t, rec.RegisteredAt.Equal(got.RegisteredAt), "registered_at: %s", got.RegisteredAt)
	assert.True(t, rec.LastSeen.Equal(got.LastSeen), "last_seen: %s", got.LastSeen)
	assert.True(t, rec.LastHeartbeatAt.Equal(got.LastHeartbeatAt), "last_heartbeat_at: %s", got.LastHeartbeatAt)
	assert.False(t, got.NeverConnected())

	// A record without a heartbeat time leaves the stored one.
	heartbeat := rec.LastHeartbeatAt
	rec.LastHeartbeatAt = time.Time{}
	require.NoError(t, store.ImportSteward(ctx, rec))
	got, err = store.GetSteward(ctx, rec.ID)
	require.NoError(t, err)
	assert.True(t, heartbeat.Equal(got.LastHeartbeatAt), "last_heartbeat_at: %s", got.LastHeartbeatAt)
}
