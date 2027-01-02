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

// These tests need the live PostgreSQL instance used by the other store tests
// (newTestStewardStore skips them in short mode or when it is unreachable).
//
//duplication:justified pkg/storage/interfaces/business/providers_test.go -- the postgres-integration job runs this package and not the contract tests, so the PostgreSQL SQL needs its own cases here

func sampleConnectionFailure(code string, at time.Time) business.HealthReasonRecord {
	return business.HealthReasonRecord{Component: "control_connection", Code: code, Message: "message of " + code, At: at}
}

func TestDatabaseStewardStore_RecordConnectionFailure(t *testing.T) {
	ctx := context.Background()
	first := sampleConnectionFailure("connection.no_answer", time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))
	second := sampleConnectionFailure("connection.refused", first.At.Add(time.Minute))

	t.Run("never connected", func(t *testing.T) {
		store := newTestStewardStore(t)
		rec := makeSampleSteward("sw-cf-never", "tenant-cf")
		rec.LastHeartbeatAt = time.Now().UTC() // RegisterSteward must not store it
		require.NoError(t, store.RegisterSteward(ctx, rec))
		// Another steward of the tenant, which no report may touch.
		require.NoError(t, store.RegisterSteward(ctx, makeSampleSteward("sw-cf-other", "tenant-cf")))
		require.NoError(t, store.SetHealthReasons(ctx, rec.ID, []business.HealthReasonRecord{{Component: "disk", Code: "disk.low"}}))
		before, err := store.GetSteward(ctx, rec.ID)
		require.NoError(t, err)
		require.True(t, before.NeverConnected())
		otherBefore, err := store.GetSteward(ctx, "sw-cf-other")
		require.NoError(t, err)

		for _, reason := range []business.HealthReasonRecord{first, second} {
			applied, err := store.RecordConnectionFailure(ctx, rec.ID, reason)
			require.NoError(t, err)
			assert.True(t, applied, reason.Code)
			got, err := store.GetSteward(ctx, rec.ID)
			require.NoError(t, err)
			assert.Equal(t, []business.HealthReasonRecord{reason}, got.HealthReasons, "the report replaces the set")
			assert.True(t, got.NeverConnected())
			assert.True(t, before.RegisteredAt.Equal(got.RegisteredAt), "registered_at: %s", got.RegisteredAt)
			assert.True(t, before.LastSeen.Equal(got.LastSeen), "last_seen: %s", got.LastSeen)
		}

		other, err := store.GetSteward(ctx, "sw-cf-other")
		require.NoError(t, err)
		assert.Equal(t, otherBefore, other)
	})

	refused := map[string]func(t *testing.T, store *DatabaseStewardStore, id string){
		"heartbeat": func(t *testing.T, store *DatabaseStewardStore, id string) {
			require.NoError(t, store.UpdateHeartbeat(ctx, id, ""))
			got, err := store.GetSteward(ctx, id)
			require.NoError(t, err)
			require.Equal(t, business.StewardStatusRegistered, got.Status, "the heartbeat time alone must refuse the report")
		},
	}
	for _, status := range []business.StewardStatus{
		business.StewardStatusActive, business.StewardStatusLost, business.StewardStatusTampered,
		business.StewardStatusDeregistered, business.StewardStatusRevoked,
		business.StewardStatusArchived, business.StewardStatusDormant,
	} {
		refused["status "+string(status)] = func(t *testing.T, store *DatabaseStewardStore, id string) {
			require.NoError(t, store.UpdateStewardStatus(ctx, id, status))
		}
	}
	for name, change := range refused {
		t.Run("refused after "+name, func(t *testing.T) {
			store := newTestStewardStore(t)
			rec := makeSampleSteward("sw-cf-refused", "tenant-cf")
			require.NoError(t, store.RegisterSteward(ctx, rec))
			applied, err := store.RecordConnectionFailure(ctx, rec.ID, first)
			require.NoError(t, err)
			require.True(t, applied)
			change(t, store, rec.ID)
			was, err := store.GetSteward(ctx, rec.ID)
			require.NoError(t, err)

			applied, err = store.RecordConnectionFailure(ctx, rec.ID, second)
			require.NoError(t, err)
			assert.False(t, applied)
			now, err := store.GetSteward(ctx, rec.ID)
			require.NoError(t, err)
			assert.Equal(t, was, now, "a refused report changes nothing")
		})
	}

	t.Run("unknown steward", func(t *testing.T) {
		applied, err := newTestStewardStore(t).RecordConnectionFailure(ctx, "sw-cf-unknown", first)
		assert.ErrorIs(t, err, business.ErrStewardNotFound)
		assert.False(t, applied)
	})
}

// TestDatabaseStewardStore_ImportDeviceIDPair checks that the partial unique index takes a
// deregistered and a live steward with one tenant and device ID in both orders, and no
// second live one.
func TestDatabaseStewardStore_ImportDeviceIDPair(t *testing.T) {
	ctx := context.Background()
	record := func(id string, status business.StewardStatus) *business.StewardRecord {
		rec := makeSampleSteward(id, "tenant-pair")
		rec.DeviceID = "device-pair"
		rec.Status = status
		return rec
	}
	// The deregistered ID sorts first, so the device lookup cannot pass on the ID order alone.
	released := record("sw-pair-a-released", business.StewardStatusDeregistered)
	live := record("sw-pair-b-live", business.StewardStatusActive)
	for name, order := range map[string][]*business.StewardRecord{
		"deregistered first": {released, live},
		"live first":         {live, released},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestStewardStore(t)
			for _, rec := range order {
				require.NoError(t, store.ImportSteward(ctx, rec), rec.ID)
			}
			for _, rec := range order {
				stored, err := store.GetSteward(ctx, rec.ID)
				require.NoError(t, err)
				assert.Equal(t, rec.Status, stored.Status)
				assert.Equal(t, rec.DeviceID, stored.DeviceID)
			}
			got, err := store.GetStewardByDeviceIDForTenant(ctx, "device-pair", "tenant-pair")
			require.NoError(t, err)
			assert.Equal(t, live.ID, got.ID, "the device lookup returns the live steward")
			assert.ErrorIs(t, store.ImportSteward(ctx, record("sw-pair-second", business.StewardStatusRegistered)),
				business.ErrStewardDeviceIDConflict)
		})
	}
}
