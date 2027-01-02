// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// The purge is tested on the SQLite store: it runs everywhere, and a trigger makes the
// database itself refuse to remove the records of one steward.
package logstore_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/logstore"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

type purgeFixture struct {
	store *logstore.Store
	db    *sql.DB
}

// newPurgeFixture returns a store with a purge due, and 10 expired records of each of
// the stewards, every one received at its own time.
func newPurgeFixture(t *testing.T, stewardIDs ...string) purgeFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cfgms.db")
	open := func(maxAge time.Duration) *sqlite.SQLiteLogStore {
		limits := timeseries.DefaultLogLimits()
		limits.MaxAge = maxAge
		store, err := (&sqlite.SQLiteProvider{}).CreateLogStore(map[string]interface{}{
			"path": path, timeseries.LogLimitsConfigKey: limits})
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		return store.(*sqlite.SQLiteLogStore)
	}
	seeder := open(24 * time.Hour)
	for _, id := range stewardIDs {
		var entries []timeseries.LogEntry
		for i := range 10 {
			entries = append(entries, entry(time.Now().Add(-2*time.Hour+time.Duration(i)*time.Second)))
		}
		require.NoError(t, seeder.Append(context.Background(), timeseries.LogBatch{StewardID: id, Entries: entries}))
	}
	db, err := sql.Open("sqlite", filepath.Join(filepath.Dir(path), "cfgms-logs.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return purgeFixture{store: open(time.Hour).Store, db: db}
}

func entry(received time.Time) timeseries.LogEntry {
	return timeseries.LogEntry{TenantID: "t", Source: timeseries.LogSourceSteward, Kind: timeseries.LogKindEntry,
		Time: received, Received: received, Message: "m"}
}

func (f purgeFixture) held(t *testing.T, stewardID string) int {
	t.Helper()
	var n int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM cfgms_steward_logs WHERE steward_id = ?`, stewardID).Scan(&n))
	return n
}

func TestPurge_GoesOnAfterAStewardThatFails(t *testing.T) {
	f := newPurgeFixture(t, "a-broken", "b-silent", "c-silent")
	_, err := f.db.Exec(`CREATE TRIGGER refuse BEFORE DELETE ON cfgms_steward_logs WHEN OLD.steward_id = 'a-broken'
		BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	require.NoError(t, err)
	ctx := context.Background()

	require.NoError(t, f.store.Append(ctx, timeseries.LogBatch{StewardID: "active", Entries: []timeseries.LogEntry{entry(time.Now())}}),
		"the batch is stored whatever the purge does")
	assert.Equal(t, 1, f.held(t, "active"))
	assert.Equal(t, 10, f.held(t, "a-broken"))
	assert.Zero(t, f.held(t, "b-silent"))
	assert.Zero(t, f.held(t, "c-silent"))

	_, err = f.db.Exec(`DROP TRIGGER refuse`)
	require.NoError(t, err)
	f.store.Elapse(30 * time.Second)
	f.store.MaybePurge(ctx)
	assert.Equal(t, 10, f.held(t, "a-broken"), "the next purge waits a minute")
	f.store.Elapse(31 * time.Second)
	f.store.MaybePurge(ctx)
	assert.Zero(t, f.held(t, "a-broken"))
}

func TestPurge_ContinuesABacklogAfterAMinute(t *testing.T) {
	for name, bound := range map[string]func(s *logstore.Store){
		"records":  func(s *logstore.Store) { s.SetPurgeBounds(3, 8, 100) },
		"stewards": func(s *logstore.Store) { s.SetPurgeBounds(100, 1000, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPurgeFixture(t, "a", "b")
			bound(f.store)
			total := func() int { return f.held(t, "a") + f.held(t, "b") }
			purges := 0
			for ; total() > 0; purges++ {
				require.Less(t, purges, 10, "each purge must remove something")
				before := total()
				f.store.MaybePurge(context.Background())
				require.Less(t, total(), before)
				f.store.Elapse(time.Minute)
			}
			assert.Greater(t, purges, 1, "one purge must stop at its bound")
		})
	}
}

// Removing the records of a steward in several transactions leaves none behind, and
// its counters are those of an empty log.
func TestPurge_RemovesMoreThanOneChunk(t *testing.T) {
	f := newPurgeFixture(t, "a", "b")
	f.store.SetPurgeBounds(3, 1000, 100)
	ctx := context.Background()

	f.store.MaybePurge(ctx)

	for _, id := range []string{"a", "b"} {
		assert.Zero(t, f.held(t, id))
		status, err := f.store.Status(ctx, id)
		require.NoError(t, err)
		steward := status[timeseries.LogSourceSteward]
		assert.Zero(t, steward.Entries)
		assert.Zero(t, steward.Bytes)
		assert.False(t, steward.RemovedThrough.IsZero())
	}
}

func TestPurge_WaitsAnHourWhenNothingIsLeft(t *testing.T) {
	f := newPurgeFixture(t, "a")
	ctx := context.Background()
	f.store.MaybePurge(ctx)
	require.Zero(t, f.held(t, "a"))

	_, err := f.db.Exec(`INSERT INTO cfgms_steward_logs (steward_id, tenant_id, source, kind, seq, time_us, received_us,
		level, component, message, correlation_id, fields, size) VALUES ('a', 't', 'steward', 'entry', 0, 1, 1, '', '', '', '', '', 1)`)
	require.NoError(t, err)
	_, err = f.db.Exec(`UPDATE cfgms_steward_log_state SET entries = 1, bytes = 1 WHERE steward_id = 'a'`)
	require.NoError(t, err)
	f.store.Elapse(59 * time.Minute)
	f.store.MaybePurge(ctx)
	assert.Equal(t, 1, f.held(t, "a"))
	f.store.Elapse(2 * time.Minute)
	f.store.MaybePurge(ctx)
	assert.Zero(t, f.held(t, "a"))
}

// The batch is durable when the purge starts, so a caller that goes away then must not
// stop it.
func TestPurge_OutlivesTheCaller(t *testing.T) {
	f := newPurgeFixture(t, "a")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.store.MaybePurge(ctx)
	assert.Zero(t, f.held(t, "a"))
}
