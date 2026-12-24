// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

func createLogStore(t *testing.T, path string, limits timeseries.LogLimits) timeseries.LogStore {
	t.Helper()
	store, err := (&SQLiteProvider{}).CreateLogStore(map[string]interface{}{"path": path, timeseries.LogLimitsConfigKey: limits})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestSQLiteLogStore_Contract(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms.db")
	open := func(t *testing.T, limits timeseries.LogLimits) timeseries.LogStore {
		return createLogStore(t, path, limits)
	}
	timeseries.LogStoreContract(t, open)
	timeseries.LogStoreDurabilityContract(t, open)
}

func TestSQLiteLogStore_ContractInMemory(t *testing.T) {
	timeseries.LogStoreContract(t, func(t *testing.T, limits timeseries.LogLimits) timeseries.LogStore {
		return createLogStore(t, ":memory:", limits)
	})
}

func TestSQLiteLogStore_RefusesBadLimits(t *testing.T) {
	store, err := (&SQLiteProvider{}).CreateLogStore(map[string]interface{}{
		"path": ":memory:", timeseries.LogLimitsConfigKey: timeseries.LogLimits{}})
	require.Error(t, err)
	assert.Nil(t, store)
}

func TestSQLiteLogStore_OpenFailure(t *testing.T) {
	store, err := (&SQLiteProvider{}).CreateLogStore(map[string]interface{}{"path": filepath.Join(t.TempDir(), "missing", "cfgms.db")})
	require.Error(t, err)
	assert.Nil(t, store)
}

func TestLogDatabasePath(t *testing.T) {
	for path, want := range map[string]string{
		"/data/cfgms.db":                 "/data/cfgms-logs.db",
		"cfgms.db":                       "cfgms-logs.db",
		"/data.db/store":                 "/data.db/store-logs.db",
		"/data/cfgms.db?_txlock=x&k=a.b": "/data/cfgms-logs.db?_txlock=x&k=a.b",
		"/data/cfgms.db?mode=memory":     "/data/cfgms-logs.db?mode=memory",
		"/data/a#b.db":                   "/data/a-logs.db#b.db",
		"file:/data/cfgms.db?cache=x#f":  "file:/data/cfgms-logs.db?cache=x#f",
		"file:cfgms.db":                  "file:cfgms-logs.db",
		":memory:":                       ":memory:",
		"file::memory:?cache=shared":     ":memory:",
		"file:x.db?mode=memory":          ":memory:",
	} {
		assert.Equal(t, want, logDatabasePath(path), path)
	}
}

// TestSQLiteLogStore_OwnFile proves that the logs are in a file of their own, that the
// file is only the owner's, and that a writer of the business database does not hold
// up the logs.
func TestSQLiteLogStore_OwnFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms.db")
	business, err := openAndInit(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = business.Close() })
	store := createLogStore(t, path, timeseries.DefaultLogLimits())

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := business.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)
	require.NoError(t, store.Append(ctx, timeseries.LogBatch{StewardID: "s-1", Entries: []timeseries.LogEntry{logEntry(1)}}))
	_, err = conn.ExecContext(ctx, "ROLLBACK")
	require.NoError(t, err)

	exists, err := tableExists(ctx, business, "cfgms_steward_logs")
	require.NoError(t, err)
	assert.False(t, exists, "the business database holds no logs")
	for _, name := range []string{"cfgms-logs.db", "cfgms-logs.db-wal", "cfgms-logs.db-shm"} {
		info, err := os.Stat(filepath.Join(filepath.Dir(path), name))
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular())
		if runtime.GOOS != "windows" { // which has no such modes
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), name)
		}
	}
}

// TestSQLiteLogStore_FieldsAreStoredAsWritten proves that the characters of markup do
// not take six bytes each: the byte limit counts them as one.
func TestSQLiteLogStore_FieldsAreStoredAsWritten(t *testing.T) {
	store := createLogStore(t, ":memory:", timeseries.DefaultLogLimits())
	e := logEntry(1)
	e.Fields = map[string]string{"<k>": strings.Repeat("<&>", 100)}
	require.NoError(t, store.Append(context.Background(), timeseries.LogBatch{StewardID: "s", Entries: []timeseries.LogEntry{e}}))
	var fields string
	require.NoError(t, store.(*SQLiteLogStore).db.QueryRow(`SELECT fields FROM cfgms_steward_logs`).Scan(&fields))
	assert.Equal(t, `{"<k>":"`+e.Fields["<k>"]+`"}`, fields)
}

func logEntry(seq uint64) timeseries.LogEntry {
	now := time.Now()
	return timeseries.LogEntry{
		TenantID: "tenant-a", Source: timeseries.LogSourceSteward, Kind: timeseries.LogKindEntry, Epoch: "e", Seq: seq,
		Time: now.Add(time.Duration(seq) * time.Millisecond), Received: now, // #nosec G115 -- small test numbers
		Level: "info", Component: "dna", Message: "collected the attributes of the host",
	}
}

func logEntries(n int, change func(e *timeseries.LogEntry)) []timeseries.LogEntry {
	entries := make([]timeseries.LogEntry, n)
	for i := range entries {
		entries[i] = logEntry(uint64(i)) // #nosec G115 -- small test numbers
		if change != nil {
			change(&entries[i])
		}
	}
	return entries
}

func heldLogs(t *testing.T, db *sql.DB, stewardID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM cfgms_steward_logs WHERE steward_id = ?`, stewardID).Scan(&n))
	return n
}

// TestSQLiteLogStore_PurgesSilentStewards proves that the first Append of a process
// removes the expired records of stewards that no longer send, in more than one
// transaction when there are many, and that the next Append does not do it again.
func TestSQLiteLogStore_PurgesSilentStewards(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms.db")
	ctx := context.Background()
	limits := timeseries.DefaultLogLimits()
	seeder := createLogStore(t, path, limits)
	expired := func(e *timeseries.LogEntry) { e.Received = time.Now().Add(-2 * time.Hour) }
	require.NoError(t, seeder.Append(ctx, timeseries.LogBatch{StewardID: "silent", Entries: logEntries(100, expired)}))
	received := time.Now().Add(-10 * time.Hour)
	require.NoError(t, seeder.Append(ctx, timeseries.LogBatch{StewardID: "silent-large", Entries: logEntries(25_000,
		func(e *timeseries.LogEntry) { received = received.Add(time.Millisecond); e.Received = received })}))
	require.NoError(t, seeder.Append(ctx, timeseries.LogBatch{StewardID: "silent-fresh", Entries: logEntries(10, nil)}))

	limits.MaxAge = time.Hour
	store := createLogStore(t, path, limits)
	db := store.(*SQLiteLogStore).db
	require.NoError(t, store.Append(ctx, timeseries.LogBatch{StewardID: "active", Entries: logEntries(1, nil)}))
	assert.Zero(t, heldLogs(t, db, "silent"))
	assert.Zero(t, heldLogs(t, db, "silent-large"))
	assert.Equal(t, 10, heldLogs(t, db, "silent-fresh"))
	status, err := store.Status(ctx, "silent-large")
	require.NoError(t, err)
	steward := status[timeseries.LogSourceSteward]
	assert.Zero(t, steward.Entries)
	assert.Zero(t, steward.Bytes)
	assert.False(t, steward.RemovedThrough.IsZero())

	require.NoError(t, seeder.Append(ctx, timeseries.LogBatch{StewardID: "silent-later", Entries: logEntries(5, expired)}))
	require.NoError(t, store.Append(ctx, timeseries.LogBatch{StewardID: "active", Entries: logEntries(1, nil)}))
	assert.Equal(t, 5, heldLogs(t, db, "silent-later"), "a purge runs at most once an hour")
	entries, err := store.Query(ctx, timeseries.LogQuery{StewardID: "silent-later", Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// queryPlan returns how SQLite runs the statement.
func queryPlan(t *testing.T, db *sql.DB, statement string, args []any) string {
	t.Helper()
	rows, err := db.Query("EXPLAIN QUERY PLAN "+statement, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))
		plan = append(plan, detail)
	}
	require.NoError(t, rows.Err())
	return strings.Join(plan, "\n")
}

// TestSQLiteLogStore_QueryPlan proves that a query reads the index of the steward's
// source in order and never a whole table, whatever the filters.
func TestSQLiteLogStore_QueryPlan(t *testing.T) {
	store := createLogStore(t, filepath.Join(t.TempDir(), "cfgms.db"), timeseries.DefaultLogLimits()).(*SQLiteLogStore)
	for name, q := range map[string]timeseries.LogQuery{
		"steward only": {},
		"every filter": {TenantIDs: []string{"t"}, Kinds: []timeseries.LogKind{timeseries.LogKindEntry}, Levels: []string{"info"},
			Components: []string{"dna"}, Since: time.Now(), Until: time.Now()},
		"one source": {Sources: []timeseries.LogSource{timeseries.LogSourceEvent}},
	} {
		t.Run(name, func(t *testing.T) {
			q.StewardID, q.Limit = "none", 100
			statement, args := store.QuerySQL(q)
			plan := queryPlan(t, store.db, statement, args)
			t.Log(plan)
			parts := strings.Count(statement, "FROM cfgms_steward_logs")
			assert.Equal(t, parts, strings.Count(plan, "SEARCH cfgms_steward_logs USING INDEX idx_steward_logs_time (steward_id=? AND source=?"))
			assert.NotContains(t, plan, "SCAN cfgms_steward_logs")
		})
	}
}

// TestSQLiteLogStore_Measure logs how long reads take in a store that is full of the
// logs of others. CFGMS_LOG_STORE_MEASURE sets how many entries the others have
// (200000 for the recorded measurement); by default the number is small and the test
// only proves that the reads work.
func TestSQLiteLogStore_Measure(t *testing.T) {
	others := 2000
	if value := os.Getenv("CFGMS_LOG_STORE_MEASURE"); value != "" {
		n, err := strconv.Atoi(value)
		require.NoError(t, err)
		others = n
	}
	own := others / 4
	ctx := context.Background()
	store := createLogStore(t, filepath.Join(t.TempDir(), "cfgms.db"), timeseries.DefaultLogLimits())
	seed := func(stewardID string, n int) {
		for from := 0; from < n; from += 1000 {
			start := time.Now()
			require.NoError(t, store.Append(ctx, timeseries.LogBatch{StewardID: stewardID, Entries: logEntries(min(1000, n-from),
				func(e *timeseries.LogEntry) {
					e.Seq += uint64(from) // #nosec G115 -- small test numbers
					e.Time = e.Time.Add(time.Duration(from) * time.Millisecond)
				})}))
			if from+1000 >= n {
				t.Logf("the last batch for %s took %s", stewardID, time.Since(start))
			}
		}
	}
	const stewards = 20
	for i := range stewards {
		seed(fmt.Sprintf("other-%d", i), others/stewards)
	}
	seed("full", own)

	for _, target := range []struct {
		stewardID string
		held      int
	}{{"none", 0}, {"full", own}} {
		measure := func(name string, run func()) {
			start := time.Now()
			run()
			first := time.Since(start)
			start = time.Now()
			for range 20 {
				run()
			}
			t.Logf("%s of a steward with %d entries, %d entries of others: first %s, then %s on average",
				name, target.held, others, first, time.Since(start)/20)
		}
		for _, limit := range []int{100, timeseries.MaxLogQueryLimit} {
			measure(fmt.Sprintf("Query (limit %d)", limit), func() {
				entries, err := store.Query(ctx, timeseries.LogQuery{StewardID: target.stewardID, Limit: limit})
				require.NoError(t, err)
				require.Len(t, entries, min(limit, target.held))
			})
		}
		measure("Query that matches nothing", func() {
			entries, err := store.Query(ctx, timeseries.LogQuery{StewardID: target.stewardID, Levels: []string{"error"}, Limit: 100})
			require.NoError(t, err)
			require.Empty(t, entries)
		})
		measure("Status", func() {
			status, err := store.Status(ctx, target.stewardID)
			require.NoError(t, err)
			require.Equal(t, int64(target.held), status[timeseries.LogSourceSteward].Entries)
		})
	}
}
