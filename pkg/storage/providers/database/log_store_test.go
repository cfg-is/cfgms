// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/logstore"
)

const logProbeRole = "cfgms_steward_log_probe"

func logTestEntry(seq uint64, tenantID string) timeseries.LogEntry {
	now := time.Now()
	return timeseries.LogEntry{
		TenantID: tenantID, Source: timeseries.LogSourceSteward, Kind: timeseries.LogKindEntry, Epoch: "e", Seq: seq,
		Time: now, Received: now, Level: "info", Component: "dna", Message: "secret-of-" + tenantID,
	}
}

// logStoreProbe creates the schema on the superuser pool db and returns a pool of a
// role that is subject to row-level security, as a controller's service role is.
func logStoreProbe(t *testing.T, db *sql.DB) *sql.DB {
	t.Helper()
	_, err := NewDatabaseLogStore(db, timeseries.DefaultLogLimits())
	require.NoError(t, err)
	probe := provisionTableProbe(t, db, logProbeRole, newProbePassword(t), tableStewardLogs, "cfgms_steward_log_state")
	// The limits remove records, which provisionTableProbe does not allow.
	_, err = db.Exec(fmt.Sprintf(`GRANT DELETE ON %s TO %s`, pq.QuoteIdentifier(tableStewardLogs), pq.QuoteIdentifier(logProbeRole)))
	require.NoError(t, err)
	return probe
}

func TestDatabaseLogStore_Contract(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	open := func(t *testing.T, limits timeseries.LogLimits) timeseries.LogStore {
		store, err := NewDatabaseLogStore(db, limits)
		require.NoError(t, err)
		return store
	}
	timeseries.LogStoreContract(t, open)
	timeseries.LogStoreDurabilityContract(t, open)
}

// TestDatabaseLogStore_ContractUnderRLS runs the contract as a role that row-level
// security applies to: only this proves that batches and limits that span tenants
// work under the policies.
func TestDatabaseLogStore_ContractUnderRLS(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	probe := logStoreProbe(t, db)
	timeseries.LogStoreContract(t, func(_ *testing.T, limits timeseries.LogLimits) timeseries.LogStore {
		return newLogStoreOn(probe, limits)
	})
}

// TestDatabaseLogStore_TenantIsolationUnderRLS proves that a transaction of one tenant
// can neither read, change nor add the logs of another.
func TestDatabaseLogStore_TenantIsolationUnderRLS(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	probe := logStoreProbe(t, db)
	ctx := context.Background()
	store := newLogStoreOn(probe, timeseries.DefaultLogLimits())
	require.NoError(t, store.Append(ctx, timeseries.LogBatch{StewardID: "s-rls", Entries: []timeseries.LogEntry{
		logTestEntry(1, "tenant-a"), logTestEntry(2, "tenant-b")}}))

	tx, err := probe.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, setTenantLocal(ctx, tx, "tenant-a"))
	var n int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cfgms_steward_logs WHERE tenant_id = 'tenant-b'`).Scan(&n))
	assert.Zero(t, n)
	result, err := tx.ExecContext(ctx, `DELETE FROM cfgms_steward_logs WHERE tenant_id = 'tenant-b'`)
	require.NoError(t, err)
	removed, err := result.RowsAffected()
	require.NoError(t, err)
	assert.Zero(t, removed)

	// A row of another tenant is refused, and the error does not quote it.
	_, err = insertLogRows(ctx, tx, "s-rls", "tenant-b", []logstore.Row{{Source: "steward", Kind: "entry", Message: "secret-forged"}})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "secret-forged")
}

// TestDatabaseLogStore_TwoNodes proves that two nodes write one steward's logs at the
// same time and read what the other wrote.
func TestDatabaseLogStore_TwoNodes(t *testing.T) {
	dbA := setupTestDatabase(t)
	t.Cleanup(func() { _ = dbA.Close() })
	dbB := getTestDB(t)
	t.Cleanup(func() { _ = dbB.Close() })
	ctx := context.Background()
	nodeA, err := NewDatabaseLogStore(dbA, timeseries.DefaultLogLimits())
	require.NoError(t, err)
	nodeB, err := NewDatabaseLogStore(dbB, timeseries.DefaultLogLimits())
	require.NoError(t, err)

	const batches = 20
	errs := make(chan error, 2)
	for node, store := range []timeseries.LogStore{nodeA, nodeB} {
		go func() {
			var failed error
			for b := range batches {
				own := logTestEntry(uint64(b), "tenant-a") // #nosec G115 -- small test numbers
				own.Epoch = fmt.Sprint(node)
				event := logTestEntry(uint64(b), "tenant-b") // #nosec G115 -- small test numbers
				event.Source = timeseries.LogSourceEvent
				failed = errors.Join(failed, store.Append(ctx, timeseries.LogBatch{StewardID: "s-nodes", Entries: []timeseries.LogEntry{own, event}}))
			}
			errs <- failed
		}()
	}
	require.NoError(t, errors.Join(<-errs, <-errs))
	for _, store := range []timeseries.LogStore{nodeA, nodeB} {
		status, err := store.Status(ctx, "s-nodes")
		require.NoError(t, err)
		assert.Equal(t, int64(2*batches), status[timeseries.LogSourceSteward].Entries)
		assert.Equal(t, int64(batches), status[timeseries.LogSourceEvent].Entries, "both nodes took the same events")
		entries, err := store.Query(ctx, timeseries.LogQuery{StewardID: "s-nodes", Limit: timeseries.MaxLogQueryLimit})
		require.NoError(t, err)
		assert.Len(t, entries, 3*batches)
	}
}

// TestDatabaseLogStore_QueryPlan proves that a query can read the index of the steward's
// source from its newest record, and that nothing makes it read the age index.
func TestDatabaseLogStore_QueryPlan(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseLogStore(db, timeseries.DefaultLogLimits())
	require.NoError(t, err)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	// The table is empty, where any plan is cheap; without these the planner shows
	// whether the index can serve the query.
	for _, stmt := range []string{"SET LOCAL enable_seqscan = off", "SET LOCAL enable_bitmapscan = off", "SET LOCAL enable_sort = off"} {
		_, err := tx.ExecContext(ctx, stmt)
		require.NoError(t, err)
	}
	for name, q := range map[string]timeseries.LogQuery{
		"steward only": {},
		"every filter": {TenantIDs: []string{"t"}, Kinds: []timeseries.LogKind{timeseries.LogKindEntry}, Levels: []string{"info"},
			Components: []string{"dna"}, Since: time.Now(), Until: time.Now()},
	} {
		t.Run(name, func(t *testing.T) {
			q.StewardID, q.Limit = "none", 100
			statement, args := store.QuerySQL(q)
			rows, err := tx.QueryContext(ctx, "EXPLAIN "+statement, args...)
			require.NoError(t, err)
			defer func() { _ = rows.Close() }()
			var plan strings.Builder
			for rows.Next() {
				var line string
				require.NoError(t, rows.Scan(&line))
				plan.WriteString(line + "\n")
			}
			require.NoError(t, rows.Err())
			assert.Equal(t, 3, strings.Count(plan.String(), "Index Scan Backward using cfgms_steward_logs_time_key"), "plan:\n%s", plan.String())
			assert.NotContains(t, plan.String(), "cfgms_steward_logs_received_key", "plan:\n%s", plan.String())
		})
	}
}

func TestDatabaseProvider_CreateLogStore_BadConfig(t *testing.T) {
	provider := &DatabaseProvider{}
	t.Cleanup(func() { _ = provider.Close() })
	for name, config := range map[string]map[string]interface{}{
		"no password": {},
		"bad limits":  {"password": "x", timeseries.LogLimitsConfigKey: timeseries.LogLimits{}},
	} {
		t.Run(name, func(t *testing.T) {
			store, err := provider.CreateLogStore(config)
			require.Error(t, err)
			assert.Nil(t, store)
		})
	}
}

func TestLogStore_ErrorsDoNotQuoteRows(t *testing.T) {
	refused := &pq.Error{Code: "23514", Message: "violates a constraint", Detail: "Failing row contains (secret)."}
	err := withoutRowContent(fmt.Errorf("insert: %w", refused))
	assert.EqualError(t, err, "the server refused the rows (SQLSTATE 23514)")
	assert.False(t, errors.As(err, new(*pq.Error)), "the detail must not be reachable")
	assert.ErrorIs(t, withoutRowContent(context.Canceled), context.Canceled)
	assert.NoError(t, withoutRowContent(nil))
}
