// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Transactions that read before they write wait for a held write lock like any other
// write, and are stored once it is free.
func TestSQLite_TransactionsThatReadFirstWaitForTheWriteLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	path := filepath.Join(t.TempDir(), "locked.db")
	db, err := openAndInit(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	tokens := &SQLiteRegistrationTokenStore{db: db}
	require.NoError(t, tokens.SaveToken(ctx, &business.RegistrationTokenData{
		Token: "first", TenantID: "tenant-a", ControllerURL: "controller:4433", Group: "servers", CreatedAt: time.Now().UTC(),
	}))
	commands := &SQLiteCommandStore{db: db}
	old := testCommandRecord("old-command")
	old.IssuedAt = time.Now().Add(-48 * time.Hour)
	require.NoError(t, commands.CreateCommandRecord(ctx, old))
	require.NoError(t, commands.UpdateCommandStatus(ctx, old.ID, business.CommandStatusCompleted, nil, ""))
	jobs := newTestBatchJobStore(t, path)
	ids := createPendingStepJobs(t, jobs, 1, 1)

	holder := beginImmediateOn(t, path)
	short, cancelShort := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancelShort()
	_, err = tokens.RotateToken(short, "tenant-a", "servers")
	require.ErrorIs(t, err, context.DeadlineExceeded, "a write ends at the deadline of its context")

	var rotated *business.RegistrationTokenData
	var purged int64
	writes := map[string]func() error{
		"token rotation": func() (err error) { rotated, err = tokens.RotateToken(ctx, "tenant-a", "servers"); return },
		"command purge": func() (err error) {
			purged, err = commands.PurgeExpiredRecords(ctx, time.Now().Add(-24*time.Hour))
			return
		},
		"batch step": func() error {
			return jobs.UpdateBatchStep(ctx, ids[0], business.BatchStep{Index: 0, Status: business.BatchStepStatusRunning})
		},
		"audit entry": func() error {
			return (&SQLiteAuditStore{db: db}).AppendChainedEntry(ctx, "tenant-a", &business.AuditEntry{ID: "entry", Timestamp: time.Now()},
				func(*business.AuditEntry) string { return "checksum" })
		},
	}
	type result struct {
		name string
		err  error
	}
	results := make(chan result, len(writes))
	for name, write := range writes {
		go func() { results <- result{name, write()} }()
	}
	select {
	case r := <-results:
		t.Fatalf("%s did not wait for the write lock: %v", r.name, r.err)
	case <-time.After(300 * time.Millisecond):
	}
	_, err = holder.ExecContext(ctx, `ROLLBACK`)
	require.NoError(t, err)
	for range writes {
		r := <-results
		require.NoError(t, r.err, r.name)
	}

	got, err := tokens.GetToken(ctx, rotated.Token)
	require.NoError(t, err)
	assert.False(t, got.Revoked)
	first, err := tokens.GetToken(ctx, "first")
	require.NoError(t, err)
	assert.True(t, first.Revoked)
	assert.Equal(t, int64(1), purged)
	job, err := jobs.GetBatchJob(ctx, ids[0])
	require.NoError(t, err)
	assert.Equal(t, business.BatchStepStatusRunning, job.Steps[0].Status)
}

// A database that lacks a table waits for the lock to get it; TestSQLite_TwoProcesses_
// OpenMigratedDB_NoBusy covers one that has the whole schema.
func TestSQLite_SchemaUpgradeWaitsForTheWriteLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	path := filepath.Join(t.TempDir(), "older.db")
	db, err := openAndInit(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.ExecContext(ctx, `DROP TABLE session_proof_ids`)
	require.NoError(t, err)

	holder := beginImmediateOn(t, path)
	done := make(chan error, 1)
	go func() { done <- initializeSchema(ctx, db) }()
	select {
	case err := <-done:
		t.Fatalf("the schema upgrade did not wait for the write lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	_, err = holder.ExecContext(ctx, `ROLLBACK`)
	require.NoError(t, err)
	require.NoError(t, <-done)
	exists, err := tableExists(ctx, db, "session_proof_ids")
	require.NoError(t, err)
	assert.True(t, exists)
}

// An attempt that waited for the whole lock wait is not made again.
func TestRetryOnBusy_EndsWithTheLockWait(t *testing.T) {
	busy := errors.New("database is locked (5) (SQLITE_BUSY)")
	calls := 0
	require.ErrorIs(t, retryOnBusyWithin(context.Background(), 0, func() error { calls++; return busy }), busy)
	assert.Equal(t, 1, calls)
}

// compactionMarks returns the number of rows that say the file has to be compacted.
func compactionMarks(t *testing.T, db *sql.DB) (n int) {
	t.Helper()
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM script_run_text_erase WHERE compacted = 0`).Scan(&n))
	return n
}

func TestSchemaVersion_ExistingDatabaseIsMarkedForCompactionOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "business.db")
	open := func() *sql.DB {
		db, err := openAndInit(path)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	db := open()
	assert.Zero(t, compactionMarks(t, db), "a new database")
	assert.Zero(t, compactionMarks(t, open()), "a new database, opened again")

	for name, older := range map[string]string{
		"version 1":           `UPDATE schema_version SET version = 1`,
		"version 2":           `UPDATE schema_version SET version = 2`,
		"version 3":           `UPDATE schema_version SET version = 3`,
		"version 4":           `UPDATE schema_version SET version = 4`,
		"version 5":           `UPDATE schema_version SET version = 5`,
		"version 6":           `UPDATE schema_version SET version = 6`,
		"no recorded version": `DELETE FROM schema_version`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := db.Exec(older)
			require.NoError(t, err)
			assert.Equal(t, 1, compactionMarks(t, open()), "the first open")
			var version int
			require.NoError(t, db.QueryRow(`SELECT version FROM schema_version`).Scan(&version))
			assert.Equal(t, currentSchemaVersion, version)

			_, err = db.Exec(`DELETE FROM script_run_text_erase`) // the file was compacted
			require.NoError(t, err)
			assert.Zero(t, compactionMarks(t, open()), "the second open")
		})
	}
}

// Every store opens the file; whichever comes first, a new database is not marked.
func TestSchemaVersion_NewDatabaseOfTheProviderIsNotMarked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "business.db")
	bundle, err := (&SQLiteProvider{}).OpenBusinessStores(path)
	require.NoError(t, err)
	lease, ok := bundle.Lease.(*SQLiteLeaseStore)
	require.True(t, ok)
	t.Cleanup(func() { _ = lease.Close() })
	assert.Zero(t, compactionMarks(t, lease.db))
}
