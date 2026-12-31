// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlite_test

import (
	"database/sql"
	"io"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

// oldBatchJobsTable is the batch_jobs table as the release before the
// pause_reason and control_actions_json columns created it.
const oldBatchJobsTable = `
CREATE TABLE batch_jobs (
    id              TEXT NOT NULL PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    selector        TEXT NOT NULL,
    config_json     TEXT NOT NULL,
    targets_json    TEXT NOT NULL DEFAULT '[]',
    status          TEXT NOT NULL,
    created_at      DATETIME NOT NULL,
    updated_at      DATETIME NOT NULL,
    initiated_by    TEXT
);`

// oldUpgradeRecordsTable is the upgrade_records table without the
// previous_version column.
const oldUpgradeRecordsTable = `
CREATE TABLE upgrade_records (
    id                       TEXT NOT NULL PRIMARY KEY,
    steward_id               TEXT NOT NULL,
    tenant_id                TEXT NOT NULL,
    version                  TEXT NOT NULL,
    platform                 TEXT NOT NULL,
    arch                     TEXT NOT NULL,
    sha256                   TEXT NOT NULL,
    status                   TEXT NOT NULL,
    initiated_by_subject     TEXT NOT NULL,
    initiated_by_tenant      TEXT NOT NULL,
    initiated_by_auth_method TEXT NOT NULL,
    publisher                TEXT NOT NULL,
    signature_digest         TEXT NOT NULL,
    bundle_signature         BLOB NOT NULL,
    created_at               TEXT NOT NULL,
    operation_nonce          BLOB,
    dispatched_at            TEXT NOT NULL,
    completed_at             TEXT,
    error_message            TEXT NOT NULL DEFAULT ''
);`

type schemaRow struct{ Type, Name, TblName, SQL string }

func readSchema(t *testing.T, path string) []schemaRow {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master ORDER BY type, name`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var out []schemaRow
	for rows.Next() {
		var r schemaRow
		require.NoError(t, rows.Scan(&r.Type, &r.Name, &r.TblName, &r.SQL))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

// initOldWay reproduces how a file was initialised before the session-token,
// upgrade and batch job stores joined the bundle: the business schema alone,
// then each store opened separately through its own creator on the same path.
func initOldWay(t *testing.T, path string) {
	t.Helper()
	p := &sqlite.SQLiteProvider{}
	cfg := map[string]interface{}{"path": path}
	biz, err := p.CreateTenantStore(cfg) // openAndInit: business schema only
	require.NoError(t, err)
	require.NoError(t, biz.(io.Closer).Close())
	st, err := p.CreateSessionTokenStore(cfg)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	up, err := p.CreateUpgradeStore(cfg)
	require.NoError(t, err)
	require.NoError(t, up.(io.Closer).Close())
	bj, err := p.CreateBatchJobStore(cfg)
	require.NoError(t, err)
	require.NoError(t, bj.(io.Closer).Close())
}

func initNewWay(t *testing.T, path string) {
	t.Helper()
	bundle, err := (&sqlite.SQLiteProvider{}).OpenBusinessStores(path)
	require.NoError(t, err)
	require.NoError(t, bundle.Lease.(io.Closer).Close())
}

func seedOldBatchJobs(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec(oldBatchJobsTable)
	require.NoError(t, err)
}

func seedOldUpgradeRecords(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec(oldUpgradeRecordsTable)
	require.NoError(t, err)
}

// TestOpenBusinessStores_SchemaEqualsPerStoreInitialisation proves a file
// initialised by one OpenBusinessStores equals one initialised by the business
// schema followed by the per-store creators (Issue #6672).
func TestOpenBusinessStores_SchemaEqualsPerStoreInitialisation(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(t *testing.T, path string)
	}{
		{name: "fresh file", seed: func(*testing.T, string) {}},
		{name: "existing file initialised before", seed: func(t *testing.T, path string) { initNewWay(t, path) }},
		{name: "existing file with batch_jobs predating pause_reason and control_actions_json", seed: seedOldBatchJobs},
		{name: "existing file with upgrade_records predating previous_version", seed: seedOldUpgradeRecords},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			oldPath := filepath.Join(dir, "old.db")
			newPath := filepath.Join(dir, "new.db")
			tc.seed(t, oldPath)
			tc.seed(t, newPath)

			initOldWay(t, oldPath)
			initNewWay(t, newPath)

			oldSchema := readSchema(t, oldPath)
			newSchema := readSchema(t, newPath)
			require.NotEmpty(t, newSchema)
			require.Equal(t, oldSchema, newSchema)

			// The migrated batch_jobs table carries the added columns either way.
			var found, foundUpgrade bool
			for _, r := range newSchema {
				if r.Name == "batch_jobs" {
					found = true
					require.Contains(t, r.SQL, "pause_reason")
					require.Contains(t, r.SQL, "control_actions_json")
				}
				if r.Name == "upgrade_records" {
					foundUpgrade = true
					require.Contains(t, r.SQL, "previous_version")
				}
			}
			require.True(t, found, "batch_jobs table must exist")
			require.True(t, foundUpgrade, "upgrade_records table must exist")
		})
	}
}
