// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlite_test

import (
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

// TestOpenBusinessStores_InMemoryDSN covers the openAndInit memory-template
// path. On a plain memory DSN each per-store open of the old way got its own
// private database, so the old way's schema is not comparable to the bundle's.
// Instead the test writes and reads a record through the upgrade, batch job and
// session-token stores on the bundle's handle: the batch job insert names the
// pause_reason and control_actions_json columns and the upgrade insert targets
// upgrade_records, so each succeeds only if that table exists there.
func TestOpenBusinessStores_InMemoryDSN(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	bundle, err := (&sqlite.SQLiteProvider{}).OpenBusinessStores("file:bundle-memory-6672?mode=memory")
	require.NoError(t, err)
	t.Cleanup(func() { _ = bundle.Lease.(io.Closer).Close() })

	require.NoError(t, bundle.Upgrade.CreateUpgrade(ctx, &business.UpgradeRecord{
		ID: "upg-mem", StewardID: "s-1", TenantID: "t-1", Version: "v1", Platform: "linux", Arch: "amd64",
		SHA256: "abc", Status: business.UpgradeStatusDispatched,
		InitiatedBy: business.InitiatedByIdentity{Subject: "admin", TenantID: "t-1", AuthMethod: "api_key"},
		Publisher:   "cfgms", SignatureDigest: "sha256:dead", BundleSignature: []byte{1},
		CreatedAt: now, OperationNonce: []byte{2}, DispatchedAt: now,
	}))
	up, err := bundle.Upgrade.GetUpgrade(ctx, "upg-mem")
	require.NoError(t, err)
	assert.Equal(t, "s-1", up.StewardID)

	require.NoError(t, bundle.BatchJob.CreateBatchJob(ctx, &business.BatchJob{
		ID: "job-mem", TenantID: "t-1", Selector: "tag:x", Config: business.BatchJobConfig{BatchSize: 1},
		Targets: []string{"s-1"}, Status: business.BatchJobStatusRunning, CreatedAt: now, UpdatedAt: now,
	}))
	job, err := bundle.BatchJob.GetBatchJob(ctx, "job-mem")
	require.NoError(t, err)
	assert.Equal(t, "t-1", job.TenantID)

	hash := session.HashToken("mem-token")
	require.NoError(t, bundle.SessionToken.Set(ctx, hash, &session.Session{
		ID: "sess-mem", PrincipalID: "p", TenantID: "t-1", IssuedAt: now, LastActivity: now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}))
	got, err := bundle.SessionToken.Get(ctx, hash)
	require.NoError(t, err)
	assert.Equal(t, "sess-mem", got.ID)
}

// seedCollidingIndex prepares a real file in which the DDL of the named table
// fails: an index already carries that name, so CREATE TABLE IF NOT EXISTS is
// rejected by SQLite ("there is already an index named ...").
func seedCollidingIndex(t *testing.T, path, name string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`CREATE TABLE collision_seed (x TEXT)`)
	require.NoError(t, err)
	_, err = db.Exec(`CREATE INDEX ` + name + ` ON collision_seed (x)`)
	require.NoError(t, err)
}

// requireHandleReleased asserts the failed open left no handle on the file: a
// WAL-mode database deletes its -wal and -shm files when its last connection
// closes, and the file can then be removed.
func requireHandleReleased(t *testing.T, path string) {
	t.Helper()
	for _, suffix := range []string{"-wal", "-shm"} {
		_, err := os.Stat(path + suffix)
		assert.True(t, os.IsNotExist(err), "%s must be gone once the last connection closed", suffix)
	}
	require.NoError(t, os.Remove(path))
}

// TestOpenBusinessStores_StoreInitializeFailureIsFatalAndReleasesHandle covers
// the failure branches after openAndInit: a failing upgrade Initialize and,
// separately, a failing batch job Initialize each fail the open and release the
// shared handle.
func TestOpenBusinessStores_StoreInitializeFailureIsFatalAndReleasesHandle(t *testing.T) {
	for _, name := range []string{"upgrade_records", "batch_jobs"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "collide.db")
			seedCollidingIndex(t, path, name)

			bundle, err := (&sqlite.SQLiteProvider{}).OpenBusinessStores(path)
			require.Error(t, err)
			assert.Nil(t, bundle)
			requireHandleReleased(t, path)
		})
	}
}
