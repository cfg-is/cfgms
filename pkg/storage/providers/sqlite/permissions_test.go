// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err, path)
	require.Equal(t, want, info.Mode().Perm(), path)
}

// No umask is set: a umask only clears bits, so exact equality proves the
// mode requested by the code.
func TestSQLiteProvider_CreatesOwnerOnlyDatabaseFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms.db")
	store := newTestNonceStoreAt(t, path)
	require.NoError(t, store.PutNonce(context.Background(), "k", []byte("v"), time.Minute))

	// -wal and -shm exist only while the connection is open.
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		requireMode(t, p, 0o600)
	}
}

func TestSQLiteUpgradeStore_CreatesOwnerOnlyDatabaseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	store, err := NewUpgradeStoreSQLFromDSN("file:" + path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	require.NoError(t, store.Initialize(ctx))
	require.NoError(t, store.HealthCheck(ctx))

	requireMode(t, path, 0o600)
}

func TestSQLiteProvider_ExistingDatabaseModeUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.db")
	require.NoError(t, os.WriteFile(path, nil, 0o644))
	require.NoError(t, os.Chmod(path, 0o644))

	store := newTestNonceStoreAt(t, path)
	require.NoError(t, store.PutNonce(context.Background(), "k", []byte("v"), time.Minute))

	requireMode(t, path, 0o644)
}

func TestSQLiteProvider_URIEscapedNameOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	db, err := openDB(dir + "/a%41b#c.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.Exec("CREATE TABLE t (id INTEGER)")
	require.NoError(t, err)
	_, err = db.Exec("INSERT INTO t (id) VALUES (1)")
	require.NoError(t, err)

	requireMode(t, filepath.Join(dir, "aAb"), 0o600)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		require.Contains(t, []string{"aAb", "aAb-wal", "aAb-shm"}, e.Name())
		requireMode(t, filepath.Join(dir, e.Name()), 0o600)
	}
}
