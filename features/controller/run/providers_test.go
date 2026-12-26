// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package run test-only provider registration. The blank import registers the
// PostgreSQL storage provider so the cluster-shared store tests can build their
// stores the way the controller does in cluster mode, through
// interfaces.CreateClusterStorageManager, the SQLite one holds the triggers of a
// single node, and the SOPS secrets provider the queue store's sealing key. Confined to this allowlisted
// */providers_test.go path (see scripts/check-providers.sh).
package run

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	_ "github.com/cfgis/cfgms/pkg/secrets/providers/sops" // registers the "sops" secrets provider
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	_ "github.com/cfgis/cfgms/pkg/storage/providers/database" // registers the "database" provider
	_ "github.com/cfgis/cfgms/pkg/storage/providers/flatfile" // registers the "flatfile" provider
	_ "github.com/cfgis/cfgms/pkg/storage/providers/sqlite"   // registers the "sqlite" provider
	"github.com/cfgis/cfgms/pkg/testutil"
)

// TestSecretBackend is one controller secret backend: a data location and the
// key file that encrypts it. Every Store it returns is a separate instance over
// the same secrets, as the nodes of a cluster have. Exported for the run_test
// package.
type TestSecretBackend struct {
	provider string
	config   map[string]interface{}
	keyFile  string
}

func newTestKeyFile(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "secrets.key")
	require.NoError(t, os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)), 0o600))
	return path
}

// NewTestSecretBackend returns a flat-file SOPS backend under t.TempDir.
func NewTestSecretBackend(t *testing.T) TestSecretBackend {
	t.Helper()
	return TestSecretBackend{
		provider: "flatfile",
		config:   map[string]interface{}{"root": t.TempDir()},
		keyFile:  newTestKeyFile(t),
	}
}

// WithoutKeyFile returns the same backend for a node that lost the key file: it
// finds the stored secrets and cannot decrypt them.
func (b TestSecretBackend) WithoutKeyFile(t *testing.T) TestSecretBackend {
	t.Helper()
	b.keyFile = newTestKeyFile(t)
	return b
}

// Store returns a new secret store instance over the backend.
func (b TestSecretBackend) Store(t *testing.T) secretsif.SecretStore {
	t.Helper()
	store, err := secretsif.CreateSecretStoreFromConfig("sops", map[string]interface{}{
		"storage_provider": b.provider,
		"storage_config":   b.config,
		"cache_enabled":    false,
		"key_file":         b.keyFile,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// testDatabaseDSN returns the DSN of the test PostgreSQL database, or skips when
// it is unavailable (fails instead when CFGMS_TEST_INTEGRATION=1).
func testDatabaseDSN(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping PostgreSQL-backed test in short mode")
	}
	port := os.Getenv("CFGMS_TEST_DB_PORT")
	if port == "" {
		port = "5432"
	}
	dsn := fmt.Sprintf("host=localhost port=%s dbname=cfgms_test user=cfgms_test password=%s sslmode=disable",
		port, testutil.GetTestDBPassword())
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	if err := db.Ping(); err != nil {
		if os.Getenv("CFGMS_TEST_INTEGRATION") == "1" {
			t.Fatalf("PostgreSQL test database not reachable with CFGMS_TEST_INTEGRATION=1: %v", err)
		}
		t.Skip("PostgreSQL test database not reachable:", err)
	}
	return dsn
}

// newIsolatedDatabaseDSN creates an empty database on the test server and drops
// it when the test ends, for tests whose effect is not limited to their own rows
// (a global cleanup pass, or the one sealing key of a database-backed secret
// store).
func newIsolatedDatabaseDSN(t *testing.T) string {
	t.Helper()
	base := testDatabaseDSN(t)
	suffix := make([]byte, 8)
	_, err := rand.Read(suffix)
	require.NoError(t, err)
	name := "cfgms_run_" + hex.EncodeToString(suffix)

	admin, err := sql.Open("postgres", base)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		if os.Getenv("CFGMS_TEST_INTEGRATION") == "1" {
			t.Fatalf("cannot create an isolated test database: %v", err)
		}
		t.Skip("the test database user cannot create databases:", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			t.Logf("drop isolated test database: %v", err)
		}
	})
	// The later dbname keyword wins over the earlier one.
	return base + " dbname=" + name
}

func clusterStorageFor(t *testing.T, dsn string) *interfaces.StorageManager {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	sm, err := interfaces.CreateClusterStorageManager(dsn, hex.EncodeToString(key), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	require.NotNil(t, sm.GetScriptRunStore(), "cluster storage must provide a shared script run store")
	require.NotNil(t, sm.GetExecutionQueueStore(), "cluster storage must provide a shared execution queue store")
	return sm
}

// newTestClusterStorage returns a cluster-mode StorageManager over the test
// PostgreSQL database.
func newTestClusterStorage(t *testing.T) *interfaces.StorageManager {
	t.Helper()
	return clusterStorageFor(t, testDatabaseDSN(t))
}
