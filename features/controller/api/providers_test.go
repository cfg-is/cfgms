// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package api test-only provider registrations.
// The blank import triggers init() to register the filesystem blob provider so that
// handlers_installer_test.go can use blob.CreateBlobStoreFromConfig("filesystem", ...).
// newTestAPIBatchJobStore is defined here so that the concrete memory-provider import
// is confined to the allowlisted */providers_test.go path (see scripts/check-providers.sh).
package api

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	_ "github.com/cfgis/cfgms/pkg/storage/providers/blobstore/filesystem" // register filesystem blob provider for installer tests
	"github.com/cfgis/cfgms/pkg/storage/providers/database"
	"github.com/cfgis/cfgms/pkg/storage/providers/flatfile"
	"github.com/cfgis/cfgms/pkg/storage/providers/memory"
	sqliteprovider "github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
	"github.com/cfgis/cfgms/pkg/testutil"
)

// newTestAPIBatchJobStore returns a memory-backed BatchJobStore for handler tests.
func newTestAPIBatchJobStore() business.BatchJobStore {
	return memory.NewBatchJobStore()
}

// newTestStewardDurableStore returns a real flat-file StewardStore rooted at a
// t.TempDir() (no external infrastructure required) along with its backing root
// directory. Tests that need to induce a genuine durable-store write failure use
// the returned root to toggle directory permissions. The concrete flatfile import
// is confined to this allowlisted */providers_test.go path (see scripts/check-providers.sh).
func newTestStewardDurableStore(t *testing.T) (business.StewardStore, string) {
	t.Helper()
	root := t.TempDir()
	st, err := flatfile.NewFlatFileStewardStore(root)
	require.NoError(t, err, "creating flat-file steward store")
	return st, root
}

// memoryDatabase names a private in-memory SQLite database. Each store opened with it has
// a database of its own, on one connection, and the database ends with that store. A
// commit to it waits for no disk. Use a file where a test opens the database twice.
const memoryDatabase = "file:cfgms-api-test?mode=memory"

// newTestRunStore returns an initialized SQLite run store on a database of its own.
func newTestRunStore(t *testing.T) *controllerrun.RunStoreSQL {
	t.Helper()
	store, err := controllerrun.NewRunStoreSQLFromDSN(memoryDatabase)
	require.NoError(t, err, "opening sqlite run store")
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, store.Init(context.Background()))
	return store
}

// newTestSQLiteStewardStore returns a real SQLite StewardStore on a database of its own.
// The concrete sqlite import is confined to this allowlisted */providers_test.go path.
func newTestSQLiteStewardStore(t *testing.T) business.StewardStore {
	t.Helper()
	return newTestSQLiteStewardStoreAt(t, memoryDatabase)
}

// newTestSQLiteStewardStoreAt is newTestSQLiteStewardStore with the database file at path.
func newTestSQLiteStewardStoreAt(t *testing.T, path string) business.StewardStore {
	t.Helper()
	st, err := sqliteprovider.NewSQLiteProvider("").CreateStewardStore(map[string]interface{}{"path": path})
	require.NoError(t, err, "creating sqlite steward store")
	// Registered after t.TempDir(), so it runs first (LIFO) and releases the
	// file handle before the directory is removed (required on Windows).
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// newTestSQLiteJobAndUpgradeStores returns the SQLite batch job and upgrade stores, each
// over a database of its own.
func newTestSQLiteJobAndUpgradeStores(t *testing.T) (business.BatchJobStore, business.UpgradeStore) {
	t.Helper()
	p := sqliteprovider.NewSQLiteProvider("")
	jobs, err := p.CreateBatchJobStore(map[string]interface{}{"path": memoryDatabase})
	require.NoError(t, err, "creating sqlite batch job store")
	t.Cleanup(func() { _ = jobs.Close() })
	upgrades, err := p.CreateUpgradeStore(map[string]interface{}{"path": memoryDatabase})
	require.NoError(t, err, "creating sqlite upgrade store")
	t.Cleanup(func() { _ = upgrades.Close() })
	return jobs, upgrades
}

// controlCharAuditStore wraps a real flat-file AuditStore, overriding only
// ListAuditEntries to force a deterministic failure carrying a caller-supplied
// error — used to prove a control-character payload surfaced from the store
// cannot reach the logger unsanitized (Issue #4073 site 1).
type controlCharAuditStore struct {
	*flatfile.FlatFileAuditStore
	err error
}

func (s *controlCharAuditStore) ListAuditEntries(_ context.Context, _ *business.AuditFilter) ([]*business.AuditEntry, error) {
	return nil, s.err
}

// newTestFailingAuditStore returns a real flat-file AuditStore rooted at
// t.TempDir() whose ListAuditEntries always fails with err. The concrete
// flatfile import is confined to this allowlisted */providers_test.go path
// (see scripts/check-providers.sh).
func newTestFailingAuditStore(t *testing.T, err error) business.AuditStore {
	t.Helper()
	st, ferr := flatfile.NewFlatFileAuditStore(t.TempDir(), 30)
	require.NoError(t, ferr, "creating flat-file audit store")
	return &controlCharAuditStore{FlatFileAuditStore: st, err: err}
}

// newTestFlatFileAlertStore returns a real flat-file AlertStore rooted at t.TempDir().
// The concrete flatfile import is confined to this allowlisted */providers_test.go path.
func newTestFlatFileAlertStore(t *testing.T) business.AlertStore {
	t.Helper()
	st, err := flatfile.NewFlatFileAlertStore(t.TempDir())
	require.NoError(t, err, "creating flat-file alert store")
	return st
}

// newTestNonceStorePair returns two independent business.NonceStore instances
// rooted at the same directory — simulating two controller nodes sharing one
// durable nonce store (Issue #3755, ADR-031 Decision 1: any-node service). The
// concrete flatfile import is confined to this allowlisted */providers_test.go path.
func newTestNonceStorePair(t *testing.T) (business.NonceStore, business.NonceStore) {
	t.Helper()
	root := t.TempDir()
	nodeA, err := flatfile.NewFlatFileNonceStore(root)
	require.NoError(t, err, "creating flat-file nonce store for node A")
	nodeB, err := flatfile.NewFlatFileNonceStore(root)
	require.NoError(t, err, "creating flat-file nonce store for node B")
	return nodeA, nodeB
}

// newTestFlatFileLeaseStore returns a real flat-file business.LeaseStore rooted at
// t.TempDir(), for tests that wire ha.Manager.SetLeaseStore against a real (not
// mocked) S3 database lease (pkg/lease, ADR-031 Decision 5, Issue #3760). The
// concrete flatfile import is confined to this allowlisted */providers_test.go path.
func newTestFlatFileLeaseStore(t *testing.T) business.LeaseStore {
	t.Helper()
	st, err := flatfile.NewFlatFileLeaseStore(t.TempDir())
	require.NoError(t, err, "creating flat-file lease store")
	return st
}

// newTestFlatFileRoutingStore returns a real flat-file business.RoutingStore
// rooted at t.TempDir() (ADR-031 Decision 3, Issue #3764), for tests that model
// two cluster nodes sharing a durable routing store — e.g. the decommission
// drain-wait's target-node session count (Issue #3895). The concrete flatfile
// import is confined to this allowlisted */providers_test.go path.
func newTestFlatFileRoutingStore(t *testing.T) business.RoutingStore {
	t.Helper()
	st, err := flatfile.NewFlatFileRoutingStore(t.TempDir())
	require.NoError(t, err, "creating flat-file routing store")
	return st
}

// newUnreadableTestFlatFileRoutingStore returns a real flat-file
// business.RoutingStore whose backing routing.json is corrupt, so every read
// (CountByNode included) genuinely fails. This models the store outage the
// decommission drain-wait must not misread as a drained node (Issue #3895):
// the failure is produced by driving a real store against unparsable durable
// state, not by substituting a fake implementation. The concrete flatfile
// import is confined to this allowlisted */providers_test.go path.
func newUnreadableTestFlatFileRoutingStore(t *testing.T) business.RoutingStore {
	t.Helper()
	root := t.TempDir()
	st, err := flatfile.NewFlatFileRoutingStore(root)
	require.NoError(t, err, "creating flat-file routing store")
	require.NoError(t,
		os.WriteFile(filepath.Join(root, "routing", "routing.json"), []byte("{ not json"), 0600),
		"corrupting the routing store's durable state")
	return st
}

// alertStoreProviders returns a map of provider-name → AlertStore for table-driven
// handler tests that must exercise every working provider against real components.
// The flat-file store always participates (t.TempDir(), no external dependency); the
// PostgreSQL store participates only when a test database is reachable, in which case
// tryNewDatabaseAlertStore returns a real store and otherwise nil.
func alertStoreProviders(t *testing.T) map[string]business.AlertStore {
	t.Helper()
	stores := map[string]business.AlertStore{
		"flatfile": newTestFlatFileAlertStore(t),
	}
	if st := tryNewDatabaseAlertStore(t); st != nil {
		stores["database"] = st
	}
	return stores
}

// testDatabaseDSN builds the PostgreSQL DSN used by the handler tests that run against
// a real test database, from the standard CFGMS test-database environment variables.
func testDatabaseDSN() string {
	host := os.Getenv("CFGMS_TEST_DB_HOST")
	if host == "" {
		host = "localhost"
	}
	port := os.Getenv("CFGMS_TEST_DB_PORT")
	if port == "" {
		port = "5432"
	}
	return fmt.Sprintf("host=%s port=%s dbname=cfgms_test user=cfgms_test password=%s sslmode=disable",
		host, port, testutil.GetTestDBPassword())
}

// tryNewDatabaseAlertStore returns a real PostgreSQL-backed AlertStore, or nil when
// the test database is not reachable. It never skips: callers keep running against
// the providers that are available. The concrete database import is confined to this
// allowlisted */providers_test.go path (see scripts/check-providers.sh).
func tryNewDatabaseAlertStore(t *testing.T) business.AlertStore {
	t.Helper()
	dsn := testDatabaseDSN()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil
	}
	if pingErr := db.Ping(); pingErr != nil {
		_ = db.Close()
		return nil
	}
	t.Cleanup(func() { _ = db.Close() })
	st, err := database.NewDatabaseAlertStore(db, map[string]interface{}{})
	if err != nil {
		return nil
	}
	return st
}

// tryNewDatabaseStewardTagStore returns a real PostgreSQL-backed StewardTagStore, or nil
// when the test database is not reachable.
func tryNewDatabaseStewardTagStore(t *testing.T) business.StewardTagStore {
	t.Helper()
	db, err := sql.Open("postgres", testDatabaseDSN())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	if db.Ping() != nil {
		return nil
	}
	st, err := database.NewDatabaseStewardTagStore(db, map[string]interface{}{})
	require.NoError(t, err)
	return st
}

// tryNewDatabasePendingRegistrationStore returns a real PostgreSQL-backed
// PendingRegistrationStore obtained through DatabaseProvider.CreatePendingRegistrationStore
// — the exact constructor a cluster-mode controller calls via CreateClusterStorageManager
// (Issue #3401) — or nil when the test database is not reachable. It never skips: callers
// keep running against the providers that are available. The concrete database import is
// confined to this allowlisted */providers_test.go path (see scripts/check-providers.sh).
func tryNewDatabasePendingRegistrationStore(t *testing.T) business.PendingRegistrationStore {
	t.Helper()
	dsn := testDatabaseDSN()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil
	}
	if pingErr := db.Ping(); pingErr != nil {
		_ = db.Close()
		return nil
	}
	_ = db.Close()

	// Postgres is reachable, so the provider has no excuse to decline. Failing here rather
	// than returning nil is deliberate: if CreatePendingRegistrationStore regresses to
	// ErrNotSupported (Issue #3401), the caller must fail, not skip.
	provider := &database.DatabaseProvider{}
	st, err := provider.CreatePendingRegistrationStore(map[string]interface{}{"dsn": dsn})
	require.NoError(t, err, "DatabaseProvider.CreatePendingRegistrationStore must return a working store against a reachable test database, never ErrNotSupported (Issue #3401)")
	require.NotNil(t, st, "DatabaseProvider.CreatePendingRegistrationStore must return a non-nil store")
	if closer, ok := st.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	return st
}
