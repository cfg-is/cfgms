// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite" // driver for the raw sqlite_master inspection below

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// TestInit verifies that a blank import registers the "sqlite" provider.
func TestInit(t *testing.T) {
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, "sqlite", p.Name())
}

// TestAvailable_DefaultProvider verifies the default registered provider (no path) is available.
func TestAvailable_DefaultProvider(t *testing.T) {
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	avail, err := p.Available()
	assert.True(t, avail)
	assert.NoError(t, err)
}

// TestAvailable_WritableDir returns true for a writable temporary directory.
func TestAvailable_WritableDir(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	avail, err := p.Available()
	assert.True(t, avail)
	assert.NoError(t, err)
}

// TestAvailable_NonExistentPath returns false for a path that does not exist.
func TestAvailable_NonExistentPath(t *testing.T) {
	p := sqlite.NewSQLiteProvider("/nonexistent/path/that/does/not/exist")
	avail, err := p.Available()
	assert.False(t, avail)
	assert.Error(t, err)
}

// TestAvailable_InMemory always returns true for in-memory databases.
func TestAvailable_InMemory(t *testing.T) {
	p := sqlite.NewSQLiteProvider(":memory:")
	avail, err := p.Available()
	assert.True(t, avail)
	assert.NoError(t, err)
}

// TestAvailable_ModeMemoryInPathChecksDirectory verifies that a file path with
// "mode=memory" in a directory name is checked as a file path: its parent
// directory does not exist, so the provider is not available.
func TestAvailable_ModeMemoryInPathChecksDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "mode=memory", "x.db")
	p := sqlite.NewSQLiteProvider(path)
	avail, err := p.Available()
	assert.False(t, avail)
	assert.Error(t, err)
}

// TestAvailable_NonWritableDir returns false for a non-writable directory.
func TestAvailable_NonWritableDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod does not enforce POSIX directory permissions on Windows")
	}
	if os.Getuid() == 0 {
		t.Skip("skipping non-writable dir test when running as root")
	}
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o500)) // read+execute only
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	p := sqlite.NewSQLiteProvider(dir)
	avail, err := p.Available()
	assert.False(t, avail)
	assert.Error(t, err)
}

// TestGetCapabilities verifies capabilities are sensible.
func TestGetCapabilities(t *testing.T) {
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	caps := p.GetCapabilities()
	assert.True(t, caps.SupportsTransactions)
	assert.Greater(t, caps.MaxBatchSize, 0)
}

// TestCreateConfigStore_NotSupported verifies config store is not supported.
func TestCreateConfigStore_NotSupported(t *testing.T) {
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	_, err = p.CreateConfigStore(map[string]interface{}{})
	assert.ErrorIs(t, err, business.ErrNotSupported)
}

// TestCreateTenantStore_InMemory verifies tenant store can be created.
func TestCreateTenantStore_InMemory(t *testing.T) {
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	store, err := p.CreateTenantStore(map[string]interface{}{"path": ":memory:"})
	require.NoError(t, err)
	require.NotNil(t, store)
	t.Cleanup(func() { _ = store.Close() })
}

// TestCreateSessionStore_InMemory verifies session store can be created.
func TestCreateSessionStore_InMemory(t *testing.T) {
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	store, err := p.CreateSessionStore(map[string]interface{}{"path": ":memory:"})
	require.NoError(t, err)
	require.NotNil(t, store)
	t.Cleanup(func() { _ = store.Close() })
}

// TestCreateAuditStore_FileDB verifies audit store with a file-based SQLite DB.
func TestCreateAuditStore_FileDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test_audit.db")

	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	store, err := p.CreateAuditStore(map[string]interface{}{"path": dbPath})
	require.NoError(t, err)
	require.NotNil(t, store)
	t.Cleanup(func() { _ = store.Close() })
}

// TestSQLiteProvider_ModeMemoryDirectoryIsDurable verifies that a configured
// file path under a directory named "mode=memory" is opened as a file: a tenant
// written through one store is read back by a second store opened on the same
// path after the first is closed, and the database file exists on disk.
func TestSQLiteProvider_ModeMemoryDirectoryIsDurable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mode=memory")
	require.NoError(t, os.Mkdir(dir, 0o700))
	dbPath := filepath.Join(dir, "business.db")
	config := map[string]interface{}{"path": dbPath}
	ctx := context.Background()

	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)

	first, err := p.CreateTenantStore(config)
	require.NoError(t, err)
	require.NoError(t, first.CreateTenant(ctx, &business.TenantData{
		ID:     "durable-tenant",
		Name:   "Durable",
		Status: business.TenantStatusActive,
	}))
	require.NoError(t, first.Close())

	second, err := p.CreateTenantStore(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	got, err := second.GetTenant(ctx, "durable-tenant")
	require.NoError(t, err)
	assert.Equal(t, "Durable", got.Name)

	info, err := os.Stat(dbPath)
	require.NoError(t, err, "the database must be a file on disk")
	assert.True(t, info.Mode().IsRegular())
}

// TestSQLiteProvider_ModeMemoryDirectoryStandaloneStoresAreDurable verifies that
// the upgrade and batch job stores, which open their own connection to the
// configured path, also open a path under a directory named "mode=memory" as a
// file: a record written through one store is read back by a second store on
// the same path after the first is closed, and the database file exists on disk.
func TestSQLiteProvider_ModeMemoryDirectoryStandaloneStoresAreDurable(t *testing.T) {
	newPath := func(t *testing.T) string {
		dir := filepath.Join(t.TempDir(), "mode=memory")
		require.NoError(t, os.Mkdir(dir, 0o700))
		return filepath.Join(dir, "business.db")
	}

	t.Run("upgrade store", func(t *testing.T) {
		dbPath := newPath(t)
		requireUpgradeStoreDurable(t, map[string]interface{}{"path": dbPath}, dbPath)
	})
	t.Run("batch job store", func(t *testing.T) {
		dbPath := newPath(t)
		requireBatchJobStoreDurable(t, map[string]interface{}{"path": dbPath}, dbPath)
	})
}

// TestSQLiteProvider_BarePathQueryStandaloneStoresAreDurable verifies that the
// upgrade and batch job stores open a configured bare path with a query (for
// example "<dir>/business.db?mode=memory&k=v") as the durable file named before
// the "?", the same file every other provider store opens for that path: a
// record survives a close and reopen, and the file exists on disk.
func TestSQLiteProvider_BarePathQueryStandaloneStoresAreDurable(t *testing.T) {
	for name, query := range barePathQueries {
		t.Run(name, func(t *testing.T) {
			t.Run("upgrade store", func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "business.db")
				requireUpgradeStoreDurable(t, map[string]interface{}{"path": file + query}, file)
			})
			t.Run("batch job store", func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "business.db")
				requireBatchJobStoreDurable(t, map[string]interface{}{"path": file + query}, file)
			})
		})
	}
}

// requireRegularFile fails the test unless path is a regular file on disk.
func requireRegularFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err, "the database must be a file on disk")
	assert.True(t, info.Mode().IsRegular())
}

// requireUpgradeStoreDurable writes an upgrade record through an upgrade store
// created from config, closes it, reads the record back through a second store
// created from the same config, and checks that file exists on disk.
func requireUpgradeStoreDurable(t *testing.T, config map[string]interface{}, file string) {
	t.Helper()
	ctx := context.Background()
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	creator, ok := p.(interfaces.UpgradeStoreCreator)
	require.True(t, ok, "the sqlite provider creates upgrade stores")
	now := time.Now().UTC().Truncate(time.Second)

	first, err := creator.CreateUpgradeStore(config)
	require.NoError(t, err)
	require.NoError(t, first.CreateUpgrade(ctx, &business.UpgradeRecord{
		ID:        "durable-upgrade",
		StewardID: "steward-1",
		TenantID:  "tenant-1",
		Version:   "v1.2.3",
		Platform:  "linux",
		Arch:      "amd64",
		SHA256:    "abc123def456abc123def456abc123def456abc123def456abc123def456abc1",
		Status:    business.UpgradeStatusDispatched,
		InitiatedBy: business.InitiatedByIdentity{
			Subject:    "admin@example.com",
			TenantID:   "tenant-1",
			AuthMethod: "api_key",
		},
		Publisher:       "cfgms",
		SignatureDigest: "sha256:deadbeef",
		BundleSignature: []byte{0x01, 0x02, 0x03, 0x04},
		OperationNonce:  []byte{0xde, 0xad, 0xbe, 0xef},
		CreatedAt:       now,
		DispatchedAt:    now,
	}))
	require.NoError(t, first.Close())

	second, err := creator.CreateUpgradeStore(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	got, err := second.GetUpgrade(ctx, "durable-upgrade")
	require.NoError(t, err)
	assert.Equal(t, "steward-1", got.StewardID)
	requireRegularFile(t, file)
}

// requireBatchJobStoreDurable writes a batch job through a batch job store
// created from config, closes it, reads the job back through a second store
// created from the same config, and checks that file exists on disk.
func requireBatchJobStoreDurable(t *testing.T, config map[string]interface{}, file string) {
	t.Helper()
	ctx := context.Background()
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	creator, ok := p.(interfaces.BatchJobStoreCreator)
	require.True(t, ok, "the sqlite provider creates batch job stores")
	now := time.Now().UTC().Truncate(time.Millisecond)

	first, err := creator.CreateBatchJobStore(config)
	require.NoError(t, err)
	require.NoError(t, first.CreateBatchJob(ctx, &business.BatchJob{
		ID:        "durable-job",
		TenantID:  "tenant-1",
		Selector:  "all",
		Config:    business.BatchJobConfig{BatchSize: 1},
		Targets:   []string{"s-1"},
		Status:    business.BatchJobStatusPending,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, first.Close())

	second, err := creator.CreateBatchJobStore(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	got, err := second.GetBatchJob(ctx, "durable-job")
	require.NoError(t, err)
	assert.Equal(t, "tenant-1", got.TenantID)
	requireRegularFile(t, file)
}

// barePathQueries are queries a configured bare path (no "file:" prefix) may
// carry. The driver cuts a bare name's query off, and sqlitefile.IsMemoryDSN
// calls every bare path a file, so each of them must open the file named before
// the "?" as a durable database. "k=a/b" holds a slash, so the configured path
// has no file extension of its own.
var barePathQueries = map[string]string{
	"mode=memory and another param": "?mode=memory&k=v",
	"mode=memory alone":             "?mode=memory",
	"other param":                   "?k=v",
	"param holding a slash":         "?k=a/b",
}

// TestOpenDB_BarePathQueryOpensTheFile verifies that openDB, which every
// provider store opens through, opens a bare configured path with a query as
// the file named before the "?": SQLite reports that file as the main database,
// the pool is not pinned to one connection, every pragma is applied, the file is
// owner-only, and a row survives a close and reopen. The parameters the driver
// itself applies (_pragma, _txlock, ...) still reach it. A "file:" URI with
// mode=memory stays an in-memory database on a pinned pool.
func TestOpenDB_BarePathQueryOpensTheFile(t *testing.T) {
	for name, query := range barePathQueries {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "business.db")
			path := file + query

			db, err := sqlite.OpenDB(path)
			require.NoError(t, err)
			assert.Equal(t, 0, db.Stats().MaxOpenConnections, "a file pool is not pinned")
			requireMainDatabaseIsFile(t, db, file)

			var busyTimeout int
			require.NoError(t, db.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout))
			assert.Equal(t, int(sqlitefile.LockWait.Milliseconds()), busyTimeout)
			var journalMode string
			require.NoError(t, db.QueryRow("PRAGMA journal_mode").Scan(&journalMode))
			assert.Equal(t, "wal", journalMode)
			var foreignKeys int
			require.NoError(t, db.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys))
			assert.Equal(t, 1, foreignKeys)

			_, err = db.Exec("CREATE TABLE kept (v TEXT); INSERT INTO kept (v) VALUES ('durable')")
			require.NoError(t, err)
			require.NoError(t, db.Close())

			reopened, err := sqlite.OpenDB(path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = reopened.Close() })
			var v string
			require.NoError(t, reopened.QueryRow("SELECT v FROM kept").Scan(&v))
			assert.Equal(t, "durable", v)

			if runtime.GOOS != "windows" {
				info, err := os.Stat(file)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			}
		})
	}

	t.Run("driver params in the query still apply", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "business.db")
		db, err := sqlite.OpenDB(file + "?mode=memory&_pragma=synchronous(OFF)&k=v")
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		requireMainDatabaseIsFile(t, db, file)
		var synchronous, busyTimeout int
		require.NoError(t, db.QueryRow("PRAGMA synchronous").Scan(&synchronous))
		assert.Equal(t, 0, synchronous, "the _pragma from the configured query is applied")
		require.NoError(t, db.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout))
		assert.Equal(t, int(sqlitefile.LockWait.Milliseconds()), busyTimeout)

		_, err = sqlite.OpenDB(filepath.Join(t.TempDir(), "txlock.db") + "?_txlock=bogus")
		assert.Error(t, err, "an invalid driver param in the query still reaches the driver")
	})

	t.Run("file URI with mode=memory stays in memory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "memory.db")
		db, err := sqlite.OpenDB("file:" + file + "?mode=memory&k=v")
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		assert.Equal(t, 1, db.Stats().MaxOpenConnections, "an in-memory pool is pinned")
		var seq int
		var schema, dbFile string
		require.NoError(t, db.QueryRow("PRAGMA database_list").Scan(&seq, &schema, &dbFile))
		assert.Empty(t, dbFile, "SQLite reports no file for an in-memory database")
		_, err = os.Stat(file)
		assert.True(t, os.IsNotExist(err), "no file is created for an in-memory database")
	})
}

// requireMainDatabaseIsFile asserts that SQLite opened db's main database on
// file, not in memory.
func requireMainDatabaseIsFile(t *testing.T, db *sql.DB, file string) {
	t.Helper()
	var seq int
	var schema, dbFile string
	require.NoError(t, db.QueryRow("PRAGMA database_list").Scan(&seq, &schema, &dbFile))
	require.Equal(t, "main", schema)
	require.NotEmpty(t, dbFile, "SQLite opened the database in memory")
	got, err := os.Stat(dbFile)
	require.NoError(t, err)
	want, err := os.Stat(file)
	require.NoError(t, err)
	require.True(t, os.SameFile(want, got), "SQLite opened %s, want %s", dbFile, file)
}

// TestSQLiteProvider_BarePathQueryIsDurable verifies that a configured bare path
// with a query, opened through the provider's store constructor (openAndInit),
// is a durable file: a tenant written through one store is read back by a
// second store on the same path after the first is closed, and the file named
// before the "?" exists on disk.
func TestSQLiteProvider_BarePathQueryIsDurable(t *testing.T) {
	ctx := context.Background()
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)

	for name, query := range barePathQueries {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "business.db")
			config := map[string]interface{}{"path": file + query}

			first, err := p.CreateTenantStore(config)
			require.NoError(t, err)
			require.NoError(t, first.CreateTenant(ctx, &business.TenantData{
				ID:     "durable-tenant",
				Name:   "Durable",
				Status: business.TenantStatusActive,
			}))
			require.NoError(t, first.Close())

			second, err := p.CreateTenantStore(config)
			require.NoError(t, err)
			t.Cleanup(func() { _ = second.Close() })
			got, err := second.GetTenant(ctx, "durable-tenant")
			require.NoError(t, err)
			assert.Equal(t, "Durable", got.Name)

			info, err := os.Stat(file)
			require.NoError(t, err, "the database must be a file on disk")
			assert.True(t, info.Mode().IsRegular())
		})
	}
}

// TestAvailable_BarePathQueryChecksFileDirectory verifies that Available checks
// a bare path with a query as the file openDB opens, the name before the "?":
// available when that file's directory exists and is writable, not available
// when it is missing.
func TestAvailable_BarePathQueryChecksFileDirectory(t *testing.T) {
	for name, query := range barePathQueries {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()

			avail, err := sqlite.NewSQLiteProvider(filepath.Join(root, "business.db") + query).Available()
			assert.NoError(t, err)
			assert.True(t, avail, "the file's directory exists and is writable")

			avail, err = sqlite.NewSQLiteProvider(filepath.Join(root, "missing", "business.db") + query).Available()
			assert.Error(t, err)
			assert.False(t, avail, "the file's directory does not exist")
		})
	}
}

// TestAvailable_FileURIChecksFileDirectory verifies that Available checks a
// "file:" URI path at the directory of the file SQLite opens, the name after
// "file:" and before the query, not at a directory that keeps the "file:"
// prefix. A directory named "mode=memory" does not make the URI in memory: the
// provider is available, and a store opened on the same path creates the file
// there. A missing directory in "file:" form is still not available.
func TestAvailable_FileURIChecksFileDirectory(t *testing.T) {
	for name, query := range map[string]string{
		"no query":     "",
		"cache=shared": "?cache=shared",
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "mode=memory")
			require.NoError(t, os.Mkdir(dir, 0o700))
			file := filepath.Join(dir, "x.db")
			uri := "file:" + filepath.ToSlash(file) + query

			avail, err := sqlite.NewSQLiteProvider(uri).Available()
			require.NoError(t, err)
			assert.True(t, avail, "the file's directory exists and is writable")

			store, err := sqlite.NewSQLiteProvider(uri).CreateTenantStore(map[string]interface{}{"path": uri})
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			info, err := os.Stat(file)
			require.NoError(t, err, "Available checked the directory the store creates its file in")
			assert.True(t, info.Mode().IsRegular())

			missing := "file:" + filepath.ToSlash(filepath.Join(dir, "missing", "x.db")) + query
			avail, err = sqlite.NewSQLiteProvider(missing).Available()
			assert.Error(t, err)
			assert.False(t, avail, "the file's directory does not exist")
		})
	}
}

// TestAvailable_TrailingSeparatorDottedDirectoryIsTheDirectory verifies that
// a path ending in a separator names a directory even when its last element
// has a dot ("store.d/"): Available checks that directory, not its parent, in
// bare and "file:" form.
func TestAvailable_TrailingSeparatorDottedDirectoryIsTheDirectory(t *testing.T) {
	for name, prefix := range map[string]string{"bare": "", "file URI": "file:"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "store.d")
			path := func() string { return prefix + filepath.ToSlash(dir) + "/" }

			avail, err := sqlite.NewSQLiteProvider(path()).Available()
			assert.Error(t, err)
			assert.False(t, avail, "the directory is missing, though its parent exists")

			require.NoError(t, os.Mkdir(dir, 0o700))
			avail, err = sqlite.NewSQLiteProvider(path()).Available()
			require.NoError(t, err)
			assert.True(t, avail, "the directory exists and is writable")
		})
	}
}

// TestSQLiteProvider_ClusterCapable_False verifies SQLite is not cluster-capable.
func TestSQLiteProvider_ClusterCapable_False(t *testing.T) {
	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	assert.False(t, p.ClusterCapable(), "SQLiteProvider must not be cluster-capable (single-file DB cannot serve as shared state across controller nodes)")
}

// TestSQLiteSchema_NoClientTenantTables verifies that a fresh store, opened with
// the provider's real schema, creates neither the client_tenants nor the
// admin_consent_requests table.
func TestSQLiteSchema_NoClientTenantTables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "schema.db")

	p, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	store, err := p.CreateTenantStore(map[string]interface{}{"path": dbPath})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	db, err := sql.Open("sqlite", dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	var tableCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'`).Scan(&tableCount))
	require.Greater(t, tableCount, 0, "precondition: the provider schema must have been applied")

	for _, table := range []string{"client_tenants", "admin_consent_requests"} {
		var n int
		require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = ?`, table).Scan(&n))
		assert.Zero(t, n, "table %s must not be created", table)
	}
}
