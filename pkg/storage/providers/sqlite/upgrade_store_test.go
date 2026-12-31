// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// newTestUpgradeStore creates a file-backed SQLiteUpgradeStore for tests using a
// t.TempDir() path so the DB is cleaned up automatically.
func newTestUpgradeStore(t *testing.T) *SQLiteUpgradeStore {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "upgrade_test.db")
	store, err := NewUpgradeStoreSQLFromDSN("file:" + dbPath)
	require.NoError(t, err)
	require.NoError(t, store.Initialize(context.Background()))
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// testUpgradeRecord returns an UpgradeRecord with all mandatory fields populated.
func testUpgradeRecord(id string) *business.UpgradeRecord {
	return &business.UpgradeRecord{
		ID:        id,
		StewardID: "steward-" + id,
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
		BundleSignature: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
		CreatedAt:       time.Now().UTC().Truncate(time.Second),
		OperationNonce:  []byte{0xde, 0xad, 0xbe, 0xef},
		DispatchedAt:    time.Now().UTC().Truncate(time.Second),
	}
}

func TestUpgradeStore_CreateAndGet(t *testing.T) {
	store := newTestUpgradeStore(t)
	ctx := context.Background()

	rec := testUpgradeRecord("upg-001")
	require.NoError(t, store.CreateUpgrade(ctx, rec))

	got, err := store.GetUpgrade(ctx, "upg-001")
	require.NoError(t, err)

	assert.Equal(t, rec.ID, got.ID)
	assert.Equal(t, rec.StewardID, got.StewardID)
	assert.Equal(t, rec.TenantID, got.TenantID)
	assert.Equal(t, rec.Version, got.Version)
	assert.Equal(t, rec.Platform, got.Platform)
	assert.Equal(t, rec.Arch, got.Arch)
	assert.Equal(t, rec.SHA256, got.SHA256)
	assert.Equal(t, rec.Status, got.Status)
	assert.Equal(t, rec.InitiatedBy.Subject, got.InitiatedBy.Subject)
	assert.Equal(t, rec.InitiatedBy.TenantID, got.InitiatedBy.TenantID)
	assert.Equal(t, rec.InitiatedBy.AuthMethod, got.InitiatedBy.AuthMethod)
	assert.Equal(t, rec.Publisher, got.Publisher)
	assert.Equal(t, rec.SignatureDigest, got.SignatureDigest)
	assert.Equal(t, rec.BundleSignature, got.BundleSignature)
	assert.Equal(t, rec.OperationNonce, got.OperationNonce)
	assert.Equal(t, rec.ErrorMessage, got.ErrorMessage)
	assert.Nil(t, got.CompletedAt)
	assert.False(t, got.CreatedAt.IsZero(), "CreatedAt should be set")
	assert.False(t, got.DispatchedAt.IsZero(), "DispatchedAt should be set")
}

func TestUpgradeStore_GetUpgrade_NotFound(t *testing.T) {
	store := newTestUpgradeStore(t)
	_, err := store.GetUpgrade(context.Background(), "does-not-exist")
	assert.ErrorIs(t, err, business.ErrUpgradeNotFound)
}

func TestUpgradeStore_UpdateStatus(t *testing.T) {
	store := newTestUpgradeStore(t)
	ctx := context.Background()

	rec := testUpgradeRecord("upg-upd")
	require.NoError(t, store.CreateUpgrade(ctx, rec))

	require.NoError(t, store.UpdateUpgradeStatus(ctx, "upg-upd", business.UpgradeStatusDownloaded, ""))

	got, err := store.GetUpgrade(ctx, "upg-upd")
	require.NoError(t, err)
	assert.Equal(t, business.UpgradeStatusDownloaded, got.Status)
	assert.Nil(t, got.CompletedAt, "completed_at should remain nil for non-terminal status")
}

func TestUpgradeStore_UpdateStatus_TerminalSetsCompletedAt(t *testing.T) {
	store := newTestUpgradeStore(t)
	ctx := context.Background()

	rec := testUpgradeRecord("upg-terminal")
	require.NoError(t, store.CreateUpgrade(ctx, rec))

	require.NoError(t, store.UpdateUpgradeStatus(ctx, "upg-terminal", business.UpgradeStatusFailed, "binary checksum mismatch"))

	got, err := store.GetUpgrade(ctx, "upg-terminal")
	require.NoError(t, err)
	assert.Equal(t, business.UpgradeStatusFailed, got.Status)
	assert.Equal(t, "binary checksum mismatch", got.ErrorMessage)
	require.NotNil(t, got.CompletedAt, "completed_at must be set for terminal status")
	assert.False(t, got.CompletedAt.IsZero())
}

func TestUpgradeStore_UpdateStatus_NotFound(t *testing.T) {
	store := newTestUpgradeStore(t)
	err := store.UpdateUpgradeStatus(context.Background(), "ghost", business.UpgradeStatusFailed, "")
	assert.ErrorIs(t, err, business.ErrUpgradeNotFound)
}

func TestUpgradeStore_CreateUpgrade_MissingSignature(t *testing.T) {
	store := newTestUpgradeStore(t)
	ctx := context.Background()

	rec := testUpgradeRecord("upg-nosig")
	rec.BundleSignature = nil
	err := store.CreateUpgrade(ctx, rec)
	assert.Error(t, err, "CreateUpgrade must reject nil BundleSignature")

	rec.BundleSignature = []byte{}
	err = store.CreateUpgrade(ctx, rec)
	assert.Error(t, err, "CreateUpgrade must reject empty BundleSignature")
}

func TestUpgradeStore_ListBySteward(t *testing.T) {
	store := newTestUpgradeStore(t)
	ctx := context.Background()

	r1 := testUpgradeRecord("upg-a")
	r1.StewardID = "steward-target"
	r1.CreatedAt = time.Now().UTC().Add(-2 * time.Second).Truncate(time.Second)
	require.NoError(t, store.CreateUpgrade(ctx, r1))

	r2 := testUpgradeRecord("upg-b")
	r2.StewardID = "steward-target"
	r2.CreatedAt = time.Now().UTC().Truncate(time.Second)
	require.NoError(t, store.CreateUpgrade(ctx, r2))

	other := testUpgradeRecord("upg-other")
	other.StewardID = "steward-other"
	require.NoError(t, store.CreateUpgrade(ctx, other))

	results, err := store.ListUpgradesBySteward(ctx, "steward-target")
	require.NoError(t, err)
	require.Len(t, results, 2)
	// Most recent first.
	assert.Equal(t, "upg-b", results[0].ID)
	assert.Equal(t, "upg-a", results[1].ID)
}

func TestUpgradeStore_ListBySteward_Empty(t *testing.T) {
	store := newTestUpgradeStore(t)
	results, err := store.ListUpgradesBySteward(context.Background(), "no-such-steward")
	require.NoError(t, err)
	assert.Empty(t, results)
}

func TestUpgradeStore_ListByTenant(t *testing.T) {
	store := newTestUpgradeStore(t)
	ctx := context.Background()

	r1 := testUpgradeRecord("upg-ta")
	r1.TenantID = "tenant-target"
	r1.CreatedAt = time.Now().UTC().Add(-2 * time.Second).Truncate(time.Second)
	require.NoError(t, store.CreateUpgrade(ctx, r1))

	r2 := testUpgradeRecord("upg-tb")
	r2.TenantID = "tenant-target"
	r2.CreatedAt = time.Now().UTC().Truncate(time.Second)
	require.NoError(t, store.CreateUpgrade(ctx, r2))

	other := testUpgradeRecord("upg-other-tenant")
	other.TenantID = "tenant-other"
	require.NoError(t, store.CreateUpgrade(ctx, other))

	results, err := store.ListUpgradesByTenant(ctx, "tenant-target")
	require.NoError(t, err)
	require.Len(t, results, 2)
	// Most recent first.
	assert.Equal(t, "upg-tb", results[0].ID)
	assert.Equal(t, "upg-ta", results[1].ID)
}

func TestUpgradeStore_ListByTenant_Empty(t *testing.T) {
	store := newTestUpgradeStore(t)
	results, err := store.ListUpgradesByTenant(context.Background(), "no-such-tenant")
	require.NoError(t, err)
	assert.Empty(t, results)
}

func TestUpgradeStore_Initialize_Idempotent(t *testing.T) {
	store := newTestUpgradeStore(t)
	// Initialize was already called in newTestUpgradeStore; calling again must not error.
	assert.NoError(t, store.Initialize(context.Background()))
	assert.NoError(t, store.Initialize(context.Background()))
}

func TestUpgradeStore_HealthCheck(t *testing.T) {
	store := newTestUpgradeStore(t)
	assert.NoError(t, store.HealthCheck(context.Background()))
}

// TestUpgradeStore_DurabilityAcrossRestart is the regression test for Issue #2464.
// It closes a store, reopens a new store against the same DSN (simulating a controller
// restart), and verifies that records created before the close are still readable.
func TestUpgradeStore_DurabilityAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "upgrade_persist.db")
	dsn := "file:" + dbPath
	ctx := context.Background()

	// First "controller instance": create a record and close.
	store1, err := NewUpgradeStoreSQLFromDSN(dsn)
	require.NoError(t, err)
	require.NoError(t, store1.Initialize(ctx))

	rec := testUpgradeRecord("upg-persist")
	require.NoError(t, store1.CreateUpgrade(ctx, rec))
	require.NoError(t, store1.UpdateUpgradeStatus(ctx, "upg-persist", business.UpgradeStatusDownloaded, ""))
	require.NoError(t, store1.Close())

	// Second "controller instance": reopen and verify the record survived.
	store2, err := NewUpgradeStoreSQLFromDSN(dsn)
	require.NoError(t, err)
	require.NoError(t, store2.Initialize(ctx))
	defer func() { _ = store2.Close() }()

	got, err := store2.GetUpgrade(ctx, "upg-persist")
	require.NoError(t, err, "upgrade record must survive a controller restart (SQLite durability)")
	assert.Equal(t, "upg-persist", got.ID)
	assert.Equal(t, business.UpgradeStatusDownloaded, got.Status)
	assert.Equal(t, rec.BundleSignature, got.BundleSignature)
	assert.Equal(t, rec.Publisher, got.Publisher)

	// ListBySteward must also return the record.
	list, err := store2.ListUpgradesBySteward(ctx, rec.StewardID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "upg-persist", list[0].ID)
}

// TestUpgradeStore_Contract runs the shared UpgradeStore contract against the
// SQLite store.
func TestUpgradeStore_Contract(t *testing.T) {
	business.UpgradeStoreContract(t, newTestUpgradeStore(t))
}

// TestSQLiteProvider_CreateUpgradeStore proves the provider creator returns an
// initialised, durable store: a record written through one creator handle is
// readable through a second one on the same file.
func TestSQLiteProvider_CreateUpgradeStore(t *testing.T) {
	cfg := map[string]interface{}{"path": filepath.Join(t.TempDir(), "creator.db")}
	provider := &SQLiteProvider{}
	ctx := context.Background()

	first, err := provider.CreateUpgradeStore(cfg)
	require.NoError(t, err)
	rec := testUpgradeRecord("upg-creator")
	require.NoError(t, first.CreateUpgrade(ctx, rec))
	require.NoError(t, first.Close())

	second, err := provider.CreateUpgradeStore(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	got, err := second.GetUpgrade(ctx, "upg-creator")
	require.NoError(t, err)
	assert.Equal(t, rec.BundleSignature, got.BundleSignature)
}

// TestSQLiteProvider_CreateUpgradeStore_OpenFailure proves an unopenable path is
// reported rather than swallowed, so the manager never holds a half-open store.
func TestSQLiteProvider_CreateUpgradeStore_OpenFailure(t *testing.T) {
	// A directory can never be opened as a SQLite database file.
	store, err := (&SQLiteProvider{}).CreateUpgradeStore(map[string]interface{}{"path": t.TempDir()})
	require.Error(t, err)
	assert.Nil(t, store)
}

// TestUpgradeStore_BusyTimeoutOnEveryPooledConnection holds several pooled
// connections at once and reads busy_timeout on each. A pragma set by one Exec
// reaches only the connection that ran it; every connection the pool opens must
// carry the lock wait.
func TestUpgradeStore_BusyTimeoutOnEveryPooledConnection(t *testing.T) {
	const connCount = 4
	store := newTestUpgradeStore(t)
	ctx := context.Background()

	conns := make([]*sql.Conn, 0, connCount)
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	for i := 0; i < connCount; i++ {
		c, err := store.db.Conn(ctx)
		require.NoError(t, err)
		conns = append(conns, c)
	}
	for i, c := range conns {
		var timeout int
		require.NoError(t, c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout))
		assert.Equal(t, int(sqlitefile.LockWait.Milliseconds()), timeout, "connection %d busy_timeout", i)
	}
}

// TestUpgradeStore_WriteWaitsForWriteLock holds the write lock from a second,
// independent pool while several goroutines write through the store. Every
// write must wait for the lock and succeed once it is released, not fail at once
// with SQLITE_BUSY.
func TestUpgradeStore_WriteWaitsForWriteLock(t *testing.T) {
	const writers = 8
	dbPath := filepath.Join(t.TempDir(), "upgrade_lock.db")
	store, err := NewUpgradeStoreSQLFromDSN("file:" + dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	require.NoError(t, store.Initialize(ctx))

	locker, err := sql.Open("sqlite", "file:"+dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = locker.Close() })
	lockConn, err := locker.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lockConn.Close() })
	_, err = lockConn.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)

	errs := make(chan error, writers)
	var wg sync.WaitGroup
	want := make([]string, 0, writers)
	for i := 0; i < writers; i++ {
		id := fmt.Sprintf("upg-lock-%d", i)
		want = append(want, id)
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			errs <- store.CreateUpgrade(ctx, testUpgradeRecord(id))
		}(id)
	}

	// A writer holds a pooled connection while it waits for the lock, so the
	// lock is released only after all of them are inside their write.
	allWaiting := assert.Eventually(t, func() bool { return store.db.Stats().InUse == writers },
		10*time.Second, 5*time.Millisecond, "writers did not all wait for the write lock")
	time.Sleep(200 * time.Millisecond)
	if allWaiting {
		assert.Equal(t, writers, store.db.Stats().InUse, "a writer returned while the write lock was held")
	}
	_, err = lockConn.ExecContext(ctx, "ROLLBACK")
	require.NoError(t, err)
	require.NoError(t, lockConn.Close())

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("writers did not finish after the write lock was released")
	}
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}

	list, err := store.ListUpgradesByTenant(ctx, "tenant-1")
	require.NoError(t, err)
	assert.ElementsMatch(t, want, upgradeIDs(list))
}

// inMemoryUpgradeStoreConfigs are the two provider configs that open an
// in-memory database: no path (getPath answers ":memory:", so the DSN is
// "file::memory:") and a named mode=memory path.
func inMemoryUpgradeStoreConfigs() map[string]map[string]interface{} {
	return map[string]map[string]interface{}{
		"no path":          {},
		"mode=memory path": {"path": "file:upgrade-store-test?mode=memory"},
	}
}

// TestSQLiteProvider_CreateUpgradeStore_InMemory runs the shared contract against
// the store the provider creates on an in-memory database. SQLite gives every
// pooled connection to such a DSN its own empty database, so the pool must be
// pinned to one connection.
func TestSQLiteProvider_CreateUpgradeStore_InMemory(t *testing.T) {
	for name, cfg := range inMemoryUpgradeStoreConfigs() {
		t.Run(name, func(t *testing.T) {
			created, err := (&SQLiteProvider{}).CreateUpgradeStore(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = created.Close() })
			store, ok := created.(*SQLiteUpgradeStore)
			require.True(t, ok, "CreateUpgradeStore returned %T", created)
			assert.Equal(t, 1, store.db.Stats().MaxOpenConnections)
			// business.UpgradeStoreContract calls Initialize (idempotent) and Close itself.
			business.UpgradeStoreContract(t, store)
		})
	}
}

// TestSQLiteProvider_CreateUpgradeStore_InMemory_ConcurrentReads lists and reads
// records from several goroutines at once on an in-memory database. Every call
// must see the one database the store created its table in.
func TestSQLiteProvider_CreateUpgradeStore_InMemory_ConcurrentReads(t *testing.T) {
	const (
		recordCount = 4
		workers     = 8
		iterations  = 25
	)
	for name, cfg := range inMemoryUpgradeStoreConfigs() {
		t.Run(name, func(t *testing.T) {
			store, err := (&SQLiteProvider{}).CreateUpgradeStore(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			ctx := context.Background()

			now := time.Now().UTC().Truncate(time.Second)
			for i := 0; i < recordCount; i++ {
				rec := testUpgradeRecord(fmt.Sprintf("mem-upg-%d", i))
				rec.StewardID = "steward-mem"
				rec.CreatedAt = now.Add(time.Duration(i) * time.Second)
				require.NoError(t, store.CreateUpgrade(ctx, rec))
			}

			errs := make(chan error, workers)
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					errs <- inMemoryUpgradeReadWorkload(ctx, store, w, iterations, recordCount)
				}(w)
			}
			// A store that runs a statement under open rows waits on its one
			// connection for ever; fail instead of hanging to the package timeout.
			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(time.Minute):
				t.Fatal("workers did not finish: a store call is waiting on the single in-memory connection")
			}
			close(errs)
			for err := range errs {
				require.NoError(t, err)
			}
		})
	}
}

// inMemoryUpgradeReadWorkload is one goroutine of the concurrent read test: it
// lists the records by tenant and by steward and reads one record, and returns
// the first error or the first read that does not show every record.
func inMemoryUpgradeReadWorkload(ctx context.Context, store business.UpgradeStore, worker, iterations, recordCount int) error {
	want := make([]string, 0, recordCount)
	for i := 0; i < recordCount; i++ {
		want = append(want, fmt.Sprintf("mem-upg-%d", i))
	}
	for i := 0; i < iterations; i++ {
		byTenant, err := store.ListUpgradesByTenant(ctx, "tenant-1")
		if err != nil {
			return fmt.Errorf("ListUpgradesByTenant: %w", err)
		}
		if err := sameIDs(want, upgradeIDs(byTenant)); err != nil {
			return fmt.Errorf("ListUpgradesByTenant: %w", err)
		}
		bySteward, err := store.ListUpgradesBySteward(ctx, "steward-mem")
		if err != nil {
			return fmt.Errorf("ListUpgradesBySteward: %w", err)
		}
		if err := sameIDs(want, upgradeIDs(bySteward)); err != nil {
			return fmt.Errorf("ListUpgradesBySteward: %w", err)
		}
		id := want[(worker+i)%recordCount]
		got, err := store.GetUpgrade(ctx, id)
		if err != nil {
			return fmt.Errorf("GetUpgrade %s: %w", id, err)
		}
		if got.ID != id {
			return fmt.Errorf("GetUpgrade %s returned %s", id, got.ID)
		}
	}
	return nil
}

func upgradeIDs(records []*business.UpgradeRecord) []string {
	ids := make([]string, 0, len(records))
	for _, r := range records {
		ids = append(ids, r.ID)
	}
	return ids
}

func sameIDs(want, got []string) error {
	w, g := slices.Sorted(slices.Values(want)), slices.Sorted(slices.Values(got))
	if !slices.Equal(w, g) {
		return fmt.Errorf("got IDs %v, want %v", g, w)
	}
	return nil
}

// TestUpgradeStore_InitializeAddsPreviousVersion proves a database file whose
// upgrade_records table has no previous_version column gains it on Initialize,
// reads its old record with an empty previous version and stores a new one.
func TestUpgradeStore_InitializeAddsPreviousVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old_upgrades.db")
	old, err := openDB(path)
	require.NoError(t, err)
	_, err = old.Exec(`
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
)`)
	require.NoError(t, err)
	_, err = old.Exec(`
INSERT INTO upgrade_records (id, steward_id, tenant_id, version, platform, arch, sha256, status,
    initiated_by_subject, initiated_by_tenant, initiated_by_auth_method,
    publisher, signature_digest, bundle_signature, created_at, dispatched_at)
VALUES ('old-upgrade', 'steward-old', 'tenant-old', 'v1.0.0', 'linux', 'amd64', 'abc', 'committed',
    'operator', 'tenant-old', 'mtls', 'cfgms', 'sha256:cafe', x'cafe',
    '2026-12-01T10:00:00Z', '2026-12-01T10:00:00Z')`)
	require.NoError(t, err)
	require.NoError(t, old.Close())

	store, err := NewUpgradeStoreSQLFromDSN(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	require.NoError(t, store.Initialize(ctx))
	require.NoError(t, store.Initialize(ctx))

	got, err := store.GetUpgrade(ctx, "old-upgrade")
	require.NoError(t, err)
	assert.Equal(t, "v1.0.0", got.Version)
	assert.Empty(t, got.PreviousVersion)

	rec := testUpgradeRecord("new-upgrade")
	rec.PreviousVersion = "v1.0.0"
	require.NoError(t, store.CreateUpgrade(ctx, rec))
	got, err = store.GetUpgrade(ctx, "new-upgrade")
	require.NoError(t, err)
	assert.Equal(t, "v1.0.0", got.PreviousVersion)
}
