// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package sqlite implements the SQLite storage provider for CFGMS business data.
//
// This is the default OSS backend for the business-data tier (ADR-003).
// It uses modernc.org/sqlite, a pure-Go port of SQLite, which builds with
// CGO_ENABLED=0 and cross-compiles cleanly to all steward platforms.
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (CGO-free)

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// Compile-time assertions that SQLiteProvider satisfies the required interfaces.
var (
	_ interfaces.StorageProvider     = (*SQLiteProvider)(nil)
	_ interfaces.BusinessStoreOpener = (*SQLiteProvider)(nil)
	// The optional store-creator extensions are wired through a type assertion,
	// so a missing method silently leaves the store nil rather than failing the
	// build at the call site (Issue #3755).
	_ interfaces.NonceStoreCreator   = (*SQLiteProvider)(nil)
	_ interfaces.RoutingStoreCreator = (*SQLiteProvider)(nil)

	// SQLite holds steward upgrade records in its own file (Issue #5977).
	_ interfaces.UpgradeStoreCreator = (*SQLiteProvider)(nil)
	// SQLite holds batch jobs in its own connection for a single node (Issue #6568).
	_ interfaces.BatchJobStoreCreator = (*SQLiteProvider)(nil)
	// SQLite holds the logs of the stewards in a file of their own (Epic #7443).
	_ interfaces.LogStoreCreator = (*SQLiteProvider)(nil)
)

// SQLiteProvider implements the StorageProvider interface using SQLite for persistence.
// It is the default OSS backend for all business-data stores.
type SQLiteProvider struct {
	// basePath is an optional directory used by Available() to verify writability.
	// The registered provider (from init()) leaves basePath empty, which means
	// Available() always returns true (the SQLite library is present).
	basePath string
}

// NewSQLiteProvider creates a provider that checks the given directory for writability.
func NewSQLiteProvider(basePath string) *SQLiteProvider {
	return &SQLiteProvider{basePath: basePath}
}

// Name returns the provider name used for registration and lookup.
func (p *SQLiteProvider) Name() string { return "sqlite" }

// Description returns a human-readable description of the provider.
func (p *SQLiteProvider) Description() string {
	return "SQLite business-data provider — OSS default for tenants, RBAC, audit, sessions, and registration tokens"
}

// GetVersion returns the provider version.
func (p *SQLiteProvider) GetVersion() string { return "1.0.0" }

// GetCapabilities describes what this provider supports.
func (p *SQLiteProvider) GetCapabilities() interfaces.ProviderCapabilities {
	return interfaces.ProviderCapabilities{
		SupportsTransactions:   true,
		SupportsVersioning:     false,
		SupportsFullTextSearch: false,
		SupportsEncryption:     false,
		SupportsCompression:    false,
		SupportsReplication:    false,
		SupportsSharding:       false,
		MaxBatchSize:           500,
		MaxConfigSize:          10 * 1024 * 1024, // 10 MB
		MaxAuditRetentionDays:  3650,             // 10 years
	}
}

// ClusterCapable returns true if this provider can serve as shared state across
// multiple CFGMS controller nodes in cluster mode.
func (p *SQLiteProvider) ClusterCapable() bool { return false }

// Available reports whether the SQLite library is usable and, when basePath is set,
// whether that directory exists and is writable.
//
// For an in-memory path it always returns true: ":memory:", a "file:" URI with
// the name ":memory:" (for example "file::memory:?cache=shared"), or a "file:"
// URI whose last mode= query parameter is exactly "memory" (for example
// "file:x?mode=memory"). sqlitefile.IsMemoryDSN decides, the same rule openDB
// uses. Every other path is a file path, including one that holds the text
// "mode=memory" elsewhere (a directory name, a bare path's query): its directory
// must exist and be writable. That directory is the one of
// sqlitefile.FilePath(basePath): for a bare path the name before its first "?",
// for a "file:" URI the name SQLite opens (the authority dropped, cut at the
// first "?" or "#", %XX decoded), the file sqlitefile.Prepare creates for it.
// For a non-existent path, or a "file:" URI that sqlitefile.Prepare refuses (an
// authority other than localhost, a name that decodes to a NUL byte; FilePath
// is then ""), it returns false.
func (p *SQLiteProvider) Available() (bool, error) {
	if p.basePath == "" {
		return true, nil // library is available; no specific path to verify
	}

	// In-memory databases are always available
	if sqlitefile.IsMemoryDSN(p.basePath) {
		return true, nil
	}

	// The file SQLite opens: for a "file:" URI read as SQLite reads it, for a
	// bare path the name before the first "?" (see splitBarePath).
	name := sqlitefile.FilePath(p.basePath)
	// FilePath is cleaned, which drops a trailing separator; a name that ends
	// in one (before any query) is a directory whatever its last element's
	// extension, as in "/var/lib/cfgms.d/".
	beforeQuery, _, _ := strings.Cut(p.basePath, "?")
	namesDir := strings.HasSuffix(beforeQuery, "/") || strings.HasSuffix(beforeQuery, string(filepath.Separator))
	dir := name
	if ext := filepath.Ext(name); ext != "" && !namesDir {
		// basePath looks like a file path — check its parent directory
		dir = filepath.Dir(name)
	}

	info, err := os.Stat(dir)
	if err != nil {
		return false, fmt.Errorf("sqlite: directory %s does not exist or is not accessible: %w", dir, err)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("sqlite: %s is not a directory", dir)
	}

	// Probe write access with a temporary marker file
	probe := filepath.Join(dir, ".cfgms_sqlite_probe")
	// #nosec G304 -- dir is the validated administrator-configured SQLite
	// storage directory and probe is a fixed temporary filename beneath it.
	f, err := os.Create(probe)
	if err != nil {
		return false, fmt.Errorf("sqlite: directory %s is not writable: %w", dir, err)
	}
	_ = f.Close()
	_ = os.Remove(probe)

	return true, nil
}

// openDB opens (or creates) a SQLite database at path and enables WAL mode and foreign keys.
//
// Pragmas are passed via DSN _pragma=name(value) tokens rather than db.Exec
// because database/sql maintains a connection pool — db.Exec runs on one
// pool connection and the pragma never propagates to siblings. Under
// concurrent load (TestSQLite_TwoStoreInstances_ConcurrentWrites_NoCorruption
// hit this on Windows CI) a sibling connection without busy_timeout would
// return SQLITE_BUSY immediately on lock contention, defeating the 5s
// retry budget. modernc.org/sqlite applies _pragma= tokens at every
// connection open via its ConnectionHook, so every pool connection ends
// up with the pragmas applied.
//
// Pragma order in the DSN matters: busy_timeout MUST appear before
// journal_mode=WAL because the journal-mode change itself can hit BUSY
// under contention, and SQLite only honors busy_timeout once it's set.
// On a fresh DB this is irrelevant; on a contended one it's the
// difference between "WAL set up correctly" and "second opener crashes
// at openAndInit" (the Linux CI failure mode in
// TestSQLite_TwoProcesses_ConcurrentWrites_NoCorruption).
func openDB(path string) (*sql.DB, error) {
	// busy_timeout 15s (was 5s): TestSQLite_TwoProcesses_ConcurrentWrites
	// occasionally failed on Windows CI runners with SQLITE_BUSY mid-loop
	// (e.g. iter 25 of 500). The 5s budget was sometimes exhausted by a
	// single contended commit on CI's I/O. 15s is still small relative to
	// real-world controller batch commits and gives Windows CI's I/O
	// variance enough headroom without hiding genuine deadlocks (those
	// would still surface after 15s).
	// File-backed databases use WAL for genuine multi-connection concurrency.
	const filePragmas = "_pragma=busy_timeout(15000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(on)"
	// In-memory databases are pinned to a single connection (pinToOneConnection), so
	// neither WAL nor shared-cache buys anything: one connection can never
	// contend with itself. Shared-cache in-memory is actively harmful — it
	// routes every statement through the pure-Go driver's process-global
	// shared-cache lock manager, whose lock-ordering can wedge a CREATE
	// TABLE/INDEX in VDBE exec indefinitely when many parallel tests are
	// initialising their own memory schemas at once. busy_timeout does not
	// cover that wait, so the transaction never completes and the test binary
	// hangs to its timeout (Issue #2967: schema.go initialiseSchema hang seen
	// in features/controller/api). A private, single-connection memory DB with
	// the default rollback journal removes the shared-cache lock manager from
	// the picture entirely while preserving per-pool isolation and data sharing
	// across all stores that hold the same *sql.DB.
	const memPragmas = "_pragma=busy_timeout(15000)&_pragma=foreign_keys(on)"

	// In memory exactly when SQLite would open path in memory (see
	// sqlitefile.IsMemoryDSN); any other path, whatever text it holds, is a file.
	inMemory := sqlitefile.IsMemoryDSN(path)

	var dsn string
	switch {
	case inMemory:
		// Collapse every in-memory request (":memory:" or a named
		// "file:...?mode=memory[&cache=shared]" DSN) to a private, unnamed
		// memory DB. The single pinned connection means each pool owns exactly
		// one private database that lives for the pool's lifetime; the caller's
		// name only ever served to distinguish shared caches, which no longer
		// exist here, so dropping it is safe and isolation becomes automatic.
		dsn = "file::memory:?" + memPragmas
	case strings.HasPrefix(path, "file:"):
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		dsn = path + sep + filePragmas
	default:
		// A bare path is a plain file name, not a URI. Its query is not handed
		// to SQLite whole: with "file:" in front it would become URI parameters
		// (a "mode=memory" there would open a private memory database the
		// pool is not pinned for) and would swallow the first pragma.
		name, driverParams := splitBarePath(path)
		dsn = "file:" + name + "?" + strings.Join(append(driverParams, filePragmas), "&")
	}

	if err := sqlitefile.Prepare(dsn); err != nil {
		return nil, fmt.Errorf("sqlite: failed to open %s: %w", path, err)
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite: failed to open %s: %w", path, err)
	}

	// File-backed databases keep the default pool (WAL gives real concurrency).
	if inMemory {
		pinToOneConnection(db)
	}

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: failed to ping %s: %w", path, err)
	}
	return db, nil
}

// splitBarePath splits a bare (not "file:") configured path the way the driver
// reads a bare name: name is the file, the text before the first "?"; of the
// query it keeps only the parameters the driver itself applies (keys that start
// with "_", such as _pragma and _txlock, and vfs), in their order. The driver
// ignores SQLite's own URI parameters (mode, cache, immutable, ...) in a bare
// name's query, and sqlitefile.IsMemoryDSN calls a bare path a file whatever its
// query holds, so they are dropped. The kept params come before openDB's own
// pragmas, as they do in a "file:" URI path's DSN. openDB opens name with
// driverParams and Available checks the directory of the same name (through
// sqlitefile.FilePath). openDB puts "file:" in front of name, so SQLite decodes
// a %XX escape in it and cuts it at "#" (sqlitefile.Prepare creates that same
// file), while Available takes name as written: for a name without "%" or "#"
// both act on the file SQLite opens.
func splitBarePath(path string) (name string, driverParams []string) {
	name, query, _ := strings.Cut(path, "?")
	for _, param := range strings.Split(query, "&") {
		rawKey, _, _ := strings.Cut(param, "=")
		// A key that does not unescape is passed on: the driver rejects the
		// query, as it would for the bare name.
		key, err := url.QueryUnescape(rawKey)
		if err != nil || strings.HasPrefix(key, "_") || key == "vfs" {
			driverParams = append(driverParams, param)
		}
	}
	return name, driverParams
}

// pinToOneConnection pins db, a pool on an in-memory database, to a single,
// never-expiring connection. SQLite gives every connection to an in-memory DSN
// its own private database, and frees that database the instant its connection
// closes. A default pool therefore reads an empty database from each further
// connection it opens ("no such table"), and under a parallel test suite it
// closes idle connections and tears the database down mid-run, after which the
// next query hits a freed handle and the driver nil-dereferences. With one
// connection the database lives for the pool's entire lifetime and every store
// sharing the *sql.DB sees one consistent database.
//
// A pinned pool has no second connection to hand out: code that holds open rows
// and runs another statement on the same pool waits on itself forever. Close
// the rows first.
func pinToOneConnection(db *sql.DB) {
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
}

// getPath extracts the SQLite file path from the config map.
func getPath(config map[string]interface{}) string {
	if v, ok := config["path"].(string); ok && v != "" {
		return v
	}
	return ":memory:"
}

// CreateUpgradeStore returns a SQLite-backed UpgradeStore (Issue #5977), the
// single-node home of steward upgrade records. It opens its own connection to the
// configured file, as the controller did before the store moved behind the
// provider. The configured path goes to openDB as it is, the same as for every
// other store, so a bare path with a query opens the same file here as there.
// Implements interfaces.UpgradeStoreCreator.
func (p *SQLiteProvider) CreateUpgradeStore(config map[string]interface{}) (business.UpgradeStore, error) {
	return openUpgradeStore(context.Background(), getPath(config))
}

// openUpgradeStore opens the upgrade store at dsn and creates its schema,
// closing the handle again when the schema cannot be created.
func openUpgradeStore(ctx context.Context, dsn string) (business.UpgradeStore, error) {
	store, err := NewUpgradeStoreSQLFromDSN(dsn)
	if err != nil {
		return nil, err
	}
	if err := store.Initialize(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// CreateBatchJobStore returns a SQLite-backed BatchJobStore (Issue #6568) that
// serves a single node. It opens its own connection to the configured file,
// passing the configured path to openDB as it is, the same as every other store.
// Implements interfaces.BatchJobStoreCreator.
func (p *SQLiteProvider) CreateBatchJobStore(config map[string]interface{}) (business.BatchJobStore, error) {
	return openBatchJobStore(context.Background(), getPath(config))
}

// openBatchJobStore opens the batch job store at dsn and creates its schema,
// closing the handle again when the schema cannot be created.
func openBatchJobStore(ctx context.Context, dsn string) (business.BatchJobStore, error) {
	store, err := NewBatchJobStoreSQLFromDSN(dsn)
	if err != nil {
		return nil, err
	}
	if err := store.Initialize(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// CreateLogStore returns a SQLite-backed LogStore (Epic #7443) that serves a single
// node. It opens a database file of its own next to the configured one (see
// logDatabasePath) with the limits that config carries under
// timeseries.LogLimitsConfigKey. Implements interfaces.LogStoreCreator.
func (p *SQLiteProvider) CreateLogStore(config map[string]interface{}) (timeseries.LogStore, error) {
	limits, err := timeseries.LogLimitsFromConfig(config)
	if err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	return openLogStore(context.Background(), logDatabasePath(getPath(config)), limits)
}

// nowUTC returns the current time in UTC (facilitates testing overrides if needed).
func nowUTC() time.Time { return time.Now().UTC() }

// schemaTemplate holds a serialized page image of a freshly-initialised database,
// built exactly once per process. Running the full schema DDL (~15 CREATE TABLEs
// plus indexes and three back-fill probes) costs ~176ms per open under the race
// detector; a single large test package (features/controller/api) opens ~900
// in-memory databases, which alone pushed the suite past the 5-minute test-fast
// budget and produced the timeout captured in initializeSchema. Deserializing a
// prebuilt page image is a memcpy (~15ms under -race) and yields a byte-identical
// schema because the template is itself produced by initializeSchema.
var (
	schemaTemplateOnce sync.Once
	schemaTemplateData []byte
	schemaTemplateErr  error
)

// serializer/deserializer are the modernc.org/sqlite driver-connection capabilities
// used by the in-memory fast-path. They are defined here (not imported) so the
// provider does not take a compile-time dependency on driver internals: if a future
// driver lacks them, the type assertions fail and openAndInit falls back to the
// full DDL path.
type serializer interface{ Serialize() ([]byte, error) }
type deserializer interface{ Deserialize([]byte) error }

// buildSchemaTemplate initialises a throwaway private in-memory database with the
// full DDL path and returns its serialized page image.
func buildSchemaTemplate() ([]byte, error) {
	// Private cache (no cache=shared) and a fixed name: this database is used only
	// to produce the template and is closed immediately, so it must not collide
	// with, or be visible to, any test database.
	db, err := openDB("file:cfgms-schema-template?mode=memory")
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	ctx := context.Background()
	if err := initializeSchema(ctx, db); err != nil {
		return nil, fmt.Errorf("sqlite: building schema template: %w", err)
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	var data []byte
	rawErr := conn.Raw(func(dc any) error {
		s, ok := dc.(serializer)
		if !ok {
			return fmt.Errorf("sqlite: driver connection does not support Serialize")
		}
		b, err := s.Serialize()
		if err != nil {
			return err
		}
		data = b
		return nil
	})
	if rawErr != nil {
		return nil, rawErr
	}
	return data, nil
}

// applySchemaTemplate installs the process-wide schema template into an empty
// in-memory database. It returns an error (leaving the DB untouched) when the
// template is unavailable or the driver lacks Deserialize, so the caller can fall
// back to the full DDL path. If the database is already initialised (another
// handle to the same shared-cache database ran first) it is a no-op, mirroring
// the CREATE TABLE IF NOT EXISTS idempotency of initializeSchema — deserialize
// replaces the whole database, so it must never run over existing data.
func applySchemaTemplate(ctx context.Context, db *sql.DB) error {
	schemaTemplateOnce.Do(func() {
		schemaTemplateData, schemaTemplateErr = buildSchemaTemplate()
	})
	if schemaTemplateErr != nil {
		return schemaTemplateErr
	}

	already, err := tableExists(ctx, db, "schema_version")
	if err != nil {
		return err
	}
	if already {
		return nil
	}

	// Deserialize must run on the same connection that later queries use. In-memory
	// databases are pinned to a single pool connection (openDB sets MaxOpenConns(1)),
	// so checking the connection out here and returning it makes the installed schema
	// visible to every store that shares this *sql.DB.
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	return conn.Raw(func(dc any) error {
		d, ok := dc.(deserializer)
		if !ok {
			return fmt.Errorf("sqlite: driver connection does not support Deserialize")
		}
		return d.Deserialize(schemaTemplateData)
	})
}

// openAndInit opens a SQLite DB at the given path, applies WAL pragma, and runs schema DDL.
// In-memory databases (sqlitefile.IsMemoryDSN: ":memory:", "file::memory:?...",
// "file:...?mode=memory[&cache=shared]") are only ever created by tests
// (production always uses a file) and are always empty at open, so they take the
// deserialize fast-path instead of the full schema-DDL/back-fill pass; a failure
// there falls through to the full DDL path so correctness never depends on the
// optimisation.
func openAndInit(path string) (*sql.DB, error) {
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	if sqlitefile.IsMemoryDSN(path) {
		if err := applySchemaTemplate(ctx, db); err == nil {
			return db, nil
		}
		// Fall through to the full DDL path on any fast-path failure.
	}
	if err := initializeSchema(ctx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: schema initialisation failed: %w", err)
	}
	return db, nil
}

// ---- Factory methods --------------------------------------------------------

// CreateTenantStore returns a SQLite-backed TenantStore.
func (p *SQLiteProvider) CreateTenantStore(config map[string]interface{}) (business.TenantStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteTenantStore{db: db}, nil
}

// CreateAuditStore returns a SQLite-backed AuditStore (append-only).
func (p *SQLiteProvider) CreateAuditStore(config map[string]interface{}) (business.AuditStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteAuditStore{db: db}, nil
}

// CreateRBACStore returns a SQLite-backed RBACStore.
func (p *SQLiteProvider) CreateRBACStore(config map[string]interface{}) (business.RBACStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteRBACStore{db: db}, nil
}

// CreateRegistrationTokenStore returns a SQLite-backed RegistrationTokenStore.
func (p *SQLiteProvider) CreateRegistrationTokenStore(config map[string]interface{}) (business.RegistrationTokenStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteRegistrationTokenStore{db: db}, nil
}

// CreateSessionStore returns a SQLite-backed SessionStore (durable Persistent=true sessions only).
func (p *SQLiteProvider) CreateSessionStore(config map[string]interface{}) (business.SessionStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteSessionStore{db: db}, nil
}

// CreateConfigStore is not supported by the SQLite provider.
// Config data uses the flat-file provider (OSS) or PostgreSQL (commercial).
func (p *SQLiteProvider) CreateConfigStore(config map[string]interface{}) (cfgconfig.ConfigStore, error) {
	return nil, business.ErrNotSupported
}

// CreateStewardStore returns a SQLite-backed StewardStore for fleet registry persistence.
func (p *SQLiteProvider) CreateStewardStore(config map[string]interface{}) (business.StewardStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteStewardStore{db: db}, nil
}

// CreateCommandStore returns a SQLite-backed CommandStore for durable command dispatch state.
func (p *SQLiteProvider) CreateCommandStore(config map[string]interface{}) (business.CommandStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteCommandStore{db: db}, nil
}

// CreateTriggerStore returns a SQLite-backed TriggerStore for durable workflow trigger persistence.
func (p *SQLiteProvider) CreateTriggerStore(config map[string]interface{}) (business.TriggerStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteTriggerStore{db: db}, nil
}

// CreatePushStore returns a SQLite-backed PushStore for durable push-state persistence.
func (p *SQLiteProvider) CreatePushStore(config map[string]interface{}) (business.PushStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLitePushStore{db: db}, nil
}

// CreatePendingRegistrationStore returns a SQLite-backed PendingRegistrationStore (Issue #1599).
func (p *SQLiteProvider) CreatePendingRegistrationStore(config map[string]interface{}) (business.PendingRegistrationStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLitePendingRegistrationStore{db: db}, nil
}

// CreateSessionTokenStore returns a SQLite-backed session.Store for pkg/session.Manager
// (Issue #2736). This store is distinct from CreateSessionStore (business.SessionStore):
// it uses token-hash keys and enables sessions to survive controller restarts and to
// validate across cluster nodes that share the same SQLite file.
func (p *SQLiteProvider) CreateSessionTokenStore(config map[string]interface{}) (*SQLiteSessionTokenStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return NewSessionTokenStore(db), nil
}

// CreateIPTrustStore is not yet supported by the SQLite provider.
// IP trust storage is implemented by the database (PostgreSQL) provider (Issue #1691).
func (p *SQLiteProvider) CreateIPTrustStore(_ map[string]interface{}) (business.IPTrustStore, error) {
	return nil, business.ErrNotSupported
}

// CreateAlertStore is not supported by the SQLite provider.
// Alert storage is implemented by the database (PostgreSQL) and flatfile providers (Issue #3266).
func (p *SQLiteProvider) CreateAlertStore(_ map[string]interface{}) (business.AlertStore, error) {
	return nil, business.ErrNotSupported
}

// OpenBusinessStores implements interfaces.BusinessStoreOpener.
// It opens the SQLite database at path exactly once, runs schema initialisation,
// and returns every business store, plus the durable session-token store
// (Issue #6672) and the upgrade and batch job stores (whose own Initialize runs
// on the shared handle), all sharing that one *sql.DB connection pool. Sharing
// the handle avoids the WAL read-lock contention that separate connections to
// the same file cause on Windows. The session-token store is a view over that
// handle: the StorageManager owns it and closes it with the other stores.
// database/sql.DB.Close is idempotent, so StorageManager.Close safely calls it
// on every store without error even though they share the underlying handle.
func (p *SQLiteProvider) OpenBusinessStores(path string) (*interfaces.BusinessStoreBundle, error) {
	db, err := openAndInit(path)
	if err != nil {
		return nil, err
	}
	// The upgrade and batch job stores keep their own schema; each runs its
	// Initialize unchanged on the shared handle, after the business schema, in
	// the order the per-store creators ran (upgrade, then batch job). A failure
	// closes the handle and fails the open, as a failing creator failed manager
	// construction.
	ctx := context.Background()
	upgrade := &SQLiteUpgradeStore{db: db}
	if err := upgrade.Initialize(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	batchJob := &SQLiteBatchJobStore{db: db}
	if err := batchJob.Initialize(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &interfaces.BusinessStoreBundle{
		RBAC:                &SQLiteRBACStore{db: db},
		Tenant:              &SQLiteTenantStore{db: db},
		RegistrationToken:   &SQLiteRegistrationTokenStore{db: db},
		Session:             &SQLiteSessionStore{db: db},
		Command:             &SQLiteCommandStore{db: db},
		Trigger:             &SQLiteTriggerStore{db: db},
		Push:                &SQLitePushStore{db: db},
		PendingRegistration: &SQLitePendingRegistrationStore{db: db},
		PendingRefresh:      &SQLitePendingRefreshStore{db: db},
		RefreshPolicy:       &SQLiteRefreshPolicyStore{db: db},
		AssurancePolicy:     &SQLiteAssurancePolicyStore{db: db},
		BlastRadiusPolicy:   &SQLiteBlastRadiusPolicyStore{db: db},
		TenantCrossing:      &SQLiteTenantCrossingStore{db: db},
		Case:                &SQLiteCaseStore{db: db},
		Lease:               &SQLiteLeaseStore{db: db},
		Approval:            &SQLiteApprovalStore{db: db},
		ReportTemplate:      &SQLiteReportTemplateStore{db: db},
		WorkflowExecution:   &SQLiteWorkflowExecutionStore{db: db},
		SessionToken:        NewSessionTokenStore(db),
		Upgrade:             upgrade,
		BatchJob:            batchJob,
	}, nil
}

// CreateTenantCrossingStore returns a SQLite-backed TenantCrossingStore
// (ADR-025 Decision 2). Implements interfaces.TenantCrossingStoreCreator.
func (p *SQLiteProvider) CreateTenantCrossingStore(config map[string]interface{}) (business.TenantCrossingStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteTenantCrossingStore{db: db}, nil
}

// CreateCaseStore returns a SQLite-backed CaseStore (ADR-022 §8, Issue #3602).
// Implements interfaces.CaseStoreCreator.
func (p *SQLiteProvider) CreateCaseStore(config map[string]interface{}) (business.CaseStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteCaseStore{db: db}, nil
}

// CreateNonceStore returns a SQLite-backed NonceStore (Issue #3755, ADR-031
// amendment to ADR-011). Implements interfaces.NonceStoreCreator.
func (p *SQLiteProvider) CreateNonceStore(config map[string]interface{}) (business.NonceStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteNonceStore{db: db}, nil
}

// CreateApprovalStore returns a SQLite-backed ApprovalStore (Issue #4607).
func (p *SQLiteProvider) CreateApprovalStore(config map[string]interface{}) (business.ApprovalStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteApprovalStore{db: db}, nil
}

// CreateWorkflowExecutionStore returns a SQLite-backed WorkflowExecutionStore
// (Issue #4675).
func (p *SQLiteProvider) CreateWorkflowExecutionStore(config map[string]interface{}) (business.WorkflowExecutionStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteWorkflowExecutionStore{db: db}, nil
}

// CreateReportTemplateStore returns a SQLite-backed ReportTemplateStore (Issue #5527).
func (p *SQLiteProvider) CreateReportTemplateStore(config map[string]interface{}) (business.ReportTemplateStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteReportTemplateStore{db: db}, nil
}

// CreateLeaseStore returns a SQLite-backed LeaseStore — the fenced singleton-claim
// primitive (ADR-031 Decision 5, Issue #3756). Implements interfaces.LeaseStoreCreator.
func (p *SQLiteProvider) CreateLeaseStore(config map[string]interface{}) (business.LeaseStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteLeaseStore{db: db}, nil
}

// CreateRoutingStore returns a SQLite-backed RoutingStore — the shared
// steward-routing table (ADR-031 Decision 3, Issue #3764).
// Implements interfaces.RoutingStoreCreator.
func (p *SQLiteProvider) CreateRoutingStore(config map[string]interface{}) (business.RoutingStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteRoutingStore{db: db}, nil
}

// CreateNodeRegistryStore returns a SQLite-backed NodeRegistryStore — the
// shared controller-node registry (Issue #3763, ADR-031 Decision 5's
// post-Raft membership mechanism). Implements
// interfaces.NodeRegistryStoreCreator.
func (p *SQLiteProvider) CreateNodeRegistryStore(config map[string]interface{}) (business.NodeRegistryStore, error) {
	db, err := openAndInit(getPath(config))
	if err != nil {
		return nil, err
	}
	return &SQLiteNodeRegistryStore{db: db}, nil
}

// init auto-registers the SQLite provider so it is available after a blank import.
func init() {
	interfaces.RegisterStorageProvider(&SQLiteProvider{})
}
