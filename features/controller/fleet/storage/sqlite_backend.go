// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// SQLiteBackend implements DNA storage using SQLite database
//
// This backend provides persistent storage with ACID guarantees, optimal for
// single-instance deployments and development. Features include:
// - Single SQLite database file for zero-setup deployment
// - JSON storage with SQLite JSON functions for querying
// - Automatic version management per device
// - Time-series optimized schema with proper indexing
// - Content-based deduplication support
// - Built-in data integrity and corruption recovery
type SQLiteBackend struct {
	logger     logging.Logger
	config     *Config
	db         *sql.DB
	migrator   *SQLiteMigrator
	dbPath     string
	mutex      sync.RWMutex
	stats      *StorageStats
	statsMutex sync.RWMutex

	// Prepared statements for performance
	stmts struct {
		insertRecord    *sql.Stmt
		insertReference *sql.Stmt
		getRecord       *sql.Stmt
		hasContent      *sql.Stmt
		getStats        *sql.Stmt
		getNextVersion  *sql.Stmt
	}
}

// sqliteTimestampLayout is the canonical on-disk representation for every
// DATETIME column this backend writes.
//
// The column is TEXT-affinity, so `WHERE timestamp >= ?` is a string comparison,
// not a temporal one. Binding a time.Time directly left the driver to render it
// with String(), which uses the value's own location — a record written at
// 01:30 UTC by a controller in UTC-4 was stored as "2026-08-13 21:30:00 -0400"
// and compared, character by character, against UTC bounds. It sorted into the
// previous day, so DNA history was attributed to the wrong daily bucket and
// trend and compliance reporting silently drew from the wrong rows. String()
// also appends a monotonic reading ("m=+0.02...") when the value carries one,
// which is neither comparable nor parseable back.
//
// Normalising to UTC before formatting makes the comparison temporal again.
// The layout keeps the shape the driver already round-trips, so reads are
// unchanged, and it orders correctly under string comparison: the separator
// after the seconds field is '.' when a fraction follows and ' ' otherwise, and
// ' ' < '.' < any digit, so shorter fractions sort before longer ones that
// extend them. Format(".999999999") drops trailing zeros exactly as String()
// does, which is what keeps the two representations interchangeable.
//
// CI never caught this: GitHub runners are UTC, where the rendered zone matches
// the query zone and the skew is zero.
const sqliteTimestampLayout = "2006-01-02 15:04:05.999999999 -0700 MST"

// sqliteTimestamp renders t in the canonical UTC layout for binding to a
// DATETIME column. Every write and every time-range bound must pass through
// here — a single un-normalised site reintroduces the cross-zone comparison.
func sqliteTimestamp(t time.Time) string {
	return t.UTC().Format(sqliteTimestampLayout)
}

// openDNADatabase creates the owner-only data directory and database file at
// dbPath, opens it, and applies the connection-pool settings and pragmas.
func openDNADatabase(dataDir, dbPath string) (*sql.DB, error) {
	// Ensure data directory exists
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create data directory: %w", err)
	}

	// Open SQLite database (modernc.org/sqlite: pure-Go, CGO-free)
	// The bare path, as Prepare resolves it: with a "file:" prefix SQLite would
	// decode %XX and cut the name at "#", and open a file outside the data
	// directory created above.
	db, err := sqlitefile.PrepareAndOpen(dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open SQLite database: %w", err)
	}

	// Configure connection pool for SQLite
	db.SetMaxOpenConns(1) // SQLite works best with single connection
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0) // No connection lifetime limit

	// Pragmas applied explicitly (portable across mattn and modernc drivers)
	for _, pragma := range []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA foreign_keys = ON",
		"PRAGMA synchronous = NORMAL",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("failed to set %s: %w", pragma, err)
		}
	}
	return db, nil
}

// NewSQLiteBackend creates a new SQLite-based DNA storage backend
func NewSQLiteBackend(config *Config, logger logging.Logger) (*SQLiteBackend, error) {
	// Determine database path from config
	dataDir := config.DataDir
	if dataDir == "" {
		dataDir = "data" // Fallback default
	}
	dbPath := filepath.Join(dataDir, "dna.db")

	db, err := openDNADatabase(dataDir, dbPath)
	if err != nil {
		return nil, err
	}

	backend := &SQLiteBackend{
		logger:   logger,
		config:   config,
		db:       db,
		dbPath:   dbPath,
		migrator: NewSQLiteMigrator(db, logger),
		stats: &StorageStats{
			ShardSizes:  make(map[string]int64),
			CollectedAt: time.Now(),
		},
	}

	// Initialize database schema
	if err := backend.migrator.InitializeSchema(); err != nil {
		_ = db.Close() // Ignore close error in error path
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	// Apply any pending migrations
	if err := backend.migrator.ApplyMigrations(); err != nil {
		_ = db.Close() // Ignore close error in error path
		return nil, fmt.Errorf("failed to apply migrations: %w", err)
	}

	// Validate schema
	if err := backend.migrator.ValidateSchema(); err != nil {
		_ = db.Close() // Ignore close error in error path
		return nil, fmt.Errorf("schema validation failed: %w", err)
	}

	// Prepare statements for optimal performance
	if err := backend.prepareStatements(); err != nil {
		_ = db.Close() // Ignore close error in error path
		return nil, fmt.Errorf("failed to prepare statements: %w", err)
	}

	// Initial statistics calculation
	if err := backend.calculateStats(); err != nil {
		logger.Warn("Failed to calculate initial statistics", "error", err)
	}

	logger.Info("SQLite DNA storage backend initialized",
		"database_path", dbPath,
		"schema_version", "1",
		"wal_mode", "enabled")

	return backend, nil
}

// StoreRecord stores a DNA record with compressed data in SQLite
func (b *SQLiteBackend) StoreRecord(ctx context.Context, record *DNARecord, compressedData []byte) error {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	// Serialize DNA to JSON
	dnaJSON, err := json.Marshal(record.DNA)
	if err != nil {
		return fmt.Errorf("failed to marshal DNA to JSON: %w", err)
	}

	// Execute insert with prepared statement.
	// The os/architecture/hostname columns accept empty strings now that
	// the flat dna.Attributes read path is retired (Issue #3329).
	_, err = b.stmts.insertRecord.ExecContext(ctx,
		record.DeviceID,
		sqliteTimestamp(record.StoredAt),
		record.Version,
		string(dnaJSON),
		record.ContentHash,
		record.OriginalSize,
		record.CompressedSize,
		record.CompressionRatio,
		record.ShardID,
		record.TenantID,
		"", // os — flat attributes path retired (Issue #3329)
		"", // architecture — flat attributes path retired
		"", // hostname — flat attributes path retired
		record.Status,
	)

	if err != nil {
		return fmt.Errorf("failed to insert DNA record: %w", err)
	}

	// Update statistics
	b.updateStats(record)

	hashDisplay := record.ContentHash
	if len(hashDisplay) > 16 {
		hashDisplay = hashDisplay[:16]
	}

	b.logger.Debug("DNA record stored in SQLite",
		"device_id", record.DeviceID,
		"content_hash", hashDisplay,
		"version", record.Version,
		"compressed_size", record.CompressedSize,
		"original_size", record.OriginalSize)

	return nil
}

// StoreReference stores a reference to existing content for deduplication
func (b *SQLiteBackend) StoreReference(ctx context.Context, record *DNARecord) error {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	// Execute reference insert
	_, err := b.stmts.insertReference.ExecContext(ctx,
		record.DeviceID,
		record.ContentHash,
		record.Version,
		sqliteTimestamp(record.StoredAt),
		record.ShardID,
	)

	if err != nil {
		return fmt.Errorf("failed to insert DNA reference: %w", err)
	}

	hashDisplay := record.ContentHash
	if len(hashDisplay) > 16 {
		hashDisplay = hashDisplay[:16]
	}

	b.logger.Debug("DNA reference stored in SQLite",
		"device_id", record.DeviceID,
		"content_hash", hashDisplay,
		"version", record.Version)

	return nil
}

// GetRecord retrieves a DNA record by content hash and shard
func (b *SQLiteBackend) GetRecord(ctx context.Context, contentHash, shardID string) (*DNARecord, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	var record DNARecord
	var dnaJSON string
	var timestamp time.Time

	err := b.stmts.getRecord.QueryRowContext(ctx, contentHash).Scan(
		&record.DeviceID,
		&timestamp,
		&record.Version,
		&dnaJSON,
		&record.ContentHash,
		&record.OriginalSize,
		&record.CompressedSize,
		&record.CompressionRatio,
		&record.ShardID,
		&record.TenantID,
		&record.Status,
	)

	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("DNA record not found: content_hash=%s", contentHash[:min(16, len(contentHash))])
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query DNA record: %w", err)
	}

	record.StoredAt = timestamp

	// Deserialize DNA from JSON
	var dna commonpb.DNA
	if err := json.Unmarshal([]byte(dnaJSON), &dna); err != nil {
		return nil, fmt.Errorf("failed to unmarshal DNA from JSON: %w", err)
	}
	record.DNA = &dna

	return &record, nil
}

// HasContent checks if content with the given hash already exists
func (b *SQLiteBackend) HasContent(ctx context.Context, contentHash string) (bool, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	var count int
	err := b.stmts.hasContent.QueryRowContext(ctx, contentHash).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("failed to check content existence: %w", err)
	}

	return count > 0, nil
}

// GetStats returns comprehensive storage statistics
func (b *SQLiteBackend) GetStats(ctx context.Context) (*StorageStats, error) {
	b.statsMutex.Lock()
	defer b.statsMutex.Unlock()

	// Refresh statistics from database
	if err := b.calculateStats(); err != nil {
		b.logger.Warn("Failed to calculate fresh statistics", "error", err)
	}

	// Return copy of current statistics
	statsCopy := *b.stats
	statsCopy.CollectedAt = time.Now()
	return &statsCopy, nil
}

// Flush forces any pending write operations to complete
func (b *SQLiteBackend) Flush() error {
	// SQLite writes are synchronous in WAL mode, but we can ensure WAL checkpoint
	if _, err := b.db.Exec("PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
		b.logger.Warn("Failed to checkpoint WAL", "error", err)
		// Don't fail on checkpoint errors - they're not critical
	}
	return nil
}

// Optimize performs SQLite-specific optimization
func (b *SQLiteBackend) Optimize() error {
	return b.migrator.OptimizeDatabase()
}

// Close closes the SQLite database and cleans up resources
func (b *SQLiteBackend) Close() error {
	b.logger.Info("Closing SQLite DNA storage backend")

	// Close prepared statements
	if b.stmts.insertRecord != nil {
		if err := b.stmts.insertRecord.Close(); err != nil {
			b.logger.Warn("Failed to close insertRecord statement", "error", err)
		}
	}
	if b.stmts.insertReference != nil {
		if err := b.stmts.insertReference.Close(); err != nil {
			b.logger.Warn("Failed to close insertReference statement", "error", err)
		}
	}
	if b.stmts.getRecord != nil {
		if err := b.stmts.getRecord.Close(); err != nil {
			b.logger.Warn("Failed to close getRecord statement", "error", err)
		}
	}
	if b.stmts.hasContent != nil {
		if err := b.stmts.hasContent.Close(); err != nil {
			b.logger.Warn("Failed to close hasContent statement", "error", err)
		}
	}
	if b.stmts.getStats != nil {
		if err := b.stmts.getStats.Close(); err != nil {
			b.logger.Warn("Failed to close getStats statement", "error", err)
		}
	}
	if b.stmts.getNextVersion != nil {
		if err := b.stmts.getNextVersion.Close(); err != nil {
			b.logger.Warn("Failed to close getNextVersion statement", "error", err)
		}
	}

	// Close database connection
	if err := b.db.Close(); err != nil {
		return fmt.Errorf("failed to close SQLite database: %w", err)
	}

	b.logger.Info("SQLite storage backend closed successfully")
	return nil
}

// prepareStatements prepares frequently used SQL statements for optimal performance
func (b *SQLiteBackend) prepareStatements() error {
	return prepareStatements(b.db, "", []statementSpec{
		// Insert DNA record statement
		// ON CONFLICT keeps the write idempotent when two DNA snapshots for the same
		// device resolve to the same version. GetNextVersion (MAX(version)+1) runs
		// outside this insert's lock, so a duplicate/concurrent publish — e.g. the
		// heartbeat path and the ring-subscription path both firing on reconnect — can
		// assign the same (device_id, version); without the upsert the second insert
		// fails the UNIQUE constraint, crashing DNA persist and churning the control
		// channel. The latest snapshot wins.
		{&b.stmts.insertRecord, "insert record", `
			INSERT INTO dna_history
			(device_id, timestamp, version, dna_json, content_hash,
			 original_size, compressed_size, compression_ratio, shard_id,
			 tenant_id, os, architecture, hostname, status)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, version) DO UPDATE SET
				timestamp=excluded.timestamp,
				dna_json=excluded.dna_json,
				content_hash=excluded.content_hash,
				original_size=excluded.original_size,
				compressed_size=excluded.compressed_size,
				compression_ratio=excluded.compression_ratio,
				shard_id=excluded.shard_id,
				tenant_id=excluded.tenant_id,
				os=excluded.os,
				architecture=excluded.architecture,
				hostname=excluded.hostname,
				status=excluded.status
		`},
		// Insert reference statement. Same idempotency rationale as insertRecord:
		// dna_references also has UNIQUE(device_id, version), and the dedup branch
		// (storeReference) is the likely path when a duplicate/concurrent publish
		// republishes identical DNA (a dedup hit). ON CONFLICT keeps it from failing
		// the constraint; the latest reference wins.
		{&b.stmts.insertReference, "insert reference", `
			INSERT INTO dna_references
			(device_id, content_hash, version, timestamp, shard_id)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(device_id, version) DO UPDATE SET
				content_hash=excluded.content_hash,
				timestamp=excluded.timestamp,
				shard_id=excluded.shard_id
		`},
		// Get record statement
		{&b.stmts.getRecord, "get record", `
			SELECT device_id, timestamp, version, dna_json, content_hash,
			       original_size, compressed_size, compression_ratio, shard_id,
			       tenant_id, status
			FROM dna_history
			WHERE content_hash = ?
			LIMIT 1
		`},
		// Has content statement
		{&b.stmts.hasContent, "has content", `
			SELECT COUNT(*)
			FROM dna_history
			WHERE content_hash = ?
			LIMIT 1
		`},
		// Get next version statement
		{&b.stmts.getNextVersion, "get next version", `
			SELECT COALESCE(MAX(version), 0) + 1
			FROM dna_history
			WHERE device_id = ?
		`},
	})
}

// calculateStats calculates current storage statistics from the database
func (b *SQLiteBackend) calculateStats() error {
	// Use the storage_summary view for efficient statistics
	row := b.db.QueryRow(`
		SELECT total_records, total_devices, total_original_size, 
		       total_compressed_size, overall_compression_ratio,
		       unique_content_blocks, deduplication_ratio
		FROM storage_summary
	`)

	err := row.Scan(
		&b.stats.TotalBlocks,
		&b.stats.TotalDevices,
		&b.stats.UncompressedSize,
		&b.stats.CompressedSize,
		&b.stats.CompressionRatio,
		&b.stats.UniqueBlocks,
		&b.stats.DeduplicationRatio,
	)

	if err != nil {
		return fmt.Errorf("failed to calculate statistics: %w", err)
	}

	b.stats.TotalSize = b.stats.CompressedSize
	b.stats.ActiveDevices = b.stats.TotalDevices // All devices are active in SQLite

	if b.stats.TotalDevices > 0 {
		b.stats.AverageRecordsPerDevice = float64(b.stats.TotalBlocks) / float64(b.stats.TotalDevices)
	}

	// Calculate shard sizes (simplified for SQLite - usually single shard)
	b.stats.TotalShards = 1
	b.stats.ActiveShards = 1
	b.stats.ShardSizes = map[string]int64{
		"default": b.stats.TotalSize,
	}

	return nil
}

// updateStats updates statistics after storing a record
func (b *SQLiteBackend) updateStats(record *DNARecord) {
	b.statsMutex.Lock()
	defer b.statsMutex.Unlock()

	b.stats.TotalSize += record.CompressedSize
	b.stats.CompressedSize += record.CompressedSize
	b.stats.UncompressedSize += record.OriginalSize
	b.stats.TotalBlocks++
	b.stats.UniqueBlocks++ // Simplified - assumes no deduplication for stats update

	if b.stats.UncompressedSize > 0 {
		b.stats.CompressionRatio = float64(b.stats.CompressedSize) / float64(b.stats.UncompressedSize)
	}

	// Update shard sizes
	if b.stats.ShardSizes == nil {
		b.stats.ShardSizes = make(map[string]int64)
	}
	b.stats.ShardSizes[record.ShardID] = b.stats.TotalSize
}

// GetNextVersion returns the next version number for a device
func (b *SQLiteBackend) GetNextVersion(ctx context.Context, deviceID string) (int64, error) {
	var nextVersion int64
	err := b.stmts.getNextVersion.QueryRowContext(ctx, deviceID).Scan(&nextVersion)
	if err != nil {
		return 0, fmt.Errorf("failed to get next version for device %s: %w", deviceID, err)
	}
	return nextVersion, nil
}

// Helper function for minimum of two integers (Go 1.21+ has min built-in)
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// sqliteRetentionRecords reads the rows of one device in each table. The driver parses
// the timestamp column; the cast gives its text, which a removal compares.
var sqliteRetentionRecords = map[retentionTable]string{
	historyTable:    `SELECT id, version, timestamp, CAST(timestamp AS TEXT) FROM dna_history WHERE device_id = ?`,
	referencesTable: `SELECT id, version, timestamp, CAST(timestamp AS TEXT) FROM dna_references WHERE device_id = ?`,
}

var sqliteRetentionRemove = map[retentionTable]string{
	historyTable: `
		DELETE FROM dna_history
		WHERE id = ? AND timestamp = ?
		  AND NOT EXISTS (SELECT 1 FROM dna_references r WHERE r.content_hash = dna_history.content_hash)`,
	referencesTable: `DELETE FROM dna_references WHERE id = ? AND timestamp = ?`,
}

// retentionDevices returns every device with more than one row. It does not look at
// times: the column is text, and older rows can have another zone, so only Go compares
// them.
func (b *SQLiteBackend) retentionDevices(ctx context.Context, _ retentionLimits) ([]string, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	return queryRetentionDevices(ctx, b.db, `
		SELECT device_id FROM (
			SELECT device_id FROM dna_history
			UNION ALL
			SELECT device_id FROM dna_references
		)
		GROUP BY device_id
		HAVING COUNT(*) > 1
		ORDER BY device_id`)
}

func (b *SQLiteBackend) retentionRecords(ctx context.Context, table retentionTable, deviceID string) ([]retentionRecord, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	return queryRetentionRecords(ctx, b.db, sqliteRetentionRecords[table], table, deviceID)
}

// removeRetentionBatch holds the write mutex for this batch only, so a store can run
// between two batches.
func (b *SQLiteBackend) removeRetentionBatch(ctx context.Context, table retentionTable, batch []retentionRecord) (int64, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after successful Commit

	var removed int64
	for _, r := range batch {
		res, err := tx.ExecContext(ctx, sqliteRetentionRemove[table], r.id, r.storedText)
		if err != nil {
			return 0, fmt.Errorf("failed to delete row with version %d: %w", r.version, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("failed to count deleted rows: %w", err)
		}
		removed += n
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit: %w", err)
	}
	return removed, nil
}
