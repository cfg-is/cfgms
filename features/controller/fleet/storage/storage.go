// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package storage provides efficient DNA storage with deduplication and compression.
//
// The storage system implements content-addressable storage for DNA data with:
//   - Content-based deduplication across devices
//   - Compression with 70%+ space savings target
//   - Historical queries for state change analysis
//   - Automatic removal of historical records on SQLite and PostgreSQL, by age and by
//     number per device; the current record of a device is never removed
//   - Horizontal scaling through sharding
//
// Architecture:
//   - Content-addressable blocks for DNA attributes
//   - Reference-based storage linking devices to content blocks
//   - Compressed storage with metadata indexing
//   - Time-series organization for historical queries
//
// Basic usage:
//
//	storage := storage.NewManager(config)
//	err := storage.Store(deviceID, dna)
//	history, err := storage.GetHistory(deviceID, timeRange)
package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/lease"
	"github.com/cfgis/cfgms/pkg/logging"
)

// Manager provides efficient DNA storage with deduplication and compression.
//
// The manager handles the complete lifecycle of DNA storage including:
// - Content deduplication across devices
// - Compression and encoding
// - Historical queries and analysis
// - Retention policy enforcement
// - Storage optimization
//
// Every exported method except SetMaintenanceLease, RetentionTotals and Close enters
// calls once and does its work in an unexported method where another exported method
// needs it too, so a call that has begun is never refused halfway. Once Close has begun, they
// return ErrStoreClosed.
type Manager struct {
	logger     logging.Logger
	config     *Config
	storage    Backend
	compressor Compressor
	indexer    Indexer
	calls      callGate
	closeOnce  sync.Once
	pruneWg    sync.WaitGroup

	// lifetime ends when Close begins. It stops the maintenance goroutine, a running
	// maintenance cycle and every removal of old records.
	lifetime        context.Context
	endLifetime     context.CancelFunc
	maintenanceDone chan struct{} // closed when the maintenance goroutine has ended

	removedRecords atomic.Int64
	failedSweeps   atomic.Int64

	// maintenanceLeaseMu guards maintenanceLease, read by startMaintenanceTasks'
	// ticker loop and written by SetMaintenanceLease. NewManager starts that loop
	// immediately (many call sites construct a Manager before any *ha.Manager
	// exists), so the field defaults to the zero lease.SingletonJob (nil Manager,
	// always runs) and callers that need cluster-singleton gating wire it in
	// shortly after construction via SetMaintenanceLease (ADR-031 Decision 4).
	maintenanceLeaseMu sync.RWMutex
	maintenanceLease   lease.SingletonJob
}

// SetMaintenanceLease wires the cluster-singleton lease claim
// (ADR-031 Decision 4) startMaintenanceTasks' ticker loop runs each cycle
// behind. Safe to call at any time, including while the maintenance goroutine
// is already running (NewManager starts it before a caller can wire this) —
// the next tick reads the newly set value. A never-set (zero-value) lease
// runs every cycle unconditionally, the correct behavior for a single-node
// deployment.
func (m *Manager) SetMaintenanceLease(job lease.SingletonJob) {
	m.maintenanceLeaseMu.Lock()
	defer m.maintenanceLeaseMu.Unlock()
	m.maintenanceLease = job
}

func (m *Manager) getMaintenanceLease() lease.SingletonJob {
	m.maintenanceLeaseMu.RLock()
	defer m.maintenanceLeaseMu.RUnlock()
	return m.maintenanceLease
}

// Config defines the configuration for DNA storage management.
type Config struct {
	// Storage backend configuration
	Backend     BackendType `json:"backend" yaml:"backend"`
	DataDir     string      `json:"data_dir" yaml:"data_dir"`         // Directory for storage files (default: "data")
	DatabaseURL string      `json:"database_url" yaml:"database_url"` // PostgreSQL connection string for BackendDatabase

	// Compression configuration
	CompressionLevel       int     `json:"compression_level" yaml:"compression_level"`               // 1-9, higher = better compression
	CompressionType        string  `json:"compression_type" yaml:"compression_type"`                 // "gzip", "lz4", "zstd"
	TargetCompressionRatio float64 `json:"target_compression_ratio" yaml:"target_compression_ratio"` // 0.3 = 70% savings

	// Deduplication configuration
	EnableDeduplication bool   `json:"enable_deduplication" yaml:"enable_deduplication"`
	BlockSize           int    `json:"block_size" yaml:"block_size"`         // Size for content blocks
	HashAlgorithm       string `json:"hash_algorithm" yaml:"hash_algorithm"` // "sha256", "blake2b"

	// Retention configuration
	RetentionPeriod     time.Duration `json:"retention_period" yaml:"retention_period"`             // Age at which a historical record is removed; 0 = no age limit
	ArchivalPeriod      time.Duration `json:"archival_period" yaml:"archival_period"`               // Not used: records are removed, not archived
	MaxRecordsPerDevice int           `json:"max_records_per_device" yaml:"max_records_per_device"` // Historical records kept per device, the current one not counted; 0 = no limit

	// Sharding configuration
	EnableSharding   bool   `json:"enable_sharding" yaml:"enable_sharding"`
	ShardCount       int    `json:"shard_count" yaml:"shard_count"`             // Number of shards
	ShardingStrategy string `json:"sharding_strategy" yaml:"sharding_strategy"` // "device_id", "time_based", "hybrid"

	// Performance configuration
	BatchSize          int           `json:"batch_size" yaml:"batch_size"`                       // Most records that one transaction of the retention sweep removes; 0 = 100
	FlushInterval      time.Duration `json:"flush_interval" yaml:"flush_interval"`               // How often to flush writes
	CacheSize          int           `json:"cache_size" yaml:"cache_size"`                       // In-memory cache size
	MaxStoragePerMonth int64         `json:"max_storage_per_month" yaml:"max_storage_per_month"` // 100MB default
}

// BackendType defines the storage backend type
type BackendType string

const (
	BackendSQLite   BackendType = "sqlite"   // SQLite embedded database (DEFAULT)
	BackendMemory   BackendType = "memory"   // In-memory only (DEPRECATED - data loss risk)
	BackendFile     BackendType = "file"     // File system storage (fallback)
	BackendGit      BackendType = "git"      // Git-based storage (DEPRECATED)
	BackendDatabase BackendType = "database" // External PostgreSQL database (scale)
	BackendHybrid   BackendType = "hybrid"   // Git + database (DEPRECATED)
)

// ErrDNARecordNotFound is returned (wrapped) by GetLatestByDeviceID when the
// device has no stored DNA record. Any other error is a read fault.
var ErrDNARecordNotFound = errors.New("no DNA record found")

// ErrStoreClosed is returned by the methods of a Manager once its Close has begun,
// with every backend.
var ErrStoreClosed = errors.New("DNA store is closed")

// callGate counts the running calls of a Manager and refuses new ones once it is
// closed. The zero value is open. The check and the count are one step under mu, so
// no call is counted after closeAndWait has begun to wait.
type callGate struct {
	mu      sync.Mutex
	closed  bool
	running sync.WaitGroup
}

// enter counts a call, which ends with leave, or returns ErrStoreClosed.
func (g *callGate) enter() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return ErrStoreClosed
	}
	g.running.Add(1)
	return nil
}

func (g *callGate) leave() {
	g.running.Done()
}

// closeAndWait refuses new calls and returns when the running ones have ended.
func (g *callGate) closeAndWait() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.running.Wait()
}

// DNARecord represents a stored DNA record with metadata
type DNARecord struct {
	DeviceID         string        `json:"device_id"`
	DNA              *commonpb.DNA `json:"dna"`
	StoredAt         time.Time     `json:"stored_at"`
	ContentHash      string        `json:"content_hash"`
	CompressedSize   int64         `json:"compressed_size"`
	OriginalSize     int64         `json:"original_size"`
	CompressionRatio float64       `json:"compression_ratio"`
	Version          int64         `json:"version"`  // Incremental version for this device
	ShardID          string        `json:"shard_id"` // Which shard contains this record

	// Fleet query fields — extracted from DNA attributes for indexed access
	TenantID string `json:"tenant_id"`
	Status   string `json:"status"`
}

// TimeRange defines a time range for historical queries
type TimeRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// QueryOptions defines options for DNA queries
type QueryOptions struct {
	TimeRange   *TimeRange `json:"time_range,omitempty"`
	Limit       int        `json:"limit,omitempty"`
	Offset      int        `json:"offset,omitempty"`
	IncludeData bool       `json:"include_data"` // Include full DNA data or just metadata
}

// HistoryResult contains the results of a historical query
type HistoryResult struct {
	Records    []*DNARecord   `json:"records"`
	TotalCount int64          `json:"total_count"`
	TimeRange  *TimeRange     `json:"time_range"`
	Metadata   *QueryMetadata `json:"metadata"`
}

// QueryMetadata provides metadata about query execution
type QueryMetadata struct {
	ExecutionTime      time.Duration `json:"execution_time"`
	CacheHit           bool          `json:"cache_hit"`
	RecordsScanned     int64         `json:"records_scanned"`
	BytesProcessed     int64         `json:"bytes_processed"`
	CompressionSavings int64         `json:"compression_savings"`
}

// NewManager creates a new DNA storage manager with the specified configuration.
//
// The manager initializes all required components including storage backend,
// compression engine, indexer, and begins background maintenance tasks.
func NewManager(config *Config, logger logging.Logger) (*Manager, error) {
	manager, err := newManager(config, logger)
	if err != nil {
		return nil, err
	}
	go manager.startMaintenanceTasks()
	return manager, nil
}

// newManager does the work of NewManager without starting the maintenance goroutine.
// Close waits for that goroutine, so the caller has to start it.
func newManager(config *Config, logger logging.Logger) (*Manager, error) {
	if config == nil {
		config = DefaultConfig()
	}

	// Validate configuration
	if err := validateConfig(config); err != nil {
		return nil, fmt.Errorf("invalid storage config: %w", err)
	}

	// Initialize storage backend
	backend, err := NewBackend(config.Backend, config, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize storage backend: %w", err)
	}

	// Initialize compressor
	compressor, err := NewCompressor(config.CompressionType, config.CompressionLevel)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize compressor: %w", err)
	}

	// Initialize indexer
	indexer, err := NewIndexer(config, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize indexer: %w", err)
	}

	lifetime, endLifetime := context.WithCancel(context.Background())
	manager := &Manager{
		logger:          logger,
		config:          config,
		storage:         backend,
		compressor:      compressor,
		indexer:         indexer,
		lifetime:        lifetime,
		endLifetime:     endLifetime,
		maintenanceDone: make(chan struct{}),
	}

	logger.Info("DNA storage manager initialized",
		"backend", config.Backend,
		"compression", config.CompressionType,
		"deduplication", config.EnableDeduplication,
		"sharding", config.EnableSharding)

	return manager, nil
}

// StoreOptions provides optional metadata for DNA storage operations.
type StoreOptions struct {
	// TenantID identifies which tenant this steward belongs to.
	TenantID string
	// Status is the current steward status (e.g. "active", "lost", "registered").
	Status string
}

// Store stores a DNA record for the specified device with deduplication and compression.
//
// The storage process includes:
// 1. Content hash calculation for deduplication
// 2. Compression to achieve target space savings
// 3. Shard assignment for horizontal scaling
// 4. Index updates for fast queries
// 5. On SQLite, removal of the device's historical records that are over the limits
func (m *Manager) Store(ctx context.Context, deviceID string, dna *commonpb.DNA, opts *StoreOptions) error {
	if err := m.calls.enter(); err != nil {
		return err
	}
	defer m.calls.leave()
	return m.store(ctx, deviceID, dna, opts)
}

func (m *Manager) store(ctx context.Context, deviceID string, dna *commonpb.DNA, opts *StoreOptions) error {
	startTime := time.Now()

	// Generate content hash for deduplication
	contentHash, err := m.generateContentHash(dna)
	if err != nil {
		return fmt.Errorf("failed to generate content hash: %w", err)
	}

	// Check for deduplication opportunity
	if m.config.EnableDeduplication {
		if exists, err := m.storage.HasContent(ctx, contentHash); err == nil && exists {
			// Content already exists, just create reference
			return m.storeReference(ctx, deviceID, contentHash, dna, startTime)
		}
	}

	compressed, originalSize, compressionRatio, err := m.compress(deviceID, dna)
	if err != nil {
		return err
	}
	compressedSize := int64(len(compressed))

	// Determine shard for storage
	shardID := m.getShardID(deviceID, time.Now())

	version, err := m.nextVersion(ctx, deviceID)
	if err != nil {
		return fmt.Errorf("failed to get next version: %w", err)
	}

	// Populate fleet query metadata from options
	tenantID := ""
	status := ""
	if opts != nil {
		tenantID = opts.TenantID
		status = opts.Status
	}

	// Create DNA record
	record := &DNARecord{
		DeviceID:         deviceID,
		DNA:              dna,
		StoredAt:         time.Now(),
		ContentHash:      contentHash,
		CompressedSize:   compressedSize,
		OriginalSize:     originalSize,
		CompressionRatio: compressionRatio,
		Version:          version,
		ShardID:          shardID,
		TenantID:         tenantID,
		Status:           status,
	}

	// Store compressed data and record
	if err := m.storage.StoreRecord(ctx, record, compressed); err != nil {
		return fmt.Errorf("failed to store DNA record: %w", err)
	}

	// Update index
	if err := m.indexer.IndexRecord(ctx, record); err != nil {
		m.logger.Error("Failed to update index", "error", err, "device_id", deviceID)
		// Don't fail the store operation for index errors
	}

	// WaitGroup ensures Close() waits before the database connection is torn down. This
	// call is still counted in m.calls here, so Add runs before Close waits for pruneWg.
	m.pruneWg.Add(1)
	go func() {
		defer m.pruneWg.Done()
		m.pruneAfterStore(m.lifetime, deviceID)
	}()

	duration := time.Since(startTime)
	m.logger.Debug("DNA stored successfully",
		"device_id", deviceID,
		"content_hash", shortHash(contentHash),
		"original_size", originalSize,
		"compressed_size", compressedSize,
		"compression_ratio", compressionRatio,
		"version", version,
		"shard_id", shardID,
		"duration", duration)

	return nil
}

// compress returns the compressed DNA, its original size and the compression ratio. It
// logs a warning when the ratio misses the configured target.
func (m *Manager) compress(deviceID string, dna *commonpb.DNA) (compressed []byte, originalSize int64, ratio float64, err error) {
	compressed, originalSize, err = m.compressor.Compress(dna)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("failed to compress DNA data: %w", err)
	}

	ratio = float64(len(compressed)) / float64(originalSize)
	if ratio > (1.0 - m.config.TargetCompressionRatio) {
		m.logger.Warn("DNA compression below target",
			"device_id", logging.SanitizeLogValue(deviceID),
			"target_ratio", m.config.TargetCompressionRatio,
			"actual_ratio", ratio)
	}
	return compressed, originalSize, ratio, nil
}

// versionSource is a backend that derives a device's next version from its stored
// records, so the number stays above every stored one after a restart and when
// several controller nodes write to one database.
type versionSource interface {
	GetNextVersion(ctx context.Context, deviceID string) (int64, error)
}

// nextVersion returns the version for the next record of deviceID: from the
// backend when it is a versionSource, else from the in-memory indexer, whose
// count starts again with every process.
func (m *Manager) nextVersion(ctx context.Context, deviceID string) (int64, error) {
	if source, ok := m.storage.(versionSource); ok {
		return source.GetNextVersion(ctx, deviceID)
	}
	return m.indexer.GetNextVersion(ctx, deviceID)
}

// GetHistory retrieves historical DNA records for a device within the specified time range.
//
// The query process includes:
// 1. Index lookup for efficient filtering
// 2. Shard-aware data retrieval
// 3. Decompression of stored data
// 4. Result aggregation and formatting
func (m *Manager) GetHistory(ctx context.Context, deviceID string, options *QueryOptions) (*HistoryResult, error) {
	if err := m.calls.enter(); err != nil {
		return nil, err
	}
	defer m.calls.leave()
	return m.getHistory(ctx, deviceID, options)
}

func (m *Manager) getHistory(ctx context.Context, deviceID string, options *QueryOptions) (*HistoryResult, error) {
	startTime := time.Now()

	if options == nil {
		options = &QueryOptions{IncludeData: true}
	}

	stored, totalCount, recordsScanned, err := m.historyRecords(ctx, deviceID, options)
	if err != nil {
		return nil, fmt.Errorf("failed to query DNA records: %w", err)
	}

	var records []*DNARecord
	var bytesProcessed int64
	var compressionSavings int64
	for _, record := range stored {
		if options.IncludeData {
			if err := m.decompressRecord(record); err != nil {
				m.logger.Error("Failed to decompress DNA record", "error", logging.SanitizeLogValue(err.Error()),
					"content_hash", shortHash(record.ContentHash))
				continue
			}
		}
		records = append(records, record)
		bytesProcessed += record.OriginalSize
		compressionSavings += (record.OriginalSize - record.CompressedSize)
	}

	executionTime := time.Since(startTime)

	result := &HistoryResult{
		Records:    records,
		TotalCount: totalCount,
		TimeRange:  options.TimeRange,
		Metadata: &QueryMetadata{
			ExecutionTime:      executionTime,
			CacheHit:           false, // TODO: Implement caching
			RecordsScanned:     recordsScanned,
			BytesProcessed:     bytesProcessed,
			CompressionSavings: compressionSavings,
		},
	}

	m.logger.Debug("DNA history retrieved",
		"device_id", logging.SanitizeLogValue(deviceID),
		"records_found", len(records),
		"total_count", totalCount,
		"execution_time", executionTime,
		"bytes_processed", bytesProcessed,
		"compression_savings", compressionSavings)

	return result, nil
}

// historyRecords returns the stored records of a device that match options, how many
// match before pagination, and how many were read. A record that the index names and the
// backend cannot read is logged and left out.
func (m *Manager) historyRecords(ctx context.Context, deviceID string, options *QueryOptions) (records []*DNARecord, totalCount, scanned int64, err error) {
	if backend, ok := m.storage.(*SQLiteBackend); ok {
		// Read directly from the durable store — the in-memory indexer starts empty
		// after every controller restart, so using it here would make GetHistory return
		// zero records for any device that was not seen in the current process lifetime.
		records, totalCount, err = backend.GetHistoryByDeviceID(ctx, deviceID, options)
		return records, totalCount, int64(len(records)), err
	}

	// The other backends are read through the in-memory indexer.
	recordRefs, totalCount, err := m.indexer.QueryRecords(ctx, deviceID, options)
	if err != nil {
		return nil, 0, 0, err
	}
	for _, ref := range recordRefs {
		record, err := m.storage.GetRecord(ctx, ref.ContentHash, ref.ShardID)
		if err != nil {
			m.logger.Error("Failed to retrieve DNA record", "error", logging.SanitizeLogValue(err.Error()),
				"content_hash", shortHash(ref.ContentHash))
			continue
		}
		// Override the device ID with the one from the reference (for deduplication support)
		record.DeviceID = ref.DeviceID
		record.Version = ref.Version
		record.StoredAt = ref.StoredAt
		records = append(records, record)
	}
	return records, totalCount, int64(len(recordRefs)), nil
}

// GetLatest retrieves the most recent DNA record for a device (alias for GetCurrent).
func (m *Manager) GetLatest(ctx context.Context, deviceID string) (*DNARecord, error) {
	if err := m.calls.enter(); err != nil {
		return nil, err
	}
	defer m.calls.leave()
	return m.getCurrent(ctx, deviceID)
}

// GetCurrent retrieves the most recent DNA record for a device.
func (m *Manager) GetCurrent(ctx context.Context, deviceID string) (*DNARecord, error) {
	if err := m.calls.enter(); err != nil {
		return nil, err
	}
	defer m.calls.leave()
	return m.getCurrent(ctx, deviceID)
}

func (m *Manager) getCurrent(ctx context.Context, deviceID string) (*DNARecord, error) {
	options := &QueryOptions{
		Limit:       1,
		IncludeData: true,
	}

	result, err := m.getHistory(ctx, deviceID, options)
	if err != nil {
		return nil, err
	}

	if len(result.Records) == 0 {
		return nil, fmt.Errorf("no DNA records found for device %s", deviceID)
	}

	return result.Records[0], nil
}

// GetStorageStats returns storage statistics for monitoring and optimization.
func (m *Manager) GetStorageStats(ctx context.Context) (*StorageStats, error) {
	if err := m.calls.enter(); err != nil {
		return nil, err
	}
	defer m.calls.leave()
	return m.storage.GetStats(ctx)
}

// Close shuts down the storage manager. From its start on, the other methods return
// ErrStoreClosed (SetMaintenanceLease still sets its field, RetentionTotals still
// answers). It cancels a running maintenance cycle and every removal of old records, and
// waits for them, for the calls that are already running and for the maintenance
// goroutine. Then it closes the index, the compressor and the backend; a fault while
// closing one of them is logged. Every Close returns nil after the first one has
// finished, and only the first closes anything.
func (m *Manager) Close() error {
	m.logger.Info("Shutting down DNA storage manager")

	m.closeOnce.Do(m.shutdown)
	return nil
}

func (m *Manager) shutdown() {
	m.endLifetime()
	m.calls.closeAndWait()

	// Wait for any in-flight per-device prune goroutines and the maintenance cycle, so
	// that all database transactions have ended before we tear down the connection pool.
	m.pruneWg.Wait()
	<-m.maintenanceDone

	// Close components in order
	if err := m.indexer.Close(); err != nil {
		m.logger.Error("Failed to close indexer", "error", err)
	}

	if err := m.compressor.Close(); err != nil {
		m.logger.Error("Failed to close compressor", "error", err)
	}

	if err := m.storage.Close(); err != nil {
		m.logger.Error("Failed to close storage backend", "error", err)
	}
}

// DefaultConfig returns a default configuration for DNA storage
//
// New simplified defaults for Issue #159:
// - SQLite backend for zero-setup deployment
// - Removed complex features (compression, deduplication, sharding)
// - Databases handle optimization internally
func DefaultConfig() *Config {
	return &Config{
		Backend:                BackendSQLite,       // DEFAULT: SQLite embedded database
		DataDir:                "data",              // Default data directory
		CompressionLevel:       6,                   // Kept for compatibility
		CompressionType:        "zstd",              // Kept for compatibility
		TargetCompressionRatio: 0.3,                 // Kept for compatibility
		EnableDeduplication:    false,               // Simplified: Let database handle it
		BlockSize:              64 * 1024,           // Kept for compatibility
		HashAlgorithm:          "sha256",            // Kept for compatibility
		RetentionPeriod:        90 * 24 * time.Hour, // 90 days
		ArchivalPeriod:         30 * 24 * time.Hour, // Kept for compatibility
		MaxRecordsPerDevice:    1000,                // Historical records per device
		EnableSharding:         false,               // Simplified: Single database file
		ShardCount:             1,                   // Simplified: No sharding
		ShardingStrategy:       "device_id",         // Kept for compatibility
		BatchSize:              100,                 // Records per transaction of the retention sweep
		FlushInterval:          5 * time.Minute,     // Kept for compatibility
		CacheSize:              1000,                // Kept for compatibility
		MaxStoragePerMonth:     100 * 1024 * 1024,   // 100MB per device per month
	}
}

// Helper methods

// generateContentHash returns a deterministic identifier for DNA content used
// for deduplication (Issue #3329). See ContentHash for the precedence rules and
// for why a steward-supplied aggregate root is never trusted unvalidated.
func (m *Manager) generateContentHash(dna *commonpb.DNA) (string, error) {
	return ContentHash(dna)
}

// ContentHash returns a deterministic identifier for DNA content (Issue #3329).
// It is the aggregate-root-first hash exported so callers outside this package
// (e.g. controller/server's expected-DNA-hash wiring) can compute the same
// identity without duplicating the fallback logic.
//
// The returned value is always a 64-character lowercase hex digest. It is used
// as a content-address: a log field, a database key, and — for the file backend
// — a filesystem path component. DNA.aggregate_root is an arbitrary,
// unbounded, steward-supplied string on the registration path
// (RegisterSteward -> storeDNA -> Manager.Store), where no equivalent of the
// heartbeat path's sdna.IsValidAggregateRoot check runs, so the field is never
// returned unless it has exactly the shape sdna.AggregateRoot produces.
// Precedence, strongest first:
//
//  1. The root recomputed server-side from the manifest — self-supplied data,
//     independent of what the steward claimed the root to be.
//  2. The claimed aggregate root, when it is a well-formed digest.
//  3. A hash of the stable identity fields (ID, ConfigHash, SyncFingerprint)
//     that exclude timestamps and the retired flat attributes map, for DNA that
//     has not yet been migrated to the fragment model — and for any DNA whose
//     claimed root is malformed.
func ContentHash(dna *commonpb.DNA) (string, error) {
	if manifest := dna.GetManifest(); len(manifest) > 0 {
		root, err := sdna.AggregateRoot(manifest)
		if err != nil {
			return "", fmt.Errorf("failed to compute aggregate root from manifest: %w", err)
		}
		return root, nil
	}
	if root := dna.GetAggregateRoot(); sdna.IsValidAggregateRoot(root) {
		return root, nil
	}
	// Fallback for DNA that has not yet been migrated to the fragment model, and
	// for a malformed claimed root.
	hasher := sha256.New()
	hasher.Write([]byte(dna.GetId()))
	hasher.Write([]byte(dna.GetConfigHash()))
	hasher.Write([]byte(dna.GetSyncFingerprint()))
	return fmt.Sprintf("%x", hasher.Sum(nil)), nil
}

// hashPrefixLen is the number of leading characters of a content hash emitted
// in log fields — enough to correlate records without logging the full address.
const hashPrefixLen = 16

// shortHash returns at most the first hashPrefixLen characters of contentHash.
//
// Slicing a hash unconditionally (contentHash[:16]) panics on any shorter value,
// and the slice expression is evaluated eagerly at the call site regardless of
// log level — so a single short hash crashes the controller process even with
// debug logging off. ContentHash now guarantees a 64-hex digest, but hashes read
// back from a backend or written by an older process are not re-validated, so
// every log site goes through here.
//
// The prefix is routed through logging.SanitizeLogValue because a content hash
// reaching this helper is not necessarily validated: hashes read back from a
// backend, or written by an older process, skip validateHashPathComponent. That
// also makes the result a CodeQL-recognised sanitised value at every call site —
// go/log-injection hardcodes its sanitiser list and ignores the repository's
// Models-as-Data pack, so a barrier entry there would be inert (Issue #3329).
func shortHash(contentHash string) string {
	return logging.SanitizeLogValue(contentHash[:min(hashPrefixLen, len(contentHash))])
}

func (m *Manager) getShardID(deviceID string, timestamp time.Time) string {
	if !m.config.EnableSharding {
		return "default"
	}

	switch m.config.ShardingStrategy {
	case "device_id":
		// Hash device ID to determine shard
		hasher := sha256.New()
		hasher.Write([]byte(deviceID))
		hash := hasher.Sum(nil)
		shardNum := int(hash[0]) % m.config.ShardCount
		return fmt.Sprintf("shard_%d", shardNum)

	case "time_based":
		// Shard by time (daily shards)
		day := timestamp.Format("2006-01-02")
		hasher := sha256.New()
		hasher.Write([]byte(day))
		hash := hasher.Sum(nil)
		shardNum := int(hash[0]) % m.config.ShardCount
		return fmt.Sprintf("time_%d_%s", shardNum, day)

	case "hybrid":
		// Combine device ID and time for balanced distribution
		key := fmt.Sprintf("%s_%s", deviceID, timestamp.Format("2006-01-02"))
		hasher := sha256.New()
		hasher.Write([]byte(key))
		hash := hasher.Sum(nil)
		shardNum := int(hash[0]) % m.config.ShardCount
		return fmt.Sprintf("shard_%d", shardNum)

	default:
		return "default"
	}
}

func (m *Manager) storeReference(ctx context.Context, deviceID, contentHash string, dna *commonpb.DNA, startTime time.Time) error {
	// Content already exists, just create a reference record
	version, err := m.indexer.GetNextVersion(ctx, deviceID)
	if err != nil {
		return fmt.Errorf("failed to get next version: %w", err)
	}

	record := &DNARecord{
		DeviceID:    deviceID,
		DNA:         dna,
		StoredAt:    time.Now(),
		ContentHash: contentHash,
		Version:     version,
		ShardID:     m.getShardID(deviceID, time.Now()),
	}

	// Store reference (not full data)
	if err := m.storage.StoreReference(ctx, record); err != nil {
		return fmt.Errorf("failed to store DNA reference: %w", err)
	}

	// Update index
	if err := m.indexer.IndexRecord(ctx, record); err != nil {
		m.logger.Error("Failed to update index", "error", err, "device_id", deviceID)
	}

	duration := time.Since(startTime)
	m.logger.Debug("DNA reference stored (deduplicated)",
		"device_id", deviceID,
		"content_hash", shortHash(contentHash),
		"version", version,
		"duration", duration)

	return nil
}

func (m *Manager) decompressRecord(record *DNARecord) error {
	// Design decision: storage backend selection is handled at construction; this method stub exists to satisfy the interface for backend types that implement a subset of operations.
	return nil
}

func (m *Manager) startMaintenanceTasks() {
	defer close(m.maintenanceDone)
	ticker := time.NewTicker(m.config.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.lifetime.Done():
			return
		case <-ticker.C:
			// Run periodic maintenance, behind this cycle's cluster-singleton lease
			// claim (ADR-031 Decision 4) — see SetMaintenanceLease.
			m.getMaintenanceLease().RunIfLeader(m.lifetime, m.runMaintenance)
		}
	}
}

// runMaintenance runs one maintenance cycle. It starts no further step once ctx is done,
// because the lease is lost then or Close has begun.
func (m *Manager) runMaintenance(ctx context.Context) {
	steps := []struct {
		fault string
		run   func() error
	}{
		{"Failed to flush storage", m.storage.Flush},
		{"Failed to enforce retention policy", func() error {
			_, err := m.SweepHistory(ctx)
			return err
		}},
		{"Failed to optimize storage", m.storage.Optimize},
	}
	for _, step := range steps {
		if ctx.Err() != nil {
			return
		}
		if err := step.run(); err != nil && ctx.Err() == nil {
			m.logger.Error(step.fault, "error", logging.SanitizeLogValue(err.Error()))
		}
	}
}

func validateConfig(config *Config) error {
	if config.CompressionLevel < 1 || config.CompressionLevel > 9 {
		return fmt.Errorf("compression level must be between 1 and 9")
	}

	if config.TargetCompressionRatio <= 0 || config.TargetCompressionRatio >= 1 {
		return fmt.Errorf("target compression ratio must be between 0 and 1")
	}

	if config.ShardCount <= 0 {
		return fmt.Errorf("shard count must be positive")
	}

	return nil
}
