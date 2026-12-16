// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database implements ConfigStore interface using PostgreSQL
package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/lib/pq"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/keysafe"
)

// DatabaseConfigStore implements ConfigStore using PostgreSQL for persistence.
// It also implements cfgconfig.ConditionalConfigStore: PostgreSQL can decide a
// version comparison and a write in one statement, which is what makes a
// cross-node compare-and-set possible on this backend (Issue #3775).
var _ cfgconfig.ConditionalConfigStore = (*DatabaseConfigStore)(nil)

// DatabaseConfigStore implements ConfigStore using PostgreSQL for persistence
type DatabaseConfigStore struct {
	db      *sql.DB
	config  map[string]interface{}
	mutex   sync.RWMutex
	schemas DatabaseSchemas
}

// NewDatabaseConfigStore creates a new PostgreSQL-based configuration store
// backed by the shared connection pool db (owned by DatabaseProvider).
func NewDatabaseConfigStore(db *sql.DB, config map[string]interface{}) (*DatabaseConfigStore, error) {
	store := &DatabaseConfigStore{
		db:      db,
		config:  config,
		schemas: NewDatabaseSchemas(),
	}

	// Initialize database schema
	if err := store.initializeSchema(); err != nil {
		return nil, fmt.Errorf("failed to initialize database schema: %w", err)
	}

	return store, nil
}

// initializeSchema creates the necessary database tables and indexes for configuration storage
func (s *DatabaseConfigStore) initializeSchema() error {
	ctx := context.Background()

	// Use PostgreSQL advisory lock to prevent concurrent schema initialization
	// Lock ID: 12345678 (arbitrary but consistent)
	const schemaLockID = 12345678

	// Acquire advisory lock - will wait if another instance is initializing
	if _, err := s.db.ExecContext(ctx, "SELECT pg_advisory_lock($1)", schemaLockID); err != nil {
		return fmt.Errorf("failed to acquire schema initialization lock: %w", err)
	}

	// Ensure we release the lock when done
	defer func() {
		if _, err := s.db.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", schemaLockID); err != nil {
			// Log but don't fail - lock will be released when connection closes
			// This is non-critical since PostgreSQL will release advisory locks when connection closes
			_ = err // Explicitly ignore error to satisfy linter
		}
	}()

	// Create configs table
	if err := s.schemas.CreateConfigsTable(ctx, s.db); err != nil {
		return fmt.Errorf("failed to create configs table: %w", err)
	}

	// Create config history table for versioning
	if err := s.schemas.CreateConfigHistoryTable(ctx, s.db); err != nil {
		return fmt.Errorf("failed to create config_history table: %w", err)
	}

	return nil
}

// StoreConfig stores a configuration entry in the database with versioning and history tracking
func (s *DatabaseConfigStore) StoreConfig(ctx context.Context, config *cfgconfig.ConfigEntry) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// Validate required fields
	if err := s.validateConfigEntry(config); err != nil {
		return err
	}

	// Begin transaction for atomic operations
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Set metadata
	now := time.Now()
	if config.CreatedAt.IsZero() {
		config.CreatedAt = now
	}
	config.UpdatedAt = now
	config.Format = cfgconfig.ConfigFormatYAML

	// Calculate checksum
	hasher := sha256.New()
	hasher.Write(config.Data)
	config.Checksum = hex.EncodeToString(hasher.Sum(nil))

	// Check if configuration already exists to determine version and operation
	existingConfig, err := s.getConfigInternal(ctx, tx, config.Key)
	if err != nil && !errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return fmt.Errorf("failed to read existing configuration: %w", err)
	}
	isUpdate := err == nil && existingConfig != nil

	if isUpdate {
		config.Version = existingConfig.Version + 1
	} else {
		config.Version = 1
	}

	// Serialize metadata and tags
	metadataJSON, err := serializeMetadata(config.Metadata)
	if err != nil {
		return fmt.Errorf("failed to serialize metadata: %w", err)
	}

	// Insert or update configuration
	query := `
		INSERT INTO configs (tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, updated_at, created_by, updated_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		ON CONFLICT (tenant_id, namespace, name, scope) DO UPDATE SET
			version = EXCLUDED.version,
			format = EXCLUDED.format,
			data = EXCLUDED.data,
			checksum = EXCLUDED.checksum,
			metadata = EXCLUDED.metadata,
			tags = EXCLUDED.tags,
			source = EXCLUDED.source,
			updated_at = EXCLUDED.updated_at,
			updated_by = EXCLUDED.updated_by
		RETURNING id
	`

	var configID int
	err = tx.QueryRowContext(ctx, query,
		config.Key.TenantID,
		config.Key.Namespace,
		config.Key.Name,
		config.Key.Scope,
		config.Version,
		string(config.Format),
		string(config.Data),
		config.Checksum,
		metadataJSON,
		pq.Array(config.Tags),
		config.Source,
		config.CreatedAt,
		config.UpdatedAt,
		config.CreatedBy,
		config.UpdatedBy,
	).Scan(&configID)

	if err != nil {
		return fmt.Errorf("failed to store configuration: %w", err)
	}

	// Store history entry for audit trail
	operation := "create"
	if isUpdate {
		operation = "update"
	}

	historyQuery := `
		INSERT INTO config_history (config_id, tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, created_by, operation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`

	_, err = tx.ExecContext(ctx, historyQuery,
		configID,
		config.Key.TenantID,
		config.Key.Namespace,
		config.Key.Name,
		config.Key.Scope,
		config.Version,
		string(config.Format),
		string(config.Data),
		config.Checksum,
		metadataJSON,
		pq.Array(config.Tags),
		config.Source,
		config.CreatedAt,
		config.CreatedBy,
		operation,
	)

	if err != nil {
		return fmt.Errorf("failed to store configuration history: %w", err)
	}

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// CompareAndSwapConfig implements cfgconfig.ConditionalConfigStore (Issue #3775).
//
// The version comparison and the write happen inside a single SQL statement, so
// the guarantee holds across controller nodes and not merely within this process:
//
//   - expectedVersion 0 uses INSERT ... ON CONFLICT DO NOTHING. Two nodes racing to
//     create the same key both attempt the insert; PostgreSQL admits exactly one and
//     returns no row to the other, whatever the isolation level.
//   - expectedVersion > 0 uses UPDATE ... WHERE version = $expected. Under READ
//     COMMITTED a second node's UPDATE blocks on the first node's row lock and then
//     re-evaluates its WHERE clause against the committed row, where version has
//     already moved on — so it matches nothing and reports ok=false.
//
// This is what StoreConfig cannot offer: StoreConfig reads the current version and
// then upserts with EXCLUDED.version, so two concurrent callers can both read
// version N and both commit N+1 — a lost update in which both callers believe they
// won. Anything building a compare-and-set on top of a ConfigStore must use this
// method, never StoreConfig bracketed by a lock.
func (s *DatabaseConfigStore) CompareAndSwapConfig(ctx context.Context, config *cfgconfig.ConfigEntry, expectedVersion int64) (int64, bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if err := s.validateConfigEntry(config); err != nil {
		return 0, false, err
	}
	if expectedVersion < 0 {
		return 0, false, fmt.Errorf("expected version cannot be negative")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now()
	if config.CreatedAt.IsZero() {
		config.CreatedAt = now
	}
	config.UpdatedAt = now
	config.Format = cfgconfig.ConfigFormatYAML

	hasher := sha256.New()
	hasher.Write(config.Data)
	config.Checksum = hex.EncodeToString(hasher.Sum(nil))

	config.Version = expectedVersion + 1

	metadataJSON, err := serializeMetadata(config.Metadata)
	if err != nil {
		return 0, false, fmt.Errorf("failed to serialize metadata: %w", err)
	}

	var (
		configID  int
		operation string
	)
	if expectedVersion == 0 {
		operation = "create"
		const insertQuery = `
			INSERT INTO configs (tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, updated_at, created_by, updated_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
			ON CONFLICT (tenant_id, namespace, name, scope) DO NOTHING
			RETURNING id
		`
		err = tx.QueryRowContext(ctx, insertQuery,
			config.Key.TenantID,
			config.Key.Namespace,
			config.Key.Name,
			config.Key.Scope,
			config.Version,
			string(config.Format),
			string(config.Data),
			config.Checksum,
			metadataJSON,
			pq.Array(config.Tags),
			config.Source,
			config.CreatedAt,
			config.UpdatedAt,
			config.CreatedBy,
			config.UpdatedBy,
		).Scan(&configID)
	} else {
		operation = "update"
		const updateQuery = `
			UPDATE configs SET
				version = $5,
				format = $6,
				data = $7,
				checksum = $8,
				metadata = $9,
				tags = $10,
				source = $11,
				updated_at = $12,
				updated_by = $13
			WHERE tenant_id = $1 AND namespace = $2 AND name = $3 AND scope = $4 AND version = $14
			RETURNING id
		`
		err = tx.QueryRowContext(ctx, updateQuery,
			config.Key.TenantID,
			config.Key.Namespace,
			config.Key.Name,
			config.Key.Scope,
			config.Version,
			string(config.Format),
			string(config.Data),
			config.Checksum,
			metadataJSON,
			pq.Array(config.Tags),
			config.Source,
			config.UpdatedAt,
			config.UpdatedBy,
			expectedVersion,
		).Scan(&configID)
	}
	if err != nil {
		if err == sql.ErrNoRows {
			// The conditional write matched nothing: another writer holds the key at a
			// different version. A lost race, not a storage failure.
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("failed to compare-and-swap configuration: %w", err)
	}

	const historyQuery = `
		INSERT INTO config_history (config_id, tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, created_by, operation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`
	if _, err := tx.ExecContext(ctx, historyQuery,
		configID,
		config.Key.TenantID,
		config.Key.Namespace,
		config.Key.Name,
		config.Key.Scope,
		config.Version,
		string(config.Format),
		string(config.Data),
		config.Checksum,
		metadataJSON,
		pq.Array(config.Tags),
		config.Source,
		config.CreatedAt,
		config.CreatedBy,
		operation,
	); err != nil {
		return 0, false, fmt.Errorf("failed to store configuration history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, false, fmt.Errorf("failed to commit transaction: %w", err)
	}

	return config.Version, true, nil
}

// GetConfig retrieves a configuration entry from the database
func (s *DatabaseConfigStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	return s.getConfigInternal(ctx, s.db, key)
}

// getConfigInternal retrieves a configuration entry (can be used within transactions)
func (s *DatabaseConfigStore) getConfigInternal(ctx context.Context, querier interface {
	QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row
}, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	query := `
		SELECT tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, updated_at, created_by, updated_by
		FROM configs
		WHERE tenant_id = $1 AND namespace = $2 AND name = $3 AND scope = $4
	`

	row := querier.QueryRowContext(ctx, query, key.TenantID, key.Namespace, key.Name, key.Scope)

	config := &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{},
	}
	var formatStr string
	var metadataJSON []byte
	var tags pq.StringArray

	err := row.Scan(
		&config.Key.TenantID,
		&config.Key.Namespace,
		&config.Key.Name,
		&config.Key.Scope,
		&config.Version,
		&formatStr,
		&config.Data,
		&config.Checksum,
		&metadataJSON,
		&tags,
		&config.Source,
		&config.CreatedAt,
		&config.UpdatedAt,
		&config.CreatedBy,
		&config.UpdatedBy,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, cfgconfig.ErrConfigNotFound
		}
		return nil, fmt.Errorf("failed to get configuration: %w", err)
	}

	config.Format = cfgconfig.ConfigFormat(formatStr)
	config.Tags = []string(tags)

	if len(metadataJSON) > 0 {
		metadata, err := deserializeMetadata(metadataJSON)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize metadata: %w", err)
		}
		config.Metadata = metadata
	}

	return config, nil
}

// DeleteConfig removes a configuration entry from the database
func (s *DatabaseConfigStore) DeleteConfig(ctx context.Context, key *cfgconfig.ConfigKey) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// Begin transaction
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Get the configuration before deletion for history
	existingConfig, err := s.getConfigInternal(ctx, tx, key)
	if err != nil {
		return err // Will return ErrConfigNotFound if not found
	}

	// Delete the configuration
	query := `DELETE FROM configs WHERE tenant_id = $1 AND namespace = $2 AND name = $3 AND scope = $4`

	result, err := tx.ExecContext(ctx, query, key.TenantID, key.Namespace, key.Name, key.Scope)
	if err != nil {
		return fmt.Errorf("failed to delete configuration: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return cfgconfig.ErrConfigNotFound
	}

	// Store deletion in history
	historyQuery := `
		INSERT INTO config_history (config_id, tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, created_by, operation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`

	metadataJSON, _ := serializeMetadata(existingConfig.Metadata)

	_, err = tx.ExecContext(ctx, historyQuery,
		-1, // Special ID for deleted configs
		existingConfig.Key.TenantID,
		existingConfig.Key.Namespace,
		existingConfig.Key.Name,
		existingConfig.Key.Scope,
		existingConfig.Version,
		string(existingConfig.Format),
		string(existingConfig.Data),
		existingConfig.Checksum,
		metadataJSON,
		pq.Array(existingConfig.Tags),
		existingConfig.Source,
		time.Now(),
		"", // Could be set to user who performed deletion
		"delete",
	)

	if err != nil {
		return fmt.Errorf("failed to store deletion history: %w", err)
	}

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// ListConfigs lists configuration entries matching the filter with optimized database queries
func (s *DatabaseConfigStore) ListConfigs(ctx context.Context, filter *cfgconfig.ConfigFilter) ([]*cfgconfig.ConfigEntry, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	// Build query with filters
	baseQuery := `
		SELECT tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, updated_at, created_by, updated_by
		FROM configs
	`

	var args []interface{}
	whereClause, args := buildConfigFilterQuery(filter, args)
	orderClause := buildConfigOrderByClause(filter)
	limitClause := buildConfigLimitOffsetClause(filter)

	// #nosec G202 -- helper-produced clauses use fixed/allowlisted structure and
	// bind every caller-controlled value through args.
	query := baseQuery + " " + whereClause + " " + orderClause + limitClause

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list configurations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var configs []*cfgconfig.ConfigEntry

	for rows.Next() {
		config := &cfgconfig.ConfigEntry{
			Key: &cfgconfig.ConfigKey{},
		}
		var formatStr string
		var metadataJSON []byte
		var tags pq.StringArray

		err := rows.Scan(
			&config.Key.TenantID,
			&config.Key.Namespace,
			&config.Key.Name,
			&config.Key.Scope,
			&config.Version,
			&formatStr,
			&config.Data,
			&config.Checksum,
			&metadataJSON,
			&tags,
			&config.Source,
			&config.CreatedAt,
			&config.UpdatedAt,
			&config.CreatedBy,
			&config.UpdatedBy,
		)

		if err != nil {
			return nil, fmt.Errorf("failed to scan configuration: %w", err)
		}

		config.Format = cfgconfig.ConfigFormat(formatStr)
		config.Tags = []string(tags)

		if len(metadataJSON) > 0 {
			metadata, err := deserializeMetadata(metadataJSON)
			if err != nil {
				return nil, fmt.Errorf("failed to deserialize metadata: %w", err)
			}
			config.Metadata = metadata
		}

		configs = append(configs, config)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating configurations: %w", err)
	}

	return configs, nil
}

// GetConfigHistory gets version history for a configuration using the history table
func (s *DatabaseConfigStore) GetConfigHistory(ctx context.Context, key *cfgconfig.ConfigKey, limit int) ([]*cfgconfig.ConfigEntry, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	query := `
		SELECT tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, created_by
		FROM config_history
		WHERE tenant_id = $1 AND namespace = $2 AND name = $3 AND scope = $4
		ORDER BY version DESC
		LIMIT $5
	`

	rows, err := s.db.QueryContext(ctx, query, key.TenantID, key.Namespace, key.Name, key.Scope, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to get configuration history: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var configs []*cfgconfig.ConfigEntry

	for rows.Next() {
		config := &cfgconfig.ConfigEntry{
			Key: &cfgconfig.ConfigKey{},
		}
		var formatStr string
		var metadataJSON []byte
		var tags pq.StringArray

		err := rows.Scan(
			&config.Key.TenantID,
			&config.Key.Namespace,
			&config.Key.Name,
			&config.Key.Scope,
			&config.Version,
			&formatStr,
			&config.Data,
			&config.Checksum,
			&metadataJSON,
			&tags,
			&config.Source,
			&config.CreatedAt,
			&config.CreatedBy,
		)

		if err != nil {
			return nil, fmt.Errorf("failed to scan configuration history: %w", err)
		}

		config.Format = cfgconfig.ConfigFormat(formatStr)
		config.Tags = []string(tags)

		if len(metadataJSON) > 0 {
			metadata, err := deserializeMetadata(metadataJSON)
			if err != nil {
				return nil, fmt.Errorf("failed to deserialize metadata: %w", err)
			}
			config.Metadata = metadata
		}

		configs = append(configs, config)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating configuration history: %w", err)
	}

	return configs, nil
}

// GetConfigVersion gets a specific version of a configuration
func (s *DatabaseConfigStore) GetConfigVersion(ctx context.Context, key *cfgconfig.ConfigKey, version int64) (*cfgconfig.ConfigEntry, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	query := `
		SELECT tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, created_by
		FROM config_history
		WHERE tenant_id = $1 AND namespace = $2 AND name = $3 AND scope = $4 AND version = $5
	`

	row := s.db.QueryRowContext(ctx, query, key.TenantID, key.Namespace, key.Name, key.Scope, version)

	config := &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{},
	}
	var formatStr string
	var metadataJSON []byte
	var tags pq.StringArray

	err := row.Scan(
		&config.Key.TenantID,
		&config.Key.Namespace,
		&config.Key.Name,
		&config.Key.Scope,
		&config.Version,
		&formatStr,
		&config.Data,
		&config.Checksum,
		&metadataJSON,
		&tags,
		&config.Source,
		&config.CreatedAt,
		&config.CreatedBy,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, cfgconfig.ErrConfigNotFound
		}
		return nil, fmt.Errorf("failed to get configuration version: %w", err)
	}

	config.Format = cfgconfig.ConfigFormat(formatStr)
	config.Tags = []string(tags)

	if len(metadataJSON) > 0 {
		metadata, err := deserializeMetadata(metadataJSON)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize metadata: %w", err)
		}
		config.Metadata = metadata
	}

	return config, nil
}

// StoreConfigBatch stores multiple configurations in a single transaction for performance
func (s *DatabaseConfigStore) StoreConfigBatch(ctx context.Context, configs []*cfgconfig.ConfigEntry) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// Begin transaction for atomic batch operation
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Store each configuration
	for _, config := range configs {
		if err := s.storeConfigInTransaction(ctx, tx, config); err != nil {
			return fmt.Errorf("failed to store configuration %s: %w", config.Key.String(), err)
		}
	}

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit batch transaction: %w", err)
	}

	return nil
}

// DeleteConfigBatch deletes multiple configurations in a single transaction
func (s *DatabaseConfigStore) DeleteConfigBatch(ctx context.Context, keys []*cfgconfig.ConfigKey) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// Begin transaction for atomic batch operation
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Delete each configuration
	for _, key := range keys {
		if err := s.deleteConfigInTransaction(ctx, tx, key); err != nil {
			return fmt.Errorf("failed to delete configuration %s: %w", key.String(), err)
		}
	}

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit batch deletion transaction: %w", err)
	}

	return nil
}

// ResolveConfigWithInheritance resolves configuration with inheritance
func (s *DatabaseConfigStore) ResolveConfigWithInheritance(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	// Design decision: config inheritance resolution is implemented in the config/git provider; the database provider returns a flat config view until the inheritance layer is ported.
	return s.GetConfig(ctx, key)
}

// ValidateConfig validates a configuration entry
func (s *DatabaseConfigStore) ValidateConfig(ctx context.Context, config *cfgconfig.ConfigEntry) error {
	return s.validateConfigEntry(config)
}

// GetConfigStats returns statistics about stored configurations using optimized queries
func (s *DatabaseConfigStore) GetConfigStats(ctx context.Context) (*cfgconfig.ConfigStats, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	stats := &cfgconfig.ConfigStats{
		ConfigsByTenant:    make(map[string]int64),
		ConfigsByFormat:    make(map[string]int64),
		ConfigsByNamespace: make(map[string]int64),
		LastUpdated:        time.Now(),
	}

	// Get overall statistics
	overallQuery := `
		SELECT 
			COUNT(*) as total_configs,
			COALESCE(SUM(LENGTH(data)), 0) as total_size,
			COALESCE(ROUND(AVG(LENGTH(data))), 0) as average_size,
			MIN(created_at) as oldest_config,
			MAX(updated_at) as newest_config
		FROM configs
	`

	row := s.db.QueryRowContext(ctx, overallQuery)
	err := row.Scan(&stats.TotalConfigs, &stats.TotalSize, &stats.AverageSize, &stats.OldestConfig, &stats.NewestConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to get overall statistics: %w", err)
	}

	// Get statistics by tenant
	tenantQuery := `SELECT tenant_id, COUNT(*) FROM configs GROUP BY tenant_id`
	rows, err := s.db.QueryContext(ctx, tenantQuery)
	if err != nil {
		return nil, fmt.Errorf("failed to get tenant statistics: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var tenantID string
		var count int64
		if err := rows.Scan(&tenantID, &count); err != nil {
			return nil, fmt.Errorf("failed to scan tenant statistics: %w", err)
		}
		stats.ConfigsByTenant[tenantID] = count
	}

	// Get statistics by format
	formatQuery := `SELECT format, COUNT(*) FROM configs GROUP BY format`
	rows, err = s.db.QueryContext(ctx, formatQuery)
	if err != nil {
		return nil, fmt.Errorf("failed to get format statistics: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var format string
		var count int64
		if err := rows.Scan(&format, &count); err != nil {
			return nil, fmt.Errorf("failed to scan format statistics: %w", err)
		}
		stats.ConfigsByFormat[format] = count
	}

	// Get statistics by namespace
	namespaceQuery := `SELECT namespace, COUNT(*) FROM configs GROUP BY namespace`
	rows, err = s.db.QueryContext(ctx, namespaceQuery)
	if err != nil {
		return nil, fmt.Errorf("failed to get namespace statistics: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var namespace string
		var count int64
		if err := rows.Scan(&namespace, &count); err != nil {
			return nil, fmt.Errorf("failed to scan namespace statistics: %w", err)
		}
		stats.ConfigsByNamespace[namespace] = count
	}

	return stats, nil
}

// Helper methods

// validateConfigEntry validates a configuration entry
func (s *DatabaseConfigStore) validateConfigEntry(config *cfgconfig.ConfigEntry) error {
	if config.Key == nil {
		return cfgconfig.ErrNameRequired
	}
	if config.Key.TenantID == "" {
		return cfgconfig.ErrTenantRequired
	}
	if config.Key.Namespace == "" {
		return cfgconfig.ErrNamespaceRequired
	}
	if config.Key.Name == "" {
		return cfgconfig.ErrNameRequired
	}
	if len(config.Data) == 0 {
		return fmt.Errorf("configuration data cannot be empty")
	}

	return validateConfigKeySegments(config.Key)
}

// validateConfigKeySegments applies the config stores' one key-segment rule
// (keysafe.ValidateLeafField) to the namespace, the name and a non-empty scope, the
// same fields FlatFileConfigStore.validateConfigKey checks, so a key one store
// refuses is refused by every store. The tenant ID is not checked here.
func validateConfigKeySegments(key *cfgconfig.ConfigKey) error {
	if err := keysafe.ValidateLeafField("namespace", key.Namespace); err != nil {
		return err
	}
	if err := keysafe.ValidateLeafField("name", key.Name); err != nil {
		return err
	}
	if key.Scope != "" {
		return keysafe.ValidateLeafField("scope", key.Scope)
	}
	return nil
}

// storeConfigInTransaction stores a config within an existing transaction
func (s *DatabaseConfigStore) storeConfigInTransaction(ctx context.Context, tx *sql.Tx, config *cfgconfig.ConfigEntry) error {
	// Validate configuration
	if err := s.validateConfigEntry(config); err != nil {
		return err
	}

	// Set metadata
	now := time.Now()
	if config.CreatedAt.IsZero() {
		config.CreatedAt = now
	}
	config.UpdatedAt = now
	config.Format = cfgconfig.ConfigFormatYAML

	// Calculate checksum
	hasher := sha256.New()
	hasher.Write(config.Data)
	config.Checksum = hex.EncodeToString(hasher.Sum(nil))

	// Check if configuration already exists
	existingConfig, err := s.getConfigInternal(ctx, tx, config.Key)
	if err != nil && !errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return fmt.Errorf("failed to read existing configuration: %w", err)
	}
	isUpdate := err == nil && existingConfig != nil

	if isUpdate {
		config.Version = existingConfig.Version + 1
	} else {
		config.Version = 1
	}

	// Serialize metadata
	metadataJSON, err := serializeMetadata(config.Metadata)
	if err != nil {
		return fmt.Errorf("failed to serialize metadata: %w", err)
	}

	// Insert or update configuration
	query := `
		INSERT INTO configs (tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, updated_at, created_by, updated_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		ON CONFLICT (tenant_id, namespace, name, scope) DO UPDATE SET
			version = EXCLUDED.version,
			format = EXCLUDED.format,
			data = EXCLUDED.data,
			checksum = EXCLUDED.checksum,
			metadata = EXCLUDED.metadata,
			tags = EXCLUDED.tags,
			source = EXCLUDED.source,
			updated_at = EXCLUDED.updated_at,
			updated_by = EXCLUDED.updated_by
		RETURNING id
	`

	var configID int
	err = tx.QueryRowContext(ctx, query,
		config.Key.TenantID,
		config.Key.Namespace,
		config.Key.Name,
		config.Key.Scope,
		config.Version,
		string(config.Format),
		string(config.Data),
		config.Checksum,
		metadataJSON,
		pq.Array(config.Tags),
		config.Source,
		config.CreatedAt,
		config.UpdatedAt,
		config.CreatedBy,
		config.UpdatedBy,
	).Scan(&configID)

	if err != nil {
		return fmt.Errorf("failed to store configuration: %w", err)
	}

	// Store history entry
	operation := "create"
	if isUpdate {
		operation = "update"
	}

	historyQuery := `
		INSERT INTO config_history (config_id, tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, created_by, operation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`

	_, err = tx.ExecContext(ctx, historyQuery,
		configID,
		config.Key.TenantID,
		config.Key.Namespace,
		config.Key.Name,
		config.Key.Scope,
		config.Version,
		string(config.Format),
		string(config.Data),
		config.Checksum,
		metadataJSON,
		pq.Array(config.Tags),
		config.Source,
		config.CreatedAt,
		config.CreatedBy,
		operation,
	)

	if err != nil {
		return fmt.Errorf("failed to store configuration history: %w", err)
	}

	return nil
}

// CompareAndDeleteConfig deletes the entry under key only if it is stored at exactly
// version expectedVersion. An absent entry or one at another version is reported as
// ok=false with a nil error, like a lost CompareAndSwapConfig race. The DELETE carries
// the version in its WHERE clause, so under READ COMMITTED a concurrent update that
// commits first moves the version on and the delete matches nothing.
func (s *DatabaseConfigStore) CompareAndDeleteConfig(ctx context.Context, key *cfgconfig.ConfigKey, expectedVersion int64) (bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if expectedVersion <= 0 {
		return false, fmt.Errorf("expected version must be positive")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	deleted, err := s.deleteConfigVersionInTransaction(ctx, tx, key, expectedVersion)
	if errors.Is(err, cfgconfig.ErrConfigNotFound) || (err == nil && !deleted) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to commit transaction: %w", err)
	}
	return true, nil
}

// deleteConfigInTransaction deletes a config within an existing transaction
func (s *DatabaseConfigStore) deleteConfigInTransaction(ctx context.Context, tx *sql.Tx, key *cfgconfig.ConfigKey) error {
	_, err := s.deleteConfigVersionInTransaction(ctx, tx, key, 0)
	return err
}

// deleteConfigVersionInTransaction deletes a config within an existing transaction and
// records the deletion in its history. expectedVersion 0 deletes whatever version is
// stored; a positive expectedVersion deletes only that version and otherwise reports
// deleted=false with a nil error. An absent entry is ErrConfigNotFound.
func (s *DatabaseConfigStore) deleteConfigVersionInTransaction(ctx context.Context, tx *sql.Tx, key *cfgconfig.ConfigKey, expectedVersion int64) (bool, error) {
	// Get the configuration before deletion for history
	existingConfig, err := s.getConfigInternal(ctx, tx, key)
	if err != nil {
		return false, err // Will return ErrConfigNotFound if not found
	}
	if expectedVersion != 0 && existingConfig.Version != expectedVersion {
		return false, nil
	}

	// Delete the configuration (only the expected version, when one is given)
	query := `DELETE FROM configs WHERE tenant_id = $1 AND namespace = $2 AND name = $3 AND scope = $4 AND ($5 = 0 OR version = $5)`

	result, err := tx.ExecContext(ctx, query, key.TenantID, key.Namespace, key.Name, key.Scope, expectedVersion)
	if err != nil {
		return false, fmt.Errorf("failed to delete configuration: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		if expectedVersion != 0 {
			return false, nil
		}
		return false, cfgconfig.ErrConfigNotFound
	}

	// Store deletion in history
	historyQuery := `
		INSERT INTO config_history (config_id, tenant_id, namespace, name, scope, version, format, data, checksum, metadata, tags, source, created_at, created_by, operation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`

	metadataJSON, _ := serializeMetadata(existingConfig.Metadata)

	_, err = tx.ExecContext(ctx, historyQuery,
		-1, // Special ID for deleted configs
		existingConfig.Key.TenantID,
		existingConfig.Key.Namespace,
		existingConfig.Key.Name,
		existingConfig.Key.Scope,
		existingConfig.Version,
		string(existingConfig.Format),
		string(existingConfig.Data),
		existingConfig.Checksum,
		metadataJSON,
		pq.Array(existingConfig.Tags),
		existingConfig.Source,
		time.Now(),
		"", // Could be set to user who performed deletion
		"delete",
	)

	if err != nil {
		return false, fmt.Errorf("failed to store deletion history: %w", err)
	}

	return true, nil
}

// Close closes the database connection
// Close is a no-op: the underlying connection pool is owned and closed by
// DatabaseProvider, not by individual stores (ADR-031 Decision 6).
func (s *DatabaseConfigStore) Close() error {
	return nil
}
