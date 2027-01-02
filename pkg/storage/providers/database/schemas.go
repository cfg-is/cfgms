// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database provides schema management for PostgreSQL storage provider
package database

import (
	"context"
	"fmt"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/logstore"
)

// Tenant-isolated tables. These constants are the only table names handed to
// applyTenantRLS (rls_apply.go).
const (
	tableSessions          = "sessions"
	tableStewardRecords    = "steward_records"
	tableCommandRecords    = "command_records"
	tableRolloutRecords    = "cfgms_rollout_records"
	tableUpgradeRecords    = "cfgms_upgrade_records"
	tableBatchJobs         = "cfgms_batch_jobs"
	tableBatchJobSteps     = "cfgms_batch_job_steps"
	tableStewardLogs       = logstore.EntriesTable
	tableSessionTokenStore = "session_token_store"
)

// DatabaseSchemas manages database schema creation and migrations
type DatabaseSchemas struct{}

// NewDatabaseSchemas creates a new schema manager
func NewDatabaseSchemas() DatabaseSchemas {
	return DatabaseSchemas{}
}

// CreateConfigsTable creates the configs table for configuration storage
func (s DatabaseSchemas) CreateConfigsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	// Create table with proper data types and constraints
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS configs (
			id SERIAL PRIMARY KEY,
			tenant_id VARCHAR(255) NOT NULL,
			namespace VARCHAR(255) NOT NULL,
			name VARCHAR(255) NOT NULL,
			scope VARCHAR(255) DEFAULT '',
			version BIGINT NOT NULL DEFAULT 1,
			format VARCHAR(10) NOT NULL DEFAULT 'yaml',
			data TEXT NOT NULL,
			checksum VARCHAR(64) NOT NULL,
			metadata JSONB DEFAULT '{}',
			tags TEXT[] DEFAULT '{}',
			source VARCHAR(255) DEFAULT '',
			created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			created_by VARCHAR(255) DEFAULT '',
			updated_by VARCHAR(255) DEFAULT '',
			
			-- Ensure unique configuration per tenant/namespace/name/scope combination
			UNIQUE(tenant_id, namespace, name, scope)
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create configs table: %w", err)
	}

	// Create indexes for performance and tenant isolation
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_configs_tenant_id ON configs(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_configs_tenant_namespace ON configs(tenant_id, namespace);",
		"CREATE INDEX IF NOT EXISTS idx_configs_tenant_namespace_name ON configs(tenant_id, namespace, name);",
		"CREATE INDEX IF NOT EXISTS idx_configs_created_at ON configs(created_at);",
		//duplication:justified pkg/storage/providers/database/schemas.go -- repeated schema-creation scaffold; the lock-safe wrapper line (Issue #6101) lifted this run over the clone threshold and the DDL text is unchanged
		"CREATE INDEX IF NOT EXISTS idx_configs_updated_at ON configs(updated_at);",
		"CREATE INDEX IF NOT EXISTS idx_configs_version ON configs(version);",
		"CREATE INDEX IF NOT EXISTS idx_configs_tags ON configs USING GIN(tags);", // GIN index for array search
		"CREATE INDEX IF NOT EXISTS idx_configs_format ON configs(format);",
		"CREATE INDEX IF NOT EXISTS idx_configs_created_by ON configs(created_by);",
		"CREATE INDEX IF NOT EXISTS idx_configs_updated_by ON configs(updated_by);",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create index: %w", err)
		}
	}

	return nil
}

// CreateConfigHistoryTable creates the config_history table for version tracking
func (s DatabaseSchemas) CreateConfigHistoryTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	// Create history table for configuration versioning
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS config_history (
			id SERIAL PRIMARY KEY,
			config_id INTEGER NOT NULL,
			tenant_id VARCHAR(255) NOT NULL,
			namespace VARCHAR(255) NOT NULL,
			name VARCHAR(255) NOT NULL,
			scope VARCHAR(255) DEFAULT '',
			version BIGINT NOT NULL,
			format VARCHAR(10) NOT NULL,
			data TEXT NOT NULL,
			checksum VARCHAR(64) NOT NULL,
			metadata JSONB DEFAULT '{}',
			tags TEXT[] DEFAULT '{}',
			source VARCHAR(255) DEFAULT '',
			created_at TIMESTAMP WITH TIME ZONE NOT NULL,
			created_by VARCHAR(255) DEFAULT '',
			operation VARCHAR(50) NOT NULL DEFAULT 'update' -- 'create', 'update', 'delete'
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create config_history table: %w", err)
	}

	// Create indexes for historical queries
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_config_history_config_id ON config_history(config_id);",
		"CREATE INDEX IF NOT EXISTS idx_config_history_tenant_id ON config_history(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_config_history_tenant_namespace_name ON config_history(tenant_id, namespace, name);",
		"CREATE INDEX IF NOT EXISTS idx_config_history_version ON config_history(version);",
		"CREATE INDEX IF NOT EXISTS idx_config_history_created_at ON config_history(created_at);",
		"CREATE INDEX IF NOT EXISTS idx_config_history_operation ON config_history(operation);",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create index: %w", err)
		}
	}

	return nil
}

// CreateAuditEntriesTable creates the audit_entries table for audit logging
func (s DatabaseSchemas) CreateAuditEntriesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	// Create table with proper data types for audit entries
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS audit_entries (
			id VARCHAR(255) PRIMARY KEY,
			tenant_id VARCHAR(255) NOT NULL,
			timestamp TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			event_type VARCHAR(50) NOT NULL,
			action VARCHAR(100) NOT NULL,
			user_id VARCHAR(255) NOT NULL,
			user_type VARCHAR(20) NOT NULL DEFAULT 'human',
			session_id VARCHAR(255) DEFAULT '',
			resource_type VARCHAR(100) NOT NULL,
			resource_id VARCHAR(255) NOT NULL,
			resource_name VARCHAR(500) DEFAULT '',
			result VARCHAR(20) NOT NULL,
			error_code VARCHAR(100) DEFAULT '',
			error_message TEXT DEFAULT '',
			request_id VARCHAR(255) DEFAULT '',
			ip_address INET,
			user_agent TEXT DEFAULT '',
			method VARCHAR(20) DEFAULT '',
			path VARCHAR(1000) DEFAULT '',
			details JSONB DEFAULT '{}',
			changes JSONB DEFAULT '{}',
			tags TEXT[] DEFAULT '{}',
			severity VARCHAR(20) NOT NULL DEFAULT 'low',
			source VARCHAR(100) NOT NULL,
			version VARCHAR(20) DEFAULT '1.0',
			checksum VARCHAR(64) NOT NULL,
			sequence_number BIGINT NOT NULL DEFAULT 0,
			previous_checksum VARCHAR(64) NOT NULL DEFAULT ''
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create audit_entries table: %w", err)
	}
	// Migration 026.
	if _, err := db.ExecContext(ctx, `ALTER TABLE audit_entries ADD COLUMN IF NOT EXISTS ip_address_text TEXT`); err != nil {
		return fmt.Errorf("failed to add audit_entries.ip_address_text: %w", err)
	}

	// Create indexes for efficient audit queries and tenant isolation
	indexes := []string{
		// Primary query patterns
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_tenant_id ON audit_entries(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_timestamp ON audit_entries(timestamp);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_tenant_timestamp ON audit_entries(tenant_id, timestamp);",

		// User and session tracking
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_user_id ON audit_entries(user_id);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_session_id ON audit_entries(session_id);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_user_type ON audit_entries(user_type);",

		// Event and action analysis
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_event_type ON audit_entries(event_type);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_action ON audit_entries(action);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_event_action ON audit_entries(event_type, action);",

		// Resource tracking
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_resource_type ON audit_entries(resource_type);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_resource_id ON audit_entries(resource_id);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_resource_type_id ON audit_entries(resource_type, resource_id);",

		// Security monitoring
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_result ON audit_entries(result);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_severity ON audit_entries(severity);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_failed_actions ON audit_entries(result) WHERE result IN ('failure', 'error', 'denied');",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_security_events ON audit_entries(event_type, severity) WHERE event_type = 'security_event';",

		// Network and request tracking
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_ip_address ON audit_entries(ip_address);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_request_id ON audit_entries(request_id);",

		// Full-text search and tags
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_tags ON audit_entries USING GIN(tags);",       // GIN index for array search
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_details ON audit_entries USING GIN(details);", // GIN index for JSONB search

		// Compliance and reporting
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_source ON audit_entries(source);",
		"CREATE INDEX IF NOT EXISTS idx_audit_entries_tenant_event_timestamp ON audit_entries(tenant_id, event_type, timestamp);",

		// Time-based partitioning support (for future sharding) - temporarily disabled
		// Complex date functions in indexes require careful IMMUTABLE handling
		// "CREATE INDEX IF NOT EXISTS idx_audit_entries_daily_partition ON audit_entries(tenant_id, date_trunc('day', timestamp));",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create index: %w", err)
		}
	}

	return ensureAuditSequenceUniqueIndex(ctx, db)
}

// auditSequenceUniqueIndex is the chain-integrity defense-in-depth index
// (Issue #3754): it guarantees at the database level that no tenant ever has
// two entries sharing a SequenceNumber, even if a bug in AppendChainedEntry's
// locking were to slip past it. Partial so pre-chain legacy rows
// (sequence_number = 0, see VerifyChain) remain unconstrained — many such rows
// share tenant_id.
const auditSequenceUniqueIndex = "idx_audit_entries_tenant_sequence_unique"

// ensureAuditSequenceUniqueIndex creates auditSequenceUniqueIndex unless rows
// written before Issue #3754 already collide on (tenant_id, sequence_number).
// Those rows predate database-serialized sequence assignment, when concurrent
// writers could compute the same MAX+1. Building the index over them fails with
// 23505 and would stop the controller from starting (Issue #4499), so the index
// is skipped and the collision count logged instead. The rows are left as they
// are: the audit log is tamper-evident and is never rewritten here, and
// VerifyChain still reports the fork.
func ensureAuditSequenceUniqueIndex(ctx context.Context, db schemaExecutor) error {
	var exists bool
	if err := db.QueryRowContext(ctx,
		"SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1)",
		auditSequenceUniqueIndex).Scan(&exists); err != nil {
		return fmt.Errorf("failed to check for index %s: %w", auditSequenceUniqueIndex, err)
	}
	if exists {
		return nil
	}

	var duplicateGroups int64
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM (
			SELECT 1 FROM audit_entries
			WHERE sequence_number > 0
			GROUP BY tenant_id, sequence_number
			HAVING COUNT(*) > 1
		) duplicates`).Scan(&duplicateGroups); err != nil {
		return fmt.Errorf("failed to check audit_entries for duplicate sequence numbers: %w", err)
	}
	if duplicateGroups > 0 {
		logging.ForComponent("storage_database").Warn(
			"audit_entries holds duplicate sequence numbers written before Issue #3754; skipping unique index",
			"index", auditSequenceUniqueIndex,
			"duplicate_groups", duplicateGroups)
		return nil
	}

	if _, err := db.ExecContext(ctx, "CREATE UNIQUE INDEX IF NOT EXISTS "+auditSequenceUniqueIndex+
		" ON audit_entries(tenant_id, sequence_number) WHERE sequence_number > 0;"); err != nil {
		return fmt.Errorf("failed to create index: %w", err)
	}
	return nil
}

// CreateAuditChainHeadsTable creates audit_chain_heads, the row-lock target
// AppendChainedEntry uses to serialize concurrent chain writers for the same
// tenant — including across separate controller nodes sharing this database
// (ADR-004 amendment, ADR-031 Decision 1, Issue #3754). One row per tenant;
// SELECT ... FOR UPDATE on that row is what makes sequence assignment atomic.
func (s DatabaseSchemas) CreateAuditChainHeadsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS audit_chain_heads (
			tenant_id       VARCHAR(255) PRIMARY KEY,
			sequence_number BIGINT NOT NULL DEFAULT 0,
			checksum        VARCHAR(64) NOT NULL DEFAULT ''
		);
	`
	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create audit_chain_heads table: %w", err)
	}
	return nil
}

// CreateAuditStatsView creates a materialized view for audit statistics
func (s DatabaseSchemas) CreateAuditStatsView(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	// Create materialized view for performance optimization of statistics queries
	createViewQuery := `
		CREATE MATERIALIZED VIEW IF NOT EXISTS audit_stats AS
		SELECT 
			tenant_id,
			event_type,
			result,
			severity,
			DATE(timestamp) as audit_date,
			COUNT(*) as entry_count,
			MIN(timestamp) as earliest_entry,
			MAX(timestamp) as latest_entry
		FROM audit_entries
		GROUP BY tenant_id, event_type, result, severity, DATE(timestamp);
	`

	if _, err := db.ExecContext(ctx, createViewQuery); err != nil {
		return fmt.Errorf("failed to create audit_stats materialized view: %w", err)
	}

	// Create indexes on the materialized view
	viewIndexes := []string{
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_stats_unique ON audit_stats(tenant_id, event_type, result, severity, audit_date);",
		"CREATE INDEX IF NOT EXISTS idx_audit_stats_tenant_id ON audit_stats(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_audit_stats_audit_date ON audit_stats(audit_date);",
		"CREATE INDEX IF NOT EXISTS idx_audit_stats_event_type ON audit_stats(event_type);",
	}

	for _, indexQuery := range viewIndexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create materialized view index: %w", err)
		}
	}

	return nil
}

// RefreshAuditStatsView refreshes the materialized view (should be called periodically)
func (s DatabaseSchemas) RefreshAuditStatsView(ctx context.Context, db schemaExecutor) error {
	refreshQuery := "REFRESH MATERIALIZED VIEW CONCURRENTLY audit_stats;"

	if _, err := db.ExecContext(ctx, refreshQuery); err != nil {
		return fmt.Errorf("failed to refresh audit_stats materialized view: %w", err)
	}

	return nil
}

// SetupHealthMonitoring creates health check functions and monitoring tables
func (s DatabaseSchemas) SetupHealthMonitoring(ctx context.Context, db schemaExecutor) error {
	// Create a simple health check table
	createHealthTableQuery := `
		CREATE TABLE IF NOT EXISTS storage_health (
			id SERIAL PRIMARY KEY,
			provider_name VARCHAR(50) NOT NULL,
			last_check TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			status VARCHAR(20) NOT NULL,
			details JSONB DEFAULT '{}',
			response_time_ms INTEGER DEFAULT 0
		);
	`

	if _, err := db.ExecContext(ctx, createHealthTableQuery); err != nil {
		return fmt.Errorf("failed to create storage_health table: %w", err)
	}

	// Create index for health monitoring
	healthIndexQuery := "CREATE INDEX IF NOT EXISTS idx_storage_health_provider ON storage_health(provider_name, last_check);"
	if _, err := db.ExecContext(ctx, healthIndexQuery); err != nil {
		return fmt.Errorf("failed to create health monitoring index: %w", err)
	}

	return nil
}

// CreateRBACTables creates all RBAC-related tables with proper indexing
func (s DatabaseSchemas) CreateRBACTables(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	// Create permissions table
	if err := s.CreateRBACPermissionsTable(ctx, db); err != nil {
		return err
	}

	// Create roles table
	if err := s.CreateRBACRolesTable(ctx, db); err != nil {
		return err
	}
	if err := s.AddRBACRolesQuerySetColumn(ctx, db); err != nil {
		return err
	}
	if err := s.AddRBACRolesQueryLimitColumn(ctx, db); err != nil {
		return err
	}

	if err := s.CreateRBACQuerySetsTable(ctx, db); err != nil {
		return err
	}

	// Create subjects table
	if err := s.CreateRBACSubjectsTable(ctx, db); err != nil {
		return err
	}
	if err := s.AddRBACSubjectsQuerySetColumn(ctx, db); err != nil {
		return err
	}

	// Create role assignments table
	if err := s.CreateRBACRoleAssignmentsTable(ctx, db); err != nil {
		return err
	}

	return nil
}

// BackfillTenantLifecycle adds the ADR-027 Decision 2 suspension provenance
// columns to a pre-existing cfgms_tenants table (migration 008). Idempotent:
// ADD COLUMN IF NOT EXISTS is a no-op on an up-to-date table.
func (s DatabaseSchemas) BackfillTenantLifecycle(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	alters := []string{
		`ALTER TABLE cfgms_tenants ADD COLUMN IF NOT EXISTS directly_suspended BOOLEAN DEFAULT false`,
		`ALTER TABLE cfgms_tenants ADD COLUMN IF NOT EXISTS cascade_suspended_from VARCHAR(255)`,
	}
	for _, stmt := range alters {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to backfill cfgms_tenants lifecycle columns: %w", err)
		}
	}
	return nil
}

// BackfillTenantBillingLabel adds the opaque billing_label column to a
// pre-existing cfgms_tenants table (migration 012), fills rows that have none
// with random values (never derived from any tenant field), and adds the unique
// index. Idempotent: labels that already exist are never changed.
func (s DatabaseSchemas) BackfillTenantBillingLabel(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`ALTER TABLE cfgms_tenants ADD COLUMN IF NOT EXISTS billing_label VARCHAR(64)`,
		`UPDATE cfgms_tenants
		 SET billing_label = 'bl-' ||
		     substr(replace(gen_random_uuid()::text, '-', ''), 1, 12) ||
		     substr(replace(gen_random_uuid()::text, '-', ''), 25, 8)
		 WHERE billing_label IS NULL OR billing_label = ''`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_cfgms_tenants_billing_label ON cfgms_tenants(billing_label)`,
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to backfill cfgms_tenants billing label: %w", err)
		}
	}
	return nil
}

// CreatePendingDeletionsTable creates cfgms_tenant_pending_deletions for ADR-027
// Decisions 3-4 (Issue #3182). Idempotent via CREATE TABLE IF NOT EXISTS.
func (s DatabaseSchemas) CreatePendingDeletionsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_tenant_pending_deletions (
			subtree_root_id   VARCHAR(255) PRIMARY KEY,
			requested_by      VARCHAR(255) NOT NULL,
			requested_at      TIMESTAMP WITH TIME ZONE NOT NULL,
			eligible_at       TIMESTAMP WITH TIME ZONE NOT NULL,
			state             VARCHAR(50)  NOT NULL DEFAULT 'hold',
			pinned_member_ids JSONB        NOT NULL DEFAULT '[]'
		)
	`
	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_tenant_pending_deletions table: %w", err)
	}
	return nil
}

// CreateTenantTables creates all tenant-related tables with proper indexing.
// directly_suspended and cascade_suspended_from (ADR-027 Decision 2) are
// included in the CREATE TABLE; BackfillTenantLifecycle handles pre-existing
// deployments missing these columns.
func (s DatabaseSchemas) CreateTenantTables(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_tenants (
			id VARCHAR(255) PRIMARY KEY,
			name VARCHAR(500) NOT NULL,
			description TEXT DEFAULT '',
			parent_id VARCHAR(255) DEFAULT NULL,
			metadata JSONB DEFAULT '{}',
			status VARCHAR(50) NOT NULL DEFAULT 'active',
			directly_suspended BOOLEAN DEFAULT false,
			cascade_suspended_from VARCHAR(255),
			billing_label VARCHAR(64),
			created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			FOREIGN KEY (parent_id) REFERENCES cfgms_tenants(id) ON DELETE RESTRICT
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_tenants table: %w", err)
	}

	// Migration for deployments created before ADR-027 (Issue #3158).
	if err := s.BackfillTenantLifecycle(ctx, db); err != nil {
		return err
	}

	// Opaque billing label column, fill and unique index (Issue #4645).
	if err := s.BackfillTenantBillingLabel(ctx, db); err != nil {
		return err
	}

	// Create the pending-deletions table (ADR-027 Decisions 3-4, Issue #3182).
	if err := s.CreatePendingDeletionsTable(ctx, db); err != nil {
		return err
	}

	// Create indexes for performance and hierarchy queries
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_cfgms_tenants_parent_id ON cfgms_tenants(parent_id);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_tenants_status ON cfgms_tenants(status);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_tenants_name ON cfgms_tenants(name);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_tenants_created_at ON cfgms_tenants(created_at);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_tenants_metadata ON cfgms_tenants USING GIN(metadata);",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create cfgms_tenants index: %w", err)
		}
	}

	return nil
}

// CreateRBACPermissionsTable creates the rbac_permissions table
func (s DatabaseSchemas) CreateRBACPermissionsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS rbac_permissions (
			id VARCHAR(255) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			description TEXT DEFAULT '',
			resource_type VARCHAR(100) NOT NULL,
			actions JSONB NOT NULL DEFAULT '[]',
			created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create rbac_permissions table: %w", err)
	}

	// Create indexes for performance
	indexes := []string{
		//duplication:justified pkg/storage/providers/database/schemas.go -- repeated schema-creation scaffold; the lock-safe wrapper line (Issue #6101) lifted this run over the clone threshold and the DDL text is unchanged
		"CREATE INDEX IF NOT EXISTS idx_rbac_permissions_resource_type ON rbac_permissions(resource_type);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_permissions_name ON rbac_permissions(name);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_permissions_actions ON rbac_permissions USING GIN(actions);",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create rbac_permissions index: %w", err)
		}
	}

	return nil
}

// CreateRBACRolesTable creates the rbac_roles table
func (s DatabaseSchemas) CreateRBACRolesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS rbac_roles (
			id VARCHAR(255) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			description TEXT DEFAULT '',
			permission_ids JSONB NOT NULL DEFAULT '[]',
			is_system_role BOOLEAN NOT NULL DEFAULT FALSE,
			tenant_id VARCHAR(255) DEFAULT '',
			parent_role_id VARCHAR(255) DEFAULT NULL,
			inheritance_type INTEGER DEFAULT 0,
			created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			FOREIGN KEY (parent_role_id) REFERENCES rbac_roles(id) ON DELETE SET NULL
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create rbac_roles table: %w", err)
	}

	// Create indexes for performance and tenant isolation
	indexes := []string{
		//duplication:justified pkg/storage/providers/database/schemas.go -- repeated schema-creation scaffold; the lock-safe wrapper line (Issue #6101) lifted this run over the clone threshold and the DDL text is unchanged
		"CREATE INDEX IF NOT EXISTS idx_rbac_roles_tenant_id ON rbac_roles(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_roles_is_system_role ON rbac_roles(is_system_role);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_roles_name ON rbac_roles(name);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_roles_parent_role_id ON rbac_roles(parent_role_id);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_roles_permission_ids ON rbac_roles USING GIN(permission_ids);",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create rbac_roles index: %w", err)
		}
	}

	return nil
}

// AddRBACRolesQuerySetColumn adds query_set_id to new and existing rbac_roles
// tables. Its default gives existing rows their set and serves a node of the
// previous version, which does not name the column (migration 023).
func (s DatabaseSchemas) AddRBACRolesQuerySetColumn(ctx context.Context, db schemaExecutor) error {
	if _, err := lockSafe(db).ExecContext(ctx,
		`ALTER TABLE rbac_roles ADD COLUMN IF NOT EXISTS query_set_id VARCHAR(255) NOT NULL DEFAULT 'minimal-technician'`,
	); err != nil {
		return fmt.Errorf("failed to add rbac_roles.query_set_id: %w", err)
	}
	return nil
}

// AddRBACRolesQueryLimitColumn adds query_limit to new and existing rbac_roles
// tables. Its default gives existing rows their limit and serves a node of the
// previous version, which does not name the column (migration 024).
func (s DatabaseSchemas) AddRBACRolesQueryLimitColumn(ctx context.Context, db schemaExecutor) error {
	if _, err := lockSafe(db).ExecContext(ctx,
		`ALTER TABLE rbac_roles ADD COLUMN IF NOT EXISTS query_limit INTEGER NOT NULL DEFAULT 60`,
	); err != nil {
		return fmt.Errorf("failed to add rbac_roles.query_limit: %w", err)
	}
	return nil
}

// CreateRBACQuerySetsTable creates the rbac_query_sets table with RLS: the
// custom query sets. Idempotent. Migration 023 documents this schema. The unique
// name is part of the table, because the store depends on it and an index of the
// online phase can be missing for a time. A table without name_key, from the first
// build that had it, has a unique index of the same name on lower(name).
func (s DatabaseSchemas) CreateRBACQuerySetsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS rbac_query_sets (
			id          TEXT NOT NULL PRIMARY KEY,
			tenant_id   TEXT NOT NULL,
			name        TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			fact_kinds  JSONB NOT NULL DEFAULT '[]',
			table_names JSONB NOT NULL DEFAULT '[]',
			allow_raw   BOOLEAN NOT NULL DEFAULT FALSE,
			version     BIGINT NOT NULL,
			created_at  TIMESTAMP WITH TIME ZONE NOT NULL,
			updated_at  TIMESTAMP WITH TIME ZONE NOT NULL,
			name_key    TEXT GENERATED ALWAYS AS (lower(name)) STORED,
			CONSTRAINT rbac_query_sets_tenant_key UNIQUE (tenant_id, id),
			CONSTRAINT idx_rbac_query_sets_tenant_name UNIQUE (tenant_id, name_key)
		);`); err != nil {
		return fmt.Errorf("failed to create rbac_query_sets table: %w", err)
	}
	return applyTenantRLSVia(ctx, db, "rbac_query_sets", standardTenantPolicies())
}

// AddRBACSubjectsQuerySetColumn adds query_set_id, the own query set of a subject,
// to new and existing rbac_subjects tables. Its empty default, which is no set,
// serves existing rows and a node of the previous version, which does not name the
// column (migration 027).
func (s DatabaseSchemas) AddRBACSubjectsQuerySetColumn(ctx context.Context, db schemaExecutor) error {
	if _, err := lockSafe(db).ExecContext(ctx,
		`ALTER TABLE rbac_subjects ADD COLUMN IF NOT EXISTS query_set_id TEXT NOT NULL DEFAULT ''`,
	); err != nil {
		return fmt.Errorf("failed to add rbac_subjects.query_set_id: %w", err)
	}
	return nil
}

// CreateRBACSubjectsTable creates the rbac_subjects table
func (s DatabaseSchemas) CreateRBACSubjectsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS rbac_subjects (
			id VARCHAR(255) PRIMARY KEY,
			type INTEGER NOT NULL,
			display_name VARCHAR(500) NOT NULL,
			tenant_id VARCHAR(255) NOT NULL,
			role_ids JSONB NOT NULL DEFAULT '[]',
			is_active BOOLEAN NOT NULL DEFAULT TRUE,
			attributes JSONB DEFAULT '{}',
			created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create rbac_subjects table: %w", err)
	}

	// Create indexes for performance and tenant isolation
	indexes := []string{
		//duplication:justified pkg/storage/providers/database/schemas.go -- repeated schema-creation scaffold; the lock-safe wrapper line (Issue #6101) lifted this run over the clone threshold and the DDL text is unchanged
		"CREATE INDEX IF NOT EXISTS idx_rbac_subjects_tenant_id ON rbac_subjects(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_subjects_type ON rbac_subjects(type);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_subjects_tenant_type ON rbac_subjects(tenant_id, type);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_subjects_is_active ON rbac_subjects(is_active);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_subjects_role_ids ON rbac_subjects USING GIN(role_ids);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_subjects_attributes ON rbac_subjects USING GIN(attributes);",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create rbac_subjects index: %w", err)
		}
	}

	return nil
}

// CreateRBACRoleAssignmentsTable creates the rbac_role_assignments table
func (s DatabaseSchemas) CreateRBACRoleAssignmentsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS rbac_role_assignments (
			id VARCHAR(255) PRIMARY KEY,
			subject_id VARCHAR(255) NOT NULL,
			role_id VARCHAR(255) NOT NULL,
			tenant_id VARCHAR(255) NOT NULL,
			expires_at TIMESTAMP WITH TIME ZONE DEFAULT NULL,
			created_by VARCHAR(255) DEFAULT '',
			created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			FOREIGN KEY (subject_id) REFERENCES rbac_subjects(id) ON DELETE CASCADE,
			FOREIGN KEY (role_id) REFERENCES rbac_roles(id) ON DELETE CASCADE,
			UNIQUE(subject_id, role_id, tenant_id)
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create rbac_role_assignments table: %w", err)
	}

	// Create indexes for performance and tenant isolation
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_rbac_assignments_subject_id ON rbac_role_assignments(subject_id);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_assignments_role_id ON rbac_role_assignments(role_id);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_assignments_tenant_id ON rbac_role_assignments(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_assignments_subject_tenant ON rbac_role_assignments(subject_id, tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_rbac_assignments_expires_at ON rbac_role_assignments(expires_at);",
		// Active assignments index - disabled due to NOW() function not being IMMUTABLE in WHERE clause
		// "CREATE INDEX IF NOT EXISTS idx_rbac_assignments_active ON rbac_role_assignments(subject_id, tenant_id) WHERE expires_at IS NULL OR expires_at > NOW();",
		"CREATE INDEX IF NOT EXISTS idx_rbac_assignments_expires_null ON rbac_role_assignments(subject_id, tenant_id) WHERE expires_at IS NULL;",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create rbac_role_assignments index: %w", err)
		}
	}

	return nil
}

// CreateRegistrationTokensTable creates the registration_tokens table for token persistence.
// Migration note: single_use, used_at, and used_by columns were removed in Issue #1690
// (perennial token model with immediate-invalidation rotation). The id column (stable,
// non-secret UUID used by the web UI to address a token) was added in Issue #2970 —
// BackfillRegistrationTokenIDs handles pre-existing deployments.
// Bearer values are persisted as deterministic SHA-256 lookup keys by the store.
// Legacy rows without expiry remain readable so operators can rotate them.
func (s DatabaseSchemas) CreateRegistrationTokensTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_registration_tokens (
			token VARCHAR(255) PRIMARY KEY,
			id VARCHAR(36),
			tenant_id VARCHAR(255) NOT NULL,
			controller_url VARCHAR(1000) NOT NULL,
			group_name VARCHAR(255) DEFAULT '',
			label VARCHAR(100) NOT NULL DEFAULT '',
			created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
			expires_at TIMESTAMP WITH TIME ZONE DEFAULT NULL,
			revoked BOOLEAN NOT NULL DEFAULT FALSE,
			revoked_at TIMESTAMP WITH TIME ZONE DEFAULT NULL
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_registration_tokens table: %w", err)
	}

	// Migration for deployments created before Issue #2970: add the column and
	// assign a UUID to every pre-existing row so the web UI can address them.
	if err := s.BackfillRegistrationTokenIDs(ctx, db); err != nil {
		return err
	}

	// Migration for deployments created before the operator label (Issue #4599).
	// Idempotent: ADD COLUMN IF NOT EXISTS is a no-op on an up-to-date table.
	if _, err := db.ExecContext(ctx,
		`ALTER TABLE cfgms_registration_tokens ADD COLUMN IF NOT EXISTS label VARCHAR(100) NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("failed to add label column to cfgms_registration_tokens: %w", err)
	}

	// A claim gates certificate issuance for one device identity. Registration
	// tokens are perennial (Issue #1690), so the key is (token, claim_id): many
	// devices enrol on one fleet token, but a given device can be issued a key
	// only once per token. A table left over from the original single-column key
	// is dropped — claims are short-lived in-flight guards, and keeping them
	// would preserve exactly the rows that block re-enrolment.
	if err := dropSingleColumnRegistrationClaimKey(ctx, db); err != nil {
		return err
	}
	createClaimsTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_registration_token_claims (
			token      VARCHAR(255) NOT NULL,
			claim_id   VARCHAR(255) NOT NULL,
			claimed_at TIMESTAMP WITH TIME ZONE NOT NULL,
			PRIMARY KEY (token, claim_id)
		);
	`
	if _, err := db.ExecContext(ctx, createClaimsTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_registration_token_claims table: %w", err)
	}

	// Create indexes for performance and tenant isolation
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_cfgms_reg_tokens_tenant_id ON cfgms_registration_tokens(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_reg_tokens_group_name ON cfgms_registration_tokens(group_name);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_reg_tokens_created_at ON cfgms_registration_tokens(created_at);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_reg_tokens_expires_at ON cfgms_registration_tokens(expires_at);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_reg_tokens_revoked ON cfgms_registration_tokens(revoked);",
		// Unique lookup index for GetTokenByID (Issue #2970).
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_cfgms_reg_tokens_id ON cfgms_registration_tokens(id);",
		// Composite index for filtering non-revoked tokens by tenant
		"CREATE INDEX IF NOT EXISTS idx_cfgms_reg_tokens_tenant_active ON cfgms_registration_tokens(tenant_id) WHERE revoked = FALSE;",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create cfgms_registration_tokens index: %w", err)
		}
	}

	return nil
}

// dropSingleColumnRegistrationClaimKey removes a cfgms_registration_token_claims
// table that still carries the original single-column `token` primary key. That
// key admitted one device per token for the token's whole lifetime, which
// silently reverted the perennial token model (Issue #1690) — a fleet token
// could enrol exactly one endpoint. CREATE TABLE IF NOT EXISTS alone would leave
// the old key in place, so the stale table is dropped and recreated with
// PRIMARY KEY (token, claim_id).
//
// Dropping the rows is safe: a claim is a short-lived in-flight admission guard,
// so any registration still mid-flight simply retries.
func dropSingleColumnRegistrationClaimKey(ctx context.Context, db schemaExecutor) error {
	var keyColumns int
	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM information_schema.table_constraints tc
		JOIN information_schema.key_column_usage kcu
		  ON tc.constraint_name = kcu.constraint_name
		 AND tc.table_schema = kcu.table_schema
		WHERE tc.table_name = 'cfgms_registration_token_claims'
		  AND tc.constraint_type = 'PRIMARY KEY'`).Scan(&keyColumns)
	if err != nil {
		return fmt.Errorf("failed to inspect cfgms_registration_token_claims primary key: %w", err)
	}
	// 0 = table absent (nothing to migrate); 2 = already the corrected key.
	if keyColumns != 1 {
		return nil
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE cfgms_registration_token_claims`); err != nil {
		return fmt.Errorf("failed to drop legacy cfgms_registration_token_claims table: %w", err)
	}
	return nil
}

// BackfillRegistrationTokenIDs adds the id column to a pre-existing
// cfgms_registration_tokens table and assigns a UUID to every row that lacks one
// (Issue #2970). Without the back-fill, legacy rows would report an empty token_id
// and could never be revoked or deleted from the web UI — exactly the tokens most
// likely to need revoking. Idempotent: ADD COLUMN IF NOT EXISTS is a no-op on an
// up-to-date table and the UPDATE matches no rows once every row has an id.
func (s DatabaseSchemas) BackfillRegistrationTokenIDs(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	if _, err := db.ExecContext(ctx,
		`ALTER TABLE cfgms_registration_tokens ADD COLUMN IF NOT EXISTS id VARCHAR(36)`); err != nil {
		return fmt.Errorf("failed to add id column to cfgms_registration_tokens: %w", err)
	}

	rows, err := db.QueryContext(ctx,
		`SELECT token FROM cfgms_registration_tokens WHERE id IS NULL OR id = ''`)
	if err != nil {
		return fmt.Errorf("failed to select registration tokens missing an id: %w", err)
	}
	var tokensMissingID []string
	for rows.Next() {
		var tokenStr string
		if err := rows.Scan(&tokenStr); err != nil {
			_ = rows.Close()
			return fmt.Errorf("failed to scan registration token missing an id: %w", err)
		}
		tokensMissingID = append(tokensMissingID, tokenStr)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("error iterating registration tokens missing an id: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("failed to close registration token back-fill rows: %w", err)
	}

	for _, tokenStr := range tokensMissingID {
		id, err := generateTokenID()
		if err != nil {
			return fmt.Errorf("failed to generate registration token id for back-fill: %w", err)
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE cfgms_registration_tokens SET id = $1 WHERE token = $2`, id, tokenStr); err != nil {
			return fmt.Errorf("failed to back-fill registration token id: %w", err)
		}
	}

	return nil
}

// CreateLeaseTable creates the cfgms_leases table backing pkg/lease — the
// fenced, quorum-equivalent singleton-claim primitive (ADR-031 Decision 5,
// Issue #3756). A row is never deleted by Release; it is force-expired so the
// token column remains the lease's monotonic high-water mark across releases.
func (s DatabaseSchemas) CreateLeaseTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_leases (
			name       TEXT PRIMARY KEY,
			holder_id  TEXT NOT NULL,
			token      BIGINT NOT NULL,
			expires_at TIMESTAMP WITH TIME ZONE NOT NULL
		);
	`
	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_leases table: %w", err)
	}

	indexQuery := "CREATE INDEX IF NOT EXISTS idx_leases_expires_at ON cfgms_leases(expires_at);"
	if _, err := db.ExecContext(ctx, indexQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_leases index: %w", err)
	}

	return nil
}

// CreateRoutingTable creates the cfgms_routing table backing the shared
// steward-routing table (ADR-031 Decision 3, Issue #3764): which controller
// node currently holds a steward's control-plane connection. updated_at is
// the liveness timestamp business.RoutingStore.LookupNode evaluates against
// business.RoutingStaleAfter, always compared using the database server's own
// now() so no caller clock enters the decision (see business.RoutingStore).
func (s DatabaseSchemas) CreateRoutingTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_routing (
			steward_id TEXT PRIMARY KEY,
			node_id    TEXT NOT NULL,
			updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
		);
	`
	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_routing table: %w", err)
	}

	indexQuery := "CREATE INDEX IF NOT EXISTS idx_routing_node_id ON cfgms_routing(node_id);"
	if _, err := db.ExecContext(ctx, indexQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_routing index: %w", err)
	}

	return nil
}

// CreateScriptRunTables creates the script run, job and execution-grant tables
// backing business.ScriptRunStore (Issue #4528). In cluster mode every
// controller node reads and completes runs through these shared tables.
func (s DatabaseSchemas) CreateScriptRunTables(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_script_runs (
			run_id         TEXT PRIMARY KEY,
			tenant_id      TEXT NOT NULL,
			created_by     TEXT NOT NULL DEFAULT '',
			created_at     TIMESTAMP WITH TIME ZONE NOT NULL,
			status         TEXT NOT NULL,
			filter_json    JSONB,
			script_ref     TEXT NOT NULL DEFAULT '',
			inline_content TEXT NOT NULL DEFAULT '',
			shell          TEXT NOT NULL DEFAULT '',
			job_count      INTEGER NOT NULL DEFAULT 0,
			completed_jobs INTEGER NOT NULL DEFAULT 0,
			failed_jobs    INTEGER NOT NULL DEFAULT 0,
			kind           TEXT NOT NULL DEFAULT 'script',
			action_json    JSONB,
			script_version TEXT NOT NULL DEFAULT '',
			script_hash    TEXT NOT NULL DEFAULT '',
			script_version_requested TEXT NOT NULL DEFAULT '',
			workflow_execution_id TEXT NOT NULL DEFAULT '',
			workflow_name TEXT NOT NULL DEFAULT '',
			signature_kind TEXT NOT NULL DEFAULT ''
		);`,
		// Migration for tables created before steward actions (Issue #4625): existing
		// rows take the 'script' default.
		"ALTER TABLE cfgms_script_runs ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'script';",
		"ALTER TABLE cfgms_script_runs ADD COLUMN IF NOT EXISTS action_json JSONB;",
		"ALTER TABLE cfgms_script_runs ADD COLUMN IF NOT EXISTS script_version TEXT NOT NULL DEFAULT '';",
		"ALTER TABLE cfgms_script_runs ADD COLUMN IF NOT EXISTS script_hash TEXT NOT NULL DEFAULT '';",
		"ALTER TABLE cfgms_script_runs ADD COLUMN IF NOT EXISTS script_version_requested TEXT NOT NULL DEFAULT '';",
		// A run started by a workflow script step names its execution (Epic #6900).
		"ALTER TABLE cfgms_script_runs ADD COLUMN IF NOT EXISTS workflow_execution_id TEXT NOT NULL DEFAULT '';",
		"ALTER TABLE cfgms_script_runs ADD COLUMN IF NOT EXISTS workflow_name TEXT NOT NULL DEFAULT '';",
		// A person's signed run now records the kind of its signature (Epic #6900);
		// existing rows read empty (no signature recorded).
		"ALTER TABLE cfgms_script_runs ADD COLUMN IF NOT EXISTS signature_kind TEXT NOT NULL DEFAULT '';",
		"CREATE INDEX IF NOT EXISTS idx_script_runs_tenant_created ON cfgms_script_runs(tenant_id, created_at DESC);",
		`CREATE TABLE IF NOT EXISTS cfgms_script_run_jobs (
			job_id       TEXT PRIMARY KEY,
			run_id       TEXT NOT NULL,
			device_id    TEXT NOT NULL,
			execution_id TEXT NOT NULL DEFAULT '',
			status       TEXT NOT NULL,
			created_at   TIMESTAMP WITH TIME ZONE NOT NULL,
			completed_at TIMESTAMP WITH TIME ZONE,
			output       TEXT NOT NULL DEFAULT '',
			stderr       TEXT NOT NULL DEFAULT '',
			exit_code    INTEGER NOT NULL DEFAULT 0,
			result_code  TEXT NOT NULL DEFAULT '',
			dispatched_at TIMESTAMP WITH TIME ZONE,
			script_version TEXT NOT NULL DEFAULT '',
			script_hash    TEXT NOT NULL DEFAULT ''
		);`,
		"ALTER TABLE cfgms_script_run_jobs ADD COLUMN IF NOT EXISTS result_code TEXT NOT NULL DEFAULT '';",
		"ALTER TABLE cfgms_script_run_jobs ADD COLUMN IF NOT EXISTS dispatched_at TIMESTAMP WITH TIME ZONE;",
		"ALTER TABLE cfgms_script_run_jobs ADD COLUMN IF NOT EXISTS script_version TEXT NOT NULL DEFAULT '';",
		"ALTER TABLE cfgms_script_run_jobs ADD COLUMN IF NOT EXISTS script_hash TEXT NOT NULL DEFAULT '';",
		"ALTER TABLE cfgms_script_run_jobs ADD COLUMN IF NOT EXISTS api_access_withheld BOOLEAN NOT NULL DEFAULT FALSE;",
		"ALTER TABLE cfgms_script_run_jobs ADD COLUMN IF NOT EXISTS api_access_command TEXT NOT NULL DEFAULT '';",
		"ALTER TABLE cfgms_script_run_jobs ADD COLUMN IF NOT EXISTS api_access_prev_command TEXT NOT NULL DEFAULT '';",
		"CREATE INDEX IF NOT EXISTS idx_script_run_jobs_run_id ON cfgms_script_run_jobs(run_id);",
		"CREATE INDEX IF NOT EXISTS idx_script_run_jobs_open ON cfgms_script_run_jobs(status) WHERE status IN ('pending', 'dispatched');",
		`CREATE TABLE IF NOT EXISTS cfgms_execution_grants (
			execution_id TEXT PRIMARY KEY,
			device_id    TEXT NOT NULL,
			tenant_id    TEXT NOT NULL,
			scope_json   JSONB NOT NULL,
			created_at   TIMESTAMP WITH TIME ZONE NOT NULL,
			expires_at   TIMESTAMP WITH TIME ZONE NOT NULL,
			consumed     BOOLEAN NOT NULL DEFAULT false,
			end_reason   TEXT NOT NULL DEFAULT '',
			origin       TEXT NOT NULL DEFAULT ''
		);`,
		// end_reason records why a consumed grant ended: 'send_failed' (the command
		// was not sent; a re-send may revive it) or anything else (ended for good).
		// Rows written before the column read '' and stay ended for good.
		"ALTER TABLE cfgms_execution_grants ADD COLUMN IF NOT EXISTS end_reason TEXT NOT NULL DEFAULT '';",
		// origin is the stored origin of the run the grant serves (Epic #6900),
		// business.EncodeRunOrigin. Rows written before the column read '' (no known
		// origin), which the relay refuses; N-1 code never selects it.
		"ALTER TABLE cfgms_execution_grants ADD COLUMN IF NOT EXISTS origin TEXT NOT NULL DEFAULT '';",
		"CREATE INDEX IF NOT EXISTS idx_execution_grants_device ON cfgms_execution_grants(device_id, execution_id);",
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create script run tables: %w", err)
		}
	}
	return nil
}

// CreateExecutionQueueTable creates the cfgms_execution_queue table backing
// business.ExecutionQueueStore (Issue #4528). payload holds the feature's full
// queue entry; the remaining columns are what the store selects and
// transitions on. The partial unique index enforces "one queued entry per
// device and parameter hash" across every node.
func (s DatabaseSchemas) CreateExecutionQueueTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_execution_queue (
			execution_id  TEXT PRIMARY KEY,
			device_id     TEXT NOT NULL,
			param_hash    TEXT NOT NULL,
			state         TEXT NOT NULL,
			queued_at     TIMESTAMP WITH TIME ZONE NOT NULL,
			expires_at    TIMESTAMP WITH TIME ZONE NOT NULL,
			dispatched_at TIMESTAMP WITH TIME ZONE,
			completed_at  TIMESTAMP WITH TIME ZONE,
			payload       JSONB NOT NULL
		);`,
		"CREATE INDEX IF NOT EXISTS idx_execution_queue_device_state ON cfgms_execution_queue(device_id, state);",
		"CREATE INDEX IF NOT EXISTS idx_execution_queue_state ON cfgms_execution_queue(state);",
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_execution_queue_queued_dedup ON cfgms_execution_queue(device_id, param_hash) WHERE state = 'queued';",
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create cfgms_execution_queue table: %w", err)
		}
	}
	return nil
}

// CreateNodeRegistryTable creates the cfgms_node_registry table backing the
// shared controller-node registry (Issue #3763, ADR-031 Decision 5's
// post-Raft membership mechanism): each ClusterMode node's advertised
// identity, visible to every node. updated_at is the liveness timestamp
// business.NodeRegistryStore.ListNodes evaluates against
// business.NodeRegistryStaleAfter, always compared using the database
// server's own now() so no caller clock enters the decision.
func (s DatabaseSchemas) CreateNodeRegistryTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_node_registry (
			node_id    TEXT PRIMARY KEY,
			address    TEXT NOT NULL,
			version    TEXT NOT NULL DEFAULT '',
			started_at TIMESTAMP WITH TIME ZONE,
			updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
			schema_required      INTEGER NOT NULL DEFAULT 0,
			schema_min_tolerated INTEGER NOT NULL DEFAULT 0
		);
		ALTER TABLE cfgms_node_registry ADD COLUMN IF NOT EXISTS version TEXT NOT NULL DEFAULT '';
		ALTER TABLE cfgms_node_registry ADD COLUMN IF NOT EXISTS started_at TIMESTAMP WITH TIME ZONE;
		-- Expand-only: a node that predates these columns never writes them, so its
		-- row keeps the default 0. A later contract step reads 0 as "unknown" and
		-- blocks (fail closed). migrations/018_node_registry_schema_range.sql mirrors this.
		ALTER TABLE cfgms_node_registry ADD COLUMN IF NOT EXISTS schema_required INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE cfgms_node_registry ADD COLUMN IF NOT EXISTS schema_min_tolerated INTEGER NOT NULL DEFAULT 0;
	`
	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_node_registry table: %w", err)
	}

	return nil
}

// CreateCertRevocationsTable creates the cfgms_cert_revocations table backing
// the cluster-visible CertRevocationStore (ADR-031 Decision 1, Issue #3852).
func (s DatabaseSchemas) CreateCertRevocationsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS cfgms_cert_revocations (
			serial     TEXT NOT NULL PRIMARY KEY,
			revoked_at TIMESTAMP WITH TIME ZONE NOT NULL,
			reason     TEXT NOT NULL DEFAULT ''
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create cfgms_cert_revocations table: %w", err)
	}
	return nil
}

// CreateSigningCursorTable creates the cfgms_signing_cursor table backing the
// cluster-visible SigningCursorStore (ADR-031 Decision 1, Issue #3852). The
// table only ever holds the single row keyed 'default' — one controller CA,
// one signing cursor.
func (s DatabaseSchemas) CreateSigningCursorTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS cfgms_signing_cursor (
			id                  TEXT NOT NULL PRIMARY KEY,
			current_serial      TEXT NOT NULL,
			rotating_serial     TEXT,
			overlap_window_days INTEGER NOT NULL,
			rotated_at          TIMESTAMP WITH TIME ZONE NOT NULL,
			retired_at          TIMESTAMP WITH TIME ZONE
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create cfgms_signing_cursor table: %w", err)
	}
	return nil
}

// CreateSigningTrustAckTable creates the cfgms_signing_trust_acks table backing
// the cluster-visible SigningTrustAckStore (Issue #4691). One row per
// (steward, signing-certificate serial) records that the steward confirmed it.
func (s DatabaseSchemas) CreateSigningTrustAckTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS cfgms_signing_trust_acks (
			steward_id      TEXT NOT NULL,
			serial          TEXT NOT NULL,
			acknowledged_at TIMESTAMP WITH TIME ZONE NOT NULL,
			PRIMARY KEY (steward_id, serial)
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create cfgms_signing_trust_acks table: %w", err)
	}
	return nil
}

// CreateModuleApprovalsTable creates the cfgms_module_approvals table backing the
// cluster-visible, CAS-protected ModuleApprovalStore (ADR-031 Decision 1, Issue
// #3886). address is the opaque publisher/name/version/content-hash key
// features/controller/modules/cache derives from a bundle.ContentAddress.
func (s DatabaseSchemas) CreateModuleApprovalsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS cfgms_module_approvals (
			address TEXT NOT NULL PRIMARY KEY,
			status  TEXT NOT NULL
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create cfgms_module_approvals table: %w", err)
	}
	return nil
}

// CreateRateCountersTable creates the cfgms_rate_counters table backing the
// cluster-visible RateCounterStore (ADR-031 Decision 1, Issue #3896). key is
// the caller-namespaced counter identity (e.g. "<route>:<source-address>" for
// the per-source rate limiters, "sign:session:<id>"/"sign:ip:<addr>" for the
// operator-payload sign-ceremony throttle); window_start marks when the
// current fixed window for that key began.
//
// expires_at records window_start plus that key's own window — the instant the
// row is dead — because the window length belongs to the caller, not to the
// table, so a sweep cannot infer it from window_start alone. It exists to make
// reclamation possible: overwrite-in-place only ever reclaims a key that
// recurs, and the keys here include the source address of unauthenticated
// routes, where an attacker rotating addresses never repeats one. Rows are
// therefore pruned by DatabaseRateCounterStore.PruneExpired against the
// expires_at index. This table is sized for churn, not audit retention, unlike
// cfgms_cert_revocations.
func (s DatabaseSchemas) CreateRateCountersTable(ctx context.Context, db schemaExecutor) error {
	//duplication:justified pkg/storage/providers/database/schemas.go -- repeated schema-creation scaffold; the lock-safe wrapper line (Issue #6101) lifted this run over the clone threshold and the DDL text is unchanged
	db = lockSafe(db)
	statements := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_rate_counters (
			key          TEXT NOT NULL PRIMARY KEY,
			window_start TIMESTAMP WITH TIME ZONE NOT NULL,
			expires_at   TIMESTAMP WITH TIME ZONE NOT NULL,
			count        INTEGER NOT NULL
		);`,
		// Bring a table created before expires_at existed up to the current
		// shape. Every row in it is an ephemeral counter, so pre-existing rows
		// are marked already-expired rather than migrated: the next sweep
		// prunes them and the next Increment for those keys opens a fresh
		// window, which is what an unknown-window row is worth.
		`ALTER TABLE cfgms_rate_counters ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP WITH TIME ZONE;`,
		`UPDATE cfgms_rate_counters SET expires_at = window_start WHERE expires_at IS NULL;`,
		`ALTER TABLE cfgms_rate_counters ALTER COLUMN expires_at SET NOT NULL;`,
		// Prune sweeps are a range scan on expires_at; without this index each
		// sweep is a sequential scan of the whole table.
		`CREATE INDEX IF NOT EXISTS idx_cfgms_rate_counters_expires_at ON cfgms_rate_counters (expires_at);`,
	}
	for _, stmt := range statements {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create cfgms_rate_counters table: %w", err)
		}
	}
	return nil
}

// CreateIPTrustRangesTable creates the cfgms_ip_trust_ranges table for tenant-scoped IP trust.
func (s DatabaseSchemas) CreateIPTrustRangesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_ip_trust_ranges (
			id              TEXT PRIMARY KEY,
			tenant_id       TEXT NOT NULL,
			cidr            TEXT NOT NULL,
			pre_seeded      BOOLEAN NOT NULL DEFAULT FALSE,
			trusted_since   TIMESTAMP WITH TIME ZONE NOT NULL,
			last_activity   TIMESTAMP WITH TIME ZONE,
			last_activity_ip TEXT,
			revoked         BOOLEAN NOT NULL DEFAULT FALSE,
			revoked_at      TIMESTAMP WITH TIME ZONE,
			UNIQUE(tenant_id, cidr)
		);
	`

	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_ip_trust_ranges table: %w", err)
	}

	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_ip_trust_tenant_revoked ON cfgms_ip_trust_ranges(tenant_id, revoked);",
		"CREATE INDEX IF NOT EXISTS idx_ip_trust_tenant_cidr    ON cfgms_ip_trust_ranges(tenant_id, cidr);",
	}

	for _, indexQuery := range indexes {
		if _, err := db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("failed to create cfgms_ip_trust_ranges index: %w", err)
		}
	}

	return nil
}

// CreatePendingRegistrationsTable creates the cfgms_pending_registrations table (Issue #1696).
// No cert bundle columns are included — generate-on-claim issues certs in memory only.
// Device identity columns added by Issue #3403 so the claim step can write a complete
// StewardRecord without re-contacting the steward.
func (s DatabaseSchemas) CreatePendingRegistrationsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	createTableQuery := `
		CREATE TABLE IF NOT EXISTS cfgms_pending_registrations (
			pending_id           TEXT PRIMARY KEY,
			steward_id           TEXT NOT NULL DEFAULT '',
			tenant_id            TEXT NOT NULL,
			token_str            TEXT NOT NULL,
			source_ip            TEXT NOT NULL DEFAULT '',
			registered_at        TIMESTAMP WITH TIME ZONE NOT NULL,
			expires_at           TIMESTAMP WITH TIME ZONE NOT NULL,
			claimed_at           TIMESTAMP WITH TIME ZONE,
			status               TEXT NOT NULL DEFAULT 'pending',
			device_id            TEXT NOT NULL DEFAULT '',
			identity_key_pub     BYTEA NOT NULL DEFAULT '',
			key_protection_level TEXT NOT NULL DEFAULT '',
			key_algorithm        TEXT NOT NULL DEFAULT '',
			csr_pem              TEXT NOT NULL DEFAULT '',
			hostname             TEXT NOT NULL DEFAULT '',
			platform             TEXT NOT NULL DEFAULT '',
			key_fingerprint      TEXT NOT NULL DEFAULT '',
			clone_of             TEXT NOT NULL DEFAULT ''
		);
	`
	if _, err := db.ExecContext(ctx, createTableQuery); err != nil {
		return fmt.Errorf("failed to create cfgms_pending_registrations table: %w", err)
	}

	// Idempotent migrations for existing deployments (Issue #3403; csr_pem added by #3780).
	alterations := []string{
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS device_id            TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS identity_key_pub     BYTEA NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS key_protection_level TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS key_algorithm        TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS csr_pem              TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS hostname             TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS platform             TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS key_fingerprint      TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_pending_registrations ADD COLUMN IF NOT EXISTS clone_of             TEXT NOT NULL DEFAULT ''`,
	}
	for _, alt := range alterations {
		if _, err := db.ExecContext(ctx, alt); err != nil {
			return fmt.Errorf("failed to apply cfgms_pending_registrations alteration: %w", err)
		}
	}

	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_cfgms_pending_registrations_tenant_id  ON cfgms_pending_registrations(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_pending_registrations_status     ON cfgms_pending_registrations(status);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_pending_registrations_expires_at ON cfgms_pending_registrations(expires_at);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_pending_registrations_token_str  ON cfgms_pending_registrations(token_str);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create cfgms_pending_registrations index: %w", err)
		}
	}
	return nil
}

// CreateAllTables creates all necessary database tables and indexes
func (s DatabaseSchemas) CreateAllTables(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	// Create tables in dependency order
	creators := []func(context.Context, schemaExecutor) error{
		s.CreateConfigsTable,
		s.CreateConfigHistoryTable,
		s.CreateAuditEntriesTable,
		s.CreateAuditChainHeadsTable,
		s.CreateAuditStatsView,
		s.SetupHealthMonitoring,
		s.CreateRBACTables,
		s.CreateIPTrustRangesTable,
		s.CreateLeaseTable,
		s.CreateRoutingTable,
		s.CreateScriptRunTables,
		s.CreateExecutionQueueTable,
		s.CreateNodeRegistryTable,
		s.CreateRefreshPoliciesTable,
		s.CreatePendingRefreshRequestsTable,
		s.CreateAssurancePolicyOverridesTable,
		s.CreateBlastRadiusPolicyOverridesTable,
		s.CreateAlertStatesTable,
		s.CreateWorkflowApprovalsTable,
		s.CreateReportTemplatesTable,
		s.CreateWorkflowExecutionsTable,
	}
	for _, create := range creators {
		if err := create(ctx, db); err != nil {
			return err
		}
	}
	return nil
}

// CreateAssurancePolicyOverridesTable creates the assurance_policy_overrides table (Issue #2845).
// Each row holds one per-permission override for a tenant. SetPolicy replaces
// the full set for a tenant transactionally (delete-then-insert).
func (s DatabaseSchemas) CreateAssurancePolicyOverridesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS assurance_policy_overrides (
			tenant_id             TEXT NOT NULL,
			permission_id         TEXT NOT NULL,
			min_override          INTEGER,
			require_user_presence BOOLEAN NOT NULL DEFAULT FALSE,
			PRIMARY KEY (tenant_id, permission_id)
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create assurance_policy_overrides table: %w", err)
	}
	if _, err := db.ExecContext(ctx,
		"CREATE INDEX IF NOT EXISTS idx_assurance_policy_overrides_tenant_id ON assurance_policy_overrides(tenant_id);",
	); err != nil {
		return fmt.Errorf("failed to create assurance_policy_overrides index: %w", err)
	}
	return nil
}

// CreateBlastRadiusPolicyOverridesTable creates the blast_radius_policy_overrides
// table (Issue #3698). Each row holds one per-tenant MaxTargets override; a
// SetPolicy call upserts the tenant's single row.
func (s DatabaseSchemas) CreateBlastRadiusPolicyOverridesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS blast_radius_policy_overrides (
			tenant_id   TEXT PRIMARY KEY,
			max_targets INTEGER
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create blast_radius_policy_overrides table: %w", err)
	}
	return nil
}

// CreateTenantCrossingsTable creates the tenant_crossings table (ADR-025 Decision 2:
// client-granted support access and tenant-crossing break-glass elevation).
func (s DatabaseSchemas) CreateTenantCrossingsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS tenant_crossings (
			id             TEXT PRIMARY KEY,
			tenant_id      TEXT NOT NULL,
			principal_id   TEXT NOT NULL,
			kind           TEXT NOT NULL,
			granted_by     TEXT NOT NULL,
			justification  TEXT NOT NULL DEFAULT '',
			created_at     TIMESTAMPTZ NOT NULL,
			expires_at     TIMESTAMPTZ NOT NULL,
			revoked_at     TIMESTAMPTZ,
			reason_category TEXT NOT NULL DEFAULT '',
			approval_state  TEXT NOT NULL DEFAULT 'approved',
			approved_by     TEXT NOT NULL DEFAULT '',
			approved_at     TIMESTAMPTZ,
			expiry_recorded_at TIMESTAMPTZ
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create tenant_crossings table: %w", err)
	}
	// A table that predates expiry_recorded_at gets the column and, as a clean break, has
	// its already-expired rows marked so the first expiry sweep does not flood the audit
	// log with history. A fresh table already has the column, so nothing is marked.
	var hasExpiryColumn bool
	if err := db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'tenant_crossings' AND column_name = 'expiry_recorded_at')`,
	).Scan(&hasExpiryColumn); err != nil {
		return fmt.Errorf("failed to probe tenant_crossings expiry column: %w", err)
	}
	// Idempotent upgrade for tables created before the approval columns existed; a grant
	// names no principal, so clear it on existing grant rows.
	upgrades := []string{
		`ALTER TABLE tenant_crossings ADD COLUMN IF NOT EXISTS reason_category TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tenant_crossings ADD COLUMN IF NOT EXISTS approval_state TEXT NOT NULL DEFAULT 'approved'`,
		`ALTER TABLE tenant_crossings ADD COLUMN IF NOT EXISTS approved_by TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tenant_crossings ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ`,
		`ALTER TABLE tenant_crossings ADD COLUMN IF NOT EXISTS expiry_recorded_at TIMESTAMPTZ`,
		`UPDATE tenant_crossings SET principal_id = '' WHERE kind = 'grant' AND principal_id <> ''`,
	}
	for _, up := range upgrades {
		if _, err := db.ExecContext(ctx, up); err != nil {
			return fmt.Errorf("failed to upgrade tenant_crossings table: %w", err)
		}
	}
	if !hasExpiryColumn {
		if _, err := db.ExecContext(ctx, `UPDATE tenant_crossings SET expiry_recorded_at = expires_at WHERE revoked_at IS NULL AND expires_at <= now()`); err != nil {
			return fmt.Errorf("failed to mark historic tenant_crossings expiries: %w", err)
		}
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_tenant_crossings_tenant_id ON tenant_crossings(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_tenant_crossings_active_lookup ON tenant_crossings(principal_id, tenant_id, expires_at, revoked_at);",
		"CREATE INDEX IF NOT EXISTS idx_tenant_crossings_unrecorded_expiry ON tenant_crossings(expires_at) WHERE expiry_recorded_at IS NULL AND revoked_at IS NULL;",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create tenant_crossings index: %w", err)
		}
	}
	return nil
}

// CreateRefreshPoliciesTable creates the refresh_policies table (Issue #2329).
func (s DatabaseSchemas) CreateRefreshPoliciesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS refresh_policies (
			tenant_id           TEXT NOT NULL PRIMARY KEY,
			mode                TEXT NOT NULL DEFAULT 'require_approval',
			max_dormancy_days   INTEGER
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create refresh_policies table: %w", err)
	}
	return nil
}

// CreatePendingRefreshRequestsTable creates the pending_refresh_requests table (Issue #2329).
func (s DatabaseSchemas) CreatePendingRefreshRequestsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS pending_refresh_requests (
			pending_id                  TEXT NOT NULL PRIMARY KEY,
			device_id                   TEXT NOT NULL,
			tenant_id                   TEXT NOT NULL,
			source_ip                   TEXT NOT NULL DEFAULT '',
			provenance_matched_fields   INTEGER NOT NULL DEFAULT 0,
			provenance_total_fields     INTEGER NOT NULL DEFAULT 0,
			claim_bundle                BYTEA NOT NULL DEFAULT ''::bytea,
			csr_pem                     TEXT NOT NULL DEFAULT '',
			status                      TEXT NOT NULL DEFAULT 'pending',
			created_at                  TIMESTAMP WITH TIME ZONE NOT NULL,
			expires_at                  TIMESTAMP WITH TIME ZONE NOT NULL,
			resolved_at                 TIMESTAMP WITH TIME ZONE
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create pending_refresh_requests table: %w", err)
	}
	// Idempotent migration for existing deployments (Issue #3781).
	if _, err := db.ExecContext(ctx,
		`ALTER TABLE pending_refresh_requests ADD COLUMN IF NOT EXISTS csr_pem TEXT NOT NULL DEFAULT ''`,
	); err != nil {
		return fmt.Errorf("failed to backfill pending_refresh_requests csr_pem column: %w", err)
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_pending_refresh_tenant_id  ON pending_refresh_requests(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_pending_refresh_status     ON pending_refresh_requests(status);",
		"CREATE INDEX IF NOT EXISTS idx_pending_refresh_expires_at ON pending_refresh_requests(expires_at);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create pending_refresh_requests index: %w", err)
		}
	}
	return nil
}

// CreateRefreshNoncesTable creates the refresh_nonces table backing the durable
// NonceStore (Issue #3755, ADR-031 amendment to ADR-011). Each row is a
// single-use registration-refresh challenge nonce; GetAndConsumeNonce deletes
// the row it reads via DELETE ... RETURNING, which is atomic across concurrent
// readers on different controller nodes.
func (s DatabaseSchemas) CreateRefreshNoncesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS refresh_nonces (
			key        TEXT NOT NULL PRIMARY KEY,
			entry      BYTEA NOT NULL,
			expires_at TIMESTAMP WITH TIME ZONE NOT NULL
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create refresh_nonces table: %w", err)
	}
	if _, err := db.ExecContext(ctx,
		"CREATE INDEX IF NOT EXISTS idx_refresh_nonces_expires_at ON refresh_nonces(expires_at);",
	); err != nil {
		return fmt.Errorf("failed to create refresh_nonces index: %w", err)
	}
	return nil
}

// CreateSessionsTable creates the sessions table with HMAC-hashed token column and RLS.
func (s DatabaseSchemas) CreateSessionsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS sessions (
			session_id_hash  TEXT NOT NULL PRIMARY KEY,
			user_id          TEXT NOT NULL,
			tenant_id        TEXT NOT NULL,
			session_type     TEXT NOT NULL,
			created_at       TIMESTAMP WITH TIME ZONE NOT NULL,
			last_activity    TIMESTAMP WITH TIME ZONE NOT NULL,
			expires_at       TIMESTAMP WITH TIME ZONE NOT NULL,
			status           TEXT NOT NULL,
			persistent       BOOLEAN NOT NULL DEFAULT TRUE,
			client_info      JSONB NOT NULL DEFAULT '{}',
			metadata         JSONB NOT NULL DEFAULT '{}',
			session_data     JSONB NOT NULL DEFAULT '{}',
			security_context JSONB NOT NULL DEFAULT '{}',
			compliance_flags JSONB NOT NULL DEFAULT '[]',
			created_by       TEXT NOT NULL DEFAULT '',
			modified_at      TIMESTAMP WITH TIME ZONE,
			modified_by      TEXT NOT NULL DEFAULT ''
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create sessions table: %w", err)
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_sessions_tenant_id    ON sessions(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_sessions_user_id      ON sessions(user_id);",
		"CREATE INDEX IF NOT EXISTS idx_sessions_status       ON sessions(status);",
		"CREATE INDEX IF NOT EXISTS idx_sessions_expires_at   ON sessions(expires_at);",
		"CREATE INDEX IF NOT EXISTS idx_sessions_tenant_user  ON sessions(tenant_id, user_id);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create sessions index: %w", err)
		}
	}
	return applyTenantRLSVia(ctx, db, tableSessions, standardTenantPolicies())
}

// CreateStewardRecordsTable creates the steward_records table with RLS.
func (s DatabaseSchemas) CreateStewardRecordsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS steward_records (
			id                   TEXT NOT NULL PRIMARY KEY,
			tenant_id            TEXT NOT NULL,
			hostname             TEXT NOT NULL DEFAULT '',
			platform             TEXT NOT NULL DEFAULT '',
			arch                 TEXT NOT NULL DEFAULT '',
			version              TEXT NOT NULL DEFAULT '',
			ip_address           TEXT NOT NULL DEFAULT '',
			status               TEXT NOT NULL,
			registered_at        TIMESTAMP WITH TIME ZONE NOT NULL,
			last_seen            TIMESTAMP WITH TIME ZONE NOT NULL,
			last_heartbeat_at    TIMESTAMP WITH TIME ZONE,
			device_id            TEXT NOT NULL DEFAULT '',
			identity_key_pub     BYTEA,
			key_protection_level TEXT NOT NULL DEFAULT '',
			key_algorithm        TEXT NOT NULL DEFAULT '',
			last_provenance_json TEXT NOT NULL DEFAULT '',
			hidden               BOOLEAN NOT NULL DEFAULT FALSE,
			health_reasons       TEXT NOT NULL DEFAULT '',
			capabilities         TEXT NOT NULL DEFAULT '',
			launcher_version     TEXT NOT NULL DEFAULT '',
			launcher_sha256      TEXT NOT NULL DEFAULT '',
			launcher_change_state   TEXT NOT NULL DEFAULT '',
			launcher_change_version TEXT NOT NULL DEFAULT '',
			launcher_declared_version TEXT NOT NULL DEFAULT '',
			launcher_placement_state  TEXT NOT NULL DEFAULT '',
			launcher_placement_error  TEXT NOT NULL DEFAULT '',
			last_run             TEXT NOT NULL DEFAULT '',
			removal              TEXT NOT NULL DEFAULT ''
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create steward_records table: %w", err)
	}
	// Columns added after the table first shipped. Each is nullable or defaulted,
	// so a node of the previous revision, which neither reads nor writes a newer
	// column, keeps working and its inserts get the default (expand-only,
	// N / N-1). launcher_version and launcher_sha256 hold the launcher identity
	// last reported in a heartbeat.
	addedColumns := []struct{ name, ddl string }{
		{"hidden", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS hidden BOOLEAN NOT NULL DEFAULT FALSE;`},
		{"key_algorithm", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS key_algorithm TEXT NOT NULL DEFAULT '';`},
		{"health_reasons", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS health_reasons TEXT NOT NULL DEFAULT '';`},
		{"capabilities", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS capabilities TEXT NOT NULL DEFAULT '';`},
		{"launcher_version", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS launcher_version TEXT NOT NULL DEFAULT '';`},
		{"launcher_sha256", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS launcher_sha256 TEXT NOT NULL DEFAULT '';`},
		{"launcher_change_state", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS launcher_change_state TEXT NOT NULL DEFAULT '';`},
		{"launcher_change_version", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS launcher_change_version TEXT NOT NULL DEFAULT '';`},
		{"launcher_declared_version", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS launcher_declared_version TEXT NOT NULL DEFAULT '';`},
		{"launcher_placement_state", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS launcher_placement_state TEXT NOT NULL DEFAULT '';`},
		{"launcher_placement_error", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS launcher_placement_error TEXT NOT NULL DEFAULT '';`},
		{"last_run", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS last_run TEXT NOT NULL DEFAULT '';`},
		{"removal", `ALTER TABLE steward_records ADD COLUMN IF NOT EXISTS removal TEXT NOT NULL DEFAULT '';`},
	}
	for _, col := range addedColumns {
		if _, err := db.ExecContext(ctx, col.ddl); err != nil {
			return fmt.Errorf("failed to add %s column to steward_records: %w", col.name, err)
		}
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_steward_records_tenant_id   ON steward_records(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_steward_records_status      ON steward_records(status);",
		"CREATE INDEX IF NOT EXISTS idx_steward_records_device_id   ON steward_records(device_id);",
		// Issue #3403: the plain index above does not stop two stewards in one tenant
		// claiming the same device_id concurrently — the check-then-act guard in
		// handlers_registration.go can be passed by both callers before either commits.
		// This partial unique index is the backstop that makes the winner deterministic.
		// device_id is NOT NULL DEFAULT '' and empty means "not asserted", so rows with
		// no device_id are excluded rather than colliding with each other.
		// Issue #4534: a deregistered (decommissioned) record no longer reserves its
		// device_id, so the machine can enroll again; it keeps the device_id for
		// history matching. Revoked records still reserve it. The index is renamed
		// so existing databases replace the old predicate; the new name keeps the
		// old one as a prefix, which is what RegisterSteward's conflict detection
		// matches on.
		"DROP INDEX IF EXISTS uq_steward_records_tenant_device;",
		"CREATE UNIQUE INDEX IF NOT EXISTS uq_steward_records_tenant_device_active ON steward_records(tenant_id, device_id) WHERE device_id <> '' AND status <> 'deregistered';",
		"CREATE INDEX IF NOT EXISTS idx_steward_records_last_seen   ON steward_records(last_seen);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create steward_records index: %w", err)
		}
	}
	return applyTenantRLSVia(ctx, db, tableStewardRecords, stewardRecordsPolicies())
}

// stewardRecordsPolicies is the steward_records policy set. It differs from
// standardTenantPolicies in the app.tenant_move_target clauses.
func stewardRecordsPolicies() []tenantRLSPolicy {
	return []tenantRLSPolicy{
		// SELECT: permissive when no tenant context (fleet management), filtered when
		// context is set. The app.tenant_move_target clause exists for
		// UpdateStewardTenant (Issue #4321): an UPDATE whose WHERE reads the row also
		// applies SELECT policies to the NEW row, so a moved row (tenant_id = target)
		// must be visible or Postgres rejects it with "new row violates row-level
		// security policy". The clause admits exactly one extra tenant, the one the
		// transaction named as its move target -- no wider than setting
		// app.current_tenant to that tenant, which any session can already do.
		{
			Name: "rls_read", Command: "SELECT",
			Using: `coalesce(current_setting('app.current_tenant', true), '') = ''
			OR tenant_id = current_setting('app.current_tenant', true)
			OR (coalesce(current_setting('app.tenant_move_target', true), '') <> ''
				AND tenant_id = current_setting('app.tenant_move_target', true))`,
		},
		// INSERT: tenant must be set in the transaction before inserting.
		{
			Name: "rls_write", Command: "INSERT",
			WithCheck: `tenant_id = current_setting('app.current_tenant', true)`,
		},
		// UPDATE (Issue #4321): the target row must belong to the caller's current
		// tenant -- an unset tenant matches nothing (fail closed), not every row.
		// WITH CHECK allows a row to keep its own tenant, OR to move to exactly the
		// tenant named by the transaction-local app.tenant_move_target -- not to any
		// other tenant. That GUC is set by exactly one caller, UpdateStewardTenant
		// (steward_store.go) -- a real product feature that moves a steward to a
		// different tenant, gated at the Go/API layer (handlers_stewards.go's
		// handleMoveSteward requires a root caller or a scoped admin whose scope
		// covers both tenants). USING and a plain tenant-scoped WITH CHECK read the
		// same current_setting('app.current_tenant') value within one statement, so
		// without a named target a tenant-scoped WITH CHECK would make that move
		// impossible for any caller; a bare raw-SQL session that never names a
		// target still cannot move a row cross-tenant. See
		// TestRLSWritePolicy_StewardRecordsTenantMove_IntentionallyAllowed,
		// TestRLSWritePolicy_StewardRecordsTenantMove_UnauthorizedRefused and
		// TestRLSWritePolicy_StewardRecordsTenantMove_NonTargetTenantRefused.
		{
			Name: "rls_update", Command: "UPDATE",
			Using: `tenant_id = current_setting('app.current_tenant', true)`,
			WithCheck: `tenant_id = current_setting('app.current_tenant', true)
				OR (coalesce(current_setting('app.tenant_move_target', true), '') <> ''
					AND tenant_id = current_setting('app.tenant_move_target', true))`,
		},
		{
			Name: "rls_delete", Command: "DELETE",
			Using: `tenant_id = current_setting('app.current_tenant', true)`,
		},
	}
}

// CreateCommandRecordsTable creates the command_records table with RLS.
func (s DatabaseSchemas) CreateCommandRecordsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS command_records (
			id            TEXT NOT NULL PRIMARY KEY,
			type          TEXT NOT NULL,
			steward_id    TEXT NOT NULL,
			tenant_id     TEXT NOT NULL,
			payload       JSONB NOT NULL DEFAULT '{}',
			status        TEXT NOT NULL,
			issued_at     TIMESTAMP WITH TIME ZONE NOT NULL,
			started_at    TIMESTAMP WITH TIME ZONE,
			completed_at  TIMESTAMP WITH TIME ZONE,
			result        JSONB NOT NULL DEFAULT '{}',
			error_message TEXT NOT NULL DEFAULT '',
			issued_by     TEXT NOT NULL DEFAULT '',
			delivery_status TEXT NOT NULL DEFAULT 'pending',
			delivery_detail TEXT NOT NULL DEFAULT ''
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create command_records table: %w", err)
	}
	// CREATE TABLE IF NOT EXISTS leaves a pre-#3757 table without the delivery
	// columns, and idx_command_records_steward_delivery below references one of
	// them. Add them first, or index creation fails and the controller cannot
	// start after upgrading (Issue #4499).
	if err := s.BackfillCommandRecordsDeliveryStatus(ctx, db); err != nil {
		return err
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_command_records_tenant_id  ON command_records(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_command_records_steward_id ON command_records(steward_id);",
		"CREATE INDEX IF NOT EXISTS idx_command_records_status     ON command_records(status);",
		"CREATE INDEX IF NOT EXISTS idx_command_records_issued_at  ON command_records(issued_at);",
		// Issue #3757: reconnect-drain lookup (ListPendingDeliveries) filters by
		// steward_id + delivery_status together, then narrows the result to the
		// steward's tenant chain (idx_command_records_tenant_id covers that column) —
		// that query cannot rely on rls_read below, which is permissive when
		// app.current_tenant is unset, as it is on this read path.
		"CREATE INDEX IF NOT EXISTS idx_command_records_steward_delivery ON command_records(steward_id, delivery_status);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create command_records index: %w", err)
		}
	}
	return applyTenantRLSVia(ctx, db, tableCommandRecords, standardTenantPolicies())
}

// CreateRolloutRecordsTable creates the cfgms_rollout_records table with RLS
// (Issue #5976): the durable state of ring-advance rollouts, shared by every
// controller node. Idempotent and additive only. owner_node_id names the node
// advancing the rollout so a restarting node can find the ones it orphaned.
// Migration 015 documents this schema.
func (s DatabaseSchemas) CreateRolloutRecordsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_rollout_records (
			id                TEXT NOT NULL PRIMARY KEY,
			tenant_id         TEXT NOT NULL,
			initiated_by      TEXT NOT NULL DEFAULT '',
			target_version    TEXT NOT NULL DEFAULT '',
			current_ring      TEXT NOT NULL DEFAULT '',
			rings_completed   INTEGER NOT NULL DEFAULT 0,
			rings_total       INTEGER NOT NULL DEFAULT 0,
			status            TEXT NOT NULL,
			started_at        TIMESTAMP WITH TIME ZONE NOT NULL,
			halted_at         TIMESTAMP WITH TIME ZONE,
			error_message     TEXT NOT NULL DEFAULT '',
			owner_node_id     TEXT NOT NULL DEFAULT '',
			deferred_stewards JSONB NOT NULL DEFAULT '[]'
		);`,
		"CREATE INDEX IF NOT EXISTS idx_rollout_records_tenant_id ON cfgms_rollout_records(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_rollout_records_in_progress ON cfgms_rollout_records(owner_node_id) WHERE status = 'in-progress';",
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create cfgms_rollout_records table: %w", err)
		}
	}
	return applyTenantRLSVia(ctx, db, tableRolloutRecords, standardTenantPolicies())
}

// CreateUpgradeRecordsTable creates the cfgms_upgrade_records table with RLS
// (Issue #5977): the durable state of steward upgrades and rollbacks, shared by
// every controller node. Idempotent and additive only. previous_version is added
// with a default to a table that lacks it. Migration 016 documents
// this schema. The (steward_id, created_at) and (tenant_id, created_at) indexes
// serve the per-steward and per-tenant listings, newest first.
func (s DatabaseSchemas) CreateUpgradeRecordsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_upgrade_records (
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
			bundle_signature         BYTEA NOT NULL,
			created_at               TIMESTAMP WITH TIME ZONE NOT NULL,
			operation_nonce          BYTEA,
			dispatched_at            TIMESTAMP WITH TIME ZONE NOT NULL,
			completed_at             TIMESTAMP WITH TIME ZONE,
			error_message            TEXT NOT NULL DEFAULT '',
			previous_version         TEXT NOT NULL DEFAULT ''
		);`,
		`ALTER TABLE cfgms_upgrade_records ADD COLUMN IF NOT EXISTS previous_version TEXT NOT NULL DEFAULT ''`,
		"CREATE INDEX IF NOT EXISTS idx_upgrade_records_steward_created ON cfgms_upgrade_records(steward_id, created_at DESC);",
		"CREATE INDEX IF NOT EXISTS idx_upgrade_records_tenant_created ON cfgms_upgrade_records(tenant_id, created_at DESC);",
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create cfgms_upgrade_records table: %w", err)
		}
	}
	return applyTenantRLSVia(ctx, db, tableUpgradeRecords, standardTenantPolicies())
}

// CreateBatchJobTables creates the cfgms_batch_jobs and cfgms_batch_job_steps
// tables with RLS (Epic #6568): fleet rolling-batch jobs and their steps, shared
// by every controller node. Idempotent and additive only: pause_reason and
// control_actions are added to a table the previous release created without
// them, with defaults, so the previous release keeps working on it. Migration
// 020 documents this schema. A step row carries its job's tenant_id so the standard
// tenant policies apply to it as they do to the job row; there is no foreign key
// between the two tables, as between the script run tables. The steps' primary
// key serves the per-job step read. The two listing indexes are declared as
// unique constraints of cfgms_batch_jobs, (tenant_id, created_at, id) and
// (created_at, id): id is the primary key, so both always hold, and PostgreSQL
// builds their indexes together with the table, while it is empty and unused. A
// backward scan of each serves ORDER BY created_at DESC, id DESC, per tenant and
// across tenants.
func (s DatabaseSchemas) CreateBatchJobTables(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_batch_jobs (
			id           TEXT NOT NULL PRIMARY KEY,
			tenant_id    TEXT NOT NULL,
			selector     TEXT NOT NULL,
			config       JSONB NOT NULL,
			targets      JSONB NOT NULL DEFAULT '[]',
			status       TEXT NOT NULL,
			pause_reason TEXT NOT NULL DEFAULT '',
			control_actions JSONB NOT NULL DEFAULT '[]',
			created_at   TIMESTAMP WITH TIME ZONE NOT NULL,
			updated_at   TIMESTAMP WITH TIME ZONE NOT NULL,
			initiated_by TEXT NOT NULL DEFAULT '',
			CONSTRAINT cfgms_batch_jobs_tenant_created_key UNIQUE (tenant_id, created_at, id),
			CONSTRAINT cfgms_batch_jobs_created_key UNIQUE (created_at, id)
		);`,
		`CREATE TABLE IF NOT EXISTS cfgms_batch_job_steps (
			job_id          TEXT NOT NULL,
			tenant_id       TEXT NOT NULL,
			step_index      INTEGER NOT NULL,
			status          TEXT NOT NULL,
			steward_ids     JSONB NOT NULL DEFAULT '[]',
			started_at      TIMESTAMP WITH TIME ZONE,
			completed_at    TIMESTAMP WITH TIME ZONE,
			failed_ids      JSONB NOT NULL DEFAULT '[]',
			rollback_job_id TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (job_id, step_index)
		);`,
		`ALTER TABLE cfgms_batch_jobs ADD COLUMN IF NOT EXISTS pause_reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cfgms_batch_jobs ADD COLUMN IF NOT EXISTS control_actions JSONB NOT NULL DEFAULT '[]'`,
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create batch job tables: %w", err)
		}
	}
	if err := applyTenantRLSVia(ctx, db, tableBatchJobs, standardTenantPolicies()); err != nil {
		return err
	}
	return applyTenantRLSVia(ctx, db, tableBatchJobSteps, standardTenantPolicies())
}

// CreateStewardLogTables creates cfgms_steward_logs and cfgms_steward_log_state
// (Epic #7443), the logs that stewards send and what is held of them. Idempotent.
// Migration 027 documents this schema.
//
// The entries have the standard tenant policies. The state table has one row per
// steward and source with times and counters and nothing of a log, and a steward that
// moved holds entries of more than one tenant under one row, so it has no tenant
// column and no row-level security.
//
// The indexes are declared as unique constraints, which PostgreSQL builds together
// with the table while it is empty: the identity of a record (NULLs are distinct, so
// a record without an epoch, stored as NULL, never conflicts), the order in which a
// steward's source is read and pruned, and the age of a steward's records. The last
// two end with the primary key and always hold.
func (s DatabaseSchemas) CreateStewardLogTables(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_steward_logs (
			id             BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
			steward_id     TEXT NOT NULL,
			tenant_id      TEXT NOT NULL,
			source         TEXT NOT NULL,
			kind           TEXT NOT NULL,
			epoch          TEXT,
			seq            BIGINT NOT NULL,
			time_us        BIGINT NOT NULL,
			received_us    BIGINT NOT NULL,
			level          TEXT NOT NULL,
			component      TEXT NOT NULL,
			message        TEXT NOT NULL,
			correlation_id TEXT NOT NULL,
			fields         TEXT NOT NULL,
			size           BIGINT NOT NULL,
			CONSTRAINT cfgms_steward_logs_identity_key UNIQUE (steward_id, source, kind, epoch, seq),
			CONSTRAINT cfgms_steward_logs_time_key UNIQUE (steward_id, source, time_us, seq, id),
			CONSTRAINT cfgms_steward_logs_received_key UNIQUE (steward_id, received_us, id)
		);`,
		`CREATE TABLE IF NOT EXISTS cfgms_steward_log_state (
			steward_id         TEXT NOT NULL,
			source             TEXT NOT NULL,
			through_us         BIGINT,
			removed_through_us BIGINT,
			entries            BIGINT NOT NULL DEFAULT 0,
			bytes              BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY (steward_id, source)
		);`,
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create steward log tables: %w", err)
		}
	}
	return applyTenantRLSVia(ctx, db, tableStewardLogs, standardTenantPolicies())
}

// BackfillCommandRecordsDeliveryStatus adds the outbox delivery-lifecycle columns
// to a pre-existing command_records table (Issue #3757, ADR-031 Decision 2,
// migration 011). Safe to call on a table that already has these columns —
// ADD COLUMN IF NOT EXISTS is idempotent on Postgres. Pre-existing rows default
// to 'pending': they predate the outbox and were dispatched by the old
// fire-and-forget goroutine, so their actual delivery outcome is unknown: pending
// is the conservative choice (a drain will re-attempt rather than silently
// drop them).
func (s DatabaseSchemas) BackfillCommandRecordsDeliveryStatus(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	alters := []string{
		`ALTER TABLE command_records ADD COLUMN IF NOT EXISTS delivery_status TEXT NOT NULL DEFAULT 'pending'`,
		`ALTER TABLE command_records ADD COLUMN IF NOT EXISTS delivery_detail TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alters {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to back-fill command_records delivery columns: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx,
		"CREATE INDEX IF NOT EXISTS idx_command_records_steward_delivery ON command_records(steward_id, delivery_status);",
	); err != nil {
		return fmt.Errorf("failed to create command_records delivery index: %w", err)
	}
	return nil
}

// CreateCommandTransitionsTable creates the immutable audit trail table.
func (s DatabaseSchemas) CreateCommandTransitionsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS command_transitions (
			id            BIGSERIAL PRIMARY KEY,
			command_id    TEXT NOT NULL,
			status        TEXT NOT NULL,
			timestamp     TIMESTAMP WITH TIME ZONE NOT NULL,
			error_message TEXT NOT NULL DEFAULT ''
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create command_transitions table: %w", err)
	}
	if _, err := db.ExecContext(ctx,
		"CREATE INDEX IF NOT EXISTS idx_command_transitions_command_id ON command_transitions(command_id);",
	); err != nil {
		return fmt.Errorf("failed to create command_transitions index: %w", err)
	}
	return nil
}

// CreateSessionTokenStoreTable creates the session_token_store table (Issue #2775).
// This backs DatabaseSessionTokenStore (pkg/session.Store), not the business.SessionStore
// that uses the `sessions` table.
//
// Device-continuity columns (Issue #2788) are included in the initial CREATE so that
// fresh deployments get the full schema; the corresponding migration (006) uses
// ADD COLUMN IF NOT EXISTS for rolling upgrades of existing deployments.
func (s DatabaseSchemas) CreateSessionTokenStoreTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS session_token_store (
			token_hash          TEXT NOT NULL PRIMARY KEY,
			session_id          TEXT NOT NULL,
			principal_id        TEXT NOT NULL,
			connection_name     TEXT NOT NULL,
			tenant_id           TEXT NOT NULL,
			issued_at           TIMESTAMP WITH TIME ZONE NOT NULL,
			last_activity       TIMESTAMP WITH TIME ZONE NOT NULL,
			absolute_expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
			hash_expires_at     TIMESTAMP WITH TIME ZONE,
			assurance           INTEGER NOT NULL DEFAULT 1,
			bound_ip            TEXT    NOT NULL DEFAULT '',
			last_proven_at      TIMESTAMP WITH TIME ZONE,
			credential_id       BYTEA,
			login_credential_id BYTEA,
			root_scoped         BOOLEAN NOT NULL DEFAULT FALSE,
			channel             TEXT    NOT NULL DEFAULT '',
			csrf_token_hash     TEXT    NOT NULL DEFAULT '',
			key_thumbprint      TEXT    NOT NULL DEFAULT '',
			key_algorithm       TEXT    NOT NULL DEFAULT ''
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create session_token_store table: %w", err)
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_session_token_store_session_id    ON session_token_store(session_id);",
		"CREATE INDEX IF NOT EXISTS idx_session_token_store_tenant_id     ON session_token_store(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_session_token_store_hash_expires  ON session_token_store(hash_expires_at);",
		"CREATE INDEX IF NOT EXISTS idx_session_token_store_abs_expires   ON session_token_store(absolute_expires_at);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create session_token_store index: %w", err)
		}
	}
	return applyTenantRLSVia(ctx, db, tableSessionTokenStore, standardTenantPolicies())
}

// BackfillSessionTokenStoreContinuity adds the device-continuity columns to an existing
// session_token_store table (Issue #2788, migration 006). Safe to call on a table that
// already has these columns — ADD COLUMN IF NOT EXISTS is idempotent on Postgres.
func (s DatabaseSchemas) BackfillSessionTokenStoreContinuity(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	alters := []string{
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS assurance      INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS bound_ip       TEXT    NOT NULL DEFAULT ''`,
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS last_proven_at TIMESTAMP WITH TIME ZONE`,
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS credential_id  BYTEA`,
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS login_credential_id BYTEA`,
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS root_scoped    BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS channel        TEXT    NOT NULL DEFAULT ''`,
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS csrf_token_hash TEXT   NOT NULL DEFAULT ''`,
		// Issue #6648: device key binding, set once at issuance; '' when the session is not bound.
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS key_thumbprint TEXT   NOT NULL DEFAULT ''`,
		`ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS key_algorithm  TEXT   NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alters {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to backfill session_token_store continuity columns: %w", err)
		}
	}
	return nil
}

// CreateSessionProofIDsTable creates session_proof_ids (Issue #6648): the one-time proof
// IDs of device key binding, each a digest with the time until which it counts as used.
// It is not a tenant table (no tenant column, no row-level security) and it declares no
// secondary index: the primary key serves the reservation, and the expiry purge scans
// a table that holds only the live window of ids.
func (s DatabaseSchemas) CreateSessionProofIDsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS session_proof_ids (
			proof_id   TEXT NOT NULL PRIMARY KEY,
			expires_at TIMESTAMP WITH TIME ZONE NOT NULL
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create session_proof_ids table: %w", err)
	}
	return nil
}

// CreateStewardTagTables creates the tables of business.StewardTagStore (Issue #7477):
// cfgms_steward_tags, the operator-assigned tags of each steward, and
// cfgms_steward_tag_carryovers, the sources already carried over. Neither has a tenant
// column or row-level security: an entry is keyed by steward ID, and code that shows or
// changes one for a user authorizes that user for the steward first. Each table has its primary key
// and no secondary index. Migration 025 documents this schema.
func (s DatabaseSchemas) CreateStewardTagTables(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_steward_tags (
			steward_id TEXT NOT NULL PRIMARY KEY,
			tags       JSONB NOT NULL DEFAULT '[]',
			changed_at TIMESTAMPTZ NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS cfgms_steward_tag_carryovers (
			source     TEXT NOT NULL PRIMARY KEY,
			steward_id TEXT NOT NULL,
			carried_at TIMESTAMPTZ NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create steward tag tables: %w", err)
		}
	}
	return nil
}

// DropAllTables drops all tables (for testing or clean reinstall)
func (s DatabaseSchemas) DropAllTables(ctx context.Context, db schemaExecutor) error {
	// Drop in reverse dependency order (foreign keys need to be dropped first)
	dropQueries := []string{
		"DROP MATERIALIZED VIEW IF EXISTS audit_stats;",
		"DROP TABLE IF EXISTS storage_health;",
		"DROP TABLE IF EXISTS audit_chain_heads;",
		"DROP TABLE IF EXISTS audit_entries;",
		"DROP TABLE IF EXISTS config_history;",
		"DROP TABLE IF EXISTS configs;",
		"DROP TABLE IF EXISTS admin_consent_requests;",
		"DROP TABLE IF EXISTS client_tenants;",
		"DROP TABLE IF EXISTS cfgms_registration_tokens;",
		"DROP TABLE IF EXISTS cfgms_registration_token_claims;",
		"DROP TABLE IF EXISTS cfgms_ip_trust_ranges;",
		"DROP TABLE IF EXISTS cfgms_leases;",
		"DROP TABLE IF EXISTS cfgms_routing;",
		"DROP TABLE IF EXISTS cfgms_execution_queue;",
		"DROP TABLE IF EXISTS cfgms_execution_grants;",
		"DROP TABLE IF EXISTS cfgms_rollout_records;",
		"DROP TABLE IF EXISTS cfgms_upgrade_records;",
		"DROP TABLE IF EXISTS cfgms_batch_job_steps;",
		"DROP TABLE IF EXISTS cfgms_batch_jobs;",
		"DROP TABLE IF EXISTS cfgms_steward_logs;",
		"DROP TABLE IF EXISTS cfgms_steward_log_state;",
		"DROP TABLE IF EXISTS cfgms_script_run_jobs;",
		"DROP TABLE IF EXISTS cfgms_script_runs;",
		"DROP TABLE IF EXISTS cfgms_node_registry;",
		"DROP TABLE IF EXISTS rbac_role_assignments;", // Has foreign keys to subjects and roles
		"DROP TABLE IF EXISTS rbac_subjects;",
		"DROP TABLE IF EXISTS rbac_roles;", // Has self-reference foreign key
		"DROP TABLE IF EXISTS rbac_permissions;",
		"DROP TABLE IF EXISTS rbac_query_sets;",
		"DROP TABLE IF EXISTS assurance_policy_overrides;",
		"DROP TABLE IF EXISTS pending_refresh_requests;",
		"DROP TABLE IF EXISTS refresh_policies;",
		"DROP TABLE IF EXISTS command_transitions;",
		"DROP TABLE IF EXISTS command_records;",
		"DROP TABLE IF EXISTS steward_records;",
		"DROP TABLE IF EXISTS sessions;",
		"DROP TABLE IF EXISTS session_token_store;",
		"DROP TABLE IF EXISTS session_proof_ids;",
		"DROP TABLE IF EXISTS cfgms_trigger_schedule_claims;",
		"DROP TABLE IF EXISTS cfgms_alert_states;",
		"DROP TABLE IF EXISTS cfgms_workflow_approvals;",
		"DROP TABLE IF EXISTS cfgms_report_templates;",
		"DROP TABLE IF EXISTS cfgms_workflow_executions;",
		"DROP TABLE IF EXISTS cfgms_steward_tags;",
		"DROP TABLE IF EXISTS cfgms_steward_tag_carryovers;",
		// Issue #3401: omitted here, so pending-registration rows survived
		// setupTestDatabase and every re-run of the store's tests failed with
		// "already exists" on the second and later runs.
		"DROP TABLE IF EXISTS cfgms_pending_registrations;",
		// Issue #3402: trigger and push records must be cleaned up between test runs.
		"DROP TABLE IF EXISTS cfgms_triggers;",
		"DROP TABLE IF EXISTS cfgms_push_records;",
		"DROP TABLE IF EXISTS case_content;",
		"DROP TABLE IF EXISTS case_pins;",
		"DROP TABLE IF EXISTS cases;",
		"DROP TABLE IF EXISTS refresh_nonces;",
		"DROP TABLE IF EXISTS cfgms_cert_revocations;",
		"DROP TABLE IF EXISTS cfgms_signing_cursor;",
		"DROP TABLE IF EXISTS cfgms_signing_trust_acks;",
		"DROP TABLE IF EXISTS cfgms_module_approvals;",
		"DROP TABLE IF EXISTS cfgms_rate_counters;",
		// Issue #4519: omitted here, so a second run against the same database
		// failed on stale rows. cfgms_tenants has a self-referencing parent_id
		// foreign key and is dropped after the tables that depend on it.
		"DROP TABLE IF EXISTS tenant_crossings;",
		"DROP TABLE IF EXISTS blast_radius_policy_overrides;",
		//duplication:justified pkg/storage/providers/database/schemas.go -- repeated schema-creation scaffold; the lock-safe wrapper line (Issue #6101) lifted this run over the clone threshold and the DDL text is unchanged
		"DROP TABLE IF EXISTS cfgms_tenant_pending_deletions;",
		"DROP TABLE IF EXISTS cfgms_tenants;",
		"DROP TABLE IF EXISTS cfgms_schema_version;",
	}

	for _, query := range dropQueries {
		if _, err := db.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("failed to drop table: %w", err)
		}
	}

	return nil
}

// CreateTriggersTable creates the cfgms_triggers table for durable workflow trigger persistence (Issue #3402).
func (s DatabaseSchemas) CreateTriggersTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS cfgms_triggers (
			id                 TEXT NOT NULL PRIMARY KEY,
			tenant_id          TEXT NOT NULL,
			name               TEXT NOT NULL DEFAULT '',
			type               TEXT NOT NULL DEFAULT '',
			status             TEXT NOT NULL DEFAULT '',
			workflow_name      TEXT NOT NULL DEFAULT '',
			created_at         TIMESTAMPTZ NOT NULL,
			updated_at         TIMESTAMPTZ NOT NULL,
			webhook_path       TEXT NOT NULL DEFAULT '',
			webhook_method     JSONB NOT NULL DEFAULT '[]',
			bearer_token_ref   TEXT,
			hmac_secret_ref    TEXT,
			apikey_ref         TEXT,
			basic_username_ref TEXT,
			basic_password_ref TEXT,
			config_payload     BYTEA
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create cfgms_triggers table: %w", err)
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_cfgms_triggers_tenant_id  ON cfgms_triggers(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_triggers_status     ON cfgms_triggers(status);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_triggers_type       ON cfgms_triggers(type);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_triggers_created_at ON cfgms_triggers(created_at DESC);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_triggers_tenant_status ON cfgms_triggers(tenant_id, status);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create cfgms_triggers index: %w", err)
		}
	}
	return nil
}

// CreateTriggerScheduleClaimsTable creates cfgms_trigger_schedule_claims (Issue #6490):
// the time, in Unix microseconds, through which a schedule's due times are claimed by a
// controller node that fires them. It holds no tenant data, and the primary key serves
// its only access, by trigger ID.
func (s DatabaseSchemas) CreateTriggerScheduleClaimsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS cfgms_trigger_schedule_claims (
			trigger_id         TEXT NOT NULL PRIMARY KEY,
			claimed_through_us BIGINT NOT NULL
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create cfgms_trigger_schedule_claims table: %w", err)
	}
	return nil
}

// CreatePushRecordsTable creates the cfgms_push_records table for durable push-state persistence (Issue #3402).
// A new leader reads this table to resume pending and in-progress pushes after failover.
func (s DatabaseSchemas) CreatePushRecordsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS cfgms_push_records (
			id           TEXT NOT NULL PRIMARY KEY,
			config_id    TEXT NOT NULL DEFAULT '',
			tenant_id    TEXT NOT NULL,
			version      TEXT NOT NULL DEFAULT '',
			status       TEXT NOT NULL DEFAULT 'pending',
			initiated_by TEXT NOT NULL DEFAULT '',
			data         BYTEA,
			target_steward_ids TEXT NOT NULL DEFAULT '',
			crossing_boundary  TEXT NOT NULL DEFAULT '',
			created_at   TIMESTAMPTZ NOT NULL,
			updated_at   TIMESTAMPTZ NOT NULL
		);`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create cfgms_push_records table: %w", err)
	}
	// CREATE TABLE IF NOT EXISTS leaves an existing table untouched; add the
	// authorized-target and crossing-boundary columns to upgraded databases.
	// Existing rows read as empty: no targets, and an unknown crossing boundary.
	if _, err := db.ExecContext(ctx, `ALTER TABLE cfgms_push_records ADD COLUMN IF NOT EXISTS target_steward_ids TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("failed to add cfgms_push_records.target_steward_ids: %w", err)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE cfgms_push_records ADD COLUMN IF NOT EXISTS crossing_boundary TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("failed to add cfgms_push_records.crossing_boundary: %w", err)
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_cfgms_push_records_tenant_id  ON cfgms_push_records(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_push_records_status     ON cfgms_push_records(status);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_push_records_config_id  ON cfgms_push_records(config_id);",
		"CREATE INDEX IF NOT EXISTS idx_cfgms_push_records_created_at ON cfgms_push_records(created_at ASC);",
		// Composite index optimises both GetPendingPushes (status filter) and
		// ListPushesByConfigID (config_id + tenant_id filter).
		"CREATE INDEX IF NOT EXISTS idx_cfgms_push_records_config_tenant ON cfgms_push_records(config_id, tenant_id);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create cfgms_push_records index: %w", err)
		}
	}
	return nil
}

// CreateAlertStatesTable creates the cfgms_alert_states table for tenant-scoped alert state.
func (s DatabaseSchemas) CreateAlertStatesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddl := `
		CREATE TABLE IF NOT EXISTS cfgms_alert_states (
			id              TEXT PRIMARY KEY,
			tenant_id       TEXT NOT NULL,
			alert_id        TEXT NOT NULL,
			acknowledged    BOOLEAN NOT NULL DEFAULT FALSE,
			acknowledged_by TEXT NOT NULL DEFAULT '',
			acknowledged_at TIMESTAMPTZ,
			silenced        BOOLEAN NOT NULL DEFAULT FALSE,
			silenced_by     TEXT NOT NULL DEFAULT '',
			silenced_until  TIMESTAMPTZ,
			UNIQUE(tenant_id, alert_id)
		);
	`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("failed to create cfgms_alert_states table: %w", err)
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_alert_states_tenant_id ON cfgms_alert_states(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_alert_states_tenant_alert ON cfgms_alert_states(tenant_id, alert_id);",
	}
	for _, idx := range indexes {
		if _, err := db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("failed to create cfgms_alert_states index: %w", err)
		}
	}
	return nil
}

// CreateWorkflowApprovalsTable creates the cfgms_workflow_approvals table backing
// business.ApprovalStore (Issue #4607). Rows are keyed by (tenant_id, approval_id)
// and visible to every controller node. checkpoint_ref is a reference into the
// secrets provider; checkpoint contents are never stored here. The partial indexes
// serve the pending-list, expiry sweep and resume-recovery queries.
func (s DatabaseSchemas) CreateWorkflowApprovalsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_workflow_approvals (
			tenant_id           TEXT NOT NULL,
			approval_id         TEXT NOT NULL,
			workflow_name       TEXT NOT NULL DEFAULT '',
			execution_id        TEXT NOT NULL DEFAULT '',
			step_id             TEXT NOT NULL DEFAULT '',
			step_name           TEXT NOT NULL DEFAULT '',
			message             TEXT NOT NULL DEFAULT '',
			approver_permission TEXT NOT NULL DEFAULT '',
			requested_by        TEXT NOT NULL DEFAULT '',
			status              TEXT NOT NULL DEFAULT 'pending',
			requested_at        TIMESTAMP WITH TIME ZONE NOT NULL,
			expires_at          TIMESTAMP WITH TIME ZONE,
			decided_by          TEXT NOT NULL DEFAULT '',
			decided_at          TIMESTAMP WITH TIME ZONE,
			justification       TEXT NOT NULL DEFAULT '',
			checkpoint_ref      TEXT NOT NULL DEFAULT '',
			resume_claimed_by   TEXT NOT NULL DEFAULT '',
			resume_claimed_at   TIMESTAMP WITH TIME ZONE,
			resumed_at          TIMESTAMP WITH TIME ZONE,
			PRIMARY KEY (tenant_id, approval_id)
		);`,
		"CREATE INDEX IF NOT EXISTS idx_workflow_approvals_pending ON cfgms_workflow_approvals(tenant_id, requested_at) WHERE status = 'pending';",
		"CREATE INDEX IF NOT EXISTS idx_workflow_approvals_expiry ON cfgms_workflow_approvals(expires_at) WHERE status = 'pending' AND expires_at IS NOT NULL;",
		"CREATE INDEX IF NOT EXISTS idx_workflow_approvals_unresumed ON cfgms_workflow_approvals(status) WHERE resumed_at IS NULL AND status IN ('approved', 'rejected');",
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create cfgms_workflow_approvals table: %w", err)
		}
	}
	return nil
}

// CreateReportTemplatesTable creates the cfgms_report_templates table backing
// business.ReportTemplateStore (Issue #5527). id is globally unique so a share recipient
// can resolve a template another tenant owns; reads are always scoped by tenant_id or by
// a share naming the caller. definition is the opaque JSON query and parameters document,
// kept as TEXT so it round-trips byte for byte; shared_with is JSONB so the recipient
// lookup is a containment query served by the GIN index.
func (s DatabaseSchemas) CreateReportTemplatesTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_report_templates (
			id          TEXT PRIMARY KEY,
			tenant_id   TEXT NOT NULL,
			name        TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			definition  TEXT NOT NULL DEFAULT '',
			created_by  TEXT NOT NULL DEFAULT '',
			created_at  TIMESTAMP WITH TIME ZONE NOT NULL,
			updated_at  TIMESTAMP WITH TIME ZONE NOT NULL,
			is_shared   BOOLEAN NOT NULL DEFAULT FALSE,
			shared_with JSONB NOT NULL DEFAULT '[]'::jsonb,
			tags        JSONB NOT NULL DEFAULT '[]'::jsonb,
			category    TEXT NOT NULL DEFAULT '',
			version     TEXT NOT NULL DEFAULT '',
			usage_count INTEGER NOT NULL DEFAULT 0,
			last_used   TIMESTAMP WITH TIME ZONE
		);`,
		"CREATE INDEX IF NOT EXISTS idx_report_templates_tenant ON cfgms_report_templates(tenant_id);",
		"CREATE INDEX IF NOT EXISTS idx_report_templates_shared_with ON cfgms_report_templates USING GIN (shared_with jsonb_path_ops);",
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create cfgms_report_templates table: %w", err)
		}
	}
	return nil
}

// CreateWorkflowExecutionsTable creates the cfgms_workflow_executions table backing
// business.WorkflowExecutionStore (Issue #4675). Rows are keyed by
// (tenant_id, execution_id), tenant_id ” being the root tenant, and visible to every
// controller node. payload is opaque engine-owned JSON; run variables are never stored.
func (s DatabaseSchemas) CreateWorkflowExecutionsTable(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cfgms_workflow_executions (
			tenant_id     TEXT NOT NULL,
			execution_id  TEXT NOT NULL,
			workflow_name TEXT NOT NULL DEFAULT '',
			status        TEXT NOT NULL DEFAULT '',
			start_time    TIMESTAMP WITH TIME ZONE NOT NULL,
			end_time      TIMESTAMP WITH TIME ZONE,
			payload       BYTEA NOT NULL DEFAULT ''::bytea,
			PRIMARY KEY (tenant_id, execution_id)
		);`,
		"CREATE INDEX IF NOT EXISTS idx_workflow_executions_tenant_start ON cfgms_workflow_executions(tenant_id, start_time DESC);",
		"CREATE INDEX IF NOT EXISTS idx_workflow_executions_workflow ON cfgms_workflow_executions(tenant_id, workflow_name, start_time DESC);",
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("failed to create cfgms_workflow_executions table: %w", err)
		}
	}
	return nil
}

// CreateCaseTables creates the three tables backing CaseStore: cases, case_pins,
// and case_content (ADR-022 §8, Issue #3602).
func (s DatabaseSchemas) CreateCaseTables(ctx context.Context, db schemaExecutor) error {
	db = lockSafe(db)
	ddls := []string{
		`CREATE TABLE IF NOT EXISTS cases (
			id          TEXT PRIMARY KEY,
			tenant_id   TEXT NOT NULL,
			status      TEXT NOT NULL DEFAULT 'open',
			ticket_json TEXT NOT NULL DEFAULT '{}',
			version     BIGINT NOT NULL DEFAULT 1,
			created_at  TIMESTAMPTZ NOT NULL,
			updated_at  TIMESTAMPTZ NOT NULL
		);`,
		// Issue #3895: version column for UpdateCaseCAS. ADD COLUMN IF NOT EXISTS
		// covers deployments whose cases table predates this column.
		`ALTER TABLE cases ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;`,
		`CREATE INDEX IF NOT EXISTS idx_cases_tenant_id ON cases(tenant_id);`,
		`CREATE INDEX IF NOT EXISTS idx_cases_status    ON cases(status);`,

		`CREATE TABLE IF NOT EXISTS case_pins (
			id                 TEXT PRIMARY KEY,
			case_id            TEXT NOT NULL,
			ref_kind           TEXT NOT NULL,
			ref_eid            TEXT NOT NULL DEFAULT '',
			ref_edge_identity  TEXT NOT NULL DEFAULT '',
			ref_obs_version    TEXT NOT NULL DEFAULT '',
			ref_drift_record   TEXT NOT NULL DEFAULT '',
			ref_subject        TEXT NOT NULL DEFAULT '',
			ref_range_start    TIMESTAMPTZ,
			ref_range_end      TIMESTAMPTZ,
			annotation         TEXT NOT NULL DEFAULT '',
			author             TEXT NOT NULL DEFAULT '',
			pinned_at          TIMESTAMPTZ NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_case_pins_case_id ON case_pins(case_id);`,

		`CREATE TABLE IF NOT EXISTS case_content (
			id         TEXT PRIMARY KEY,
			case_id    TEXT NOT NULL,
			kind       TEXT NOT NULL,
			body       TEXT NOT NULL DEFAULT '',
			author     TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_case_content_case_id ON case_content(case_id);`,
	}
	for _, ddl := range ddls {
		if _, err := db.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("failed to create case tables: %w", err)
		}
	}
	return nil
}
