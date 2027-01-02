// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database implements production-ready PostgreSQL storage provider for CFGMS
// Provides database-based storage with ACID transactions, connection pooling, and performance optimization
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	_ "github.com/lib/pq" // PostgreSQL driver

	certinterfaces "github.com/cfgis/cfgms/pkg/cert/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

// DatabaseProvider implements the StorageProvider interface using PostgreSQL for persistence.
//
// CreateXStore methods that resolve to the same connection string share a single
// underlying *sql.DB connection pool (ADR-031 Decision 6), replacing the earlier
// design where every store opened and sized its own pool. A pool is opened lazily
// on the first CreateXStore call for a given DSN and sized from that call's config;
// later calls resolving to the same DSN reuse it regardless of their own config's
// pool-sizing settings.
//
// Pools are keyed by resolved DSN rather than one-per-provider because the
// provider registry hands the same DatabaseProvider instance to every consumer
// in the process (see RegisterStorageProvider/GetStorageProvider), and distinct
// operator-set connection strings do reach it — storage.cluster.postgres_dsn via
// CreateClusterStorageManager, storage.config.dsn via the SOPS secret store, and
// the separate operational/configuration maps of NewHybridStorageManager. Reusing
// a pool opened from one DSN for a caller that asked for another would silently
// discard that caller's target database, credentials and sslmode, so a divergent
// DSN always gets its own pool.
type DatabaseProvider struct {
	poolMu sync.Mutex
	// pools maps a resolved DSN to the pool opened for it. Never reuse an entry
	// for a DSN that is not byte-identical to its key.
	pools map[string]*sql.DB

	// schemaRange is the schema version range this provider tolerates. The zero
	// value means the package constants (SchemaVersion, MinToleratedSchemaVersion);
	// tests set it to exercise the gate with other ranges end to end.
	schemaRange schemaRange
}

// Compile-time assertions. The optional store-creator extensions are wired by
// CreateClusterStorageManager through a type assertion, so a missing method is
// not a compile error at the call site — it silently leaves the store nil and
// the dependent endpoints answering 503 (Issue #3755, and #3401 before it).
// These assertions turn that class of regression back into a build failure.
var (
	_ interfaces.StorageProvider             = (*DatabaseProvider)(nil)
	_ interfaces.NonceStoreCreator           = (*DatabaseProvider)(nil)
	_ interfaces.LeaseStoreCreator           = (*DatabaseProvider)(nil)
	_ interfaces.RoutingStoreCreator         = (*DatabaseProvider)(nil)
	_ interfaces.ScriptRunStoreCreator       = (*DatabaseProvider)(nil)
	_ interfaces.RolloutStoreCreator         = (*DatabaseProvider)(nil)
	_ interfaces.StewardTagStoreCreator      = (*DatabaseProvider)(nil)
	_ interfaces.UpgradeStoreCreator         = (*DatabaseProvider)(nil)
	_ interfaces.BatchJobStoreCreator        = (*DatabaseProvider)(nil)
	_ interfaces.LogStoreCreator             = (*DatabaseProvider)(nil)
	_ interfaces.ExecutionQueueStoreCreator  = (*DatabaseProvider)(nil)
	_ interfaces.CertRevocationStoreCreator  = (*DatabaseProvider)(nil)
	_ interfaces.SigningCursorStoreCreator   = (*DatabaseProvider)(nil)
	_ interfaces.SigningTrustAckStoreCreator = (*DatabaseProvider)(nil)
	_ interfaces.ModuleApprovalStoreCreator  = (*DatabaseProvider)(nil)
	_ interfaces.RateCounterStoreCreator     = (*DatabaseProvider)(nil)
)

// Name returns the provider name
func (p *DatabaseProvider) Name() string {
	return "database"
}

// Description returns a human-readable description
func (p *DatabaseProvider) Description() string {
	return "Production PostgreSQL storage with ACID transactions, connection pooling, and performance optimization"
}

// GetVersion returns the provider version
func (p *DatabaseProvider) GetVersion() string {
	return "1.0.0"
}

// GetCapabilities returns the provider's capabilities
func (p *DatabaseProvider) GetCapabilities() interfaces.ProviderCapabilities {
	return interfaces.ProviderCapabilities{
		SupportsTransactions:   true,             // Full ACID transaction support
		SupportsVersioning:     true,             // Version tracking in database
		SupportsFullTextSearch: true,             // PostgreSQL full-text search
		SupportsEncryption:     false,            // Database-level encryption (TDE)
		SupportsCompression:    false,            // Database-level compression
		SupportsReplication:    true,             // PostgreSQL replication
		SupportsSharding:       true,             // Database partitioning/sharding
		MaxBatchSize:           1000,             // Optimal batch size for PostgreSQL
		MaxConfigSize:          50 * 1024 * 1024, // 50MB per config (PostgreSQL TOAST)
		MaxAuditRetentionDays:  7300,             // 20 years with database partitioning
	}
}

// ClusterCapable returns true if this provider can serve as shared state across
// multiple CFGMS controller nodes in cluster mode.
func (p *DatabaseProvider) ClusterCapable() bool { return true }

// Available checks if PostgreSQL is available and accessible
func (p *DatabaseProvider) Available() (bool, error) {
	// Assumes PostgreSQL driver is available; live connection ping is deferred.
	return true, nil
}

// CreateConfigStore creates a database-based configuration store
func (p *DatabaseProvider) CreateConfigStore(config map[string]interface{}) (cfgconfig.ConfigStore, error) {
	// Get the provider's shared connection pool
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}

	// Create the database config store
	store, err := NewDatabaseConfigStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database config store: %w", err)
	}

	return store, nil
}

// CreateAuditStore creates a database-based audit store
func (p *DatabaseProvider) CreateAuditStore(config map[string]interface{}) (business.AuditStore, error) {
	// Get the provider's shared connection pool
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}

	// Create the database audit store
	store, err := NewDatabaseAuditStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database audit store: %w", err)
	}

	return store, nil
}

func (p *DatabaseProvider) CreateRBACStore(config map[string]interface{}) (business.RBACStore, error) {
	// Get the provider's shared connection pool
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}

	// Create the database RBAC store
	store, err := NewDatabaseRBACStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database RBAC store: %w", err)
	}

	return store, nil
}

func (p *DatabaseProvider) CreateTenantStore(config map[string]interface{}) (business.TenantStore, error) {
	// Get the provider's shared connection pool
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}

	// Create the database tenant store
	store, err := NewDatabaseTenantStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database tenant store: %w", err)
	}

	return store, nil
}

// CreateSessionStore creates a PostgreSQL-backed SessionStore.
// Bearer tokens are stored as HMAC-SHA256 hashes; plaintext tokens are never written to the DB.
// RLS is enforced by setting app.current_tenant per transaction in the store layer.
func (p *DatabaseProvider) CreateSessionStore(config map[string]interface{}) (business.SessionStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseSessionStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database session store: %w", err)
	}
	return store, nil
}

// CreateSessionTokenStore creates a PostgreSQL-backed pkg/session.Store for use by
// session.Manager in cluster mode (Issue #2775). The store keys on the pre-hashed
// SHA-256 hex token hash provided by session.Manager — the raw token is never stored.
// config["dsn"] or the individual host/port/database/username/password/sslmode keys
// are used to open the connection, matching the convention of CreateSessionStore.
func (p *DatabaseProvider) CreateSessionTokenStore(config map[string]interface{}) (*DatabaseSessionTokenStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseSessionTokenStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database session token store: %w", err)
	}
	return store, nil
}

// CreateStewardStore creates a PostgreSQL-backed StewardStore with tenant-scoped RLS.
func (p *DatabaseProvider) CreateStewardStore(config map[string]interface{}) (business.StewardStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseStewardStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database steward store: %w", err)
	}
	return store, nil
}

// CreateCommandStore creates a PostgreSQL-backed CommandStore with tenant-scoped RLS.
func (p *DatabaseProvider) CreateCommandStore(config map[string]interface{}) (business.CommandStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseCommandStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database command store: %w", err)
	}
	return store, nil
}

// CreateTriggerStore creates a PostgreSQL-backed TriggerStore (Issue #3402).
func (p *DatabaseProvider) CreateTriggerStore(config map[string]interface{}) (business.TriggerStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseTriggerStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database trigger store: %w", err)
	}
	return store, nil
}

// CreatePushStore creates a PostgreSQL-backed PushStore (Issue #3402).
// The push store gives resumePendingPushes a durable record to read in cluster
// mode, enabling failover replay of in-flight configuration pushes.
func (p *DatabaseProvider) CreatePushStore(config map[string]interface{}) (business.PushStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabasePushStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database push store: %w", err)
	}
	return store, nil
}

// CreatePendingRegistrationStore creates a PostgreSQL-backed PendingRegistrationStore (Issue #3401).
func (p *DatabaseProvider) CreatePendingRegistrationStore(config map[string]interface{}) (business.PendingRegistrationStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabasePendingRegistrationStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database pending registration store: %w", err)
	}
	return store, nil
}

// CreateRefreshPolicyStore creates a PostgreSQL-backed RefreshPolicyStore (Issue #2329).
func (p *DatabaseProvider) CreateRefreshPolicyStore(config map[string]interface{}) (business.RefreshPolicyStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseRefreshPolicyStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database refresh policy store: %w", err)
	}
	return store, nil
}

// CreateAssurancePolicyStore creates a PostgreSQL-backed AssurancePolicyStore (Issue #2845).
func (p *DatabaseProvider) CreateAssurancePolicyStore(config map[string]interface{}) (business.AssurancePolicyStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseAssurancePolicyStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database assurance policy store: %w", err)
	}
	return store, nil
}

// CreateBlastRadiusPolicyStore creates a PostgreSQL-backed BlastRadiusPolicyStore (Issue #3698).
func (p *DatabaseProvider) CreateBlastRadiusPolicyStore(config map[string]interface{}) (business.BlastRadiusPolicyStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseBlastRadiusPolicyStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database blast radius policy store: %w", err)
	}
	return store, nil
}

// CreateTenantCrossingStore creates a PostgreSQL-backed TenantCrossingStore (ADR-025 Decision 2).
func (p *DatabaseProvider) CreateTenantCrossingStore(config map[string]interface{}) (business.TenantCrossingStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseTenantCrossingStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database tenant crossing store: %w", err)
	}
	return store, nil
}

// CreateCaseStore creates a PostgreSQL-backed CaseStore (ADR-022 §8, Issue #3602).
func (p *DatabaseProvider) CreateCaseStore(config map[string]interface{}) (business.CaseStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseCaseStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database case store: %w", err)
	}
	return store, nil
}

// CreateNonceStore creates a PostgreSQL-backed NonceStore (Issue #3755, ADR-031
// amendment to ADR-011). Implements interfaces.NonceStoreCreator, which is what
// CreateClusterStorageManager type-asserts on to wire the durable nonce store:
// without this method the cluster (multi-node Postgres) deployment runs with a
// nil nonce store and every registration-refresh endpoint answers 503.
func (p *DatabaseProvider) CreateNonceStore(config map[string]interface{}) (business.NonceStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseNonceStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database nonce store: %w", err)
	}
	return store, nil
}

// CreateLeaseStore creates a PostgreSQL-backed LeaseStore — the fenced,
// quorum-equivalent singleton-claim primitive (ADR-031 Decision 5, Issue #3756).
// Implements interfaces.LeaseStoreCreator.
func (p *DatabaseProvider) CreateLeaseStore(config map[string]interface{}) (business.LeaseStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseLeaseStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database lease store: %w", err)
	}
	return store, nil
}

// CreateRoutingStore creates a PostgreSQL-backed RoutingStore — the shared
// steward-routing table (ADR-031 Decision 3, Issue #3764).
// Implements interfaces.RoutingStoreCreator.
func (p *DatabaseProvider) CreateRoutingStore(config map[string]interface{}) (business.RoutingStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseRoutingStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database routing store: %w", err)
	}
	return store, nil
}

// CreateScriptRunStore creates the PostgreSQL-backed ScriptRunStore shared by
// every controller node (Issue #4528). Implements interfaces.ScriptRunStoreCreator.
func (p *DatabaseProvider) CreateScriptRunStore(config map[string]interface{}) (business.ScriptRunStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseScriptRunStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database script run store: %w", err)
	}
	return store, nil
}

// CreateStewardTagStore creates the PostgreSQL-backed StewardTagStore shared by every
// controller node (Issue #7477). Implements interfaces.StewardTagStoreCreator.
//
//duplication:justified pkg/storage/providers/database/plugin.go -- same sharedPool-then-construct shape as CreateScriptRunStore and the other Create*Store methods; each returns a different store type
func (p *DatabaseProvider) CreateStewardTagStore(config map[string]interface{}) (business.StewardTagStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseStewardTagStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database steward tag store: %w", err)
	}
	return store, nil
}

// CreateRolloutStore creates the PostgreSQL-backed RolloutStore shared by every
// controller node (Issue #5976). Implements interfaces.RolloutStoreCreator.
//
//duplication:justified pkg/storage/providers/database/plugin.go -- same sharedPool-then-construct shape as CreateScriptRunStore and the other Create*Store methods; each returns a different store type
func (p *DatabaseProvider) CreateRolloutStore(config map[string]interface{}) (business.RolloutStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseRolloutStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database rollout store: %w", err)
	}
	return store, nil
}

// CreateUpgradeStore creates the PostgreSQL-backed UpgradeStore shared by every
// controller node (Issue #5977). Implements interfaces.UpgradeStoreCreator.
//
//duplication:justified pkg/storage/providers/database/plugin.go -- same sharedPool-then-construct shape as CreateScriptRunStore and the other Create*Store methods; each returns a different store type
func (p *DatabaseProvider) CreateUpgradeStore(config map[string]interface{}) (business.UpgradeStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseUpgradeStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database upgrade store: %w", err)
	}
	return store, nil
}

// CreateBatchJobStore creates the PostgreSQL-backed BatchJobStore shared by
// every controller node (Epic #6568). Implements interfaces.BatchJobStoreCreator.
func (p *DatabaseProvider) CreateBatchJobStore(config map[string]interface{}) (business.BatchJobStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseBatchJobStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database batch job store: %w", err)
	}
	return store, nil
}

// CreateLogStore creates the PostgreSQL-backed LogStore shared by every controller
// node (Epic #7443), with the limits that config carries under
// timeseries.LogLimitsConfigKey. Implements interfaces.LogStoreCreator.
//
//duplication:justified pkg/storage/providers/database/plugin.go -- same sharedPool-then-construct shape as CreateScriptRunStore and the other Create*Store methods; each returns a different store type
func (p *DatabaseProvider) CreateLogStore(config map[string]interface{}) (timeseries.LogStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseLogStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database log store: %w", err)
	}
	return store, nil
}

// CreateExecutionQueueStore creates the PostgreSQL-backed ExecutionQueueStore
// shared by every controller node (Issue #4528). Implements
// interfaces.ExecutionQueueStoreCreator.
func (p *DatabaseProvider) CreateExecutionQueueStore(config map[string]interface{}) (business.ExecutionQueueStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseExecutionQueueStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database execution queue store: %w", err)
	}
	return store, nil
}

// CreateNodeRegistryStore creates a PostgreSQL-backed NodeRegistryStore — the
// shared controller-node registry (Issue #3763, ADR-031 Decision 5's
// post-Raft membership mechanism). Implements interfaces.NodeRegistryStoreCreator.
func (p *DatabaseProvider) CreateNodeRegistryStore(config map[string]interface{}) (business.NodeRegistryStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseNodeRegistryStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database node registry store: %w", err)
	}
	return store, nil
}

// CreateCertRevocationStore creates a PostgreSQL-backed CertRevocationStore
// (ADR-031 Decision 1, Issue #3852: pkg/cert's revocation list must be
// cluster-visible). Implements interfaces.CertRevocationStoreCreator.
func (p *DatabaseProvider) CreateCertRevocationStore(config map[string]interface{}) (certinterfaces.RevocationStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseCertRevocationStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database cert revocation store: %w", err)
	}
	return store, nil
}

// CreateSigningCursorStore creates a PostgreSQL-backed SigningCursorStore
// (ADR-031 Decision 1, Issue #3852: the config-signing rotation cursor must
// be cluster-visible). Implements interfaces.SigningCursorStoreCreator.
func (p *DatabaseProvider) CreateSigningCursorStore(config map[string]interface{}) (certinterfaces.SigningCursorStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseSigningCursorStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database signing cursor store: %w", err)
	}
	return store, nil
}

// CreateSigningTrustAckStore creates a PostgreSQL-backed SigningTrustAckStore
// so per-steward signing-certificate acknowledgements are cluster-visible
// (Issue #4691). Implements interfaces.SigningTrustAckStoreCreator.
func (p *DatabaseProvider) CreateSigningTrustAckStore(config map[string]interface{}) (certinterfaces.SigningTrustAckStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseSigningTrustAckStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database signing trust ack store: %w", err)
	}
	return store, nil
}

// CreateModuleApprovalStore creates a PostgreSQL-backed ModuleApprovalStore
// (ADR-031 Decision 1, Issue #3886: module bundle approval status must be
// cluster-visible and CAS-protected). Implements interfaces.ModuleApprovalStoreCreator.
func (p *DatabaseProvider) CreateModuleApprovalStore(config map[string]interface{}) (business.ModuleApprovalStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseModuleApprovalStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database module approval store: %w", err)
	}
	return store, nil
}

// CreateRateCounterStore creates a PostgreSQL-backed RateCounterStore (Issue
// #3896, ADR-031 Decision 1: abuse-budget counters must be cluster-visible).
// Implements interfaces.RateCounterStoreCreator.
func (p *DatabaseProvider) CreateRateCounterStore(config map[string]interface{}) (business.RateCounterStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseRateCounterStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database rate counter store: %w", err)
	}
	return store, nil
}

// CreatePendingRefreshStore creates a PostgreSQL-backed PendingRefreshStore (Issue #2329).
func (p *DatabaseProvider) CreatePendingRefreshStore(config map[string]interface{}) (business.PendingRefreshStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabasePendingRefreshStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database pending refresh store: %w", err)
	}
	return store, nil
}

// CreateIPTrustStore creates a PostgreSQL-backed IPTrustStore.
func (p *DatabaseProvider) CreateIPTrustStore(config map[string]interface{}) (business.IPTrustStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseIPTrustStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database ip trust store: %w", err)
	}
	return store, nil
}

// CreateAlertStore creates a PostgreSQL-backed AlertStore.
func (p *DatabaseProvider) CreateAlertStore(config map[string]interface{}) (business.AlertStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseAlertStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database alert store: %w", err)
	}
	return store, nil
}

// CreateApprovalStore creates a PostgreSQL-backed ApprovalStore shared by every
// controller node (Issue #4607).
func (p *DatabaseProvider) CreateApprovalStore(config map[string]interface{}) (business.ApprovalStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseApprovalStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database approval store: %w", err)
	}
	return store, nil
}

// CreateWorkflowExecutionStore creates a PostgreSQL-backed WorkflowExecutionStore
// shared by every controller node (Issue #4675).
func (p *DatabaseProvider) CreateWorkflowExecutionStore(config map[string]interface{}) (business.WorkflowExecutionStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseWorkflowExecutionStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database workflow execution store: %w", err)
	}
	return store, nil
}

// CreateReportTemplateStore creates a PostgreSQL-backed ReportTemplateStore shared by
// every controller node (Issue #5527).
func (p *DatabaseProvider) CreateReportTemplateStore(config map[string]interface{}) (business.ReportTemplateStore, error) {
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}
	store, err := NewDatabaseReportTemplateStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database report template store: %w", err)
	}
	return store, nil
}

func (p *DatabaseProvider) CreateRegistrationTokenStore(config map[string]interface{}) (business.RegistrationTokenStore, error) {
	// Get the provider's shared connection pool
	db, err := p.sharedPool(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}

	// Create the database registration token store
	store, err := NewDatabaseRegistrationTokenStore(db, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database registration token store: %w", err)
	}

	return store, nil
}

// getDSN extracts and validates the database connection string from configuration
func (p *DatabaseProvider) getDSN(config map[string]interface{}) (string, error) {
	// First, try to get a complete DSN
	if dsn, ok := config["dsn"].(string); ok && dsn != "" {
		return dsn, nil
	}

	// Otherwise, build DSN from individual components
	host := getStringFromConfig(config, "host", "localhost")
	port := getIntFromConfig(config, "port", 5432)
	database := getStringFromConfig(config, "database", "cfgms")
	username := getStringFromConfig(config, "username", "cfgms")
	password := getStringFromConfig(config, "password", "")
	sslmode := getStringFromConfig(config, "sslmode", "verify-full")
	sslrootcert := getStringFromConfig(config, "sslrootcert", "")

	if password == "" {
		return "", fmt.Errorf("database password is required")
	}

	warnIfWeakSSLMode(sslmode)

	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s password=%s sslmode=%s",
		host, port, database, username, password, sslmode)
	if sslrootcert != "" {
		dsn += " sslrootcert=" + sslrootcert
	}

	return dsn, nil
}

// warnIfWeakSSLMode logs one warning naming an explicitly configured sslmode
// that does not authenticate the server. It never logs the DSN or password.
func warnIfWeakSSLMode(sslmode string) {
	if weak := weakSSLModeLabel(sslmode); weak != "" {
		logging.NewLogger("warn").Warn("Database connection uses a weak sslmode that does not verify the server certificate and host name; use verify-full in production",
			"sslmode", weak)
	}
}

// weakSSLModeLabel maps a weak sslmode to a string literal ("" when the mode
// is not weak). Logging the literal rather than the config-derived value keeps
// credential-bearing config data out of the log call entirely.
func weakSSLModeLabel(sslmode string) string {
	switch sslmode {
	case "disable":
		return "disable"
	case "allow":
		return "allow"
	case "prefer":
		return "prefer"
	case "require":
		return "require"
	}
	return ""
}

// sharedPool returns the *sql.DB for the connection string config resolves to,
// opening and sizing it on the first call for that DSN (ADR-031 Decision 6).
// The DSN is resolved before the cache is consulted: a config that resolves to
// a DSN no pool has been opened for gets its own pool rather than the pool of
// some earlier, unrelated caller. Pool-sizing keys (max_open_connections,
// max_idle_connections, connection_max_lifetime_minutes) are honoured only on
// the call that opens a given DSN's pool; later calls for the same DSN reuse it.
func (p *DatabaseProvider) sharedPool(config map[string]interface{}) (*sql.DB, error) {
	dsn, err := p.getDSN(config)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}

	p.poolMu.Lock()
	defer p.poolMu.Unlock()

	if existing, ok := p.pools[dsn]; ok {
		return existing, nil
	}

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database connection: %w", err)
	}

	maxOpenConns := getIntFromConfig(config, "max_open_connections", 25)
	maxIdleConns := getIntFromConfig(config, "max_idle_connections", 5)
	connMaxLifetime := time.Duration(getIntFromConfig(config, "connection_max_lifetime_minutes", 30)) * time.Minute

	db.SetMaxOpenConns(maxOpenConns)
	db.SetMaxIdleConns(maxIdleConns)
	db.SetConnMaxLifetime(connMaxLifetime)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	// Refuse a database whose recorded schema version this node does not tolerate.
	// A refused pool is closed and not cached, so a retry re-runs the gate.
	rng := p.schemaRange
	if rng == (schemaRange{}) {
		rng = currentSchemaRange()
	}
	if err := checkSchemaVersion(context.Background(), db, rng); err != nil {
		_ = db.Close()
		return nil, err
	}

	// Apply contract steps no live node still needs the old shape for. A step that is
	// merely blocked by an older live node is the normal state of a rolling deploy: log
	// it and start. Any other failure (a statement error, a lock timeout) refuses the
	// pool, which is closed and not cached so a retry re-runs the steps.
	if err := ApplyContractSteps(context.Background(), db, rng, contractSteps); err != nil {
		if !errors.Is(err, ErrContractStepBlocked) {
			_ = db.Close()
			return nil, err
		}
		logging.ForComponent("storage_database").Warn(
			"database contract step not applied yet; it applies on a later node start once older nodes are gone, or sooner when its store tries it again",
			"error", logging.SanitizeLogValue(err.Error()))
	}

	if p.pools == nil {
		p.pools = make(map[string]*sql.DB, 1)
	}
	p.pools[dsn] = db
	return db, nil
}

// Close releases every connection pool the provider opened. Safe to call when
// no pool was ever opened, and safe to call more than once. Stores created by
// this provider do not close their pool from their own Close methods — the
// provider that opened it is the only owner that closes it.
func (p *DatabaseProvider) Close() error {
	p.poolMu.Lock()
	defer p.poolMu.Unlock()

	var errs []error
	for dsn, db := range p.pools {
		if err := db.Close(); err != nil {
			// The DSN carries credentials, so it is never included in the error.
			errs = append(errs, err)
		}
		delete(p.pools, dsn)
	}
	p.pools = nil
	return errors.Join(errs...)
}

// Helper functions for configuration extraction
func getStringFromConfig(config map[string]interface{}, key, defaultValue string) string {
	if val, ok := config[key].(string); ok {
		return val
	}
	return defaultValue
}

func getIntFromConfig(config map[string]interface{}, key string, defaultValue int) int {
	if val, ok := config[key].(int); ok {
		return val
	}
	if val, ok := config[key].(float64); ok {
		return int(val)
	}
	return defaultValue
}

func getBoolFromConfig(config map[string]interface{}, key string, defaultValue bool) bool {
	if val, ok := config[key].(bool); ok {
		return val
	}
	return defaultValue
}

// Auto-register this provider (Salt-style)
func init() {
	interfaces.RegisterStorageProvider(&DatabaseProvider{})
}
