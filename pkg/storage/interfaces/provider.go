// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package interfaces defines the global storage provider system for CFGMS.
// Store contracts are organised under sub-packages (business, config, blob,
// secrets, timeseries); this package now owns only the provider registry and
// composite StorageManager wiring.
package interfaces

import (
	"errors"
	"fmt"
	"io"
	"sync"

	certinterfaces "github.com/cfgis/cfgms/pkg/cert/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

var (
	registryLoggerMu sync.RWMutex
	registryLogger   logging.Logger = logging.NewNoopLogger()
)

// SetStorageLogger sets the logger used by the storage provider registry for registration messages.
// Safe to call concurrently with RegisterStorageProvider.
func SetStorageLogger(l logging.Logger) {
	registryLoggerMu.Lock()
	defer registryLoggerMu.Unlock()
	registryLogger = l
}

func getRegistryLogger() logging.Logger {
	registryLoggerMu.RLock()
	defer registryLoggerMu.RUnlock()
	return registryLogger
}

// BusinessStoreBundle groups all business-data stores that a single-connection
// provider can return from one shared database handle. Used by BusinessStoreOpener.
type BusinessStoreBundle struct {
	RBAC                business.RBACStore
	Tenant              business.TenantStore
	RegistrationToken   business.RegistrationTokenStore
	Session             business.SessionStore
	Command             business.CommandStore
	Trigger             business.TriggerStore
	Push                business.PushStore
	PendingRegistration business.PendingRegistrationStore
	IPTrust             business.IPTrustStore
	PendingRefresh      business.PendingRefreshStore    // Issue #2098: registration-refresh approval queue
	RefreshPolicy       business.RefreshPolicyStore     // Issue #2098: per-tenant refresh policy
	AssurancePolicy     business.AssurancePolicyStore   // Issue #2845: per-tenant assurance-policy overrides
	BlastRadiusPolicy   business.BlastRadiusPolicyStore // Issue #3698: per-tenant operator-payload blast-radius overrides
	TenantCrossing      business.TenantCrossingStore    // ADR-025 Decision 2: tenant-crossing grants and break-glass
	Case                business.CaseStore              // ADR-022 §8: cockpit investigation cases
	Lease               business.LeaseStore             // ADR-031 Decision 5: fenced singleton-claim leases
	Approval            business.ApprovalStore          // Issue #4607: durable workflow approvals
	ReportTemplate      business.ReportTemplateStore    // Issue #5527: durable custom report templates
	WorkflowExecution   business.WorkflowExecutionStore // Issue #4675: durable workflow execution history

	// SessionToken is the durable session-token store on the bundle's shared
	// database (Issue #6672). It is a view over the same handle as the other
	// stores and is closed with them by the StorageManager; callers must not close
	// it separately. Nil when the provider does not supply one.
	SessionToken session.Store

	// Upgrade and BatchJob are the durable steward-upgrade and rolling batch job
	// stores on the bundle's shared database (Issues #5977, #6568), with their
	// schema created on that handle. Owned and closed by the StorageManager. Nil
	// when the provider does not supply them; the manager then falls back to the
	// provider's per-store creators.
	Upgrade  business.UpgradeStore
	BatchJob business.BatchJobStore
}

// BusinessStoreOpener is an optional StorageProvider extension. A provider that
// implements it can open all seven business stores from one shared database
// connection, preventing WAL read-lock slot exhaustion on Windows when each
// store would otherwise open its own connection to the same file.
type BusinessStoreOpener interface {
	OpenBusinessStores(path string) (*BusinessStoreBundle, error)
}

// RefreshStoreCreator is an optional StorageProvider extension for backends that
// support the per-tenant refresh policy and pending-refresh approval queue (Issue #2329).
// Backends that do not implement this interface leave those stores nil in the manager.
type RefreshStoreCreator interface {
	CreateRefreshPolicyStore(config map[string]interface{}) (business.RefreshPolicyStore, error)
	CreatePendingRefreshStore(config map[string]interface{}) (business.PendingRefreshStore, error)
}

// AssuranceStoreCreator is an optional StorageProvider extension for backends that
// support per-tenant assurance-policy overrides (Issue #2845, ADR-021).
// Backends that do not implement this interface leave the store nil in the manager.
type AssuranceStoreCreator interface {
	CreateAssurancePolicyStore(config map[string]interface{}) (business.AssurancePolicyStore, error)
}

// BlastRadiusStoreCreator is an optional StorageProvider extension for backends that
// support per-tenant blast-radius overrides for operator payload dispatch (Issue #3698).
// Backends that do not implement this interface leave the store nil in the manager,
// and resolveMaxTargetsForTenant falls back to the flat default for every tenant.
type BlastRadiusStoreCreator interface {
	CreateBlastRadiusPolicyStore(config map[string]interface{}) (business.BlastRadiusPolicyStore, error)
}

// TenantCrossingStoreCreator is an optional StorageProvider extension for backends that
// support ADR-025 Decision 2's tenant-crossing grant and break-glass records.
// Backends that do not implement this interface leave the store nil in the manager.
type TenantCrossingStoreCreator interface {
	CreateTenantCrossingStore(config map[string]interface{}) (business.TenantCrossingStore, error)
}

// CaseStoreCreator is an optional StorageProvider extension for backends that
// support cockpit investigation case storage (ADR-022 §8, Issue #3602).
// Backends that do not implement this interface leave the store nil in the manager.
type CaseStoreCreator interface {
	CreateCaseStore(config map[string]interface{}) (business.CaseStore, error)
}

// NonceStoreCreator is an optional StorageProvider extension for backends that
// support durable registration-refresh nonce storage (Issue #3755, ADR-031
// amendment to ADR-011). Backends that do not implement this interface leave
// the store nil in the manager.
type NonceStoreCreator interface {
	CreateNonceStore(config map[string]interface{}) (business.NonceStore, error)
}

// LeaseStoreCreator is an optional StorageProvider extension for backends that
// support the fenced singleton-claim lease primitive (ADR-031 Decision 5, Issue
// #3756) that backs pkg/ha's HasLeadership()/GetTerm() (Issue #3760).
// Backends that do not implement this interface leave the store nil in the
// manager, and ha.Manager refuses to start a cluster deployment against them.
// A backend whose lease rows are shared by every controller node — the only kind
// that can carry cluster leadership — additionally implements
// business.NodeSharedLeaseStore and declares SharedAcrossNodes() true.
type LeaseStoreCreator interface {
	CreateLeaseStore(config map[string]interface{}) (business.LeaseStore, error)
}

// RoutingStoreCreator is an optional StorageProvider extension for backends
// that support the shared steward-routing table (ADR-031 Decision 3, Issue
// #3764): which controller node currently holds a steward's control-plane
// connection, visible to every node in the cluster. Backends that do not
// implement this interface leave the store nil in the manager; the internal
// delivery service then has no fast-path node lookup available and falls back
// entirely to the durable outbox (Issue #3757).
type RoutingStoreCreator interface {
	CreateRoutingStore(config map[string]interface{}) (business.RoutingStore, error)
}

// ScriptRunStoreCreator is an optional StorageProvider extension for backends
// that can hold script runs, jobs and execution grants shared across
// controller nodes (Issue #4528). Cluster mode uses it so a run accepted by one
// node is visible to, and completable by, every node.
type ScriptRunStoreCreator interface {
	CreateScriptRunStore(config map[string]interface{}) (business.ScriptRunStore, error)
}

// RolloutStoreCreator is an optional StorageProvider extension for backends that
// can hold ring-advance rollout records shared across controller nodes (Issue
// #5976). Cluster mode uses it so a rollout started on one node is readable and
// haltable from every node and survives a controller restart. Backends that do
// not implement it leave the store nil and POST /api/v1/rollout answers 503
// ROLLOUT_STORE_UNAVAILABLE.
//
//duplication:justified pkg/storage/interfaces/provider.go -- same optional-creator interface shape as ScriptRunStoreCreator and its siblings; each store keeps its own creator so providers opt in independently
type RolloutStoreCreator interface {
	CreateRolloutStore(config map[string]interface{}) (business.RolloutStore, error)
}

// UpgradeStoreCreator is an optional StorageProvider extension for backends that
// can hold steward upgrade records durably (Issue #5977). The shared database
// provider implements it so every controller node reads the same records and an
// upgrade dispatched on one node can be rolled back from another; the SQLite
// provider implements it for a single node. Backends that do not implement it
// leave the store nil and the steward upgrade endpoints answer 503
// UPGRADE_STORE_UNAVAILABLE — there is no in-memory fallback.
//
//duplication:justified pkg/storage/interfaces/provider.go -- same optional-creator interface shape as ScriptRunStoreCreator and its siblings; each store keeps its own creator so providers opt in independently
type UpgradeStoreCreator interface {
	CreateUpgradeStore(config map[string]interface{}) (business.UpgradeStore, error)
}

// BatchJobStoreCreator is an optional StorageProvider extension for backends that
// can hold rolling batch jobs durably (Issue #6568): the job, its targets and its
// steps. The shared database provider implements it so every controller node
// reads the same jobs; the SQLite provider implements it for a single node.
// Backends that do not implement it leave the store nil and the batch job
// endpoints answer 503 SERVICE_UNAVAILABLE — there is no in-memory fallback.
//
//duplication:justified pkg/storage/interfaces/provider.go -- same optional-creator interface shape as ScriptRunStoreCreator and its siblings; each store keeps its own creator so providers opt in independently
type BatchJobStoreCreator interface {
	CreateBatchJobStore(config map[string]interface{}) (business.BatchJobStore, error)
}

// LogStoreCreator is an optional StorageProvider extension for backends that can hold
// the logs stewards send (ADR-003, Epic #7443). The shared database provider
// implements it so every controller node reads the same logs; the SQLite provider
// implements it for a single node, in a database file of its own. The config may carry
// a timeseries.LogLimits under timeseries.LogLimitsConfigKey.
//
//duplication:justified pkg/storage/interfaces/provider.go -- same optional-creator interface shape as ScriptRunStoreCreator and its siblings; each store keeps its own creator so providers opt in independently
type LogStoreCreator interface {
	CreateLogStore(config map[string]interface{}) (timeseries.LogStore, error)
}

// StewardTagStoreCreator is an optional StorageProvider extension for backends that
// can hold the operator-assigned tags of stewards shared across controller nodes
// (Issue #7477).
//
//duplication:justified pkg/storage/interfaces/provider.go -- same optional-creator interface shape as ScriptRunStoreCreator and its siblings; each store keeps its own creator so providers opt in independently
type StewardTagStoreCreator interface {
	CreateStewardTagStore(config map[string]interface{}) (business.StewardTagStore, error)
}

// ExecutionQueueStoreCreator is an optional StorageProvider extension for
// backends that can hold the execution queue shared across controller nodes
// (Issue #4528), so the node holding a steward's session dispatches its work
// whichever node queued it.
type ExecutionQueueStoreCreator interface {
	CreateExecutionQueueStore(config map[string]interface{}) (business.ExecutionQueueStore, error)
}

// NodeRegistryStoreCreator is an optional StorageProvider extension for
// backends that support the shared controller-node registry (Issue #3763,
// ADR-031 Decision 5's post-Raft membership mechanism): each ClusterMode
// node's advertised identity, visible to every node in the cluster.
// Backends that do not implement this interface leave the store nil in the
// manager; ha.Manager's GetClusterNodes()/GetLeader() then fall back to
// reporting only the local node.
type NodeRegistryStoreCreator interface {
	CreateNodeRegistryStore(config map[string]interface{}) (business.NodeRegistryStore, error)
}

// CertRevocationStoreCreator is an optional StorageProvider extension for
// backends that support cluster-visible certificate revocation storage
// (ADR-031 Decision 1, Issue #3852). Backends that do not implement this
// interface leave the store nil; pkg/cert falls back to its node-local
// file-backed implementation.
type CertRevocationStoreCreator interface {
	CreateCertRevocationStore(config map[string]interface{}) (certinterfaces.RevocationStore, error)
}

// SigningCursorStoreCreator is an optional StorageProvider extension for
// backends that support cluster-visible config-signing rotation cursor
// storage (ADR-031 Decision 1, Issue #3852). Backends that do not implement
// this interface leave the store nil; pkg/cert falls back to its node-local
// file-backed implementation.
type SigningCursorStoreCreator interface {
	CreateSigningCursorStore(config map[string]interface{}) (certinterfaces.SigningCursorStore, error)
}

// SigningTrustAckStoreCreator is an optional StorageProvider extension for
// backends that support cluster-visible per-steward signing-certificate
// acknowledgement storage (Issue #4691). Backends that do not implement this
// interface leave the store nil; pkg/cert's node-local file-backed
// implementation is the single-node default.
type SigningTrustAckStoreCreator interface {
	CreateSigningTrustAckStore(config map[string]interface{}) (certinterfaces.SigningTrustAckStore, error)
}

// ModuleApprovalStoreCreator is an optional StorageProvider extension for
// backends that support cluster-visible, CAS-protected module bundle approval
// storage (ADR-031 Decision 1, Issue #3886). Backends that do not implement this
// interface leave the store nil; ModuleCache falls back to its node-local
// file-backed implementation.
type ModuleApprovalStoreCreator interface {
	CreateModuleApprovalStore(config map[string]interface{}) (business.ModuleApprovalStore, error)
}

// RateCounterStoreCreator is an optional StorageProvider extension for
// backends that support cluster-visible, fixed-window abuse-budget counter
// storage (ADR-031 Decision 1, Issue #3896: the durable follow-up to Issue
// #3761's clusterBudgetDivisor approximation). Backends that do not implement
// this interface leave the store nil; the per-source rate limiters and the
// operator-payload sign-ceremony throttle fall back to their node-local
// in-memory counters.
type RateCounterStoreCreator interface {
	CreateRateCounterStore(config map[string]interface{}) (business.RateCounterStore, error)
}

// StorageProvider defines the interface that all storage backends must implement.
// Providers now return sub-package types from pkg/storage/interfaces/{business,config}.
type StorageProvider interface {
	// Identification
	Name() string
	Description() string
	Available() (bool, error) // Check dependencies, connectivity, etc.

	// Storage interface creation - providers return sub-package types.
	CreateConfigStore(config map[string]interface{}) (cfgconfig.ConfigStore, error)
	CreateAuditStore(config map[string]interface{}) (business.AuditStore, error)
	CreateRBACStore(config map[string]interface{}) (business.RBACStore, error)
	CreateTenantStore(config map[string]interface{}) (business.TenantStore, error)
	CreateRegistrationTokenStore(config map[string]interface{}) (business.RegistrationTokenStore, error)
	CreateSessionStore(config map[string]interface{}) (business.SessionStore, error)
	CreateStewardStore(config map[string]interface{}) (business.StewardStore, error)
	CreateCommandStore(config map[string]interface{}) (business.CommandStore, error)
	CreateTriggerStore(config map[string]interface{}) (business.TriggerStore, error)
	CreatePushStore(config map[string]interface{}) (business.PushStore, error)
	CreatePendingRegistrationStore(config map[string]interface{}) (business.PendingRegistrationStore, error)
	CreateIPTrustStore(config map[string]interface{}) (business.IPTrustStore, error)
	CreateAlertStore(config map[string]interface{}) (business.AlertStore, error)
	CreateApprovalStore(config map[string]interface{}) (business.ApprovalStore, error)
	CreateReportTemplateStore(config map[string]interface{}) (business.ReportTemplateStore, error)
	CreateWorkflowExecutionStore(config map[string]interface{}) (business.WorkflowExecutionStore, error)

	// Provider capabilities and metadata
	GetCapabilities() ProviderCapabilities
	GetVersion() string

	// ClusterCapable returns true if this provider can serve as shared state
	// across multiple CFGMS controller nodes in cluster mode.
	ClusterCapable() bool
}

// Global provider registry (Salt-style auto-registration)
var (
	globalRegistry = &providerRegistry{
		providers: make(map[string]StorageProvider),
	}
)

type providerRegistry struct {
	providers map[string]StorageProvider
	mutex     sync.RWMutex
}

// RegisterStorageProvider registers a storage provider (called from provider init() functions).
// This function includes validation to ensure providers implement all required interfaces.
func RegisterStorageProvider(provider StorageProvider) {
	if err := ValidateProvider(provider); err != nil {
		// Log the error but don't panic - allows system to start with other providers
		getRegistryLogger().Warn(fmt.Sprintf("Failed to register storage provider '%s': %v", provider.Name(), err))
		return
	}

	globalRegistry.mutex.Lock()
	defer globalRegistry.mutex.Unlock()

	if existing, exists := globalRegistry.providers[provider.Name()]; exists {
		getRegistryLogger().Warn(fmt.Sprintf("Overwriting existing storage provider '%s' (version %s) with version %s",
			provider.Name(), existing.GetVersion(), provider.GetVersion()))
	}

	globalRegistry.providers[provider.Name()] = provider
	getRegistryLogger().Info(fmt.Sprintf("Registered storage provider: %s v%s", provider.Name(), provider.GetVersion()),
		"description", provider.Description())
}

// ValidateProviderMetadata applies the registration rules to a provider's
// declared metadata. It is separated from ValidateProvider so the rules can be
// evaluated (and exercised) against provider metadata as plain data, without an
// implementation of the StorageProvider interface.
func ValidateProviderMetadata(name, description, version string, capabilities ProviderCapabilities) error {
	if name == "" {
		return fmt.Errorf("provider name cannot be empty")
	}

	if description == "" {
		return fmt.Errorf("provider description cannot be empty")
	}

	if version == "" {
		return fmt.Errorf("provider version cannot be empty")
	}

	if capabilities.MaxBatchSize < 0 {
		return fmt.Errorf("provider MaxBatchSize cannot be negative")
	}

	if capabilities.MaxConfigSize < 0 {
		return fmt.Errorf("provider MaxConfigSize cannot be negative")
	}

	if capabilities.MaxAuditRetentionDays < 0 {
		return fmt.Errorf("provider MaxAuditRetentionDays cannot be negative")
	}

	return nil
}

// ValidateProvider ensures a provider implements all required interfaces correctly.
func ValidateProvider(provider StorageProvider) error {
	if provider == nil {
		return fmt.Errorf("provider is nil")
	}

	if err := ValidateProviderMetadata(
		provider.Name(),
		provider.Description(),
		provider.GetVersion(),
		provider.GetCapabilities(),
	); err != nil {
		return err
	}

	if available, err := provider.Available(); !available && err != nil {
		getRegistryLogger().Info(fmt.Sprintf("Note: Provider '%s' reports as unavailable: %v", provider.Name(), err))
	}

	return nil
}

// validateStoreCreation creates a store purely to prove that create(testConfig)
// succeeds, then closes it immediately — the store is never returned to a
// caller. Left open, each of these holds its own backing handle (e.g. a
// sqlite *sql.DB); on Windows an unclosed handle keeps the underlying file
// locked, which fails a later cleanup (e.g. t.TempDir()) with "the process
// cannot access the file because it is being used by another process" even
// though nothing was ever using the store (Issue #2944, PR #3254 CI failure).
func validateStoreCreation[T io.Closer](name string, testConfig map[string]interface{}, create func(map[string]interface{}) (T, error)) error {
	store, err := create(testConfig)
	if err != nil {
		if errors.Is(err, business.ErrNotSupported) {
			return nil
		}
		return fmt.Errorf("failed to create %s: %w", name, err)
	}
	if err := store.Close(); err != nil {
		getRegistryLogger().Warn(fmt.Sprintf("failed to close validation %s: %v", name, err))
	}
	return nil
}

// RegisterStorageProviderWithValidation registers a provider with full validation.
// This is an enhanced version that tests interface creation with a test config.
func RegisterStorageProviderWithValidation(provider StorageProvider, testConfig map[string]interface{}) error {
	if err := ValidateProvider(provider); err != nil {
		return fmt.Errorf("provider validation failed: %w", err)
	}

	if available, _ := provider.Available(); available {
		if _, err := provider.CreateConfigStore(testConfig); err != nil && !errors.Is(err, business.ErrNotSupported) {
			return fmt.Errorf("failed to create ConfigStore: %w", err)
		}

		if err := validateStoreCreation("AuditStore", testConfig, provider.CreateAuditStore); err != nil {
			return err
		}

		if err := validateStoreCreation("RBACStore", testConfig, provider.CreateRBACStore); err != nil {
			return err
		}

		if err := validateStoreCreation("TenantStore", testConfig, provider.CreateTenantStore); err != nil {
			return err
		}

		if err := validateStoreCreation("RegistrationTokenStore", testConfig, provider.CreateRegistrationTokenStore); err != nil {
			return err
		}

		if err := validateStoreCreation("StewardStore", testConfig, provider.CreateStewardStore); err != nil {
			return err
		}

		if err := validateStoreCreation("TriggerStore", testConfig, provider.CreateTriggerStore); err != nil {
			return err
		}
	}

	globalRegistry.mutex.Lock()
	defer globalRegistry.mutex.Unlock()

	globalRegistry.providers[provider.Name()] = provider
	getRegistryLogger().Info(fmt.Sprintf("Successfully registered and validated storage provider: %s v%s",
		provider.Name(), provider.GetVersion()))

	return nil
}

// GetRegisteredProviderNames returns a list of all registered provider names.
func GetRegisteredProviderNames() []string {
	globalRegistry.mutex.RLock()
	defer globalRegistry.mutex.RUnlock()

	names := make([]string, 0, len(globalRegistry.providers))
	for name := range globalRegistry.providers {
		names = append(names, name)
	}

	return names
}

// UnregisterStorageProvider removes a provider from the registry (primarily for testing).
func UnregisterStorageProvider(name string) bool {
	globalRegistry.mutex.Lock()
	defer globalRegistry.mutex.Unlock()

	if _, exists := globalRegistry.providers[name]; exists {
		delete(globalRegistry.providers, name)
		return true
	}

	return false
}

// GetStorageProvider retrieves a registered provider by name.
func GetStorageProvider(name string) (StorageProvider, error) {
	globalRegistry.mutex.RLock()
	defer globalRegistry.mutex.RUnlock()

	provider, exists := globalRegistry.providers[name]
	if !exists {
		return nil, fmt.Errorf("storage provider '%s' not found", name)
	}

	if available, err := provider.Available(); !available {
		return nil, fmt.Errorf("storage provider '%s' not available: %v", name, err)
	}

	return provider, nil
}

// GetAvailableProviders returns all providers that are currently available.
func GetAvailableProviders() map[string]StorageProvider {
	globalRegistry.mutex.RLock()
	defer globalRegistry.mutex.RUnlock()

	available := make(map[string]StorageProvider)
	for name, provider := range globalRegistry.providers {
		if ok, err := provider.Available(); ok && err == nil {
			available[name] = provider
		}
	}

	return available
}

// ListProviders returns information about all registered providers.
func ListProviders() []ProviderInfo {
	globalRegistry.mutex.RLock()
	defer globalRegistry.mutex.RUnlock()

	var providers []ProviderInfo
	for name, provider := range globalRegistry.providers {
		available, err := provider.Available()

		info := ProviderInfo{
			Name:        name,
			Description: provider.Description(),
			Available:   available,
		}

		if err != nil {
			info.UnavailableReason = err.Error()
		}

		providers = append(providers, info)
	}

	return providers
}

// ProviderInfo provides information about a storage provider.
type ProviderInfo struct {
	Name              string `json:"name"`
	Description       string `json:"description"`
	Available         bool   `json:"available"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

// ProviderCapabilities describes what features a storage provider supports.
type ProviderCapabilities struct {
	SupportsTransactions   bool `json:"supports_transactions"`     // ACID transaction support
	SupportsVersioning     bool `json:"supports_versioning"`       // Configuration versioning
	SupportsFullTextSearch bool `json:"supports_full_text_search"` // Full-text search in audit logs
	SupportsEncryption     bool `json:"supports_encryption"`       // At-rest encryption
	SupportsCompression    bool `json:"supports_compression"`      // Data compression
	SupportsReplication    bool `json:"supports_replication"`      // Data replication/HA
	SupportsSharding       bool `json:"supports_sharding"`         // Horizontal partitioning
	MaxBatchSize           int  `json:"max_batch_size"`            // Maximum batch operation size
	MaxConfigSize          int  `json:"max_config_size"`           // Maximum single config size
	MaxAuditRetentionDays  int  `json:"max_audit_retention_days"`  // Maximum audit retention period
}

// ProviderInfoV2 is an enhanced ProviderInfo that includes capabilities.
type ProviderInfoV2 struct {
	ProviderInfo
	Capabilities ProviderCapabilities `json:"capabilities"`
	Version      string               `json:"version"`
}

// CreateConfigStoreFromConfig creates a ConfigStore from configuration.
func CreateConfigStoreFromConfig(providerName string, config map[string]interface{}) (cfgconfig.ConfigStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}

	return provider.CreateConfigStore(config)
}

// CreateAuditStoreFromConfig creates an AuditStore from configuration.
func CreateAuditStoreFromConfig(providerName string, config map[string]interface{}) (business.AuditStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}

	return provider.CreateAuditStore(config)
}

// CreateRBACStoreFromConfig creates an RBACStore from configuration.
func CreateRBACStoreFromConfig(providerName string, config map[string]interface{}) (business.RBACStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}

	return provider.CreateRBACStore(config)
}

// CreateTenantStoreFromConfig creates a TenantStore from configuration.
func CreateTenantStoreFromConfig(providerName string, config map[string]interface{}) (business.TenantStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}

	return provider.CreateTenantStore(config)
}

// CreateRegistrationTokenStoreFromConfig creates a RegistrationTokenStore from configuration.
func CreateRegistrationTokenStoreFromConfig(providerName string, config map[string]interface{}) (business.RegistrationTokenStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}

	return provider.CreateRegistrationTokenStore(config)
}

// CreateSessionStoreFromConfig creates a SessionStore from configuration.
func CreateSessionStoreFromConfig(providerName string, config map[string]interface{}) (business.SessionStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}

	return provider.CreateSessionStore(config)
}

// CreateStewardStoreFromConfig creates a StewardStore from configuration.
func CreateStewardStoreFromConfig(providerName string, config map[string]interface{}) (business.StewardStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}

	return provider.CreateStewardStore(config)
}

// CreateCommandStoreFromConfig creates a CommandStore from configuration.
func CreateCommandStoreFromConfig(providerName string, config map[string]interface{}) (business.CommandStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}
	return provider.CreateCommandStore(config)
}

// CreateTriggerStoreFromConfig creates a TriggerStore from configuration.
func CreateTriggerStoreFromConfig(providerName string, config map[string]interface{}) (business.TriggerStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}
	return provider.CreateTriggerStore(config)
}

// CreateNonceStoreFromConfig creates a NonceStore from configuration (Issue #3755,
// ADR-031 amendment to ADR-011). Returns business.ErrNotSupported if the named
// provider does not implement the optional NonceStoreCreator extension.
func CreateNonceStoreFromConfig(providerName string, config map[string]interface{}) (business.NonceStore, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		return nil, fmt.Errorf("storage provider '%s' not available: %w", providerName, err)
	}
	nsc, ok := provider.(NonceStoreCreator)
	if !ok {
		return nil, business.ErrNotSupported
	}
	return nsc.CreateNonceStore(config)
}

// Deprecated: CreateAllStoresFromConfig creates all storage interfaces from a single configuration.
// Use CreateOSSStorageManager for new deployments. This function is retained for backward
// compatibility with the database provider in single-backend mode.
// appendIfCloser registers store's Close method in *openedStores for disarmed-
// defer cleanup (Issue #4058), if store is non-nil and implements Close() error.
// Some store interfaces (e.g. config.ConfigStore, business.PushStore) don't
// declare Close() at all even though several concrete implementations provide
// one — mirroring StorageManager.Close()'s own optional-closer type assertion —
// so this takes interface{} rather than a Close()-typed generic constraint. A
// genuinely nil interface value passed in stays nil across the interface{}
// conversion, so the nil check is safe.
func appendIfCloser(openedStores *[]func() error, store interface{}) {
	if store == nil {
		return
	}
	if closer, ok := store.(interface{ Close() error }); ok {
		*openedStores = append(*openedStores, closer.Close)
	}
}

// storageWiring accumulates the Close funcs of the stores a constructor has
// opened so far, plus the first creation error. After the first error every
// later wire* call is a no-op, so a constructor's creation order, error text
// and cleanup order are those of the straight-line sequence it replaces.
type storageWiring struct {
	opened []func() error
	err    error
}

// releaseOpened closes everything opened so far, newest first, for a
// constructor that is returning an error (the disarmed-defer body, Issue
// #4058). caller names the constructor in the log line.
func (w *storageWiring) releaseOpened(caller string) {
	for i := len(w.opened) - 1; i >= 0; i-- {
		if closeErr := w.opened[i](); closeErr != nil {
			registryLoggerMu.RLock()
			l := registryLogger
			registryLoggerMu.RUnlock()
			l.Warn("Failed to release storage after "+caller+" failed",
				"error", logging.SanitizeLogValue(closeErr.Error()))
		}
	}
}

// wireStore creates one store, registers its Close immediately and assigns it
// to *dst. A creation error is recorded in w.err with prefix (unless tolerant
// and the error is business.ErrNotSupported, which leaves the store as the
// provider returned it, normally nil).
func wireStore[T any](w *storageWiring, dst *T, prefix string, tolerant bool, cfg map[string]interface{}, create func(map[string]interface{}) (T, error)) {
	if w.err != nil {
		return
	}
	store, err := create(cfg)
	if err != nil && (!tolerant || !errors.Is(err, business.ErrNotSupported)) {
		w.err = fmt.Errorf("%s: %w", prefix, err)
		return
	}
	*dst = store
	appendIfCloser(&w.opened, store)
}

// wireOptionalStore is wireStore for a store only some providers supply: it
// does nothing unless provider implements the creator interface C, and always
// tolerates business.ErrNotSupported.
func wireOptionalStore[C any, T any](w *storageWiring, provider StorageProvider, dst *T, prefix string, cfg map[string]interface{}, call func(C, map[string]interface{}) (T, error)) {
	creator, ok := provider.(C)
	if !ok {
		return
	}
	wireStore(w, dst, prefix, true, cfg, func(c map[string]interface{}) (T, error) { return call(creator, c) })
}

// nonceStoreOrNil adapts NonceStoreCreator for CreateAllStoresFromConfig, which
// drops a nonce store whose creator reports business.ErrNotSupported.
func nonceStoreOrNil(c NonceStoreCreator, cfg map[string]interface{}) (business.NonceStore, error) {
	store, err := c.CreateNonceStore(cfg)
	if errors.Is(err, business.ErrNotSupported) {
		return nil, nil
	}
	return store, err
}

// wireAccessStores wires the RBAC, tenant and registration token stores, which
// the all-stores, cluster and OSS constructors create in this order. prefix and
// suffix frame each store's error text; tolerant says whether
// business.ErrNotSupported leaves a store nil instead of failing.
func wireAccessStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}, prefix, suffix string, tolerant bool) {
	wireStore(w, &sm.rbacStore, prefix+"RBAC store"+suffix, tolerant, cfg, p.CreateRBACStore)
	wireStore(w, &sm.tenantStore, prefix+"tenant store"+suffix, tolerant, cfg, p.CreateTenantStore)
	wireStore(w, &sm.registrationTokenStore, prefix+"registration token store"+suffix, tolerant, cfg, p.CreateRegistrationTokenStore)
}

func wireAllCoreStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireStore(w, &sm.configStore, "failed to create config store", true, cfg, p.CreateConfigStore)
	wireStore(w, &sm.auditStore, "failed to create audit store", true, cfg, p.CreateAuditStore)
	wireAccessStores(w, sm, p, cfg, "failed to create ", "", true)
	wireStore(w, &sm.sessionStore, "failed to create session store", true, cfg, p.CreateSessionStore)
	wireStore(w, &sm.stewardStore, "failed to create steward store", true, cfg, p.CreateStewardStore)
	wireStore(w, &sm.commandStore, "failed to create command store", true, cfg, p.CreateCommandStore)
	wireStore(w, &sm.triggerStore, "failed to create trigger store", true, cfg, p.CreateTriggerStore)
}

func wireAllBusinessStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireStore(w, &sm.pushStore, "failed to create push store", true, cfg, p.CreatePushStore)
	wireStore(w, &sm.ipTrustStore, "failed to create IP trust store", true, cfg, p.CreateIPTrustStore)
	wireStore(w, &sm.alertStore, "failed to create alert store", true, cfg, p.CreateAlertStore)
	wireStore(w, &sm.approvalStore, "failed to create approval store", true, cfg, p.CreateApprovalStore)
	wireStore(w, &sm.reportTemplateStore, "failed to create report template store", true, cfg, p.CreateReportTemplateStore)
	wireStore(w, &sm.workflowExecutionStore, "failed to create workflow execution store", true, cfg, p.CreateWorkflowExecutionStore)
}

// wireAllOptionalStores wires the stores that only some providers supply.
//
// Nonce store (Issue #3755, ADR-031 amendment to ADR-011): single-provider mode
// is a live deployment shape — features/controller/server routes
// storage.provider == "database" here — so skipping this leaves nonceStore nil
// and every registration-refresh challenge/complete request answers 503 once the
// in-process nonce cache is gone.
//
// Lease store (ADR-031 Decision 5): ha.Manager converts a nil into a loud startup
// failure for the modes that need it. Routing store (ADR-031 Decision 3, Issue
// #3764): a nil store leaves the internal delivery service without a fast-path
// node lookup; it still functions via the durable outbox. Node registry store
// (Issue #3763, ADR-031 Decision 5): a nil store leaves ha.Manager reporting
// only the local node from GetClusterNodes().
func wireAllOptionalStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireOptionalStore(w, p, &sm.nonceStore, "failed to create nonce store", cfg, nonceStoreOrNil)
	wireOptionalStore(w, p, &sm.leaseStore, "failed to create lease store", cfg, LeaseStoreCreator.CreateLeaseStore)
	wireOptionalStore(w, p, &sm.routingStore, "failed to create routing store", cfg, RoutingStoreCreator.CreateRoutingStore)
	wireOptionalStore(w, p, &sm.nodeRegistryStore, "failed to create node registry store", cfg, NodeRegistryStoreCreator.CreateNodeRegistryStore)
	wireOptionalStore(w, p, &sm.upgradeStore, "failed to create upgrade store", cfg, UpgradeStoreCreator.CreateUpgradeStore)
	wireOptionalStore(w, p, &sm.batchJobStore, "failed to create batch job store", cfg, BatchJobStoreCreator.CreateBatchJobStore)
	wireOptionalStore(w, p, &sm.logStore, "failed to create log store", cfg, LogStoreCreator.CreateLogStore)
}

func CreateAllStoresFromConfig(providerName string, config map[string]interface{}) (*StorageManager, error) {
	provider, err := GetStorageProvider(providerName)
	if err != nil {
		available := GetAvailableProviders()
		var availableNames []string
		for name := range available {
			availableNames = append(availableNames, name)
		}
		return nil, fmt.Errorf("storage provider '%s' not available. Available providers: %v. Error: %w", providerName, availableNames, err)
	}

	// Every store below registers its Close as soon as it is successfully
	// created. A later store's creation failure returns before `constructed` is
	// set, so the deferred cleanup closes everything already opened — the same
	// disarmed-defer shape as features/controller/server/server.go's New()
	// (Issue #4058). Some providers open a real per-store handle for each call
	// below (a provider that does not batch its stores behind a single shared
	// connection), so an unclosed earlier store here is a genuine leaked
	// SQLite/flatfile handle, not just hygiene.
	constructed := false
	w := &storageWiring{}
	defer func() {
		if constructed {
			return
		}
		w.releaseOpened("CreateAllStoresFromConfig")
	}()

	sm := &StorageManager{providerName: providerName, provider: provider}
	wireAllCoreStores(w, sm, provider, config)
	wireAllBusinessStores(w, sm, provider, config)
	wireAllOptionalStores(w, sm, provider, config)
	if w.err != nil {
		return nil, w.err
	}

	constructed = true
	return sm, nil
}

// StorageManager provides unified access to all storage interfaces.
type StorageManager struct {
	providerName             string
	provider                 StorageProvider
	configStore              cfgconfig.ConfigStore
	auditStore               business.AuditStore
	rbacStore                business.RBACStore
	tenantStore              business.TenantStore
	registrationTokenStore   business.RegistrationTokenStore
	sessionStore             business.SessionStore
	sessionTokenStore        session.Store // Issue #6672: durable session-token store on the bundle's shared database; nil when not supplied
	stewardStore             business.StewardStore
	commandStore             business.CommandStore
	triggerStore             business.TriggerStore
	pushStore                business.PushStore
	pendingRegistrationStore business.PendingRegistrationStore
	ipTrustStore             business.IPTrustStore
	alertStore               business.AlertStore                 // Issue #3266: alert acknowledge and silence
	approvalStore            business.ApprovalStore              // Issue #4607: durable workflow approvals
	reportTemplateStore      business.ReportTemplateStore        // Issue #5527: durable custom report templates
	workflowExecutionStore   business.WorkflowExecutionStore     // Issue #4675: durable workflow execution history
	pendingRefreshStore      business.PendingRefreshStore        // Issue #2098: registration-refresh approval queue
	refreshPolicyStore       business.RefreshPolicyStore         // Issue #2098: per-tenant refresh policy
	assurancePolicyStore     business.AssurancePolicyStore       // Issue #2845: per-tenant assurance-policy overrides
	blastRadiusPolicyStore   business.BlastRadiusPolicyStore     // Issue #3698: per-tenant operator-payload blast-radius overrides
	tenantCrossingStore      business.TenantCrossingStore        // ADR-025 Decision 2: tenant-crossing grants and break-glass
	caseStore                business.CaseStore                  // ADR-022 §8: cockpit investigation cases
	nonceStore               business.NonceStore                 // Issue #3755, ADR-031: durable registration-refresh nonce
	leaseStore               business.LeaseStore                 // ADR-031 Decision 5: fenced singleton-claim leases
	routingStore             business.RoutingStore               // ADR-031 Decision 3, Issue #3764: shared steward-routing table
	scriptRunStore           business.ScriptRunStore             // Issue #4528: shared script runs (cluster mode)
	rolloutStore             business.RolloutStore               // Issue #5976: shared ring-advance rollouts (cluster mode)
	stewardTagStore          business.StewardTagStore            // Issue #7477: shared steward tags (cluster mode)
	upgradeStore             business.UpgradeStore               // Issue #5977: durable steward upgrade records
	batchJobStore            business.BatchJobStore              // Issue #6568: durable rolling batch jobs
	logStore                 timeseries.LogStore                 // Epic #7443: logs of the stewards
	executionQueueStore      business.ExecutionQueueStore        // Issue #4528: shared execution queue (cluster mode)
	nodeRegistryStore        business.NodeRegistryStore          // Issue #3763, ADR-031 Decision 5: post-Raft cluster membership
	certRevocationStore      certinterfaces.RevocationStore      // Issue #3852, ADR-031: cluster-visible cert revocation list
	signingCursorStore       certinterfaces.SigningCursorStore   // Issue #3852, ADR-031: cluster-visible signing rotation cursor
	signingTrustAckStore     certinterfaces.SigningTrustAckStore // Issue #4691, ADR-031: cluster-visible per-steward signing-cert acknowledgements
	moduleApprovalStore      business.ModuleApprovalStore        // Issue #3886, ADR-031: cluster-visible, CAS-protected module approval status
	rateCounterStore         business.RateCounterStore           // Issue #3896, ADR-031: cluster-visible fixed-window abuse-budget counters
}

// GetProviderName returns the name of the storage provider.
func (sm *StorageManager) GetProviderName() string {
	return sm.providerName
}

// GetProvider returns the underlying storage provider.
func (sm *StorageManager) GetProvider() StorageProvider {
	return sm.provider
}

// GetConfigStore returns the configuration storage interface.
func (sm *StorageManager) GetConfigStore() cfgconfig.ConfigStore {
	return sm.configStore
}

// GetAuditStore returns the audit storage interface.
func (sm *StorageManager) GetAuditStore() business.AuditStore {
	return sm.auditStore
}

// SetAuditStore wires the audit store after construction. Used when the
// configured audit sink (Issue #4036) resolves to something other than the
// provider's own default audit store — e.g. a later story wrapping it with a
// WORM shipper.
func (sm *StorageManager) SetAuditStore(s business.AuditStore) {
	sm.auditStore = s
}

// GetRBACStore returns the RBAC storage interface.
func (sm *StorageManager) GetRBACStore() business.RBACStore {
	return sm.rbacStore
}

// GetTenantStore returns the tenant storage interface.
func (sm *StorageManager) GetTenantStore() business.TenantStore {
	return sm.tenantStore
}

// GetRegistrationTokenStore returns the registration token storage interface.
func (sm *StorageManager) GetRegistrationTokenStore() business.RegistrationTokenStore {
	return sm.registrationTokenStore
}

// GetSessionStore returns the session storage interface (nil if not supported by provider).
func (sm *StorageManager) GetSessionStore() business.SessionStore {
	return sm.sessionStore
}

// GetStewardStore returns the steward fleet registry interface (nil if not supported by provider).
func (sm *StorageManager) GetStewardStore() business.StewardStore {
	return sm.stewardStore
}

// GetCommandStore returns the command dispatch state interface (nil if not supported by provider).
func (sm *StorageManager) GetCommandStore() business.CommandStore {
	return sm.commandStore
}

// GetTriggerStore returns the workflow trigger storage interface (nil if not yet wired; Story J wires this).
func (sm *StorageManager) GetTriggerStore() business.TriggerStore {
	return sm.triggerStore
}

// GetPushStore returns the push-state storage interface (nil if not supported by provider).
func (sm *StorageManager) GetPushStore() business.PushStore {
	return sm.pushStore
}

// GetPendingRegistrationStore returns the pending registration storage interface (Issue #1599).
// Returns nil if not supported by the current storage provider.
func (sm *StorageManager) GetPendingRegistrationStore() business.PendingRegistrationStore {
	return sm.pendingRegistrationStore
}

// SetPendingRegistrationStore wires the pending registration store after construction.
// Used by CreateOSSStorageManager when the SQLite bundle path is taken.
func (sm *StorageManager) SetPendingRegistrationStore(s business.PendingRegistrationStore) {
	sm.pendingRegistrationStore = s
}

// GetIPTrustStore returns the IP-trust storage interface (Issue #1694).
// Returns nil when the current storage provider does not support IP-trust storage
// (e.g. the OSS composite flatfile+SQLite backend). Only the database provider
// supplies a non-nil value.
func (sm *StorageManager) GetIPTrustStore() business.IPTrustStore {
	return sm.ipTrustStore
}

// SetIPTrustStore wires the IP-trust store after construction.
func (sm *StorageManager) SetIPTrustStore(s business.IPTrustStore) {
	sm.ipTrustStore = s
}

// GetAlertStore returns the alert-state storage interface (Issue #3266).
// Returns nil when the current storage provider does not support alert storage.
func (sm *StorageManager) GetAlertStore() business.AlertStore {
	return sm.alertStore
}

// SetAlertStore wires the alert store after construction.
func (sm *StorageManager) SetAlertStore(s business.AlertStore) {
	sm.alertStore = s
}

// GetApprovalStore returns the durable workflow approval store (Issue #4607).
// Returns nil when the current storage provider does not support approval storage.
func (sm *StorageManager) GetApprovalStore() business.ApprovalStore {
	return sm.approvalStore
}

// SetApprovalStore wires the approval store after construction.
func (sm *StorageManager) SetApprovalStore(s business.ApprovalStore) {
	sm.approvalStore = s
}

// GetWorkflowExecutionStore returns the durable workflow execution store (Issue #4675).
// Returns nil when the current storage provider does not support it.
func (sm *StorageManager) GetWorkflowExecutionStore() business.WorkflowExecutionStore {
	return sm.workflowExecutionStore
}

// SetWorkflowExecutionStore wires the workflow execution store after construction.
func (sm *StorageManager) SetWorkflowExecutionStore(s business.WorkflowExecutionStore) {
	sm.workflowExecutionStore = s
}

// GetReportTemplateStore returns the durable report template store (Issue #5527).
// Returns nil when the current storage provider does not support report template storage.
func (sm *StorageManager) GetReportTemplateStore() business.ReportTemplateStore {
	return sm.reportTemplateStore
}

// SetReportTemplateStore wires the report template store after construction.
func (sm *StorageManager) SetReportTemplateStore(s business.ReportTemplateStore) {
	sm.reportTemplateStore = s
}

// GetPendingRefreshStore returns the pending-refresh approval queue (Issue #2098).
// Returns nil when not yet wired; callers must nil-check before use.
func (sm *StorageManager) GetPendingRefreshStore() business.PendingRefreshStore {
	return sm.pendingRefreshStore
}

// SetPendingRefreshStore wires the pending-refresh store after construction.
func (sm *StorageManager) SetPendingRefreshStore(s business.PendingRefreshStore) {
	sm.pendingRefreshStore = s
}

// GetRefreshPolicyStore returns the per-tenant refresh policy store (Issue #2098).
// Returns nil when not yet wired; callers must nil-check before use.
func (sm *StorageManager) GetRefreshPolicyStore() business.RefreshPolicyStore {
	return sm.refreshPolicyStore
}

// SetRefreshPolicyStore wires the per-tenant refresh policy store after construction.
func (sm *StorageManager) SetRefreshPolicyStore(s business.RefreshPolicyStore) {
	sm.refreshPolicyStore = s
}

// GetAssurancePolicyStore returns the per-tenant assurance-policy override store (Issue #2845).
// Returns nil when not yet wired; callers must nil-check before use.
func (sm *StorageManager) GetAssurancePolicyStore() business.AssurancePolicyStore {
	return sm.assurancePolicyStore
}

// SetAssurancePolicyStore wires the per-tenant assurance-policy store after construction.
func (sm *StorageManager) SetAssurancePolicyStore(s business.AssurancePolicyStore) {
	sm.assurancePolicyStore = s
}

// GetBlastRadiusPolicyStore returns the per-tenant blast-radius override store (Issue #3698).
// Returns nil when not yet wired; callers must nil-check before use.
func (sm *StorageManager) GetBlastRadiusPolicyStore() business.BlastRadiusPolicyStore {
	return sm.blastRadiusPolicyStore
}

// SetBlastRadiusPolicyStore wires the per-tenant blast-radius policy store after construction.
func (sm *StorageManager) SetBlastRadiusPolicyStore(s business.BlastRadiusPolicyStore) {
	sm.blastRadiusPolicyStore = s
}

// GetTenantCrossingStore returns the ADR-025 Decision 2 tenant-crossing grant/break-glass
// store. Returns nil when not yet wired; callers must nil-check before use.
func (sm *StorageManager) GetTenantCrossingStore() business.TenantCrossingStore {
	return sm.tenantCrossingStore
}

// SetTenantCrossingStore wires the tenant-crossing store after construction.
func (sm *StorageManager) SetTenantCrossingStore(s business.TenantCrossingStore) {
	sm.tenantCrossingStore = s
}

// GetCaseStore returns the cockpit case store (ADR-022 §8, Issue #3602).
// Returns nil when not yet wired; callers must nil-check before use.
func (sm *StorageManager) GetCaseStore() business.CaseStore {
	return sm.caseStore
}

// SetCaseStore wires the case store after construction.
func (sm *StorageManager) SetCaseStore(s business.CaseStore) {
	sm.caseStore = s
}

// GetNonceStore returns the durable registration-refresh nonce store (Issue #3755,
// ADR-031 amendment to ADR-011). Returns nil when not yet wired; callers must
// nil-check before use.
func (sm *StorageManager) GetNonceStore() business.NonceStore {
	return sm.nonceStore
}

// SetNonceStore wires the nonce store after construction.
func (sm *StorageManager) SetNonceStore(s business.NonceStore) {
	sm.nonceStore = s
}

// GetLeaseStore returns the fenced singleton-claim lease store (ADR-031 Decision 5,
// Issue #3756). Returns nil when the running provider does not implement
// LeaseStoreCreator; callers must nil-check before use. ha.Manager treats a nil
// value as a fatal startup condition in ClusterMode rather than degrading to an
// unfenced leadership check.
//
// A non-nil store is not by itself a cluster-wide authority: the node-local tiers
// supply one too, and a lease held in a per-node database excludes no other node.
// Callers using the lease as cluster authority must additionally require
// business.LeaseStoreIsNodeShared.
func (sm *StorageManager) GetLeaseStore() business.LeaseStore {
	return sm.leaseStore
}

// SetLeaseStore wires the lease store after construction.
func (sm *StorageManager) SetLeaseStore(s business.LeaseStore) {
	sm.leaseStore = s
}

// GetRoutingStore returns the shared steward-routing table (ADR-031 Decision 3,
// Issue #3764). Returns nil when the running provider does not implement
// RoutingStoreCreator; callers must nil-check before use and fall back to the
// durable outbox (Issue #3757) rather than treating a nil store as "no peer
// holds this steward".
func (sm *StorageManager) GetRoutingStore() business.RoutingStore {
	return sm.routingStore
}

// SetRoutingStore wires the routing store after construction.
func (sm *StorageManager) SetRoutingStore(s business.RoutingStore) {
	sm.routingStore = s
}

// GetScriptRunStore returns the shared script run store (Issue #4528), or nil
// when the provider does not implement ScriptRunStoreCreator.
func (sm *StorageManager) GetScriptRunStore() business.ScriptRunStore {
	return sm.scriptRunStore
}

// SetScriptRunStore wires the script run store after construction.
func (sm *StorageManager) SetScriptRunStore(s business.ScriptRunStore) {
	sm.scriptRunStore = s
}

// GetRolloutStore returns the shared rollout store (Issue #5976), or nil when
// the provider does not implement RolloutStoreCreator.
//
//duplication:justified pkg/storage/interfaces/provider.go -- same Get/Set accessor pair as GetScriptRunStore and the other StorageManager stores; the fields are distinct typed interfaces
func (sm *StorageManager) GetRolloutStore() business.RolloutStore {
	return sm.rolloutStore
}

// SetRolloutStore wires the rollout store after construction.
func (sm *StorageManager) SetRolloutStore(s business.RolloutStore) {
	sm.rolloutStore = s
}

// GetStewardTagStore returns the shared steward tag store (Issue #7477), or nil when
// the manager is not one of a cluster or its provider does not implement
// StewardTagStoreCreator. A single node keeps its own tag table.
//
//duplication:justified pkg/storage/interfaces/provider.go -- same Get/Set accessor pair as GetScriptRunStore and the other StorageManager stores; the fields are distinct typed interfaces
func (sm *StorageManager) GetStewardTagStore() business.StewardTagStore {
	return sm.stewardTagStore
}

// SetStewardTagStore wires the steward tag store after construction.
func (sm *StorageManager) SetStewardTagStore(s business.StewardTagStore) {
	sm.stewardTagStore = s
}

// GetUpgradeStore returns the durable steward upgrade store (Issue #5977), or nil
// when the provider does not implement UpgradeStoreCreator.
//
//duplication:justified pkg/storage/interfaces/provider.go -- same Get/Set accessor pair as GetScriptRunStore and the other StorageManager stores; the fields are distinct typed interfaces
func (sm *StorageManager) GetUpgradeStore() business.UpgradeStore {
	return sm.upgradeStore
}

// SetUpgradeStore wires the upgrade store after construction.
func (sm *StorageManager) SetUpgradeStore(s business.UpgradeStore) {
	sm.upgradeStore = s
}

// GetSessionTokenStore returns the durable session-token store that shares the
// business-store database handle (Issue #6672), or nil when the backing provider
// does not supply one. The StorageManager owns the shared handle: callers must
// not close the returned store.
func (sm *StorageManager) GetSessionTokenStore() session.Store {
	return sm.sessionTokenStore
}

// GetBatchJobStore returns the durable rolling batch job store (Issue #6568), or
// nil when the provider does not implement BatchJobStoreCreator.
func (sm *StorageManager) GetBatchJobStore() business.BatchJobStore {
	return sm.batchJobStore
}

// SetBatchJobStore wires the batch job store after construction.
func (sm *StorageManager) SetBatchJobStore(s business.BatchJobStore) {
	sm.batchJobStore = s
}

// GetLogStore returns the store of the logs that stewards send (Epic #7443), or nil
// when the provider does not implement LogStoreCreator.
func (sm *StorageManager) GetLogStore() timeseries.LogStore {
	return sm.logStore
}

// SetLogStore wires the log store after construction.
func (sm *StorageManager) SetLogStore(s timeseries.LogStore) {
	sm.logStore = s
}

// GetExecutionQueueStore returns the shared execution queue store (Issue
// #4528), or nil when the provider does not implement
// ExecutionQueueStoreCreator.
func (sm *StorageManager) GetExecutionQueueStore() business.ExecutionQueueStore {
	return sm.executionQueueStore
}

// SetExecutionQueueStore wires the execution queue store after construction.
func (sm *StorageManager) SetExecutionQueueStore(s business.ExecutionQueueStore) {
	sm.executionQueueStore = s
}

// GetNodeRegistryStore returns the shared controller-node registry (Issue
// #3763, ADR-031 Decision 5's post-Raft membership mechanism). Returns nil
// when the running provider does not implement NodeRegistryStoreCreator;
// callers must nil-check before use and fall back to reporting only the
// local node.
func (sm *StorageManager) GetNodeRegistryStore() business.NodeRegistryStore {
	return sm.nodeRegistryStore
}

// SetNodeRegistryStore wires the node registry store after construction.
func (sm *StorageManager) SetNodeRegistryStore(s business.NodeRegistryStore) {
	sm.nodeRegistryStore = s
}

// GetCertRevocationStore returns the cluster-visible certificate revocation
// store (ADR-031 Decision 1, Issue #3852). Returns nil when the running
// provider does not implement CertRevocationStoreCreator; callers fall back
// to pkg/cert's node-local file-backed implementation.
func (sm *StorageManager) GetCertRevocationStore() certinterfaces.RevocationStore {
	return sm.certRevocationStore
}

// SetCertRevocationStore wires the cert revocation store after construction.
func (sm *StorageManager) SetCertRevocationStore(s certinterfaces.RevocationStore) {
	sm.certRevocationStore = s
}

// GetSigningCursorStore returns the cluster-visible config-signing rotation
// cursor store (ADR-031 Decision 1, Issue #3852). Returns nil when the
// running provider does not implement SigningCursorStoreCreator; callers
// fall back to pkg/cert's node-local file-backed implementation.
func (sm *StorageManager) GetSigningCursorStore() certinterfaces.SigningCursorStore {
	return sm.signingCursorStore
}

// SetSigningCursorStore wires the signing cursor store after construction.
func (sm *StorageManager) SetSigningCursorStore(s certinterfaces.SigningCursorStore) {
	sm.signingCursorStore = s
}

// GetSigningTrustAckStore returns the cluster-visible per-steward signing
// certificate acknowledgement store (Issue #4691). Returns nil when the running
// provider does not implement SigningTrustAckStoreCreator; callers fall back to
// pkg/cert's node-local file-backed implementation.
func (sm *StorageManager) GetSigningTrustAckStore() certinterfaces.SigningTrustAckStore {
	return sm.signingTrustAckStore
}

// SetSigningTrustAckStore wires the signing trust ack store after construction.
func (sm *StorageManager) SetSigningTrustAckStore(s certinterfaces.SigningTrustAckStore) {
	sm.signingTrustAckStore = s
}

// GetModuleApprovalStore returns the cluster-visible, CAS-protected module bundle
// approval store (ADR-031 Decision 1, Issue #3886). Returns nil when the running
// provider does not implement ModuleApprovalStoreCreator; callers fall back to
// ModuleCache's node-local file-backed approval.yaml implementation.
func (sm *StorageManager) GetModuleApprovalStore() business.ModuleApprovalStore {
	return sm.moduleApprovalStore
}

// SetModuleApprovalStore wires the module approval store after construction.
func (sm *StorageManager) SetModuleApprovalStore(s business.ModuleApprovalStore) {
	sm.moduleApprovalStore = s
}

// GetRateCounterStore returns the cluster-visible, fixed-window abuse-budget
// counter store (ADR-031 Decision 1, Issue #3896). Returns nil when the
// running provider does not implement RateCounterStoreCreator; callers fall
// back to their node-local in-memory counters.
func (sm *StorageManager) GetRateCounterStore() business.RateCounterStore {
	return sm.rateCounterStore
}

// SetRateCounterStore wires the rate counter store after construction.
func (sm *StorageManager) SetRateCounterStore(s business.RateCounterStore) {
	sm.rateCounterStore = s
}

// GetCapabilities returns the provider's capabilities.
// Returns a zero-value ProviderCapabilities when the manager has no backing provider
// (e.g. a composite manager created with NewStorageManagerFromStores).
func (sm *StorageManager) GetCapabilities() ProviderCapabilities {
	if sm.provider == nil {
		return ProviderCapabilities{}
	}
	return sm.provider.GetCapabilities()
}

// GetVersion returns the provider's version.
// Returns "composite" when the manager has no backing provider.
func (sm *StorageManager) GetVersion() string {
	if sm.provider == nil {
		return sm.providerName
	}
	return sm.provider.GetVersion()
}

// Close releases resources held by every non-nil backing store. It returns
// the first error encountered but attempts to close every store regardless,
// so a single failure does not leak the remaining handles.
//
// Not every store interface declares Close (e.g. ConfigStore) but concrete
// implementations often do, so each slot is checked with a type assertion.
//
// SQLite-backed stores in particular must be closed before temp-directory
// cleanup on Windows; without this hook, `t.TempDir()` RemoveAll fails with
// "file in use by another process" when tests exit.
func (sm *StorageManager) Close() error {
	slots := []interface{}{
		sm.configStore,
		sm.auditStore,
		sm.rbacStore,
		sm.tenantStore,
		sm.registrationTokenStore,
		sm.sessionStore,
		sm.sessionTokenStore,
		sm.stewardStore,
		sm.commandStore,
		sm.triggerStore,
		sm.pushStore,
		sm.pendingRegistrationStore,
		sm.ipTrustStore,
		sm.alertStore,
		sm.approvalStore,
		sm.reportTemplateStore,
		sm.workflowExecutionStore,
		sm.refreshPolicyStore,
		sm.pendingRefreshStore,
		sm.assurancePolicyStore,
		sm.blastRadiusPolicyStore,
		sm.tenantCrossingStore,
		sm.caseStore,
		sm.nonceStore,
		sm.leaseStore,
		sm.routingStore,
		sm.nodeRegistryStore,
		sm.moduleApprovalStore,
		sm.certRevocationStore,
		sm.signingCursorStore,
		sm.signingTrustAckStore,
		sm.rateCounterStore,
		sm.scriptRunStore,
		sm.rolloutStore,
		sm.stewardTagStore,
		sm.upgradeStore,
		sm.batchJobStore,
		sm.logStore,
		sm.executionQueueStore,
	}
	var firstErr error
	for _, s := range slots {
		if s == nil {
			continue
		}
		closer, ok := s.(interface{ Close() error })
		if !ok {
			continue
		}
		if err := closer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ListProvidersV2 returns enhanced information about all registered providers.
func ListProvidersV2() []ProviderInfoV2 {
	globalRegistry.mutex.RLock()
	defer globalRegistry.mutex.RUnlock()

	var providers []ProviderInfoV2
	for name, provider := range globalRegistry.providers {
		available, err := provider.Available()

		info := ProviderInfoV2{
			ProviderInfo: ProviderInfo{
				Name:        name,
				Description: provider.Description(),
				Available:   available,
			},
			Capabilities: provider.GetCapabilities(),
			Version:      provider.GetVersion(),
		}

		if err != nil {
			info.UnavailableReason = err.Error()
		}

		providers = append(providers, info)
	}

	return providers
}

// CreateHybridStorageManagerFromConfig creates hybrid storage manager from configuration.
// This is the recommended entry point for production deployments with mixed storage needs.
func CreateHybridStorageManagerFromConfig(config HybridStorageConfig) (*HybridStorageManager, error) {
	return CreateHybridStorageFromConfig(config)
}

// NewStorageManagerFromStores composes a StorageManager from individually-provided store
// implementations.  The caller is responsible for providing the stores it needs; any
// parameter may be nil.  The resulting manager has providerName "composite" and a nil
// provider field — callers must not rely on GetProvider() returning a non-nil value, and
// GetCapabilities() returns a zero-value ProviderCapabilities{} for composite managers.
//
// The parameter order no longer includes a runtime store (retired per ADR-003).
// Callers that previously passed a runtimeStore should pass the remaining stores directly.
func NewStorageManagerFromStores(
	configStore cfgconfig.ConfigStore,
	auditStore business.AuditStore,
	rbacStore business.RBACStore,
	tenantStore business.TenantStore,
	registrationTokenStore business.RegistrationTokenStore,
	sessionStore business.SessionStore,
	stewardStore business.StewardStore,
	commandStore business.CommandStore,
	triggerStore business.TriggerStore,
	pushStore business.PushStore,
) *StorageManager {
	return &StorageManager{
		providerName:           "composite",
		provider:               nil,
		configStore:            configStore,
		auditStore:             auditStore,
		rbacStore:              rbacStore,
		tenantStore:            tenantStore,
		registrationTokenStore: registrationTokenStore,
		sessionStore:           sessionStore,
		stewardStore:           stewardStore,
		commandStore:           commandStore,
		triggerStore:           triggerStore,
		pushStore:              pushStore,
	}
}

// clusterWiringPrefix is the error-text prefix of every cluster store failure.
const clusterWiringPrefix = "cluster storage: failed to create "

func wireClusterCoreStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireStore(w, &sm.configStore, clusterWiringPrefix+"config store", true, cfg, p.CreateConfigStore)
	wireStore(w, &sm.auditStore, clusterWiringPrefix+"audit store", false, cfg, p.CreateAuditStore)
	wireAccessStores(w, sm, p, cfg, clusterWiringPrefix, "", false)
	wireStore(w, &sm.sessionStore, clusterWiringPrefix+"session store", true, cfg, p.CreateSessionStore)
	wireStore(w, &sm.stewardStore, clusterWiringPrefix+"steward store", false, cfg, p.CreateStewardStore)
	wireStore(w, &sm.commandStore, clusterWiringPrefix+"command store", true, cfg, p.CreateCommandStore)
	wireStore(w, &sm.triggerStore, clusterWiringPrefix+"trigger store", true, cfg, p.CreateTriggerStore)
}

func wireClusterBusinessStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireStore(w, &sm.pushStore, clusterWiringPrefix+"push store", true, cfg, p.CreatePushStore)
	wireStore(w, &sm.ipTrustStore, clusterWiringPrefix+"IP trust store", true, cfg, p.CreateIPTrustStore)
	wireStore(w, &sm.alertStore, clusterWiringPrefix+"alert store", true, cfg, p.CreateAlertStore)
	wireStore(w, &sm.approvalStore, clusterWiringPrefix+"approval store", true, cfg, p.CreateApprovalStore)
	wireStore(w, &sm.reportTemplateStore, clusterWiringPrefix+"report template store", true, cfg, p.CreateReportTemplateStore)
	wireStore(w, &sm.workflowExecutionStore, clusterWiringPrefix+"workflow execution store", true, cfg, p.CreateWorkflowExecutionStore)
	wireStore(w, &sm.pendingRegistrationStore, clusterWiringPrefix+"pending registration store", true, cfg, p.CreatePendingRegistrationStore)
}

// wireClusterPolicyStores wires the optional policy and investigation stores:
// refresh (RefreshStoreCreator), assurance policy (Issue #2845), blast radius
// policy (Issue #3698), tenant crossing (ADR-025) and case (ADR-022 §8,
// Issue #3602).
func wireClusterPolicyStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	//duplication:justified pkg/storage/interfaces/provider.go -- one wireOptionalStore call per optional store; the calls share a shape by design and differ only in the store field, label and creator
	wireOptionalStore(w, p, &sm.refreshPolicyStore, clusterWiringPrefix+"refresh policy store", cfg, RefreshStoreCreator.CreateRefreshPolicyStore)
	wireOptionalStore(w, p, &sm.pendingRefreshStore, clusterWiringPrefix+"pending refresh store", cfg, RefreshStoreCreator.CreatePendingRefreshStore)
	wireOptionalStore(w, p, &sm.assurancePolicyStore, clusterWiringPrefix+"assurance policy store", cfg, AssuranceStoreCreator.CreateAssurancePolicyStore)
	wireOptionalStore(w, p, &sm.blastRadiusPolicyStore, clusterWiringPrefix+"blast radius policy store", cfg, BlastRadiusStoreCreator.CreateBlastRadiusPolicyStore)
	wireOptionalStore(w, p, &sm.tenantCrossingStore, clusterWiringPrefix+"tenant crossing store", cfg, TenantCrossingStoreCreator.CreateTenantCrossingStore)
	wireOptionalStore(w, p, &sm.caseStore, clusterWiringPrefix+"case store", cfg, CaseStoreCreator.CreateCaseStore)
}

// wireClusterSharedStores wires the optional stores whose state must be
// cluster-visible (ADR-031 Decisions 1, 3 and 5): the nonce store (Issue
// #3755), lease store (Issue #3756, the substrate pkg/ha's HasLeadership() and
// GetTerm() run on, so a failure here must not be swallowed), routing store
// (Issue #3764), the shared script run and execution queue stores (Issue #4528),
// the rollout store (Issue #5976), the upgrade store (Issue #5977), the batch job
// store (Issue #6568), the steward tag store (Issue #7477), the log store (Epic #7443)
// and the node registry store (Issue #3763).
func wireClusterSharedStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	//duplication:justified pkg/storage/interfaces/provider.go -- one wireOptionalStore call per optional store; the calls share a shape by design and differ only in the store field, label and creator
	wireOptionalStore(w, p, &sm.nonceStore, clusterWiringPrefix+"nonce store", cfg, NonceStoreCreator.CreateNonceStore)
	wireOptionalStore(w, p, &sm.leaseStore, clusterWiringPrefix+"lease store", cfg, LeaseStoreCreator.CreateLeaseStore)
	wireOptionalStore(w, p, &sm.routingStore, clusterWiringPrefix+"routing store", cfg, RoutingStoreCreator.CreateRoutingStore)
	wireOptionalStore(w, p, &sm.scriptRunStore, clusterWiringPrefix+"script run store", cfg, ScriptRunStoreCreator.CreateScriptRunStore)
	wireOptionalStore(w, p, &sm.rolloutStore, clusterWiringPrefix+"rollout store", cfg, RolloutStoreCreator.CreateRolloutStore)
	wireOptionalStore(w, p, &sm.stewardTagStore, clusterWiringPrefix+"steward tag store", cfg, StewardTagStoreCreator.CreateStewardTagStore)
	wireOptionalStore(w, p, &sm.upgradeStore, clusterWiringPrefix+"upgrade store", cfg, UpgradeStoreCreator.CreateUpgradeStore)
	wireOptionalStore(w, p, &sm.batchJobStore, clusterWiringPrefix+"batch job store", cfg, BatchJobStoreCreator.CreateBatchJobStore)
	wireOptionalStore(w, p, &sm.logStore, clusterWiringPrefix+"log store", cfg, LogStoreCreator.CreateLogStore)
	wireOptionalStore(w, p, &sm.executionQueueStore, clusterWiringPrefix+"execution queue store", cfg, ExecutionQueueStoreCreator.CreateExecutionQueueStore)
	wireOptionalStore(w, p, &sm.nodeRegistryStore, clusterWiringPrefix+"node registry store", cfg, NodeRegistryStoreCreator.CreateNodeRegistryStore)
}

// wireClusterSecurityStores wires the optional cluster-visible security stores
// (ADR-031 Decision 1): cert revocation and signing cursor (Issue #3852),
// signing trust ack (Issue #4691), module approval (Issue #3886, CAS-protected)
// and rate counter (Issue #3896, fleet-wide abuse budgets).
func wireClusterSecurityStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireOptionalStore(w, p, &sm.certRevocationStore, clusterWiringPrefix+"cert revocation store", cfg, CertRevocationStoreCreator.CreateCertRevocationStore)
	wireOptionalStore(w, p, &sm.signingCursorStore, clusterWiringPrefix+"signing cursor store", cfg, SigningCursorStoreCreator.CreateSigningCursorStore)
	wireOptionalStore(w, p, &sm.signingTrustAckStore, clusterWiringPrefix+"signing trust ack store", cfg, SigningTrustAckStoreCreator.CreateSigningTrustAckStore)
	wireOptionalStore(w, p, &sm.moduleApprovalStore, clusterWiringPrefix+"module approval store", cfg, ModuleApprovalStoreCreator.CreateModuleApprovalStore)
	wireOptionalStore(w, p, &sm.rateCounterStore, clusterWiringPrefix+"rate counter store", cfg, RateCounterStoreCreator.CreateRateCounterStore)
}

// CreateClusterStorageManager composes the cluster storage tier from the database provider
// (Postgres-backed business stores) using pgConnStr as the libpq connection string.
//
// sessionHMACKey is required to create the session store: config["session_hmac_key"] backs
// DatabaseSessionStore's bearer-token hashing (pkg/storage/providers/database/session_store.go),
// which fails closed rather than falling back to an insecure default when the key is empty.
// Source it from storage.cluster.session_hmac_key or CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY.
//
// s3Config documents the S3-compatible blob store configuration required for cluster
// installer artifact storage. The blob store itself is NOT created here — callers are
// responsible for initialising it separately (e.g. via blob.CreateBlobStoreFromConfig("s3", s3Config)).
// Passing nil is accepted but means the caller must configure S3 via CFGMS_S3_INSTALLER_BUCKET.
//
// The "database" provider must be registered before calling this function via a blank-import
// in the calling binary's main.go or in a providers_test.go file for tests.
//
// Used by initialization.go (--init) and server.go (startup) when ha.mode == cluster.
func CreateClusterStorageManager(pgConnStr, sessionHMACKey string, _ map[string]interface{}) (*StorageManager, error) {
	if pgConnStr == "" {
		return nil, fmt.Errorf("cluster storage requires a Postgres connection string (storage.cluster.postgres_dsn or CFGMS_STORAGE_CLUSTER_POSTGRES_DSN)")
	}

	dbCfg := map[string]interface{}{"dsn": pgConnStr, "session_hmac_key": sessionHMACKey}

	provider, err := GetStorageProvider("database")
	if err != nil {
		return nil, fmt.Errorf("database provider not registered for cluster storage (blank-import database provider in calling binary or test providers_test.go): %w", err)
	}

	// Same disarmed-defer shape as CreateOSSStorageManager, CreateAllStoresFromConfig,
	// and features/controller/server/server.go's New() (Issue #4058): every store
	// created below registers its Close immediately, and `constructed` is set true
	// only at the single successful return, so a later store's creation failure
	// closes everything already opened. (The registered database provider's
	// individual store Close() methods are documented no-ops — ADR-031 Decision 6
	// gives the shared connection pool a single owner, DatabaseProvider itself —
	// but this wiring is generic across providers and must hold for any future
	// database-compatible provider that does not share that design.)
	constructed := false
	w := &storageWiring{}
	defer func() {
		if constructed {
			return
		}
		w.releaseOpened("CreateClusterStorageManager")
	}()

	sm := &StorageManager{providerName: "database", provider: provider}
	wireClusterCoreStores(w, sm, provider, dbCfg)
	wireClusterBusinessStores(w, sm, provider, dbCfg)
	wireClusterPolicyStores(w, sm, provider, dbCfg)
	wireClusterSharedStores(w, sm, provider, dbCfg)
	wireClusterSecurityStores(w, sm, provider, dbCfg)
	if w.err != nil {
		return nil, w.err
	}
	constructed = true
	return sm, nil
}

// wireOSSFlatfileStores wires the stores the OSS tier sources from the flat-file
// provider. Nonce storage (Issue #3755, ADR-031 amendment to ADR-011) comes from
// there like IPTrustStore and AlertStore: the OSS deployment is single-node, so
// the mutex-serialised flatfile implementation is sufficient.
func wireOSSFlatfileStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireStore(w, &sm.configStore, "failed to create config store (flatfile)", false, cfg, p.CreateConfigStore)
	wireStore(w, &sm.auditStore, "failed to create audit store (flatfile)", false, cfg, p.CreateAuditStore)
	wireStore(w, &sm.stewardStore, "failed to create steward store (flatfile)", false, cfg, p.CreateStewardStore)
	wireStore(w, &sm.ipTrustStore, "failed to create ip trust store (flatfile)", false, cfg, p.CreateIPTrustStore)
	wireStore(w, &sm.alertStore, "failed to create alert store (flatfile)", false, cfg, p.CreateAlertStore)
	wireOptionalStore(w, p, &sm.nonceStore, "failed to create nonce store (flatfile)", cfg, NonceStoreCreator.CreateNonceStore)
}

// applyOSSBundle opens the SQLite business-store bundle and assigns its stores.
// The bundle's stores are deliberately not registered for disarmed-defer
// cleanup: they share one handle owned by the returned manager's Close().
func applyOSSBundle(sm *StorageManager, opener BusinessStoreOpener, path string) error {
	bundle, err := opener.OpenBusinessStores(path)
	if err != nil {
		return fmt.Errorf("failed to open SQLite business stores: %w", err)
	}
	sm.rbacStore = bundle.RBAC
	sm.tenantStore = bundle.Tenant
	sm.registrationTokenStore = bundle.RegistrationToken
	sm.sessionStore = bundle.Session
	sm.sessionTokenStore = bundle.SessionToken
	sm.upgradeStore = bundle.Upgrade
	sm.batchJobStore = bundle.BatchJob
	sm.commandStore = bundle.Command
	sm.triggerStore = bundle.Trigger
	sm.pushStore = bundle.Push
	sm.pendingRegistrationStore = bundle.PendingRegistration
	sm.pendingRefreshStore = bundle.PendingRefresh
	sm.refreshPolicyStore = bundle.RefreshPolicy
	sm.assurancePolicyStore = bundle.AssurancePolicy
	sm.blastRadiusPolicyStore = bundle.BlastRadiusPolicy
	sm.tenantCrossingStore = bundle.TenantCrossing
	sm.caseStore = bundle.Case
	sm.leaseStore = bundle.Lease
	sm.approvalStore = bundle.Approval
	sm.reportTemplateStore = bundle.ReportTemplate
	sm.workflowExecutionStore = bundle.WorkflowExecution
	return nil
}

// wireOSSSQLiteCoreStores is the per-store fallback for the SQLite business
// stores whose absence is an error (RBAC, tenant, registration token) or that
// every OSS manager carries (session, command, trigger, push, pending
// registration).
func wireOSSSQLiteCoreStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireAccessStores(w, sm, p, cfg, "failed to create ", " (sqlite)", false)
	wireStore(w, &sm.sessionStore, "failed to create session store (sqlite)", true, cfg, p.CreateSessionStore)
	wireStore(w, &sm.commandStore, "failed to create command store (sqlite)", true, cfg, p.CreateCommandStore)
	wireStore(w, &sm.triggerStore, "failed to create trigger store (sqlite)", true, cfg, p.CreateTriggerStore)
	wireStore(w, &sm.pushStore, "failed to create push store (sqlite)", true, cfg, p.CreatePushStore)
	wireStore(w, &sm.pendingRegistrationStore, "failed to create pending registration store (sqlite)", true, cfg, p.CreatePendingRegistrationStore)
}

// wireOSSSQLiteExtraStores is the per-store fallback for the remaining SQLite
// stores: approval (Issue #4607), workflow execution (Issue #4675) and report
// template (Issue #5527) are business data, and lease (ADR-031 Decision 5),
// routing (ADR-031 Decision 3, Issue #3764) and node registry (Issue #3763,
// ADR-031 Decision 5) are optional creators. The bundle path takes these from
// the shared handle; this fallback opens its own.
func wireOSSSQLiteExtraStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireStore(w, &sm.approvalStore, "failed to create approval store (sqlite)", true, cfg, p.CreateApprovalStore)
	wireStore(w, &sm.workflowExecutionStore, "failed to create workflow execution store (sqlite)", true, cfg, p.CreateWorkflowExecutionStore)
	wireStore(w, &sm.reportTemplateStore, "failed to create report template store (sqlite)", true, cfg, p.CreateReportTemplateStore)
	wireOptionalStore(w, p, &sm.leaseStore, "failed to create lease store (sqlite)", cfg, LeaseStoreCreator.CreateLeaseStore)
	wireOptionalStore(w, p, &sm.routingStore, "failed to create routing store (sqlite)", cfg, RoutingStoreCreator.CreateRoutingStore)
	wireOptionalStore(w, p, &sm.nodeRegistryStore, "failed to create node registry store (sqlite)", cfg, NodeRegistryStoreCreator.CreateNodeRegistryStore)
	wireOptionalStore(w, p, &sm.upgradeStore, "failed to create upgrade store (sqlite)", cfg, UpgradeStoreCreator.CreateUpgradeStore)
	wireOptionalStore(w, p, &sm.batchJobStore, "failed to create batch job store (sqlite)", cfg, BatchJobStoreCreator.CreateBatchJobStore)
	wireOSSLogStore(w, sm, p, cfg)
}

// wireOSSLogStore wires the log store (Epic #7443). It is never part of the
// business-store bundle: it has a database file of its own.
func wireOSSLogStore(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	wireOptionalStore(w, p, &sm.logStore, "failed to create log store (sqlite)", cfg, LogStoreCreator.CreateLogStore)
}

// wireOSSBundleGapStores fills the upgrade and batch job stores when the
// business-store bundle did not supply them. A bundle that carries them
// (Issues #5977, #6568) has already built them on the shared handle; a bundle
// without them gets each from the provider's own creator on the same file.
func wireOSSBundleGapStores(w *storageWiring, sm *StorageManager, p StorageProvider, cfg map[string]interface{}) {
	if sm.upgradeStore == nil {
		wireOptionalStore(w, p, &sm.upgradeStore, "failed to create upgrade store (sqlite)", cfg, UpgradeStoreCreator.CreateUpgradeStore)
	}
	if sm.batchJobStore == nil {
		wireOptionalStore(w, p, &sm.batchJobStore, "failed to create batch job store (sqlite)", cfg, BatchJobStoreCreator.CreateBatchJobStore)
	}
}

// CreateOSSStorageManager composes the OSS storage tier from a flatfile provider (for
// config/audit/steward stores) and a SQLite provider (for business-data stores), following
// the ADR-003 store-to-provider mapping.
//
// flatfileRoot is the directory root for the flat-file provider.
// sqliteConnStr is the SQLite DSN passed to the SQLite provider.  Use a file path such as
// "/var/lib/cfgms/cfgms.db" in production.  In tests use t.TempDir()+"/test.db" for
// per-test isolation — do NOT pass ":memory:", because parallel tests sharing
// "file::memory:?cache=shared" collide on schema migrations.
//
// Both the "flatfile" and "sqlite" providers must be registered (via blank imports of their
// respective packages) before calling this function.
func CreateOSSStorageManager(flatfileRoot, sqliteConnStr string) (*StorageManager, error) {
	flatfileCfg := map[string]interface{}{"root": flatfileRoot}
	sqliteCfg := map[string]interface{}{"path": sqliteConnStr}

	ffProvider, err := GetStorageProvider("flatfile")
	if err != nil {
		return nil, fmt.Errorf("flatfile provider not registered: %w", err)
	}
	sqProvider, err := GetStorageProvider("sqlite")
	if err != nil {
		return nil, fmt.Errorf("sqlite provider not registered: %w", err)
	}

	// Same disarmed-defer shape as CreateAllStoresFromConfig and
	// features/controller/server/server.go's New() (Issue #4058): every store
	// created below registers its Close immediately, and `constructed` is set
	// true only at each of this function's two successful returns (the bundle
	// path and the legacy per-store fallback), so a later failure in either
	// path closes everything this call already opened. On success this disarms
	// the whole defer — the returned StorageManager's own Close() takes over
	// ownership of the same stores, so nothing is ever double-closed.
	constructed := false
	w := &storageWiring{}
	defer func() {
		if constructed {
			return
		}
		w.releaseOpened("CreateOSSStorageManager")
	}()

	sm := &StorageManager{providerName: "composite"}
	wireOSSFlatfileStores(w, sm, ffProvider, flatfileCfg)
	if w.err != nil {
		return nil, w.err
	}

	// Prefer single-connection bundle when the provider supports it.
	// This opens the SQLite database exactly once and shares the *sql.DB across
	// the business stores, preventing WAL read-lock slot exhaustion that
	// causes test hangs on Windows when each store opens its own connection.
	if opener, ok := sqProvider.(BusinessStoreOpener); ok {
		if err := applyOSSBundle(sm, opener, sqliteConnStr); err != nil {
			return nil, err
		}
		// The bundle's stores share one handle; registering one of them releases
		// it if a fallback creator below fails. A successful return disarms the
		// release and the manager's Close owns the handle.
		appendIfCloser(&w.opened, sm.rbacStore)
		wireOSSBundleGapStores(w, sm, sqProvider, sqliteCfg)
		wireOSSLogStore(w, sm, sqProvider, sqliteCfg)
		if w.err != nil {
			return nil, w.err
		}
		constructed = true
		return sm, nil
	}

	wireOSSSQLiteCoreStores(w, sm, sqProvider, sqliteCfg)
	wireOSSSQLiteExtraStores(w, sm, sqProvider, sqliteCfg)
	if w.err != nil {
		return nil, w.err
	}
	// PendingRefreshStore and RefreshPolicyStore are only available via BusinessStoreBundle
	// (OpenBusinessStores). The non-bundle fallback path leaves them nil — acceptable since
	// this path is only taken when the provider does not implement BusinessStoreOpener,
	// which in practice means unit tests that do not exercise the refresh flow.
	constructed = true
	return sm, nil
}
