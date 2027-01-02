// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package config provides configuration inheritance logic using storage backend queries
package config

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	stewardconfig "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	maintenanceschedule "github.com/cfgis/cfgms/pkg/maintenance/schedule"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// configSourceRouter is the minimal interface that InheritanceResolver requires from
// a ConfigSourceRouter. Defined here (not in pkg/configrouting/interfaces) to avoid
// a circular import: pkg/configrouting/interfaces imports pkg/config for ConfigSourceInfo,
// so pkg/config cannot import pkg/configrouting/interfaces in return.
// The concrete *controllerRouter in pkg/configrouting/providers/controller satisfies this
// interface by duck-typing; no explicit declaration is needed there.
type configSourceRouter interface {
	cfgconfig.ConfigStore
	// SnapshotSources resolves the config source for every tenant in tenantPath atomically.
	SnapshotSources(ctx context.Context, tenantPath []string) (map[string]*ConfigSourceInfo, error)
}

// clusterMembership is the minimal interface InheritanceResolver requires to look up
// which clusters a steward belongs to. Defined locally (same pattern as configSourceRouter)
// to avoid importing features/controller/clusterregistry into pkg/config, which would
// create a circular dependency. The concrete *clusterregistry.Registry in
// features/controller/clusterregistry satisfies this interface by duck-typing.
type clusterMembership interface {
	// MemberClusters returns the sorted cluster names that stewardID belongs to.
	// Returns nil when the steward has no cluster membership.
	MemberClusters(stewardID string) []string
}

// checkedClusterMembership is optionally implemented by a clusterMembership
// that can tell a steward with no cluster membership from one whose membership
// could not be read. The resolver prefers it: a membership read failure fails
// the resolution instead of resolving without the cluster layer, which could
// serve a steward less configuration, or none, because of a storage fault.
type checkedClusterMembership interface {
	// MemberClustersChecked returns the sorted cluster names that stewardID
	// belongs to (nil when it has no cluster membership), or an error when the
	// membership could not be read.
	MemberClustersChecked(ctx context.Context, stewardID string) ([]string, error)
}

// RoleFragment pairs a role's name with its StewardConfig fragment for merge ordering.
// Returned by roleConfigProvider.MatchingRoleFragments, sorted alphabetically by Name
// so that multiple matching roles produce a deterministic merge order.
type RoleFragment struct {
	Name   string
	Config stewardconfig.StewardConfig
}

// roleConfigProvider is the minimal interface InheritanceResolver requires to fetch
// role config fragments that match a steward's DNA + tags. Defined locally (same
// pattern as clusterMembership) to avoid importing features/controller/fleet into
// pkg/config, which would create a circular dependency. The concrete
// *roleConfigAdapter in features/controller/service satisfies this by duck-typing.
type roleConfigProvider interface {
	// MatchingRoleFragments returns the role config fragments whose selectors match
	// stewardID, sorted alphabetically by role name. Returns nil, nil when no roles
	// match. A non-nil error is non-fatal to the caller — the resolver logs and
	// skips the role layer entirely rather than failing resolution.
	MatchingRoleFragments(ctx context.Context, stewardID string) ([]RoleFragment, error)
}

// cfgStoreAsRouter wraps a plain ConfigStore to satisfy configSourceRouter.
// SnapshotSources always returns ConfigSourceTypeController for backward compatibility
// (used by NewInheritanceResolverWithStorageManager which has no router available).
type cfgStoreAsRouter struct {
	cfgconfig.ConfigStore
}

func (s *cfgStoreAsRouter) SnapshotSources(_ context.Context, tenantPath []string) (map[string]*ConfigSourceInfo, error) {
	m := make(map[string]*ConfigSourceInfo, len(tenantPath))
	for _, tid := range tenantPath {
		m[tid] = &ConfigSourceInfo{Type: ConfigSourceTypeController}
	}
	return m, nil
}

// InheritanceResolver handles configuration inheritance across tenant hierarchy
type InheritanceResolver struct {
	configStore     configSourceRouter
	tenantStore     business.TenantStore
	clusterRegistry clusterMembership  // optional; nil means no cluster-policies cascade
	roleProvider    roleConfigProvider // optional; nil means no role-policies cascade
	logger          logging.Logger     // never nil after construction; see log()
	auditManager    *audit.Manager     // optional; nil means posture-downgrade refusals are logged but not audited
	// launcherStore is optional; when set, the launcher declaration is resolved from it
	// alone (see WithLauncherDeclarationStore).
	launcherStore cfgconfig.ConfigStore
}

// log returns the resolver's logger, defaulting to a NoopLogger when the resolver
// was constructed without one (e.g. a zero-value struct in a test). This guarantees
// the cluster cascade can always emit a warning without a nil-pointer panic.
func (ir *InheritanceResolver) log() logging.Logger {
	if ir.logger == nil {
		return logging.NewNoopLogger()
	}
	return ir.logger
}

// WithLogger returns the resolver with logger installed as its warning/error sink.
// Passing nil restores the default (a real stdout logger). Callers use this to route
// inheritance diagnostics (e.g. corrupt cluster-policies documents) into their own
// logging pipeline instead of the process default.
func (ir *InheritanceResolver) WithLogger(logger logging.Logger) *InheritanceResolver {
	if logger == nil {
		logger = logging.NewLogger("info")
	}
	ir.logger = logger
	return ir
}

// WithAuditManager installs m as the sink for security-posture-downgrade audit
// events (Issue #4324): a tenant-hierarchy level that attempts to weaken
// module_trust.mode or relax script_signing relative to its ancestors. Passing
// nil disables audit recording — the refusal is still enforced and still
// logged via WithLogger's sink, only the durable audit trail is skipped. Audit
// recording is optional because InheritanceResolver runs in contexts (e.g. a
// steward-side or test caller) that have no durable audit store to write to.
func (ir *InheritanceResolver) WithAuditManager(m *audit.Manager) *InheritanceResolver {
	ir.auditManager = m
	return ir
}

// WithLauncherDeclarationStore makes store the only source of the launcher declaration
// (steward.upgrade.desired_launcher_version and steward.upgrade.allow_launcher_downgrade;
// ADR-013 Amendment 1, point 4). store is the controller's own config store, the one the
// launcher rollout routes write: it is read whatever config source (git or controller)
// serves the tenant's other settings. With it set, the launcher fields of every document
// the cascade reads through the router, of cluster-policies documents and of role
// fragments are ignored; the declaration is taken from the tenant policy documents of the
// tenant path and the steward's own document in store, with the usual rule (a level that
// declares a version sets the version and the authorization to its own values; the most
// specific declaring level wins; the steward level last). Only the two launcher fields
// of those documents are parsed. A missing document declares nothing; any other read
// error, a document that is not YAML, or either field of the wrong type fails resolution.
// Passing nil restores the default, under which the declaration cascades with the other
// fields.
func (ir *InheritanceResolver) WithLauncherDeclarationStore(store cfgconfig.ConfigStore) *InheritanceResolver {
	ir.launcherStore = store
	return ir
}

// NewInheritanceResolver creates an InheritanceResolver backed by a ConfigSourceRouter.
// Pass a *controllerRouter (or any configSourceRouter implementation) so that
// SnapshotSources is called once per cascade for atomic source resolution.
func NewInheritanceResolver(configStore configSourceRouter, tenantStore business.TenantStore) *InheritanceResolver {
	return &InheritanceResolver{
		configStore: configStore,
		tenantStore: tenantStore,
		logger:      logging.NewLogger("info"),
	}
}

// NewInheritanceResolverWithStorageManager creates an inheritance resolver from a storage
// manager. The underlying ConfigStore is wrapped in a cfgStoreAsRouter adapter that always
// returns ConfigSourceTypeController from SnapshotSources (backward-compatible default).
// Prefer NewInheritanceResolver with a real ConfigSourceRouter for production deployments.
func NewInheritanceResolverWithStorageManager(storageManager *interfaces.StorageManager) *InheritanceResolver {
	return &InheritanceResolver{
		configStore: &cfgStoreAsRouter{ConfigStore: storageManager.GetConfigStore()},
		tenantStore: storageManager.GetTenantStore(),
		logger:      logging.NewLogger("info"),
	}
}

// NewInheritanceResolverWithClusters creates an InheritanceResolver with a cluster
// membership provider wired in. When registry is non-nil, ResolveConfiguration applies
// cluster-policies configs after the tenant hierarchy and before device-level config.
// Pass nil for registry to get byte-identical behavior to NewInheritanceResolver.
func NewInheritanceResolverWithClusters(configStore configSourceRouter, tenantStore business.TenantStore, registry clusterMembership) *InheritanceResolver {
	return &InheritanceResolver{
		configStore:     configStore,
		tenantStore:     tenantStore,
		clusterRegistry: registry,
		logger:          logging.NewLogger("info"),
	}
}

// NewInheritanceResolverWithRoles creates an InheritanceResolver with both a cluster
// membership provider and a role config provider wired in. Pass nil for either to
// disable that cascade layer. Role fragments are applied after cluster-policies and
// before device-level config (precedence order: cluster < role < device).
func NewInheritanceResolverWithRoles(configStore configSourceRouter, tenantStore business.TenantStore, registry clusterMembership, roles roleConfigProvider) *InheritanceResolver {
	return &InheritanceResolver{
		configStore:     configStore,
		tenantStore:     tenantStore,
		clusterRegistry: registry,
		roleProvider:    roles,
		logger:          logging.NewLogger("info"),
	}
}

// EffectiveConfiguration represents the final configuration after inheritance
type EffectiveConfiguration struct {
	StewardID   string                        `json:"steward_id"`
	TenantID    string                        `json:"tenant_id"`
	Config      *stewardconfig.StewardConfig  `json:"config"`
	Sources     map[string]*InheritanceSource `json:"sources"` // Tracks source of each configuration element
	GeneratedAt time.Time                     `json:"generated_at"`
}

// InheritanceSource tracks where a configuration element came from
type InheritanceSource struct {
	Level      int       `json:"level"` // 0=MSP, 1=Client, 2=Group, 3=Device
	TenantID   string    `json:"tenant_id"`
	ConfigName string    `json:"config_name"`
	Version    int64     `json:"version"`
	UpdatedAt  time.Time `json:"updated_at"`
	Source     string    `json:"source"` // Description of the source
}

// InheritanceLevel represents the hierarchy levels in multi-tenant configuration
type InheritanceLevel int

const (
	LevelMSP    InheritanceLevel = 0 // MSP-wide policies
	LevelClient InheritanceLevel = 1 // Client-specific overrides
	LevelGroup  InheritanceLevel = 2 // Group configurations
	LevelDevice InheritanceLevel = 3 // Device-specific configurations
)

// ResolveConfiguration resolves configuration with full tenant hierarchy inheritance.
// SnapshotSources is called once before the cascade loop so that every level in the
// hierarchy uses the same generation of source routing decisions — preventing a
// mid-cascade source redirect from causing partial data from two different stores.
func (ir *InheritanceResolver) ResolveConfiguration(ctx context.Context, tenantID, stewardID string) (*EffectiveConfiguration, error) {
	if err := ir.authorizeTenant(ctx, tenantID); err != nil {
		return nil, err
	}

	// Get tenant hierarchy path
	tenantPath, err := ir.getTenantPath(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve tenant hierarchy: %w", err)
	}

	// Snapshot all config sources atomically before entering the cascade loop.
	sourcesSnapshot, err := ir.configStore.SnapshotSources(ctx, tenantPath)
	if err != nil {
		return nil, fmt.Errorf("failed to snapshot config sources: %w", err)
	}

	// Initialize effective configuration
	effective := &EffectiveConfiguration{
		StewardID:   stewardID,
		TenantID:    tenantID,
		Config:      &stewardconfig.StewardConfig{},
		Sources:     make(map[string]*InheritanceSource),
		GeneratedAt: time.Now(),
	}

	// Apply configurations from MSP level down to device level using the pre-snapshotted sources.
	for level, currentTenantID := range tenantPath {
		source := sourcesSnapshot[currentTenantID]
		if err := ir.applyConfigurationLevel(ctx, effective, currentTenantID, stewardID, level, source); err != nil {
			return nil, fmt.Errorf("failed to apply configuration at level %d (tenant %s): %w", level, currentTenantID, err)
		}
	}

	// Apply cluster-policies after tenant hierarchy and before device config.
	if err := ir.applyClusterLayer(ctx, effective, tenantID, stewardID); err != nil {
		return nil, err
	}

	if err := ir.applyRoleLayer(ctx, effective, tenantID, stewardID); err != nil {
		return nil, err
	}

	// Apply device-specific configuration last (highest priority), then the launcher
	// declaration when it has its own store.
	if err := ir.applyFinalLevels(ctx, effective, tenantPath, tenantID, stewardID); err != nil {
		return nil, err
	}

	return effective, nil
}

// applyFinalLevels applies the steward's own document, then, when the resolver has a
// launcher declaration store, the launcher declaration resolved from it.
func (ir *InheritanceResolver) applyFinalLevels(ctx context.Context, effective *EffectiveConfiguration, tenantPath []string, tenantID, stewardID string) error {
	if err := ir.applyDeviceConfiguration(ctx, effective, tenantID, stewardID); err != nil {
		return fmt.Errorf("failed to apply device configuration: %w", err)
	}
	if ir.launcherStore == nil {
		return nil
	}
	if err := ir.applyLauncherDeclaration(ctx, effective, tenantPath, tenantID, stewardID); err != nil {
		return fmt.Errorf("failed to resolve launcher declaration: %w", err)
	}
	return nil
}

// Sources keys of the launcher declaration.
const (
	launcherVersionSourceKey = "steward.upgrade.desired_launcher_version"
	launcherAllowSourceKey   = "steward.upgrade.allow_launcher_downgrade"
)

// applyLauncherDeclaration replaces the launcher declaration the cascade produced with
// the one resolved from ir.launcherStore (see WithLauncherDeclarationStore): the tenant
// policy documents of tenantPath, root first, then the steward's own document.
func (ir *InheritanceResolver) applyLauncherDeclaration(ctx context.Context, effective *EffectiveConfiguration, tenantPath []string, tenantID, stewardID string) error {
	effective.Config.Steward.Upgrade.DesiredLauncherVersion = ""
	effective.Config.Steward.Upgrade.AllowLauncherDowngrade = false
	delete(effective.Sources, launcherVersionSourceKey)
	delete(effective.Sources, launcherAllowSourceKey)

	for depth, currentTenantID := range tenantPath {
		level := TenantLevelForDepth(depth)
		key, ok := TenantLevelConfigKey(level, currentTenantID)
		if !ok {
			continue
		}
		if err := ir.applyLauncherDeclarationDocument(ctx, effective, key, func(entry *cfgconfig.ConfigEntry) *InheritanceSource {
			return tenantLevelSource(int(level), currentTenantID, key, entry)
		}); err != nil {
			return err
		}
	}
	if stewardID == "" {
		return nil // a tenant-only resolution has no steward document
	}
	key := stewardDocumentKey(tenantID, stewardID)
	return ir.applyLauncherDeclarationDocument(ctx, effective, key, func(entry *cfgconfig.ConfigEntry) *InheritanceSource {
		return deviceSource(tenantID, stewardID, entry)
	})
}

// applyLauncherDeclarationDocument applies the launcher declaration of the document
// stored under key in ir.launcherStore, attributing it to source(entry). A missing
// document declares nothing.
func (ir *InheritanceResolver) applyLauncherDeclarationDocument(ctx context.Context, effective *EffectiveConfiguration, key *cfgconfig.ConfigKey, source func(*cfgconfig.ConfigEntry) *InheritanceSource) error {
	entry, err := ir.launcherStore.GetConfig(ctx, key)
	if err != nil {
		if errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return nil
		}
		return fmt.Errorf("failed to read launcher declaration from %s/%s for tenant %q: %w", key.Namespace, key.Name, key.TenantID, err)
	}
	var doc launcherDeclarationDocument
	if err := yaml.Unmarshal(entry.Data, &doc); err != nil {
		return fmt.Errorf("failed to parse launcher declaration in %s/%s for tenant %q: %w", key.Namespace, key.Name, key.TenantID, err)
	}
	applyUpgradeSettings(effective, stewardconfig.UpgradeConfig{
		DesiredLauncherVersion: doc.Steward.Upgrade.DesiredLauncherVersion,
		AllowLauncherDowngrade: doc.Steward.Upgrade.AllowLauncherDowngrade,
	}, source(entry))
	return nil
}

// launcherDeclarationDocument is the part of a steward config document the launcher
// declaration store is read for, with the yaml keys of stewardconfig.StewardConfig. Only
// these two fields are parsed, so a field of the wrong type elsewhere in the document
// does not fail resolution; a document that is not YAML, or that holds either field
// with the wrong type, still does.
type launcherDeclarationDocument struct {
	Steward struct {
		Upgrade struct {
			DesiredLauncherVersion string `yaml:"desired_launcher_version"`
			AllowLauncherDowngrade bool   `yaml:"allow_launcher_downgrade"`
		} `yaml:"upgrade"`
	} `yaml:"steward"`
}

// stewardDocumentKey is the key of a steward's own (device-level) config document.
func stewardDocumentKey(tenantID, stewardID string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "stewards", Name: stewardID}
}

// tenantLevelSource attributes a field to the tenant policy document entry, stored
// under key at the given hierarchy level.
func tenantLevelSource(level int, tenantID string, key *cfgconfig.ConfigKey, entry *cfgconfig.ConfigEntry) *InheritanceSource {
	return &InheritanceSource{
		Level:      level,
		TenantID:   tenantID,
		ConfigName: key.Name,
		Version:    entry.Version,
		UpdatedAt:  entry.UpdatedAt,
		Source:     fmt.Sprintf("Level %d (%s)", level, key.Namespace),
	}
}

// deviceSource attributes a field to the steward's own document entry.
func deviceSource(tenantID, stewardID string, entry *cfgconfig.ConfigEntry) *InheritanceSource {
	return &InheritanceSource{
		Level:      int(LevelDevice),
		TenantID:   tenantID,
		ConfigName: stewardID,
		Version:    entry.Version,
		UpdatedAt:  entry.UpdatedAt,
		Source:     "Device Configuration",
	}
}

// getTenantPath returns the tenant hierarchy path from root to the specified tenant
func (ir *InheritanceResolver) getTenantPath(ctx context.Context, tenantID string) ([]string, error) {
	return ir.tenantStore.GetTenantPath(ctx, tenantID)
}

// authorizeTenant answers "may this caller resolve configuration for tenantID"
// (Issue #4340). Configuration inheritance walks only tenantID's own ancestor
// chain (getTenantPath), so nothing here ever reads a sibling's data by
// construction — but without this check, any caller could still pass an
// arbitrary tenantID (a sibling, or an ancestor outside its own subtree) and
// have this resolver walk and return that tenant's effective configuration.
//
// This check only fires when ctx carries an explicit ctxkeys.TenantScope — set
// by the HTTP API's authentication middleware. Internal/data-plane callers
// (e.g. the steward gRPC sync path) do not set it and perform their own
// tenant-containment check upstream against a server-resolved tenant, so an
// absent scope here is not fail-open for those paths — it is simply out of
// this check's jurisdiction. A present tenant scope is fail-closed: it must
// equal or be an ancestor of tenantID's subtree. Root scope always allows.
func (ir *InheritanceResolver) authorizeTenant(ctx context.Context, tenantID string) error {
	scope, ok := ctx.Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if !ok || scope.IsUnset() {
		return nil
	}
	if scope.IsRoot() {
		return nil
	}
	if scope.IsTenant() && scope.Path() != "" &&
		(tenantID == scope.Path() || strings.HasPrefix(tenantID, scope.Path()+"/")) {
		return nil
	}
	return fmt.Errorf("tenant %q is outside the caller's authorized scope", tenantID)
}

// tenantLeafName returns the document name for a tenant-level config. Tenant IDs
// may be path-style ("fleet-root/fleet-child-a"), but a document name is a single
// path-safe leaf and the document is already scoped by its ConfigKey.TenantID, so
// the last path segment names it.
func tenantLeafName(tenantID string) string {
	if i := strings.LastIndex(tenantID, "/"); i >= 0 {
		return tenantID[i+1:]
	}
	return tenantID
}

// TenantLevelForDepth maps a tenant's depth in the hierarchy (0 = root) to the
// InheritanceLevel whose policy document it carries. Depths 2 and deeper share
// LevelGroup. The resolver and every writer of tenant-level documents use it so
// both sides derive the same ConfigKey. A negative depth has no level and maps to
// an InheritanceLevel that TenantLevelConfigKey rejects.
func TenantLevelForDepth(depth int) InheritanceLevel {
	if depth >= int(LevelGroup) {
		return LevelGroup
	}
	return InheritanceLevel(depth)
}

// TenantLevelConfigKey returns the ConfigKey of the policy document for a tenant at
// the given hierarchy level. It is the single naming rule shared by the inheritance
// reader and every writer of tenant-level documents, so a document is always saved
// where resolution reads it. ok is false for levels that have no tenant document.
func TenantLevelConfigKey(level InheritanceLevel, tenantID string) (key *cfgconfig.ConfigKey, ok bool) {
	switch level {
	case LevelMSP:
		return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "msp-policies", Name: "global"}, true
	case LevelClient:
		return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "client-policies", Name: tenantLeafName(tenantID)}, true
	case LevelGroup:
		return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "group-policies", Name: fmt.Sprintf("%s-groups", tenantLeafName(tenantID))}, true
	default:
		return nil, false
	}
}

// applyConfigurationLevel applies configuration from a specific hierarchy level.
// source is the pre-snapshotted ConfigSourceInfo for this tenant, resolved once by
// ResolveConfiguration before the cascade loop. In Phase 1 the router always returns
// ConfigSourceTypeController so the configStore.GetConfig call below routes there;
// Phase 2 (Story C) will use source.Type to dispatch to a git store.
func (ir *InheritanceResolver) applyConfigurationLevel(ctx context.Context, effective *EffectiveConfiguration, tenantID, stewardID string, level int, source *ConfigSourceInfo) error {
	// level arrives as the tenant's depth; map it so deep tenants use the group level.
	_ = source // Phase 1: routing handled internally by configStore (always controller)
	level = int(TenantLevelForDepth(level))
	configKey, ok := TenantLevelConfigKey(InheritanceLevel(level), tenantID)
	if !ok {
		return nil // Skip unknown levels
	}
	configEntry, err := ir.configStore.GetConfig(ctx, configKey)
	if err != nil {
		// Only a genuinely absent document means "no config at this level";
		// any other error must not let the level silently drop out.
		if errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return nil
		}
		return fmt.Errorf("failed to read configuration at level %d for tenant %q: %w", level, tenantID, err)
	}

	// Parse the configuration
	var levelConfig stewardconfig.StewardConfig
	if err := yaml.Unmarshal(configEntry.Data, &levelConfig); err != nil {
		return fmt.Errorf("failed to parse configuration at level %d: %w", level, err)
	}

	// Apply configuration using declarative merging (named resources replace entirely)
	ir.applyConfigurationWithSource(ctx, effective, &levelConfig, tenantLevelSource(level, tenantID, configKey, configEntry))

	return nil
}

// clusterReadError marks a storage read failure (as opposed to a parse failure) of a
// cluster-policies document. Resolution fails closed on it: a storage fault must not
// silently drop cluster policies.
type clusterReadError struct{ err error }

func (e *clusterReadError) Error() string { return e.err.Error() }
func (e *clusterReadError) Unwrap() error { return e.err }

// applyClusterConfiguration looks up cluster-policies/<clusterName> for the given tenant
// and merges it into effective. Missing cluster configs are non-fatal (same as missing
// tenant-level configs in applyConfigurationLevel). The config key uses the device's own
// tenantID so that cluster membership is scoped to the device's tenant, not any ancestor.
func (ir *InheritanceResolver) applyClusterConfiguration(ctx context.Context, effective *EffectiveConfiguration, tenantID, clusterName string) error {
	configKey := &cfgconfig.ConfigKey{
		TenantID:  tenantID,
		Namespace: "cluster-policies",
		Name:      clusterName,
	}

	configEntry, err := ir.configStore.GetConfig(ctx, configKey)
	if err != nil {
		// No cluster-policies document for this cluster is non-fatal; other errors are reported.
		if errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return nil
		}
		return fmt.Errorf("failed to read cluster configuration for %q: %w", clusterName, &clusterReadError{err: err})
	}

	var clusterConfig stewardconfig.StewardConfig
	if err := yaml.Unmarshal(configEntry.Data, &clusterConfig); err != nil {
		return fmt.Errorf("failed to parse cluster configuration for %q: %w", clusterName, err)
	}

	inheritSrc := &InheritanceSource{
		Level:      int(LevelGroup) + 1, // between Group(2) and Device(3) in merge order
		TenantID:   tenantID,
		ConfigName: clusterName,
		Version:    configEntry.Version,
		UpdatedAt:  configEntry.UpdatedAt,
		Source:     fmt.Sprintf("Cluster (cluster-policies/%s)", clusterName),
	}

	ir.applyConfigurationWithSource(ctx, effective, &clusterConfig, inheritSrc)
	return nil
}

// applyRoleFragment merges a single role config fragment into effective. The
// InheritanceSource level (LevelGroup+2) places role fragments between
// cluster-policies (LevelGroup+1) and device-level (LevelDevice) in source metadata.
func (ir *InheritanceResolver) applyRoleFragment(ctx context.Context, effective *EffectiveConfiguration, tenantID string, frag RoleFragment) {
	inheritSrc := &InheritanceSource{
		Level:      int(LevelGroup) + 2, // between cluster-policies and device in merge order
		TenantID:   tenantID,
		ConfigName: frag.Name,
		Source:     fmt.Sprintf("Role (role-policies/%s)", frag.Name),
	}
	ir.applyConfigurationWithSource(ctx, effective, &frag.Config, inheritSrc)
}

// applyClusterLayer applies the cluster-policies of every cluster stewardID
// belongs to. Cluster membership is a device-level concept: the config key uses
// tenantID (the device's own tenant), not any ancestor tenantID of the
// hierarchy. A membership that cannot be read fails resolution (see
// checkedClusterMembership); a membership source without that check is
// trusted as read.
func (ir *InheritanceResolver) applyClusterLayer(ctx context.Context, effective *EffectiveConfiguration, tenantID, stewardID string) error {
	if ir.clusterRegistry == nil {
		return nil
	}
	clusterNames, err := ir.memberClusters(ctx, stewardID)
	if err != nil {
		ir.log().WarnCtx(ctx, "failed to read cluster membership; failing resolution",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("failed to resolve cluster membership for steward: %w", err)
	}
	for _, clusterName := range clusterNames {
		if err := ir.applyClusterConfiguration(ctx, effective, tenantID, clusterName); err != nil {
			// A storage read failure fails closed: continuing would silently drop policies.
			var readErr *clusterReadError
			if errors.As(err, &readErr) {
				return fmt.Errorf("failed to resolve cluster-policies for steward: %w", err)
			}
			// Non-fatal: parse failure for one cluster must not block others.
			// Missing cluster config is already silently skipped inside applyClusterConfiguration,
			// so an error here signals a corrupt document that must be surfaced, not swallowed.
			ir.log().WarnCtx(ctx, "skipping cluster-policies config for cluster; treating as no membership",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"tenant_id", logging.SanitizeLogValue(tenantID),
				"cluster", logging.SanitizeLogValue(clusterName),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	return nil
}

// memberClusters returns the clusters stewardID belongs to, through
// MemberClustersChecked when the membership source implements it.
func (ir *InheritanceResolver) memberClusters(ctx context.Context, stewardID string) ([]string, error) {
	if checked, ok := ir.clusterRegistry.(checkedClusterMembership); ok {
		return checked.MemberClustersChecked(ctx, stewardID)
	}
	return ir.clusterRegistry.MemberClusters(stewardID), nil
}

// applyRoleLayer applies role-policies after cluster-policies and before device config.
// Each role whose selector matches this steward contributes a config fragment.
// Fragments are applied in alphabetical role-name order so multiple matching
// roles produce a deterministic merge (later name overrides earlier for the same
// resource). A role fragment can carry security posture or required modules, so a
// failed role lookup fails closed: resolving without the role layer would silently
// serve a steward a config missing them.
func (ir *InheritanceResolver) applyRoleLayer(ctx context.Context, effective *EffectiveConfiguration, tenantID, stewardID string) error {
	if ir.roleProvider == nil {
		return nil
	}
	fragments, err := ir.roleProvider.MatchingRoleFragments(ctx, stewardID)
	if err != nil {
		stewardID = strings.ReplaceAll(stewardID, "\n", "_")
		stewardID = strings.ReplaceAll(stewardID, "\r", "_")
		tenantID = strings.ReplaceAll(tenantID, "\n", "_")
		tenantID = strings.ReplaceAll(tenantID, "\r", "_")
		ir.log().WarnCtx(ctx, "failed to read role-policies; failing resolution",
			"steward_id", stewardID,
			"tenant_id", tenantID,
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("failed to resolve role-policies for steward: %w", err)
	}
	for _, frag := range fragments {
		ir.applyRoleFragment(ctx, effective, tenantID, frag)
	}
	return nil
}

// applyDeviceConfiguration applies device-specific configuration
func (ir *InheritanceResolver) applyDeviceConfiguration(ctx context.Context, effective *EffectiveConfiguration, tenantID, stewardID string) error {
	configEntry, err := ir.configStore.GetConfig(ctx, stewardDocumentKey(tenantID, stewardID))
	if err != nil {
		if errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return nil
		}
		return fmt.Errorf("failed to read device configuration for %q: %w", stewardID, err)
	}

	// Parse the configuration
	var deviceConfig stewardconfig.StewardConfig
	if err := yaml.Unmarshal(configEntry.Data, &deviceConfig); err != nil {
		return fmt.Errorf("failed to parse device configuration: %w", err)
	}

	// Apply device configuration (highest priority)
	ir.applyConfigurationWithSource(ctx, effective, &deviceConfig, deviceSource(tenantID, stewardID, configEntry))

	return nil
}

// applyConfigurationWithSource applies configuration and tracks inheritance sources
func (ir *InheritanceResolver) applyConfigurationWithSource(ctx context.Context, effective *EffectiveConfiguration, config *stewardconfig.StewardConfig, source *InheritanceSource) {
	// Initialize effective config if needed
	if effective.Config == nil {
		effective.Config = &stewardconfig.StewardConfig{
			Resources: []stewardconfig.ResourceConfig{},
			Modules:   make(map[string]string),
		}
	}

	// Apply resources using declarative merging (named resources replace
	// entirely), PRESERVING declaration order. Inter-resource ordering is
	// load-bearing for dependency chains: a vSwitch must be created before the
	// VM that attaches to it, and on teardown the VM must be deleted before its
	// vSwitch (Hyper-V refuses to remove a switch still in use by a running VM).
	// The steward executor applies resources in slice order, so rebuilding the
	// slice from a Go map here (whose iteration order is randomised) made those
	// chains converge in a non-deterministic order and fail intermittently —
	// e.g. a delete cycle attempting Remove-VMSwitch before the VM was removed.
	// A child config that overrides a base resource keeps the base resource's
	// position; genuinely new resources append in declaration order.
	indexByName := make(map[string]int, len(effective.Config.Resources)+len(config.Resources))
	merged := make([]stewardconfig.ResourceConfig, 0, len(effective.Config.Resources)+len(config.Resources))
	upsert := func(resource stewardconfig.ResourceConfig) {
		if i, ok := indexByName[resource.Name]; ok {
			merged[i] = resource // override in place, preserving position
			return
		}
		indexByName[resource.Name] = len(merged)
		merged = append(merged, resource)
	}
	for _, resource := range effective.Config.Resources {
		upsert(resource)
	}
	for _, resource := range config.Resources {
		upsert(resource)
		effective.Sources[fmt.Sprintf("resource.%s", resource.Name)] = source
	}
	effective.Config.Resources = merged

	// Apply steward settings
	if config.Steward.ID != "" {
		effective.Config.Steward.ID = config.Steward.ID
		effective.Sources["steward.id"] = source
	}

	if len(config.Steward.ModulePaths) > 0 {
		effective.Config.Steward.ModulePaths = config.Steward.ModulePaths
		effective.Sources["steward.module_paths"] = source
	}

	// ConvergeInterval and DriftMode are scalar steward settings that follow
	// the same later-overrides-earlier rule as ID/ModulePaths. Without
	// this, a cascade-enabled tenant loses the configured interval and the
	// steward falls back to its 30-minute default — breaking drift-correction
	// SLAs inside any tenant hierarchy.
	if config.Steward.ConvergeInterval != "" {
		effective.Config.Steward.ConvergeInterval = config.Steward.ConvergeInterval
		effective.Sources["steward.converge_interval"] = source
	}

	if config.Steward.DriftMode != "" {
		effective.Config.Steward.DriftMode = config.Steward.DriftMode
		effective.Sources["steward.drift_mode"] = source
	}
	// ModuleDriftModes merge per key: a child overrides only the modules it names.
	if len(config.Steward.ModuleDriftModes) > 0 {
		// Copy before writing so the merge never mutates a map owned by an earlier level.
		merged := make(map[string]stewardconfig.DriftMode, len(effective.Config.Steward.ModuleDriftModes)+len(config.Steward.ModuleDriftModes))
		for module, mode := range effective.Config.Steward.ModuleDriftModes {
			merged[module] = mode
		}
		effective.Config.Steward.ModuleDriftModes = merged
	}
	for module, mode := range config.Steward.ModuleDriftModes {
		effective.Config.Steward.ModuleDriftModes[module] = mode
		effective.Sources["steward.module_drift_modes."+module] = source
	}

	applyUpgradeSettings(effective, config.Steward.Upgrade, source)

	// Apply logging settings
	if config.Steward.Logging.Level != "" {
		effective.Config.Steward.Logging.Level = config.Steward.Logging.Level
		effective.Sources["steward.logging.level"] = source
	}

	// Apply error handling settings
	if config.Steward.ErrorHandling.ModuleLoadFailure != "" {
		effective.Config.Steward.ErrorHandling.ModuleLoadFailure = config.Steward.ErrorHandling.ModuleLoadFailure
		effective.Sources["steward.error_handling.module_load_failure"] = source
	}

	if config.Steward.ErrorHandling.ResourceFailure != "" {
		effective.Config.Steward.ErrorHandling.ResourceFailure = config.Steward.ErrorHandling.ResourceFailure
		effective.Sources["steward.error_handling.resource_failure"] = source
	}

	if config.Steward.ErrorHandling.ConfigurationError != "" {
		effective.Config.Steward.ErrorHandling.ConfigurationError = config.Steward.ErrorHandling.ConfigurationError
		effective.Sources["steward.error_handling.configuration_error"] = source
	}

	if config.Steward.TenantDefaultTimezone != "" {
		effective.Config.Steward.TenantDefaultTimezone = config.Steward.TenantDefaultTimezone
		effective.Sources["steward.tenant_default_timezone"] = source
	}

	if config.Steward.RebootWindow != nil {
		effective.Config.Steward.RebootWindow = config.Steward.RebootWindow
		effective.Sources["steward.reboot_window"] = source
	}

	// ScriptSigning and ModuleTrust are steward security posture (Issue #4324,
	// CLAUDE.md threat model): a descendant tenant may tighten either but never
	// loosen it. MergeScriptSigningConfig enforces the script_signing
	// tightening-only rule; module_trust enforces the same for Mode, with an
	// explicit authorize_downgrade escape hatch (mirroring the more-permissive-
	// wins precedent of Upgrade.AllowDowngrade above) for an intentional
	// relaxation. AdditionalPublishers follows the same rule: a level declaring a
	// publisher absent from the accumulated list (widening trust) is refused
	// unless it sets authorize_downgrade; a subset is applied freely. An empty
	// accumulated list exempts only the root (MSP) level. A refused transition keeps the already-accumulated (stronger)
	// value rather than failing the whole cascade, so the rest of this level's
	// config still applies — the config push itself is refused, not the entire
	// resolution.
	if scriptSigningDeclared(config.Steward.ScriptSigning) {
		merged, err := stewardconfig.MergeScriptSigningConfig(effective.Config.Steward.ScriptSigning, config.Steward.ScriptSigning)
		if err != nil {
			ir.refusePostureDowngrade(ctx, config, source, "script_signing", err)
		} else {
			effective.Config.Steward.ScriptSigning = merged
			effective.Sources["steward.script_signing"] = source
		}
	}

	if config.Steward.ModuleTrust.Mode != "" {
		prevMode := effective.Config.Steward.ModuleTrust.Mode
		isDowngrade := prevMode != "" && stewardconfig.ModuleTrustModeLevel(config.Steward.ModuleTrust.Mode) < stewardconfig.ModuleTrustModeLevel(prevMode)
		if isDowngrade && !config.Steward.ModuleTrust.AuthorizeDowngrade {
			err := fmt.Errorf("module_trust mode downgrade from %q to %q refused: set authorize_downgrade to permit", prevMode, config.Steward.ModuleTrust.Mode)
			ir.refusePostureDowngrade(ctx, config, source, "module_trust", err)
		} else {
			if isDowngrade {
				ir.recordPostureDowngradeAuthorized(ctx, config, source, "module_trust")
			}
			effective.Config.Steward.ModuleTrust.Mode = config.Steward.ModuleTrust.Mode
			effective.Sources["steward.module_trust.mode"] = source
		}
	}

	if len(config.Steward.ModuleTrust.AdditionalPublishers) > 0 {
		prev := effective.Config.Steward.ModuleTrust.AdditionalPublishers
		added := 0
		for _, p := range config.Steward.ModuleTrust.AdditionalPublishers {
			if !slices.Contains(prev, p) {
				added++
			}
		}
		// An empty accumulated list exempts only the root level; a descendant
		// that is first to declare publishers is still gated (fail closed).
		widens := added > 0 && (len(prev) > 0 || source.Level != int(LevelMSP))
		if widens && !config.Steward.ModuleTrust.AuthorizeDowngrade {
			err := fmt.Errorf("module_trust additional_publishers change adding %d publisher(s) not trusted by an ancestor refused: set authorize_downgrade to permit", added)
			ir.refusePostureDowngrade(ctx, config, source, "module_trust", err)
		} else {
			if widens {
				ir.recordPostureDowngradeAuthorized(ctx, config, source, "module_trust")
			}
			effective.Config.Steward.ModuleTrust.AdditionalPublishers = config.Steward.ModuleTrust.AdditionalPublishers
			effective.Sources["steward.module_trust.additional_publishers"] = source
		}
	}

	// Apply module mappings
	if effective.Config.Modules == nil {
		effective.Config.Modules = make(map[string]string)
	}

	for moduleName, modulePath := range config.Modules {
		effective.Config.Modules[moduleName] = modulePath
		effective.Sources[fmt.Sprintf("modules.%s", moduleName)] = source
	}

	// Apply required_modules: a level's declaration of a module replaces an
	// ancestor's declaration of the same name (so a child pins its own exact
	// version), and distinct modules accumulate down the chain. Declaration
	// order is kept. The module-bundle fetch authorizes a steward against this
	// effective list, so a level's requirement must not be dropped by the merge.
	for _, req := range config.RequiredModules {
		replaced := false
		for i := range effective.Config.RequiredModules {
			if effective.Config.RequiredModules[i].Name == req.Name {
				effective.Config.RequiredModules[i] = req
				replaced = true
				break
			}
		}
		if !replaced {
			effective.Config.RequiredModules = append(effective.Config.RequiredModules, req)
		}
		effective.Sources[fmt.Sprintf("required_modules.%s", req.Name)] = source
	}
}

// applyUpgradeSettings carries the steward upgrade settings of one inheritance
// level into the effective configuration, so MSP-level upgrade policy
// propagates to child stewards.
func applyUpgradeSettings(effective *EffectiveConfiguration, upgrade stewardconfig.UpgradeConfig, source *InheritanceSource) {
	if upgrade.DesiredVersion != "" {
		effective.Config.Steward.Upgrade.DesiredVersion = upgrade.DesiredVersion
		effective.Sources["steward.upgrade.desired_version"] = source
	}
	// allow_downgrade uses "more-permissive-wins" semantics (a child cannot
	// revoke a parent-granted permission within a single inheritance pass).
	// This matches the existing bool-inheritance pattern in this function and
	// is intentional: MSPs opt tenants into downgrade by setting it true;
	// steward-level override is not supported for this field.
	if upgrade.AllowDowngrade {
		effective.Config.Steward.Upgrade.AllowDowngrade = true
		effective.Sources["steward.upgrade.allow_downgrade"] = source
	}
	// The launcher's downgrade authorization belongs to the declaration
	// (ADR-013 Amendment 1): a level that declares a launcher version sets both
	// the version and the effective authorization to its own value, so a parent's
	// allow_launcher_downgrade never authorizes a child's declared version. A
	// level that declares no launcher version changes neither.
	if upgrade.DesiredLauncherVersion != "" {
		effective.Config.Steward.Upgrade.DesiredLauncherVersion = upgrade.DesiredLauncherVersion
		effective.Config.Steward.Upgrade.AllowLauncherDowngrade = upgrade.AllowLauncherDowngrade
		effective.Sources[launcherVersionSourceKey] = source
		effective.Sources[launcherAllowSourceKey] = source
	}
}

// scriptSigningDeclared reports whether a level's config actually sets any
// script_signing field, so applyConfigurationWithSource does not attribute an
// inheritance source (or re-run the merge guard) for a level that never
// mentioned script_signing at all. TrustedKeys makes the type non-comparable
// with ==, hence the explicit field check.
func scriptSigningDeclared(c stewardconfig.ScriptSigningConfig) bool {
	return c.Policy != "" || c.TrustMode != "" || len(c.TrustedKeys) > 0 || c.AllowPublicCA || c.RequireSignedAdhoc
}

// cfgDeclaredResourceID returns the resource id declared by the configuration
// itself (steward:<cfg.Steward.ID>), falling back to the inheritance source's
// config name when the level doesn't declare a steward ID (e.g. an MSP- or
// client-wide policy fragment). This is deliberately never a live/runtime
// value such as a reported hostname — see Issue #4324 Implementation Notes.
func cfgDeclaredResourceID(cfg *stewardconfig.StewardConfig, source *InheritanceSource) string {
	if cfg.Steward.ID != "" {
		return "steward:" + cfg.Steward.ID
	}
	return "steward:" + source.ConfigName
}

// refusePostureDowngrade logs and audits a security-posture transition that
// applyConfigurationWithSource refused because it would weaken module_trust or
// script_signing without explicit authorization (Issue #4324).
func (ir *InheritanceResolver) refusePostureDowngrade(ctx context.Context, cfg *stewardconfig.StewardConfig, source *InheritanceSource, setting string, cause error) {
	resourceID := cfgDeclaredResourceID(cfg, source)
	// resourceID and source.Source are config-store-derived (the tenant-supplied
	// steward ID / config name), and cause wraps them back out, so all three are
	// sanitized before they reach the log line — CLAUDE.md requires
	// SanitizeLogValue for error values unconditionally.
	ir.log().WarnCtx(ctx, "security posture downgrade refused",
		"setting", setting,
		"resource_id", logging.SanitizeLogValue(resourceID),
		"source", logging.SanitizeLogValue(source.Source),
		"error", logging.SanitizeLogValue(cause.Error()))
	ir.recordPostureAuditEvent(ctx, resourceID, setting, source, business.AuditResultDenied, cause.Error())
}

// recordPostureDowngradeAuthorized audits a security-posture downgrade that was
// permitted because the level explicitly set authorize_downgrade (Issue #4324).
func (ir *InheritanceResolver) recordPostureDowngradeAuthorized(ctx context.Context, cfg *stewardconfig.StewardConfig, source *InheritanceSource, setting string) {
	resourceID := cfgDeclaredResourceID(cfg, source)
	ir.recordPostureAuditEvent(ctx, resourceID, setting, source, business.AuditResultSuccess,
		"downgrade explicitly authorized via authorize_downgrade")
}

// recordPostureAuditEvent writes a security_event audit entry via the optional
// auditManager (nil when the resolver was constructed without WithAuditManager,
// e.g. a steward-side or test caller with no durable audit store — see
// WithAuditManager's doc comment).
func (ir *InheritanceResolver) recordPostureAuditEvent(ctx context.Context, resourceID, setting string, source *InheritanceSource, result business.AuditResult, message string) {
	if ir.auditManager == nil {
		return
	}
	builder := audit.NewEventBuilder().
		Tenant(source.TenantID).
		Type(business.AuditEventSecurityEvent).
		Action("steward_config.security_posture_downgrade").
		User(audit.SystemUserID, business.AuditUserTypeSystem).
		Resource("steward_config", resourceID, resourceID).
		Result(result).
		Detail("setting", setting).
		Detail("source", source.Source).
		Detail("message", message)
	if err := ir.auditManager.RecordEvent(ctx, builder); err != nil {
		// err carries the tainted resourceID and tenant back out of RecordEvent.
		ir.log().WarnCtx(ctx, "failed to record security posture audit event", "setting", setting, "error", logging.SanitizeLogValue(err.Error()))
	}
}

// GetConfigurationSource returns the inheritance source for a specific configuration element
func (ir *InheritanceResolver) GetConfigurationSource(ctx context.Context, tenantID, stewardID, configPath string) (*InheritanceSource, error) {
	effective, err := ir.ResolveConfiguration(ctx, tenantID, stewardID)
	if err != nil {
		return nil, err
	}

	source, exists := effective.Sources[configPath]
	if !exists {
		return nil, fmt.Errorf("configuration path '%s' not found", configPath)
	}

	return source, nil
}

// ValidateInheritance validates that the inheritance chain is consistent
func (ir *InheritanceResolver) ValidateInheritance(ctx context.Context, tenantID, stewardID string) (*InheritanceValidationResult, error) {
	result := &InheritanceValidationResult{
		Valid:    true,
		Issues:   []string{},
		Warnings: []string{},
	}

	// Resolve configuration to check for issues
	effective, err := ir.ResolveConfiguration(ctx, tenantID, stewardID)
	if err != nil {
		result.Valid = false
		result.Issues = append(result.Issues, fmt.Sprintf("Failed to resolve configuration: %v", err))
		return result, nil
	}

	// Validate the effective configuration
	if err := stewardconfig.ValidateConfiguration(*effective.Config); err != nil {
		result.Valid = false
		result.Issues = append(result.Issues, fmt.Sprintf("Effective configuration is invalid: %v", err))
	}

	// Check for common inheritance issues
	resourceModules := make(map[string]string)
	for _, resource := range effective.Config.Resources {
		if existingModule, exists := resourceModules[resource.Name]; exists && existingModule != resource.Module {
			result.Warnings = append(result.Warnings, fmt.Sprintf("Resource '%s' module conflict: was %s, now %s", resource.Name, existingModule, resource.Module))
		}
		resourceModules[resource.Name] = resource.Module
	}

	// Check for missing steward ID
	if effective.Config.Steward.ID == "" {
		result.Warnings = append(result.Warnings, "Steward ID not set at any inheritance level")
	}

	return result, nil
}

// InheritanceValidationResult represents the result of inheritance validation
type InheritanceValidationResult struct {
	Valid    bool     `json:"valid"`
	Issues   []string `json:"issues"`
	Warnings []string `json:"warnings"`
}

// GetInheritanceTrace returns a detailed trace of configuration inheritance
func (ir *InheritanceResolver) GetInheritanceTrace(ctx context.Context, tenantID, stewardID string) (*InheritanceTrace, error) {
	effective, err := ir.ResolveConfiguration(ctx, tenantID, stewardID)
	if err != nil {
		return nil, err
	}

	trace := &InheritanceTrace{
		StewardID:   stewardID,
		TenantID:    tenantID,
		Sources:     effective.Sources,
		GeneratedAt: effective.GeneratedAt,
		Elements:    make(map[string]*TraceElement),
	}

	// Create trace elements for each configuration path
	for configPath, source := range effective.Sources {
		trace.Elements[configPath] = &TraceElement{
			Path:        configPath,
			Value:       ir.getConfigValue(effective.Config, configPath),
			Source:      source,
			Description: ir.getPathDescription(configPath),
		}
	}

	return trace, nil
}

// InheritanceTrace provides detailed tracing of configuration inheritance
type InheritanceTrace struct {
	StewardID   string                        `json:"steward_id"`
	TenantID    string                        `json:"tenant_id"`
	Sources     map[string]*InheritanceSource `json:"sources"`
	Elements    map[string]*TraceElement      `json:"elements"`
	GeneratedAt time.Time                     `json:"generated_at"`
}

// TraceElement represents a single traced configuration element
type TraceElement struct {
	Path        string             `json:"path"`
	Value       interface{}        `json:"value"`
	Source      *InheritanceSource `json:"source"`
	Description string             `json:"description"`
}

// getConfigValue extracts the value at a specific configuration path
func (ir *InheritanceResolver) getConfigValue(config *stewardconfig.StewardConfig, path string) interface{} {
	return nil
}

// ResolveRebootWindowTimezone resolves the effective timezone for a reboot window
// using precedence: explicit (cfg.Timezone) → tenantDefault → device ("").
//
// "device" as cfg.Timezone or as the return value signals the steward-side consumer
// (Story 3) to substitute its own host zone. This package has no access to the host's
// local zone, so the caller is responsible for that final fallback.
//
// Return value:
//   - an explicit IANA name or "device" when cfg carries one
//   - tenantDefault when cfg has no explicit timezone and tenantDefault is non-empty
//   - "" when neither source provides a timezone (steward falls back to host zone)
func ResolveRebootWindowTimezone(cfg *maintenanceschedule.Config, tenantDefault string) string {
	if cfg != nil && cfg.Timezone != "" {
		return cfg.Timezone
	}
	if tenantDefault != "" {
		return tenantDefault
	}
	return ""
}

// getPathDescription returns a human-readable description of a configuration path
func (ir *InheritanceResolver) getPathDescription(path string) string {
	descriptions := map[string]string{
		"steward.id":            "Unique identifier for this steward instance",
		"steward.logging.level": "Logging verbosity level",
		"steward.error_handling.module_load_failure": "How to handle module loading errors",
		"steward.error_handling.resource_failure":    "How to handle resource execution errors",
		"steward.error_handling.configuration_error": "How to handle configuration validation errors",
	}

	if desc, exists := descriptions[path]; exists {
		return desc
	}

	// Handle dynamic paths like resources and modules
	if len(path) > 9 && path[:9] == "resource." {
		return fmt.Sprintf("Configuration for resource '%s'", path[9:])
	}

	if len(path) > 8 && path[:8] == "modules." {
		return fmt.Sprintf("Path mapping for module '%s'", path[8:])
	}

	return "Configuration element"
}
