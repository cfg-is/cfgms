// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package config_test

// These tests resolve the launcher declaration through a real git-capable
// ConfigSourceRouter (pkg/configrouting/providers/controller) over real durable
// storage, with tenants whose config source is a real git repository served over a
// local https transport. They live in package config_test because the router imports
// pkg/config.

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	stewardconfig "github.com/cfgis/cfgms/features/config/stewardtypes"
	pkgconfig "github.com/cfgis/cfgms/pkg/config"
	controllerrouter "github.com/cfgis/cfgms/pkg/configrouting/providers/controller"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil"
)

const (
	ldMSP        = "ld-msp"    // controller-sourced root
	ldGitClient  = "ld-git"    // declares a git config source
	ldGitGroup   = "ld-gitgrp" // below ldGitClient: inherits its git source
	ldCtrlClient = "ld-ctrl"   // controller-sourced child of the root
	ldSteward    = "ld-steward-1"
	ldRepoURL    = "https://launcher-declaration-test.cfgms.local/repo"

	// What the git repository declares at every level: it must never reach a steward.
	ldGitLauncher = "v9.9.9"
)

// launcherDeclarationEnv is a real router and resolver over real storage: raw is the
// controller's config store (the store the launcher rollout routes write), which is
// also the router's controller store.
type launcherDeclarationEnv struct {
	t        *testing.T
	ctx      context.Context
	raw      cfgconfig.ConfigStore
	tenants  business.TenantStore
	router   pkgconfigRouter
	resolver *pkgconfig.InheritanceResolver
}

// gitLevelDoc is what the git repository holds at each level: launcher fields that
// must be ignored, and other fields that must still apply.
func gitLevelDoc(t *testing.T) []byte {
	t.Helper()
	var c stewardconfig.StewardConfig
	c.Steward.ConvergeInterval = "7m"
	c.Steward.Upgrade = stewardconfig.UpgradeConfig{
		DesiredVersion:         "2.0.0",
		AllowDowngrade:         true,
		DesiredLauncherVersion: ldGitLauncher,
		AllowLauncherDowngrade: true,
	}
	data, err := yaml.Marshal(&c)
	require.NoError(t, err)
	return data
}

// newLauncherDeclarationEnv builds ld-msp (controller) -> ld-git (git source) ->
// ld-gitgrp (inherited git source), and ld-msp -> ld-ctrl (controller). The git
// repository declares a launcher at the steward level, both tenant levels and a
// cluster. build constructs the resolver over the router; it is always given
// WithLauncherDeclarationStore(raw).
func newLauncherDeclarationEnv(t *testing.T, build func(router pkgconfigRouter, tenants business.TenantStore) *pkgconfig.InheritanceResolver) *launcherDeclarationEnv {
	t.Helper()
	doc := gitLevelDoc(t)
	repo := testutil.NewLocalGitRepo(t, map[string][]byte{
		"stewards/" + ldSteward + ".yaml":               doc,
		"client-policies/" + ldGitClient + ".yaml":      doc,
		"group-policies/" + ldGitGroup + "-groups.yaml": doc,
		"cluster-policies/ld-cluster.yaml":              doc,
	})
	testutil.InstallLocalGitHTTPS(t, map[string]string{ldRepoURL: repo})

	sm := pkgtesting.SetupTestStorage(t)
	ctx := ctxkeys.WithSystem(context.Background())
	tenants := sm.GetTenantStore()
	for _, td := range []*business.TenantData{
		{ID: ldMSP, Name: ldMSP},
		{ID: ldGitClient, Name: ldGitClient, ParentID: ldMSP, Metadata: map[string]string{
			pkgconfig.MetaKeyConfigSourceType: string(pkgconfig.ConfigSourceTypeGit),
			pkgconfig.MetaKeyConfigSourceURL:  ldRepoURL,
		}},
		{ID: ldGitGroup, Name: ldGitGroup, ParentID: ldGitClient},
		{ID: ldCtrlClient, Name: ldCtrlClient, ParentID: ldMSP},
	} {
		td.Status = business.TenantStatusActive
		require.NoError(t, tenants.CreateTenant(ctx, td))
	}

	router := controllerrouter.NewControllerRouterWithGit(sm.GetConfigStore(), tenants,
		testutil.NewMemSecretStore(), t.TempDir(), logging.NewNoopLogger())
	if c, ok := router.(interface{ Close() }); ok {
		t.Cleanup(c.Close)
	}
	resolver := build(router, tenants).WithLauncherDeclarationStore(sm.GetConfigStore())
	return &launcherDeclarationEnv{t: t, ctx: ctx, raw: sm.GetConfigStore(), tenants: tenants, router: router, resolver: resolver}
}

// pkgconfigRouter is the router surface InheritanceResolver's constructors accept.
type pkgconfigRouter interface {
	cfgconfig.ConfigStore
	SnapshotSources(ctx context.Context, tenantPath []string) (map[string]*pkgconfig.ConfigSourceInfo, error)
}

func plainResolver(router pkgconfigRouter, tenants business.TenantStore) *pkgconfig.InheritanceResolver {
	return pkgconfig.NewInheritanceResolver(router, tenants)
}

func newPlainEnv(t *testing.T) *launcherDeclarationEnv {
	t.Helper()
	return newLauncherDeclarationEnv(t, plainResolver)
}

// storeRaw writes cfg under key in the controller's raw config store, as the launcher
// rollout routes do.
func (e *launcherDeclarationEnv) storeRaw(key *cfgconfig.ConfigKey, cfg *stewardconfig.StewardConfig) {
	e.t.Helper()
	data, err := yaml.Marshal(cfg)
	require.NoError(e.t, err)
	require.NoError(e.t, e.raw.StoreConfig(e.ctx, &cfgconfig.ConfigEntry{Key: key, Data: data, Format: cfgconfig.ConfigFormatYAML}))
}

func (e *launcherDeclarationEnv) declareOnSteward(tenantID, version string, allow bool) {
	e.t.Helper()
	cfg := &stewardconfig.StewardConfig{}
	cfg.Steward.Upgrade.DesiredLauncherVersion = version
	cfg.Steward.Upgrade.AllowLauncherDowngrade = allow
	e.storeRaw(stewardKey(tenantID), cfg)
}

func (e *launcherDeclarationEnv) declareOnTenant(tenantID string, depth int, version string, allow bool) {
	e.t.Helper()
	key, ok := pkgconfig.TenantLevelConfigKey(pkgconfig.TenantLevelForDepth(depth), tenantID)
	require.True(e.t, ok)
	cfg := &stewardconfig.StewardConfig{}
	cfg.Steward.Upgrade.DesiredLauncherVersion = version
	cfg.Steward.Upgrade.AllowLauncherDowngrade = allow
	e.storeRaw(key, cfg)
}

func stewardKey(tenantID string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "stewards", Name: ldSteward}
}

func (e *launcherDeclarationEnv) resolve(tenantID string) *pkgconfig.EffectiveConfiguration {
	e.t.Helper()
	eff, err := e.resolver.ResolveConfiguration(e.ctx, tenantID, ldSteward)
	require.NoError(e.t, err)
	return eff
}

// assertLauncher checks the effective declaration and the level its two Sources name
// (-1: no declaration, so no source).
func assertLauncher(t *testing.T, eff *pkgconfig.EffectiveConfiguration, version string, allow bool, level int, tenantID string) {
	t.Helper()
	up := eff.Config.Steward.Upgrade
	assert.Equal(t, version, up.DesiredLauncherVersion, "desired_launcher_version")
	assert.Equal(t, allow, up.AllowLauncherDowngrade, "allow_launcher_downgrade")
	for _, path := range []string{"steward.upgrade.desired_launcher_version", "steward.upgrade.allow_launcher_downgrade"} {
		src, ok := eff.Sources[path]
		if level < 0 {
			assert.False(t, ok, "%s has no source when nothing is declared", path)
			continue
		}
		require.True(t, ok, "%s has a source", path)
		assert.Equal(t, level, src.Level, "%s source level", path)
		assert.Equal(t, tenantID, src.TenantID, "%s source tenant", path)
	}
}

// assertGitFieldsApply checks that the non-launcher fields the git repository sets
// still reach the effective configuration.
func assertGitFieldsApply(t *testing.T, eff *pkgconfig.EffectiveConfiguration) {
	t.Helper()
	assert.Equal(t, "7m", eff.Config.Steward.ConvergeInterval, "converge_interval comes from git")
	assert.Equal(t, "2.0.0", eff.Config.Steward.Upgrade.DesiredVersion, "desired_version comes from git")
	assert.True(t, eff.Config.Steward.Upgrade.AllowDowngrade, "allow_downgrade comes from git")
}

func TestLauncherDeclarationStore_GitFileLauncherFieldsIgnored(t *testing.T) {
	for _, tenantID := range []string{ldGitClient, ldGitGroup} {
		t.Run(tenantID, func(t *testing.T) {
			e := newPlainEnv(t)
			eff := e.resolve(tenantID)
			assertLauncher(t, eff, "", false, -1, "")
			assertGitFieldsApply(t, eff)
		})
	}
}

func TestLauncherDeclarationStore_StewardDeclarationInRawStoreReachesGitTenantSteward(t *testing.T) {
	for _, tenantID := range []string{ldGitClient, ldGitGroup} {
		t.Run(tenantID, func(t *testing.T) {
			e := newPlainEnv(t)
			// The steward's raw document also holds a field a general write stored; for a
			// git-sourced tenant the steward document is read from git, so it stays unapplied.
			cfg := &stewardconfig.StewardConfig{}
			cfg.Steward.Upgrade.DesiredLauncherVersion = "v1.5.0"
			cfg.Steward.DriftMode = stewardconfig.DriftMode("report")
			e.storeRaw(stewardKey(tenantID), cfg)

			eff := e.resolve(tenantID)
			assertLauncher(t, eff, "v1.5.0", false, int(pkgconfig.LevelDevice), tenantID)
			assertGitFieldsApply(t, eff)
			assert.Empty(t, eff.Config.Steward.DriftMode, "other fields of the raw steward document are not read for a git-sourced tenant")
		})
	}
}

func TestLauncherDeclarationStore_TenantDeclarationInRawStoreReachesGitTenantSteward(t *testing.T) {
	t.Run("own git source", func(t *testing.T) {
		e := newPlainEnv(t)
		e.declareOnTenant(ldGitClient, 1, "v1.4.0", true)
		eff := e.resolve(ldGitClient)
		assertLauncher(t, eff, "v1.4.0", true, int(pkgconfig.LevelClient), ldGitClient)
		assertGitFieldsApply(t, eff)
	})
	t.Run("inherited git source, declared on the group", func(t *testing.T) {
		e := newPlainEnv(t)
		e.declareOnTenant(ldGitGroup, 2, "v1.4.0", true)
		eff := e.resolve(ldGitGroup)
		assertLauncher(t, eff, "v1.4.0", true, int(pkgconfig.LevelGroup), ldGitGroup)
		assertGitFieldsApply(t, eff)
	})
	t.Run("inherited git source, declared on the ancestor", func(t *testing.T) {
		e := newPlainEnv(t)
		e.declareOnTenant(ldGitClient, 1, "v1.4.0", true)
		eff := e.resolve(ldGitGroup)
		assertLauncher(t, eff, "v1.4.0", true, int(pkgconfig.LevelClient), ldGitClient)
	})
	t.Run("declared on the controller-sourced root", func(t *testing.T) {
		e := newPlainEnv(t)
		e.declareOnTenant(ldMSP, 0, "v1.3.0", false)
		eff := e.resolve(ldGitGroup)
		assertLauncher(t, eff, "v1.3.0", false, int(pkgconfig.LevelMSP), ldMSP)
	})
}

func TestLauncherDeclarationStore_InheritanceRuleOverRawLevels(t *testing.T) {
	for _, tenantID := range []string{ldGitGroup, ldCtrlClient} {
		t.Run(tenantID, func(t *testing.T) {
			e := newPlainEnv(t)
			depth := 1
			if tenantID == ldGitGroup {
				depth = 2
			}
			// A parent's authorization never authorizes a child's declared version.
			e.declareOnTenant(ldMSP, 0, "v1.2.0", true)
			e.declareOnTenant(tenantID, depth, "v1.4.0", false)
			eff := e.resolve(tenantID)
			assertLauncher(t, eff, "v1.4.0", false, int(pkgconfig.TenantLevelForDepth(depth)), tenantID)

			// A level with an authorization but no version changes nothing.
			e.declareOnTenant(tenantID, depth, "", true)
			eff = e.resolve(tenantID)
			assertLauncher(t, eff, "v1.2.0", true, int(pkgconfig.LevelMSP), ldMSP)

			// The steward level is applied last.
			e.declareOnTenant(tenantID, depth, "v1.4.0", true)
			e.declareOnSteward(tenantID, "v1.5.0", false)
			eff = e.resolve(tenantID)
			assertLauncher(t, eff, "v1.5.0", false, int(pkgconfig.LevelDevice), tenantID)
		})
	}
}

// staticClusters puts every steward in one cluster.
type staticClusters struct{ name string }

func (s staticClusters) MemberClusters(string) []string { return []string{s.name} }

// launcherRoleProvider matches one role whose fragment declares a launcher and sets
// the logging level.
type launcherRoleProvider struct{}

func (launcherRoleProvider) MatchingRoleFragments(context.Context, string) ([]pkgconfig.RoleFragment, error) {
	var frag stewardconfig.StewardConfig
	frag.Steward.Logging.Level = "debug"
	frag.Steward.Upgrade.DesiredLauncherVersion = "v7.7.7"
	frag.Steward.Upgrade.AllowLauncherDowngrade = true
	return []pkgconfig.RoleFragment{{Name: "ld-role", Config: frag}}, nil
}

func clusterAndRoleResolver(router pkgconfigRouter, tenants business.TenantStore) *pkgconfig.InheritanceResolver {
	return pkgconfig.NewInheritanceResolverWithRoles(router, tenants, staticClusters{name: "ld-cluster"}, launcherRoleProvider{})
}

func TestLauncherDeclarationStore_ClusterAndRoleLauncherFieldsIgnored(t *testing.T) {
	t.Run("controller-sourced tenant", func(t *testing.T) {
		e := newLauncherDeclarationEnv(t, clusterAndRoleResolver)
		cluster := &stewardconfig.StewardConfig{}
		cluster.Steward.ConvergeInterval = "9m"
		cluster.Steward.Upgrade.DesiredLauncherVersion = "v6.6.6"
		cluster.Steward.Upgrade.AllowLauncherDowngrade = true
		e.storeRaw(&cfgconfig.ConfigKey{TenantID: ldCtrlClient, Namespace: "cluster-policies", Name: "ld-cluster"}, cluster)

		eff := e.resolve(ldCtrlClient)
		assertLauncher(t, eff, "", false, -1, "")
		assert.Equal(t, "9m", eff.Config.Steward.ConvergeInterval, "the cluster document's other fields apply")
		assert.Equal(t, "debug", eff.Config.Steward.Logging.Level, "the role fragment's other fields apply")

		e.declareOnTenant(ldCtrlClient, 1, "v1.4.0", false)
		eff = e.resolve(ldCtrlClient)
		assertLauncher(t, eff, "v1.4.0", false, int(pkgconfig.LevelClient), ldCtrlClient)
	})
	t.Run("git-sourced tenant", func(t *testing.T) {
		e := newLauncherDeclarationEnv(t, clusterAndRoleResolver)
		eff := e.resolve(ldGitClient)
		assertLauncher(t, eff, "", false, -1, "")
		assert.Equal(t, "debug", eff.Config.Steward.Logging.Level, "the role fragment's other fields apply")
		assertGitFieldsApply(t, eff)
	})
}

// TestLauncherDeclarationStore_WithoutOptionGitDeclares records the behaviour the
// option exists to remove: without a declaration store, the git file's launcher
// fields reach the steward and a raw-store declaration does not.
func TestLauncherDeclarationStore_WithoutOptionGitDeclares(t *testing.T) {
	e := newPlainEnv(t)
	e.declareOnSteward(ldGitClient, "v1.5.0", false)
	unset := pkgconfig.NewInheritanceResolver(e.router, e.tenants)
	eff, err := unset.ResolveConfiguration(e.ctx, ldGitClient, ldSteward)
	require.NoError(t, err)
	assert.Equal(t, ldGitLauncher, eff.Config.Steward.Upgrade.DesiredLauncherVersion)
}

func TestLauncherDeclarationStore_UnparsableRawDocumentFailsClosed(t *testing.T) {
	for name, data := range map[string]string{
		"not YAML":                          "steward: [unterminated\n",
		"version of the wrong type":         "steward:\n  upgrade:\n    desired_launcher_version: [v1.5.0]\n",
		"authorization of the wrong type":   "steward:\n  upgrade:\n    desired_launcher_version: v1.5.0\n    allow_launcher_downgrade: sometimes\n",
		"upgrade section of the wrong type": "steward:\n  upgrade: v1.5.0\n",
	} {
		t.Run(name, func(t *testing.T) {
			e := newPlainEnv(t)
			require.NoError(t, e.raw.StoreConfig(e.ctx, &cfgconfig.ConfigEntry{
				Key: stewardKey(ldGitClient), Data: []byte(data), Format: cfgconfig.ConfigFormatYAML,
			}))
			_, err := e.resolver.ResolveConfiguration(e.ctx, ldGitClient, ldSteward)
			require.Error(t, err, "a declaration document that does not parse fails resolution")
		})
	}
}

// TestLauncherDeclarationStore_UnrelatedFieldOfWrongTypeIgnored: the declaration store
// is read for the two launcher fields only, so a raw document whose other fields would
// not parse as a StewardConfig (a legacy document of a git-sourced tenant, which the
// router never reads) still yields its declaration.
func TestLauncherDeclarationStore_UnrelatedFieldOfWrongTypeIgnored(t *testing.T) {
	const legacy = "resources: not-a-list\n" +
		"steward:\n" +
		"  converge_interval: [1, 2]\n" +
		"  upgrade:\n" +
		"    allow_downgrade: sometimes\n" +
		"    desired_launcher_version: %s\n" +
		"    allow_launcher_downgrade: %t\n"
	e := newPlainEnv(t)
	tenantKey, ok := pkgconfig.TenantLevelConfigKey(pkgconfig.LevelClient, ldGitClient)
	require.True(t, ok)
	for _, doc := range []struct {
		key  *cfgconfig.ConfigKey
		data string
	}{
		{tenantKey, fmt.Sprintf(legacy, "v1.4.0", true)},
		{stewardKey(ldGitClient), fmt.Sprintf(legacy, "v1.5.0", false)},
	} {
		var probe stewardconfig.StewardConfig
		require.Error(t, yaml.Unmarshal([]byte(doc.data), &probe), "the document does not parse as a whole StewardConfig")
		require.NoError(t, e.raw.StoreConfig(e.ctx, &cfgconfig.ConfigEntry{
			Key: doc.key, Data: []byte(doc.data), Format: cfgconfig.ConfigFormatYAML,
		}))
	}

	eff := e.resolve(ldGitClient)
	assertLauncher(t, eff, "v1.5.0", false, int(pkgconfig.LevelDevice), ldGitClient)
	assertGitFieldsApply(t, eff)

	eff, err := e.resolver.ResolveConfiguration(e.ctx, ldGitClient, "")
	require.NoError(t, err)
	assertLauncher(t, eff, "v1.4.0", true, int(pkgconfig.LevelClient), ldGitClient)
}

func TestLauncherDeclarationStore_TenantOnlyResolution(t *testing.T) {
	e := newPlainEnv(t)
	e.declareOnTenant(ldGitClient, 1, "v1.4.0", false)
	eff, err := e.resolver.ResolveConfiguration(e.ctx, ldGitClient, "")
	require.NoError(t, err)
	assertLauncher(t, eff, "v1.4.0", false, int(pkgconfig.LevelClient), ldGitClient)
}
