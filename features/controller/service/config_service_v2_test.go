// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	"github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// newTestTagStore creates a real SQLite tag store for service-level tests.
func newTestTagStore(t *testing.T) *tagstore.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "tags.db")
	store, err := tagstore.NewFromDSN("file:"+dbPath, logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, store.Initialize(ctxkeys.WithSystem(context.Background())))
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// storeRoleConfig writes a role config JSON entry into the config store under role-policies.
func storeRoleConfig(t *testing.T, cs cfgconfig.ConfigStore, tenantID, name, selectorExpr string, frag stewardtypes.StewardConfig) {
	t.Helper()
	rc := storedRoleConfig{
		Name:     name,
		Selector: selectorExpr,
		Fragment: frag,
	}
	data, err := json.Marshal(rc)
	require.NoError(t, err)
	checksum := fmt.Sprintf("%x", sha256.Sum256(data))
	now := time.Now().UTC()
	require.NoError(t, cs.StoreConfig(ctxkeys.WithSystem(context.Background()), &cfgconfig.ConfigEntry{
		Key:       &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "role-policies", Name: name},
		Data:      data,
		Format:    cfgconfig.ConfigFormatJSON,
		Checksum:  checksum,
		CreatedAt: now,
		UpdatedAt: now,
	}))
}

// TestGetConfiguration_TaggedStewardReceivesRoleResource is the REQUIRED TEST from AC:
// a steward tagged github-runner whose DNA os=windows resolves a role config with selector
// "os:windows tag:github-runner"; its github_runner resource appears in the effective config.
// A non-matching steward does not receive it.
func TestGetConfiguration_TaggedStewardReceivesRoleResource(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)
	ts := newTestTagStore(t)

	// Seed a single-tenant hierarchy so InheritanceResolver can walk it.
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-a", Name: "Tenant A", Status: business.TenantStatusActive}))

	// Set up a ControllerService with the tag store wired in.
	controllerSvc := NewControllerService(logger)
	controllerSvc.SetTagStore(ts)

	// Register two stewards: steward-win (windows, tagged) and steward-linux (linux, no tag).
	// Tenant ID is carried via context (set by auth middleware in production).
	tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")

	winDNA := makeTestDNA("steward-win", map[string]string{"os": "windows", "hostname": "win-host", "arch": "amd64"})
	linuxDNA := makeTestDNA("steward-linux", map[string]string{"os": "linux", "hostname": "linux-host", "arch": "amd64"})

	respWin, err := controllerSvc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
		InitialDna: winDNA,
	})
	require.NoError(t, err)
	winID := respWin.StewardId

	respLinux, err := controllerSvc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
		InitialDna: linuxDNA,
	})
	require.NoError(t, err)
	linuxID := respLinux.StewardId

	// Tag winID with "github-runner"; leave linuxID untagged.
	require.NoError(t, ts.Set(ctx, winID, []string{"github-runner"}))

	// Store the role config targeting "os:windows tag:github-runner".
	storeRoleConfig(t, sm.GetConfigStore(), "tenant-a", "github-runner-role",
		"os:windows tag:github-runner",
		stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{
				{Name: "github-runner-resource", Module: "github_runner",
					Config: map[string]interface{}{"runner": "true"}},
			},
		},
	)

	// Store device-level configs so GetConfiguration finds sources at each level.
	svc := NewConfigurationServiceV2(logger, sm, controllerSvc)
	require.NoError(t, svc.SetConfiguration(ctx, "tenant-a", winID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: winID},
		Modules: map[string]string{"github_runner": "github_runner"},
	}))
	require.NoError(t, svc.SetConfiguration(ctx, "tenant-a", linuxID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: linuxID},
	}))

	// winID: GetConfiguration must include the role's github_runner resource.
	cfgRespWin, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: winID})
	require.NoError(t, err)
	require.Equal(t, "OK", cfgRespWin.Status.Code.String(), "steward-win config must succeed")

	winCfg, err := stewardtypes.FromProto(cfgRespWin.Config.Config)
	require.NoError(t, err)

	winResourceNames := make(map[string]bool)
	for _, r := range winCfg.Resources {
		winResourceNames[r.Name] = true
	}
	assert.True(t, winResourceNames["github-runner-resource"],
		"github_runner resource must appear in windows steward effective config (selector matches)")

	// linuxID: GetConfiguration must NOT include the role's resource (selector mismatch).
	cfgRespLinux, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: linuxID})
	require.NoError(t, err)
	require.Equal(t, "OK", cfgRespLinux.Status.Code.String(), "steward-linux config must succeed")

	linuxCfg, err := stewardtypes.FromProto(cfgRespLinux.Config.Config)
	require.NoError(t, err)

	for _, r := range linuxCfg.Resources {
		assert.NotEqual(t, "github-runner-resource", r.Name,
			"github_runner resource must NOT appear in linux steward effective config (selector mismatch)")
	}
}

// TestMatchingRoleFragments_DirectoryRoleSelector is the REQUIRED TEST from AC: a role
// with selector "dna.ad_pdc_emulator:true" resolves for a steward whose host:os DNA
// fragment carries ad_pdc_emulator=true (the shape PartitionHostFacts emits) and not
// for one carrying ad_pdc_emulator=false or no directory-role fact at all.
func TestMatchingRoleFragments_DirectoryRoleSelector(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)

	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-a", Name: "Tenant A", Status: business.TenantStatusActive}))

	controllerSvc := NewControllerService(logger)
	tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")

	register := func(id string, hostOS map[string]interface{}) string {
		t.Helper()
		resp, err := controllerSvc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
			InitialDna: &commonpb.DNA{
				Id:              id,
				SyncFingerprint: "fp-" + id,
				Fragments: []*commonpb.Fragment{
					mustFragment("hostname", map[string]interface{}{"hostname": id + "-host"}),
					mustFragment("host:os", hostOS),
				},
			},
		})
		require.NoError(t, err)
		return resp.StewardId
	}

	pdcID := register("dc-pdc", map[string]interface{}{
		"os": "windows", "ad_pdc_emulator": "true", "ad_domain_controller": "true",
	})
	otherDCID := register("dc-other", map[string]interface{}{
		"os": "windows", "ad_pdc_emulator": "false", "ad_domain_controller": "true",
	})
	memberID := register("member", map[string]interface{}{
		"os": "windows", "ad_pdc_emulator": "false", "ad_domain_controller": "false",
	})
	linuxID := register("linux", map[string]interface{}{"os": "linux"})

	roleFrag := func(name string) stewardtypes.StewardConfig {
		return stewardtypes.StewardConfig{Resources: []stewardtypes.ResourceConfig{
			{Name: name, Module: "time", Config: map[string]interface{}{"source": "external"}},
		}}
	}
	storeRoleConfig(t, sm.GetConfigStore(), "tenant-a", "pdc-time", "dna.ad_pdc_emulator:true", roleFrag("pdc-time-res"))
	storeRoleConfig(t, sm.GetConfigStore(), "tenant-a", "dc-time", "dna.ad_domain_controller:true", roleFrag("dc-time-res"))

	adapter := &roleConfigAdapter{
		controllerSvc: controllerSvc,
		configStore:   sm.GetConfigStore(),
		logger:        logger,
	}
	roleNames := func(stewardID string) []string {
		t.Helper()
		frags, err := adapter.MatchingRoleFragments(ctx, stewardID)
		require.NoError(t, err)
		names := make([]string, 0, len(frags))
		for _, f := range frags {
			names = append(names, f.Name)
		}
		return names
	}

	assert.Equal(t, []string{"dc-time", "pdc-time"}, roleNames(pdcID),
		"the PDC emulator is a domain controller and matches both roles")
	assert.Equal(t, []string{"dc-time"}, roleNames(otherDCID),
		"ad_pdc_emulator=false must not match; ad_domain_controller=true must")
	assert.Empty(t, roleNames(memberID), "a member server matches neither role")
	assert.Empty(t, roleNames(linuxID), "a steward with no directory-role facts matches neither role")
}

// TestMatchingRoleFragments_WindowsFeatureSelector is the REQUIRED TEST from AC: a
// role with selector "dna.windows_feature.Microsoft-Hyper-V:enabled" resolves for
// a steward whose host:os fragment carries that per-feature key (the shape
// PartitionHostFacts emits for an enabled optional feature) and not for one that
// lacks it.
func TestMatchingRoleFragments_WindowsFeatureSelector(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)

	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-a", Name: "Tenant A", Status: business.TenantStatusActive}))

	controllerSvc := NewControllerService(logger)
	tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")

	register := func(id string, hostOS map[string]interface{}) string {
		t.Helper()
		resp, err := controllerSvc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
			InitialDna: &commonpb.DNA{
				Id:              id,
				SyncFingerprint: "fp-" + id,
				Fragments: []*commonpb.Fragment{
					mustFragment("hostname", map[string]interface{}{"hostname": id + "-host"}),
					mustFragment("host:os", hostOS),
				},
			},
		})
		require.NoError(t, err)
		return resp.StewardId
	}

	hyperVID := register("hv-host", map[string]interface{}{
		"os":                                   "windows",
		"windows_feature.Microsoft-Hyper-V":    "enabled",
		"windows_feature.DNS-Server-Full-Role": "enabled",
	})
	noHyperVID := register("dns-only", map[string]interface{}{
		"os":                                   "windows",
		"windows_feature.DNS-Server-Full-Role": "enabled",
	})
	noFeaturesID := register("plain", map[string]interface{}{"os": "windows"})

	storeRoleConfig(t, sm.GetConfigStore(), "tenant-a", "hyperv-time", "dna.windows_feature.Microsoft-Hyper-V:enabled",
		stewardtypes.StewardConfig{Resources: []stewardtypes.ResourceConfig{
			{Name: "hyperv-time-res", Module: "time", Config: map[string]interface{}{"source": "external"}},
		}})

	adapter := &roleConfigAdapter{
		controllerSvc: controllerSvc,
		configStore:   sm.GetConfigStore(),
		logger:        logger,
	}
	roleNames := func(stewardID string) []string {
		t.Helper()
		frags, err := adapter.MatchingRoleFragments(ctx, stewardID)
		require.NoError(t, err)
		names := make([]string, 0, len(frags))
		for _, f := range frags {
			names = append(names, f.Name)
		}
		return names
	}

	assert.Equal(t, []string{"hyperv-time"}, roleNames(hyperVID), "a host with Hyper-V enabled matches")
	assert.Empty(t, roleNames(noHyperVID), "a host without the Hyper-V feature key does not match")
	assert.Empty(t, roleNames(noFeaturesID), "a host reporting no features does not match")
}

// TestGetConfiguration_UntaggingRemovesRoleResource verifies that removing a tag causes
// the role's resources to be absent on the next GetConfiguration call.
func TestGetConfiguration_UntaggingRemovesRoleResource(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)
	ts := newTestTagStore(t)

	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-b", Name: "Tenant B", Status: business.TenantStatusActive}))

	controllerSvc := NewControllerService(logger)
	controllerSvc.SetTagStore(ts)

	tenantCtxB := context.WithValue(ctx, ctxkeys.TenantID, "tenant-b")
	regResp, err := controllerSvc.AcceptRegistration(tenantCtxB, &controllerpb.RegisterRequest{
		InitialDna: makeTestDNA("steward-tag-test", map[string]string{"os": "linux", "hostname": "tag-test-host"}),
	})
	require.NoError(t, err)
	stewardID := regResp.StewardId

	require.NoError(t, ts.Set(ctx, stewardID, []string{"web-server"}))

	storeRoleConfig(t, sm.GetConfigStore(), "tenant-b", "web-role", "tag:web-server",
		stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{
				{Name: "web-resource", Module: "file"},
			},
		},
	)

	svc := NewConfigurationServiceV2(logger, sm, controllerSvc)
	require.NoError(t, svc.SetConfiguration(ctx, "tenant-b", stewardID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: stewardID},
		Modules: map[string]string{"file": "file"},
	}))

	// Tagged: role resource must appear.
	respTagged, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: stewardID})
	require.NoError(t, err)
	cfgTagged, err := stewardtypes.FromProto(respTagged.Config.Config)
	require.NoError(t, err)

	taggedNames := make(map[string]bool)
	for _, r := range cfgTagged.Resources {
		taggedNames[r.Name] = true
	}
	assert.True(t, taggedNames["web-resource"], "web-resource must appear when steward is tagged web-server")

	// Untag: clear the tag list; next resolve must not include the role resource.
	require.NoError(t, ts.Set(ctx, stewardID, []string{}))

	respUntagged, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: stewardID})
	require.NoError(t, err)
	cfgUntagged, err := stewardtypes.FromProto(respUntagged.Config.Config)
	require.NoError(t, err)

	for _, r := range cfgUntagged.Resources {
		assert.NotEqual(t, "web-resource", r.Name,
			"web-resource must be absent after untagging the steward")
	}
}

// findResource returns the resource with the given name from resources, failing the test
// if it is absent.
func findResource(t *testing.T, resources []stewardtypes.ResourceConfig, name string) stewardtypes.ResourceConfig {
	t.Helper()
	for _, r := range resources {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("resource %q not found in effective config", name)
	return stewardtypes.ResourceConfig{}
}

// TestGetConfiguration_RolePrecedence_DeviceBeatsRoleBeatsCluster verifies the cascade
// precedence for a single resource name shared across cluster-policies, role-policies and
// device level: device beats role, role beats cluster. Exercised end-to-end through the
// real roleConfigAdapter + clusterRegistryAdapter wired by NewConfigurationServiceV2
// (Issue #2546 — no test stubs; real components only).
func TestGetConfiguration_RolePrecedence_DeviceBeatsRoleBeatsCluster(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)
	ts := newTestTagStore(t)

	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-c", Name: "Tenant C", Status: business.TenantStatusActive}))

	controllerSvc := NewControllerService(logger)
	controllerSvc.SetTagStore(ts)

	tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-c")

	// Both stewards are tagged "shared-role" so the role selector matches.
	regDev, err := controllerSvc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
		InitialDna: makeTestDNA("steward-dev", map[string]string{"os": "linux", "hostname": "dev-host"}),
	})
	require.NoError(t, err)
	devID := regDev.StewardId

	regNoDev, err := controllerSvc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
		InitialDna: makeTestDNA("steward-nodev", map[string]string{"os": "linux", "hostname": "nodev-host"}),
	})
	require.NoError(t, err)
	noDevID := regNoDev.StewardId

	require.NoError(t, ts.Set(ctx, devID, []string{"shared-role"}))
	require.NoError(t, ts.Set(ctx, noDevID, []string{"shared-role"}))

	// Cluster-policies sets shared=cluster.
	require.NoError(t, sm.GetConfigStore().StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{TenantID: "tenant-c", Namespace: "cluster-policies", Name: "my-cluster"},
		Data: marshalStewardConfigYAML(t, stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{
				{Name: "shared", Module: "file", Config: map[string]interface{}{"value": "cluster"}},
			},
		}),
		Format: cfgconfig.ConfigFormatYAML,
	}))

	// Role-policies sets shared=role, matched via tag:shared-role.
	storeRoleConfig(t, sm.GetConfigStore(), "tenant-c", "shared-role", "tag:shared-role",
		stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{
				{Name: "shared", Module: "file", Config: map[string]interface{}{"value": "role"}},
			},
		},
	)

	svc := NewConfigurationServiceV2(logger, sm, controllerSvc)

	// steward-dev: device-level sets shared=device → device must win over role and cluster.
	require.NoError(t, svc.SetConfiguration(ctx, "tenant-c", devID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: devID},
		Modules: map[string]string{"file": "file"},
		Resources: []stewardtypes.ResourceConfig{
			{Name: "shared", Module: "file", Config: map[string]interface{}{"value": "device"}},
		},
	}))
	// steward-nodev: no device-level "shared" resource.
	require.NoError(t, svc.SetConfiguration(ctx, "tenant-c", noDevID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: noDevID},
	}))

	effDev, err := svc.GetEffectiveConfiguration(ctx, "tenant-c", devID)
	require.NoError(t, err)
	sharedDev := findResource(t, effDev.Config.Resources, "shared")
	assert.Equal(t, "device", sharedDev.Config["value"],
		"device-level must win over both role and cluster for the same resource name")

	effNoDev, err := svc.GetEffectiveConfiguration(ctx, "tenant-c", noDevID)
	require.NoError(t, err)
	sharedNoDev := findResource(t, effNoDev.Config.Resources, "shared")
	assert.Equal(t, "role", sharedNoDev.Config["value"],
		"role-level must win over cluster-policies when no device config is present")
}

// TestGetConfiguration_MalformedRoleConfig_IsNonFatal verifies that a malformed role-policies
// entry is skipped by the real roleConfigAdapter without failing resolution: a valid sibling
// role still applies and device-level config still appears. This is the real-component
// equivalent of the resolver's "role provider hiccup is non-fatal" contract (Issue #2546).
func TestGetConfiguration_MalformedRoleConfig_IsNonFatal(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)
	ts := newTestTagStore(t)

	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-d", Name: "Tenant D", Status: business.TenantStatusActive}))

	controllerSvc := NewControllerService(logger)
	controllerSvc.SetTagStore(ts)

	tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-d")
	reg, err := controllerSvc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
		InitialDna: makeTestDNA("steward-d", map[string]string{"os": "linux", "hostname": "steward-d-host"}),
	})
	require.NoError(t, err)
	stewardID := reg.StewardId
	require.NoError(t, ts.Set(ctx, stewardID, []string{"good-role"}))

	// Malformed role-policies entry: not valid JSON. The adapter must skip it (logged warn),
	// not fail resolution.
	require.NoError(t, sm.GetConfigStore().StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key:    &cfgconfig.ConfigKey{TenantID: "tenant-d", Namespace: "role-policies", Name: "broken-role"},
		Data:   []byte("{{{not valid json"),
		Format: cfgconfig.ConfigFormatJSON,
	}))

	// Valid sibling role config matching the steward's tag.
	storeRoleConfig(t, sm.GetConfigStore(), "tenant-d", "good-role", "tag:good-role",
		stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{
				{Name: "good-resource", Module: "file"},
			},
		},
	)

	svc := NewConfigurationServiceV2(logger, sm, controllerSvc)
	require.NoError(t, svc.SetConfiguration(ctx, "tenant-d", stewardID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: stewardID},
		Modules: map[string]string{"file": "file"},
		Resources: []stewardtypes.ResourceConfig{
			{Name: "device-resource", Module: "file", Config: map[string]interface{}{"path": "/tmp/x"}},
		},
	}))

	eff, err := svc.GetEffectiveConfiguration(ctx, "tenant-d", stewardID)
	require.NoError(t, err, "malformed role config must not fail resolution")

	names := make(map[string]bool)
	for _, r := range eff.Config.Resources {
		names[r.Name] = true
	}
	assert.True(t, names["device-resource"],
		"device-level resource must appear despite malformed role config")
	assert.True(t, names["good-resource"],
		"valid sibling role resource must still apply despite the malformed sibling")
}

// TestGetEffectiveConfiguration_CrossTenantDenied is the required test for
// Issue #4346: GetEffectiveConfiguration must resolve stewardID's owning
// tenant from authoritative controller state and refuse a caller whose
// context tenant disagrees, rather than trusting the tenantID parameter a
// caller supplies. Before the fix this method was a bare passthrough with no
// check at all, so this call would proceed straight into ResolveConfiguration
// under the caller-asserted tenant.
func TestGetEffectiveConfiguration_CrossTenantDenied(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)

	controllerSvc := NewControllerService(logger)
	require.NoError(t, controllerSvc.RegisterStewardWithAttributes("steward-b", "tenant-b", "", "active", nil))

	svc := NewConfigurationServiceV2(logger, sm, controllerSvc)

	// A caller authenticated to tenant-a, asserting tenant-a as the (wrong)
	// tenant for a steward that actually belongs to tenant-b.
	tenantACtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")
	_, err := svc.GetEffectiveConfiguration(tenantACtx, "tenant-a", "steward-b")
	require.Error(t, err, "a tenant-a caller must be refused on a tenant-b steward")
	assert.Contains(t, err.Error(), "cross-tenant")
}

// TestGetEffectiveConfiguration_ResolvesOwningTenantNotCallerSupplied proves
// the inverted-comparison bug is fixed: the method must resolve stewardID's
// REAL owning tenant from controller state and use it for the cascade lookup,
// not the (here, deliberately wrong) tenantID parameter supplied by the
// caller — mirroring handleGetEffectiveConfig's prior behaviour of passing
// its own session tenant straight through.
func TestGetEffectiveConfiguration_ResolvesOwningTenantNotCallerSupplied(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)

	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-real", Name: "Tenant Real", Status: business.TenantStatusActive}))

	controllerSvc := NewControllerService(logger)
	require.NoError(t, controllerSvc.RegisterStewardWithAttributes("steward-real", "tenant-real", "", "active", nil))

	svc := NewConfigurationServiceV2(logger, sm, controllerSvc)
	require.NoError(t, svc.SetConfiguration(ctx, "tenant-real", "steward-real", &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: "steward-real"},
		Resources: []stewardtypes.ResourceConfig{
			{Name: "device-resource", Module: "file", Config: map[string]interface{}{"path": "/tmp/x"}},
		},
	}))

	// Same-tenant caller: the caller's own context tenant matches the
	// steward's real tenant, so the request must succeed and resolve using
	// the steward's real tenant (tenant-real) even though a wrong tenantID
	// argument is passed in.
	sameTenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-real")
	eff, err := svc.GetEffectiveConfiguration(sameTenantCtx, "wrong-tenant-argument", "steward-real")
	require.NoError(t, err)
	require.NotNil(t, eff.Config)

	names := make(map[string]bool)
	for _, r := range eff.Config.Resources {
		names[r.Name] = true
	}
	assert.True(t, names["device-resource"],
		"the steward's real tenant (not the wrong tenantID argument) must be used for the cascade lookup")
}

// tenantScopeCtx is the context the REST authentication builds for a caller confined to
// tenantID.
func tenantScopeCtx(tenantID string) context.Context {
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)
	return context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(tenantID))
}

// newAncestorReadService builds a service over the tenants top > parent > child and
// parent > sibling, where child has the steward "dev-child" and parent has "dev-parent". The
// child's steward gets a resource from each of: its own document, a role of its tenant and
// the policy document of the parent.
func newAncestorReadService(t *testing.T) (*ConfigurationServiceV2, *interfaces.StorageManager) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	sm := pkgtesting.SetupTestStorage(t)
	for _, td := range []*business.TenantData{
		{ID: "top"},
		{ID: "parent", ParentID: "top"},
		{ID: "child", ParentID: "parent"},
		{ID: "sibling", ParentID: "parent"},
	} {
		td.Name, td.Status = td.ID, business.TenantStatusActive
		require.NoError(t, sm.GetTenantStore().CreateTenant(ctx, td))
	}

	controllerSvc := NewControllerService(logging.NewNoopLogger())
	svc := NewConfigurationServiceV2(logging.NewNoopLogger(), sm, controllerSvc)
	t.Cleanup(svc.Close)
	fileConfig := func(name string) stewardtypes.StewardConfig {
		return stewardtypes.StewardConfig{
			Modules: map[string]string{"file": "file"},
			Resources: []stewardtypes.ResourceConfig{
				{Name: name, Module: "file", Config: map[string]interface{}{"path": "/tmp/" + name}},
			},
		}
	}
	for stewardID, tenantID := range map[string]string{"dev-child": "child", "dev-parent": "parent"} {
		require.NoError(t, controllerSvc.RegisterStewardWithAttributes(stewardID, tenantID, "", "active", map[string]string{"os": "linux"}))
		device := fileConfig(stewardID + "-device")
		device.Steward.ID = stewardID
		require.NoError(t, svc.SetConfiguration(ctx, tenantID, stewardID, &device))
	}
	storeRoleConfig(t, sm.GetConfigStore(), "child", "linux-role", "os:linux", fileConfig("child-role"))
	policyKey, ok := config.TenantLevelConfigKey(config.LevelClient, "parent")
	require.True(t, ok)
	require.NoError(t, sm.GetConfigStore().StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key: policyKey, Data: marshalStewardConfigYAML(t, fileConfig("parent-policy")), Format: cfgconfig.ConfigFormatYAML,
	}))
	return svc, sm
}

// assertConfigReadRefused asserts that both reads refuse the caller in ctx and return no
// configuration.
func assertConfigReadRefused(t *testing.T, svc *ConfigurationServiceV2, ctx context.Context, stewardID string) {
	t.Helper()
	resp, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: stewardID})
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_UNAUTHORIZED, resp.Status.Code)
	assert.Nil(t, resp.Config)

	eff, err := svc.GetEffectiveConfiguration(ctx, "child", stewardID)
	require.ErrorContains(t, err, "cross-tenant access denied for steward")
	assert.Nil(t, eff)
}

// TestConfigurationReads_AncestorTenantScope: a caller whose tenant scope is an ancestor of
// the steward's tenant is served the same configuration as a caller of that tenant, and
// nothing else widens the equality rule.
func TestConfigurationReads_AncestorTenantScope(t *testing.T) {
	svc, sm := newAncestorReadService(t)
	want := []string{"parent-policy", "child-role", "dev-child-device"}

	for _, tenantID := range []string{"child", "parent"} {
		t.Run("served to "+tenantID, func(t *testing.T) {
			resp, err := svc.GetConfiguration(tenantScopeCtx(tenantID), &controllerpb.ConfigRequest{StewardId: "dev-child"})
			require.NoError(t, err)
			require.Equal(t, commonpb.Status_OK, resp.Status.Code, resp.Status.Message)
			assert.Equal(t, "v1", resp.Version)
			served, err := stewardtypes.FromProto(resp.Config.Config)
			require.NoError(t, err)
			assert.ElementsMatch(t, want, resourceNames(served.Resources))

			eff, err := svc.GetEffectiveConfiguration(tenantScopeCtx(tenantID), tenantID, "dev-child")
			require.NoError(t, err)
			assert.Equal(t, "child", eff.TenantID)
			assert.ElementsMatch(t, want, resourceNames(eff.Config.Resources))
		})
	}

	for name, tc := range map[string]struct {
		ctx       context.Context
		stewardID string
	}{
		"bare tenant ID of the parent":                {context.WithValue(context.Background(), ctxkeys.TenantID, "parent"), "dev-child"},
		"bare tenant ID of the parent, marked system": {context.WithValue(ctxkeys.WithSystem(context.Background()), ctxkeys.TenantID, "parent"), "dev-child"},
		"parent scope locked to the parent":           {ctxkeys.WithExactTenantLock(tenantScopeCtx("parent"), "parent"), "dev-child"},
		"scope of the root tenant":                    {tenantScopeCtx("top"), "dev-child"},
		"scope of a sibling":                          {tenantScopeCtx("sibling"), "dev-child"},
		"scope of the child on the parent's steward":  {tenantScopeCtx("child"), "dev-parent"},
		"scope of a tenant with no record":            {tenantScopeCtx("ghost"), "dev-child"},
		"scope with an empty path":                    {tenantScopeCtx(""), "dev-child"},
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			assertConfigReadRefused(t, svc, tc.ctx, tc.stewardID)
		})
	}

	t.Run("refused: the caller's tenant record cannot be read", func(t *testing.T) {
		faulty := newFaultInjectedService(t, sm, &faultTenantStore{TenantStore: sm.GetTenantStore(), err: fmt.Errorf("storage backend unavailable")}, nil)
		faulty.controllerSvc = svc.controllerSvc
		assertConfigReadRefused(t, faulty, tenantScopeCtx("parent"), "dev-child")
	})
}

// TestGetEffectiveConfiguration_UnregisteredStewardJudgesTheGivenTenant: for a steward the
// live registry does not know, the caller must be allowed to read the tenant it names.
func TestGetEffectiveConfiguration_UnregisteredStewardJudgesTheGivenTenant(t *testing.T) {
	svc, _ := newAncestorReadService(t)

	eff, err := svc.GetEffectiveConfiguration(tenantScopeCtx("parent"), "child", "dev-elsewhere")
	require.NoError(t, err)
	assert.Equal(t, "child", eff.TenantID)
	assert.Equal(t, []string{"parent-policy"}, resourceNames(eff.Config.Resources))

	for name, ctx := range map[string]context.Context{
		"scope of a sibling":           tenantScopeCtx("sibling"),
		"scope of the root tenant":     tenantScopeCtx("top"),
		"bare tenant ID of the parent": context.WithValue(context.Background(), ctxkeys.TenantID, "parent"),
	} {
		_, err := svc.GetEffectiveConfiguration(ctx, "child", "dev-elsewhere")
		assert.ErrorContains(t, err, "cross-tenant access denied for steward", name)
	}
}

// TestGetEffectiveConfiguration_TenantOnlyRead: with no steward ID, an ancestor's caller is
// given the cascade of the target tenant as that tenant's own caller is, and no other
// caller is.
func TestGetEffectiveConfiguration_TenantOnlyRead(t *testing.T) {
	svc, sm := newAncestorReadService(t)
	svc.controllerSvc.SetStewardStore(sm.GetStewardStore()) // the flat-file store fails a read of an empty ID

	for name, ctx := range map[string]context.Context{
		"scope of the tenant":     tenantScopeCtx("child"),
		"scope of the parent":     tenantScopeCtx("parent"),
		"system-internal context": ctxkeys.WithSystem(context.Background()),
	} {
		eff, err := svc.GetEffectiveConfiguration(ctx, "child", "")
		require.NoError(t, err, name)
		assert.Equal(t, "child", eff.TenantID, name)
		assert.Equal(t, []string{"parent-policy"}, resourceNames(eff.Config.Resources), name)
	}
	for name, ctx := range map[string]context.Context{
		"scope of a sibling":           tenantScopeCtx("sibling"),
		"scope of the root tenant":     tenantScopeCtx("top"),
		"locked to the parent":         ctxkeys.WithExactTenantLock(tenantScopeCtx("parent"), "parent"),
		"bare tenant ID of the parent": context.WithValue(context.Background(), ctxkeys.TenantID, "parent"),
		"no caller":                    context.Background(),
	} {
		_, err := svc.GetEffectiveConfiguration(ctx, "child", "")
		assert.ErrorContains(t, err, "cross-tenant access denied for tenant child", name)
	}
	_, err := svc.GetEffectiveConfiguration(tenantScopeCtx("child"), "parent", "")
	assert.ErrorContains(t, err, "cross-tenant access denied for tenant parent", "a caller below the target")
}

// recordOnlyFixture is a controller node that has no registry entry for the steward
// "dev-recorded" of the tenant child: a peer node registered it, stored its DNA and wrote its
// record.
type recordOnlyFixture struct {
	svc     *ConfigurationServiceV2
	records *recordReadGate
	dataDir string
}

func newRecordOnlyFixture(t *testing.T) *recordOnlyFixture {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	seeded, sm := newAncestorReadService(t)
	dataDir := t.TempDir()
	dnaStorage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = dnaStorage.Close() })

	peer := NewControllerServiceWithStorage(logging.NewNoopLogger(), dnaStorage)
	require.NoError(t, peer.RegisterStewardWithAttributes("dev-recorded", "child", "", "active", map[string]string{"os": "linux"}))
	require.NoError(t, sm.GetStewardStore().RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-recorded", TenantID: "child", Status: business.StewardStatusActive,
	}))
	device := stewardtypes.StewardConfig{
		Modules:   map[string]string{"file": "file"},
		Resources: []stewardtypes.ResourceConfig{{Name: "recorded-device", Module: "file", Config: map[string]interface{}{"path": "/tmp/recorded"}}},
	}
	device.Steward.ID = "dev-recorded"
	require.NoError(t, seeded.SetConfiguration(ctx, "child", "dev-recorded", &device))

	records := &recordReadGate{StewardStore: sm.GetStewardStore()}
	node := NewControllerServiceWithStorage(logging.NewNoopLogger(), dnaStorage)
	node.SetStewardStore(records)
	svc := NewConfigurationServiceV2(logging.NewNoopLogger(), sm, node)
	t.Cleanup(svc.Close)
	return &recordOnlyFixture{svc: svc, records: records, dataDir: dataDir}
}

// TestGetConfiguration_StewardWithoutEntryServedFromRecord: a node resolves the
// configuration of a steward it knows only from the durable record as a node with an entry
// does: the recorded tenant decides and the roles are included.
func TestGetConfiguration_StewardWithoutEntryServedFromRecord(t *testing.T) {
	f := newRecordOnlyFixture(t)
	want := []string{"parent-policy", "child-role", "recorded-device"}

	for name, ctx := range map[string]context.Context{
		"caller of the tenant":        tenantScopeCtx("child"),
		"caller of the parent":        tenantScopeCtx("parent"),
		"the steward's own data sync": ctxkeys.WithSystem(context.Background()),
	} {
		t.Run("served: "+name, func(t *testing.T) {
			resp, tenantID, err := f.svc.GetConfigurationWithTenant(ctx, &controllerpb.ConfigRequest{StewardId: "dev-recorded"})
			require.NoError(t, err)
			require.Equal(t, commonpb.Status_OK, resp.Status.Code, resp.Status.Message)
			assert.Equal(t, "child", tenantID)
			served, err := stewardtypes.FromProto(resp.Config.Config)
			require.NoError(t, err)
			assert.ElementsMatch(t, want, resourceNames(served.Resources))

			eff, err := f.svc.GetEffectiveConfiguration(ctx, "parent", "dev-recorded")
			require.NoError(t, err)
			assert.Equal(t, "child", eff.TenantID, "the recorded tenant decides, not the given one")
			assert.ElementsMatch(t, want, resourceNames(eff.Config.Resources))
		})
	}
	for _, caller := range []string{"sibling", "top"} {
		t.Run("refused: caller of "+caller, func(t *testing.T) {
			assertConfigReadRefused(t, f.svc, tenantScopeCtx(caller), "dev-recorded")
		})
	}
	_, known := f.svc.controllerSvc.GetStewardInfo("dev-recorded")
	assert.False(t, known, "a read adds no registry entry")
}

// assertConfigReadFails asserts that both reads of dev-recorded return an error, and no
// configuration, to a caller of its tenant.
func assertConfigReadFails(t *testing.T, svc *ConfigurationServiceV2) {
	t.Helper()
	ctx := tenantScopeCtx("child")
	resp, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "dev-recorded"})
	assert.ErrorContains(t, err, errFleetSourcesUnreadable.Error())
	assert.Nil(t, resp)
	eff, err := svc.GetEffectiveConfiguration(ctx, "child", "dev-recorded")
	assert.ErrorContains(t, err, errFleetSourcesUnreadable.Error())
	assert.Nil(t, eff)
}

func TestGetConfiguration_StewardWithoutEntry_UnreadableRecordIsAnError(t *testing.T) {
	f := newRecordOnlyFixture(t)
	f.records.failReads()
	assertConfigReadFails(t, f.svc)
	_, err := f.svc.controllerSvc.StewardMatchesSelector(tenantScopeCtx("child"), "child", "dev-recorded", "os:linux")
	assert.ErrorIs(t, err, errFleetSourcesUnreadable)
}

// A steward that the node knows only from its record matches a selector as an attached one
// does. One with no record matches none, and the check adds no registry entry.
func TestStewardMatchesSelector_StewardWithoutEntry(t *testing.T) {
	node := newRecordOnlyFixture(t).svc.controllerSvc
	tags := newTestTagStore(t)
	node.SetTagStore(tags)
	ctx := tenantScopeCtx("child")
	require.NoError(t, tags.Set(ctx, "dev-recorded", []string{"kiosk"}))
	for selector, want := range map[string]bool{
		"os:linux":           true,
		"os:windows":         false,
		"tag:kiosk":          true,
		"tag:other":          false,
		"id:dev-recorded":    true,
		"child/os:linux":     true,
		"parent/os:linux":    false,
		"os:linux tag:kiosk": true,
		"id:dev-x os:linux":  false,
	} {
		matches, err := node.StewardMatchesSelector(ctx, "child", "dev-recorded", selector)
		require.NoError(t, err, selector)
		assert.Equal(t, want, matches, selector)
	}
	for name, tc := range map[string]struct {
		tenant, steward string
		selectors       []string
		want, wantErr   bool
	}{
		"no record":                         {tenant: "child", steward: "dev-unknown", selectors: []string{"os:linux"}},
		"a role of another tenant":          {tenant: "parent", steward: "dev-recorded", selectors: []string{"os:linux"}},
		"no selector":                       {tenant: "child", steward: "dev-recorded"},
		"the second selector":               {tenant: "child", steward: "dev-recorded", selectors: []string{"os:windows", "os:linux"}, want: true},
		"after one that does not parse":     {tenant: "child", steward: "dev-recorded", selectors: []string{"os:a os:b", "os:linux"}, want: true},
		"no match and one that cannot tell": {tenant: "child", steward: "dev-recorded", selectors: []string{"os:a os:b", "os:windows"}, wantErr: true},
	} {
		matches, err := node.StewardMatchesSelector(ctx, tc.tenant, tc.steward, tc.selectors...)
		assert.Equal(t, tc.wantErr, err != nil, "%s: %v", name, err)
		assert.Equal(t, tc.want, matches, name)
	}
	_, known := node.GetStewardInfo("dev-recorded")
	assert.False(t, known)
}

// Without its DNA it is not known which roles select the steward. The cluster layer fails on
// the same fault before the roles are resolved, so the role layer is also asked alone.
func TestGetConfiguration_StewardWithoutEntry_UnreadableDNAIsAnError(t *testing.T) {
	f := newRecordOnlyFixture(t)
	roles := &roleConfigAdapter{controllerSvc: f.svc.controllerSvc, configStore: f.svc.GetConfigStore(), logger: logging.NewNoopLogger()}
	ctx := tenantScopeCtx("child")
	fragments, err := roles.MatchingRoleFragments(ctx, "dev-recorded")
	require.NoError(t, err)
	require.Len(t, fragments, 1, "precondition: a role selects the steward")

	corruptStoredDNA(t, f.dataDir, "dev-recorded")
	assertConfigReadFails(t, f.svc)
	_, err = roles.MatchingRoleFragments(ctx, "dev-recorded")
	assert.ErrorIs(t, err, errFleetSourcesUnreadable)
}

// The tags of a steward that a node knows only from its record are not known when the node
// has no tag store. A role that selects by tag then fails the reads: the steward is neither
// served without the role nor told that it has no configuration.
func TestGetConfiguration_StewardWithoutEntry_UnknownTagsAreAnError(t *testing.T) {
	for name, tc := range map[string]struct {
		selector string
		tagStore bool
		wantErr  bool
	}{
		"tag term, no tag store":            {selector: "os:linux tag:kiosk", wantErr: true},
		"dna.tags term, no tag store":       {selector: "dna.tags:kiosk", wantErr: true},
		"tag term, with a tag store":        {selector: "tag:kiosk", tagStore: true},
		"no tag term, no tag store":         {selector: "os:linux"},
		"tag term of a role for another os": {selector: "os:windows tag:kiosk"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRecordOnlyFixture(t)
			if tc.tagStore {
				f.svc.controllerSvc.SetTagStore(newTestTagStore(t))
			}
			storeRoleConfig(t, f.svc.GetConfigStore(), "child", "added-role", tc.selector, stewardtypes.StewardConfig{})

			ctx := tenantScopeCtx("child")
			resp, err := f.svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "dev-recorded"})
			eff, effErr := f.svc.GetEffectiveConfiguration(ctx, "child", "dev-recorded")
			matches, matchErr := f.svc.controllerSvc.StewardMatchesSelector(ctx, "child", "dev-recorded", tc.selector)
			assert.Equal(t, tc.selector == "os:linux", matches, "StewardMatchesSelector")
			if tc.wantErr {
				assert.ErrorIs(t, matchErr, errStewardTagsUnknown)
				assert.ErrorIs(t, err, errStewardTagsUnknown)
				assert.Nil(t, resp)
				assert.ErrorIs(t, effErr, errStewardTagsUnknown)
				assert.Nil(t, eff)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, commonpb.Status_OK, resp.Status.Code)
			require.NoError(t, effErr)
			require.NoError(t, matchErr)
			assert.NotNil(t, eff)
		})
	}
}

// A node that has the registry entry may hold DNA that was not stored. Without stored DNA a
// node that has only the record knows neither the clusters of the steward nor the attributes
// that roles select by: a configuration that depends on them is an error, never "no
// configuration". One that does not depend on them is served.
func TestGetConfiguration_StewardWithoutEntry_AbsentDNA(t *testing.T) {
	layer := map[string]func(t *testing.T, cs cfgconfig.ConfigStore){
		"no role and no cluster policy": func(*testing.T, cfgconfig.ConfigStore) {},
		"an id role of the steward": func(t *testing.T, cs cfgconfig.ConfigStore) {
			storeRoleConfig(t, cs, "tenant-n", "id-role", "id:dev-no-dna", stewardtypes.StewardConfig{})
		},
		"a role of another steward": func(t *testing.T, cs cfgconfig.ConfigStore) {
			storeRoleConfig(t, cs, "tenant-n", "other-role", "id:dev-other os:linux", stewardtypes.StewardConfig{})
		},
		"a role": func(t *testing.T, cs cfgconfig.ConfigStore) {
			storeRoleConfig(t, cs, "tenant-n", "linux-role", "os:linux", stewardtypes.StewardConfig{})
		},
		"a cluster policy": func(t *testing.T, cs cfgconfig.ConfigStore) {
			require.NoError(t, cs.StoreConfig(ctxkeys.WithSystem(context.Background()), &cfgconfig.ConfigEntry{
				Key:    &cfgconfig.ConfigKey{TenantID: "tenant-n", Namespace: "cluster-policies", Name: "some-cluster"},
				Data:   marshalStewardConfigYAML(t, stewardtypes.StewardConfig{}),
				Format: cfgconfig.ConfigFormatYAML,
			}))
		},
	}
	served := []string{"no role and no cluster policy", "an id role of the steward", "a role of another steward"}
	for name, store := range layer {
		for _, storage := range []string{"no stored DNA", "no DNA storage"} {
			t.Run(name+", "+storage, func(t *testing.T) {
				ctx := ctxkeys.WithSystem(context.Background())
				sm := pkgtesting.SetupTestStorage(t)
				require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
					&business.TenantData{ID: "tenant-n", Name: "tenant-n", Status: business.TenantStatusActive}))
				require.NoError(t, sm.GetStewardStore().RegisterSteward(ctx,
					&business.StewardRecord{ID: "dev-no-dna", TenantID: "tenant-n", Status: business.StewardStatusActive}))
				store(t, sm.GetConfigStore())
				node := NewControllerService(logging.NewNoopLogger())
				if storage == "no stored DNA" {
					dnaStorage := openFleetStorageAt(t, t.TempDir())
					t.Cleanup(func() { _ = dnaStorage.Close() })
					node = NewControllerServiceWithStorage(logging.NewNoopLogger(), dnaStorage)
				}
				node.SetStewardStore(sm.GetStewardStore())
				svc := NewConfigurationServiceV2(logging.NewNoopLogger(), sm, node)
				t.Cleanup(svc.Close)

				resp, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "dev-no-dna"})
				_, effErr := svc.GetEffectiveConfiguration(ctx, "tenant-n", "dev-no-dna")
				if slices.Contains(served, name) {
					require.NoError(t, err)
					assert.Equal(t, NoConfigurationMessage, resp.Status.Message)
					assert.NoError(t, effErr)
					return
				}
				assert.ErrorIs(t, err, errStewardDNAUnknown)
				assert.Nil(t, resp)
				assert.ErrorIs(t, effErr, errStewardDNAUnknown)
			})
		}
	}
}

// noPolicyDirStore answers a list of cluster policies as the store of a git-sourced tenant
// whose repository has no cluster-policies directory.
type noPolicyDirStore struct{ cfgconfig.ConfigStore }

func (s noPolicyDirStore) ListConfigs(ctx context.Context, filter *cfgconfig.ConfigFilter) ([]*cfgconfig.ConfigEntry, error) {
	_, err := os.OpenRoot(filepath.Join(os.TempDir(), "cfgms-no-such-directory"))
	return nil, fmt.Errorf("open config search root: %w", err)
}

func TestMemberClustersChecked_NoPolicyDirectoryIsNoPolicy(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	sm := pkgtesting.SetupTestStorage(t)
	require.NoError(t, sm.GetStewardStore().RegisterSteward(ctx,
		&business.StewardRecord{ID: "dev-no-dna", TenantID: "tenant-n", Status: business.StewardStatusActive}))
	node := NewControllerService(logging.NewNoopLogger())
	node.SetStewardStore(sm.GetStewardStore())
	clusters, err := (&clusterRegistryAdapter{controllerSvc: node, configStore: noPolicyDirStore{sm.GetConfigStore()}}).MemberClustersChecked(ctx, "dev-no-dna")
	require.NoError(t, err)
	assert.Empty(t, clusters)
}

// A record that names no tenant does not say whose configuration the steward gets.
func TestGetConfiguration_StewardWithoutEntry_RecordWithoutTenant(t *testing.T) {
	f := newRecordOnlyFixture(t)
	require.NoError(t, f.records.RegisterSteward(ctxkeys.WithSystem(context.Background()),
		&business.StewardRecord{ID: "dev-no-tenant", Status: business.StewardStatusActive}))
	resp, err := f.svc.GetConfiguration(ctxkeys.WithSystem(context.Background()), &controllerpb.ConfigRequest{StewardId: "dev-no-tenant"})
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_NOT_FOUND, resp.Status.Code)
	_, known, err := f.svc.controllerSvc.configurationSteward(context.Background(), "dev-no-tenant")
	require.NoError(t, err)
	assert.False(t, known)
}

func TestGetConfiguration_StewardWithNeitherEntryNorRecord(t *testing.T) {
	f := newRecordOnlyFixture(t)
	resp, err := f.svc.GetConfiguration(tenantScopeCtx("child"), &controllerpb.ConfigRequest{StewardId: "dev-nowhere"})
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_NOT_FOUND, resp.Status.Code)
	assert.Equal(t, "Steward not found", resp.Status.Message)
}

// TestConfigurationReadContext_ResolvesUnderTheStewardsTenant: an ancestor's read resolves
// confined to the steward's tenant, not under an unrestricted context.
func TestConfigurationReadContext_ResolvesUnderTheStewardsTenant(t *testing.T) {
	svc, _ := newAncestorReadService(t)

	readCtx, reqTenant, denied := svc.configurationReadContext(tenantScopeCtx("parent"), "child")
	require.False(t, denied)
	assert.Equal(t, "parent", reqTenant)
	tenant, unrestricted, ok := ctxkeys.TenantRestriction(readCtx)
	assert.True(t, ok)
	assert.False(t, unrestricted)
	assert.Equal(t, "child", tenant)
}

// TestFlattenDNAFragments_SelectorRelevantKeys verifies that the selector-relevant
// keys used by MatchingRoleFragments (os, arch, runtime_os) are correctly extracted
// from DNA fragments. This is the required AC test for the FlattenDNAFragments helper
// added by Issue #3325.
func TestFlattenDNAFragments_SelectorRelevantKeys(t *testing.T) {
	frags := []*commonpb.Fragment{
		mustFragment("host:os", map[string]interface{}{
			"os":         "linux",
			"runtime_os": "linux",
		}),
		mustFragment("host:cpu", map[string]interface{}{
			"arch":     "amd64",
			"cpu_arch": "x86_64",
		}),
	}

	flat := FlattenDNAFragments(frags)

	assert.Equal(t, "linux", flat["os"], "os key must be flattened from host:os fragment")
	assert.Equal(t, "linux", flat["runtime_os"], "runtime_os key must be flattened from host:os fragment")
	assert.Equal(t, "amd64", flat["arch"], "arch key must be flattened from host:cpu fragment")
	assert.Equal(t, "x86_64", flat["cpu_arch"], "cpu_arch key must be flattened from host:cpu fragment")
}

// TestMemberClusters_PeerAttachedSteward proves that cluster membership for a steward
// registered on a peer controller node is visible through clusterRegistryAdapter
// (Issue #3495). Two ControllerService instances share one durable fleet storage
// directory, the way two controller nodes share a backend: node 1 registers the steward
// and syncs its cluster:<name> fragment; node 2 never sees it in its node-local live
// registry and learns of it only through the cluster inventory refresh.
//
// Pre-story code derived membership from GetAllStewards() — node-local — so node 2
// returned no clusters for this steward and its cluster policies were never applied.
func TestMemberClusters_PeerAttachedSteward(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	dataDir := t.TempDir()

	// --- Node 1: register the steward and publish its cluster membership fragment. ---
	storage1 := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage1)
	require.NoError(t, svc1.RegisterSteward("peer-member", "tenant-a", "addr-1", "active"))

	clusterFrag, err := sdna.NewFragment("cluster:my-peer-cluster", "hyperv", sdna.MapState{
		"name":           "my-peer-cluster",
		"resource_owner": map[string]string{},
	})
	require.NoError(t, err)

	// SyncDNA is the production persistence path: it writes the full snapshot to durable
	// storage, which is what the peer node later reads. hostname/os fragments are required
	// for the DNA integrity check that guards that write.
	resp, err := svc1.SyncDNA(ctx, &commonpb.DNA{
		Id: "peer-member",
		Fragments: []*commonpb.Fragment{
			clusterFrag,
			mustFragment("host:os", map[string]interface{}{"os": "linux"}),
			mustFragment("hostname", map[string]interface{}{"hostname": "peer-host"}),
		},
	})
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)
	require.NoError(t, storage1.Close())

	// --- Node 2: a separate service instance over the same durable storage. ---
	storage2 := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage2.Close() })
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage2)

	require.Empty(t, svc2.ListFleetStewards(context.WithValue(ctx, ctxkeys.TenantID, "nonexistent-tenant")),
		"sanity check: tenant-scoping actually filters ListFleetStewards")

	// MemberClusters reads the steward's durable record and stored DNA, so it sees
	// the peer's cluster membership on the very first call.
	records := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, records.RegisterSteward(ctx, &business.StewardRecord{
		ID: "peer-member", TenantID: "tenant-a", Status: business.StewardStatusActive}))
	svc2.SetStewardStore(records)
	adapter := &clusterRegistryAdapter{controllerSvc: svc2}
	clusters := adapter.MemberClusters("peer-member")
	require.Contains(t, clusters, "my-peer-cluster",
		"peer steward's cluster membership must be visible via MemberClusters immediately")

	// A steward that exists in neither view still resolves to no clusters.
	assert.Empty(t, adapter.MemberClusters("no-such-steward"),
		"an unknown steward ID must not resolve to any cluster")
}

// faultTenantStore delegates to a real TenantStore but fails GetTenant with a
// fixed non-not-found error, simulating a storage fault.
type faultTenantStore struct {
	business.TenantStore
	err error
}

func (f *faultTenantStore) GetTenant(context.Context, string) (*business.TenantData, error) {
	return nil, f.err
}

// faultConfigStore delegates to a real ConfigStore but fails GetConfig with a
// fixed non-not-found error, simulating a storage fault.
type faultConfigStore struct {
	cfgconfig.ConfigStore
	err error
}

func (f *faultConfigStore) GetConfig(context.Context, *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	return nil, f.err
}

// newFaultInjectedService builds a service over the real test stores with the
// given tenant/config store overrides (nil keeps the real store).
func newFaultInjectedService(t *testing.T, real *interfaces.StorageManager, tenantStore business.TenantStore, configStore cfgconfig.ConfigStore) *ConfigurationServiceV2 {
	t.Helper()
	if tenantStore == nil {
		tenantStore = real.GetTenantStore()
	}
	if configStore == nil {
		configStore = real.GetConfigStore()
	}
	sm := interfaces.NewStorageManagerFromStores(
		configStore, real.GetAuditStore(), real.GetRBACStore(), tenantStore,
		real.GetRegistrationTokenStore(), real.GetSessionStore(), real.GetStewardStore(),
		real.GetCommandStore(), real.GetTriggerStore(), real.GetPushStore())
	return NewConfigurationServiceV2(logging.NewNoopLogger(), sm, nil)
}

// TestGetConfiguration_TenantReadFault_FailsClosed is the required test for
// Issue #5225: a GetTenant error that is not ErrTenantDoesNotExist must not be
// treated as "tenant has no hierarchy record" and served a device-only config.
func TestGetConfiguration_TenantReadFault_FailsClosed(t *testing.T) {
	real := pkgtesting.SetupTestStorage(t)
	faulty := &faultTenantStore{TenantStore: real.GetTenantStore(), err: fmt.Errorf("storage backend unavailable")}
	svc := newFaultInjectedService(t, real, faulty, nil)

	ctx := context.WithValue(ctxkeys.WithSystem(context.Background()), ctxkeys.TenantID, "tenant-fault")
	// Store the device document through a healthy service over the same stores.
	require.NoError(t, newFaultInjectedService(t, real, nil, nil).SetConfiguration(ctx, "tenant-fault", "steward-fault", &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: "steward-fault"},
		Modules: map[string]string{"file": "file"},
		Resources: []stewardtypes.ResourceConfig{
			{Name: "device-resource", Module: "file", Config: map[string]interface{}{"path": "/tmp/x"}},
		},
	}))

	resp, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "steward-fault"})
	require.Error(t, err)
	assert.Nil(t, resp, "no config may be served on a tenant read fault")
}

// TestGetConfiguration_NoTenantRecord_MissingDevice_NotFound confirms the
// genuine not-found paths still yield the NOT_FOUND response, not an error.
func TestGetConfiguration_NoTenantRecord_MissingDevice_NotFound(t *testing.T) {
	svc := newFaultInjectedService(t, pkgtesting.SetupTestStorage(t), nil, nil)
	ctx := context.WithValue(ctxkeys.WithSystem(context.Background()), ctxkeys.TenantID, "tenant-unknown")

	resp, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "steward-none"})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, commonpb.Status_NOT_FOUND, resp.Status.Code)
}

// TestGetClusterDeclaredResources_ReadFaultVsNotFound is the required test for
// Issue #5225: only a missing document means "no declared resources".
func TestGetClusterDeclaredResources_ReadFaultVsNotFound(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())

	real := pkgtesting.SetupTestStorage(t)
	faulty := &faultConfigStore{ConfigStore: real.GetConfigStore(), err: fmt.Errorf("storage backend unavailable")}
	svc := newFaultInjectedService(t, real, nil, faulty)
	res, err := svc.GetClusterDeclaredResources(ctx, "tenant-c", "cluster-a")
	require.Error(t, err)
	assert.Nil(t, res)

	svc = newFaultInjectedService(t, real, nil, nil)
	res, err = svc.GetClusterDeclaredResources(ctx, "tenant-c", "cluster-missing")
	require.NoError(t, err)
	assert.Nil(t, res)
}

// TestGetConfiguration_CascadeFaultOnTenantRecord_FailsClosed is the required test
// for Issue #7034: when the steward's tenant exists as a full record and the
// cascade read fails, GetConfiguration must return an error, never the
// "no configuration" NOT_FOUND answer that a steward treats as a normal state.
func TestGetConfiguration_CascadeFaultOnTenantRecord_FailsClosed(t *testing.T) {
	real := pkgtesting.SetupTestStorage(t)
	ctx := context.WithValue(ctxkeys.WithSystem(context.Background()), ctxkeys.TenantID, "tenant-cascade")
	require.NoError(t, real.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-cascade", Name: "Tenant Cascade", Status: business.TenantStatusActive}))

	faulty := &faultConfigStore{ConfigStore: real.GetConfigStore(), err: fmt.Errorf("storage backend unavailable")}
	svc := newFaultInjectedService(t, real, nil, faulty)

	resp, err := svc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "steward-cascade"})
	require.Error(t, err, "a cascade read fault on a tenant with a full record must fail closed")
	assert.Nil(t, resp, "no response may be served on a cascade read fault")

	// The same tenant over a healthy store, with no configuration at any level,
	// is the genuine "no configuration" answer.
	resp, err = newFaultInjectedService(t, real, nil, nil).GetConfiguration(ctx,
		&controllerpb.ConfigRequest{StewardId: "steward-cascade"})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, commonpb.Status_NOT_FOUND, resp.Status.Code)
	assert.Equal(t, NoConfigurationMessage, resp.Status.Message)
}

// TestStoredRoleSelector_RepeatedTerm: a stored role config whose selector repeats a
// single-value term applies to no steward, not even one that matches every value of it,
// and is logged; the other stored roles of the tenant still apply.
func TestStoredRoleSelector_RepeatedTerm(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "msp-a", Name: "MSP A", Status: business.TenantStatusActive}))
	controllerSvc := NewControllerService(logger)
	reg, err := controllerSvc.AcceptRegistration(context.WithValue(ctx, ctxkeys.TenantID, "msp-a"), &controllerpb.RegisterRequest{
		InitialDna: makeTestDNA("web-01", map[string]string{"os": "linux", "hostname": "web-01"}),
	})
	require.NoError(t, err)

	rec := &errorRecordingLogger{Logger: logger}
	svc := NewConfigurationServiceV2(rec, sm, controllerSvc)
	require.NoError(t, svc.SetConfiguration(ctx, "msp-a", reg.StewardId, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: reg.StewardId},
		Modules: map[string]string{"file": "file"},
	}))
	roles := []struct {
		role, selector string
		applies        bool
	}{
		{"a-single-os", "os:linux", true},
		{"b-last-value", "os:windows os:linux", false},
		{"c-equal-values", "name:web-01 name:web-01", false},
		{"d-spaced-path", "msp-a / name:web-01", false},
		{"e-single-name", "name:web-01", true},
	}
	for _, r := range roles {
		storeRoleConfig(t, sm.GetConfigStore(), "msp-a", r.role, r.selector, stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{{Name: r.role + "-file", Module: "file"}},
		})
	}

	eff, err := svc.GetEffectiveConfiguration(ctx, "msp-a", reg.StewardId)
	require.NoError(t, err, "a role whose selector does not parse must not fail resolution")
	resolved := make(map[string]bool)
	for _, r := range eff.Config.Resources {
		resolved[r.Name] = true
	}
	for _, r := range roles {
		assert.Equal(t, r.applies, resolved[r.role+"-file"], "resolved configuration, selector %q", r.selector)
		warned := slices.ContainsFunc(rec.lines, func(line string) bool {
			return strings.Contains(line, "skipping role config with unparseable selector") && strings.Contains(line, r.role)
		})
		assert.Equal(t, !r.applies, warned, "skip warning for %q", r.role)
		matches, err := controllerSvc.StewardMatchesSelector(ctx, "msp-a", reg.StewardId, r.selector)
		assert.Equal(t, r.applies, matches, "StewardMatchesSelector, selector %q", r.selector)
		assert.Equal(t, r.applies, err == nil, "StewardMatchesSelector error, selector %q: %v", r.selector, err)
	}
}

// TestStoredRoleSelector_TenantPath: a stored role config whose selector names a tenant
// other than the role's own applies to no steward, while a role without a path and a
// role whose path ends in its own tenant still apply.
func TestStoredRoleSelector_TenantPath(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)

	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "msp-a", Name: "MSP A", Status: business.TenantStatusActive}))
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "client-1", Name: "Client 1", ParentID: "msp-a", Status: business.TenantStatusActive}))

	controllerSvc := NewControllerService(logger)
	reg, err := controllerSvc.AcceptRegistration(context.WithValue(ctx, ctxkeys.TenantID, "msp-a"), &controllerpb.RegisterRequest{
		InitialDna: makeTestDNA("web-01", map[string]string{"os": "linux", "hostname": "web-01"}),
	})
	require.NoError(t, err)
	stewardID := reg.StewardId

	cases := []struct {
		role, selector string
		applies        bool
	}{
		{"no-path", "os:linux", true},
		{"own-tenant", "msp-a/os:linux", true},
		{"own-tenant-deep", `root\msp-a\os:linux`, true},
		{"child-slash", "msp-a/client-1/os:linux", false},
		{"child-backslash", `msp-a\client-1\os:linux`, false},
		{"other-tenant", "msp-b/os:linux", false},
		{"suffix-of-own-tenant", "x-msp-a/os:linux", false},
		{"empty-last-segment", "msp-a//os:linux", false},
		{"child-unparseable-rest", "msp-a/client-1/nokey:x", false},
	}

	rec := &errorRecordingLogger{Logger: logger}
	svc := NewConfigurationServiceV2(rec, sm, controllerSvc)
	require.NoError(t, svc.SetConfiguration(ctx, "msp-a", stewardID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: stewardID},
		Modules: map[string]string{"file": "file"},
	}))
	for _, tc := range cases {
		storeRoleConfig(t, sm.GetConfigStore(), "msp-a", tc.role, tc.selector, stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{{Name: tc.role + "-file", Module: "file"}},
		})
	}

	eff, err := svc.GetEffectiveConfiguration(ctx, "msp-a", stewardID)
	require.NoError(t, err, "a role that names another tenant must not fail resolution")
	resolved := make(map[string]bool)
	for _, r := range eff.Config.Resources {
		resolved[r.Name] = true
	}

	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			assert.Equal(t, tc.applies, resolved[tc.role+"-file"], "resolved configuration, selector %q", tc.selector)
			matches, err := controllerSvc.StewardMatchesSelector(ctx, "msp-a", stewardID, tc.selector)
			require.NoError(t, err)
			assert.Equal(t, tc.applies, matches, "StewardMatchesSelector, selector %q", tc.selector)
			warning := "role adapter: skipping role config whose selector names another tenant" + "name" + tc.role
			assert.Equal(t, !tc.applies, slices.Contains(rec.lines, warning), "skip warning for %q", tc.role)
		})
	}
}
