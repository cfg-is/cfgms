// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// clusterMemberService returns a controller service over real fleet storage
// with steward "cluster-member" of tenant "tenant-cm" registered and its DNA,
// carrying a cluster:cm-cluster fragment, synced.
func clusterMemberService(t *testing.T) (*ControllerService, *fleetStorage.Manager) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	storage := openFleetStorageAt(t, t.TempDir())
	// Closed before t.TempDir's removal runs (cleanups run last-registered
	// first): on Windows an open SQLite file cannot be removed. A test that
	// closes the store itself to cause a read fault closes it twice.
	t.Cleanup(func() { _ = storage.Close() })
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc.RegisterSteward("cluster-member", "tenant-cm", "addr-1", "active"))
	clusterFrag, err := sdna.NewFragment("cluster:cm-cluster", "hyperv", sdna.MapState{
		"name":           "cm-cluster",
		"resource_owner": map[string]string{},
	})
	require.NoError(t, err)
	resp, err := svc.SyncDNA(ctx, &commonpb.DNA{
		Id: "cluster-member",
		Fragments: []*commonpb.Fragment{
			clusterFrag,
			mustFragment("host:os", map[string]interface{}{"os": "linux"}),
			mustFragment("hostname", map[string]interface{}{"hostname": "cm-host"}),
		},
	})
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)
	return svc, storage
}

// TestMemberClustersChecked_ReadFaultIsAnError: with the durable fleet store
// unreadable, the membership read fails while ListFleetStewards keeps answering from
// what it can read (the live registry).
func TestMemberClustersChecked_ReadFaultIsAnError(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	svc, storage := clusterMemberService(t)

	clusters, err := checkedMembership(svc, "cluster-member")
	require.NoError(t, err)
	assert.Equal(t, []string{"cm-cluster"}, clusters)

	require.NoError(t, storage.Close())

	clusters, err = checkedMembership(svc, "cluster-member")
	require.Error(t, err, "an unreadable fleet store is reported")
	assert.Nil(t, clusters)
	live := svc.ListFleetStewards(ctx)
	require.Len(t, live, 1, "ListFleetStewards still lists the live steward")
	assert.Equal(t, "cluster-member", live[0].ID)
}

// The stored DNA of another steward that cannot be read does not fail the membership
// read of a steward.
func TestMemberClustersChecked_OtherStewardsReadFaultDoesNotMatter(t *testing.T) {
	dataDir := t.TempDir()
	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	for _, id := range []string{"cluster-member", "broken"} {
		require.NoError(t, svc.RegisterSteward(id, "tenant-cm", "addr", "active"))
		syncDNAThrough(t, svc, clusterMemberDNA(t, id))
	}
	corruptStoredDNA(t, dataDir, "broken")

	clusters, err := checkedMembership(svc, "cluster-member")
	require.NoError(t, err)
	assert.Equal(t, []string{"cm-cluster"}, clusters)
	_, err = checkedMembership(svc, "broken")
	assert.ErrorIs(t, err, errFleetSourcesUnreadable)
}

// clusterConfigService returns a configuration service in which the only configuration of
// clusterMemberService's steward is its cluster's, with the services behind it. The
// steward was served that configuration once.
func clusterConfigService(t *testing.T) (*ConfigurationServiceV2, *ControllerService, *fleetStorage.Manager) {
	t.Helper()
	sm := pkgtesting.SetupTestStorage(t)
	storeClusterConfig(t, sm, "tenant-cm", "cluster-resource")
	controllerSvc, storage := clusterMemberService(t)
	svc := NewConfigurationServiceV2(logging.NewNoopLogger(), sm, controllerSvc)
	requireClusterConfig(t, svc, "cluster-resource")
	return svc, controllerSvc, storage
}

// storeClusterConfig creates tenantID and gives its cluster cm-cluster a configuration
// with the one resource named resource.
func storeClusterConfig(t *testing.T, sm *interfaces.StorageManager, tenantID, resource string) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: tenantID, Name: tenantID, Status: business.TenantStatusActive}))
	require.NoError(t, sm.GetConfigStore().StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "cluster-policies", Name: "cm-cluster"},
		Data: marshalStewardConfigYAML(t, stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{
				{Name: resource, Module: "file", Config: map[string]interface{}{"path": "/tmp/cm"}},
			},
		}),
		Format: cfgconfig.ConfigFormatYAML,
	}))
}

// requireClusterConfig requires that cluster-member is served the configuration with the
// one resource named resource.
func requireClusterConfig(t *testing.T, svc *ConfigurationServiceV2, resource string) {
	t.Helper()
	resp, err := svc.GetConfiguration(ctxkeys.WithSystem(context.Background()), &controllerpb.ConfigRequest{StewardId: "cluster-member"})
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Status.Code, resp.Status.Message)
	require.Len(t, resp.Config.Config.Resources, 1)
	assert.Equal(t, resource, resp.Config.Config.Resources[0].Name)
}

// TestGetConfiguration_ClusterMemberMovedThroughPeerNode: a peer node moved the steward to
// another tenant, which this node's registry entry does not name. The steward keeps its
// cluster and is served the configuration its new tenant gives that cluster.
func TestGetConfiguration_ClusterMemberMovedThroughPeerNode(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	svc, controllerSvc, _ := clusterConfigService(t)
	stewardStore := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, stewardStore.RegisterSteward(ctx, &business.StewardRecord{
		ID: "cluster-member", TenantID: "tenant-new", Status: business.StewardStatusActive,
	}))
	controllerSvc.SetStewardStore(stewardStore)
	storeClusterConfig(t, svc.storageManager, "tenant-new", "cluster-resource-new")
	require.Equal(t, "tenant-new", fleetTenantOf(ctx, controllerSvc, "cluster-member"))

	requireClusterConfig(t, svc, "cluster-resource-new")
	assert.Equal(t, []string{"cm-cluster"}, MemberClustersAmong("cluster-member", controllerSvc.ListFleetStewards(ctx)))
}

// TestGetConfiguration_ClusterMembershipReadFault_FailsClosed: a steward whose
// only configuration is its cluster's is served that configuration; when the
// DNA store its cluster membership is read from fails, the configuration
// request fails instead of answering "no configuration" (which would make the
// steward drop its configuration).
func TestGetConfiguration_ClusterMembershipReadFault_FailsClosed(t *testing.T) {
	svc, _, storage := clusterConfigService(t)
	require.NoError(t, storage.Close())

	resp, err := svc.GetConfiguration(ctxkeys.WithSystem(context.Background()), &controllerpb.ConfigRequest{StewardId: "cluster-member"})
	require.Error(t, err, "a cluster membership read fault fails the request")
	assert.Nil(t, resp, "no \"no configuration\" answer on a read fault")
}

// TestGetConfiguration_TagReadFault_FailsClosed: a steward whose only
// configuration is a role selected by a controller-stored tag is served it;
// when the tag store cannot be read the configuration request fails instead of
// resolving without the role (which would answer "no configuration").
func TestGetConfiguration_TagReadFault_FailsClosed(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	sm := pkgtesting.SetupTestStorage(t)
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-tag", Name: "Tenant Tag", Status: business.TenantStatusActive}))
	ts := newTestTagStore(t)
	controllerSvc := NewControllerService(logging.NewNoopLogger())
	controllerSvc.SetTagStore(ts)
	reg, err := controllerSvc.AcceptRegistration(context.WithValue(ctx, ctxkeys.TenantID, "tenant-tag"), &controllerpb.RegisterRequest{
		InitialDna: makeTestDNA("steward-tag", map[string]string{"os": "linux", "hostname": "tag-host"}),
	})
	require.NoError(t, err)
	require.NoError(t, ts.Set(ctx, reg.StewardId, []string{"web"}))
	storeRoleConfig(t, sm.GetConfigStore(), "tenant-tag", "web-role", "tag:web", stewardtypes.StewardConfig{
		Resources: []stewardtypes.ResourceConfig{
			{Name: "role-resource", Module: "file", Config: map[string]interface{}{"path": "/tmp/role"}},
		},
	})
	svc := NewConfigurationServiceV2(logging.NewNoopLogger(), sm, controllerSvc)
	req := &controllerpb.ConfigRequest{StewardId: reg.StewardId}

	resp, err := svc.GetConfiguration(ctx, req)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Status.Code, resp.Status.Message)
	require.Len(t, resp.Config.Config.Resources, 1)
	assert.Equal(t, "role-resource", resp.Config.Config.Resources[0].Name)

	require.NoError(t, ts.Close())

	resp, err = svc.GetConfiguration(ctx, req)
	require.Error(t, err, "a tag read fault fails the request")
	assert.Nil(t, resp, "no \"no configuration\" answer on a read fault")
	_, err = controllerSvc.StewardMatchesSelector(ctx, "tenant-tag", reg.StewardId, "tag:web")
	assert.Error(t, err, "a selector match that needs the tags fails")
}
