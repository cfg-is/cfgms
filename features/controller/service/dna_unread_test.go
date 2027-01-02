// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// corruptStoredDNA breaks every stored DNA record of deviceID in the fleet
// store at dataDir so reading it fails (its JSON no longer parses). The
// returned func puts the original records back.
func corruptStoredDNA(t *testing.T, dataDir, deviceID string) (restore func()) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "dna.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	var original string
	require.NoError(t, db.QueryRow(
		"SELECT dna_json FROM dna_history WHERE device_id = ? ORDER BY version DESC LIMIT 1", deviceID).Scan(&original))
	res, err := db.Exec("UPDATE dna_history SET dna_json = 'not json' WHERE device_id = ?", deviceID)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.NotZero(t, n, "a stored DNA record was corrupted")
	return func() {
		t.Helper()
		db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "dna.db"))
		require.NoError(t, err)
		defer func() { require.NoError(t, db.Close()) }()
		_, err = db.Exec("UPDATE dna_history SET dna_json = ? WHERE device_id = ?", original, deviceID)
		require.NoError(t, err)
	}
}

// clusterMemberDNA is the DNA of a steward that belongs to cluster cm-cluster.
func clusterMemberDNA(t *testing.T, id string) *commonpb.DNA {
	t.Helper()
	clusterFrag, err := sdna.NewFragment("cluster:cm-cluster", "hyperv", sdna.MapState{
		"name":           "cm-cluster",
		"resource_owner": map[string]string{},
	})
	require.NoError(t, err)
	return &commonpb.DNA{
		Id: id,
		Fragments: []*commonpb.Fragment{
			clusterFrag,
			mustFragment("host:os", map[string]interface{}{"os": "linux"}),
			mustFragment("hostname", map[string]interface{}{"hostname": "cm-host"}),
		},
	}
}

// checkedMembership is the cluster membership that config resolution reads for a
// steward with a registry entry on svc.
func checkedMembership(svc *ControllerService, stewardID string) ([]string, error) {
	return (&clusterRegistryAdapter{controllerSvc: svc}).MemberClustersChecked(ctxkeys.WithSystem(context.Background()), stewardID)
}

// clusterOnlyConfigService returns a config service whose only configuration
// for tenant-cm stewards is the cm-cluster cluster policy.
func clusterOnlyConfigService(t *testing.T, controllerSvc *ControllerService) *ConfigurationServiceV2 {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	sm := pkgtesting.SetupTestStorage(t)
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-cm", Name: "Tenant CM", Status: business.TenantStatusActive}))
	require.NoError(t, sm.GetConfigStore().StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{TenantID: "tenant-cm", Namespace: "cluster-policies", Name: "cm-cluster"},
		Data: marshalStewardConfigYAML(t, stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{
				{Name: "cluster-resource", Module: "file", Config: map[string]interface{}{"path": "/tmp/cm"}},
			},
		}),
		Format: cfgconfig.ConfigFormatYAML,
	}))
	return NewConfigurationServiceV2(logging.NewNoopLogger(), sm, controllerSvc)
}

// TestLoadFromStorage_UnreadableDNAFailsConfigResolution: a controller that
// restarts and cannot read a steward's stored DNA does not answer that
// steward "no configuration" (its cluster membership is in that DNA): config
// resolution fails until the steward's DNA is synced again. Meanwhile a
// heartbeat does not store the empty DNA in place of the unreadable one, and
// the unchecked fleet list still lists the steward.
func TestLoadFromStorage_UnreadableDNAFailsConfigResolution(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	dataDir := t.TempDir()

	before := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), before)
	require.NoError(t, svc1.RegisterSteward("cluster-member", "tenant-cm", "addr-1", "active"))
	resp, err := svc1.SyncDNA(ctx, clusterMemberDNA(t, "cluster-member"))
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)
	require.NoError(t, before.Close())
	corruptStoredDNA(t, dataDir, "cluster-member")

	// The restarted controller.
	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc.LoadFromStorage(ctx))
	_, known := svc.GetStewardInfo("cluster-member")
	require.True(t, known, "warm load registers the steward")
	cfgSvc := clusterOnlyConfigService(t, svc)
	req := &controllerpb.ConfigRequest{StewardId: "cluster-member"}

	got, err := cfgSvc.GetConfiguration(ctx, req)
	require.Error(t, err, "an unreadable stored DNA fails config resolution")
	assert.Nil(t, got, "no \"no configuration\" answer while the DNA is unread")
	_, err = checkedMembership(svc, "cluster-member")
	assert.Error(t, err, "the membership read reports the unread DNA")
	listed := svc.ListFleetStewards(ctx)
	require.Len(t, listed, 1, "the fleet list still lists the steward")
	assert.True(t, listed[0].DNAUnread())

	status, err := svc.ProcessHeartbeat(ctx, &controllerpb.HeartbeatRequest{StewardId: "cluster-member", Status: "active"})
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, status.Code)
	_, err = storage.GetLatestByDeviceID(ctx, "cluster-member")
	assert.Error(t, err, "the heartbeat stored no empty DNA over the unreadable record")

	resp, err = svc.SyncDNA(ctx, clusterMemberDNA(t, "cluster-member"))
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)

	got, err = cfgSvc.GetConfiguration(ctx, req)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, got.Status.Code, got.Status.Message)
	require.Len(t, got.Config.Config.Resources, 1)
	assert.Equal(t, "cluster-resource", got.Config.Config.Resources[0].Name)
	clusters, err := checkedMembership(svc, "cluster-member")
	require.NoError(t, err)
	assert.Equal(t, []string{"cm-cluster"}, clusters)
}

// TestMemberClustersChecked_StewardWithoutDNAIsNotAFault: a steward that never synced
// DNA has no DNA, which is not a read fault. It has no clusters, and membership and
// config resolution of another steward are unaffected.
func TestMemberClustersChecked_StewardWithoutDNAIsNotAFault(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	svc, _ := clusterMemberService(t)
	stewardStore := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, stewardStore.RegisterSteward(ctx, &business.StewardRecord{
		ID: "never-synced", TenantID: "tenant-cm", Status: business.StewardStatusActive, RegisteredAt: time.Now().UTC(),
	}))
	svc.SetStewardStore(stewardStore)

	require.NoError(t, svc.RegisterSteward("no-dna-entry", "tenant-cm", "addr-2", "active"))

	clusters, err := checkedMembership(svc, "no-dna-entry")
	require.NoError(t, err)
	assert.Empty(t, clusters)
	clusters, err = checkedMembership(svc, "cluster-member")
	require.NoError(t, err)
	assert.Equal(t, []string{"cm-cluster"}, clusters)
	assert.Len(t, svc.ListFleetStewards(ctx), 3)

	got, err := clusterOnlyConfigService(t, svc).GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "cluster-member"})
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_OK, got.Status.Code, got.Status.Message)
}

// TestLoadFromStorage_StewardWithoutDNAIsNotUnread: warm load of a steward
// that has a device tenant but no DNA history marks nothing: its config
// resolution answers "no configuration" when it has none.
func TestLoadFromStorage_StewardWithoutDNAIsNotUnread(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	storage := openFleetStorageAt(t, t.TempDir())
	t.Cleanup(func() { _ = storage.Close() })
	require.NoError(t, storage.SetDeviceTenant(ctx, "no-dna", "tenant-cm"))
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc.LoadFromStorage(ctx))
	_, known := svc.GetStewardInfo("no-dna")
	require.True(t, known)

	got, err := clusterOnlyConfigService(t, svc).GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "no-dna"})
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_NOT_FOUND, got.Status.Code)
	assert.Equal(t, NoConfigurationMessage, got.Status.Message)
}

// TestLoadFromStorage_UnreadableDNAOfAnotherSteward: a steward's cluster
// membership comes from its own DNA alone, so another steward's unreadable
// stored DNA fails only that other steward's config resolution.
func TestLoadFromStorage_UnreadableDNAOfAnotherSteward(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	dataDir := t.TempDir()

	before := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), before)
	for _, id := range []string{"cluster-member", "other-member"} {
		require.NoError(t, svc1.RegisterSteward(id, "tenant-cm", "addr-1", "active"))
		resp, err := svc1.SyncDNA(ctx, clusterMemberDNA(t, id))
		require.NoError(t, err)
		require.Equal(t, commonpb.Status_OK, resp.Code)
	}
	require.NoError(t, before.Close())
	corruptStoredDNA(t, dataDir, "other-member")

	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc.LoadFromStorage(ctx))
	cfgSvc := clusterOnlyConfigService(t, svc)

	got, err := cfgSvc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "cluster-member"})
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, got.Status.Code, got.Status.Message)
	assert.Len(t, got.Config.Config.Resources, 1)

	got, err = cfgSvc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "other-member"})
	require.Error(t, err)
	assert.Nil(t, got)
}
