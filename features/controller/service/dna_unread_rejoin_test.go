// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// restartedWithUnreadableDNA stores the cluster DNA of steward cluster-member
// (tenant tenant-cm) in a real fleet store, corrupts the stored record, and
// returns a controller restarted on that store without warm load, with a
// steward store that holds the steward's active record.
func restartedWithUnreadableDNA(t *testing.T) (*ControllerService, *fleetStorage.Manager) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	dataDir := t.TempDir()
	storeClusterMemberDNA(t, dataDir)
	corruptStoredDNA(t, dataDir, "cluster-member")

	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	stewardStore := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, stewardStore.RegisterSteward(ctx, &business.StewardRecord{
		ID: "cluster-member", TenantID: "tenant-cm", Status: business.StewardStatusActive, RegisteredAt: time.Now().UTC(),
	}))
	svc.SetStewardStore(stewardStore)
	return svc, storage
}

// storeClusterMemberDNA registers steward cluster-member (tenant tenant-cm)
// with a controller on the fleet store at dataDir, stores its cluster DNA and
// closes the store.
func storeClusterMemberDNA(t *testing.T, dataDir string) {
	t.Helper()
	before := openFleetStorageAt(t, dataDir)
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), before)
	require.NoError(t, svc.RegisterSteward("cluster-member", "tenant-cm", "addr-1", "active"))
	resp, err := svc.SyncDNA(ctxkeys.WithSystem(context.Background()), clusterMemberDNA(t, "cluster-member"))
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)
	require.NoError(t, before.Close())
}

// assertConfigFailsUntilDNASync checks that cluster-member's registry entry
// stands for unread DNA: config resolution fails (never "no configuration"), a
// degenerate DNA snapshot is not accepted, a heartbeat stores no DNA over the
// unreadable record, and a DNA sync ends it all.
func assertConfigFailsUntilDNASync(t *testing.T, svc *ControllerService, storage *fleetStorage.Manager) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	cfgSvc := clusterOnlyConfigService(t, svc)
	req := &controllerpb.ConfigRequest{StewardId: "cluster-member"}

	got, err := cfgSvc.GetConfiguration(ctx, req)
	require.Error(t, err, "an unreadable stored DNA fails config resolution")
	assert.Nil(t, got, "no \"no configuration\" answer while the DNA is unread")
	_, err = svc.ListFleetStewardsCheckedFor(ctx, "cluster-member")
	assert.Error(t, err, "the checked fleet list reports the unread DNA")

	partial := &commonpb.DNA{Id: "cluster-member", Fragments: []*commonpb.Fragment{
		mustFragment("hostname", map[string]interface{}{"hostname": "cm-host"}),
	}}
	resp, err := svc.SyncDNA(ctx, partial)
	require.NoError(t, err)
	assert.Contains(t, resp.Message, "DNA rejected",
		"a degenerate snapshot is not accepted over a stored record that cannot be read")
	_, err = cfgSvc.GetConfiguration(ctx, req)
	require.Error(t, err, "the rejected snapshot leaves the DNA unread")

	status, err := svc.ProcessHeartbeat(ctx, &controllerpb.HeartbeatRequest{StewardId: "cluster-member", Status: "active"})
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, status.Code)
	_, err = storage.GetLatestByDeviceID(ctx, "cluster-member")
	assert.Error(t, err, "no DNA was stored over the unreadable record")

	resp, err = svc.SyncDNA(ctx, clusterMemberDNA(t, "cluster-member"))
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)

	got, err = cfgSvc.GetConfiguration(ctx, req)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, got.Status.Code, got.Status.Message)
	require.Len(t, got.Config.Config.Resources, 1)
	assert.Equal(t, "cluster-resource", got.Config.Config.Resources[0].Name)
}

// TestAcceptRegistration_ReconnectionWithUnreadableDNAFailsConfigResolution:
// a steward that reconnects to a controller that does not hold it in memory is
// rebuilt from the steward store; when its stored DNA cannot be read, its config
// resolution fails until its DNA is synced again.
func TestAcceptRegistration_ReconnectionWithUnreadableDNAFailsConfigResolution(t *testing.T) {
	svc, storage := restartedWithUnreadableDNA(t)

	tenantCtx := context.WithValue(context.Background(), ctxkeys.TenantID, "tenant-cm")
	resp, err := svc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
		IsReconnection: true,
		InitialDna:     &commonpb.DNA{Id: "cluster-member"},
	})
	require.NoError(t, err)
	require.Equal(t, "cluster-member", resp.StewardId)

	assertConfigFailsUntilDNASync(t, svc, storage)
}

// TestAcceptRegistration_ReconnectionKeepsWarmLoadUnreadMark: a steward that
// warm load found with unreadable DNA and that then reconnects with a bare
// snapshot keeps failing config resolution until its DNA is synced.
func TestAcceptRegistration_ReconnectionKeepsWarmLoadUnreadMark(t *testing.T) {
	svc, storage := restartedWithUnreadableDNA(t)
	require.NoError(t, svc.LoadFromStorage(ctxkeys.WithSystem(context.Background())))

	tenantCtx := context.WithValue(context.Background(), ctxkeys.TenantID, "tenant-cm")
	resp, err := svc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
		IsReconnection: true,
		InitialDna:     &commonpb.DNA{Id: "cluster-member"},
	})
	require.NoError(t, err)
	require.Equal(t, "cluster-member", resp.StewardId)

	assertConfigFailsUntilDNASync(t, svc, storage)
}

// TestEnsureSteward_UnreadableDNAFailsConfigResolution: an authenticated
// connect that adds the steward to the registry from durable storage marks the
// entry when the stored DNA cannot be read, and stores no stub DNA over it.
func TestEnsureSteward_UnreadableDNAFailsConfigResolution(t *testing.T) {
	svc, storage := restartedWithUnreadableDNA(t)

	svc.EnsureSteward("cluster-member", "", "active")
	info, known := svc.GetStewardInfo("cluster-member")
	require.True(t, known)
	require.Equal(t, "tenant-cm", info.TenantID)
	_, err := storage.GetLatestByDeviceID(ctxkeys.WithSystem(context.Background()), "cluster-member")
	require.Error(t, err, "EnsureSteward stored no stub DNA over the unreadable record")

	assertConfigFailsUntilDNASync(t, svc, storage)
}

// TestRecordHeartbeat_UnreadableDNAFailsConfigResolution: the heartbeat
// backstop that adds an absent steward to the registry marks the entry when
// its stored DNA cannot be read.
func TestRecordHeartbeat_UnreadableDNAFailsConfigResolution(t *testing.T) {
	svc, storage := restartedWithUnreadableDNA(t)

	require.True(t, svc.RecordHeartbeat("cluster-member", "1.0.0", time.Now()))

	assertConfigFailsUntilDNASync(t, svc, storage)
}

// TestRegisterSteward_UnreadableDNAFailsConfigResolution: registering a
// steward again (the HTTP registration path) on a controller that cannot read
// its stored DNA, whether or not warm load built its entry, marks the entry and
// stores no registration stub over the unreadable record.
func TestRegisterSteward_UnreadableDNAFailsConfigResolution(t *testing.T) {
	for _, warmLoad := range []bool{false, true} {
		t.Run(map[bool]string{false: "no warm load", true: "after warm load"}[warmLoad], func(t *testing.T) {
			svc, storage := restartedWithUnreadableDNA(t)
			if warmLoad {
				require.NoError(t, svc.LoadFromStorage(ctxkeys.WithSystem(context.Background())))
			}

			require.NoError(t, svc.RegisterStewardWithAttributes("cluster-member", "tenant-cm", "addr-2", "registered",
				map[string]string{"hostname": "cm-host", "os": "linux"}))
			_, err := storage.GetLatestByDeviceID(ctxkeys.WithSystem(context.Background()), "cluster-member")
			require.Error(t, err, "the registration stored no stub DNA over the unreadable record")

			assertConfigFailsUntilDNASync(t, svc, storage)
		})
	}
}
