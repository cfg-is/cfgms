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
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// TestDNAUnread_TransientReadFaultEndsWithoutADNASync: a steward whose stored
// DNA could not be read at warm load and that never syncs DNA again (its DNA
// did not change) is not stuck: once the stored record can be read, the next
// config resolution and role selection read it, use it and clear the mark.
func TestDNAUnread_TransientReadFaultEndsWithoutADNASync(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	dataDir := t.TempDir()

	storeClusterMemberDNA(t, dataDir)
	restore := corruptStoredDNA(t, dataDir, "cluster-member")

	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc.LoadFromStorage(ctx))
	cfgSvc := clusterOnlyConfigService(t, svc)
	req := &controllerpb.ConfigRequest{StewardId: "cluster-member"}

	_, err := cfgSvc.GetConfiguration(ctx, req)
	require.Error(t, err, "the stored DNA cannot be read yet")
	_, err = svc.StewardMatchesSelector(ctx, "tenant-cm", "cluster-member", "platform:linux")
	require.Error(t, err, "role selection fails while the stored DNA cannot be read")

	restore()

	matches, err := svc.StewardMatchesSelector(ctx, "tenant-cm", "cluster-member", "platform:linux")
	require.NoError(t, err, "role selection reads the stored DNA again")
	assert.True(t, matches, "the selector sees the stored DNA")
	got, err := cfgSvc.GetConfiguration(ctx, req)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, got.Status.Code, got.Status.Message)
	require.Len(t, got.Config.Config.Resources, 1)
	assert.Equal(t, "cluster-resource", got.Config.Config.Resources[0].Name)
	info, ok := svc.GetStewardInfo("cluster-member")
	require.True(t, ok)
	assert.False(t, info.dnaUnread, "the mark is cleared")
	assert.NotEmpty(t, info.DNA.GetFragments(), "the registry entry holds the stored DNA")
}

// TestDNAUnread_PeerNodeReadsDNASyncedToAnotherNode: two controller nodes
// share the fleet store. Both warm load a steward whose stored DNA cannot be
// read; the steward then syncs its DNA to one node only. The other node's
// config resolution reads the newly stored DNA and succeeds.
func TestDNAUnread_PeerNodeReadsDNASyncedToAnotherNode(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	dataDir := t.TempDir()

	storeClusterMemberDNA(t, dataDir)
	corruptStoredDNA(t, dataDir, "cluster-member")

	shared := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = shared.Close() })
	nodeA := NewControllerServiceWithStorage(logging.NewNoopLogger(), shared)
	nodeB := NewControllerServiceWithStorage(logging.NewNoopLogger(), shared)
	require.NoError(t, nodeA.LoadFromStorage(ctx))
	require.NoError(t, nodeB.LoadFromStorage(ctx))
	cfgA := clusterOnlyConfigService(t, nodeA)
	req := &controllerpb.ConfigRequest{StewardId: "cluster-member"}
	_, err := cfgA.GetConfiguration(ctx, req)
	require.Error(t, err, "node A cannot read the stored DNA yet")

	resp, err := nodeB.SyncDNA(ctx, clusterMemberDNA(t, "cluster-member"))
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)

	got, err := cfgA.GetConfiguration(ctx, req)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, got.Status.Code, got.Status.Message)
	require.Len(t, got.Config.Config.Resources, 1)
	assert.Equal(t, "cluster-resource", got.Config.Config.Resources[0].Name)
}
