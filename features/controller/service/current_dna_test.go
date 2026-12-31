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
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// loadedEntryFixture is two controller nodes on one DNA store. The steward "cluster-member"
// of tenant-cm is connected to node A. It reported windows and no cluster when node B
// started and loaded it, and linux and the cluster cm-cluster since, through node A.
type loadedEntryFixture struct {
	dataDir      string
	nodeA, nodeB *ControllerService
	configB      *ConfigurationServiceV2
}

func windowsDNA() *commonpb.DNA {
	return &commonpb.DNA{Id: "cluster-member", Fragments: []*commonpb.Fragment{
		mustFragment("host:os", map[string]interface{}{"os": "windows"}),
		mustFragment("hostname", map[string]interface{}{"hostname": "cm-host"}),
	}}
}

func syncDNAThrough(t *testing.T, node *ControllerService, dna *commonpb.DNA) {
	t.Helper()
	result, err := node.SyncDNA(ctxkeys.WithSystem(context.Background()), dna)
	require.NoError(t, err)
	require.Equal(t, DNAStored, result.Outcome)
}

func connectTo(t *testing.T, node *ControllerService) *registry.StewardConnection {
	t.Helper()
	conn := &registry.StewardConnection{StewardID: "cluster-member", ConnectionID: t.Name()}
	require.NoError(t, node.ResetCapabilities(context.Background(), conn))
	return conn
}

func newLoadedEntryFixture(t *testing.T) *loadedEntryFixture {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	f := &loadedEntryFixture{dataDir: t.TempDir()}
	storage := openFleetStorageAt(t, f.dataDir)
	t.Cleanup(func() { _ = storage.Close() })

	f.nodeA = NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, f.nodeA.RegisterSteward("cluster-member", "tenant-cm", "", "active"))
	connectTo(t, f.nodeA)
	syncDNAThrough(t, f.nodeA, windowsDNA())

	f.nodeB = NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, f.nodeB.LoadFromStorage(ctx))
	require.NotNil(t, f.nodeB.registryDNA("cluster-member"), "precondition: node B has an entry")
	syncDNAThrough(t, f.nodeA, clusterMemberDNA(t, "cluster-member"))

	f.configB = clusterOnlyConfigService(t, f.nodeB)
	t.Cleanup(f.configB.Close)
	for _, os := range []string{"linux", "windows"} {
		storeRoleConfig(t, f.configB.GetConfigStore(), "tenant-cm", os, "os:"+os, stewardtypes.StewardConfig{
			Resources: []stewardtypes.ResourceConfig{{Name: os + "-role", Module: "file"}},
		})
	}
	return f
}

// requireSelected asserts which roles and cluster policies node B applies to the steward:
// in the configuration it resolves and in the match that a role edit makes.
func (f *loadedEntryFixture) requireSelected(t *testing.T, os string, want ...string) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	resp, err := f.configB.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "cluster-member"})
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Status.Code, resp.Status.Message)
	var names []string
	for _, r := range resp.Config.Config.Resources {
		names = append(names, r.Name)
	}
	assert.ElementsMatch(t, want, names)
	for _, selected := range []string{"linux", "windows"} {
		matches, err := f.nodeB.StewardMatchesSelector(ctx, "tenant-cm", "cluster-member", "os:"+selected)
		require.NoError(t, err)
		assert.Equal(t, selected == os, matches, "os:%s", selected)
	}
}

// A node that loaded a steward when it started selects the layers of its configuration by
// the DNA that the steward has stored through another node since, and keeps its entry as it
// is.
func TestCurrentDNA_EntryLoadedAtTheStartOfTheNode(t *testing.T) {
	f := newLoadedEntryFixture(t)
	f.requireSelected(t, "linux", "linux-role", "cluster-resource")
	assert.Equal(t, "windows", FlattenDNAFragments(f.nodeB.registryDNA("cluster-member").GetFragments())["os"],
		"the read does not change the registry entry")
}

// The steward connects to node B, syncs its DNA there and moves back to node A. While it is
// connected to node B the entry decides; after that the stored DNA does again.
func TestCurrentDNA_StewardThatLeftTheNode(t *testing.T) {
	f := newLoadedEntryFixture(t)
	conn := connectTo(t, f.nodeB)
	f.requireSelected(t, "windows", "windows-role")
	syncDNAThrough(t, f.nodeB, clusterMemberDNA(t, "cluster-member"))
	f.requireSelected(t, "linux", "linux-role", "cluster-resource")

	f.nodeB.CapabilityConnectionClosed(conn)
	syncDNAThrough(t, f.nodeA, windowsDNA())
	f.requireSelected(t, "windows", "windows-role")
}

// Stored DNA that cannot be read is an error, not a reason to use the older DNA of the entry.
func TestCurrentDNA_UnreadableStoredDNAIsAnError(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	f := newLoadedEntryFixture(t)
	corruptStoredDNA(t, f.dataDir, "cluster-member")

	_, err := f.configB.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: "cluster-member"})
	assert.ErrorIs(t, err, errFleetSourcesUnreadable)
	_, err = f.nodeB.StewardMatchesSelector(ctx, "tenant-cm", "cluster-member", "os:windows")
	assert.ErrorIs(t, err, errFleetSourcesUnreadable)
	_, err = (&clusterRegistryAdapter{controllerSvc: f.nodeB, configStore: f.configB.GetConfigStore()}).MemberClustersChecked(ctx, "cluster-member")
	assert.ErrorIs(t, err, errFleetSourcesUnreadable)
}
