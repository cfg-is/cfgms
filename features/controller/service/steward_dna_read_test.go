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
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

const dnaReadSteward = "steward-dna-read"

// dnaReadNode is one controller node: a service with its own handle on the fleet
// store in dataDir.
func dnaReadNode(t *testing.T, dataDir string) *ControllerService {
	t.Helper()
	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	return NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
}

// syncDNARead syncs a DNA snapshot of the test steward through node.
func syncDNARead(t *testing.T, node *ControllerService, hostname, configHash string) {
	t.Helper()
	dna := makeTestDNA(dnaReadSteward, map[string]string{"hostname": hostname, "os": "linux"})
	dna.ConfigHash = configHash
	resp, err := node.SyncDNA(ctxkeys.WithSystem(context.Background()), dna)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code, resp.Message)
}

func readStewardDNA(node *ControllerService) (*commonpb.DNA, error) {
	return node.GetStewardDNA(context.Background(), &controllerpb.StewardRequest{StewardId: dnaReadSteward})
}

// requireStewardDNA asserts that node answers with the DNA synced with hostname and
// configHash.
func requireStewardDNA(t *testing.T, node *ControllerService, hostname, configHash string) {
	t.Helper()
	dna, err := readStewardDNA(node)
	require.NoError(t, err)
	require.NotNil(t, dna)
	assert.Equal(t, hostname, FlattenDNAFragments(dna.GetFragments())["hostname"])
	assert.Equal(t, configHash, dna.GetConfigHash())
}

// A node that never saw the steward answers with the DNA it synced to another node.
func TestGetStewardDNA_NodeWithoutAnEntry(t *testing.T) {
	dataDir := t.TempDir()
	nodeA, nodeB := dnaReadNode(t, dataDir), dnaReadNode(t, dataDir)
	require.NoError(t, nodeA.RegisterSteward(dnaReadSteward, "tenant-a", "addr-1", "active"))
	syncDNARead(t, nodeA, "host-1", "config-1")
	_, known := nodeB.GetStewardInfo(dnaReadSteward)
	require.False(t, known, "precondition: node B has no entry for the steward")

	requireStewardDNA(t, nodeB, "host-1", "config-1")
	requireStewardDNA(t, nodeA, "host-1", "config-1")
}

// A node that loaded the steward at its start answers with the DNA synced to another
// node after that.
func TestGetStewardDNA_NodeWithAnOlderEntry(t *testing.T) {
	dataDir := t.TempDir()
	nodeA := dnaReadNode(t, dataDir)
	require.NoError(t, nodeA.RegisterSteward(dnaReadSteward, "tenant-a", "addr-1", "active"))
	syncDNARead(t, nodeA, "host-1", "config-1")

	nodeB := dnaReadNode(t, dataDir)
	require.NoError(t, nodeB.LoadFromStorage(ctxkeys.WithSystem(context.Background())))
	requireStewardDNA(t, nodeB, "host-1", "config-1")

	syncDNARead(t, nodeA, "host-2", "config-2")
	info, known := nodeB.GetStewardInfo(dnaReadSteward)
	require.True(t, known)
	require.Equal(t, "config-1", info.DNA.GetConfigHash(), "precondition: the entry of node B is older than the record")

	requireStewardDNA(t, nodeB, "host-2", "config-2")
	requireStewardDNA(t, nodeA, "host-2", "config-2")
}

// A stored record that cannot be read is an error on every node, never the older DNA
// of the node's entry and never "no DNA".
func TestGetStewardDNA_UnreadableRecordIsAnError(t *testing.T) {
	dataDir := t.TempDir()
	withEntry, withoutEntry := dnaReadNode(t, dataDir), dnaReadNode(t, dataDir)
	require.NoError(t, withEntry.RegisterSteward(dnaReadSteward, "tenant-a", "addr-1", "active"))
	syncDNARead(t, withEntry, "host-1", "config-1")
	restore := corruptStoredDNA(t, dataDir, dnaReadSteward)

	for name, node := range map[string]*ControllerService{"node with an entry": withEntry, "node without one": withoutEntry} {
		dna, err := readStewardDNA(node)
		require.Error(t, err, name)
		assert.Nil(t, dna, name)
	}

	restore()
	requireStewardDNA(t, withEntry, "host-1", "config-1")
	requireStewardDNA(t, withoutEntry, "host-1", "config-1")
}

// Without a stored record the entry of the node answers, with a copy: a caller that
// changes the answer does not change the registry.
func TestGetStewardDNA_EntryAnswersOnlyWithoutARecord(t *testing.T) {
	nodes := map[string]*ControllerService{
		"no DNA storage":        NewControllerService(logging.NewNoopLogger()),
		"storage has no record": dnaReadNode(t, t.TempDir()),
	}
	for name, node := range nodes {
		t.Run(name, func(t *testing.T) {
			dna := makeTestDNA(dnaReadSteward, map[string]string{"hostname": "host-1", "os": "linux"})
			dna.ConfigHash = "config-1"
			node.stewards[dnaReadSteward] = newDurableEntry(dnaReadSteward, "tenant-a", "active", dna, false, time.Now())

			got, err := readStewardDNA(node)
			require.NoError(t, err)
			require.NotNil(t, got)
			got.ConfigHash = "changed by the caller"
			got.Fragments = nil
			requireStewardDNA(t, node, "host-1", "config-1")
		})
	}
}

// A steward without DNA has none on every node: the empty DNA that stands for it in a
// registry entry or in the store is not an answer.
func TestGetStewardDNA_NoDNA(t *testing.T) {
	node := dnaReadNode(t, t.TempDir())
	got, err := readStewardDNA(node)
	require.NoError(t, err)
	assert.Nil(t, got, "node without an entry")

	node.stewards[dnaReadSteward] = newDurableEntry(dnaReadSteward, "tenant-a", "active", nil, false, time.Now())
	got, err = readStewardDNA(node)
	require.NoError(t, err)
	assert.Nil(t, got, "node with an entry built without DNA")

	require.NoError(t, node.RegisterSteward(dnaReadSteward, "tenant-a", "addr-1", "active"))
	record, err := node.dnaStorage.GetLatestByDeviceID(context.Background(), dnaReadSteward)
	require.NoError(t, err)
	require.Empty(t, record.DNA.GetFragments(), "precondition: the registration stored an empty DNA")
	got, err = readStewardDNA(node)
	require.NoError(t, err)
	assert.Nil(t, got, "steward registered without DNA")
}

// A status change handled by a node whose entry is older than the record stores the
// new status with the latest DNA: the older DNA does not become the latest record.
func TestUpdateStewardStatusDurable_KeepsTheLatestDNA(t *testing.T) {
	dataDir := t.TempDir()
	nodeA := dnaReadNode(t, dataDir)
	require.NoError(t, nodeA.RegisterSteward(dnaReadSteward, "tenant-a", "addr-1", "active"))
	syncDNARead(t, nodeA, "host-1", "config-1")
	nodeB := dnaReadNode(t, dataDir)
	require.NoError(t, nodeB.LoadFromStorage(ctxkeys.WithSystem(context.Background())))
	syncDNARead(t, nodeA, "host-2", "config-2")

	require.NoError(t, nodeB.UpdateStewardStatusDurable(dnaReadSteward, "tenant-a", "tampered"))

	requireStewardDNA(t, nodeA, "host-2", "config-2")
	requireStewardDNA(t, nodeB, "host-2", "config-2")
	record, err := nodeA.dnaStorage.GetLatestByDeviceID(context.Background(), dnaReadSteward)
	require.NoError(t, err)
	assert.Equal(t, "tampered", record.Status)
	assert.Equal(t, "tenant-a", record.TenantID)
}

// A status change while the stored DNA cannot be read changes the status on the node
// and stores nothing over the record.
func TestUpdateStewardStatusDurable_UnreadableRecordIsNotReplaced(t *testing.T) {
	dataDir := t.TempDir()
	node := dnaReadNode(t, dataDir)
	require.NoError(t, node.RegisterSteward(dnaReadSteward, "tenant-a", "addr-1", "active"))
	syncDNARead(t, node, "host-1", "config-1")
	restore := corruptStoredDNA(t, dataDir, dnaReadSteward)

	require.NoError(t, node.UpdateStewardStatusDurable(dnaReadSteward, "tenant-a", "tampered"))

	info, known := node.GetStewardInfo(dnaReadSteward)
	require.True(t, known)
	assert.Equal(t, "tampered", info.Status)
	_, err := readStewardDNA(node)
	require.Error(t, err, "the unreadable record is still the latest one")
	restore()
	requireStewardDNA(t, node, "host-1", "config-1")
}
