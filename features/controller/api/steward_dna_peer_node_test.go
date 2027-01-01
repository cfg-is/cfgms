// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	common "github.com/cfgis/cfgms/api/proto/common"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Issue #7367: every node of a cluster answers GET /api/v1/stewards/{id}/dna with the
// DNA the steward stored last.

// setupDNAPeerNodes returns two controller nodes that share the DNA storage and the
// steward store. Their registries are their own. The logger of node B records its lines.
func setupDNAPeerNodes(t *testing.T) (nodeA, nodeB *Server, store business.StewardStore, dnaStore *fleetStorage.Manager) {
	t.Helper()
	nodeA, nodeB = setupTestServer(t), setupTestServerWithLogger(t, logging.NewCapturingLogger())
	seedTenantTree(t, nodeA)
	seedTenantTree(t, nodeB)
	dnaStore = wireFleetStorageBackedService(t, nodeA)
	nodeB.controllerService = service.NewControllerServiceWithStorage(logging.NewNoopLogger(), dnaStore)
	store = wireSharedStewardStore(t, nodeA)
	nodeB.SetStewardStore(store)
	nodeB.controllerService.SetStewardStore(store)
	return nodeA, nodeB, store, dnaStore
}

// getStewardDNA requests the DNA of id from server as an API key of tenantID.
func getStewardDNA(t *testing.T, server *Server, tenantID, id string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+id+"/dna", nil)
	req.Header.Set("X-API-Key", NewEphemeralTestKey(t, server, []string{"steward:read-dna"}, tenantID, 5*time.Minute))
	return serveRequest(server, req)
}

// syncStewardDNA syncs a DNA snapshot of id through server.
func syncStewardDNA(t *testing.T, server *Server, id, hostname, configHash string) {
	t.Helper()
	dna := testRegistrationDNA(t, map[string]string{"hostname": hostname, "os": "linux"})
	dna.Id, dna.ConfigHash = id, configHash
	resp, err := server.controllerService.SyncDNA(context.Background(), dna)
	require.NoError(t, err)
	require.Equal(t, common.Status_OK, resp.Code, resp.Message)
}

// requireSameStewardDNA asserts that both nodes answer the DNA read of id with the same
// data, the DNA synced with hostname and configHash, and returns it.
func requireSameStewardDNA(t *testing.T, nodeA, nodeB *Server, tenantID, id, hostname, configHash string) DNAInfo {
	t.Helper()
	var data [2]json.RawMessage
	var got DNAInfo
	for i, node := range []*Server{nodeA, nodeB} {
		rec := getStewardDNA(t, node, tenantID, id)
		require.Equal(t, http.StatusOK, rec.Code, "node %d: %s", i+1, rec.Body.String())
		handlersstewardsCharData(t, rec, &data[i])
		require.NoError(t, json.Unmarshal(data[i], &got))
		assert.Equal(t, hostname, got.Hostname, "node %d", i+1)
		assert.Equal(t, configHash, got.ConfigHash, "node %d", i+1)
	}
	assert.JSONEq(t, string(data[0]), string(data[1]))
	return got
}

func requireErrorCode(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	require.Equal(t, status, rec.Code, rec.Body.String())
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, code, resp.Error.Code)
}

func TestStewardDNA_EveryNodeGivesTheSameData(t *testing.T) {
	t.Parallel()
	nodeA, nodeB, store, _ := setupDNAPeerNodes(t)
	const id = "steward-dna-peer"
	require.NoError(t, nodeA.controllerService.RegisterSteward(id, "client-1", "", "active"))
	seedSteward(t, store, &business.StewardRecord{ID: id, TenantID: "client-1", Status: business.StewardStatusActive})
	nodeA.controllerService.RecordLauncherIdentity(id, business.LauncherReport{LauncherVersion: "v1.2.3"})
	syncStewardDNA(t, nodeA, id, "peer-host", "config-hash-1")
	_, known := nodeB.controllerService.GetStewardInfo(id)
	require.False(t, known, "precondition: node B has no entry for the steward")

	requireSameStewardDNA(t, nodeA, nodeB, "client-1", id, "peer-host", "config-hash-1")
}

// The second node loaded the steward at its start; the steward then synced and
// heartbeated through the first only. Both give the same data, also the launcher
// values, which come from the heartbeats.
func TestStewardDNA_NodeWithAnOlderEntryGivesTheSameData(t *testing.T) {
	t.Parallel()
	nodeA, nodeB, store, _ := setupDNAPeerNodes(t)
	const id = "steward-dna-older-entry"
	require.NoError(t, nodeA.controllerService.RegisterSteward(id, "client-1", "", "active"))
	seedSteward(t, store, &business.StewardRecord{ID: id, TenantID: "client-1", Status: business.StewardStatusActive})
	nodeA.controllerService.RecordLauncherIdentity(id, business.LauncherReport{
		LauncherVersion: "v1.2.3", LauncherChangeState: "pending", LauncherChangeVersion: "v1.3.0"})
	syncStewardDNA(t, nodeA, id, "host-1", "config-hash-1")
	require.NoError(t, nodeB.controllerService.LoadFromStorage(ctxkeys.WithSystem(context.Background())))

	nodeA.controllerService.RecordLauncherIdentity(id, business.LauncherReport{
		LauncherVersion: "v1.3.0", LauncherChangeState: "committed", LauncherChangeVersion: "v1.3.0"})
	syncStewardDNA(t, nodeA, id, "host-2", "config-hash-2")
	entry, known := nodeB.controllerService.GetStewardInfo(id)
	require.True(t, known)
	require.Equal(t, "v1.2.3", entry.LauncherVersion, "precondition: the entry of node B is older than the record")
	require.Equal(t, "pending", entry.LauncherChangeState)

	got := requireSameStewardDNA(t, nodeA, nodeB, "client-1", id, "host-2", "config-hash-2")
	assert.Equal(t, "v1.3.0", got.Attributes[service.FleetLauncherVersionAttr])
	assert.Equal(t, "committed", got.Attributes[service.FleetLauncherChangeStateAttr])
}

func TestStewardDNA_NodeWithoutAnEntryTellsTheCasesApart(t *testing.T) {
	t.Parallel()
	nodeA, nodeB, store, _ := setupDNAPeerNodes(t)
	seedSteward(t, store, &business.StewardRecord{ID: "steward-no-dna", TenantID: "client-1", Status: business.StewardStatusRegistered})
	const withDNA = "steward-dna-tenant"
	require.NoError(t, nodeA.controllerService.RegisterSteward(withDNA, "client-1", "", "active"))
	seedSteward(t, store, &business.StewardRecord{ID: withDNA, TenantID: "client-1", Status: business.StewardStatusActive})
	syncStewardDNA(t, nodeA, withDNA, "tenant-host", "config-hash-1")

	requireErrorCode(t, getStewardDNA(t, nodeB, "client-1", "steward-no-dna"), http.StatusNotFound, "DNA_NOT_FOUND")
	requireErrorCode(t, getStewardDNA(t, nodeB, "client-1", "steward-unknown"), http.StatusNotFound, "STEWARD_NOT_FOUND")
	requireErrorCode(t, getStewardDNA(t, nodeB, "msp-b", withDNA), http.StatusNotFound, "STEWARD_NOT_FOUND")
	requireErrorCode(t, getStewardDNA(t, nodeB, "msp-b", "steward-no-dna"), http.StatusNotFound, "STEWARD_NOT_FOUND")
	assert.Equal(t, http.StatusOK, getStewardDNA(t, nodeB, "msp-a", withDNA).Code, "the parent tenant may read it")
}

// A node that loaded the steward before a move through another node serves the DNA
// under the recorded tenant: to the new tenant only.
func TestStewardDNA_NodeWithAnOlderEntryServesTheRecordedTenant(t *testing.T) {
	t.Parallel()
	nodeA, nodeB, store, _ := setupDNAPeerNodes(t)
	const id = "steward-dna-moved"
	require.NoError(t, nodeA.controllerService.RegisterSteward(id, "msp-a", "", "active"))
	seedSteward(t, store, &business.StewardRecord{ID: id, TenantID: "msp-a", Status: business.StewardStatusActive})
	syncStewardDNA(t, nodeA, id, "host-before", "config-before")
	require.NoError(t, nodeB.controllerService.LoadFromStorage(ctxkeys.WithSystem(context.Background())))
	require.Equal(t, http.StatusOK, getStewardDNA(t, nodeB, "msp-a", id).Code)

	moved := postMoveSteward(nodeA, id, "msp-b")
	require.Equal(t, http.StatusOK, moved.Code, moved.Body.String())
	syncStewardDNA(t, nodeA, id, "host-after", "config-after")

	for name, node := range map[string]*Server{"node A": nodeA, "node B": nodeB} {
		requireErrorCode(t, getStewardDNA(t, node, "msp-a", id), http.StatusNotFound, "STEWARD_NOT_FOUND")
		rec := getStewardDNA(t, node, "msp-b", id)
		require.Equal(t, http.StatusOK, rec.Code, "%s: %s", name, rec.Body.String())
		var got DNAInfo
		handlersstewardsCharData(t, rec, &got)
		assert.Equal(t, "host-after", got.Hostname, name)
		assert.Equal(t, "config-after", got.ConfigHash, name)
	}
}

// Stored DNA that cannot be read is a 500 with a generic text on every node, also on
// the one whose entry holds DNA.
func TestStewardDNA_UnreadableStoreIsA500(t *testing.T) {
	t.Parallel()
	nodeA, nodeB, store, dnaStore := setupDNAPeerNodes(t)
	const id = "steward-dna-unreadable"
	require.NoError(t, nodeA.controllerService.RegisterSteward(id, "client-1", "", "active"))
	seedSteward(t, store, &business.StewardRecord{ID: id, TenantID: "client-1", Status: business.StewardStatusActive})
	syncStewardDNA(t, nodeA, id, "unreadable-host", "config-hash-1")
	require.NoError(t, dnaStore.Close())

	for _, node := range []*Server{nodeA, nodeB} {
		rec := getStewardDNA(t, node, "client-1", id)
		requireErrorCode(t, rec, http.StatusInternalServerError, "INTERNAL_ERROR")
		assert.NotContains(t, rec.Body.String(), "database")
		assert.NotContains(t, rec.Body.String(), "unreadable-host")
	}
}
