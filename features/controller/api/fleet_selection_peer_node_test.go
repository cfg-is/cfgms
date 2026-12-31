// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Issue #7477: a fleet selector on one node is decided by the DNA the steward stored last,
// and a steward whose stored DNA cannot be read is named on the response.

const selectionSteward = "steward-selection-peer"

// setupSelectionPeerNodes returns two controller nodes that share the DNA storage, in the
// directory returned, and the steward store. The steward is attached to node A, and node B
// has loaded it.
func setupSelectionPeerNodes(t *testing.T) (nodeA, nodeB *Server, dataDir string) {
	t.Helper()
	nodeA, nodeB = setupTestServer(t), setupTestServer(t)
	cfg := fleetStorage.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.EnableDeduplication = false
	dnaStore, err := fleetStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = dnaStore.Close() })

	stewards := newTestSQLiteStewardStore(t)
	for _, node := range []*Server{nodeA, nodeB} {
		seedTenantTree(t, node)
		node.controllerService = service.NewControllerServiceWithStorage(logging.NewNoopLogger(), dnaStore)
		node.SetStewardStore(stewards)
		node.controllerService.SetStewardStore(stewards)
		node.fleetQuery = fleet.NewMemoryQuery(&controllerServiceAdapter{svc: node.controllerService})
	}

	require.NoError(t, nodeA.controllerService.RegisterSteward(selectionSteward, "client-1", "", "active"))
	seedSteward(t, stewards, &business.StewardRecord{ID: selectionSteward, TenantID: "client-1", Status: business.StewardStatusActive})
	syncStewardDNA(t, nodeA, selectionSteward, "old-host", "config-hash-1")
	require.NoError(t, nodeB.controllerService.LoadFromStorage(ctxkeys.WithSystem(context.Background())))
	return nodeA, nodeB, cfg.DataDir
}

// breakStoredDNA makes the stored DNA records of id unreadable.
func breakStoredDNA(t *testing.T, dataDir, id string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "dna.db")+"?_pragma=busy_timeout(5000)")
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	result, err := db.Exec(`UPDATE dna_history SET dna_json = '{' WHERE device_id = ?`, id)
	require.NoError(t, err)
	changed, err := result.RowsAffected()
	require.NoError(t, err)
	require.Positive(t, changed)
}

// resolveOn posts selector to the resolve route of server as an API key of tenantID.
func resolveOn(t *testing.T, server *Server, tenantID, selector string) (*httptest.ResponseRecorder, []StewardInfo) {
	t.Helper()
	body, err := json.Marshal(SelectorResolveRequest{Selector: selector})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/resolve", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", NewEphemeralTestKey(t, server, []string{"steward:list"}, tenantID, ephemeralTTL))
	rec := serveRequest(server, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var matched []StewardInfo
	handlersstewardsCharData(t, rec, &matched)
	return rec, matched
}

const selectionStewardReport = `{"count":1,"reason":"dna_unreadable","steward_ids":["` + selectionSteward + `"]}`

func TestFleetSelection_PeerNodeDecidesByTheDNAStoredLast(t *testing.T) {
	nodeA, nodeB, _ := setupSelectionPeerNodes(t)
	syncStewardDNA(t, nodeA, selectionSteward, "new-host", "config-hash-2")

	rec, matched := resolveOn(t, nodeB, "client-1", "name:new-host")
	require.Len(t, matched, 1)
	assert.Equal(t, selectionSteward, matched[0].ID)
	assert.Empty(t, rec.Header().Get(stewardsUndecidedHeader))

	_, matched = resolveOn(t, nodeB, "client-1", "name:old-host")
	assert.Empty(t, matched)
}

func TestFleetSelection_UnreadableDNAIsNamedToTheCallerThatMayReadIt(t *testing.T) {
	_, nodeB, dataDir := setupSelectionPeerNodes(t)
	breakStoredDNA(t, dataDir, selectionSteward)

	for _, tenantID := range []string{"client-1", "msp-a"} {
		rec, matched := resolveOn(t, nodeB, tenantID, "os:linux")
		assert.Empty(t, matched, tenantID)
		assert.JSONEq(t, selectionStewardReport, rec.Header().Get(stewardsUndecidedHeader), tenantID)
	}

	rec, matched := resolveOn(t, nodeB, "msp-b", "os:linux")
	assert.Empty(t, matched)
	assert.Empty(t, rec.Header().Get(stewardsUndecidedHeader))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil)
	req.Header.Set("X-API-Key", NewEphemeralTestKey(t, nodeB, []string{"steward:list"}, "client-1", ephemeralTTL))
	listed := serveRequest(nodeB, req)
	require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
	var stewards []StewardInfo
	handlersstewardsCharData(t, listed, &stewards)
	require.Len(t, stewards, 1)
	assert.True(t, stewards[0].DNAUnreadable)
}

// An action leaves the undecided steward out and says so, also when nothing matched.
func TestFleetSelection_ConfigPushNamesTheStewardItLeftOut(t *testing.T) {
	_, nodeB, dataDir := setupSelectionPeerNodes(t)
	breakStoredDNA(t, dataDir, selectionSteward)

	payload := validPushPayload()
	payload.Selector, payload.TenantID = "os:linux", "client-1"
	rec := httptest.NewRecorder()
	nodeB.handleConfigPush(rec, withAdminPrincipal(newPushRequest(t, payload)))

	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var pushed ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &pushed))
	assert.Empty(t, pushed.Deliveries)
	assert.JSONEq(t, selectionStewardReport, rec.Header().Get(stewardsUndecidedHeader))
}
