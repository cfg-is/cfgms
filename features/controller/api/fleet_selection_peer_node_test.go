// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// Issue #7477: each route that selects stewards by a filter names the steward whose stored
// DNA cannot be read, and does not act on it.

// unreadRoute sends one request whose selection only the unread DNA decides. The server it
// builds reads the fleet of node, and the request asserts that the steward was not acted on.
type unreadRoute struct {
	name string
	send func(t *testing.T, node *Server) *httptest.ResponseRecorder
}

func TestFleetSelection_EveryRouteNamesTheStewardWithUnreadDNA(t *testing.T) {
	t.Parallel()
	_, nodeB, dataDir := setupSelectionPeerNodes(t)
	breakStoredDNA(t, dataDir, selectionSteward)

	routes := []unreadRoute{
		{"GET /api/v1/stewards?os", listUnread("/api/v1/stewards?os=linux")},
		{"GET /api/v1/stewards?q", listUnread("/api/v1/stewards?q=os:linux")},
		{"POST /api/v1/jobs", jobUnread},
		{"POST /api/v1/stewards/upgrade", upgradeUnread},
		{"POST /api/v1/runs/command", runCommandUnread},
		{"POST /api/v1/osquery/query", osqueryUnread},
		{"POST /api/v1/query", factQueryUnread},
		{"POST /api/v1/query/raw", rawQueryUnread},
		{"POST /api/v1/rollout", rolloutUnread},
		{"POST /api/v1/operator-payload/sign/begin", signBeginUnread},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			rec := route.send(t, nodeB)
			assert.JSONEq(t, selectionStewardReport, rec.Header().Get(stewardsUndecidedHeader),
				"status %d: %s", rec.Code, rec.Body.String())
		})
	}
}

// Issue #7477: a root caller that may read a client tenant only with a tenant crossing is
// told nothing about the stewards of that tenant.
func TestFleetSelection_UndecidedStewardsOfAWalledOffTenantAreNotNamed(t *testing.T) {
	t.Parallel()
	_, nodeB, dataDir := setupSelectionPeerNodes(t)
	wireCrossingStore(t, nodeB)
	breakStoredDNA(t, dataDir, selectionSteward)

	listAs := func(operator *Principal) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards?os=linux", nil)
		nodeB.handleListStewards(rec, asRootOperator(req, operator, nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return rec
	}

	assert.Empty(t, listAs(boundRootOperator("unread-no-crossing")).Header().Get(stewardsUndecidedHeader))

	operator := boundRootOperator("unread-crossing")
	grantCrossing(t, nodeB, operator.ID, "client-1")
	assert.JSONEq(t, selectionStewardReport, listAs(operator).Header().Get(stewardsUndecidedHeader))
}

func listUnread(path string) func(*testing.T, *Server) *httptest.ResponseRecorder {
	return func(t *testing.T, node *Server) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-API-Key", NewEphemeralTestKey(t, node, []string{"steward:list"}, "client-1", ephemeralTTL))
		rec := serveRequest(node, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var listed []StewardInfo
		handlersstewardsCharData(t, rec, &listed)
		assert.Empty(t, listed)
		return rec
	}
}

func jobUnread(t *testing.T, node *Server) *httptest.ResponseRecorder {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)
	server.fleetQuery = node.fleetQuery

	rec := postCreateJobAs(server, adminPrincipal(), `{"selector":"os:linux"}`)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var created createJobResponse
	handlersstewardsCharData(t, rec, &created)
	assert.Zero(t, created.TargetCount)
	return rec
}

func upgradeUnread(t *testing.T, node *Server) *httptest.ResponseRecorder {
	server, store := setupUpgradeServer(t, "client-1", nil)
	server.fleetQuery = node.fleetQuery
	body, err := json.Marshal(dispatchUpgradeRequest{
		Selector: "os:linux", Version: "v0.5.21", Platform: "linux", Arch: "amd64"})
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/upgrade", bytes.NewReader(body))
	server.handleDispatchUpgrade(rec, withAdminPrincipal(req))
	records, err := store.ListUpgradesBySteward(context.Background(), selectionSteward)
	require.NoError(t, err)
	assert.Empty(t, records)
	return rec
}

func runCommandUnread(t *testing.T, node *Server) *httptest.ResponseRecorder {
	server, _, queue := setupRunServer(t, nil)
	server.fleetQuery = node.fleetQuery
	caller := runPrincipal("unread-runner", []string{"steward:execute-scripts"}, "")
	content := []byte("echo hello")

	rec := postRunCommand(t, server, caller, withEnvelopeFields(map[string]interface{}{
		"target":  "os:linux",
		"content": base64.StdEncoding.EncodeToString(content),
		"shell":   "bash",
	}, signedOperatorEnvelopeFields(t, server, caller.ID, content, "bash", []string{selectionSteward})))
	assert.Equal(t, "NO_TARGETS_MATCHED", errCode(t, rec.Body.Bytes()))
	assert.Empty(t, queue.PeekForDevice(selectionSteward))
	return rec
}

func osqueryUnread(t *testing.T, node *Server) *httptest.ResponseRecorder {
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(silentDispatcher{t})
	server.fleetQuery = node.fleetQuery
	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "os:linux"}

	rec := httptest.NewRecorder()
	server.handleOsqueryQuery(rec, makeOsqueryRequest(t, server, body, osqueryStrongPrincipal()))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return rec
}

// askOnNode sends a fleet question as a person of the MSP above the steward.
func askOnNode(t *testing.T, node, server *Server, person *Principal, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	createTestTenant(t, server, "client-1", asMSPA)
	server.fleetQuery = node.fleetQuery
	rec := routeCall(t, server, person, http.MethodPost, path, body, "osquery:execute")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return rec
}

func factQueryUnread(t *testing.T, node *Server) *httptest.ResponseRecorder {
	server, person := fqServer(t)
	return askOnNode(t, node, server, person, "/api/v1/query",
		fleetQueryRequest{Kind: "uptime", Selector: "os:linux"})
}

func rawQueryUnread(t *testing.T, node *Server) *httptest.ResponseRecorder {
	server, person := rawServer(t, "unread-raw", []string{"uptime"})
	return askOnNode(t, node, server, person, "/api/v1/query/raw",
		fleetRawQueryRequest{SQL: rawUptime, Selector: "os:linux"})
}

func rolloutUnread(t *testing.T, node *Server) *httptest.ResponseRecorder {
	server, _, _ := setupRolloutServer(t, "client-1", nil)
	server.fleetQuery = node.fleetQuery
	rec := doStartRollout(server, "client-1", "v0.5.21")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "the ring of some stewards is unknown")
	return rec
}

func signBeginUnread(t *testing.T, node *Server) *httptest.ResponseRecorder {
	server, username := setupOperatorPayloadSignServer(t)
	server.fleetQuery = node.fleetQuery
	injectSignCredential(t, server, username, []byte("cred-1"), []byte("pubkey"), 0)
	body, err := json.Marshal(OperatorPayloadSignBeginRequest{
		Selector: "os:linux", Content: []byte("echo hi"), Shell: "bash"})
	require.NoError(t, err)

	rec := doSignBegin(t, server, &Principal{ID: testAccountID(t, server, username)}, "sess", bytes.NewReader(body))
	assert.Equal(t, "NO_TARGETS_MATCHED", errCode(t, rec.Body.Bytes()))
	return rec
}
