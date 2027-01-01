// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	pkgconfig "github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	schedule "github.com/cfgis/cfgms/pkg/maintenance/schedule"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// Issue #7477: every node of a cluster answers the configuration reads of a steward, also a
// node that knows the steward only from its durable record. Such a node answers 500 when it
// cannot know which layers apply, for example a tag role on a node with no tag store.

const configPeerSteward = "steward-config-peer"

// configPeerRoutes are the steward routes that answer from the resolved configuration.
var configPeerRoutes = []string{"/config", "/config/effective", "/reboot-window"}

// setupConfigPeerNodes returns two controller nodes that share the steward store, the DNA
// storage, the tag store and the configuration store. The steward configPeerSteward of
// client-1 (root > msp-a > client-1) is attached to node A only. Its configuration has a
// resource from each of: the policy of msp-a, a role that selects its reported os, a role
// that selects its tag, and its own document, which also declares a reboot window.
func setupConfigPeerNodes(t *testing.T) (nodeA, nodeB *Server) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	nodeA, nodeB, stewards, _ := setupDNAPeerNodes(t)

	tags, err := tagstore.NewFromDSN(filepath.Join(t.TempDir(), "tags.db"), logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, tags.Initialize(ctx))
	t.Cleanup(func() { _ = tags.Close() })
	require.NoError(t, tags.Set(ctx, configPeerSteward, []string{"kiosk"}))

	shared := pkgtesting.SetupTestStorage(t)
	for _, td := range []*business.TenantData{
		{ID: testRootTenantID},
		{ID: "msp-a", ParentID: testRootTenantID},
		{ID: "client-1", ParentID: "msp-a"},
		{ID: "msp-b", ParentID: testRootTenantID},
	} {
		td.Name, td.Status = td.ID, business.TenantStatusActive
		require.NoError(t, shared.GetTenantStore().CreateTenant(ctx, td))
	}
	for _, node := range []*Server{nodeA, nodeB} {
		wireCrossingStore(t, node)
		node.controllerService.SetTagStore(tags)
		node.configService = service.NewConfigurationServiceV2(logging.NewNoopLogger(), shared, node.controllerService)
		t.Cleanup(node.configService.Close)
	}

	require.NoError(t, nodeA.controllerService.RegisterSteward(configPeerSteward, "client-1", "", "active"))
	seedSteward(t, stewards, &business.StewardRecord{ID: configPeerSteward, TenantID: "client-1", Status: business.StewardStatusActive})
	syncStewardDNA(t, nodeA, configPeerSteward, "peer-host", "config-hash-1")

	window, _, err := schedule.Parse([]byte(sampleScheduleYAML))
	require.NoError(t, err)
	device := configPeerDocument("own-document")
	device.Steward.ID = configPeerSteward
	device.Steward.RebootWindow = window
	require.NoError(t, nodeA.configService.SetConfiguration(ctx, "client-1", configPeerSteward, &device))

	policyKey, ok := pkgconfig.TenantLevelConfigKey(pkgconfig.LevelClient, "msp-a")
	require.True(t, ok)
	policy, err := yaml.Marshal(configPeerDocument("msp-policy"))
	require.NoError(t, err)
	storeConfigPeerEntry(t, shared.GetConfigStore(), policyKey, policy, cfgconfig.ConfigFormatYAML)
	for name, selector := range map[string]string{"os-role": "os:linux", "tag-role": "tag:kiosk", "other-role": "os:windows"} {
		role, err := json.Marshal(map[string]interface{}{"name": name, "selector": selector, "fragment": configPeerDocument(name)})
		require.NoError(t, err)
		storeConfigPeerEntry(t, shared.GetConfigStore(),
			&cfgconfig.ConfigKey{TenantID: "client-1", Namespace: "role-policies", Name: name}, role, cfgconfig.ConfigFormatJSON)
	}
	return nodeA, nodeB
}

// configPeerDocument is a configuration document with one file resource called name.
func configPeerDocument(name string) stewardtypes.StewardConfig {
	return stewardtypes.StewardConfig{
		Modules: map[string]string{"file": "file"},
		Resources: []stewardtypes.ResourceConfig{
			{Name: name, Module: "file", Config: map[string]interface{}{"path": "/tmp/" + name}},
		},
	}
}

func storeConfigPeerEntry(t *testing.T, store cfgconfig.ConfigStore, key *cfgconfig.ConfigKey, data []byte, format cfgconfig.ConfigFormat) {
	t.Helper()
	require.NoError(t, store.StoreConfig(ctxkeys.WithSystem(context.Background()), &cfgconfig.ConfigEntry{Key: key, Data: data, Format: format}))
}

// getConfigPeerRoute requests route of configPeerSteward from server as an API key of
// tenantID.
func getConfigPeerRoute(t *testing.T, server *Server, tenantID, route string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+configPeerSteward+route, nil)
	req.Header.Set("X-API-Key", NewEphemeralTestKey(t, server, []string{"steward:read-config", "reboot_window:read"}, tenantID, ephemeralTTL))
	return serveRequest(server, req)
}

// configPeerHandler returns the handler of route, for a caller the test puts in the request.
func configPeerHandler(server *Server, route string) http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"/config":           server.handleGetStewardConfig,
		"/config/effective": server.handleGetEffectiveConfig,
		"/reboot-window":    server.handleGetStewardRebootWindow,
	}[route]
}

// requireConfigPeerAnswer asserts that rec is a 200 and returns its data without the times
// at which the answer was built.
func requireConfigPeerAnswer(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var data map[string]interface{}
	handlersstewardsCharData(t, rec, &data)
	delete(data, "updated_at")
	delete(data, "generated_at")
	return data
}

func requireNoEntry(t *testing.T, node *Server) {
	t.Helper()
	_, known := node.controllerService.GetStewardInfo(configPeerSteward)
	require.False(t, known, "the node has no registry entry for the steward")
}

func TestStewardConfigAndRebootWindow_ServedFromDurableRecord(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupConfigPeerNodes(t)
	requireNoEntry(t, nodeB)

	for _, route := range configPeerRoutes {
		for _, caller := range []string{"client-1", "msp-a"} {
			t.Run(route+" as "+caller, func(t *testing.T) {
				want := requireConfigPeerAnswer(t, getConfigPeerRoute(t, nodeA, caller, route))
				assert.Equal(t, want, requireConfigPeerAnswer(t, getConfigPeerRoute(t, nodeB, caller, route)))
			})
		}
	}

	var served struct {
		Config struct {
			Resources []struct {
				Name string `json:"name"`
			} `json:"resources"`
		} `json:"config"`
	}
	handlersstewardsCharData(t, getConfigPeerRoute(t, nodeB, "msp-a", "/config"), &served)
	var names []string
	for _, r := range served.Config.Resources {
		names = append(names, r.Name)
	}
	assert.ElementsMatch(t, []string{"msp-policy", "os-role", "tag-role", "own-document"}, names)

	window := requireConfigPeerAnswer(t, getConfigPeerRoute(t, nodeB, "msp-a", "/reboot-window"))
	assert.Equal(t, "scheduled", window["status"])
	assert.NotEmpty(t, window["declared_schedule_yaml"])

	requireNoEntry(t, nodeB)
}

// A node without a tag store cannot know the tags of a steward it has no entry for. It does
// not answer with a configuration that lacks the role the tag selects.
func TestStewardConfigAndRebootWindow_PeerNodeWithoutATagStoreCannotKnowTheTags(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupConfigPeerNodes(t)
	nodeB.controllerService.SetTagStore(nil)

	for _, route := range configPeerRoutes {
		t.Run(route, func(t *testing.T) {
			requireConfigPeerAnswer(t, getConfigPeerRoute(t, nodeA, "client-1", route))
			rec := getConfigPeerRoute(t, nodeB, "client-1", route)
			requireErrorCode(t, rec, http.StatusInternalServerError, "INTERNAL_ERROR")
			assert.NotContains(t, rec.Body.String(), "own-document")
		})
	}
	requireNoEntry(t, nodeB)
}

func TestStewardConfigAndRebootWindow_RecordOnlyStewardKeepsTheTenantBoundary(t *testing.T) {
	t.Parallel()
	_, nodeB := setupConfigPeerNodes(t)

	for _, route := range configPeerRoutes {
		t.Run(route, func(t *testing.T) {
			requireErrorCode(t, getConfigPeerRoute(t, nodeB, "msp-b", route), http.StatusNotFound, "STEWARD_NOT_FOUND")

			rec := httptest.NewRecorder()
			configPeerHandler(nodeB, route)(rec, requestAsPrincipal(t, http.MethodGet,
				"/api/v1/stewards/"+configPeerSteward+route, configPeerSteward, rootScopedPrincipal("root-operator"), nil))
			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
		})
	}
	requireNoEntry(t, nodeB)
}

// Each route that reads or writes the configuration of a steward answers 500 to every caller
// when the recorded tenant of the steward cannot be read, on a node with an entry for the
// steward and on one without. A write then stores no document, deletes none and records no
// delivery.
func TestStewardConfigRoutes_RecordedTenantCannotBeRead(t *testing.T) {
	t.Parallel()
	nodeWithEntry, nodeWithout := setupConfigPeerNodes(t)
	for name, node := range map[string]*Server{"node with an entry": nodeWithEntry, "node without an entry": nodeWithout} {
		t.Run(name, func(t *testing.T) { requireConfigRoutesRefuseWithoutTenant(t, node) })
	}
}

func requireConfigRoutesRefuseWithoutTenant(t *testing.T, node *Server) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	commands := pkgtesting.SetupTestStorage(t).GetCommandStore()
	node.SetCommandStore(commands)
	unreadable := unreadableStewardStore{StewardStore: node.stewardStore}
	node.SetStewardStore(unreadable)
	node.controllerService.SetStewardStore(unreadable)

	document := configPeerDocument("new-document")
	document.Steward.ID = configPeerSteward
	put, err := json.Marshal(document)
	require.NoError(t, err)
	window := []byte("schedules:\n  - freq: weekly\n    days: [monday]\n    start: \"05:00\"\n    end: \"06:00\"\n")
	routes := []struct {
		method, route string
		handle        http.HandlerFunc
		body          []byte
	}{
		{http.MethodGet, "/config", node.handleGetStewardConfig, nil},
		{http.MethodGet, "/config/effective", node.handleGetEffectiveConfig, nil},
		{http.MethodGet, "/reboot-window", node.handleGetStewardRebootWindow, nil},
		{http.MethodPut, "/reboot-window", node.handlePutStewardRebootWindow, window},
		{http.MethodPut, "/config", node.handleUpdateStewardConfig, put},
		{http.MethodDelete, "/config", node.handleDeleteStewardConfig, nil},
		{http.MethodPost, "/config/validate", node.handleValidateConfig, []byte(`{"config":{}}`)},
	}
	before, err := node.configService.GetConfigStore().ListConfigs(ctx, &cfgconfig.ConfigFilter{})
	require.NoError(t, err)
	require.NotEmpty(t, before)

	for name, caller := range map[string]*Principal{
		"caller of the steward's tenant": tenantPrincipal("client-1"),
		"caller of another tenant":       tenantPrincipal("msp-b"),
		"caller of the root tenant":      rootScopedPrincipal("root-operator"),
	} {
		for _, route := range routes {
			t.Run(route.method+" "+route.route+" "+name, func(t *testing.T) {
				req := requestAsPrincipal(t, route.method, "/api/v1/stewards/"+configPeerSteward+route.route, configPeerSteward, caller, route.body)
				if caller.TenantID == "" {
					// Authentication gives a root caller the root tenant as its own.
					req = req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantID, testRootTenantID))
				}
				rec := httptest.NewRecorder()
				route.handle(rec, req)
				requireErrorCode(t, rec, http.StatusInternalServerError, "INTERNAL_ERROR")
				assert.NotContains(t, rec.Body.String(), "own-document")
			})
		}
	}

	after, err := node.configService.GetConfigStore().ListConfigs(ctx, &cfgconfig.ConfigFilter{})
	require.NoError(t, err)
	assert.ElementsMatch(t, before, after)
	deliveries, err := commands.ListCommandsByDevice(ctx, configPeerSteward)
	require.NoError(t, err)
	assert.Empty(t, deliveries)
}

// A steward ID that the controller has no record of is validated for the tenant of the
// caller: a configuration can be checked before the steward connects.
func TestValidateStewardConfig_StewardWithoutARecord(t *testing.T) {
	t.Parallel()
	_, nodeB := setupConfigPeerNodes(t)
	rec := httptest.NewRecorder()
	nodeB.handleValidateConfig(rec, requestAsPrincipal(t, http.MethodPost, "/api/v1/stewards/steward-new/config/validate",
		"steward-new", tenantPrincipal("msp-b"), []byte(`{"config":{}}`)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// readOnceStewardStore is the real steward store that answers one record read and fails the
// later ones.
type readOnceStewardStore struct {
	business.StewardStore
	reads atomic.Int32
}

func (s *readOnceStewardStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	if s.reads.Add(1) > 1 {
		return nil, errors.New("steward read failed")
	}
	return s.StewardStore.GetSteward(ctx, id)
}

// The config sync of a tag change is recorded under the tenant that the change was authorized
// for, without a second read of the steward's record.
func TestStewardTagChange_SyncIsRecordedUnderTheAuthorizedTenant(t *testing.T) {
	t.Parallel()
	_, nodeB := setupConfigPeerNodes(t)
	nodeB.SetTagStore(nodeB.controllerService.TagStore())
	_, commands := newSyncRecorder(t, nodeB)
	stewards := nodeB.stewardStore

	for _, change := range []struct {
		method string
		handle http.HandlerFunc
	}{
		{http.MethodPost, nodeB.handleAddStewardTags},
		{http.MethodDelete, nodeB.handleDeleteStewardTags},
	} {
		nodeB.SetStewardStore(&readOnceStewardStore{StewardStore: stewards})
		rec := httptest.NewRecorder()
		change.handle(rec, requestAsPrincipal(t, change.method, "/api/v1/stewards/"+configPeerSteward+"/tags",
			configPeerSteward, tenantPrincipal("client-1"), []byte(`{"tags":["lobby"]}`)))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}

	records := syncConfigRecords(t, commands, configPeerSteward)
	require.Len(t, records, 2)
	for _, record := range records {
		assert.Equal(t, "client-1", record.TenantID)
	}
}

// The steward was moved from the root tenant to client-1 after the access check read its
// record, so a root caller was admitted without a crossing. The configuration of client-1 is
// not given.
func TestStewardConfigAndRebootWindow_StewardMovedAfterTheAccessCheck(t *testing.T) {
	t.Parallel()
	_, nodeB := setupConfigPeerNodes(t)
	before := newTestSQLiteStewardStore(t)
	seedSteward(t, before, &business.StewardRecord{ID: configPeerSteward, TenantID: testRootTenantID, Status: business.StewardStatusActive})
	nodeB.SetStewardStore(before)

	for _, route := range configPeerRoutes {
		t.Run(route, func(t *testing.T) {
			rec := httptest.NewRecorder()
			configPeerHandler(nodeB, route)(rec, requestAsPrincipal(t, http.MethodGet,
				"/api/v1/stewards/"+configPeerSteward+route, configPeerSteward, rootScopedPrincipal("root-operator"), nil))
			requireErrorCode(t, rec, http.StatusInternalServerError, "INTERNAL_ERROR")
		})
	}
}

// A reboot window declared through a node that knows the steward only from its record is
// stored under the steward's tenant, so the node that has the entry serves it.
func TestPutStewardRebootWindow_RecordOnlyStewardStoresUnderTheRecordedTenant(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupConfigPeerNodes(t)
	const newWindow = "schedules:\n  - freq: weekly\n    days: [monday]\n    start: \"05:00\"\n    end: \"06:00\"\n"
	put := func(tenantID string) *httptest.ResponseRecorder {
		body, err := json.Marshal(rebootWindowPutRequest{ScheduleYAML: newWindow})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/stewards/"+configPeerSteward+"/reboot-window", bytes.NewReader(body))
		req.Header.Set("X-API-Key", NewEphemeralTestKey(t, nodeB, []string{"reboot_window:override"}, tenantID, ephemeralTTL))
		return serveRequest(nodeB, req)
	}
	before := requireConfigPeerAnswer(t, getConfigPeerRoute(t, nodeA, "client-1", "/reboot-window"))

	requireErrorCode(t, put("msp-b"), http.StatusNotFound, "STEWARD_NOT_FOUND")
	assert.Equal(t, before, requireConfigPeerAnswer(t, getConfigPeerRoute(t, nodeA, "client-1", "/reboot-window")))

	require.Equal(t, http.StatusOK, put("msp-a").Code)
	after := requireConfigPeerAnswer(t, getConfigPeerRoute(t, nodeA, "client-1", "/reboot-window"))
	assert.Contains(t, after["declared_schedule_yaml"], "05:00")
	requireNoEntry(t, nodeB)
}
