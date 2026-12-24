// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// getStewardConfigResources reads GET /api/v1/stewards/{id}/config through the router and
// returns the status code and the names of the resources served.
func getStewardConfigResources(t *testing.T, server *Server, key, id string) (int, []string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+id+"/config", nil)
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var resp struct {
		Data struct {
			Config stewardtypes.StewardConfig `json:"config"`
		} `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	names := make([]string, 0, len(resp.Data.Config.Resources))
	for _, r := range resp.Data.Config.Resources {
		names = append(names, r.Name)
	}
	return rec.Code, names
}

// putConfigAsTenant writes the configuration of id as a caller of tenantID and returns the
// status code.
func putConfigAsTenant(t *testing.T, server *Server, tenantID, id string) int {
	t.Helper()
	body := requiredModulesValidCfgBody(t, id, nil)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/stewards/"+id+"/config", bytes.NewReader(body))
	req = mux.SetURLVars(withScopedPrincipal(req, tenantID), map[string]string{"id": id})
	req.Header.Set("Content-Type", "application/yaml")
	rec := httptest.NewRecorder()
	server.handleUpdateStewardConfig(rec, req)
	return rec.Code
}

// TestMovedSteward_PeerServerUsesTheRecordedTenant: after a move through one server, the
// other server, which holds an entry for the steward and is not restarted, reads and
// writes the steward under its new tenant.
func TestMovedSteward_PeerServerUsesTheRecordedTenant(t *testing.T) {
	const id = "s-moved"
	ctx := ctxkeys.WithSystem(context.Background())
	node, peer := setupTestServer(t), setupTestServer(t)
	store := wireSharedStewardStore(t, node)
	peer.SetStewardStore(store)
	peer.controllerService.SetStewardStore(store)

	seedSteward(t, store, &business.StewardRecord{ID: id, TenantID: "msp-a", Status: business.StewardStatusActive})
	keys := make(map[string]string)
	for _, server := range []*Server{node, peer} {
		seedTenantTree(t, server)
		require.NoError(t, server.controllerService.RegisterSteward(id, "msp-a", "", "active"))
	}
	configOf := func(tenantID string) *stewardtypes.StewardConfig {
		return &stewardtypes.StewardConfig{
			Steward: stewardtypes.StewardSettings{ID: id},
			Modules: map[string]string{"file": "file"},
			Resources: []stewardtypes.ResourceConfig{
				{Name: tenantID + "-file", Module: "file", Config: map[string]interface{}{"path": "/tmp/" + tenantID}},
			},
		}
	}
	for _, tenantID := range []string{"msp-a", "msp-b"} {
		keys[tenantID] = NewEphemeralTestKey(t, peer, []string{"steward:read", "steward:read-config"}, tenantID, 5*time.Minute)
		require.NoError(t, peer.configService.SetConfiguration(ctx, tenantID, id, configOf(tenantID)))
	}

	assertServedTo := func(tenantID, other string) {
		t.Helper()
		code, detail := getStewardJSON(t, peer, keys[tenantID], id)
		require.Equal(t, http.StatusOK, code, "detail for %s", tenantID)
		assert.Equal(t, tenantID, detail.TenantID)
		code, names := getStewardConfigResources(t, peer, keys[tenantID], id)
		require.Equal(t, http.StatusOK, code, "configuration for %s", tenantID)
		assert.Equal(t, []string{tenantID + "-file"}, names)

		code, _ = getStewardJSON(t, peer, keys[other], id)
		assert.Equal(t, http.StatusNotFound, code, "detail for %s", other)
		code, _ = getStewardConfigResources(t, peer, keys[other], id)
		assert.Equal(t, http.StatusNotFound, code, "configuration for %s", other)
	}

	assertServedTo("msp-a", "msp-b")
	moved := postMoveSteward(node, id, "msp-b")
	require.Equal(t, http.StatusOK, moved.Code, moved.Body.String())
	assertServedTo("msp-b", "msp-a")

	// A configuration write goes to the new tenant as well.
	assert.Equal(t, http.StatusNotFound, putConfigAsTenant(t, peer, "msp-a", id))
	require.Equal(t, http.StatusOK, putConfigAsTenant(t, peer, "msp-b", id))
	for tenantID, version := range map[string]int64{"msp-a": 1, "msp-b": 2} {
		history, err := peer.configService.GetConfigurationHistory(ctx, tenantID, id, 1)
		require.NoError(t, err)
		require.Len(t, history, 1)
		assert.EqualValues(t, version, history[0].Version, "stored version under %s", tenantID)
	}
}
