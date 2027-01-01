// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/maintenance/schedule"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	configReadChildSteward  = "s-config-read-child"
	configReadParentSteward = "s-config-read-parent"
)

// stewardConfigReadRoutes are the reads of a steward's configuration, by the suffix of
// /api/v1/stewards/{id}.
var stewardConfigReadRoutes = []string{"/config", "/config/effective", "/reboot-window"}

// newStewardConfigReadServer builds a server with the tenants root > msp-a > client-1,
// root > msp-a > client-2 and root > msp-b, one steward in msp-a and one in client-1, each
// with its own configuration that names a resource "<steward ID>-file" and declares a
// reboot window.
func newStewardConfigReadServer(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "client-2", ParentID: "msp-a"})
	require.NoError(t, err)

	store := wireSharedStewardStore(t, server)
	for id, tenantID := range map[string]string{configReadParentSteward: "msp-a", configReadChildSteward: "client-1"} {
		seedSteward(t, store, &business.StewardRecord{ID: id, TenantID: tenantID, Status: business.StewardStatusActive})
		require.NoError(t, server.controllerService.RegisterSteward(id, tenantID, "", "active"))
		setStewardFileConfig(t, server, tenantID, id)
	}
	return server
}

// setStewardFileConfig stores the configuration of id under tenantID: a resource
// "<id>-file" and a reboot window.
func setStewardFileConfig(t *testing.T, server *Server, tenantID, id string) {
	t.Helper()
	window, _, err := schedule.Parse([]byte(sampleScheduleYAML))
	require.NoError(t, err)
	require.NoError(t, server.configService.SetConfiguration(ctxkeys.WithSystem(context.Background()), tenantID, id, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{ID: id, RebootWindow: window},
		Modules: map[string]string{"file": "file"},
		Resources: []stewardtypes.ResourceConfig{
			{Name: id + "-file", Module: "file", Config: map[string]interface{}{"path": "/tmp/" + id}},
		},
	}))
}

// configReadKey is an API key of tenantID that may read configurations and reboot windows.
func configReadKey(t *testing.T, server *Server, tenantID string) string {
	t.Helper()
	return NewEphemeralTestKey(t, server, []string{"steward:read-config", "reboot_window:read"}, tenantID, ephemeralTTL)
}

// getStewardRoute reads /api/v1/stewards/{id}<suffix> through the router.
func getStewardRoute(server *Server, key, id, suffix string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+id+suffix, nil)
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

// assertNoStewardConfig asserts that a refusal carries nothing of the configuration of id.
func assertNoStewardConfig(t *testing.T, body, id string) {
	t.Helper()
	assert.NotContains(t, body, id+"-file", "a resource name of the configuration")
	assert.NotContains(t, body, "/tmp/"+id, "a resource setting of the configuration")
	assert.NotContains(t, body, "sunday", "the declared reboot window")
	assert.NotContains(t, body, "next_occurrence", "the resolved reboot window")
}

// assertStewardConfigHidden asserts that every configuration read of id answers 404
// STEWARD_NOT_FOUND to a caller of tenantID, with no configuration content.
func assertStewardConfigHidden(t *testing.T, server *Server, tenantID, id string) {
	t.Helper()
	key := configReadKey(t, server, tenantID)
	for _, suffix := range stewardConfigReadRoutes {
		rec := getStewardRoute(server, key, id, suffix)
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s as %s", suffix, tenantID)
		assert.Contains(t, rec.Body.String(), "STEWARD_NOT_FOUND", "%s as %s", suffix, tenantID)
		assertNoStewardConfig(t, rec.Body.String(), id)
	}
}

func resourceNamesOf(cfg *stewardtypes.StewardConfig) []string {
	names := make([]string, 0, len(cfg.Resources))
	for _, r := range cfg.Resources {
		names = append(names, r.Name)
	}
	return names
}

// TestStewardConfigReads_ParentTenantReadsChildSteward: the three configuration reads of a
// child tenant's steward serve a caller of the parent tenant what they serve a caller of the
// child tenant.
func TestStewardConfigReads_ParentTenantReadsChildSteward(t *testing.T) {
	t.Parallel()
	server := newStewardConfigReadServer(t)
	want := []string{configReadChildSteward + "-file"}

	for _, tenantID := range []string{"client-1", "msp-a"} {
		t.Run(tenantID, func(t *testing.T) {
			key := configReadKey(t, server, tenantID)

			code, names := getStewardConfigResources(t, server, key, configReadChildSteward)
			require.Equal(t, http.StatusOK, code)
			assert.Equal(t, want, names)

			rec := getStewardRoute(server, key, configReadChildSteward, "/config/effective")
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			effective := decodeData[config.EffectiveConfiguration](t, rec)
			require.NotNil(t, effective.Config)
			assert.Equal(t, want, resourceNamesOf(effective.Config))

			rec = getStewardRoute(server, key, configReadChildSteward, "/reboot-window")
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			window := decodeData[rebootWindowResponse](t, rec)
			assert.Equal(t, "scheduled", window.Status)
			assert.Contains(t, window.DeclaredScheduleYAML, "02:00")
		})
	}
}

// TestStewardConfigReads_StewardKnownOnlyFromItsRecord: the effective configuration of a
// steward this node holds no entry for (it is attached to another node) is served to the
// parent tenant as it is to the steward's own tenant, and to no other tenant.
func TestStewardConfigReads_StewardKnownOnlyFromItsRecord(t *testing.T) {
	t.Parallel()
	const id = "s-config-read-record"
	server := newStewardConfigReadServer(t)
	seedSteward(t, server.stewardStore, &business.StewardRecord{ID: id, TenantID: "client-1", Status: business.StewardStatusActive})
	setStewardFileConfig(t, server, "client-1", id)

	for _, tenantID := range []string{"client-1", "msp-a"} {
		rec := getStewardRoute(server, configReadKey(t, server, tenantID), id, "/config/effective")
		require.Equal(t, http.StatusOK, rec.Code, "as %s: %s", tenantID, rec.Body.String())
		effective := decodeData[config.EffectiveConfiguration](t, rec)
		require.NotNil(t, effective.Config)
		assert.Equal(t, []string{id + "-file"}, resourceNamesOf(effective.Config), "as %s", tenantID)
	}
	assertStewardConfigHidden(t, server, "msp-b", id)
	assertStewardConfigHidden(t, server, "client-2", id)
}

// TestStewardConfigReads_OutsideTheSubtreeStayHidden: a caller whose tenant is not the
// steward's tenant or an ancestor of it is told that the steward does not exist.
func TestStewardConfigReads_OutsideTheSubtreeStayHidden(t *testing.T) {
	t.Parallel()
	server := newStewardConfigReadServer(t)

	for _, tc := range []struct{ name, tenantID, stewardID string }{
		{"unrelated tenant", "msp-b", configReadChildSteward},
		{"sibling tenant", "client-2", configReadChildSteward},
		{"child tenant asks for the parent's steward", "client-1", configReadParentSteward},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertStewardConfigHidden(t, server, tc.tenantID, tc.stewardID)
		})
	}
}

// TestStewardConfigReads_FormerAncestorAfterMove: a move out of the parent's subtree ends
// the reads of the former tenant and of its parent.
func TestStewardConfigReads_FormerAncestorAfterMove(t *testing.T) {
	t.Parallel()
	server := newStewardConfigReadServer(t)
	moved := postMoveSteward(server, configReadChildSteward, "msp-b")
	require.Equal(t, http.StatusOK, moved.Code, moved.Body.String())

	for _, tenantID := range []string{"client-1", "msp-a"} {
		assertStewardConfigHidden(t, server, tenantID, configReadChildSteward)
	}
}

// TestStewardConfigReads_RootTenantScopedCallerStaysRefused: a caller confined to the root
// tenant (not a root-scoped caller) gets no configuration of a steward of another tenant.
func TestStewardConfigReads_RootTenantScopedCallerStaysRefused(t *testing.T) {
	t.Parallel()
	server := newStewardConfigReadServer(t)
	rootTenantKey, ownKey := configReadKey(t, server, testRootTenantID), configReadKey(t, server, "client-1")

	for suffix, refusal := range map[string]struct {
		status  int
		message string
	}{
		"/config":           {http.StatusBadRequest, "Cross-tenant access denied"},
		"/config/effective": {http.StatusInternalServerError, "Failed to retrieve effective configuration"},
		"/reboot-window":    {http.StatusInternalServerError, "Failed to resolve configuration"},
	} {
		rec := getStewardRoute(server, rootTenantKey, configReadChildSteward, suffix)
		assert.Equal(t, refusal.status, rec.Code, suffix)
		assert.Contains(t, rec.Body.String(), refusal.message, suffix)
		assertNoStewardConfig(t, rec.Body.String(), configReadChildSteward)

		rec = getStewardRoute(server, ownKey, configReadChildSteward, suffix)
		assert.Equal(t, http.StatusOK, rec.Code, "%s for the steward's own tenant", suffix)
	}
}
