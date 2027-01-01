// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/tenant"
)

// The general config writes (PUT and DELETE /api/v1/stewards/{id}/config, role
// fragments) never set, change or drop a launcher declaration: that is the launcher
// rollout API's job, with its permission, tap, approval check and audit. These tests
// use the real server, its real config service and config store.

const guardSteward = "guard-steward"

func guardConfigBody(launcher string) []byte {
	return []byte(`
steward:
  id: guard-steward
  mode: controller
  logging:
    level: info
    format: text
  error_handling:
    module_load_failure: continue
    resource_failure: warn
    configuration_error: fail
` + launcher + `modules:
  file: file
resources:
  - name: guard-file
    module: file
    config:
      path: /tmp/guard
      content: hello
`)
}

func newGuardServer(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	require.NoError(t, server.controllerService.RegisterSteward(guardSteward, "test-tenant", "addr", "active"))
	return server
}

func putGuardConfig(t *testing.T, server *Server, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := makeAdminRequest(t, http.MethodPut, "/api/v1/stewards/"+guardSteward+"/config", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/yaml")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

func seedGuardDeclaration(t *testing.T, server *Server, version string, allowDowngrade bool) {
	t.Helper()
	cfg := &stewardtypes.StewardConfig{}
	cfg.Steward.Upgrade.DesiredLauncherVersion = version
	cfg.Steward.Upgrade.AllowLauncherDowngrade = allowDowngrade
	seedLevelConfig(t, server, stewardLevelConfigKey("test-tenant", guardSteward), cfg)
}

func guardStored(t *testing.T, server *Server) *stewardtypes.StewardConfig {
	t.Helper()
	return storedLevelConfig(t, server, stewardLevelConfigKey("test-tenant", guardSteward))
}

func TestStewardConfigPut_CannotSetLauncherDeclaration(t *testing.T) {
	server := newGuardServer(t)

	for name, launcher := range map[string]string{
		"version":   "  upgrade:\n    desired_launcher_version: v1.5.0\n",
		"downgrade": "  upgrade:\n    allow_launcher_downgrade: true\n",
	} {
		rec := putGuardConfig(t, server, guardConfigBody(launcher))
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "LAUNCHER_DECLARATION_MANAGED", name)
		assert.Contains(t, rec.Body.String(), "/api/v1/launcher-rollout", name)
	}
	assert.Nil(t, guardStored(t, server), "a refused write stores nothing")
}

func TestStewardConfigPut_CarriesStoredLauncherDeclarationForward(t *testing.T) {
	server := newGuardServer(t)
	seedGuardDeclaration(t, server, "v1.4.0", true)

	rec := putGuardConfig(t, server, guardConfigBody(""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	stored := guardStored(t, server)
	require.NotNil(t, stored)
	assert.Equal(t, "v1.4.0", stored.Steward.Upgrade.DesiredLauncherVersion, "the declaration is not dropped")
	assert.True(t, stored.Steward.Upgrade.AllowLauncherDowngrade)
	require.Len(t, stored.Resources, 1, "the rest of the body is stored")
	assert.Equal(t, "guard-file", stored.Resources[0].Name)

	// Echoing the stored declaration back is not a change and is accepted.
	rec = putGuardConfig(t, server, guardConfigBody("  upgrade:\n    desired_launcher_version: v1.4.0\n    allow_launcher_downgrade: true\n"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestStewardConfigPut_CannotChangeLauncherDeclaration(t *testing.T) {
	server := newGuardServer(t)
	seedGuardDeclaration(t, server, "v1.4.0", true)

	for name, launcher := range map[string]string{
		"other version":   "  upgrade:\n    desired_launcher_version: v1.6.0\n    allow_launcher_downgrade: true\n",
		"flag only off":   "  upgrade:\n    desired_launcher_version: v1.4.0\n",
		"downgrade other": "  upgrade:\n    allow_launcher_downgrade: true\n    desired_launcher_version: v1.0.0\n",
	} {
		rec := putGuardConfig(t, server, guardConfigBody(launcher))
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "LAUNCHER_DECLARATION_MANAGED", name)
	}
	stored := guardStored(t, server)
	require.NotNil(t, stored)
	assert.Equal(t, "v1.4.0", stored.Steward.Upgrade.DesiredLauncherVersion)
	assert.True(t, stored.Steward.Upgrade.AllowLauncherDowngrade)
	assert.Empty(t, stored.Resources, "nothing of a refused body is stored")
}

func TestStewardConfigDelete_RefusedWhileALauncherIsDeclared(t *testing.T) {
	server := newGuardServer(t)
	seedGuardDeclaration(t, server, "v1.4.0", false)

	req := makeAdminRequest(t, http.MethodDelete, "/api/v1/stewards/"+guardSteward+"/config", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "LAUNCHER_DECLARATION_MANAGED")
	require.NotNil(t, guardStored(t, server), "the document and its declaration stay")

	// Without a declaration the document can be deleted as before.
	seedGuardDeclaration(t, server, "", false)
	req = makeAdminRequest(t, http.MethodDelete, "/api/v1/stewards/"+guardSteward+"/config", nil)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
}

func TestRoleConfigCreate_CannotDeclareALauncher(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write"}, "test-tenant")

	fragment := stewardtypes.StewardConfig{}
	fragment.Steward.Upgrade.DesiredLauncherVersion = "v1.5.0"
	body, err := json.Marshal(createRoleConfigRequest{Name: "launcher-role", Selector: "os:windows", Fragment: fragment})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "LAUNCHER_DECLARATION_MANAGED")
}

// GET /stewards/{id}/config returns the effective configuration, which carries a launcher
// declaration inherited from the steward's tenant. Sending it back unchanged with PUT is
// accepted and does not pin the declaration at the steward level; a different
// declaration is still refused.
func TestStewardConfig_GetEditPutRoundTripWithInheritedLauncher(t *testing.T) {
	t.Parallel()
	server := newGuardServer(t)
	ctx := context.Background()
	if _, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "test-tenant", ParentID: testRootTenantID}); err != nil {
		require.ErrorIs(t, err, tenant.ErrTenantExists)
	}
	require.Equal(t, http.StatusOK, putGuardConfig(t, server, guardConfigBody("")).Code)
	tenantKey, err := server.rebootWindowTenantConfigKey(ctx, "test-tenant")
	require.NoError(t, err)
	inherited := &stewardtypes.StewardConfig{}
	inherited.Steward.Upgrade.DesiredLauncherVersion = "v1.4.0"
	seedLevelConfig(t, server, tenantKey, inherited)

	getReq := makeAdminRequest(t, http.MethodGet, "/api/v1/stewards/"+guardSteward+"/config", nil)
	getRec := httptest.NewRecorder()
	server.router.ServeHTTP(getRec, getReq)
	require.Equal(t, http.StatusOK, getRec.Code, getRec.Body.String())
	var env struct {
		Data struct {
			Config map[string]interface{} `json:"config"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(getRec.Body.Bytes(), &env))
	var effective stewardtypes.StewardConfig
	raw, err := json.Marshal(env.Data.Config)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &effective))
	require.Equal(t, "v1.4.0", effective.Steward.Upgrade.DesiredLauncherVersion, "GET returns the inherited declaration")

	// Edit something else and PUT the document back.
	effective.Resources[0].Config["content"] = "edited"
	body, err := json.Marshal(effective)
	require.NoError(t, err)
	putReq := makeAdminRequest(t, http.MethodPut, "/api/v1/stewards/"+guardSteward+"/config", bytes.NewReader(body))
	putReq.Header.Set("Content-Type", "application/json")
	putRec := httptest.NewRecorder()
	server.router.ServeHTTP(putRec, putReq)
	require.Equal(t, http.StatusOK, putRec.Code, putRec.Body.String())
	stored := guardStored(t, server)
	require.NotNil(t, stored)
	assert.Empty(t, stored.Steward.Upgrade.DesiredLauncherVersion, "the inherited declaration is not stored at the steward level")
	assert.False(t, stored.Steward.Upgrade.AllowLauncherDowngrade)
	assert.Equal(t, "edited", stored.Resources[0].Config["content"])

	// A declaration that matches neither the stored nor the inherited one is refused.
	effective.Steward.Upgrade.DesiredLauncherVersion = "v1.6.0"
	body, err = json.Marshal(effective)
	require.NoError(t, err)
	putReq = makeAdminRequest(t, http.MethodPut, "/api/v1/stewards/"+guardSteward+"/config", bytes.NewReader(body))
	putReq.Header.Set("Content-Type", "application/json")
	putRec = httptest.NewRecorder()
	server.router.ServeHTTP(putRec, putReq)
	assert.Equal(t, http.StatusForbidden, putRec.Code, putRec.Body.String())
	assert.Contains(t, putRec.Body.String(), "LAUNCHER_DECLARATION_MANAGED")
}
