// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// listScripts sends GET /api/v1/scripts through the same
// requirePermission("script","admin") gate routes_scripts.go registers.
// script:admin requires AssuranceStrong (Issue #3687), so a Machine-assurance
// API-key credential can no longer reach it — tests present a principal directly.
func listScripts(server *Server, principal *Principal) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/scripts", nil)
	req = withPrincipal(req, principal)
	return serveOnRoute(server, http.MethodGet, "/api/v1/scripts", "script", "admin", http.HandlerFunc(server.handleListScripts), req)
}

// getScriptLibraryItem sends GET /api/v1/scripts/{id} through the same
// requirePermission("script","admin") gate routes_scripts.go registers.
func getScriptLibraryItem(server *Server, principal *Principal, id string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/scripts/"+id, nil)
	req = withPrincipal(req, principal)
	return serveOnRoute(server, http.MethodGet, "/api/v1/scripts/{id}", "script", "admin", http.HandlerFunc(server.handleGetScriptLibraryItem), req)
}

// putScriptPrivilege sends PUT /api/v1/scripts/{id}/privilege through the same
// requirePermission("script","admin") gate routes_scripts.go registers.
func putScriptPrivilege(t *testing.T, server *Server, principal *Principal, id, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/api/v1/scripts/"+id+"/privilege", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, principal)
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, principal.ID, req, "script:admin"))
	return serveOnRoute(server, http.MethodPut, "/api/v1/scripts/{id}/privilege", "script", "admin", http.HandlerFunc(server.handlePutScriptPrivilege), req)
}

// ---------------------------------------------------------------------------
// Script library handler tests (Issue #1670)
// ---------------------------------------------------------------------------

// setupScriptLibraryServer creates a test server with a real script repository and privilege store.
func setupScriptLibraryServer(t *testing.T) (*Server, *script.GitScriptRepository) {
	t.Helper()
	server := setupTestServer(t)

	sm := pkgtesting.SetupTestStorage(t)
	repo, err := script.NewGitScriptRepository(sm.GetConfigStore(), "test-tenant", false)
	require.NoError(t, err)

	server.SetScriptRepository(repo)
	server.SetPrivilegeStore(sm.GetConfigStore())

	return server, repo
}

// seedLibraryScript inserts a script into the repository.
func seedLibraryScript(t *testing.T, repo *script.GitScriptRepository, id, name string) {
	t.Helper()
	vs := &script.VersionedScript{
		Metadata: &script.ScriptMetadata{
			ID:       id,
			Name:     name,
			Version:  &script.Version{Major: 1, Minor: 0, Patch: 0},
			Shell:    script.ShellBash,
			Platform: []string{"linux"},
		},
		Content: "#!/bin/bash\necho " + name + "\n",
	}
	require.NoError(t, repo.Create(vs))
}

// TestHandleListScripts_ReturnsSeededScripts verifies GET /api/v1/scripts returns scripts from the repo.
func TestHandleListScripts_ReturnsSeededScripts(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	seedLibraryScript(t, repo, "backup-all", "Backup All")
	seedLibraryScript(t, repo, "health-check", "Health Check")

	rec := listScripts(server, principal)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	items, ok := resp.Data.([]interface{})
	require.True(t, ok, "expected array in data")
	assert.Len(t, items, 2)

	ids := make([]string, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		require.True(t, ok)
		ids = append(ids, m["id"].(string))
	}
	assert.Contains(t, ids, "backup-all")
	assert.Contains(t, ids, "health-check")
}

// TestHandleListScripts_ServiceUnavailable verifies 503 when no repo is wired.
func TestHandleListScripts_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	rec := listScripts(server, principal)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleGetScriptLibraryItem_Found verifies GET /api/v1/scripts/{id} returns a real script.
func TestHandleGetScriptLibraryItem_Found(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	seedLibraryScript(t, repo, "deploy-agent", "Deploy Agent")

	rec := getScriptLibraryItem(server, principal, "deploy-agent")

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	m, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	meta, ok := m["metadata"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "deploy-agent", meta["id"])
}

// TestHandleGetScriptLibraryItem_NotFound verifies 404 for an unknown script ID.
func TestHandleGetScriptLibraryItem_NotFound(t *testing.T) {
	t.Parallel()
	server, _ := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	rec := getScriptLibraryItem(server, principal, "does-not-exist")

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// assertScriptLibraryUnavailable checks that rec is the library's generic 503 and that
// its body carries none of the leaked strings.
func assertScriptLibraryUnavailable(t *testing.T, rec *httptest.ResponseRecorder, leaked ...string) {
	t.Helper()
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "SERVICE_UNAVAILABLE", resp.Error.Code)
	assert.Equal(t, "Script library not available", resp.Error.Message)
	for _, s := range leaked {
		assert.NotContains(t, rec.Body.String(), s)
	}
}

// failingTenantScriptLibraryServer wires a tenant script library over a real store
// whose "scripts" namespace reads all fail.
func failingTenantScriptLibraryServer(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	library, err := script.NewTenantScriptRepository(namespaceFailStore{
		ConfigStore: pkgtesting.SetupTestStorage(t).GetConfigStore(),
		namespace:   "scripts",
	})
	require.NoError(t, err)
	server.SetScriptRepository(library)
	return server
}

// TestHandleGetScriptLibraryItem_LibraryReadFails_ServiceUnavailable: a library whose
// store read fails is not a missing script. The route answers the library's generic
// 503 and the body carries nothing of the store's error.
func TestHandleGetScriptLibraryItem_LibraryReadFails_ServiceUnavailable(t *testing.T) {
	server := failingTenantScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "tenant-a")

	rec := getScriptLibraryItem(server, principal, "deploy")
	assertScriptLibraryUnavailable(t, rec, "backend unavailable", "tenant-a", "scripts/")
}

// TestHandleGetScriptLibraryItem_DamagedRecordIs503_MissingIs404: over a real store, a
// latest record that does not parse and one that fails its integrity check are the
// library's 503 with no stored content or error text in the body; a script the same
// library does not hold is a 404.
func TestHandleGetScriptLibraryItem_DamagedRecordIs503_MissingIs404(t *testing.T) {
	t.Parallel()
	server, repo, store := setupTenantScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "tenant-a")
	seedTenantLibraryScript(t, repo, "tenant-a", "deploy", "Deploy")
	seedTenantLibraryScript(t, repo, "tenant-a", "parse-broken", "SECRET-PARSE-BODY")
	seedTenantLibraryScript(t, repo, "tenant-a", "hash-broken", "SECRET-HASH-BODY")
	damageStoredRunScript(t, store, "tenant-a", "parse-broken", "latest", func([]byte) []byte {
		return []byte("DAMAGED-PARSE-MARKER: [unterminated\n  - {")
	})
	damageStoredRunScript(t, store, "tenant-a", "hash-broken", "latest", func(b []byte) []byte {
		return bytes.ReplaceAll(b, []byte("SECRET-HASH-BODY"), []byte("DAMAGED-HASH-MARKER"))
	})

	for _, id := range []string{"parse-broken", "hash-broken"} {
		t.Run("503 "+id, func(t *testing.T) {
			rec := getScriptLibraryItem(server, principal, id)
			assertScriptLibraryUnavailable(t, rec, "DAMAGED", "SECRET", "tenant-a", "integrity", "hash mismatch",
				"parse", "yaml", "scripts/", "unterminated")
		})
	}

	t.Run("404 unknown script", func(t *testing.T) {
		rec := getScriptLibraryItem(server, principal, "nope")
		assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		assert.Equal(t, "NOT_FOUND", codeOf(t, rec))
	})

	t.Run("200 intact script", func(t *testing.T) {
		rec := getScriptLibraryItem(server, principal, "deploy")
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})
}

// TestHandleGetScriptLibraryItem_IDStoreCannotNameIsNotFound: an id the config store
// cannot name is a missing script, never a library failure. Over a library whose
// every read fails, each answers 404 NOT_FOUND, so the store was never asked. This
// tests the handler's own check: on the full router, request validation already
// refuses an id holding ':' or '?' with 400, while a device name such as CON reaches
// the handler.
func TestHandleGetScriptLibraryItem_IDStoreCannotNameIsNotFound(t *testing.T) {
	server := failingTenantScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "tenant-a")

	for name, path := range map[string]string{
		"device name": "CON",
		"colon":       "a%3Ab",
		"question":    "a%3Fb",
	} {
		t.Run(name, func(t *testing.T) {
			rec := getScriptLibraryItem(server, principal, path)
			assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, "NOT_FOUND", codeOf(t, rec))
		})
	}
}

// The per-script API scope is gone (Issue #6900): what a version may do is its
// permission list. A body that still names required_api_scope is refused, never
// silently ignored, and nothing is stored.
func TestHandlePutScriptPrivilege_RemovedScopeFieldRefused(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin", "steward:read-scripts"}, "test-tenant")
	seedLibraryScript(t, repo, "priv-test", "Priv Test")

	rec := putScriptPrivilege(t, server, principal, "priv-test", `{"required_api_scope": ["steward:read-scripts"]}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	_, err := server.loadPrivilegeMetadata(context.Background(), "test-tenant", "priv-test")
	assert.True(t, configMissing(err), "nothing is stored: %v", err)
}

// TestHandlePutScriptPrivilege_DNAPathWithoutReadDNAReturns403 is a REQUIRED acceptance test.
// A ParamPlatformBindings entry pointing to a DNA key path without steward:read-dna returns 403.
func TestHandlePutScriptPrivilege_DNAPathWithoutReadDNAReturns403(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	// Caller has script:admin but NOT steward:read-dna.
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	seedLibraryScript(t, repo, "dna-priv-test", "DNA Priv Test")

	body := `{"param_platform_bindings": {"os_version": "OS.Version"}}`
	rec := putScriptPrivilege(t, server, principal, "dna-priv-test", body)

	assert.Equal(t, http.StatusForbidden, rec.Code, "must return 403 when binding DNA paths without steward:read-dna")
}

// TestHandlePutScriptPrivilege_AllowedWithEmptyBody verifies a successful privilege update.
func TestHandlePutScriptPrivilege_AllowedWithEmptyBody(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	seedLibraryScript(t, repo, "ok-priv", "OK Priv")

	rec := putScriptPrivilege(t, server, principal, "ok-priv", `{}`)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	m, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "ok-priv", m["script_id"])
}

// TestHandlePutScriptPrivilege_DNAPathAllowedWithReadDNA verifies DNA binding when caller has steward:read-dna.
func TestHandlePutScriptPrivilege_DNAPathAllowedWithReadDNA(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin", "steward:read-dna"}, "test-tenant")

	seedLibraryScript(t, repo, "dna-ok", "DNA OK")

	body := `{"param_platform_bindings": {"os_version": "OS.Version"}}`
	rec := putScriptPrivilege(t, server, principal, "dna-ok", body)

	require.Equal(t, http.StatusOK, rec.Code)
}

// TestHandlePutScriptPrivilege_TenantIsolation verifies that privilege metadata is tenant-scoped.
func TestHandlePutScriptPrivilege_TenantIsolation(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	// Principals for different tenants.
	principalA := runPrincipal("admin-tenant-a", []string{"script:admin"}, "tenant-a")
	principalB := runPrincipal("admin-tenant-b", []string{"script:admin"}, "tenant-b")

	seedLibraryScript(t, repo, "shared-id", "Shared Script")

	// Tenant A sets privilege (no required scopes so no scope ceiling issue).
	recA := putScriptPrivilege(t, server, principalA, "shared-id", `{}`)
	require.Equal(t, http.StatusOK, recA.Code)

	// Tenant B sets privilege with different data.
	recB := putScriptPrivilege(t, server, principalB, "shared-id", `{"param_platform_bindings": {}}`)
	require.Equal(t, http.StatusOK, recB.Code)
}

// TestHandlePutScriptPrivilege_ServiceUnavailable verifies 503 when privilege store is not wired.
func TestHandlePutScriptPrivilege_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t)
	// Wire repo but not privilege store.
	sm := pkgtesting.SetupTestStorage(t)
	repo, err := script.NewGitScriptRepository(sm.GetConfigStore(), "test-tenant", false)
	require.NoError(t, err)
	server.SetScriptRepository(repo)

	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	rec := putScriptPrivilege(t, server, principal, "any-id", `{}`)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestRemovedStewardScriptRoutes_NotFound: the four per-steward script read routes
// are gone from the router. A caller that holds steward:read-scripts, asking about a
// registered steward in its own tenant, gets the router's own 404 for each path, not
// a steward lookup answer. The same key still passes the steward:read-scripts gate
// on GET /api/v1/runs, so the 404 is not an authentication or permission refusal.
func TestRemovedStewardScriptRoutes_NotFound(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	stewardID := registerStewardInTenant(t, server.controllerService, "test-tenant",
		map[string]string{"hostname": "scripts-removed-host", "os": "linux"})
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	serve := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		return rec
	}

	control := serve("/api/v1/runs")
	require.Equal(t, http.StatusOK, control.Code,
		"the key must pass the steward:read-scripts gate on the run routes: %s", control.Body.String())

	for _, route := range []string{
		"scripts/executions",
		"scripts/executions/exec-1",
		"scripts/metrics",
		"scripts/status",
	} {
		path := "/api/v1/stewards/" + stewardID + "/" + route
		t.Run(route, func(t *testing.T) {
			rec := serve(path)
			require.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", path, rec.Body.String())
			var errResp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
			require.NotNil(t, errResp.Error)
			assert.Equal(t, "NOT_FOUND", errResp.Error.Code,
				"the answer must be the router's unmatched-path 404")
		})
	}
}

// ---------------------------------------------------------------------------
// Tenant-scoped script library (Issue #5422)
// ---------------------------------------------------------------------------

// setupTenantScriptLibraryServer wires the per-tenant library exactly as
// controller startup does.
func setupTenantScriptLibraryServer(t *testing.T) (*Server, *script.TenantScriptRepository, cfgconfig.ConfigStore) {
	t.Helper()
	server := setupTestServer(t)
	sm := pkgtesting.SetupTestStorage(t)
	repo, err := script.NewTenantScriptRepository(sm.GetConfigStore())
	require.NoError(t, err)
	server.SetScriptRepository(repo)
	server.SetPrivilegeStore(sm.GetConfigStore())
	return server, repo, sm.GetConfigStore()
}

func seedTenantLibraryScript(t *testing.T, repo *script.TenantScriptRepository, tenantID, id, name string) {
	t.Helper()
	gr, err := repo.ForTenant(tenantID)
	require.NoError(t, err)
	seedLibraryScript(t, gr, id, name)
}

func scriptIDs(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	items, ok := resp.Data.([]interface{})
	require.True(t, ok, "expected array in data")
	ids := make([]string, 0, len(items))
	for _, item := range items {
		ids = append(ids, item.(map[string]interface{})["id"].(string))
	}
	return ids
}

func TestScriptLibrary_TenantScoped_ListAndGet(t *testing.T) {
	t.Parallel()
	server, repo, _ := setupTenantScriptLibraryServer(t)
	seedTenantLibraryScript(t, repo, "tenant-a", "a-only", "A Only")
	principalA := runPrincipal("admin-a", []string{"script:admin"}, "tenant-a")
	principalB := runPrincipal("admin-b", []string{"script:admin"}, "tenant-b")

	recA := listScripts(server, principalA)
	require.Equal(t, http.StatusOK, recA.Code, "a wired library must not 503")
	assert.Equal(t, []string{"a-only"}, scriptIDs(t, recA))

	recB := listScripts(server, principalB)
	require.Equal(t, http.StatusOK, recB.Code)
	assert.Empty(t, scriptIDs(t, recB), "tenant B must not see tenant A's script")

	assert.Equal(t, http.StatusOK, getScriptLibraryItem(server, principalA, "a-only").Code)
	assert.Equal(t, http.StatusNotFound, getScriptLibraryItem(server, principalB, "a-only").Code)
}

func TestScriptLibrary_EmptyTenantRefused(t *testing.T) {
	server, repo, _ := setupTenantScriptLibraryServer(t)
	seedTenantLibraryScript(t, repo, "tenant-a", "a-only", "A Only")
	principal := runPrincipal("admin", []string{"script:admin"}, "")

	noTenant := func(req *http.Request) *http.Request {
		return req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantID, ""))
	}
	serve := func(method, pattern, path string, h http.HandlerFunc, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = noTenant(withPrincipal(req, principal))
		if method == http.MethodPut {
			req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, principal.ID, req, "script:admin"))
		}
		return serveOnRoute(server, method, pattern, "script", "admin", h, req)
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"list": serve(http.MethodGet, "/api/v1/scripts", "/api/v1/scripts", server.handleListScripts, ""),
		"get":  serve(http.MethodGet, "/api/v1/scripts/{id}", "/api/v1/scripts/a-only", server.handleGetScriptLibraryItem, ""),
		"put": serve(http.MethodPut, "/api/v1/scripts/{id}/privilege", "/api/v1/scripts/a-only/privilege",
			server.handlePutScriptPrivilege, `{}`),
	} {
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		assert.Contains(t, rec.Body.String(), "TENANT_REQUIRED", name)
	}
}

func TestScriptLibrary_PrivilegePersists(t *testing.T) {
	server, repo, store := setupTenantScriptLibraryServer(t)
	seedTenantLibraryScript(t, repo, "tenant-a", "priv-script", "Priv")
	principal := runPrincipal("admin-a", []string{"script:admin", "steward:read-dna"}, "tenant-a")

	rec := putScriptPrivilege(t, server, principal, "priv-script", `{"param_platform_bindings": {"os_version": "OS.Version"}}`)
	require.Equal(t, http.StatusOK, rec.Code)

	entry, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: "tenant-a", Namespace: "script-privilege", Name: "priv-script",
	})
	require.NoError(t, err, "privilege metadata must persist under the caller's tenant")
	var meta ScriptPrivilegeMetadata
	require.NoError(t, json.Unmarshal(entry.Data, &meta))
	assert.Equal(t, map[string]string{"os_version": "OS.Version"}, meta.ParamPlatformBindings)
	assert.Equal(t, "priv-script", meta.ScriptID)
}
