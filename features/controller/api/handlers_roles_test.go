// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// setupRoleConfigServer creates a test server wired with a role config store.
func setupRoleConfigServer(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	sm := pkgtesting.SetupTestStorage(t)
	server.SetRoleConfigStore(sm.GetConfigStore())
	createRoleTestTenants(t, server, roleTestTenantIDs...)
	return server
}

// roleTestTenantIDs are the tenants the role tests name: a tenant-scoped caller's
// own tenant and the tenants a root administrator targets with ?tenant=. The
// roles route judges the tenant a caller names with authorizeTenantAccess, which
// admits a tenant-scoped caller only for a tenant that exists in the tenant
// manager (the production shape: a caller lives in a real tenant), so each of
// these exists as a child of the root tenant.
var roleTestTenantIDs = []string{"test-tenant", "tenant-a", "tenant-b", "infra-x", "other-tenant"}

// createRoleTestTenants creates each id as a child of the test root tenant,
// tolerating a tenant that already exists.
func createRoleTestTenants(t *testing.T, server *Server, ids ...string) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, server.tenantManager))
	for _, id := range ids {
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: id, ParentID: testRootTenantID})
		if err != nil {
			require.ErrorIs(t, err, tenant.ErrTenantExists, "create tenant %s", id)
		}
	}
}

// certRootAdminPrincipal is the package's hand-built certificate administrator, the
// shape makeAdminRequest carries: GlobalScope on the root tenant, a certificate
// serial, ImplicitAdmin and strong assurance. authorizeTenantAccess admits it on any
// tenant through its certificate exception; production builds no such principal (a
// certificate bound to a root account is AccountBound). Tests that call a handler
// directly use it where makeAdminRequest does not fit.
func certRootAdminPrincipal(id string) *Principal {
	return &Principal{
		Channel:         AuthChannelMTLS,
		ID:              id,
		Name:            "mtls-admin:" + id,
		Assurance:       session.AssuranceStrong,
		GlobalScope:     true,
		TenantID:        testRootTenantID,
		CertSerial:      "1",
		CertFingerprint: "test-fingerprint",
		ImplicitAdmin:   true,
	}
}

// minimalFragment returns a StewardConfig fragment with no required fields set
// (role configs are partial configs — no steward ID needed).
func minimalFragment() stewardtypes.StewardConfig {
	return stewardtypes.StewardConfig{}
}

// validRolePayload returns a JSON body for POST /api/v1/roles.
func validRolePayload(name, sel string) []byte {
	b, _ := json.Marshal(createRoleConfigRequest{
		Name:     name,
		Selector: sel,
		Fragment: minimalFragment(),
	})
	return b
}

// TestHandleCreateRoleConfig_HappyPath verifies POST /api/v1/roles stores and returns
// a role config, and GET /api/v1/roles/{name} returns the same config.
func TestHandleCreateRoleConfig_HappyPath(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "test-tenant")

	body := validRolePayload("github-runners", "os:windows tag:github-runner")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusCreated, rec.Code, "unexpected body: %s", rec.Body.String())

	var createResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &createResp))
	created, ok := createResp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "github-runners", created["name"])
	assert.Equal(t, "os:windows tag:github-runner", created["selector"])

	// GET returns the same role config.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/roles/github-runners", nil)
	req2.Header.Set("Authorization", apiKey)
	rec2 := httptest.NewRecorder()
	server.router.ServeHTTP(rec2, req2)

	require.Equal(t, http.StatusOK, rec2.Code, "unexpected body: %s", rec2.Body.String())

	var getResp APIResponse
	require.NoError(t, json.Unmarshal(rec2.Body.Bytes(), &getResp))
	got, ok := getResp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "github-runners", got["name"])
	assert.Equal(t, "os:windows tag:github-runner", got["selector"])
}

// TestHandleCreateRoleConfig_InvalidSelector verifies that an unparseable selector
// returns 400 BAD_REQUEST.
func TestHandleCreateRoleConfig_InvalidSelector(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write"}, "test-tenant")

	body, _ := json.Marshal(createRoleConfigRequest{
		Name:     "bad-role",
		Selector: "unknownkey:value",
		Fragment: minimalFragment(),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	require.NotNil(t, errResp.Error)
	assert.Equal(t, "INVALID_SELECTOR", errResp.Error.Code)
}

// TestHandleCreateRoleConfig_DirectoryResourceRejected verifies a role document, which
// is inherited by every matching steward and so is not device-level, cannot declare
// an activedirectory.* resource (Issue #5551).
func TestHandleCreateRoleConfig_DirectoryResourceRejected(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write"}, "test-tenant")

	body, _ := json.Marshal(createRoleConfigRequest{
		Name:     "dir-role",
		Selector: "os:windows",
		Fragment: stewardtypes.StewardConfig{Resources: []stewardtypes.ResourceConfig{{
			Name: "corp", Module: "activedirectory.domain",
			Config: map[string]interface{}{"domain": "corp.example.com"},
		}}},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "resources[0].module")
}

// TestHandleCreateRoleConfig_EmptySelector verifies that an empty selector returns 400.
func TestHandleCreateRoleConfig_EmptySelector(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write"}, "test-tenant")

	body, _ := json.Marshal(createRoleConfigRequest{
		Name:     "bad-role",
		Selector: "",
		Fragment: minimalFragment(),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleListRoleConfigs_ReturnsTenantRoles verifies GET /api/v1/roles lists only
// the roles belonging to the authenticated tenant.
func TestHandleListRoleConfigs_ReturnsTenantRoles(t *testing.T) {
	t.Parallel()
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "test-tenant")

	for _, name := range []string{"role-alpha", "role-beta"} {
		body := validRolePayload(name, "all")
		req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
		req.Header.Set("Authorization", apiKey)
		withPresenceTap(t, server, req, "role:write")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusCreated, rec.Code, "seed %s: %s", name, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/roles", nil)
	req.Header.Set("Authorization", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var listResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listResp))
	items, ok := listResp.Data.([]interface{})
	require.True(t, ok, "expected array in Data")
	assert.Len(t, items, 2)

	names := make([]string, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		require.True(t, ok)
		names = append(names, m["name"].(string))
	}
	assert.ElementsMatch(t, []string{"role-alpha", "role-beta"}, names)
}

// TestHandleListRoleConfigs_ReportsMalformedEntry verifies an unparseable role
// config is reported in the errors array instead of being dropped.
func TestHandleListRoleConfigs_ReportsMalformedEntry(t *testing.T) {
	t.Parallel()
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "test-tenant")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(validRolePayload("good-role", "all")))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	bad := []byte("{not valid json")
	now := time.Now().UTC()
	require.NoError(t, server.roleConfigStore.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key:       &cfgconfig.ConfigKey{TenantID: "test-tenant", Namespace: "role-policies", Name: "broken-role"},
		Data:      bad,
		Format:    cfgconfig.ConfigFormatJSON,
		Checksum:  fmt.Sprintf("%x", sha256.Sum256(bad)),
		CreatedAt: now,
		UpdatedAt: now,
		CreatedBy: "test",
		UpdatedBy: "test",
		Source:    "role-admin",
	}))

	req = httptest.NewRequest(http.MethodGet, "/api/v1/roles", nil)
	req.Header.Set("Authorization", apiKey)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var resp struct {
		Data   []map[string]interface{} `json:"data"`
		Errors []roleListError          `json:"errors"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Data, 1)
	assert.Equal(t, "good-role", resp.Data[0]["name"])
	require.Len(t, resp.Errors, 1)
	assert.Equal(t, "broken-role", resp.Errors[0].Name)
	assert.Equal(t, "malformed role config", resp.Errors[0].Reason)
	assert.NotContains(t, rec.Body.String(), "invalid character")
}

// TestHandleDeleteRoleConfig_RemovesRole verifies DELETE /api/v1/roles/{name} removes
// the role and subsequent GET returns 404.
func TestHandleDeleteRoleConfig_RemovesRole(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "test-tenant")

	// Create role.
	body := validRolePayload("to-delete", "all")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code)

	// Delete role.
	req2 := httptest.NewRequest(http.MethodDelete, "/api/v1/roles/to-delete", nil)
	req2.Header.Set("Authorization", apiKey)
	rec2 := httptest.NewRecorder()
	server.router.ServeHTTP(rec2, req2)
	require.Equal(t, http.StatusOK, rec2.Code, rec2.Body.String())

	// GET now returns 404.
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/roles/to-delete", nil)
	req3.Header.Set("Authorization", apiKey)
	rec3 := httptest.NewRecorder()
	server.router.ServeHTTP(rec3, req3)
	assert.Equal(t, http.StatusNotFound, rec3.Code)
}

// TestHandleDeleteRoleConfig_NotFound verifies DELETE for a non-existent role returns 404.
func TestHandleDeleteRoleConfig_NotFound(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write"}, "test-tenant")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/roles/nonexistent", nil)
	req.Header.Set("Authorization", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestHandleRoleConfig_TenantScoping verifies that a caller scoped to tenant-a cannot
// create or delete roles under tenant-b.
func TestHandleRoleConfig_TenantScoping(t *testing.T) {
	server := setupRoleConfigServer(t)

	// Create API key for tenant-a.
	keyA := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "tenant-a")

	// Seed a role for tenant-b as a root-scoped admin explicitly targeting tenant-b
	// via ?tenant= (Issue #4336: roleTenantFromRequest now resolves the target tenant
	// from ctxkeys.TenantScope, and a root-scoped caller selects it only through the
	// query parameter — the old divergent-ctxkeys.TenantID fallback this test used to
	// exploit is not reachable through real authentication, where ctxkeys.TenantID is
	// always set from the same principal.TenantID).
	rootPrincipal := certRootAdminPrincipal("admin")
	ctx := context.WithValue(context.Background(), principalContextKey, rootPrincipal)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())

	body := validRolePayload("tenant-b-role", "all")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles?tenant=tenant-b", bytes.NewReader(body))
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	server.handleCreateRoleConfig(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, "seed tenant-b role: %s", rec.Body.String())

	// A tenant-a caller cannot reach tenant-b's role. A tenant-scoped caller is
	// PINNED to its own tenant (#2548): roleTenantFromRequest ignores any request-
	// supplied tenant and uses the caller's own scope, so this delete operates in
	// tenant-a — where tenant-b-role does not exist — and returns 404. Even with a
	// ?tenant=tenant-b override on the request, the caller can neither act on nor
	// learn of another tenant's role. This discloses nothing about tenant-b's contents.
	callerA := &Principal{ID: "caller-a", TenantID: "tenant-a"}
	ctxA := context.WithValue(context.Background(), principalContextKey, callerA)
	ctxA = context.WithValue(ctxA, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(callerA.TenantID))

	req2 := httptest.NewRequest(http.MethodDelete, "/api/v1/roles/tenant-b-role?tenant=tenant-b", nil)
	// Direct handler call: set the {name} path var the router would normally supply.
	req2 = mux.SetURLVars(req2.WithContext(ctxA), map[string]string{"name": "tenant-b-role"})
	rec2 := httptest.NewRecorder()
	server.handleDeleteRoleConfig(rec2, req2)
	assert.Equal(t, http.StatusNotFound, rec2.Code,
		"scoped caller is pinned to its own tenant; tenant-b-role is not found there")

	// GET via tenant-a API key returns 404 (not 200) because tenant-a has no roles.
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/roles/tenant-b-role", nil)
	req3.Header.Set("Authorization", keyA)
	rec3 := httptest.NewRecorder()
	server.router.ServeHTTP(rec3, req3)
	assert.Equal(t, http.StatusNotFound, rec3.Code)
}

// TestHandleRoleConfig_UnsetScope_Refused is the REQUIRED regression test for Issue
// #4336: a caller whose ctxkeys.TenantScope was never established (the exact
// plumbing-bug signature the type exists to catch — a dropped context, a wrong
// context key) must be refused outright, not treated as a root admin free to select
// any tenant via ?tenant=. Before this story's fix, roleTenantFromRequest read
// principal.TenantID directly: an unscoped principal (TenantID == "") fell straight
// through to the ?tenant= query-parameter path regardless of whether a genuine root
// admin certificate had ever been verified — this test fails against that code.
func TestHandleRoleConfig_UnsetScope_Refused(t *testing.T) {
	server := setupRoleConfigServer(t)

	// Principal is present (so the handler's own auth-required check passes) but no
	// ctxkeys.TenantScopeKey was ever set on the context — the unset zero value.
	ctx := context.WithValue(context.Background(), principalContextKey, &Principal{ID: "bugged-caller"})

	body := validRolePayload("should-not-be-created", "all")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles?tenant=tenant-b", bytes.NewReader(body))
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	server.handleCreateRoleConfig(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code,
		"unset scope must be refused, not fall through to ?tenant= as if root: %s", rec.Body.String())

	// Confirm nothing was written: list tenant-b as a genuine root admin.
	rootPrincipal := certRootAdminPrincipal("verify-root")
	rootCtx := context.WithValue(context.Background(), principalContextKey, rootPrincipal)
	rootCtx = context.WithValue(rootCtx, ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/roles?tenant=tenant-b", nil)
	listReq = listReq.WithContext(rootCtx)
	listRec := httptest.NewRecorder()
	server.handleListRoleConfigs(listRec, listReq)
	require.Equal(t, http.StatusOK, listRec.Code)
	assert.NotContains(t, listRec.Body.String(), "should-not-be-created")
}

// TestHandleRoleConfig_ServiceUnavailable verifies 503 when no role config store is wired.
func TestHandleRoleConfig_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t) // no roleConfigStore wired
	apiKey := NewTestKey(t, server, []string{"role:read"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/roles", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleCreateRoleConfig_InvalidName verifies that invalid characters in the role
// name return 400.
func TestHandleCreateRoleConfig_InvalidName(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write"}, "test-tenant")

	for _, bad := range []string{"", "has space", "slash/name", "null\x00byte"} {
		body, _ := json.Marshal(createRoleConfigRequest{
			Name:     bad,
			Selector: "all",
			Fragment: minimalFragment(),
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
		req.Header.Set("Authorization", apiKey)
		withPresenceTap(t, server, req, "role:write")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "expected 400 for name=%q", bad)
	}
}

// TestHandleCreateRoleConfig_WithFragment verifies a role with a populated StewardConfig
// fragment round-trips correctly.
func TestHandleCreateRoleConfig_WithFragment(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "test-tenant")

	fragment := stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{
			Logging: stewardtypes.LoggingConfig{Level: "debug"},
		},
	}
	body, _ := json.Marshal(createRoleConfigRequest{
		Name:     "debug-role",
		Selector: "tag:debug",
		Fragment: fragment,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	// GET and verify the fragment logging level is preserved.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/roles/debug-role", nil)
	req2.Header.Set("Authorization", apiKey)
	rec2 := httptest.NewRecorder()
	server.router.ServeHTTP(rec2, req2)
	require.Equal(t, http.StatusOK, rec2.Code)

	var getResp APIResponse
	require.NoError(t, json.Unmarshal(rec2.Body.Bytes(), &getResp))
	got, ok := getResp.Data.(map[string]interface{})
	require.True(t, ok)

	frag, ok := got["fragment"].(map[string]interface{})
	require.True(t, ok, "expected fragment object")
	steward, ok := frag["steward"].(map[string]interface{})
	require.True(t, ok)
	logging, ok := steward["logging"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "debug", fmt.Sprintf("%v", logging["level"]))
}

// TestHandleRoleConfig_RootAdminTenantTargeting is the regression guard for the
// #2548 authoring fix: role configs are stored per tenant, so a global/root admin
// (empty principal tenant) must select the target tenant via ?tenant=. Without it
// the store call fails "tenant ID is required"; the handler must reject that as a
// 400 up front, and honor ?tenant= (with cross-tenant isolation) when present.
func TestHandleRoleConfig_RootAdminTenantTargeting(t *testing.T) {
	server := setupRoleConfigServer(t)
	// A root/global admin (as minted by the mTLS admin bundle) carries no tenant.
	// The API-key auth path cannot represent this (it requires a tenant), so drive
	// the handlers directly with a root Principal in context — the tenant-
	// resolution logic under test lives in the handler, not the middleware.
	rootPrincipal := certRootAdminPrincipal("root-admin")
	withRoot := func(req *http.Request) *http.Request {
		ctx := context.WithValue(req.Context(), principalContextKey, rootPrincipal)
		// Issue #4336: roleTenantFromRequest resolves from ctxkeys.TenantScope rather
		// than principal.TenantID, so the request carries the root scope
		// authenticationMiddleware sets for a GlobalScope principal (principalTenantScope).
		ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
		return req.WithContext(ctx)
	}

	post := func(url string) *httptest.ResponseRecorder {
		req := withRoot(httptest.NewRequest(http.MethodPost, url,
			bytes.NewReader(validRolePayload("hyperv-host", "os:windows tag:hyperv-host"))))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.handleCreateRoleConfig(rec, req)
		return rec
	}
	list := func(url string) *httptest.ResponseRecorder {
		req := withRoot(httptest.NewRequest(http.MethodGet, url, nil))
		rec := httptest.NewRecorder()
		server.handleListRoleConfigs(rec, req)
		return rec
	}

	// Without ?tenant= → 400 (a root admin cannot author into an empty tenant).
	recNoTenant := post("/api/v1/roles")
	require.Equal(t, http.StatusBadRequest, recNoTenant.Code,
		"root admin without ?tenant= must be rejected; body: %s", recNoTenant.Body.String())

	// With ?tenant=infra-x → 201, stored under that tenant.
	recCreate := post("/api/v1/roles?tenant=infra-x")
	require.Equal(t, http.StatusCreated, recCreate.Code,
		"root admin with ?tenant= must succeed; body: %s", recCreate.Body.String())

	// Listing the same tenant returns it; a different tenant does not (isolation).
	recSame := list("/api/v1/roles?tenant=infra-x")
	require.Equal(t, http.StatusOK, recSame.Code)
	assert.Contains(t, recSame.Body.String(), "hyperv-host",
		"role must be listed under the tenant it was authored in")

	recOther := list("/api/v1/roles?tenant=other-tenant")
	require.Equal(t, http.StatusOK, recOther.Code)
	assert.NotContains(t, recOther.Body.String(), "hyperv-host",
		"role must not leak across tenants")

	// A root admin omitting ?tenant= must be rejected 400 on GET/LIST/DELETE too —
	// NOT reach the store with an empty tenant (which 500s on get/delete and, worse,
	// lists across ALL tenants on the default flatfile backend).
	recListNoTenant := list("/api/v1/roles")
	assert.Equal(t, http.StatusBadRequest, recListNoTenant.Code,
		"root admin LIST without ?tenant= must be 400, not a cross-tenant listing; body: %s", recListNoTenant.Body.String())

	getNoTenant := withRoot(httptest.NewRequest(http.MethodGet, "/api/v1/roles/hyperv-host", nil))
	getNoTenant = mux.SetURLVars(getNoTenant, map[string]string{"name": "hyperv-host"})
	recGet := httptest.NewRecorder()
	server.handleGetRoleConfig(recGet, getNoTenant)
	assert.Equal(t, http.StatusBadRequest, recGet.Code,
		"root admin GET without ?tenant= must be 400, not 500; body: %s", recGet.Body.String())

	delNoTenant := withRoot(httptest.NewRequest(http.MethodDelete, "/api/v1/roles/hyperv-host", nil))
	delNoTenant = mux.SetURLVars(delNoTenant, map[string]string{"name": "hyperv-host"})
	recDel := httptest.NewRecorder()
	server.handleDeleteRoleConfig(recDel, delNoTenant)
	assert.Equal(t, http.StatusBadRequest, recDel.Code,
		"root admin DELETE without ?tenant= must be 400, not 500; body: %s", recDel.Body.String())
}

// TestRoleConfigChangeTriggersConfigSyncForMatchingStewards: creating a role syncs
// the stewards matching its selector (not an untagged steward in the tenant),
// replacing it also syncs stewards that matched the old selector, deleting it syncs
// the tagged steward again, and a steward in another tenant is never synced.
func TestRoleConfigChangeTriggersConfigSyncForMatchingStewards(t *testing.T) {
	t.Parallel()
	server := setupTagServer(t)
	server.SetRoleConfigStore(pkgtesting.SetupTestStorage(t).GetConfigStore())
	createRoleTestTenants(t, server, roleTestTenantIDs...)
	// Production wires the same tag store into the controller service (server.go).
	server.controllerService.SetTagStore(server.tagStore)
	cp, store := newSyncRecorder(t, server)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "test-tenant")

	addTagTestSteward(t, server, "s-tagged", "test-tenant")
	addTagTestSteward(t, server, "s-untagged", "test-tenant")
	addTagTestSteward(t, server, "s-other-tenant", "other-tenant")
	for _, id := range []string{"s-tagged", "s-other-tenant"} {
		_, err := server.tagStore.Update(context.Background(), id, func([]string) ([]string, error) {
			return []string{"e2e-role"}, nil
		})
		require.NoError(t, err)
	}
	do := func(method, url string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, url, bytes.NewReader(body))
		req.Header.Set("Authorization", apiKey)
		if method != http.MethodDelete {
			withPresenceTap(t, server, req, "role:write")
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		server.configDeliveryWG.Wait() // the commands are sent in the background
		return rec
	}

	rec := do(http.MethodPost, "/api/v1/roles", validRolePayload("e2e", "tag:e2e-role"))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"s-tagged"}, cp.ReceivedIDs())
	recs := syncConfigRecords(t, store, "s-tagged")
	require.Len(t, recs, 1)
	assert.Equal(t, business.DeliveryStatusPending, recs[0].DeliveryStatus)
	assert.Equal(t, business.DeliveryDetailSentAwaitingSteward, recs[0].DeliveryDetail)

	// Replace with a selector the steward no longer matches: it matched the old one.
	rec = do(http.MethodPost, "/api/v1/roles", validRolePayload("e2e", "tag:nobody"))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"s-tagged", "s-tagged"}, cp.ReceivedIDs())
	assert.Len(t, syncConfigRecords(t, store, "s-tagged"), 2)

	rec = do(http.MethodPost, "/api/v1/roles", validRolePayload("e2e", "tag:e2e-role"))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"s-tagged", "s-tagged", "s-tagged"}, cp.ReceivedIDs())
	assert.Len(t, syncConfigRecords(t, store, "s-tagged"), 3)

	rec = do(http.MethodDelete, "/api/v1/roles/e2e", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"s-tagged", "s-tagged", "s-tagged", "s-tagged"}, cp.ReceivedIDs())
	assert.Len(t, syncConfigRecords(t, store, "s-tagged"), 4)

	assert.Empty(t, syncConfigRecords(t, store, "s-untagged"))
	assert.Empty(t, syncConfigRecords(t, store, "s-other-tenant"),
		"a steward in another tenant must never be synced by this tenant's role change")
}

// TestRoleConfigChangeSyncWithoutPublisherIsNoOp: with no command store or publisher
// wired the role request still succeeds.
func TestRoleConfigChangeSyncWithoutPublisherIsNoOp(t *testing.T) {
	server := setupTagServer(t)
	server.SetRoleConfigStore(pkgtesting.SetupTestStorage(t).GetConfigStore())
	createRoleTestTenants(t, server, roleTestTenantIDs...)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write"}, "test-tenant")
	addTagTestSteward(t, server, "s-np", "test-tenant")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles",
		bytes.NewReader(validRolePayload("np", "tag:x")))
	req.Header.Set("Authorization", apiKey)
	withPresenceTap(t, server, req, "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}

// roleRequest sends one role request as the bearer of apiKey through the router.
func roleRequest(t *testing.T, server *Server, apiKey, method, url string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, url, bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	if method == http.MethodPost {
		withPresenceTap(t, server, req, "role:write")
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

// TestHandleCreateRoleConfig_TenantPathRefused: a selector with a tenant path is refused
// with one body whichever tenant it names, nothing is stored, and an existing role of
// that name is left as it was.
func TestHandleCreateRoleConfig_TenantPathRefused(t *testing.T) {
	t.Parallel()
	server := setupRoleConfigServer(t)
	_, err := server.tenantManager.CreateTenant(context.Background(),
		&tenant.TenantRequest{ID: "test-client", ParentID: "test-tenant"})
	require.NoError(t, err)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "test-tenant")

	rec := roleRequest(t, server, apiKey, http.MethodPost, "/api/v1/roles", validRolePayload("existing", "os:linux"))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	existingKey := &cfgconfig.ConfigKey{TenantID: "test-tenant", Namespace: "role-policies", Name: "existing"}
	before, err := server.roleConfigStore.GetConfig(context.Background(), existingKey)
	require.NoError(t, err)

	const want = `{"code":"INVALID_SELECTOR","message":"a role config selector takes no tenant path: a role applies to stewards of its own tenant only"}`
	for name, sel := range map[string]string{
		"child slash":           "test-tenant/test-client/os:linux",
		"child backslash":       `test-tenant\test-client\os:linux`,
		"other slash":           "other-tenant/os:linux",
		"other backslash":       `other-tenant\os:linux`,
		"nonexistent slash":     "no-such-tenant/os:linux",
		"nonexistent backslash": `no-such-tenant\os:linux`,
		"own slash":             "test-tenant/os:linux",
		"own backslash":         `test-tenant\os:linux`,
		"path and bad term":     "test-tenant/test-client/nokey:x",
	} {
		t.Run(name, func(t *testing.T) {
			for _, role := range []string{"probe", "existing"} {
				rec := roleRequest(t, server, apiKey, http.MethodPost, "/api/v1/roles", validRolePayload(role, sel))
				require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
				var body map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
				delete(body, "timestamp")
				require.Len(t, body, 1, rec.Body.String())
				assert.JSONEq(t, want, string(body["error"]))
			}

			_, err := server.roleConfigStore.GetConfig(context.Background(),
				&cfgconfig.ConfigKey{TenantID: "test-tenant", Namespace: "role-policies", Name: "probe"})
			assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound)
			after, err := server.roleConfigStore.GetConfig(context.Background(), existingKey)
			require.NoError(t, err)
			assert.Equal(t, before.Data, after.Data)
			assert.Equal(t, before.Version, after.Version)
		})
	}
}

// TestHandleCreateRoleConfig_RepeatedTermRefused: a selector that repeats a single-value
// term is refused with 400 INVALID_SELECTOR naming the term, and nothing is stored.
func TestHandleCreateRoleConfig_RepeatedTermRefused(t *testing.T) {
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:write", "role:read"}, "test-tenant")

	for sel, term := range map[string]string{
		"name:web-01 name:web-02": "name",
		"client-1 / name:web-01":  "name",
		"os:linux os:linux":       "os",
		"dna.role:a dna.role:b":   "dna.role",
	} {
		rec := roleRequest(t, server, apiKey, http.MethodPost, "/api/v1/roles", validRolePayload("probe", sel))
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var resp ErrorResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, "INVALID_SELECTOR", resp.Error.Code, sel)
		assert.Contains(t, resp.Error.Message, `"`+term+`" takes one value`, sel)
	}
	_, err := server.roleConfigStore.GetConfig(context.Background(),
		&cfgconfig.ConfigKey{TenantID: "test-tenant", Namespace: "role-policies", Name: "probe"})
	assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound)
}

// TestHandleRoleConfig_NotApplied: get and list report not_applied for a stored role
// whose selector names another tenant or does not parse, and only for such a role. The
// reason is fixed text: neither the stored selector nor a not_applied value in the stored
// document is echoed in it.
func TestHandleRoleConfig_NotApplied(t *testing.T) {
	t.Parallel()
	server := setupRoleConfigServer(t)
	apiKey := newStrongBearerHeader(t, server, []string{"role:read"}, "test-tenant")

	want := map[string]string{
		"child-slash": roleOtherTenantReason, "child-backslash": roleOtherTenantReason, "child-repeated": roleOtherTenantReason,
		"repeated-name": roleSelectorUnparseableReason, "repeated-dna": roleSelectorUnparseableReason,
		"spaced-path": roleSelectorUnparseableReason, "own-tenant-repeated": roleSelectorUnparseableReason,
		"unknown-key": roleSelectorUnparseableReason, "no-selector": roleSelectorUnparseableReason,
		"no-path": "", "own-tenant": "",
	}
	for name, sel := range map[string]string{
		"child-slash":         "test-tenant/test-client/os:linux",
		"child-backslash":     `test-tenant\test-client\os:linux`,
		"child-repeated":      "test-tenant/test-client/os:linux os:linux",
		"repeated-name":       "name:web-01 name:zz-secret",
		"repeated-dna":        "dna.zz-secret:a dna.zz-secret:b",
		"spaced-path":         "zz-secret / name:web-01",
		"own-tenant-repeated": "test-tenant/os:linux os:zz-secret",
		"unknown-key":         "zz-secret:x",
		"no-selector":         "",
		"no-path":             "os:linux",
		"own-tenant":          "test-tenant/os:linux",
	} {
		data, err := json.Marshal(map[string]interface{}{
			"name": name, "tenant_id": "test-tenant", "selector": sel, "fragment": minimalFragment(), "not_applied": "stored text",
		})
		require.NoError(t, err)
		now := time.Now().UTC()
		require.NoError(t, server.roleConfigStore.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
			Key:       &cfgconfig.ConfigKey{TenantID: "test-tenant", Namespace: "role-policies", Name: name},
			Data:      data,
			Format:    cfgconfig.ConfigFormatJSON,
			Checksum:  fmt.Sprintf("%x", sha256.Sum256(data)),
			CreatedAt: now,
			UpdatedAt: now,
			CreatedBy: "test",
			UpdatedBy: "test",
			Source:    "role-admin",
		}))
	}
	check := func(role map[string]interface{}) {
		t.Helper()
		name, _ := role["name"].(string)
		got, present := role["not_applied"]
		assert.Equal(t, want[name] != "", present, "role %q", name)
		if present {
			assert.Equal(t, want[name], got, "role %q", name)
			assert.NotContains(t, got, "zz-secret", "role %q", name)
		}
	}

	rec := roleRequest(t, server, apiKey, http.MethodGet, "/api/v1/roles", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list struct {
		Data   []map[string]interface{} `json:"data"`
		Errors []roleListError          `json:"errors"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	assert.Empty(t, list.Errors)
	require.Len(t, list.Data, len(want))
	for _, role := range list.Data {
		check(role)
	}

	for name := range want {
		rec := roleRequest(t, server, apiKey, http.MethodGet, "/api/v1/roles/"+name, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got struct {
			Data map[string]interface{} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(t, name, got.Data["name"])
		check(got.Data)
	}
}
