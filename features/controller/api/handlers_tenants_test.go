// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// tenantIDsFromListResponse extracts the slice of tenant IDs from a list-endpoint response body.
func tenantIDsFromListResponse(t *testing.T, body []byte) []string {
	t.Helper()
	var resp APIResponse
	require.NoError(t, json.Unmarshal(body, &resp))
	items, ok := resp.Data.([]interface{})
	require.True(t, ok, "response data must be a JSON array")
	ids := make([]string, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		require.True(t, ok, "each list item must be a JSON object")
		if id, ok := m["id"].(string); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

func TestHandleCreateTenant_ExplicitID(t *testing.T) {
	server := setupTestServer(t)

	body, _ := json.Marshal(map[string]string{"id": "team-root", "parent_id": testRootTenantID})
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	require.Equal(t, http.StatusCreated, w.Code, "expected 201 on successful tenant creation")

	var resp APIResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))

	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok, "response data must be a map")
	assert.Equal(t, "team-root", data["id"], "stored ID must match the requested explicit ID exactly")
}

func TestHandleCreateTenant_DuplicateID(t *testing.T) {
	server := setupTestServer(t)

	// Create the tenant once
	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "dup-tenant", ParentID: testRootTenantID})
	require.NoError(t, err)

	// Attempt to create with the same ID — must return 409
	body, _ := json.Marshal(map[string]string{"id": "dup-tenant"})
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusConflict, w.Code, "duplicate tenant ID must return 409")
}

func TestHandleCreateTenant_InvalidBody(t *testing.T) {
	server := setupTestServer(t)

	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants", bytes.NewBufferString("not-json"))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleCreateTenant_InvalidExplicitID(t *testing.T) {
	server := setupTestServer(t)

	body, _ := json.Marshal(map[string]string{"id": "Team_Root"})
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code, "non-K8s-compatible ID must be rejected")
}

func TestHandleCreateTenant_MissingPermission(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read"})

	body, _ := json.Marshal(map[string]string{"id": "no-perm-tenant"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
}

// TestHandleCreateTenant_ScopedStrongSession_ForeignParentDenied is a REQUIRED test
// (Issue #3195): now that tenant:create is grantable to tenant-scoped principals, a
// caller scoped to "create-scope-client-a" must not be able to POST /api/v1/tenants
// with parent_id naming a tenant outside its subtree. The route has no {id} path
// variable, so requirePermission's isolation block sees no target tenant and lets the
// request through to the handler — this drives the full router with a real elevated
// Bearer session so the assertion covers the actual reachable path, not the guard alone.
func TestHandleCreateTenant_ScopedStrongSession_ForeignParentDenied(t *testing.T) {
	server, sessionMgr, _ := setupTestServerWithSession(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "create-scope-client-a", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "create-scope-msp-b", ParentID: testRootTenantID})
	require.NoError(t, err)

	sess, _, err := sessionMgr.Issue(ctx, "client-a-operator", "cfg-cli", "create-scope-client-a")
	require.NoError(t, err)
	// httptest requests carry RemoteAddr 192.0.2.1:1234; binding the elevation to that
	// IP keeps the session at AssuranceStrong through the device-continuity check.
	elevated, token, err := sessionMgr.Elevate(ctx, sess.ID, []byte("test-credential-id"), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, session.AssuranceStrong, elevated.Assurance,
		"precondition: the caller must clear the AssuranceStrong gate on tenant:create")

	body, _ := json.Marshal(map[string]string{"id": "create-scope-grafted", "parent_id": "create-scope-msp-b"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code,
		"a tenant-scoped caller must not create a tenant under a foreign parent")
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "CROSS_TENANT_ACCESS_DENIED", errResp.Error.Code)

	_, err = server.tenantManager.GetTenant(ctx, "create-scope-grafted")
	require.Error(t, err, "the refused create must not have written a tenant")
	assert.ErrorIs(t, err, business.ErrTenantDoesNotExist)
}

// TestHandleCreateTenant_ScopeGuard pins handleCreateTenant's own boundary check
// (Issue #3195) across the shapes the middleware cannot see: a foreign parent_id, an
// omitted parent_id (which would create a new root-level tenant), and the two positive
// cases that must keep working — the caller's own tenant and a genuine descendant of it.
func TestHandleCreateTenant_ScopeGuard(t *testing.T) {
	t.Parallel()
	createAs := func(t *testing.T, server *Server, principal *Principal, body map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		req := requestAsPrincipal(t, http.MethodPost, "/api/v1/tenants", "", principal, raw)
		rec := httptest.NewRecorder()
		server.handleCreateTenant(rec, req)
		return rec
	}

	t.Run("foreign parent_id is refused and nothing is written", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-client-a", ParentID: testRootTenantID})
		require.NoError(t, err)
		_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-msp-b", ParentID: testRootTenantID})
		require.NoError(t, err)

		rec := createAs(t, server, &Principal{ID: "client-a-admin", TenantID: "guard-client-a"},
			map[string]string{"id": "guard-graft", "parent_id": "guard-msp-b"})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

		_, err = server.tenantManager.GetTenant(ctx, "guard-graft")
		assert.ErrorIs(t, err, business.ErrTenantDoesNotExist)
	})

	t.Run("unknown parent_id is refused with the same response as a foreign one", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-oracle-client", ParentID: testRootTenantID})
		require.NoError(t, err)

		foreign, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-oracle-msp", ParentID: testRootTenantID})
		require.NoError(t, err)
		require.Equal(t, "guard-oracle-msp", foreign.ID)

		caller := &Principal{ID: "oracle-admin", TenantID: "guard-oracle-client"}
		existingParent := createAs(t, server, caller,
			map[string]string{"id": "guard-oracle-a", "parent_id": "guard-oracle-msp"})
		missingParent := createAs(t, server, caller,
			map[string]string{"id": "guard-oracle-b", "parent_id": "guard-oracle-nonexistent"})

		assert.Equal(t, http.StatusForbidden, existingParent.Code)
		assert.Equal(t, existingParent.Code, missingParent.Code,
			"an existing out-of-subtree parent and a nonexistent one must be indistinguishable")

		// Compare the error payloads (not the raw bodies, which carry a per-response
		// timestamp): neither code nor message may reveal which case was hit.
		decodeErr := func(rec *httptest.ResponseRecorder) APIError {
			t.Helper()
			var resp ErrorResponse
			require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
			require.NotNil(t, resp.Error)
			return *resp.Error
		}
		assert.Equal(t, decodeErr(existingParent), decodeErr(missingParent),
			"denial payloads must not disclose whether the foreign parent exists")
	})

	t.Run("omitted parent_id is refused for a scoped caller", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-noparent-client", ParentID: testRootTenantID})
		require.NoError(t, err)

		rec := createAs(t, server, &Principal{ID: "client-admin", TenantID: "guard-noparent-client"},
			map[string]string{"id": "guard-new-root"})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

		_, err = server.tenantManager.GetTenant(ctx, "guard-new-root")
		assert.ErrorIs(t, err, business.ErrTenantDoesNotExist)
	})

	t.Run("own tenant as parent still succeeds", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-own-client", ParentID: testRootTenantID})
		require.NoError(t, err)

		rec := createAs(t, server, &Principal{ID: "own-admin", TenantID: "guard-own-client"},
			map[string]string{"id": "guard-own-child", "parent_id": "guard-own-client"})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

		td, err := server.tenantManager.GetTenant(ctx, "guard-own-child")
		require.NoError(t, err)
		assert.Equal(t, "guard-own-client", td.ParentID)
	})

	t.Run("own descendant as parent still succeeds", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-desc-msp", ParentID: testRootTenantID})
		require.NoError(t, err)
		_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
			ID:       "guard-desc-child",
			ParentID: "guard-desc-msp",
		})
		require.NoError(t, err)

		rec := createAs(t, server, &Principal{ID: "msp-admin", TenantID: "guard-desc-msp"},
			map[string]string{"id": "guard-desc-grandchild", "parent_id": "guard-desc-child"})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

		td, err := server.tenantManager.GetTenant(ctx, "guard-desc-grandchild")
		require.NoError(t, err)
		assert.Equal(t, "guard-desc-child", td.ParentID)
	})

	t.Run("unscoped admin passes the scope guard but cannot add a second top-level tenant", func(t *testing.T) {
		server := setupTestServer(t)

		// Issue #4336: unrestricted tenant creation requires the same
		// certificate-authenticated signal authorizeTenantAccess's own "unrestricted"
		// branch requires everywhere else in this file (CertSerial != ""), not merely
		// an unscoped, non-RootScoped Principal — that used to include a nil
		// principal and any principal whose scope was simply never established.
		// It passes the guard; the tenant manager then refuses a second tenant with
		// no parent, since setupTestServer seeded the root (Issue #4542).
		rec := createAs(t, server, &Principal{ID: "superadmin", CertSerial: "test-admin-cert-serial", GlobalScope: true},
			map[string]string{"id": "guard-unscoped-root"})
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "TOP_LEVEL_TENANT_EXISTS")

		rec = createAs(t, server, &Principal{ID: "superadmin", CertSerial: "test-admin-cert-serial", GlobalScope: true},
			map[string]string{"id": "guard-unscoped-child", "parent_id": testRootTenantID})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	})

	// TestHandleCreateTenant_ScopeGuard/nil_principal_is_refused and
	// .../unscoped_non-certificate-authenticated_principal_is_refused are the
	// REQUIRED regression tests for Issue #4336: before this story's fix,
	// authorizeTenantCreationParent's first branch was
	// `principal == nil || (principal.TenantID == "" && !principal.RootScoped)` —
	// true unconditionally for a nil principal, and true for ANY unscoped,
	// non-RootScoped principal regardless of whether a real mTLS admin certificate
	// had ever been verified. Both subtests fail (201 Created, tenant grafted
	// anywhere) against that code.
	t.Run("nil principal is refused", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-nilprincipal-msp", ParentID: testRootTenantID})
		require.NoError(t, err)

		raw, err := json.Marshal(map[string]string{"id": "guard-nilprincipal-graft", "parent_id": "guard-nilprincipal-msp"})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.handleCreateTenant(rec, req)

		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		_, err = server.tenantManager.GetTenant(ctx, "guard-nilprincipal-graft")
		assert.ErrorIs(t, err, business.ErrTenantDoesNotExist)
	})

	t.Run("unscoped non-certificate-authenticated principal is refused", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "guard-unset-msp", ParentID: testRootTenantID})
		require.NoError(t, err)

		// TenantID == "" and RootScoped == false, but CertSerial is also empty — the
		// exact "unset scope" signature a plumbing bug produces (context lost the
		// caller's tenant, or a non-mTLS auth path left the principal unscoped
		// without ever verifying an admin certificate). Must be refused, not read
		// as an unrestricted root admin.
		rec := createAs(t, server, &Principal{ID: "bugged-caller"},
			map[string]string{"id": "guard-unset-graft", "parent_id": "guard-unset-msp"})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

		_, err = server.tenantManager.GetTenant(ctx, "guard-unset-graft")
		assert.ErrorIs(t, err, business.ErrTenantDoesNotExist)
	})
}

// TestHandleCreateTenant_RootScopedCaller covers ADR-025 Amendment 1 A1.3 on the create
// route: a root-scoped SaaS operator may create a tenant directly under "root", but
// placing one inside an MSP subtree needs an active crossing, and an omitted parent_id
// (a sibling of "root", outside its boundary entirely) is refused.
func TestHandleCreateTenant_RootScopedCaller(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*Server, context.Context) {
		t.Helper()
		server := setupCrossingTestServer(t)
		ctx := context.Background()
		err := ensureTestRootTenant(ctx, server.tenantManager)
		require.NoError(t, err)
		_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "msp-a", ParentID: "root"})
		require.NoError(t, err)
		return server, ctx
	}

	createAsRoot := func(t *testing.T, server *Server, body map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		req := requestAsPrincipal(t, http.MethodPost, "/api/v1/tenants", "", rootScopedPrincipal("root-operator-1"), raw)
		rec := httptest.NewRecorder()
		server.handleCreateTenant(rec, req)
		return rec
	}

	t.Run("parent root succeeds", func(t *testing.T) {
		server, ctx := setup(t)
		rec := createAsRoot(t, server, map[string]string{"id": "msp-new", "parent_id": "root"})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

		td, err := server.tenantManager.GetTenant(ctx, "msp-new")
		require.NoError(t, err)
		assert.Equal(t, "root", td.ParentID)
	})

	t.Run("parent inside an MSP subtree without a crossing is challenged", func(t *testing.T) {
		server, ctx := setup(t)
		rec := createAsRoot(t, server, map[string]string{"id": "msp-a-child", "parent_id": "msp-a"})
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)

		_, err := server.tenantManager.GetTenant(ctx, "msp-a-child")
		assert.ErrorIs(t, err, business.ErrTenantDoesNotExist)
	})

	t.Run("omitted parent_id is refused", func(t *testing.T) {
		server, ctx := setup(t)
		rec := createAsRoot(t, server, map[string]string{"id": "root-sibling"})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

		_, err := server.tenantManager.GetTenant(ctx, "root-sibling")
		assert.ErrorIs(t, err, business.ErrTenantDoesNotExist)
	})
}

func TestHandleGetTenant_Exists(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)

	// Use an unscoped admin request so the caller can read any tenant.
	ctx := context.Background()
	td, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "readable-tenant", ParentID: testRootTenantID})
	require.NoError(t, err)

	req := makeAdminRequest(t, http.MethodGet, fmt.Sprintf("/api/v1/tenants/%s", td.ID), nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "readable-tenant", data["id"])
}

func TestHandleGetTenant_NotFound(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewEphemeralTestKey(t, server, []string{"tenant:read"}, "nonexistent-tenant", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/nonexistent-tenant", nil)
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestHandleGetTenant_MissingPermission(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/some-tenant", nil)
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestHandleSuspendTenant_Success(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "suspendable-tenant", ParentID: testRootTenantID})
	require.NoError(t, err)

	// tenant:manage requires AssuranceStrong — use an mTLS admin cert (AssuranceStrong,
	// unscoped) rather than an API key (AssuranceMachine, which is below the floor).
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants/suspendable-tenant/suspend", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, "suspend must return 200")

	var resp APIResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "suspendable-tenant", data["id"])
	assert.Equal(t, string(business.TenantStatusSuspended), data["status"])

	// Verify status persisted to storage
	td, err := server.tenantManager.GetTenant(ctx, "suspendable-tenant")
	require.NoError(t, err)
	assert.Equal(t, business.TenantStatusSuspended, td.Status)
}

func TestHandleSuspendTenant_NotFound(t *testing.T) {
	server := setupTestServer(t)

	// tenant:manage requires AssuranceStrong — use an mTLS admin cert (AssuranceStrong,
	// unscoped) rather than an API key (AssuranceMachine, which is below the floor).
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants/nonexistent-tenant/suspend", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

// TestHandleSuspendTenant_DefaultGuard_HTTP verifies that POST /api/v1/tenants/root/suspend
// returns an error response (not 200) end-to-end through the HTTP handler (Issue #3181 AC).
// A real "root" tenant is created so the root-tenant guard (Issue #4542) in SuspendTenant (not a
// missing-tenant 404 from GetTenant) is what produces the error.
func TestHandleSuspendTenant_DefaultGuard_HTTP(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	err := ensureTestRootTenant(ctx, server.tenantManager)
	require.NoError(t, err)

	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants/"+testRootTenantID+"/suspend", nil)
	w := httptest.NewRecorder()
	server.router.ServeHTTP(w, req)

	assert.NotEqual(t, http.StatusOK, w.Code,
		"suspending the root tenant must return an error, not 200")
	assert.Equal(t, http.StatusBadRequest, w.Code,
		"the root-tenant guard must produce 400 PROTECTED_TENANT, not a 500 server fault")

	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&errResp))
	assert.Equal(t, "PROTECTED_TENANT", errResp.Error.Code)

	// Status must not have changed.
	td, err := server.tenantManager.GetTenant(ctx, testRootTenantID)
	require.NoError(t, err)
	assert.Equal(t, business.TenantStatusActive, td.Status,
		"root tenant must remain Active after a rejected suspend attempt")
}

// TestHandleSuspendTenant_ScopeGuard pins handleSuspendTenant's own scope guard, called
// directly so the result is attributable to the handler rather than to requirePermission's
// boundary check (which TestRootScopedPrincipal_BlockedOnEveryTenantRoute covers). Suspend
// is a denial of service against everything inside the target tenant, so it must refuse a
// caller outside its subtree even on a call path that skips the middleware.
func TestHandleSuspendTenant_ScopeGuard(t *testing.T) {
	suspendAs := func(t *testing.T, server *Server, principal *Principal, targetID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/"+targetID+"/suspend", nil)
		req = mux.SetURLVars(req, map[string]string{"id": targetID})
		ctx := context.WithValue(req.Context(), ctxkeys.TenantID, principal.TenantID)
		ctx = context.WithValue(ctx, principalContextKey, principal)
		rec := httptest.NewRecorder()
		server.handleSuspendTenant(rec, req.WithContext(ctx))
		return rec
	}

	t.Run("cross-tenant caller gets 404 and the tenant stays active", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "suspend-victim", ParentID: testRootTenantID})
		require.NoError(t, err)

		rec := suspendAs(t, server, &Principal{ID: "other-admin", TenantID: "suspend-other"}, "suspend-victim")
		require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

		td, err := server.tenantManager.GetTenant(ctx, "suspend-victim")
		require.NoError(t, err)
		assert.NotEqual(t, business.TenantStatusSuspended, td.Status,
			"a refused cross-tenant suspend must not change the target's status")
	})

	t.Run("root-scoped caller without a crossing gets a challenge", func(t *testing.T) {
		server := setupCrossingTestServer(t)
		ctx := context.Background()
		err := ensureTestRootTenant(ctx, server.tenantManager)
		require.NoError(t, err)
		_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "msp-a", ParentID: "root"})
		require.NoError(t, err)

		rec := suspendAs(t, server, rootScopedPrincipal("root-operator-1"), "msp-a")
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)

		td, err := server.tenantManager.GetTenant(ctx, "msp-a")
		require.NoError(t, err)
		assert.NotEqual(t, business.TenantStatusSuspended, td.Status,
			"a challenged suspend must not change the target's status")
	})

	t.Run("own tenant is still suspendable", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "suspend-self", ParentID: testRootTenantID})
		require.NoError(t, err)

		rec := suspendAs(t, server, &Principal{ID: "self-admin", TenantID: "suspend-self"}, "suspend-self")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		td, err := server.tenantManager.GetTenant(ctx, "suspend-self")
		require.NoError(t, err)
		assert.Equal(t, business.TenantStatusSuspended, td.Status)
	})
}

// TestHandleSuspendTenant_ScopedStrongSession_SiblingReturns404 is a REQUIRED test
// (Issue #3181 AC): a caller scoped to tenant "suspend-sib-client-a" calling
// POST /tenants/suspend-sib-client-b/suspend — a sibling tenant, not an
// ancestor/descendant of client-a — must get 404 TENANT_NOT_FOUND. Unlike
// TestHandleSuspendTenant_ScopeGuard (which calls the handler directly), this drives
// the request through server.router with a real Bearer session, so it exercises
// requirePermission's tenant:manage AssuranceStrong floor and route wiring together
// with the handler's own scope guard — the actual route, not the guard in isolation.
func TestHandleSuspendTenant_ScopedStrongSession_SiblingReturns404(t *testing.T) {
	server, sessionMgr, _ := setupTestServerWithSession(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "suspend-sib-client-a", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "suspend-sib-client-b", ParentID: testRootTenantID})
	require.NoError(t, err)

	sess, _, err := sessionMgr.Issue(ctx, "msp-operator", "cfg-cli", "suspend-sib-client-a")
	require.NoError(t, err)
	// httptest requests carry RemoteAddr 192.0.2.1:1234; binding the elevation to that
	// IP keeps the session at AssuranceStrong through the device-continuity check.
	elevated, token, err := sessionMgr.Elevate(ctx, sess.ID, []byte("test-credential-id"), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, session.AssuranceStrong, elevated.Assurance,
		"precondition: the caller must clear the AssuranceStrong gate on tenant:manage")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/suspend-sib-client-b/suspend", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code,
		"a tenant-scoped caller must get 404 for a sibling tenant outside its subtree")
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)

	unchanged, err := server.tenantManager.GetTenant(ctx, "suspend-sib-client-b")
	require.NoError(t, err)
	assert.NotEqual(t, business.TenantStatusSuspended, unchanged.Status,
		"a refused sibling-tenant suspend must not change the target's status")
}

// TestHandleSuspendTenant_ScopedStrongSession_DescendantSucceeds is the positive half
// of the scope guard (Issue #3181 AC): a caller scoped to "suspend-desc-client-a"
// calling POST /tenants/suspend-desc-child-1/suspend — a real descendant (ParentID
// chain, not string prefix) — must still succeed. Without this, a guard that refused
// every non-exact-match tenant would pass the sibling test above for the wrong reason.
func TestHandleSuspendTenant_ScopedStrongSession_DescendantSucceeds(t *testing.T) {
	server, sessionMgr, _ := setupTestServerWithSession(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "suspend-desc-client-a", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ID:       "suspend-desc-child-1",
		ParentID: "suspend-desc-client-a",
	})
	require.NoError(t, err)

	sess, _, err := sessionMgr.Issue(ctx, "msp-operator", "cfg-cli", "suspend-desc-client-a")
	require.NoError(t, err)
	elevated, token, err := sessionMgr.Elevate(ctx, sess.ID, []byte("test-credential-id"), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, session.AssuranceStrong, elevated.Assurance,
		"precondition: the caller must clear the AssuranceStrong gate on tenant:manage")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/suspend-desc-child-1/suspend", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code,
		"a tenant-scoped caller must still be able to suspend its own real descendant")

	td, err := server.tenantManager.GetTenant(ctx, "suspend-desc-child-1")
	require.NoError(t, err)
	assert.Equal(t, business.TenantStatusSuspended, td.Status)
}

// restoreArrayField pulls a string array out of the restore response body. The handler
// writes []string values that arrive back as []interface{} after JSON round-trip.
func restoreArrayField(t *testing.T, data map[string]interface{}, field string) []string {
	t.Helper()
	raw, ok := data[field]
	require.True(t, ok, "response must carry the %q field", field)
	items, ok := raw.([]interface{})
	require.True(t, ok, "%q must be a JSON array", field)
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		require.True(t, ok, "%q must contain strings", field)
		out = append(out, s)
	}
	return out
}

// TestHandleRestoreTenant_Success drives POST /api/v1/tenants/{id}/restore through the
// router and verifies the 200 response body (including the restored array) and that the
// cascade lift actually persisted for the target and its descendant.
func TestHandleRestoreTenant_Success(t *testing.T) {
	server := setupTestServer(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "restorable-tenant", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ID:       "restorable-child",
		ParentID: "restorable-tenant",
	})
	require.NoError(t, err)

	_, err = server.tenantManager.SuspendTenant(ctx, "restorable-tenant")
	require.NoError(t, err)

	// tenant:manage requires AssuranceStrong — use an mTLS admin cert rather than an
	// API key (AssuranceMachine, which is below the floor).
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants/restorable-tenant/restore", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, "restore must return 200: %s", w.Body.String())

	var resp APIResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "restorable-tenant", data["id"])
	assert.Equal(t, string(business.TenantStatusActive), data["status"])
	assert.Equal(t, []string{"restorable-child"}, restoreArrayField(t, data, "restored"))
	assert.Empty(t, restoreArrayField(t, data, "still_suspended"))

	// Verify the lift persisted for both the target and the cascade-suspended descendant.
	for _, id := range []string{"restorable-tenant", "restorable-child"} {
		td, err := server.tenantManager.GetTenant(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, business.TenantStatusActive, td.Status, "tenant %s must be active after restore", id)
		assert.False(t, td.DirectlySuspended)
		assert.Nil(t, td.CascadeSuspendedFrom)
	}
}

// TestHandleRestoreTenant_StillSuspendedReported verifies the other half of the response
// contract: a descendant that keeps its own suspension is reported under still_suspended
// (not restored) and stays suspended in storage (ADR-027 Decision 2).
func TestHandleRestoreTenant_StillSuspendedReported(t *testing.T) {
	server := setupTestServer(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "ss-root", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "ss-child", ParentID: "ss-root"})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "ss-grand", ParentID: "ss-child"})
	require.NoError(t, err)

	// Child independently suspended first, then the root cascade over the whole subtree.
	_, err = server.tenantManager.SuspendTenant(ctx, "ss-child")
	require.NoError(t, err)
	_, err = server.tenantManager.SuspendTenant(ctx, "ss-root")
	require.NoError(t, err)

	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants/ss-root/restore", nil)
	w := httptest.NewRecorder()
	server.router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var resp APIResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)

	stillSuspended := restoreArrayField(t, data, "still_suspended")
	assert.Contains(t, stillSuspended, "ss-child", "an independently suspended child must stay suspended")
	assert.Contains(t, stillSuspended, "ss-grand",
		"a tenant under a still-suspended ancestor must stay suspended, not be reported restored")
	assert.Empty(t, restoreArrayField(t, data, "restored"))

	for _, id := range []string{"ss-child", "ss-grand"} {
		td, err := server.tenantManager.GetTenant(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, business.TenantStatusSuspended, td.Status, "tenant %s must remain suspended", id)
	}
}

func TestHandleRestoreTenant_NotFound(t *testing.T) {
	server := setupTestServer(t)

	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants/nonexistent-tenant/restore", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	require.Equal(t, http.StatusNotFound, w.Code)
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&errResp))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)
}

// TestHandleRestoreTenant_MissingTenantID pins the empty-ID guard. The route pattern
// cannot produce an empty {id}, so the handler is called directly — the guard exists for
// call paths that do not go through the router.
func TestHandleRestoreTenant_MissingTenantID(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants//restore", nil)
	req = mux.SetURLVars(req, map[string]string{"id": ""})
	rec := httptest.NewRecorder()

	server.handleRestoreTenant(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "MISSING_TENANT_ID", errResp.Error.Code)
}

// TestHandleRestoreTenant_RestoreFailure_Returns500 covers the non-not-found error path
// out of RestoreTenant. A cycle in the parent chain (created through the public API,
// which does not require a parent to exist yet) makes the cascade walk fail after the
// handler's GetTenant has already succeeded, so the 500 is attributable to the
// RestoreTenant call rather than to the lookup above it.
func TestHandleRestoreTenant_RestoreFailure_Returns500(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "cyc-a", ParentID: "cyc-b"})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "cyc-b", ParentID: "cyc-a"})
	require.NoError(t, err)

	req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants/cyc-a/restore", nil)
	w := httptest.NewRecorder()
	server.router.ServeHTTP(w, req)

	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&errResp))
	assert.Equal(t, "RESTORE_FAILED", errResp.Error.Code)
	assert.NotContains(t, errResp.Error.Message, "cycle",
		"the internal failure reason must not be echoed to the caller")
}

// TestHandleRestoreTenant_ScopeGuard pins handleRestoreTenant's own scope guard, called
// directly so the result is attributable to the handler rather than to requirePermission's
// boundary check. Restoring a tenant lifts a containment, so — like suspend — it must
// refuse a caller outside the target's subtree even on a path that skips the middleware.
func TestHandleRestoreTenant_ScopeGuard(t *testing.T) {
	t.Parallel()
	restoreAs := func(t *testing.T, server *Server, principal *Principal, targetID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/"+targetID+"/restore", nil)
		req = mux.SetURLVars(req, map[string]string{"id": targetID})
		ctx := context.WithValue(req.Context(), ctxkeys.TenantID, principal.TenantID)
		ctx = context.WithValue(ctx, principalContextKey, principal)
		rec := httptest.NewRecorder()
		server.handleRestoreTenant(rec, req.WithContext(ctx))
		return rec
	}

	t.Run("cross-tenant caller gets 404 and the tenant stays suspended", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "restore-victim", ParentID: testRootTenantID})
		require.NoError(t, err)
		_, err = server.tenantManager.SuspendTenant(ctx, "restore-victim")
		require.NoError(t, err)

		rec := restoreAs(t, server, &Principal{ID: "other-admin", TenantID: "restore-other"}, "restore-victim")
		require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

		td, err := server.tenantManager.GetTenant(ctx, "restore-victim")
		require.NoError(t, err)
		assert.Equal(t, business.TenantStatusSuspended, td.Status,
			"a refused cross-tenant restore must not reactivate the target")
	})

	t.Run("root-scoped caller without a crossing gets a challenge", func(t *testing.T) {
		server := setupCrossingTestServer(t)
		ctx := context.Background()
		err := ensureTestRootTenant(ctx, server.tenantManager)
		require.NoError(t, err)
		_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "msp-a", ParentID: "root"})
		require.NoError(t, err)
		_, err = server.tenantManager.SuspendTenant(ctx, "msp-a")
		require.NoError(t, err)

		rec := restoreAs(t, server, rootScopedPrincipal("root-operator-1"), "msp-a")
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)

		td, err := server.tenantManager.GetTenant(ctx, "msp-a")
		require.NoError(t, err)
		assert.Equal(t, business.TenantStatusSuspended, td.Status,
			"a challenged restore must not reactivate the target")
	})

	t.Run("own tenant is still restorable", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "restore-self", ParentID: testRootTenantID})
		require.NoError(t, err)
		_, err = server.tenantManager.SuspendTenant(ctx, "restore-self")
		require.NoError(t, err)

		rec := restoreAs(t, server, &Principal{ID: "self-admin", TenantID: "restore-self"}, "restore-self")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		td, err := server.tenantManager.GetTenant(ctx, "restore-self")
		require.NoError(t, err)
		assert.Equal(t, business.TenantStatusActive, td.Status)
	})
}

// TestHandleRestoreTenant_ScopedStrongSession_SiblingReturns404 drives the real route with
// a real Bearer session: a caller scoped to one tenant must get 404 for a sibling, so
// requirePermission's tenant:manage AssuranceStrong floor, the route wiring and the
// handler's own scope guard are exercised together rather than in isolation.
func TestHandleRestoreTenant_ScopedStrongSession_SiblingReturns404(t *testing.T) {
	server, sessionMgr, _ := setupTestServerWithSession(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "restore-sib-client-a", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "restore-sib-client-b", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.SuspendTenant(ctx, "restore-sib-client-b")
	require.NoError(t, err)

	sess, _, err := sessionMgr.Issue(ctx, "msp-operator", "cfg-cli", "restore-sib-client-a")
	require.NoError(t, err)
	// httptest requests carry RemoteAddr 192.0.2.1:1234; binding the elevation to that
	// IP keeps the session at AssuranceStrong through the device-continuity check.
	elevated, token, err := sessionMgr.Elevate(ctx, sess.ID, []byte("test-credential-id"), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, session.AssuranceStrong, elevated.Assurance,
		"precondition: the caller must clear the AssuranceStrong gate on tenant:manage")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/restore-sib-client-b/restore", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code,
		"a tenant-scoped caller must get 404 for a sibling tenant outside its subtree")
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)

	unchanged, err := server.tenantManager.GetTenant(ctx, "restore-sib-client-b")
	require.NoError(t, err)
	assert.Equal(t, business.TenantStatusSuspended, unchanged.Status,
		"a refused sibling-tenant restore must not reactivate the target")
}

// TestHandleRestoreTenant_SubTenantCannotEscapeAncestorSuspension is the end-to-end
// security case behind the cascade rules: an operator holding tenant:manage on their own
// sub-tenant restores it while an MSP-level suspension is still in force above them. The
// route must return 200 for their own tenant (the direct suspension is theirs to lift)
// while leaving both that tenant and its subtree suspended.
func TestHandleRestoreTenant_SubTenantCannotEscapeAncestorSuspension(t *testing.T) {
	server, sessionMgr, _ := setupTestServerWithSession(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "esc-msp", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "esc-client", ParentID: "esc-msp"})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "esc-site", ParentID: "esc-client"})
	require.NoError(t, err)

	// MSP-level containment, then a nested suspension the sub-tenant admin owns.
	_, err = server.tenantManager.SuspendTenant(ctx, "esc-msp")
	require.NoError(t, err)
	_, err = server.tenantManager.SuspendTenant(ctx, "esc-client")
	require.NoError(t, err)

	sess, _, err := sessionMgr.Issue(ctx, "client-admin", "cfg-cli", "esc-client")
	require.NoError(t, err)
	elevated, token, err := sessionMgr.Elevate(ctx, sess.ID, []byte("test-credential-id"), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, session.AssuranceStrong, elevated.Assurance)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/esc-client/restore", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Empty(t, restoreArrayField(t, data, "restored"),
		"nothing may be reactivated beneath a suspension imposed above the caller")

	for _, id := range []string{"esc-msp", "esc-client", "esc-site"} {
		td, err := server.tenantManager.GetTenant(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, business.TenantStatusSuspended, td.Status,
			"tenant %s must remain suspended under the MSP-level containment", id)
	}
}

func TestHandleRestoreTenant_MissingPermission(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewTestKey(t, server, []string{"tenant:read"})

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "restore-perm-tenant", ParentID: testRootTenantID})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/restore-perm-tenant/restore", nil)
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestHandleSuspendTenant_MissingPermission(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewTestKey(t, server, []string{"tenant:read"})

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "perm-check-tenant", ParentID: testRootTenantID})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/perm-check-tenant/suspend", nil)
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
}

// TestHandleGetTenant_ResponseShape verifies the full shape of the tenant JSON response.
func TestHandleGetTenant_ResponseShape(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	td, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ParentID:    testRootTenantID,
		ID:          "shape-tenant",
		Description: "test description",
	})
	require.NoError(t, err)

	// Unscoped admin reads any tenant.
	req := makeAdminRequest(t, http.MethodGet, "/api/v1/tenants/shape-tenant", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, td.ID, data["id"])
	assert.Equal(t, string(business.TenantStatusActive), data["status"])
	assert.NotEmpty(t, data["created_at"])
}

// TestHandleGetTenant_CrossTenant_Returns404 verifies that a caller scoped to one
// tenant receives 404 (not 403) when requesting a tenant outside its subtree, so the
// response is indistinguishable from a nonexistent ID (Issue #3147, AC: REQUIRED TEST).
func TestHandleGetTenant_CrossTenant_Returns404(t *testing.T) {
	server := setupTestServer(t)

	// Create two sibling tenants — the caller is scoped to client-1, not client-2.
	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "client-2", ParentID: testRootTenantID})
	require.NoError(t, err)

	// Caller scoped to client-1.
	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:read"}, "client-1", 5*time.Minute)

	// Request the existing client-2 record — must be 404 (existence must not be disclosed).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/client-2", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	// Compare with a genuinely nonexistent tenant to ensure the responses are identical.
	reqNonexistent := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/does-not-exist", nil)
	reqNonexistent.Header.Set("X-API-Key", callerKey)
	recNonexistent := httptest.NewRecorder()
	server.router.ServeHTTP(recNonexistent, reqNonexistent)

	assert.Equal(t, http.StatusNotFound, rec.Code, "cross-tenant get must return 404, not 403")
	assert.Equal(t, recNonexistent.Code, rec.Code, "status must match nonexistent-ID response")

	var errResp, errRespNonexistent ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	require.NoError(t, json.NewDecoder(recNonexistent.Body).Decode(&errRespNonexistent))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)
	assert.Equal(t, errRespNonexistent.Error.Code, errResp.Error.Code,
		"error code must match nonexistent-ID response")
	assert.Equal(t, errRespNonexistent.Error.Message, errResp.Error.Message,
		"error message must match nonexistent-ID response")
}

// TestHandleGetTenant_SameTenant_Returns200 verifies that a caller scoped to a tenant
// can read that tenant's own record (Issue #3147).
func TestHandleGetTenant_SameTenant_Returns200(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "msp-a", ParentID: testRootTenantID})
	require.NoError(t, err)

	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:read"}, "msp-a", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/msp-a", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "msp-a", data["id"])
}

// TestHandleGetTenant_UnscopedAdmin_CanReadAnyTenant verifies that a principal with an
// empty caller tenant (unscoped mTLS admin) can read any tenant record (Issue #3147).
func TestHandleGetTenant_UnscopedAdmin_CanReadAnyTenant(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "any-tenant", ParentID: testRootTenantID})
	require.NoError(t, err)

	req := makeAdminRequest(t, http.MethodGet, "/api/v1/tenants/any-tenant", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "any-tenant", data["id"])
}

// TestUnscopedAndUnmarked_NonCertificateCaller_NoLongerUnrestricted is the [REQUIRED
// TEST] for ADR-025 Amendment 4 A4.2: an unscoped (TenantID == ""), non-RootScoped
// caller with no certificate authentication (CertSerial == "") must no longer resolve
// to unrestricted tenant access purely because the marker is absent. This is what keeps
// a root-scope web/bearer session confined once its phishing-resistant assurance
// downgrades: TenantID stays "" and RootScoped drops to false on the very next request
// (middleware.go's rootScopeFromAssertion), and before this story that combination fell
// through authorizeTenantAccess to unrestricted for ANY caller shape, not only the
// certificate one A4.2 deliberately keeps unchanged
// (TestEmptyCallerTenant_NoRootScopeMarker_RetainsUnscopedAccess).
func TestUnscopedAndUnmarked_NonCertificateCaller_NoLongerUnrestricted(t *testing.T) {
	server := setupCrossingTestServer(t)
	ctx := context.Background()
	err := ensureTestRootTenant(ctx, server.tenantManager)
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "msp-a", ParentID: "root"})
	require.NoError(t, err)

	unscopedUnmarked := &Principal{
		ID: "session-op", TenantID: "", RootScoped: false, GlobalScope: true,
		Assurance: session.AssuranceBasic, // e.g. a root-scope session downgraded below phishing-resistant
	}
	req := requestAsPrincipal(t, http.MethodGet, "/api/v1/tenants/msp-a", "msp-a", unscopedUnmarked, nil)
	rec := httptest.NewRecorder()
	server.handleGetTenant(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code,
		"an unscoped, non-certificate-authenticated caller with no explicit root-scope marker must no longer receive unrestricted access")
}

// TestHandleGetTenant_SiblingPrefix_Returns404 verifies that "client-1" cannot read
// "client-10" — a bare HasPrefix check without the "/" separator would allow this
// incorrectly (Issue #3147).
func TestHandleGetTenant_SiblingPrefix_Returns404(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "client-10", ParentID: testRootTenantID})
	require.NoError(t, err)

	// "client-1" scoped caller tries to read "client-10".
	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:read"}, "client-1", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/client-10", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code,
		"sibling-prefix tenant must return 404 (client-1 must not match client-10)")
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)
}

// TestHandleGetTenant_ScopedCaller_SeesOwnDescendant is a regression test for the
// same defect TestHandleListTenants_ScopedCaller_SeesOwnDescendant covers for List:
// handleGetTenant used to call the prefix-based isWithinTenantScope instead of
// isCallerAuthorizedForTenant, so an MSP admin scoped to "msp-a" could not GET its own
// child tenant "client-1" (ParentID: "msp-a") — real tenant hierarchy is carried by
// ParentID, not tenant-ID string concatenation. Found in PR #3215 acceptance review
// round 2 (Medium).
func TestHandleGetTenant_ScopedCaller_SeesOwnDescendant(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "get-desc-msp-a", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ID:       "get-desc-client-1",
		ParentID: "get-desc-msp-a",
	})
	require.NoError(t, err)

	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:read"}, "get-desc-msp-a", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/get-desc-client-1", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code,
		"caller must see its real child tenant via ParentID ancestry, not tenant-ID prefix matching")
	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "get-desc-client-1", data["id"])
}

// --- handleListTenants tests ---

// TestHandleListTenants_UnscopedAdmin_ReturnsAll verifies that an unscoped mTLS admin
// (callerTenant == "") receives all tenants in the list response.
func TestHandleListTenants_UnscopedAdmin_ReturnsAll(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "list-alpha", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "list-beta", ParentID: testRootTenantID})
	require.NoError(t, err)

	req := makeAdminRequest(t, http.MethodGet, "/api/v1/tenants", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	ids := tenantIDsFromListResponse(t, rec.Body.Bytes())
	assert.Contains(t, ids, "list-alpha")
	assert.Contains(t, ids, "list-beta")
}

// TestHandleListTenants_ScopedCaller_FiltersToOwnTenant verifies that a caller scoped
// to a specific tenant only sees their own tenant ID in the list (not others).
func TestHandleListTenants_ScopedCaller_FiltersToOwnTenant(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "scoped-mine", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "scoped-other", ParentID: testRootTenantID})
	require.NoError(t, err)

	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:list"}, "scoped-mine", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	ids := tenantIDsFromListResponse(t, rec.Body.Bytes())
	assert.Contains(t, ids, "scoped-mine", "caller must see their own tenant")
	assert.NotContains(t, ids, "scoped-other", "caller must not see an unrelated tenant")
}

// TestHandleListTenants_ClientScopedCallerCannotSeeSibling is a REQUIRED test (Issue #3125
// AC: "a caller scoped to client-1 calling GET /tenants never sees a sibling tenant
// (client-2) or an ancestor-only tenant outside their subtree").
func TestHandleListTenants_ClientScopedCallerCannotSeeSibling(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "list-client-1", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "list-client-2", ParentID: testRootTenantID})
	require.NoError(t, err)

	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:list"}, "list-client-1", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	ids := tenantIDsFromListResponse(t, rec.Body.Bytes())
	assert.Contains(t, ids, "list-client-1", "caller must see their own tenant")
	assert.NotContains(t, ids, "list-client-2",
		"sibling tenant list-client-2 must not be visible to list-client-1 scoped caller")
}

// TestHandleListTenants_UnrelatedFlatTenant_NotVisible covers the same fixture shape
// Issue #3125's original ADR-025 AC used ("root" caller, "msp-a" target) but names what
// it actually verifies: a caller scoped to one flat, unrelated tenant ID does not see
// another flat tenant that happens to share no ParentID ancestry with it. This passes
// under isCallerAuthorizedForTenant's IsTenantAncestor check because "root" is not an
// ancestor of "msp-a" in the store — the same result plain sibling-exclusion produces,
// and NOT a stand-in for ADR-025 Decision 1's root<->MSP boundary check.
//
// ADR-025 Decision 1's actual boundary — a root-scoped caller (explicit marker per
// Amendment 1 A1.3, not an unscoped superadmin) denied a genuine root/msp-a descendant
// absent an active grant/break-glass session, and let through with one — is covered by
// TestHandleListTenants_RootScopedCallerDeniedRealDescendantWithoutCrossing and
// TestHandleListTenants_RootScopedCallerAllowedWithActiveGrant below.
func TestHandleListTenants_UnrelatedFlatTenant_NotVisible(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, server.tenantManager))
	// A flat tenant with no ancestry relationship to "root": only a legacy
	// multi-root store can hold one (Issue #4542).
	seedLegacyTopLevelTenant(t, server, "msp-a")

	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:list"}, "root", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	ids := tenantIDsFromListResponse(t, rec.Body.Bytes())
	assert.Contains(t, ids, "root", "root-scoped caller must see the root tenant itself")
	assert.NotContains(t, ids, "msp-a",
		"a flat tenant ID with no ParentID ancestry relationship to the caller must not be visible")
}

// TestHandleListTenants_RootScopedCallerDeniedRealDescendantWithoutCrossing is the
// REQUIRED TEST from ADR-025 Decision 1: a root-scoped caller — identified by the
// explicit RootScoped marker (Amendment 1 A1.3), never inferred from an empty
// callerTenant — without an active grant or break-glass session must not see a genuine
// root/msp-a descendant through GET /api/v1/tenants. The list shows the MSP only as a
// boundary row (Issue #4647); the single-resource GET counterpart instead returns a
// step-up-shaped 401 challenge — see
// TestAuthorizeRootScopedCaller_DeniedRealDescendantWithoutCrossing in
// handlers_tenant_crossing_test.go.
func TestHandleListTenants_RootScopedCallerDeniedRealDescendantWithoutCrossing(t *testing.T) {
	t.Parallel()
	server := setupCrossingTestServer(t)
	ctx := context.Background()
	err := ensureTestRootTenant(ctx, server.tenantManager)
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "msp-a", ParentID: "root"})
	require.NoError(t, err)

	caller := rootScopedPrincipal("root-operator-list-1")
	req := requestAsPrincipal(t, http.MethodGet, "/api/v1/tenants", "", caller, nil)
	rec := httptest.NewRecorder()
	server.handleListTenants(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	ids := tenantIDsFromListResponse(t, rec.Body.Bytes())
	assert.Contains(t, ids, "root", "root-scoped caller must see the root tenant itself")
	byID := rowsByID(listAsPrincipal(t, server, caller))
	require.Len(t, byID["msp-a"], 1)
	assert.Equal(t, true, byID["msp-a"][0]["boundary"],
		"without a crossing, an MSP is visible only as a boundary row (A6.4)")
	assert.Equal(t, false, byID["msp-a"][0]["accessible"])
}

// TestHandleListTenants_RootScopedCallerAllowedWithActiveGrant is the REQUIRED TEST's
// counterpart: the same root-scoped caller and the same descendant, but holding an
// active grant (ADR-025 Decision 2(a)), must see it in the list.
func TestHandleListTenants_RootScopedCallerAllowedWithActiveGrant(t *testing.T) {
	server := setupCrossingTestServer(t)
	ctx := context.Background()
	err := ensureTestRootTenant(ctx, server.tenantManager)
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "msp-a", ParentID: "root"})
	require.NoError(t, err)

	caller := rootScopedPrincipal("root-operator-list-2")
	now := time.Now().UTC()
	require.NoError(t, server.tenantCrossingStore.CreateTenantCrossing(ctx, &business.TenantCrossing{
		ID:        "grant-list-1",
		TenantID:  "msp-a",
		Kind:      business.TenantCrossingKindGrant,
		GrantedBy: "msp-a-admin",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}))

	req := requestAsPrincipal(t, http.MethodGet, "/api/v1/tenants", "", caller, nil)
	rec := httptest.NewRecorder()
	server.handleListTenants(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	ids := tenantIDsFromListResponse(t, rec.Body.Bytes())
	assert.Contains(t, ids, "root")
	assert.Contains(t, ids, "msp-a", "caller holds an active crossing for msp-a")
}

// TestHandleListTenants_ScopedCaller_SeesOwnDescendant is a regression test for the
// functional break the acceptance review found in isWithinTenantScope's dead prefix
// branch: real tenant hierarchy is carried by ParentID, not by tenant-ID string
// concatenation, so an MSP admin scoped to "msp-a" could not see its own child tenant
// "client-1" (ParentID: "msp-a") through GET /api/v1/tenants. isCallerAuthorizedForTenant
// fixes this via IsTenantAncestor, which walks the real ParentID chain.
func TestHandleListTenants_ScopedCaller_SeesOwnDescendant(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "desc-msp-a", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ID:       "desc-client-1",
		ParentID: "desc-msp-a",
	})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "desc-unrelated", ParentID: testRootTenantID})
	require.NoError(t, err)

	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:list"}, "desc-msp-a", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	ids := tenantIDsFromListResponse(t, rec.Body.Bytes())
	assert.Contains(t, ids, "desc-msp-a", "caller must see its own tenant")
	assert.Contains(t, ids, "desc-client-1",
		"caller must see its real child tenant via ParentID ancestry, not tenant-ID prefix matching")
	assert.NotContains(t, ids, "desc-unrelated", "caller must not see an unrelated tenant")
}

// TestHandleListTenants_MissingPermission verifies that a caller without tenant:list
// receives 403 Forbidden.
func TestHandleListTenants_MissingPermission(t *testing.T) {
	server := setupTestServer(t)
	callerKey := NewTestKey(t, server, []string{"steward:read"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// TestHandleListTenants_StorageFailure_Returns500 covers handleListTenants' storage-failure
// branch, the one path the scope-filtering and permission tests above never reach.
//
// The failure is produced by the genuine sqlite tenant store rather than a substitute
// store: the handler passes r.Context() straight through to ListTenants, and the provider
// issues the query with QueryContext, so a cancelled request context makes the driver fail
// for real. That is also a fault this endpoint sees in production — a client disconnecting
// or a request deadline elapsing mid-query.
//
// The handler is invoked directly because the failure has to originate inside
// ListTenants; routing a cancelled-context request would abort in the authentication
// middleware's own store lookups first and never reach the handler.
func TestHandleListTenants_StorageFailure_Returns500(t *testing.T) {
	capLog := &errorCapturingLogger{}
	server := setupTestServerWithLogger(t, capLog)

	// A tenant the caller is authorized to see, so an empty result cannot be mistaken
	// for a correct response: on the success path this ID is returned.
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{
		ParentID: testRootTenantID,
		ID:       "list-failure-visible",
	})
	require.NoError(t, err)

	listAsUnscopedAdmin := func(ctx context.Context) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
		reqCtx := context.WithValue(ctx, ctxkeys.TenantID, "")
		// ADR-025 Amendment 4: an unscoped principal is only unrestricted when
		// certificate-authenticated (CertSerial != ""). This test is about the
		// storage-failure branch, not the tenant-access boundary, so the caller
		// only needs to represent a legitimate unscoped admin.
		reqCtx = context.WithValue(reqCtx, principalContextKey, &Principal{
			ID: "list-failure-admin", TenantID: "", GlobalScope: true,
			CertSerial: "list-failure-admin-cert-serial",
		})
		req = req.WithContext(reqCtx)
		rec := httptest.NewRecorder()
		server.handleListTenants(rec, req)
		return rec
	}

	// Precondition: with a healthy store the same call succeeds and returns the tenant.
	// Without this the 500 below could come from a handler that never works at all.
	healthy := listAsUnscopedAdmin(context.Background())
	require.Equal(t, http.StatusOK, healthy.Code, "precondition: the healthy path must return 200")
	require.Contains(t, tenantIDsFromListResponse(t, healthy.Body.Bytes()), "list-failure-visible")

	failedCtx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := listAsUnscopedAdmin(failedCtx)

	require.Equal(t, http.StatusInternalServerError, rec.Code,
		"a store failure must be reported as 500, never as an empty success list")

	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "LIST_FAILED", errResp.Error.Code)
	assert.Equal(t, "failed to list tenants", errResp.Error.Message,
		"the client must receive a generic message, not backend driver text")
	assert.NotContains(t, errResp.Error.Message, "list-failure-visible",
		"a failed list must not disclose any tenant ID")

	// The detail the client is denied must still reach the operator, sanitized like
	// every other caller-influenced log value in this file.
	loggedErr, ok := capLog.kvValue("error").(string)
	require.True(t, ok, "the store failure must be logged as a sanitized string under 'error'")
	assert.Contains(t, loggedErr, "context canceled",
		"the operator must get the underlying store fault")
	assert.NotContains(t, loggedErr, "\n", "log values must not carry newlines")
	assert.NotContains(t, loggedErr, "\r", "log values must not carry carriage returns")
}

// --- handleUpdateTenant tests ---

// TestHandleUpdateTenant_Success verifies that PUT /api/v1/tenants/{id} updates the
// tenant's name and description and returns the updated record.
func TestHandleUpdateTenant_Success(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ParentID:    testRootTenantID,
		ID:          "update-me",
		Description: "original",
	})
	require.NoError(t, err)

	body, _ := json.Marshal(map[string]string{
		"name":        "update-me",
		"description": "updated",
	})
	req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/update-me", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "update-me", data["id"])
	assert.Equal(t, "updated", data["description"])
}

// TestHandleUpdateTenant_NotFound verifies that updating a non-existent tenant returns 404.
//
// The handler classifies the miss with errors.Is against business.ErrTenantDoesNotExist.
// No storage provider's message contains the literal "tenant not found" any more, so a
// regression to substring classification fails this test rather than silently returning
// 500 for a missing tenant while an out-of-scope tenant still returns 404 — a status
// split that would disclose the existence of tenants outside the caller's subtree.
func TestHandleUpdateTenant_NotFound(t *testing.T) {
	server := setupTestServer(t)

	body, _ := json.Marshal(map[string]string{"name": "whatever"})
	req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/does-not-exist", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)
}

// TestHandleUpdateTenant_InvalidBody verifies that a malformed request body returns 400.
func TestHandleUpdateTenant_InvalidBody(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "update-badbody", ParentID: testRootTenantID})
	require.NoError(t, err)

	req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/update-badbody", bytes.NewBufferString("not-json"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleUpdateTenant_MissingPermission verifies that a caller without tenant:update
// receives 403 Forbidden.
func TestHandleUpdateTenant_MissingPermission(t *testing.T) {
	server := setupTestServer(t)
	callerKey := NewTestKey(t, server, []string{"steward:read"})

	body, _ := json.Marshal(map[string]string{"name": "whatever"})
	req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/any-tenant", bytes.NewReader(body))
	req.Header.Set("X-API-Key", callerKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// putTenantAsScopedCaller invokes handleUpdateTenant for a caller scoped to callerTenant
// and returns the recorder.
//
// The handler is called directly rather than through the router because
// requirePermission's tenant-isolation middleware denies a non-global scoped principal
// before the handler runs. The handler's own isCallerAuthorizedForTenant guard is the last line
// of defence for a principal that legitimately clears that middleware — GlobalScope=true
// carrying a TenantID, the "strongly-authenticated but tenant-scoped" shape the Principal
// doc comment requires to stay confined. That shape is exercised end-to-end through the
// router in TestHandleUpdateTenant_ScopedStrongSession_CrossTenantReturns404; these
// direct-call tests pin the guard's decision table without a session per case.
func putTenantAsScopedCaller(t *testing.T, server *Server, callerTenant, targetID string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/"+targetID, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	// Inject mux path variables (not populated when calling the handler directly).
	req = mux.SetURLVars(req, map[string]string{"id": targetID})
	ctx := context.WithValue(req.Context(), ctxkeys.TenantID, callerTenant)
	// Direct handler calls bypass authenticationMiddleware, which normally sets both
	// context values together — authorizeTenantAccess reads TenantID/RootScoped off the
	// Principal, so it must be present here too, not just ctxkeys.TenantID.
	ctx = context.WithValue(ctx, principalContextKey, &Principal{TenantID: callerTenant})
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	server.handleUpdateTenant(rec, req)
	return rec
}

// TestHandleUpdateTenant_CrossTenant_Returns404 verifies that a caller scoped to one
// tenant receives 404 (not 403) when attempting to PUT a tenant outside its subtree,
// byte-identical to the response for an ID that does not exist at all — so the reply
// cannot be used to enumerate tenants in other scopes. It also verifies the target
// tenant is left untouched.
func TestHandleUpdateTenant_CrossTenant_Returns404(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	// Target exists but belongs to a different scope ("cross-target").
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ParentID:    testRootTenantID,
		ID:          "cross-target",
		Description: "original",
	})
	require.NoError(t, err)

	body, _ := json.Marshal(map[string]string{
		"name":        "cross-target",
		"description": "hijacked",
	})

	// Caller scoped to "cross-owner" — a different subtree from the target.
	rec := putTenantAsScopedCaller(t, server, "cross-owner", "cross-target", body)
	// Same caller, an ID that does not exist at all.
	recNonexistent := putTenantAsScopedCaller(t, server, "cross-owner", "does-not-exist", body)

	require.Equal(t, http.StatusNotFound, rec.Code,
		"cross-tenant update must return 404, not 403, to prevent existence disclosure")
	assert.Equal(t, recNonexistent.Code, rec.Code, "status must match nonexistent-ID response")

	var errResp, errRespNonexistent ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	require.NoError(t, json.NewDecoder(recNonexistent.Body).Decode(&errRespNonexistent))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)
	assert.Equal(t, errRespNonexistent.Error.Code, errResp.Error.Code,
		"error code must match nonexistent-ID response")
	assert.Equal(t, errRespNonexistent.Error.Message, errResp.Error.Message,
		"error message must match nonexistent-ID response")

	// The refused write must not have been applied.
	unchanged, err := server.tenantManager.GetTenant(ctx, "cross-target")
	require.NoError(t, err)
	assert.Equal(t, "original", unchanged.Description,
		"a refused cross-tenant update must not mutate the target tenant")
}

// TestHandleUpdateTenant_SiblingPrefix_Returns404 verifies that "client-1" cannot update
// "client-10" — a bare HasPrefix check without the "/" separator would allow this
// incorrectly, exactly as TestHandleGetTenant_SiblingPrefix_Returns404 pins for reads.
func TestHandleUpdateTenant_SiblingPrefix_Returns404(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ParentID:    testRootTenantID,
		ID:          "client-10",
		Description: "original",
	})
	require.NoError(t, err)

	body, _ := json.Marshal(map[string]string{
		"name":        "client-10",
		"description": "hijacked",
	})
	rec := putTenantAsScopedCaller(t, server, "client-1", "client-10", body)

	require.Equal(t, http.StatusNotFound, rec.Code,
		"sibling-prefix tenant must return 404 (client-1 must not match client-10)")
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)

	unchanged, err := server.tenantManager.GetTenant(ctx, "client-10")
	require.NoError(t, err)
	assert.Equal(t, "original", unchanged.Description,
		"a refused sibling-prefix update must not mutate the target tenant")
}

// TestHandleUpdateTenant_OwnTenant_Allowed is the positive half of the scope guard:
// a scoped caller may update its own tenant. Without this, a guard that refused every
// scoped caller would still pass the 404 tests above.
//
// Only the self case (resourceTenant == callerTenant, which IsTenantAncestor reports
// true for since a tenant's own path always includes itself) is exercised here.
// Genuine descendant access via IsTenantAncestor is covered separately by
// TestHandleListTenants_ScopedCaller_SeesOwnDescendant.
func TestHandleUpdateTenant_OwnTenant_Allowed(t *testing.T) {
	server := setupTestServer(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ParentID:    testRootTenantID,
		ID:          "msp-a",
		Description: "original",
	})
	require.NoError(t, err)

	body, _ := json.Marshal(map[string]string{
		"name":        "renamed",
		"description": "updated",
	})
	rec := putTenantAsScopedCaller(t, server, "msp-a", "msp-a", body)

	require.Equal(t, http.StatusOK, rec.Code,
		"caller scoped to msp-a must be allowed to update its own tenant")

	updated, err := server.tenantManager.GetTenant(ctx, "msp-a")
	require.NoError(t, err)
	assert.Equal(t, "updated", updated.Description, "the in-scope update must be applied")
}

// TestHandleUpdateTenant_ScopedStrongSession_CrossTenantReturns404 exercises the scope
// guard end-to-end through the router with a real credential.
//
// The principal is a cfg-CLI Bearer session issued for tenant "client-1" and elevated to
// AssuranceStrong (ADR-021 Amendment 2). That principal clears every earlier layer —
// tenant:update is granted, AssuranceStrong satisfies permissionAssurance, and
// GlobalScope=true means requirePermission's tenant-isolation check does not fire — so
// handleUpdateTenant's own isCallerAuthorizedForTenant guard is the only thing standing
// between it and another MSP client's tenant record.
func TestHandleUpdateTenant_ScopedStrongSession_CrossTenantReturns404(t *testing.T) {
	server, sessionMgr, _ := setupTestServerWithSession(t)
	ctx := context.Background()

	// A tenant that exists but sits outside the caller's subtree.
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ParentID:    testRootTenantID,
		ID:          "client-2",
		Description: "original",
	})
	require.NoError(t, err)

	sess, _, err := sessionMgr.Issue(ctx, "msp-operator", "cfg-cli", "client-1")
	require.NoError(t, err)
	// httptest requests carry RemoteAddr 192.0.2.1:1234; binding the elevation to that
	// IP keeps the session at AssuranceStrong through the device-continuity check.
	elevated, token, err := sessionMgr.Elevate(ctx, sess.ID, []byte("test-credential-id"), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, session.AssuranceStrong, elevated.Assurance,
		"precondition: the caller must clear the AssuranceStrong gate on tenant:update")

	body, _ := json.Marshal(map[string]string{
		"name":        "client-2",
		"description": "hijacked",
	})
	req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/client-2", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code,
		"a tenant-scoped strong-assurance caller must get 404 for a tenant outside its subtree")
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "TENANT_NOT_FOUND", errResp.Error.Code)

	unchanged, err := server.tenantManager.GetTenant(ctx, "client-2")
	require.NoError(t, err)
	assert.Equal(t, "original", unchanged.Description,
		"the cross-tenant update must not have been applied")
}

// TestHandleUpdateTenant_ValidationFailure_Returns400WithDetail verifies the one class
// of UpdateTenant failure whose text is returned to the caller: a rejection of the data
// they submitted. The message must be specific enough to correct the request.
func TestHandleUpdateTenant_ValidationFailure_Returns400WithDetail(t *testing.T) {
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "validate-me", ParentID: testRootTenantID})
	require.NoError(t, err)

	// A name containing a space fails Manager.validateTenantRequest's name regex.
	body, _ := json.Marshal(map[string]string{"name": "not a valid name"})
	req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/validate-me", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code, "a rejected payload is a client error")
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "VALIDATION_FAILED", errResp.Error.Code)
	assert.Contains(t, errResp.Error.Message, "validation failed",
		"the caller must be told which rule rejected their input")
}

// TestIsTenantInputRejection_OnlyEchoesCallerSuppliedRejections pins the allowlist that
// decides whether an UpdateTenant error's text reaches the HTTP client.
//
// The backend-fault strings below are the literal shapes produced by
// features/tenant/manager.go and pkg/storage/providers/database/tenant_store.go. Each
// carries controller internals — driver text naming the cfgms_tenants schema, the
// database host:port, Go type names. A tenant-scoped API key holding tenant:update is a
// downstream MSP-client principal, so returning any of them would leak controller
// internals across a tenant boundary. They must classify as server faults (generic 500).
func TestIsTenantInputRejection_OnlyEchoesCallerSuppliedRejections(t *testing.T) {
	callerRejections := []string{
		"validation failed: tenant name must contain only alphanumeric characters, hyphens, and underscores",
		"validation failed: tenant description must be 255 characters or less",
		"invalid config source metadata: config_source_url is required",
		"config source validation failed: mount point /etc/cfgms is not writable",
	}
	for _, msg := range callerRejections {
		assert.True(t, isTenantInputRejection(errors.New(msg)),
			"caller-actionable rejection must be returned verbatim: %q", msg)
	}

	backendFaults := []string{
		`failed to update tenant: pq: duplicate key value violates unique constraint "cfgms_tenants_pkey"`,
		"failed to update tenant: dial tcp 10.0.0.5:5432: connect: connection refused",
		"failed to marshal metadata: json: unsupported type: chan int",
		"tenant not found",
		"unexpected EOF",
	}
	for _, msg := range backendFaults {
		assert.False(t, isTenantInputRejection(errors.New(msg)),
			"backend fault text must never reach the client: %q", msg)
	}

	assert.False(t, isTenantInputRejection(nil), "a nil error is not a rejection")
}

// echoingUpdateTenantStore is a real tenant.Store (not a mock): every method except
// UpdateTenant runs against the wrapped durable store, so GetTenant, the scope check and
// tenant creation all exercise the genuine sqlite provider. UpdateTenant reproduces the
// one behaviour that matters here — a storage driver rejecting a write with a message that
// quotes the value the caller submitted. Postgres does this routinely (unique-constraint
// and value-length violations both echo the offending column value), which is how untrusted
// request-body bytes reach the controller's log line.
type echoingUpdateTenantStore struct {
	tenant.Store
}

func (s *echoingUpdateTenantStore) UpdateTenant(_ context.Context, td *business.TenantData) error {
	return fmt.Errorf("pq: value too long for type character varying (64), Key (description) is %q", td.Description)
}

// TestHandleUpdateTenant_BackendError_LogValueSanitized pins the go/log-injection fix at
// handlers_tenants.go: the "error" value logged when UpdateTenant fails must be passed
// through logging.SanitizeLogValue, exactly like the adjacent "tenant_id" field.
//
// The taint path is real: Manager.UpdateTenant wraps the store error as
// "failed to update tenant: %w", the store's text can quote the caller's Name/Description,
// and that class is deliberately excluded from isTenantInputRejection so it falls through
// to the Error log. Without sanitization a request body carrying CR/LF forges whole log
// lines in the controller log.
func TestHandleUpdateTenant_BackendError_LogValueSanitized(t *testing.T) {
	t.Parallel()
	// The payload passes the request-validation middleware's safe_text charset — whose
	// regexp allows \s, and therefore CR and LF — so this is reachable over the wire by
	// any caller holding tenant:update, not a hypothetical.
	const forgedDescription = "evil\r\nERROR Tenant suspended by admin: forged log line"

	t.Run("control characters stripped from logged error", func(t *testing.T) {
		capLog := &errorCapturingLogger{}
		server := setupTestServerWithLogger(t, capLog)
		server.tenantManager = tenant.NewManager(
			&echoingUpdateTenantStore{Store: tenant.NewStorageAdapter(pkgtesting.SetupTestStorage(t).GetTenantStore())},
			server.rbacManager,
		)

		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "log-injection-target", ParentID: testRootTenantID})
		require.NoError(t, err)

		// The name must clear Manager.validateTenantRequest so the failure lands on the
		// store write; the injected control characters ride in on the description instead.
		body, err := json.Marshal(map[string]string{
			"name":        "log-injection-target",
			"description": forgedDescription,
		})
		require.NoError(t, err)
		req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/log-injection-target", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusInternalServerError, rec.Code,
			"a store write failure is a backend fault, not a caller-actionable rejection")

		logged := capLog.kvValue("error")
		require.NotNil(t, logged, "the backend fault must be logged under the 'error' key")
		loggedStr, ok := logged.(string)
		require.True(t, ok, "the sanitized error must be logged as a string, not a raw error value")
		assert.NotContains(t, loggedStr, "\n", "CR/LF from the request body must not reach the log")
		assert.NotContains(t, loggedStr, "\r", "CR/LF from the request body must not reach the log")
		assert.Contains(t, loggedStr, "value too long for type",
			"sanitization must preserve the diagnostic text operators need")
		assert.NotContains(t, loggedStr, "ERROR Tenant suspended by admin: forged log line\n",
			"the forged entry must not survive as a standalone log line")
	})

	t.Run("clean backend error text preserved", func(t *testing.T) {
		capLog := &errorCapturingLogger{}
		server := setupTestServerWithLogger(t, capLog)
		server.tenantManager = tenant.NewManager(
			&echoingUpdateTenantStore{Store: tenant.NewStorageAdapter(pkgtesting.SetupTestStorage(t).GetTenantStore())},
			server.rbacManager,
		)

		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "log-clean-target", ParentID: testRootTenantID})
		require.NoError(t, err)

		body, err := json.Marshal(map[string]string{
			"name":        "log-clean-target",
			"description": "ordinary description",
		})
		require.NoError(t, err)
		req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/log-clean-target", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusInternalServerError, rec.Code)

		loggedStr, ok := capLog.kvValue("error").(string)
		require.True(t, ok, "the sanitized error must be logged as a string")
		assert.Contains(t, loggedStr, "failed to update tenant",
			"a control-character-free backend error must survive sanitization unchanged")
	})
}

// TestHandleUpdateTenant_ParentIDIgnored is a REQUIRED test (Issue #3125 AC: "Attempting
// to change parent_id via update is rejected or silently ignored, covered by a test").
// Manager.UpdateTenant explicitly skips ParentID updates ("ParentID cannot be changed
// after creation to maintain hierarchy integrity"), so the handler inherits this contract.
func TestHandleUpdateTenant_ParentIDIgnored(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{
		ID:       "parent-stable",
		ParentID: "parent-a",
	})
	require.NoError(t, err)

	// Submit an update that attempts to change the parent_id.
	body, _ := json.Marshal(map[string]string{
		"name":      "parent-stable",
		"parent_id": "parent-b",
	})
	req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/parent-stable", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	// Verify the parent_id is unchanged.
	updated, err := server.tenantManager.GetTenant(ctx, "parent-stable")
	require.NoError(t, err)
	assert.Equal(t, "parent-a", updated.ParentID,
		"ParentID must remain unchanged after update; the manager silently ignores parent_id in update requests")
}

// TestHandleUpdateTenant_ForeignCredentialRef_Returns400 covers the write-content
// half of tenant isolation on PUT /api/v1/tenants/{id}.
//
// isCallerAuthorizedForTenant constrains *which* tenant row a scoped principal may
// mutate; it says nothing about the metadata written into it. config_source_credential
// is a secret-store key in "<tenant_id>/<secret_key>" form, and the mount-point
// validator and the configrouting git store fetch it and present the value as HTTP
// Basic auth to the host in config_source_url — a host the same request body chooses,
// and one the SSRF guard permits whenever it is a public HTTPS name. So an in-scope
// PUT naming another tenant's credential is a cross-tenant credential read, and the
// request must be rejected outright rather than persisted.
func TestHandleUpdateTenant_ForeignCredentialRef_Returns400(t *testing.T) {
	server := setupTestServer(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "victim-msp", ParentID: testRootTenantID})
	require.NoError(t, err)
	_, err = server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "client-msp", ParentID: testRootTenantID})
	require.NoError(t, err)

	body, _ := json.Marshal(map[string]interface{}{
		"name": "client-msp",
		"metadata": map[string]string{
			"config_source_type":       "git",
			"config_source_url":        "https://attacker.example/r.git",
			"config_source_credential": "victim-msp/git-token",
		},
	})
	rec := putTenantAsScopedCaller(t, server, "client-msp", "client-msp", body)

	require.Equal(t, http.StatusBadRequest, rec.Code,
		"a tenant-scoped caller must not be able to store another tenant's credential reference")
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "VALIDATION_FAILED", errResp.Error.Code)

	stored, err := server.tenantManager.GetTenant(ctx, "client-msp")
	require.NoError(t, err)
	assert.Empty(t, stored.Metadata["config_source_credential"],
		"the rejected credential reference must not be persisted")
	assert.Empty(t, stored.Metadata["config_source_url"],
		"no part of the rejected config source may be persisted")
}

// TestHandleUpdateTenant_OwnCredentialRef_Returns200 is the companion to the test
// above: the legitimate case — a tenant naming a secret in its own namespace — must
// still be accepted, so the isolation check cannot be satisfied by rejecting all
// credential references.
func TestHandleUpdateTenant_OwnCredentialRef_Returns200(t *testing.T) {
	server := setupTestServer(t)
	ctx := context.Background()

	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "self-msp", ParentID: testRootTenantID})
	require.NoError(t, err)

	body, _ := json.Marshal(map[string]interface{}{
		"name": "self-msp",
		"metadata": map[string]string{
			"config_source_type":       "git",
			"config_source_url":        "https://git.example.com/configs.git",
			"config_source_credential": "self-msp/git-token",
		},
	})
	rec := putTenantAsScopedCaller(t, server, "self-msp", "self-msp", body)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	stored, err := server.tenantManager.GetTenant(ctx, "self-msp")
	require.NoError(t, err)
	assert.Equal(t, "self-msp/git-token", stored.Metadata["config_source_credential"])
}

// TestTenantResponses_OmitBillingLabel asserts the opaque billing label never
// appears on the list or get tenant responses (ADR-025 Amendment 6 A6.2).
func TestTenantResponses_OmitBillingLabel(t *testing.T) {
	server := setupTestServer(t)
	ctx := context.Background()

	created, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "label-tenant", ParentID: testRootTenantID})
	require.NoError(t, err)
	require.NotEmpty(t, created.BillingLabel, "pre-condition: tenant has a stored label")

	for _, path := range []string{"/api/v1/tenants", "/api/v1/tenants/label-tenant"} {
		req := makeAdminRequest(t, http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		server.router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, path)
		body := w.Body.String()
		assert.NotContains(t, body, "billing_label", path)
		assert.NotContains(t, body, created.BillingLabel, path)
	}
}

// --- device_count (subtree steward count, Issue #4590) ---

// deviceCountsFromListResponse maps tenant ID to the device_count of each list item.
func deviceCountsFromListResponse(t *testing.T, body []byte) map[string]float64 {
	t.Helper()
	var resp APIResponse
	require.NoError(t, json.Unmarshal(body, &resp))
	items, ok := resp.Data.([]interface{})
	require.True(t, ok)
	counts := make(map[string]float64, len(items))
	for _, it := range items {
		m := it.(map[string]interface{})
		dc, present := m["device_count"]
		require.True(t, present, "every item must carry device_count")
		counts[m["id"].(string)] = dc.(float64)
	}
	return counts
}

func seedDeviceCountTenants(t *testing.T, server *Server) business.StewardStore {
	t.Helper()
	ctx := context.Background()
	for _, tr := range []*tenant.TenantRequest{
		{ID: "dc-msp-a", ParentID: testRootTenantID},
		{ID: "dc-client-1", ParentID: "dc-msp-a"},
		{ID: "dc-msp-b", ParentID: testRootTenantID},
	} {
		_, err := server.tenantManager.CreateTenant(ctx, tr)
		require.NoError(t, err)
	}
	st, _ := newTestStewardDurableStore(t)
	server.SetStewardStore(st)
	return st
}

func TestHandleListTenants_DeviceCount_CountingRule(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	st := seedDeviceCountTenants(t, server)

	seedSteward(t, st, &business.StewardRecord{ID: "dc-reg", TenantID: "dc-client-1", Status: business.StewardStatusRegistered})
	seedSteward(t, st, &business.StewardRecord{ID: "dc-act", TenantID: "dc-client-1", Status: business.StewardStatusActive})
	seedSteward(t, st, &business.StewardRecord{ID: "dc-lost", TenantID: "dc-client-1", Status: business.StewardStatusLost})
	seedSteward(t, st, &business.StewardRecord{ID: "dc-hidden", TenantID: "dc-client-1", Status: business.StewardStatusActive, Hidden: true})
	for _, s := range []business.StewardStatus{
		business.StewardStatusDeregistered, business.StewardStatusRevoked,
		business.StewardStatusArchived, business.StewardStatusDormant,
	} {
		seedSteward(t, st, &business.StewardRecord{ID: "dc-term-" + string(s), TenantID: "dc-client-1", Status: s})
	}

	req := makeAdminRequest(t, http.MethodGet, "/api/v1/tenants", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	counts := deviceCountsFromListResponse(t, rec.Body.Bytes())
	assert.Equal(t, float64(4), counts["dc-client-1"], "registered+active+lost+hidden counted, terminal excluded")
	assert.Equal(t, float64(4), counts["dc-msp-a"], "parent rolls up descendants")
	assert.Equal(t, float64(0), counts["dc-msp-b"])
}

func TestHandleListTenants_DeviceCount_ParentIsOwnPlusDescendants_SiblingExcluded(t *testing.T) {
	server := setupTestServer(t)
	st := seedDeviceCountTenants(t, server)

	seedSteward(t, st, &business.StewardRecord{ID: "dc-own", TenantID: "dc-msp-a", Status: business.StewardStatusActive})
	seedSteward(t, st, &business.StewardRecord{ID: "dc-child1", TenantID: "dc-client-1", Status: business.StewardStatusActive})
	seedSteward(t, st, &business.StewardRecord{ID: "dc-child2", TenantID: "dc-client-1", Status: business.StewardStatusLost})
	seedSteward(t, st, &business.StewardRecord{ID: "dc-sib1", TenantID: "dc-msp-b", Status: business.StewardStatusActive})
	seedSteward(t, st, &business.StewardRecord{ID: "dc-sib2", TenantID: "dc-msp-b", Status: business.StewardStatusActive})

	callerKey := NewEphemeralTestKey(t, server, []string{"tenant:list"}, "dc-msp-a", 5*time.Minute)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("X-API-Key", callerKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	counts := deviceCountsFromListResponse(t, rec.Body.Bytes())
	assert.Equal(t, float64(3), counts["dc-msp-a"], "own (1) + descendants (2); sibling MSP's stewards never included")
	assert.Equal(t, float64(2), counts["dc-client-1"])
	assert.NotContains(t, counts, "dc-msp-b")
}

func TestHandleListTenants_DeviceCount_NoStewardStore_Zero(t *testing.T) {
	server := setupTestServer(t)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "dc-nostore", ParentID: testRootTenantID})
	require.NoError(t, err)

	req := makeAdminRequest(t, http.MethodGet, "/api/v1/tenants", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, float64(0), deviceCountsFromListResponse(t, rec.Body.Bytes())["dc-nostore"])
}

// failingListStewardStore wraps a real flat-file steward store, overriding only
// ListStewards to force a deterministic failure (same shape as controlCharAuditStore).
type failingListStewardStore struct {
	business.StewardStore
}

func (failingListStewardStore) ListStewards(context.Context) ([]*business.StewardRecord, error) {
	return nil, errors.New("backend dial tcp 10.0.0.5:5432: connection refused")
}

func TestHandleListTenants_DeviceCount_StewardStoreFailure_Returns500NoLeak(t *testing.T) {
	server := setupTestServer(t)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "dc-fail", ParentID: testRootTenantID})
	require.NoError(t, err)
	st, _ := newTestStewardDurableStore(t)
	server.SetStewardStore(failingListStewardStore{st})

	req := makeAdminRequest(t, http.MethodGet, "/api/v1/tenants", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "10.0.0.5", "backend error text must not reach the client")
}

// TestHandleCreateTenant_StorageFailureDoesNotLeak is a REQUIRED test (Issue #5019).
// tenant.Manager.CreateTenant wraps raw storage errors ("failed to look up parent
// tenant: %w"); the handler is the disclosure boundary and must return a generic 500
// while genuine input rejections keep their 400 message.
func TestHandleCreateTenant_StorageFailureDoesNotLeak(t *testing.T) {
	post := func(t *testing.T, server *Server, payload map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(payload)
		req := makeAdminRequest(t, http.MethodPost, "/api/v1/tenants", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.router.ServeHTTP(w, req)
		return w
	}

	t.Run("closed store returns generic 500", func(t *testing.T) {
		server := setupTestServer(t)

		// A real storage manager that has been closed: every store call fails with
		// the provider's own error text.
		closed := pkgtesting.SetupTestStorage(t)
		closedStore := closed.GetTenantStore()
		require.NoError(t, closed.Close())
		_, lookupErr := closedStore.GetTenant(context.Background(), testRootTenantID)
		require.Error(t, lookupErr, "closed store must fail so the test exercises the storage path")
		server.tenantManager = tenant.NewManager(tenant.NewStorageAdapter(closedStore), nil)

		w := post(t, server, map[string]string{"id": "leak-probe", "parent_id": testRootTenantID})

		require.Equal(t, http.StatusInternalServerError, w.Code, "body: %s", w.Body.String())
		var resp ErrorResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.NotContains(t, w.Body.String(), "failed to")
		assert.NotContains(t, w.Body.String(), lookupErr.Error())
	})

	t.Run("input rejection keeps its message", func(t *testing.T) {
		server := setupTestServer(t)

		w := post(t, server, map[string]string{"id": "Team_Root"})

		require.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "invalid explicit tenant ID")
	})

	t.Run("suspended parent keeps its message", func(t *testing.T) {
		server := setupTestServer(t)
		ctx := context.Background()
		_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "susp-parent", ParentID: testRootTenantID})
		require.NoError(t, err)
		_, err = server.tenantManager.SuspendTenant(ctx, "susp-parent")
		require.NoError(t, err)

		w := post(t, server, map[string]string{"id": "susp-child", "parent_id": "susp-parent"})

		require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		assert.Contains(t, w.Body.String(), "cannot create tenant under a suspended parent")
	})
}
