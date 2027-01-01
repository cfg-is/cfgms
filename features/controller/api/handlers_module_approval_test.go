// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/modules/approval"
	"github.com/cfgis/cfgms/features/controller/modules/cache"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil"
)

// ---- Test helpers -----------------------------------------------------------

func makeTestModuleCache(t *testing.T) *cache.ModuleCache {
	t.Helper()
	c, err := cache.New(t.TempDir() + "/module-cache")
	require.NoError(t, err)
	return c
}

func makeTestApprovalWorkflow(t *testing.T, c *cache.ModuleCache) *approval.ApprovalWorkflow {
	t.Helper()
	return approval.New(c)
}

// makePendingBundle stores a bundle in pending state in the cache and returns its address.
func makePendingBundle(t *testing.T, c *cache.ModuleCache, publisher, name, version string) bundle.ContentAddress {
	t.Helper()
	b := testutil.NewSignedBundle(t, testutil.BundleOptions{
		Publisher: publisher, Name: name, Version: version, Platforms: []string{"linux-amd64"},
	}).Bundle

	require.NoError(t, c.Put(b))
	return b.ContentAddress()
}

// setupModuleApprovalServer creates a test server wired with module approval dependencies.
func setupModuleApprovalServer(t *testing.T) (*Server, *cache.ModuleCache, *approval.ApprovalWorkflow) {
	t.Helper()
	server := setupTestServer(t)

	mc := makeTestModuleCache(t)
	wf := makeTestApprovalWorkflow(t, mc)

	server.SetModuleResolution(mc, nil, nil, nil)
	server.SetModuleBundleReviewer(wf)

	return server, mc, wf
}

// strongPrincipal builds a Strong-assurance principal for testing AssuranceStrong gates.
func moduleTestStrongPrincipal() *Principal {
	return &Principal{
		ID:            "cert-admin",
		Name:          "mtls-cert:cert-admin",
		Assurance:     session.AssuranceStrong,
		CertSerial:    "test-serial",
		ImplicitAdmin: true,
	}
}

// ---- Tests ------------------------------------------------------------------

// TestHandleListModuleApprovals_ReturnsPending verifies that only pending bundles are returned.
func TestHandleListModuleApprovals_ReturnsPending(t *testing.T) {
	t.Parallel()
	server, mc, _ := setupModuleApprovalServer(t)

	// Store one pending and one approved bundle.
	pendingAddr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
	approvedAddr := makePendingBundle(t, mc, "cfgms", "firewall", "1.0.0")
	require.NoError(t, mc.SetApprovalStatus(approvedAddr, cache.ApprovalStatusApproved))

	listKey := NewTestKey(t, server, []string{"module:list-approvals"})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/modules/approvals", nil)
	req.Header.Set("X-API-Key", listKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	pending, ok := data["pending"].([]interface{})
	require.True(t, ok)

	// Only the pending bundle should be in the list.
	require.Len(t, pending, 1)
	entry, ok := pending[0].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, pendingAddr.Publisher, entry["publisher"])
	assert.Equal(t, pendingAddr.Name, entry["name"])
	assert.Equal(t, pendingAddr.Version, entry["version"])
	assert.NotEmpty(t, entry["address"], "address field must be present for client to reference the bundle")
}

// TestHandleListModuleApprovals_EmptyCache returns an empty pending list.
func TestHandleListModuleApprovals_EmptyCache(t *testing.T) {
	t.Parallel()
	server, _, _ := setupModuleApprovalServer(t)

	listKey := NewTestKey(t, server, []string{"module:list-approvals"})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/modules/approvals", nil)
	req.Header.Set("X-API-Key", listKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	data := resp.Data.(map[string]interface{})
	pending := data["pending"].([]interface{})
	assert.Empty(t, pending)
}

// TestHandleListModuleApprovals_ReachableByNonMTLSAdmin verifies the list endpoint
// is reachable by a non-mTLS admin principal (assurance check not applicable to reads).
func TestHandleListModuleApprovals_ReachableByNonMTLSAdmin(t *testing.T) {
	server, _, _ := setupModuleApprovalServer(t)

	// A Machine-assurance principal with module:list-approvals can reach the list endpoint
	// (reads are not in permissionAssurance, so no AssuranceStrong gate fires).
	listKey := NewTestKey(t, server, []string{"module:list-approvals"})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/modules/approvals", nil)
	req.Header.Set("X-API-Key", listKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	// Must not be rejected by the assurance gate.
	assert.NotEqual(t, http.StatusForbidden, rec.Code,
		"non-mTLS API key must not be rejected by the assurance gate on the list endpoint")
	assert.NotEqual(t, http.StatusUnauthorized, rec.Code,
		"valid API key must pass authentication on list endpoint")
	assert.Equal(t, http.StatusOK, rec.Code)
}

// makeApproveRequest builds a request for POST .../approve with the address as a mux var
// and injects a fresh single-use presence token (Issue #2784: module:approve requires
// RequireUserPresence enforcement). Also carries the ctxkeys.TenantScope
// authenticationMiddleware sets alongside the principal for a verified mTLS admin cert
// (scopeForVerifiedAdminCert, Issue #4336) — otherwise handleApproveModuleBundle's scope
// guard sees an unset scope and refuses even this helper's unscoped principals.
func makeApproveRequest(t *testing.T, s *Server, addressParam string, principal *Principal) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/approvals/"+addressParam+"/approve", nil)
	req = mux.SetURLVars(req, map[string]string{"address": addressParam})
	ctx := context.WithValue(req.Context(), principalContextKey, principal)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(principal.TenantID))
	req = req.WithContext(ctx)
	// Inject a presence token so requirePermission's RequireUserPresence check passes.
	token := mintPresenceTokenFor(t, s, principal.ID, req, "module:approve")
	req.Header.Set(presenceTokenHeader, token)
	return req
}

// makeRejectRequest builds a request for POST .../reject with the address as a mux var
// and injects a fresh single-use presence token (Issue #2784: module:reject requires
// RequireUserPresence enforcement). Also carries the matching ctxkeys.TenantScope
// (Issue #4336) — see makeApproveRequest.
func makeRejectRequest(t *testing.T, s *Server, addressParam string, principal *Principal) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/approvals/"+addressParam+"/reject", nil)
	req = mux.SetURLVars(req, map[string]string{"address": addressParam})
	ctx := context.WithValue(req.Context(), principalContextKey, principal)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(principal.TenantID))
	req = req.WithContext(ctx)
	// Inject a presence token so requirePermission's RequireUserPresence check passes.
	token := mintPresenceTokenFor(t, s, principal.ID, req, "module:reject")
	req.Header.Set(presenceTokenHeader, token)
	return req
}

// TestHandleApproveModuleBundle_Success verifies that approving a pending bundle
// transitions it to approved.
func TestHandleApproveModuleBundle_Success(t *testing.T) {
	t.Parallel()
	server, mc, _ := setupModuleApprovalServer(t)

	addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
	addressParam := formatModuleAddress(addr)

	req := makeApproveRequest(t, server, addressParam, moduleTestStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	status, err := mc.GetApprovalStatus(addr)
	require.NoError(t, err)
	assert.Equal(t, cache.ApprovalStatusApproved, status)
}

// TestHandleApproveModuleBundle_TenantScopedPrincipal_Refused is the REQUIRED
// regression test for Issue #4336: module bundles carry no TenantID (they are a
// single global catalog shared by the whole fleet), so a tenant-scoped caller
// holding module:approve must be refused outright rather than being able to
// approve a bundle that becomes runnable for every other tenant's fleet too. This
// test fails (200 OK, bundle approved) against the pre-#4336 code, which had no
// scope check at all beyond the module:approve permission grant.
func TestHandleApproveModuleBundle_TenantScopedPrincipal_Refused(t *testing.T) {
	t.Parallel()
	server, mc, _ := setupModuleApprovalServer(t)

	addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
	addressParam := formatModuleAddress(addr)

	tenantPrincipal := &Principal{
		ID:            "tenant-a-admin",
		Name:          "mtls-cert:tenant-a-admin",
		Assurance:     session.AssuranceStrong,
		TenantID:      "tenant-a",
		ImplicitAdmin: true,
	}
	req := makeApproveRequest(t, server, addressParam, tenantPrincipal)
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle))
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())

	status, err := mc.GetApprovalStatus(addr)
	require.NoError(t, err)
	assert.Equal(t, cache.ApprovalStatusPending, status,
		"a refused tenant-scoped caller must not have approved the bundle for the whole fleet")
}

// TestHandleRejectModuleBundle_TenantScopedPrincipal_Refused mirrors
// TestHandleApproveModuleBundle_TenantScopedPrincipal_Refused for the reject path.
func TestHandleRejectModuleBundle_TenantScopedPrincipal_Refused(t *testing.T) {
	t.Parallel()
	server, mc, _ := setupModuleApprovalServer(t)

	addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
	addressParam := formatModuleAddress(addr)

	tenantPrincipal := &Principal{
		ID:            "tenant-a-admin",
		Name:          "mtls-cert:tenant-a-admin",
		Assurance:     session.AssuranceStrong,
		TenantID:      "tenant-a",
		ImplicitAdmin: true,
	}
	req := makeRejectRequest(t, server, addressParam, tenantPrincipal)
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "reject")(http.HandlerFunc(server.handleRejectModuleBundle))
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())

	status, err := mc.GetApprovalStatus(addr)
	require.NoError(t, err)
	assert.Equal(t, cache.ApprovalStatusPending, status,
		"a refused tenant-scoped caller must not have rejected the bundle")
}

// TestHandleRejectModuleBundle_Success verifies that rejecting a pending bundle
// transitions it to rejected.
func TestHandleRejectModuleBundle_Success(t *testing.T) {
	t.Parallel()
	server, mc, _ := setupModuleApprovalServer(t)

	addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
	addressParam := formatModuleAddress(addr)

	req := makeRejectRequest(t, server, addressParam, moduleTestStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "reject")(http.HandlerFunc(server.handleRejectModuleBundle))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	status, err := mc.GetApprovalStatus(addr)
	require.NoError(t, err)
	assert.Equal(t, cache.ApprovalStatusRejected, status)
}

// TestHandleRejectModuleBundle_NonPending verifies that rejecting a non-pending
// bundle returns an error, not a silent no-op.
func TestHandleRejectModuleBundle_NonPending(t *testing.T) {
	t.Parallel()
	server, mc, _ := setupModuleApprovalServer(t)

	// Store a bundle and approve it first.
	addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
	require.NoError(t, mc.SetApprovalStatus(addr, cache.ApprovalStatusApproved))

	addressParam := formatModuleAddress(addr)
	req := makeRejectRequest(t, server, addressParam, moduleTestStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "reject")(http.HandlerFunc(server.handleRejectModuleBundle))
	handler.ServeHTTP(rec, req)

	// Must return 409 Conflict, not 200 or 204.
	assert.Equal(t, http.StatusConflict, rec.Code)

	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	require.NotNil(t, errResp.Error)
	assert.Equal(t, "NOT_PENDING", errResp.Error.Code)
}

// TestHandleApproveModuleBundle_NotFound verifies that approving a missing bundle
// returns 404.
func TestHandleApproveModuleBundle_NotFound(t *testing.T) {
	server, _, _ := setupModuleApprovalServer(t)

	missing := bundle.ContentAddress{
		Publisher:   "cfgms",
		Name:        "missing",
		Version:     "1.0.0",
		ContentHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	addressParam := formatModuleAddress(missing)
	req := makeApproveRequest(t, server, addressParam, moduleTestStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle))
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestHandleApproveModuleBundle_APIKeyRejected verifies that an API-key principal
// (Machine assurance) is rejected on the approve endpoint.
func TestHandleApproveModuleBundle_APIKeyRejected(t *testing.T) {
	server, _, _ := setupModuleApprovalServer(t)

	apiKey := NewTestKey(t, server, []string{"module:approve"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/approvals/cfgms:hyperv:0.2.1:fakehash/approve", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	// Machine-assurance API keys must be blocked (403) by the AssuranceStrong gate.
	assert.Equal(t, http.StatusForbidden, rec.Code,
		"API-key principal must be rejected with 403 on the approve endpoint (AssuranceStrong gate)")
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"),
		"Machine-assurance 403 must not include a step-up challenge")
}

// TestHandleRejectModuleBundle_APIKeyRejected verifies that an API-key principal
// (Machine assurance) is rejected on the reject endpoint.
func TestHandleRejectModuleBundle_APIKeyRejected(t *testing.T) {
	server, _, _ := setupModuleApprovalServer(t)

	apiKey := NewTestKey(t, server, []string{"module:reject"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/approvals/cfgms:hyperv:0.2.1:fakehash/reject", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"API-key principal must be rejected with 403 on the reject endpoint (AssuranceStrong gate)")
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"),
		"Machine-assurance 403 must not include a step-up challenge")
}

// TestHandleApproveModuleBundle_InvalidAddressFormat verifies that a malformed
// {address} returns 400.
func TestHandleApproveModuleBundle_InvalidAddressFormat(t *testing.T) {
	server, _, _ := setupModuleApprovalServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/approvals/not-valid-address/approve", nil)
	req = mux.SetURLVars(req, map[string]string{"address": "not-valid-address"})
	strongPrincipal := moduleTestStrongPrincipal()
	ctx := context.WithValue(req.Context(), principalContextKey, strongPrincipal)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(strongPrincipal.TenantID))
	req = req.WithContext(ctx)
	// Inject presence token so the RequireUserPresence gate passes (Issue #2784).
	presToken := mintPresenceTokenFor(t, server, moduleTestStrongPrincipal().ID, req, "module:approve")
	req.Header.Set(presenceTokenHeader, presToken)
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle))
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleListModuleApprovals_NilCacheReturns503 verifies that the list endpoint
// returns 503 when moduleCacheLister is not configured.
func TestHandleListModuleApprovals_NilCacheReturns503(t *testing.T) {
	server := setupTestServer(t)
	// moduleCacheLister is nil (no SetModuleResolution call).

	listKey := NewTestKey(t, server, []string{"module:list-approvals"})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/modules/approvals", nil)
	req.Header.Set("X-API-Key", listKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	require.NotNil(t, errResp.Error)
	assert.Equal(t, "SERVICE_UNAVAILABLE", errResp.Error.Code)
}

// TestHandleApproveModuleBundle_NilReviewerReturns503 verifies that the approve
// endpoint returns 503 when moduleBundleReviewer is not configured.
func TestHandleApproveModuleBundle_NilReviewerReturns503(t *testing.T) {
	server := setupTestServer(t)
	// moduleBundleReviewer is nil (no SetModuleBundleReviewer call).

	addr := bundle.ContentAddress{
		Publisher: "cfgms", Name: "hyperv", Version: "0.2.1",
		ContentHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	addressParam := formatModuleAddress(addr)

	req := makeApproveRequest(t, server, addressParam, moduleTestStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle))
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleRejectModuleBundle_NilReviewerReturns503 verifies that the reject
// endpoint returns 503 when moduleBundleReviewer is not configured.
func TestHandleRejectModuleBundle_NilReviewerReturns503(t *testing.T) {
	server := setupTestServer(t)
	// moduleBundleReviewer is nil (no SetModuleBundleReviewer call).

	addr := bundle.ContentAddress{
		Publisher: "cfgms", Name: "hyperv", Version: "0.2.1",
		ContentHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	addressParam := formatModuleAddress(addr)

	req := makeRejectRequest(t, server, addressParam, moduleTestStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "reject")(http.HandlerFunc(server.handleRejectModuleBundle))
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestModuleBundleApprovalHandlers_SucceedsOnNonAuthoritativeNode is the
// [REQUIRED TEST] for Issue #3886 (ADR-031 Decision 1): handleApproveModuleBundle
// and handleRejectModuleBundle used to return 503 and leave the bundle untouched
// when the serving node held no lease-backed leadership — the retained-gate
// carve-out from Issue #3761's residual review, because ModuleCache's approval
// status was a per-process local-filesystem directory. With approval status
// backed by a cluster-visible, CAS-protected store (business.ModuleApprovalStore)
// any node accepts these decisions, and a concurrent approve/reject race from two
// nodes sharing one store converges on exactly one winner instead of diverging.
//
// Every subtest here wires that store, because it is what makes any-node service
// safe. The deployment that does not have it keeps the leadership gate — see
// TestModuleBundleApprovalHandlers_BlockedOnNonAuthoritativeNodeWithoutSharedStore.
func TestModuleBundleApprovalHandlers_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	newNonAuthoritativeServer := func(t *testing.T) (*Server, *cache.ModuleCache) {
		t.Helper()
		server, mc, _ := setupModuleApprovalServer(t)
		server.haManager = newNonAuthoritativeHAManager(t)
		mc.SetApprovalStore(pkgtesting.SetupTestModuleApprovalStore())
		return server, mc
	}

	t.Run("approve succeeds and the reviewer runs", func(t *testing.T) {
		server, mc := newNonAuthoritativeServer(t)
		addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
		addressParam := formatModuleAddress(addr)

		req := makeApproveRequest(t, server, addressParam, moduleTestStrongPrincipal())
		rec := httptest.NewRecorder()

		handler := server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle))
		handler.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code,
			"approval must succeed regardless of leadership: %s", rec.Body.String())

		status, err := mc.GetApprovalStatus(addr)
		require.NoError(t, err)
		assert.Equal(t, cache.ApprovalStatusApproved, status,
			"moduleBundleReviewer.Approve must run on a non-authoritative node")
	})

	t.Run("reject succeeds and the reviewer runs", func(t *testing.T) {
		server, mc := newNonAuthoritativeServer(t)
		addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
		addressParam := formatModuleAddress(addr)

		req := makeRejectRequest(t, server, addressParam, moduleTestStrongPrincipal())
		rec := httptest.NewRecorder()

		handler := server.requirePermission("module", "reject")(http.HandlerFunc(server.handleRejectModuleBundle))
		handler.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code,
			"rejection must succeed regardless of leadership: %s", rec.Body.String())

		status, err := mc.GetApprovalStatus(addr)
		require.NoError(t, err)
		assert.Equal(t, cache.ApprovalStatusRejected, status,
			"moduleBundleReviewer.RejectPending must run on a non-authoritative node")
	})

	t.Run("concurrent approve and reject from two non-authoritative simulated nodes sharing one store converges", func(t *testing.T) {
		sharedStore := pkgtesting.SetupTestModuleApprovalStore()

		serverA, mcA, _ := setupModuleApprovalServer(t)
		serverA.haManager = newNonAuthoritativeHAManager(t)
		mcA.SetApprovalStore(sharedStore)

		serverB, mcB, _ := setupModuleApprovalServer(t)
		serverB.haManager = newNonAuthoritativeHAManager(t)
		mcB.SetApprovalStore(sharedStore)

		// Both simulated nodes need the bundle content locally; the deterministic
		// content hash means both calls address the same shared-store record.
		addr := makePendingBundle(t, mcA, "cfgms", "hyperv", "0.2.1")
		require.Equal(t, addr, makePendingBundle(t, mcB, "cfgms", "hyperv", "0.2.1"))
		addressParam := formatModuleAddress(addr)

		approveReq := makeApproveRequest(t, serverA, addressParam, moduleTestStrongPrincipal())
		rejectReq := makeRejectRequest(t, serverB, addressParam, moduleTestStrongPrincipal())
		approveRec := httptest.NewRecorder()
		rejectRec := httptest.NewRecorder()

		approveHandler := serverA.requirePermission("module", "approve")(http.HandlerFunc(serverA.handleApproveModuleBundle))
		rejectHandler := serverB.requirePermission("module", "reject")(http.HandlerFunc(serverB.handleRejectModuleBundle))

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			approveHandler.ServeHTTP(approveRec, approveReq)
		}()
		go func() {
			defer wg.Done()
			rejectHandler.ServeHTTP(rejectRec, rejectReq)
		}()
		wg.Wait()

		codes := []int{approveRec.Code, rejectRec.Code}
		successes, conflicts := 0, 0
		for _, code := range codes {
			switch code {
			case http.StatusOK:
				successes++
			case http.StatusConflict:
				conflicts++
			}
		}
		assert.Equal(t, 1, successes, "exactly one of the concurrent approve/reject decisions must win: approve=%d reject=%d", approveRec.Code, rejectRec.Code)
		assert.Equal(t, 1, conflicts, "the losing decision must observe 409 Conflict, not silently overwrite the winner: approve=%d reject=%d", approveRec.Code, rejectRec.Code)

		statusA, err := mcA.GetApprovalStatus(addr)
		require.NoError(t, err)
		statusB, err := mcB.GetApprovalStatus(addr)
		require.NoError(t, err)
		assert.Equal(t, statusA, statusB, "both simulated nodes must observe the same winning status through the shared store")
	})
}

// TestModuleBundleApprovalHandlers_BlockedOnNonAuthoritativeNodeWithoutSharedStore
// pins the other half of the gate. Whether approval status is cluster-visible is
// a deployment-time property: the shared store is wired only for ha.mode:
// cluster, and only when the storage provider supplies one. ha.mode: blue-green
// is a dual-instance deployment whose storage tier is node-local, so no store is
// wired and both the blue and the green node would otherwise accept decisions
// against their own approval.yaml files — a bundle rejected on one still
// approvable, stageable and distributable from the other. Without a shared store
// the handlers must therefore keep the lease-backed leadership gate, which
// answers false on both nodes of a blue-green pair (pkg/ha.Manager.HasLeadership)
// and so fails closed.
func TestModuleBundleApprovalHandlers_BlockedOnNonAuthoritativeNodeWithoutSharedStore(t *testing.T) {
	newUnwiredServer := func(t *testing.T) (*Server, *cache.ModuleCache) {
		t.Helper()
		server, mc, _ := setupModuleApprovalServer(t)
		server.haManager = newNonAuthoritativeHAManager(t)
		require.False(t, mc.HasSharedApprovalStore(),
			"sanity: this case is the deployment with no cluster-visible approval store")
		return server, mc
	}

	t.Run("approve is blocked and does not invoke the reviewer", func(t *testing.T) {
		server, mc := newUnwiredServer(t)
		addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")

		req := makeApproveRequest(t, server, formatModuleAddress(addr), moduleTestStrongPrincipal())
		rec := httptest.NewRecorder()

		handler := server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle))
		handler.ServeHTTP(rec, req)

		require.Equal(t, http.StatusServiceUnavailable, rec.Code,
			"with node-local approval status, a non-authoritative node must not decide module bundle approval")

		status, err := mc.GetApprovalStatus(addr)
		require.NoError(t, err)
		assert.Equal(t, cache.ApprovalStatusPending, status,
			"moduleBundleReviewer.Approve must not run on a non-authoritative node without a shared store")
	})

	t.Run("reject is blocked and does not invoke the reviewer", func(t *testing.T) {
		server, mc := newUnwiredServer(t)
		addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")

		req := makeRejectRequest(t, server, formatModuleAddress(addr), moduleTestStrongPrincipal())
		rec := httptest.NewRecorder()

		handler := server.requirePermission("module", "reject")(http.HandlerFunc(server.handleRejectModuleBundle))
		handler.ServeHTTP(rec, req)

		require.Equal(t, http.StatusServiceUnavailable, rec.Code,
			"with node-local approval status, a non-authoritative node must not decide module bundle rejection")

		status, err := mc.GetApprovalStatus(addr)
		require.NoError(t, err)
		assert.Equal(t, cache.ApprovalStatusPending, status,
			"moduleBundleReviewer.RejectPending must not run on a non-authoritative node without a shared store")
	})
}

// TestModuleBundleApprovalHandlers_SucceedOnAuthoritativeNode is the mirror case:
// a real, deliberately authoritative *ha.Manager (SingleServerMode, the shape
// every OSS single-controller install runs) must still reach the reviewer.
func TestModuleBundleApprovalHandlers_SucceedOnAuthoritativeNode(t *testing.T) {
	t.Parallel()
	server, mc, _ := setupModuleApprovalServer(t)
	server.haManager = newAuthoritativeHAManager(t)

	addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
	req := makeApproveRequest(t, server, formatModuleAddress(addr), moduleTestStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code,
		"approval must succeed on an authoritative node: %s", rec.Body.String())
	status, err := mc.GetApprovalStatus(addr)
	require.NoError(t, err)
	assert.Equal(t, cache.ApprovalStatusApproved, status)
}

// TestFormatAndParseModuleAddress verifies round-trip encoding of ContentAddress.
func TestFormatAndParseModuleAddress(t *testing.T) {
	cases := []bundle.ContentAddress{
		{Publisher: "cfgms", Name: "hyperv", Version: "0.2.1", ContentHash: "abc+def/ghi="},
		{Publisher: "vendor-a", Name: "firewall", Version: "2.0.0", ContentHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	}
	for _, addr := range cases {
		param := formatModuleAddress(addr)
		decoded, err := parseModuleAddress(param)
		require.NoError(t, err)
		assert.Equal(t, addr, decoded)
	}
}

// ---- Issue #4984: signatures in the approvals list, zero-signature approve ----

// listApprovalSignatures stores b pending, wires store as the trust store, calls
// GET /api/v1/modules/approvals and returns the single entry's signatures.
func listApprovalSignatures(t *testing.T, b *bundle.Bundle, store trust.TrustStore) []map[string]interface{} {
	t.Helper()
	server := setupTestServer(t)
	mc := makeTestModuleCache(t)
	require.NoError(t, mc.Put(b))
	server.SetModuleResolution(mc, nil, nil, store)
	server.SetModuleBundleReviewer(approval.New(mc))

	listKey := NewTestKey(t, server, []string{"module:list-approvals"})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/modules/approvals", nil)
	req.Header.Set("X-API-Key", listKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	pending := resp.Data.(map[string]interface{})["pending"].([]interface{})
	require.Len(t, pending, 1)
	sigs := pending[0].(map[string]interface{})["signatures"].([]interface{})
	out := make([]map[string]interface{}, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, s.(map[string]interface{}))
	}
	return out
}

func trustStoreFor(t *testing.T, name string, pub []byte) trust.TrustStore {
	t.Helper()
	store := trust.NewInMemoryTrustStore()
	require.NoError(t, store.AddPublisher(trust.PublisherIdentity{Name: name, PublicKey: pub, Algorithm: "ed25519"}))
	return store
}

func TestHandleListModuleApprovals_SignatureValid(t *testing.T) {
	t.Parallel()
	sb := testutil.NewSignedBundle(t, testutil.BundleOptions{Publisher: "acme-corp", Name: "tool", Platforms: []string{"linux-amd64"}})
	sigs := listApprovalSignatures(t, sb.Bundle, trustStoreFor(t, "acme-corp", sb.PublicKey))

	require.Len(t, sigs, 1)
	sum := sha256.Sum256(sb.PublicKey)
	assert.Equal(t, "acme-corp", sigs[0]["publisher"])
	assert.Equal(t, hex.EncodeToString(sum[:]), sigs[0]["key_fingerprint"])
	assert.Equal(t, sb.ContentHash, sigs[0]["content_hash"])
	assert.Equal(t, "valid", sigs[0]["signature_valid"])
}

func TestHandleListModuleApprovals_SignatureInvalid(t *testing.T) {
	t.Parallel()
	sb := testutil.NewSignedBundle(t, testutil.BundleOptions{Publisher: "acme-corp", Name: "tool", Platforms: []string{"linux-amd64"}})
	store := trustStoreFor(t, "acme-corp", sb.PublicKey)
	bad := *sb.Bundle
	bad.Signatures = []bundle.BundleSignature{{
		Publisher: "acme-corp", Algorithm: "ed25519",
		Signature: append([]byte(nil), sb.Signatures[0].Signature...),
	}}
	bad.Signatures[0].Signature[0] ^= 0xff

	sigs := listApprovalSignatures(t, &bad, store)
	require.Len(t, sigs, 1)
	assert.Equal(t, "invalid", sigs[0]["signature_valid"])
	assert.NotEmpty(t, sigs[0]["key_fingerprint"], "a trusted publisher's fingerprint is shown even when the signature is bad")
}

func TestHandleListModuleApprovals_SignatureUnverifiable(t *testing.T) {
	t.Parallel()
	sb := testutil.NewSignedBundle(t, testutil.BundleOptions{Publisher: "acme-corp", Name: "tool", Platforms: []string{"linux-amd64"}})
	other := testutil.NewSignedBundle(t, testutil.BundleOptions{Publisher: "other-corp", Platforms: []string{"linux-amd64"}})

	sigs := listApprovalSignatures(t, sb.Bundle, trustStoreFor(t, "other-corp", other.PublicKey))
	require.Len(t, sigs, 1)
	assert.Equal(t, "acme-corp", sigs[0]["publisher"])
	assert.Equal(t, "unverifiable", sigs[0]["signature_valid"])
	assert.Empty(t, sigs[0]["key_fingerprint"], "no fingerprint for a publisher outside the trust store")
	assert.Equal(t, sb.ContentHash, sigs[0]["content_hash"])
}

// [REQUIRED TEST] REST approve of a zero-signature entry returns a named error
// and the status is unchanged.
func TestHandleApproveModuleBundle_ZeroSignatures_NamedErrorStatusUnchanged(t *testing.T) {
	t.Parallel()
	server, mc, _ := setupModuleApprovalServer(t)
	b := testutil.NewSignedBundle(t, testutil.BundleOptions{Publisher: "acme-corp", Name: "tool", Platforms: []string{"linux-amd64"}}).Bundle
	b.Signatures = nil
	require.NoError(t, mc.Put(b))
	addr := b.ContentAddress()

	req := makeApproveRequest(t, server, formatModuleAddress(addr), moduleTestStrongPrincipal())
	rec := httptest.NewRecorder()
	server.requirePermission("module", "approve")(http.HandlerFunc(server.handleApproveModuleBundle)).ServeHTTP(rec, req)

	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	var resp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "NO_SIGNATURE", resp.Error.Code)

	status, err := mc.GetApprovalStatus(addr)
	require.NoError(t, err)
	assert.Equal(t, cache.ApprovalStatusPending, status)
}

// TestModuleBundleDecision_Characterization pins the response body, audit event and
// scope-refusal body of approve and reject (Issue #5797), so the two handlers can share
// one body without a behaviour change.
func TestModuleBundleDecision_Characterization(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		perm       string
		status     string
		action     string
		refusal    string
		makeReq    func(*testing.T, *Server, string, *Principal) *http.Request
		handler    func(*Server) http.HandlerFunc
		wantStatus cache.ApprovalStatus
	}{
		{"approve", "approve", "approved", "module.bundle.approved",
			"module bundle approval requires an unscoped principal", makeApproveRequest,
			func(s *Server) http.HandlerFunc { return s.handleApproveModuleBundle }, cache.ApprovalStatusApproved},
		{"reject", "reject", "rejected", "module.bundle.rejected",
			"module bundle rejection requires an unscoped principal", makeRejectRequest,
			func(s *Server) http.HandlerFunc { return s.handleRejectModuleBundle }, cache.ApprovalStatusRejected},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, mc, _ := setupModuleApprovalServer(t)
			addr := makePendingBundle(t, mc, "cfgms", "hyperv", "0.2.1")
			param := formatModuleAddress(addr)
			wrap := func() http.Handler {
				return server.requirePermission("module", tc.perm)(tc.handler(server))
			}

			// Tenant-scoped principal: 403 FORBIDDEN with the action-specific message.
			scoped := moduleTestStrongPrincipal()
			scoped.TenantID = "tenant-a"
			rec := httptest.NewRecorder()
			wrap().ServeHTTP(rec, tc.makeReq(t, server, param, scoped))
			require.Equal(t, http.StatusForbidden, rec.Code)
			var errResp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
			assert.Equal(t, tc.refusal, errResp.Error.Message)
			assert.Equal(t, "FORBIDDEN", errResp.Error.Code)

			// Success: body, state and audit event.
			rec = httptest.NewRecorder()
			wrap().ServeHTTP(rec, tc.makeReq(t, server, param, moduleTestStrongPrincipal()))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var okResp APIResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &okResp))
			assert.Equal(t, map[string]interface{}{"status": tc.status}, okResp.Data)

			st, err := mc.GetApprovalStatus(addr)
			require.NoError(t, err)
			assert.Equal(t, tc.wantStatus, st)

			require.NoError(t, server.auditManager.Flush(context.Background()))
			entries, err := server.auditManager.QueryEntries(context.Background(),
				&business.AuditFilter{Actions: []string{tc.action}})
			require.NoError(t, err)
			require.Len(t, entries, 1)
			e := entries[0]
			assert.Equal(t, "root", e.TenantID)
			assert.Equal(t, business.AuditEventSystemAccess, e.EventType)
			assert.Equal(t, "cert-admin", e.UserID)
			assert.Equal(t, "module_bundle", e.ResourceType)
			assert.Equal(t, "cfgms/hyperv@0.2.1", e.ResourceID)
			assert.Equal(t, business.AuditResultSuccess, e.Result)
			assert.Equal(t, business.AuditSeverityHigh, e.Severity)
			assert.Equal(t, "cfgms", e.Details["publisher"])
			assert.Equal(t, "hyperv", e.Details["name"])
			assert.Equal(t, "0.2.1", e.Details["version"])
		})
	}
}
