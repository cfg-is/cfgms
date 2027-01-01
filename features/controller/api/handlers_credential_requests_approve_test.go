// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ---- test helpers -----------------------------------------------------------------

// lodgeTestCredentialRequest mints an enrolment token and lodges a request against it
// through the real router, returning the lodge response (fingerprint, request ID).
func lodgeTestCredentialRequest(t *testing.T, server *Server, tenantID string) LodgeCredentialRequestResponse {
	t.Helper()
	minted := mintTestEnrolmentToken(t, server, tenantID)
	rec := lodgeCredentialRequest(t, server, minted.Token, LodgeCredentialRequestBody{
		CSRPEM: generateTestCSR(t, "approve-test-device"),
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	return decodeLodgeResponse(t, rec)
}

// approveCredentialRequest calls handleApproveCredentialRequest directly with the
// given principal and route variable injected, exactly as authenticationMiddleware +
// mux would for a real request. Bypassing requirePermission here is deliberate — the
// presence/assurance gate is covered generically by TestBootstrapCredential_* and the
// F2 parity test; these tests exercise the handler's own authority and record logic.
func approveCredentialRequest(t *testing.T, server *Server, principal *Principal, id string, body ApproveCredentialRequestBody) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/credential-requests/"+id+"/approve", bytes.NewReader(payload))
	req = withPrincipal(req, principal)
	req = withVars(req, map[string]string{"id": id})
	rec := httptest.NewRecorder()
	server.handleApproveCredentialRequest(rec, req)
	return rec
}

func decodeApproveResponse(t *testing.T, rec *httptest.ResponseRecorder) ApproveCredentialRequestResponse {
	t.Helper()
	var resp struct {
		Data ApproveCredentialRequestResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

func createApprovalTestAccount(t *testing.T, server *Server, username, tenantID string) AccountCreateResponse {
	t.Helper()
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username, TenantID: tenantID})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var resp struct {
		Data AccountCreateResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

// implicitAdminPrincipal returns a principal shaped like an ordinary admin-marked mTLS
// cert with no root-scope marker of its own — ImplicitAdmin: true, RootScoped: false,
// CertSerial set (as extractAdminPrincipal would produce for a bound or bootstrap
// admin cert).
func implicitAdminPrincipal(id string) *Principal {
	return &Principal{
		ID:            id,
		Name:          "mtls-admin:" + id,
		Assurance:     session.AssuranceStrong,
		ImplicitAdmin: true,
		CertSerial:    "test-serial-" + id,
	}
}

// ---- happy path ---------------------------------------------------------------------

func TestApproveCredentialRequest_SelectsExistingAccount(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "approve-tenant")
	acct := createApprovalTestAccount(t, server, "device-owner", "approve-tenant")

	approver := implicitAdminPrincipal("approver-1")
	approver.TenantID = "approve-tenant"

	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint: lodged.PublicKeyFingerprint,
		AccountID:   acct.ID,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	resp := decodeApproveResponse(t, rec)
	assert.Equal(t, credentialRequestStatusApproved, resp.Status)
	assert.Equal(t, acct.ID, resp.AccountID)
	assert.Empty(t, resp.GrantedMarkers, "no marker was requested — the default is empty")
	assert.False(t, resp.SelfApproved)

	stored, err := server.getPendingCredentialRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, credentialRequestStatusApproved, stored.Status)
	assert.Equal(t, acct.ID, stored.BoundAccountID)
	assert.Equal(t, "approver-1", stored.ApprovedBy)
	require.NotNil(t, stored.ApprovedAt)
	assert.Empty(t, stored.GrantedMarkers)
	assert.False(t, stored.SelfApproved)
}

func TestApproveCredentialRequest_AcceptsShortFingerprintForm(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "approve-tenant-short")
	acct := createApprovalTestAccount(t, server, "device-owner-2", "approve-tenant-short")

	approver := implicitAdminPrincipal("approver-2")
	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint: lodged.PublicKeyFingerprintShort,
		AccountID:   acct.ID,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestApproveCredentialRequest_CreatesNewAccount(t *testing.T) {
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "approve-tenant-new")

	approver := implicitAdminPrincipal("approver-3")
	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint:        lodged.PublicKeyFingerprint,
		NewAccountUsername: "headless-host-01",
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	resp := decodeApproveResponse(t, rec)
	require.NotEmpty(t, resp.AccountID)

	created, err := server.getAccount(context.Background(), "headless-host-01")
	require.NoError(t, err)
	require.NotNil(t, created)
	assert.Equal(t, resp.AccountID, created.ID)
	assert.Equal(t, "approve-tenant-new", created.TenantID)
	assert.Empty(t, created.Permissions)
	assert.False(t, created.RootScope)
}

func TestApproveCredentialRequest_NewAccountAlreadyExists_Conflict(t *testing.T) {
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "approve-tenant-exists")
	createApprovalTestAccount(t, server, "already-there", "approve-tenant-exists")

	approver := implicitAdminPrincipal("approver-4")
	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint:        lodged.PublicKeyFingerprint,
		NewAccountUsername: "already-there",
	})
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, "ACCOUNT_EXISTS", errCode(t, rec.Body.Bytes()))
}

func TestApproveCredentialRequest_BothOrNeitherAccountSelector_BadRequest(t *testing.T) {
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "approve-tenant-badsel")
	approver := implicitAdminPrincipal("approver-5")

	t.Run("neither", func(t *testing.T) {
		rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint: lodged.PublicKeyFingerprint,
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "INVALID_ACCOUNT_SELECTION", errCode(t, rec.Body.Bytes()))
	})

	t.Run("both", func(t *testing.T) {
		rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:        lodged.PublicKeyFingerprint,
			AccountID:          "some-id",
			NewAccountUsername: "some-user",
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "INVALID_ACCOUNT_SELECTION", errCode(t, rec.Body.Bytes()))
	})
}

// ---- fingerprint confirmation ---------------------------------------------------------

func TestApproveCredentialRequest_FingerprintMismatch_Conflict(t *testing.T) {
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "approve-tenant-fp")
	acct := createApprovalTestAccount(t, server, "fp-owner", "approve-tenant-fp")
	approver := implicitAdminPrincipal("approver-6")

	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint: "0000000000000000000000000000000000000000000000000000000000000000",
		AccountID:   acct.ID,
	})
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, "FINGERPRINT_MISMATCH", errCode(t, rec.Body.Bytes()))

	stored, err := server.getPendingCredentialRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	assert.Equal(t, credentialRequestStatusPending, stored.Status, "a rejected approval must not move the request out of pending")
}

// ---- terminal-state and scope checks --------------------------------------------------

func TestApproveCredentialRequest_NotPending_Conflict(t *testing.T) {
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "approve-tenant-denied")

	denyRec := makeAdminRequest(t, "POST", "/api/v1/credential-requests/"+lodged.RequestID+"/deny", nil)
	denyResultRec := httptest.NewRecorder()
	server.router.ServeHTTP(denyResultRec, denyRec)
	require.Equal(t, http.StatusOK, denyResultRec.Code)

	acct := createApprovalTestAccount(t, server, "denied-owner", "approve-tenant-denied")
	approver := implicitAdminPrincipal("approver-7")
	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint: lodged.PublicKeyFingerprint,
		AccountID:   acct.ID,
	})
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, "REQUEST_NOT_PENDING", errCode(t, rec.Body.Bytes()))
}

func TestApproveCredentialRequest_UnknownID_NotFound(t *testing.T) {
	server := setupTestServer(t)
	approver := implicitAdminPrincipal("approver-8")
	rec := approveCredentialRequest(t, server, approver, "cr-does-not-exist", ApproveCredentialRequestBody{
		Fingerprint: "irrelevant",
		AccountID:   "irrelevant",
	})
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, "REQUEST_NOT_FOUND", errCode(t, rec.Body.Bytes()))
}

func TestApproveCredentialRequest_OutOfTenantScope_NotFound(t *testing.T) {
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "scoped-tenant")

	approver := implicitAdminPrincipal("approver-9")
	approver.TenantID = "other-tenant" // ImplicitAdmin is unrelated to tenant scoping here
	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint: lodged.PublicKeyFingerprint,
		AccountID:   "whatever",
	})
	assert.Equal(t, http.StatusNotFound, rec.Code, "a request outside the caller's tenant subtree must not be disclosed")
	assert.Equal(t, "REQUEST_NOT_FOUND", errCode(t, rec.Body.Bytes()))
}

// ---- self-approval --------------------------------------------------------------------

func TestApproveCredentialRequest_SelfApproval(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "self-approve-tenant")
	acct := createApprovalTestAccount(t, server, "self-approver", "self-approve-tenant")

	// The approver's own principal ID equals the account it is binding the request to —
	// exactly the shape of enrolling a second device for oneself.
	approver := implicitAdminPrincipal(acct.ID)

	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint:      lodged.PublicKeyFingerprint,
		AccountID:        acct.ID,
		GrantAdminMarker: true,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	resp := decodeApproveResponse(t, rec)
	assert.True(t, resp.SelfApproved)
	assert.Equal(t, []string{credentialMarkerAdmin}, resp.GrantedMarkers)

	stored, err := server.getPendingCredentialRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	assert.True(t, stored.SelfApproved)

	require.NoError(t, server.auditManager.Flush(context.Background()))
	entries, err := server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "self-approve-tenant"})
	require.NoError(t, err)
	var approvedEntry *business.AuditEntry
	for _, e := range entries {
		if e.Action == "credential_request.approved" && e.ResourceID == lodged.RequestID {
			approvedEntry = e
			break
		}
	}
	require.NotNil(t, approvedEntry, "credential_request.approved audit event must be recorded")
	assert.Equal(t, true, approvedEntry.Details["self_approved"])
	assert.Equal(t, acct.ID, approvedEntry.Details["bound_account_id"])
}

// ---- [REQUIRED TEST] marker authority: every combination of the three markers ---------

// TestApproveCredentialRequest_MarkerCombinations_WeakPrincipalRefusedForAny is the
// [REQUIRED TEST]: an approver entitled to grant none of the three markers is refused
// for every non-empty combination of them, and the request stays pending (no partial
// grant leaks through).
func TestApproveCredentialRequest_MarkerCombinations_WeakPrincipalRefusedForAny(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)

	weak := &Principal{
		ID:            "weak-approver",
		Assurance:     session.AssuranceStrong,
		ImplicitAdmin: false,
		Permissions:   []string{},
		RootScoped:    false,
	}

	combos := []struct {
		name                 string
		admin, payload, root bool
		slug                 string
	}{
		{"admin only", true, false, false, "admin-only"},
		{"payload only", false, true, false, "payload-only"},
		{"root only", false, false, true, "root-only"},
		{"admin+payload", true, true, false, "admin-payload"},
		{"admin+root", true, false, true, "admin-root"},
		{"payload+root", false, true, true, "payload-root"},
		{"all three", true, true, true, "all-three"},
	}

	for _, c := range combos {
		c := c
		t.Run(c.name, func(t *testing.T) {
			tenantID := "weak-tenant-" + c.slug
			lodged := lodgeTestCredentialRequest(t, server, tenantID)
			acct := createApprovalTestAccount(t, server, "acct-"+c.slug, tenantID)

			rec := approveCredentialRequest(t, server, weak, lodged.RequestID, ApproveCredentialRequestBody{
				Fingerprint:               lodged.PublicKeyFingerprint,
				AccountID:                 acct.ID,
				GrantAdminMarker:          c.admin,
				GrantPayloadSigningMarker: c.payload,
				GrantRootScopeMarker:      c.root,
			})
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Equal(t, "MARKER_NOT_GRANTABLE", errCode(t, rec.Body.Bytes()))

			stored, err := server.getPendingCredentialRequestByID(context.Background(), lodged.RequestID)
			require.NoError(t, err)
			assert.Equal(t, credentialRequestStatusPending, stored.Status,
				"a refused marker grant must leave the request pending, not partially approved")
		})
	}
}

// [REQUIRED TEST] an approver lacking the signing-credential permission cannot mint a
// certificate carrying the payload-signing marker; an approver who holds it (at
// AssuranceStrong) can.
func TestApproveCredentialRequest_PayloadSigningMarker_RequiresPermission(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)

	t.Run("without signing-credential:request permission, refused", func(t *testing.T) {
		lodged := lodgeTestCredentialRequest(t, server, "sign-tenant-no-perm")
		acct := createApprovalTestAccount(t, server, "sign-owner-no-perm", "sign-tenant-no-perm")
		approver := &Principal{ID: "signer-no-perm", Assurance: session.AssuranceStrong, Permissions: []string{}}

		rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:               lodged.PublicKeyFingerprint,
			AccountID:                 acct.ID,
			GrantPayloadSigningMarker: true,
		})
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "MARKER_NOT_GRANTABLE", errCode(t, rec.Body.Bytes()))
	})

	t.Run("with signing-credential:request permission at strong assurance, granted", func(t *testing.T) {
		lodged := lodgeTestCredentialRequest(t, server, "sign-tenant-with-perm")
		acct := createApprovalTestAccount(t, server, "sign-owner-with-perm", "sign-tenant-with-perm")
		approver := &Principal{
			ID:          "signer-with-perm",
			Assurance:   session.AssuranceStrong,
			Permissions: []string{"signing-credential:request"},
		}

		rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:               lodged.PublicKeyFingerprint,
			AccountID:                 acct.ID,
			GrantPayloadSigningMarker: true,
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		resp := decodeApproveResponse(t, rec)
		assert.Equal(t, []string{credentialMarkerPayloadSigning}, resp.GrantedMarkers)
	})

	t.Run("holds permission but sub-strong assurance, refused (defense in depth)", func(t *testing.T) {
		lodged := lodgeTestCredentialRequest(t, server, "sign-tenant-basic")
		acct := createApprovalTestAccount(t, server, "sign-owner-basic", "sign-tenant-basic")
		approver := &Principal{
			ID:          "signer-basic",
			Assurance:   session.AssuranceBasic,
			Permissions: []string{"signing-credential:request"},
		}

		rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:               lodged.PublicKeyFingerprint,
			AccountID:                 acct.ID,
			GrantPayloadSigningMarker: true,
		})
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})
}

// [REQUIRED TEST] an approver who is not root-scoped cannot mint a certificate carrying
// the root-scope marker — including an ordinary ImplicitAdmin principal, for which a
// bare permission-string check would incorrectly succeed.
func TestApproveCredentialRequest_RootScopeMarker_RequiresCertifiedRootScope(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)

	t.Run("ordinary admin-marked principal (ImplicitAdmin, not root-scoped) refused", func(t *testing.T) {
		lodged := lodgeTestCredentialRequest(t, server, "root-tenant-ordinary")
		acct := createApprovalTestAccount(t, server, "root-owner-ordinary", "root-tenant-ordinary")
		approver := implicitAdminPrincipal("ordinary-admin")
		require.True(t, approver.ImplicitAdmin)
		require.False(t, approver.RootScoped)

		rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:          lodged.PublicKeyFingerprint,
			AccountID:            acct.ID,
			GrantRootScopeMarker: true,
		})
		assert.Equal(t, http.StatusForbidden, rec.Code,
			"an ImplicitAdmin principal must not satisfy the root-scope gate by permission breadth alone")
		assert.Equal(t, "MARKER_NOT_GRANTABLE", errCode(t, rec.Body.Bytes()))
	})

	t.Run("RootScoped true but no certified serial (e.g. a session field) refused", func(t *testing.T) {
		// The approver is subject to the ADR-025 crossing boundary; the request lives
		// in the root tenant so the marker gate, not the boundary, is what refuses it
		// (Issue #4665).
		require.NoError(t, ensureTestRootTenant(context.Background(), server.tenantManager))
		lodged := lodgeTestCredentialRequest(t, server, testRootTenantID)
		acct := createApprovalTestAccount(t, server, "root-owner-uncertified", testRootTenantID)
		approver := &Principal{ID: "uncertified-root", Assurance: session.AssuranceStrong, GlobalScope: true, RootScoped: true, CertSerial: ""}

		rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:          lodged.PublicKeyFingerprint,
			AccountID:            acct.ID,
			GrantRootScopeMarker: true,
		})
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("certified root-scope principal granted", func(t *testing.T) {
		// The request lives in the root tenant, which a root-scope principal reaches
		// without a crossing (Issue #4665).
		require.NoError(t, ensureTestRootTenant(context.Background(), server.tenantManager))
		lodged := lodgeTestCredentialRequest(t, server, testRootTenantID)
		acct := createApprovalTestAccount(t, server, "root-owner-certified", testRootTenantID)
		approver := &Principal{
			ID: "certified-root", Assurance: session.AssuranceStrong,
			GlobalScope: true, RootScoped: true, CertSerial: "real-cert-serial-1", ImplicitAdmin: true, AccountBound: true,
		}

		rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:          lodged.PublicKeyFingerprint,
			AccountID:            acct.ID,
			GrantRootScopeMarker: true,
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		resp := decodeApproveResponse(t, rec)
		assert.Equal(t, []string{credentialMarkerRootScope}, resp.GrantedMarkers)
	})
}

// [REQUIRED TEST] Issue #5302: a web-only root administrator grants the root-scope
// marker with a fresh per-action passkey tap, through the real authentication and
// requirePermission chain. The root scope must come from the account and a
// phishing-resistant assertion, never from ImplicitAdmin.
func TestApproveCredentialRequest_RootScopeMarker_WebSession(t *testing.T) {
	t.Parallel()
	srv, mgr, _ := setupTestServerWithWebSession(t, time.Now)
	require.NoError(t, ensureTestRootTenant(context.Background(), srv.tenantManager))

	// strongCookie mints a session elevated with an empty source IP, which reads back
	// at AssuranceStrong; basic is the default fixture session (IP-change downgrade).
	strongCookie := func(t *testing.T, principalID string) *http.Cookie {
		t.Helper()
		ensureAccountHoldsCredential(srv, principalID, "", []byte("cred-"+principalID))
		sess, _, err := mgr.Issue(context.Background(), principalID, "web-login", "")
		require.NoError(t, err)
		_, tok, err := mgr.Elevate(context.Background(), sess.ID, []byte("cred-"+principalID), "")
		require.NoError(t, err)
		return &http.Cookie{Name: cookieWebSession, Value: tok}
	}

	approve := func(t *testing.T, cookie *http.Cookie, principalID string, withTap bool) *httptest.ResponseRecorder {
		t.Helper()
		lodged := lodgeTestCredentialRequest(t, srv, testRootTenantID)
		acct := createApprovalTestAccount(t, srv, "owner-"+lodged.RequestID, testRootTenantID)
		payload, err := json.Marshal(ApproveCredentialRequestBody{
			Fingerprint:          lodged.PublicKeyFingerprint,
			AccountID:            acct.ID,
			GrantRootScopeMarker: true,
		})
		require.NoError(t, err)
		target := "/api/v1/credential-requests/" + lodged.RequestID + "/approve"
		newReq := func() *http.Request {
			req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(payload))
			req.AddCookie(cookie)
			return withVars(req, map[string]string{"id": lodged.RequestID})
		}
		req := newReq()
		if withTap {
			bound := newReq()
			bodyHash, err := hashRequestBodyForPresenceBinding(bound)
			require.NoError(t, err)
			raw := make([]byte, 32)
			_, err = rand.Read(raw)
			require.NoError(t, err)
			token := base64.RawURLEncoding.EncodeToString(raw)
			storePresenceTokenForTest(t, srv, hashPresenceToken(token), &presenceTokenRecord{
				principalID:       principalID,
				expires:           time.Now().Add(presenceTokenTTL),
				boundMethod:       bound.Method,
				boundPath:         canonicalRequestTarget(bound.URL.EscapedPath(), bound.URL.RawQuery),
				boundBodyHash:     bodyHash,
				boundPermissionID: "credential-request:approve",
			})
			req.Header.Set(presenceTokenHeader, token)
		}
		rec := httptest.NewRecorder()
		wrapWithAuth(srv, "credential-request", "approve", srv.handleApproveCredentialRequest).ServeHTTP(rec, req)
		return rec
	}

	t.Run("root-scope account at Strong with a bound tap is granted", func(t *testing.T) {
		srv.cacheAccount(&account{ID: "web-root-granter", Username: "web-root-granter", RootScope: true})
		rec := approve(t, strongCookie(t, "web-root-granter"), "web-root-granter", true)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{credentialMarkerRootScope}, decodeApproveResponse(t, rec).GrantedMarkers)
	})

	t.Run("tenant-scoped Strong account is refused the marker", func(t *testing.T) {
		srv.cacheAccount(&account{ID: "web-tenant-granter", Username: "web-tenant-granter", TenantID: "tenant-granter"})
		var captured *Principal
		authed := srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			captured, _ = r.Context().Value(principalContextKey).(*Principal)
		}))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/credential-requests", nil)
		req.AddCookie(strongCookie(t, "web-tenant-granter"))
		authed.ServeHTTP(httptest.NewRecorder(), req)
		require.NotNil(t, captured)
		require.True(t, captured.AccountBound)
		require.GreaterOrEqual(t, captured.Assurance, session.AssuranceStrong)
		require.False(t, captured.RootScoped)

		// Called past requirePermission so the marker gate itself is what refuses.
		lodged := lodgeTestCredentialRequest(t, srv, "tenant-granter")
		acct := createApprovalTestAccount(t, srv, "owner-tenant-granter", "tenant-granter")
		rec := approveCredentialRequest(t, srv, captured, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:          lodged.PublicKeyFingerprint,
			AccountID:            acct.ID,
			GrantRootScopeMarker: true,
		})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "MARKER_NOT_GRANTABLE", errCode(t, rec.Body.Bytes()))
		assert.Contains(t, rec.Body.String(), credentialMarkerRootScope)
	})

	t.Run("root-scope account at Basic gets the step-up challenge", func(t *testing.T) {
		srv.cacheAccount(&account{ID: "web-root-basic", Username: "web-root-basic", RootScope: true})
		rec := approve(t, issueWebSession(t, srv, mgr, "web-root-basic", ""), "web-root-basic", false)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "CFGMS-StepUp")
	})

	t.Run("ImplicitAdmin without RootScoped is refused", func(t *testing.T) {
		lodged := lodgeTestCredentialRequest(t, srv, testRootTenantID)
		acct := createApprovalTestAccount(t, srv, "owner-implicit-web", testRootTenantID)
		approver := &Principal{ID: "implicit-web", Assurance: session.AssuranceStrong, AccountBound: true, ImplicitAdmin: true, GlobalScope: true}
		rec := approveCredentialRequest(t, srv, approver, lodged.RequestID, ApproveCredentialRequestBody{
			Fingerprint:          lodged.PublicKeyFingerprint,
			AccountID:            acct.ID,
			GrantRootScopeMarker: true,
		})
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "MARKER_NOT_GRANTABLE", errCode(t, rec.Body.Bytes()))
	})
}

// [REQUIRED TEST] granting the root-scope marker is refused for a caller authenticated
// by a session — including a genuinely root-scoped cfg-CLI Bearer session
// (session.Manager.IssueRootScoped) — proving the gate is certificate-specific, not a
// property a session can ever satisfy.
func TestPrincipalHasCertifiedRootScope_RootScopedSessionRefused(t *testing.T) {
	srv := setupTestServer(t)

	bearerCfg := session.DefaultConfig()
	store := session.NewMemStore(bearerCfg, time.Now)
	t.Cleanup(store.Close)
	mgr := session.NewManager(bearerCfg, store, time.Now)
	srv.SetSessionManager(mgr)

	_, token, err := mgr.IssueRootScoped(context.Background(), "root-cli-op", "cfg-cli", testRootTenantID)
	require.NoError(t, err)

	var captured *Principal
	handler := srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured, _ = r.Context().Value(principalContextKey).(*Principal)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/credential-requests/x/approve", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, captured)
	require.True(t, captured.RootScoped, "sanity: the session must be genuinely root-scoped")
	assert.Empty(t, captured.CertSerial)
	assert.False(t, principalHasCertifiedRootScope(captured),
		"a root-scoped cfg-CLI Bearer session must never satisfy the certified-root-scope gate — only a certificate can")
}

// [REQUIRED TEST] a revoked root-scope-marked client certificate presented at the TLS
// layer alongside a valid ordinary session is refused the root-scope marker. This is an
// ordinary configuration (the server accepts a client cert the handshake did not
// require, tls.VerifyClientCertIfGiven), not a corner case.
func TestPrincipalHasCertifiedRootScope_RevokedCertFallsBackToOrdinarySession(t *testing.T) {
	t.Parallel()
	srv, mgr, _ := setupTestServerWithWebSession(t, time.Now)

	certManager := newSharedTestCertManager(t)
	srv.certManager = certManager

	issuedCert := issueTestClientCert(t, certManager, &cert.ClientCertConfig{
		CommonName:   "root-operator",
		Organization: "CFGMS",
		ValidityDays: 1,
		TemplateModifier: func(template *x509.Certificate) {
			cert.SetAdminMarker(template)
			cert.SetRootScopeMarker(template)
		},
	})
	require.NoError(t, certManager.Revoke(issuedCert.SerialNumber))

	certBlock, _ := pem.Decode(issuedCert.CertificatePEM)
	require.NotNil(t, certBlock)
	x509Cert, err := x509.ParseCertificate(certBlock.Bytes)
	require.NoError(t, err)

	cookie := issueWebSession(t, srv, mgr, "alice", "tenant-a")

	var captured *Principal
	handler := srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured, _ = r.Context().Value(principalContextKey).(*Principal)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/credential-requests/x/approve", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{x509Cert}}
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code,
		"a revoked certificate must fall through to the cookie session, not be rejected outright")
	require.NotNil(t, captured)
	assert.False(t, principalHasCertifiedRootScope(captured),
		"a revoked root-scope-marked certificate presented alongside a valid ordinary session must not grant the root-scope predicate")
}

// TestPrincipalHasCertifiedRootScope_ValidCertGrants is the positive-path sibling: a
// genuinely valid (non-revoked), certificate-authenticated root-scope-marked principal
// bound to a root-scope account must satisfy the predicate — the gate must refuse the
// negative cases above without over-blocking the legitimate one. The same certificate
// unbound, or bound to a tenant account, must not (Epic #6576): the marker on the
// certificate is not the root scope, the bound account is.
func TestPrincipalHasCertifiedRootScope_ValidCertGrants(t *testing.T) {
	srv := setupTestServer(t)
	peerCert := makeAdminCertWithAttrs(t, 4242, "root-op", true)
	req := requestWithTLSCert(http.MethodGet, "/api/v1/test", peerCert)

	unbound := srv.extractAdminPrincipal(req)
	require.NotNil(t, unbound)
	require.True(t, unbound.RootScoped)
	assert.False(t, principalHasCertifiedRootScope(unbound), "an unbound certificate confers nothing")

	tenantAcct := &account{ID: "tenant-op", Username: "tenant-op", TenantID: "msp-a",
		Permissions: []string{"credential-request:approve"}, CertBindings: []CertBinding{{Serial: peerCert.SerialNumber.String()}}}
	srv.cacheAccount(tenantAcct)
	tenantBound := srv.extractAdminPrincipal(req)
	require.NotNil(t, tenantBound)
	require.True(t, tenantBound.RootScoped && tenantBound.AccountBound)
	assert.False(t, principalHasCertifiedRootScope(tenantBound), "a marker certificate bound to a tenant account")

	rootAcct := *tenantAcct
	rootAcct.TenantID, rootAcct.RootScope, rootAcct.Permissions = "", true, nil
	srv.cacheAccount(&rootAcct)
	p := srv.extractAdminPrincipal(req)
	require.NotNil(t, p)
	require.True(t, p.GlobalScope)
	assert.True(t, principalHasCertifiedRootScope(p))
}

// ---- any-node service (Issue #3761, ADR-031 Decision 1) --------------------------------

// TestApproveCredentialRequest_SucceedsOnNonAuthoritativeNode is the [REQUIRED TEST] for
// this file. handleApproveCredentialRequest used to reject with 503, before reading the
// request, whenever the serving node held no lease-backed leadership. Any-node service
// means every cluster node serves the approval: the compare-and-swap persist
// (persistPendingCredentialRequestCAS) in the shared store is the serialization point,
// not leadership. Driven against a real, deliberately non-authoritative *ha.Manager
// (ClusterMode, no lease ever acquired), the approval must succeed and be durably
// recorded exactly as it would on a leader.
func TestApproveCredentialRequest_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	server := setupTestServer(t)
	server.haManager = newNonAuthoritativeHAManager(t)

	lodged := lodgeTestCredentialRequest(t, server, "approve-nonauth-tenant")
	acct := createApprovalTestAccount(t, server, "nonauth-device-owner", "approve-nonauth-tenant")

	approver := implicitAdminPrincipal("nonauth-approver")
	approver.TenantID = "approve-nonauth-tenant"

	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint: lodged.PublicKeyFingerprint,
		AccountID:   acct.ID,
	})
	require.Equal(t, http.StatusOK, rec.Code,
		"approval must succeed regardless of leadership: %s", rec.Body.String())
	assert.Equal(t, credentialRequestStatusApproved, decodeApproveResponse(t, rec).Status)

	stored, err := server.getPendingCredentialRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, credentialRequestStatusApproved, stored.Status,
		"the approval must be durably recorded on a non-authoritative node")
	assert.Equal(t, acct.ID, stored.BoundAccountID)
}

// TestApproveCredentialRequest_SucceedsOnAuthoritativeNode is the mirror case for
// continuity: a real, deliberately authoritative *ha.Manager (SingleServerMode, the
// shape every OSS single-controller install runs) must still reach the same approval
// logic unchanged.
func TestApproveCredentialRequest_SucceedsOnAuthoritativeNode(t *testing.T) {
	server := setupTestServer(t)
	server.haManager = newAuthoritativeHAManager(t)

	lodged := lodgeTestCredentialRequest(t, server, "approve-auth-tenant")
	acct := createApprovalTestAccount(t, server, "auth-device-owner", "approve-auth-tenant")

	approver := implicitAdminPrincipal("auth-approver")
	approver.TenantID = "approve-auth-tenant"

	rec := approveCredentialRequest(t, server, approver, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint: lodged.PublicKeyFingerprint,
		AccountID:   acct.ID,
	})
	require.Equal(t, http.StatusOK, rec.Code,
		"approval must succeed on an authoritative node: %s", rec.Body.String())
	assert.Equal(t, credentialRequestStatusApproved, decodeApproveResponse(t, rec).Status)
}

// Issue #5205 [REQUIRED TEST]: an account created for the same username between the
// approval's existence check and its write is not overwritten.
func TestApproveCredentialRequest_NewAccountCreatedConcurrently_NotOverwritten(t *testing.T) {
	server, race := casRaceServer(t)
	lodged := lodgeTestCredentialRequest(t, server, "approve-tenant-race")

	race.arm("racing-host", func() {
		createApprovalTestAccount(t, server, "racing-host", "approve-tenant-race")
	})
	rec := approveCredentialRequest(t, server, implicitAdminPrincipal("approver-race"), lodged.RequestID,
		ApproveCredentialRequestBody{Fingerprint: lodged.PublicKeyFingerprint, NewAccountUsername: "racing-host"})

	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "ACCOUNT_MODIFIED", errCode(t, rec.Body.Bytes()))
	stored := casStoredAccount(t, server, "racing-host")
	assert.Equal(t, "approve-tenant-race", stored.TenantID)
	assert.NotEmpty(t, stored.EnrollmentLinkHash, "the concurrently created account must survive, not the approval's")
}

// A session whose sticky RootScoped marker outlived its account's root scope (demoted
// account, GlobalScope false) must not satisfy the gate even at AssuranceStrong.
func TestPrincipalHasCertifiedRootScope_SessionWithDemotedAccountRefused(t *testing.T) {
	p := &Principal{ID: "demoted", Assurance: session.AssuranceStrong, AccountBound: true, RootScoped: true, GlobalScope: false}
	assert.False(t, principalHasCertifiedRootScope(p))
	p.GlobalScope = true
	assert.True(t, principalHasCertifiedRootScope(p))
	p.Assurance = session.AssuranceBasic
	assert.False(t, principalHasCertifiedRootScope(p))
}

// [REQUIRED TEST] Issue #5302: a cfg Bearer session carrying the sticky
// sess.RootScoped marker (IssueRootScoped) but bound to an account whose RootScope is
// false — demoted after issuance, or minted from a root-marker cert bound to a non-root
// account — must be refused the root-scope marker even after a step-up to Strong and
// even though the account's own permissions include credential-request:approve.
func TestApproveCredentialRequest_RootScopeMarker_BearerSessionNonRootAccountRefused(t *testing.T) {
	srv := setupTestServer(t)
	bearerCfg := session.DefaultConfig()
	store := session.NewMemStore(bearerCfg, time.Now)
	t.Cleanup(store.Close)
	mgr := session.NewManager(bearerCfg, store, time.Now)
	srv.SetSessionManager(mgr)

	const principalID = "demoted-bearer-op"
	const tenantID = "demoted-bearer-tenant"
	srv.cacheAccount(&account{
		ID: principalID, Username: principalID, TenantID: tenantID, RootScope: false,
		Permissions: []string{"credential-request:approve"},
	})
	ensureAccountHoldsCredential(srv, principalID, tenantID, []byte("cred-"+principalID))

	sess, _, err := mgr.IssueRootScoped(context.Background(), principalID, "cfg-cli", testRootTenantID)
	require.NoError(t, err)
	require.True(t, sess.RootScoped, "sanity: the session carries the sticky root-scope marker")
	_, token, err := mgr.Elevate(context.Background(), sess.ID, []byte("cred-"+principalID), "")
	require.NoError(t, err)

	var captured *Principal
	authed := srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured, _ = r.Context().Value(principalContextKey).(*Principal)
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/credential-requests", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	authed.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotNil(t, captured)
	require.Equal(t, AuthChannelCfgBearer, captured.Channel)
	require.True(t, captured.AccountBound)
	require.True(t, captured.RootScoped, "sanity: the sticky session marker reaches the principal")
	require.False(t, captured.GlobalScope, "sanity: GlobalScope follows the account's RootScope")
	require.False(t, captured.ImplicitAdmin)
	require.GreaterOrEqual(t, captured.Assurance, session.AssuranceStrong)
	require.Contains(t, captured.Permissions, "credential-request:approve")

	assert.False(t, principalHasCertifiedRootScope(captured))

	// Called past requirePermission (the account does hold the permission) so the
	// marker gate itself is what refuses.
	lodged := lodgeTestCredentialRequest(t, srv, tenantID)
	acct := createApprovalTestAccount(t, srv, "owner-demoted-bearer", tenantID)
	approveRec := approveCredentialRequest(t, srv, captured, lodged.RequestID, ApproveCredentialRequestBody{
		Fingerprint:          lodged.PublicKeyFingerprint,
		AccountID:            acct.ID,
		GrantRootScopeMarker: true,
	})
	require.Equal(t, http.StatusForbidden, approveRec.Code, approveRec.Body.String())
	assert.Equal(t, "MARKER_NOT_GRANTABLE", errCode(t, approveRec.Body.Bytes()))
	assert.Contains(t, approveRec.Body.String(), credentialMarkerRootScope)
}
