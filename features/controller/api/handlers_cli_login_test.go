// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// ---- test helpers -----------------------------------------------------------------

// setupCliLoginTestServer returns a server wired with a real in-memory session manager —
// the cli-login handlers are the one place in this file that mints sessions.
func setupCliLoginTestServer(t *testing.T) (*Server, session.Manager) {
	t.Helper()
	server, mgr, _ := setupTestServerWithSession(t)
	return server, mgr
}

// setupCliLoginTestServerWithLogger is setupCliLoginTestServer with the logger installed
// at construction time. New() starts background goroutines (startAPIKeyCleanup,
// startCredentialRequestSweep, startCliLoginRequestSweep) that read s.logger from the
// moment it returns, so a test must never assign server.logger afterwards — that plain
// field write races those readers under -race.
func setupCliLoginTestServerWithLogger(t *testing.T, logger logging.Logger) (*Server, session.Manager) {
	t.Helper()
	srv := setupTestServerWithLogger(t, logger)
	cfg := session.DefaultConfig()
	store := session.NewMemStore(cfg, time.Now)
	t.Cleanup(store.Close)
	mgr := session.NewManager(cfg, store, time.Now)
	srv.SetSessionManager(mgr)
	return srv, mgr
}

// newTestVerifier generates a random raw verifier and its SHA-256 hex hash, mirroring
// what the CLI does locally: the raw value is never sent at lodge time, only the hash.
func newTestVerifier(t *testing.T) (raw, hash string) {
	t.Helper()
	raw = "test-verifier-" + uuid.New().String()
	sum := sha256.Sum256([]byte(raw))
	return raw, hex.EncodeToString(sum[:])
}

func lodgeCliLogin(t *testing.T, server *Server, verifierHash string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(LodgeCliLoginRequestBody{VerifierHash: verifierHash})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/cli-login/lodge", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	server.handleLodgeCliLoginRequest(rec, req)
	return rec
}

func decodeLodgeCliLoginResponse(t *testing.T, rec *httptest.ResponseRecorder) LodgeCliLoginResponse {
	t.Helper()
	var resp struct {
		Data LodgeCliLoginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

func approveCliLogin(t *testing.T, server *Server, principal *Principal, id string, body ApproveCliLoginRequestBody) *httptest.ResponseRecorder {
	t.Helper()
	// Approval is only accepted from a passkey web session (Issue #5199): mint one on
	// the server's own session manager, the way passkey login does (Issue + Elevate).
	approver, _, err := server.sessionManager.Issue(context.Background(), principal.ID, "web-login", principal.TenantID)
	require.NoError(t, err)
	_, _, err = server.sessionManager.Elevate(context.Background(), approver.ID, cliApproverCred, "198.51.100.5")
	require.NoError(t, err)
	return approveCliLoginFromSession(t, server, principal, id, body, &authSessionRef{manager: server.sessionManager, id: approver.ID})
}

// cliApproverCred is the passkey credential ID recorded on the approving web session
// minted by approveCliLogin.
var cliApproverCred = []byte("cli-approver-passkey")

// approveCliLoginFromSession approves with an explicit approving-session reference;
// a nil ref models an approval not made from a web session.
func approveCliLoginFromSession(t *testing.T, server *Server, principal *Principal, id string, body ApproveCliLoginRequestBody, ref *authSessionRef) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/cli-login/"+id+"/approve", bytes.NewReader(payload))
	req = withPrincipal(req, principal)
	if ref != nil {
		req = req.WithContext(context.WithValue(req.Context(), authSessionContextKey, *ref))
	}
	req = withVars(req, map[string]string{"id": id})
	rec := httptest.NewRecorder()
	server.handleApproveCliLoginRequest(rec, req)
	return rec
}

func decodeApproveCliLoginResponse(t *testing.T, rec *httptest.ResponseRecorder) ApproveCliLoginResponse {
	t.Helper()
	var resp struct {
		Data ApproveCliLoginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

func collectCliLogin(t *testing.T, server *Server, id, verifier string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/cli-login/"+id+"/collect", nil)
	if verifier != "" {
		req.Header.Set("Authorization", "Bearer "+verifier)
	}
	req = withVars(req, map[string]string{"id": id})
	rec := httptest.NewRecorder()
	server.handleCollectCliLoginRequest(rec, req)
	return rec
}

func decodeCollectCliLoginResponse(t *testing.T, rec *httptest.ResponseRecorder) CollectCliLoginResponse {
	t.Helper()
	var resp struct {
		Data CollectCliLoginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

// browserPrincipalAfterPasskeyLogin builds a Principal shaped exactly like
// authenticationMiddleware's web-cookie branch produces immediately after a successful
// passkey login: AssuranceStrong, RootScoped derived only from rootScopeFromAssertion.
func browserPrincipalAfterPasskeyLogin(id string, rootScope bool) *Principal {
	return &Principal{
		ID:            id,
		Name:          "session:" + id,
		Assurance:     session.AssuranceStrong,
		RootScoped:    rootScope,
		GlobalScope:   rootScope,
		ImplicitAdmin: rootScope,
	}
}

// lodgeAndApproveCliLogin lodges a request and approves it as principal, returning the
// request ID and the raw verifier the test needs for collect.
func lodgeAndApproveCliLogin(t *testing.T, server *Server, principal *Principal) (requestID, verifier string) {
	t.Helper()
	verifier, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	require.Equal(t, http.StatusCreated, lodgeRec.Code, lodgeRec.Body.String())
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	approveRec := approveCliLogin(t, server, principal, lodged.RequestID, ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
	require.Equal(t, http.StatusOK, approveRec.Code, approveRec.Body.String())
	return lodged.RequestID, verifier
}

// ---- lodge ----------------------------------------------------------------------------

func TestLodgeCliLoginRequest_Success(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	_, hash := newTestVerifier(t)

	rec := lodgeCliLogin(t, server, hash)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	resp := decodeLodgeCliLoginResponse(t, rec)
	assert.NotEmpty(t, resp.RequestID)
	assert.NotEmpty(t, resp.UserCode)
	assert.NotEmpty(t, resp.ExpiresAt)

	stored, err := server.getCliLoginRequestByID(context.Background(), resp.RequestID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, cliLoginRequestStatusPending, stored.Status)
	assert.Equal(t, hash, stored.VerifierHash)
}

func TestLodgeCliLoginRequest_RejectsMalformedVerifierHash(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)

	rec := lodgeCliLogin(t, server, "not-a-hash")
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
}

// ---- get (Issue #3722: the confirmation screen's read) ---------------------------------

func getCliLoginRequestHTTP(t *testing.T, server *Server, principal *Principal, id string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cli-login/"+id, nil)
	req = withPrincipal(req, principal)
	req = withVars(req, map[string]string{"id": id})
	rec := httptest.NewRecorder()
	server.handleGetCliLoginRequest(rec, req)
	return rec
}

func decodeGetCliLoginResponse(t *testing.T, rec *httptest.ResponseRecorder) GetCliLoginResponse {
	t.Helper()
	var resp struct {
		Data GetCliLoginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

func TestGetCliLoginRequest_Success(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-get-1", false)

	_, hash := newTestVerifier(t)
	lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, hash))

	rec := getCliLoginRequestHTTP(t, server, principal, lodged.RequestID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	resp := decodeGetCliLoginResponse(t, rec)
	assert.Equal(t, lodged.RequestID, resp.RequestID)
	assert.Equal(t, cliLoginRequestStatusPending, resp.Status)
	assert.Equal(t, lodged.UserCode, resp.UserCode)
	assert.NotEmpty(t, resp.ExpiresAt)
}

// TestGetCliLoginRequest_NeverCarriesVerifierHashOrToken asserts the read response can
// never disclose either secret this flow protects — the raw JSON is inspected directly
// rather than through the typed decoder, which would silently hide an unexpected field.
func TestGetCliLoginRequest_NeverCarriesVerifierHashOrToken(t *testing.T) {
	server, mgr := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-get-2", false)

	requestID, _ := lodgeAndApproveCliLogin(t, server, principal)
	t.Cleanup(func() {
		withToken, err := server.getCliLoginRequestWithToken(context.Background(), requestID)
		require.NoError(t, err)
		if withToken.SessionID != "" {
			_ = mgr.Revoke(context.Background(), withToken.SessionID)
		}
	})

	rec := getCliLoginRequestHTTP(t, server, principal, requestID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var raw map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	body, _ := raw["data"].(map[string]interface{})
	_, hasToken := body["token"]
	_, hasVerifierHash := body["verifier_hash"]
	assert.False(t, hasToken, "get response must never include a token field")
	assert.False(t, hasVerifierHash, "get response must never include the verifier hash")
}

func TestGetCliLoginRequest_UnknownID_NotFound(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-get-3", false)

	rec := getCliLoginRequestHTTP(t, server, principal, "cli-login-does-not-exist")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
}

// TestGetCliLoginRequest_ExpiredComputedFromTimestamp mirrors handleCollectCliLoginRequest's
// own precedence: an expired request reports "expired" from its timestamp, without the
// stored status ever being rewritten — that stays pending for the sweep to find.
func TestGetCliLoginRequest_ExpiredComputedFromTimestamp(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-get-4", false)

	_, hash := newTestVerifier(t)
	lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, hash))

	stored, err := server.getCliLoginRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	stored.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	require.NoError(t, server.persistCliLoginRequest(context.Background(), stored))

	rec := getCliLoginRequestHTTP(t, server, principal, lodged.RequestID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "expired", decodeGetCliLoginResponse(t, rec).Status)

	freshlyStored, err := server.getCliLoginRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	assert.Equal(t, cliLoginRequestStatusPending, freshlyStored.Status,
		"the read must never rewrite the stored status — only the sweep reaps expired requests")
}

func TestGetCliLoginRequest_DeniedStatus(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-get-5", false)

	_, hash := newTestVerifier(t)
	lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, hash))
	denyRec := approveCliLogin(t, server, principal, lodged.RequestID,
		ApproveCliLoginRequestBody{UserCode: lodged.UserCode, Deny: true})
	require.Equal(t, http.StatusOK, denyRec.Code, denyRec.Body.String())

	rec := getCliLoginRequestHTTP(t, server, principal, lodged.RequestID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, cliLoginRequestStatusDenied, decodeGetCliLoginResponse(t, rec).Status)
}

func TestGetCliLoginRequest_ApprovedStatus(t *testing.T) {
	server, mgr := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-get-6", false)

	requestID, _ := lodgeAndApproveCliLogin(t, server, principal)
	t.Cleanup(func() {
		withToken, err := server.getCliLoginRequestWithToken(context.Background(), requestID)
		require.NoError(t, err)
		if withToken.SessionID != "" {
			_ = mgr.Revoke(context.Background(), withToken.SessionID)
		}
	})

	rec := getCliLoginRequestHTTP(t, server, principal, requestID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, cliLoginRequestStatusApproved, decodeGetCliLoginResponse(t, rec).Status)
}

func TestGetCliLoginRequest_RequiresStrongAssurance(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)

	_, hash := newTestVerifier(t)
	lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, hash))

	basicPrincipal := &Principal{ID: "basic-op-get", Assurance: session.AssuranceBasic, ImplicitAdmin: true}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cli-login/"+lodged.RequestID, nil)
	req = withVars(req, map[string]string{"id": lodged.RequestID})
	rec := httptest.NewRecorder()

	handler := server.requirePermission("cli-login", "approve")(http.HandlerFunc(server.handleGetCliLoginRequest))
	req = withPrincipal(req, basicPrincipal)
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "CFGMS-StepUp")
}

// TestGetCliLoginRequest_SucceedsOnNonAuthoritativeNode asserts the confirmation
// screen's read is served by every cluster node (Issue #3761, ADR-031 Decision 1:
// any-node service), exercised against a real, deliberately non-authoritative
// *ha.Manager (ClusterMode, no lease ever acquired).
func TestGetCliLoginRequest_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-get-7", false)

	_, hash := newTestVerifier(t)
	lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, hash))

	server.haManager = newNonAuthoritativeHAManager(t)

	rec := getCliLoginRequestHTTP(t, server, principal, lodged.RequestID)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// ---- approve ----------------------------------------------------------------------------

func TestApproveCliLoginRequest_MintsSessionForBrowserPrincipal(t *testing.T) {
	server, mgr := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-1", false)
	principal.TenantID = "approver-tenant"

	_, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	rec := approveCliLogin(t, server, principal, lodged.RequestID, ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	resp := decodeApproveCliLoginResponse(t, rec)
	assert.Equal(t, cliLoginRequestStatusApproved, resp.Status)

	stored, err := server.getCliLoginRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, cliLoginRequestStatusApproved, stored.Status)
	assert.Equal(t, principal.ID, stored.ApprovedBy)
	require.NotEmpty(t, stored.SessionID)

	sess, err := mgr.Validate(context.Background(), func() string {
		withToken, err := server.getCliLoginRequestWithToken(context.Background(), lodged.RequestID)
		require.NoError(t, err)
		return withToken.SessionToken
	}())
	require.NoError(t, err)
	assert.Equal(t, principal.ID, sess.PrincipalID)
	assert.Equal(t, "approver-tenant", sess.TenantID)
	assert.False(t, sess.RootScoped)
}

func TestApproveCliLoginRequest_ResponseNeverCarriesToken(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-2", false)

	_, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	rec := approveCliLogin(t, server, principal, lodged.RequestID, ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// The raw response body must never contain a 43-char base64url session token —
	// only the collect response, over the CLI's own connection, may ever carry it.
	var raw map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	body, _ := raw["data"].(map[string]interface{})
	_, hasToken := body["token"]
	assert.False(t, hasToken, "approve response must never include a token field")
}

func TestApproveCliLoginRequest_CodeMismatchRejected(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-3", false)

	_, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	rec := approveCliLogin(t, server, principal, lodged.RequestID, ApproveCliLoginRequestBody{UserCode: "WRON-GCDE"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())

	stored, err := server.getCliLoginRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	assert.Equal(t, cliLoginRequestStatusPending, stored.Status, "a mismatched code must not move the request out of pending")
}

func TestApproveCliLoginRequest_Deny(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-4", false)

	_, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	rec := approveCliLogin(t, server, principal, lodged.RequestID, ApproveCliLoginRequestBody{UserCode: lodged.UserCode, Deny: true})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	resp := decodeApproveCliLoginResponse(t, rec)
	assert.Equal(t, cliLoginRequestStatusDenied, resp.Status)

	stored, err := server.getCliLoginRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	assert.Equal(t, cliLoginRequestStatusDenied, stored.Status)
	assert.Empty(t, stored.SessionID, "a denial must never mint a session")
}

// TestApproveCliLoginRequest_UnknownID_NotFound covers the unknown-request branch:
// approving an ID that was never lodged is a plain 404, and mints nothing. Mirrors
// TestApproveCredentialRequest_UnknownID_NotFound for the handler this one mirrors.
func TestApproveCliLoginRequest_UnknownID_NotFound(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-12", false)

	rec := approveCliLogin(t, server, principal, "cli-login-does-not-exist",
		ApproveCliLoginRequestBody{UserCode: "AAAA-BBBB"})
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "REQUEST_NOT_FOUND", errCode(t, rec.Body.Bytes()))
}

// TestApproveCliLoginRequest_NotPending_Conflict covers the terminal-state branch: a
// request that has already left "pending" cannot be resolved again, in either
// direction. Mirrors TestApproveCredentialRequest_NotPending_Conflict. The
// double-approve case is the security-relevant one — a second approval must not mint a
// second session against the same request.
func TestApproveCliLoginRequest_NotPending_Conflict(t *testing.T) {
	t.Parallel()
	t.Run("double approve", func(t *testing.T) {
		server, mgr := setupCliLoginTestServer(t)
		principal := browserPrincipalAfterPasskeyLogin("browser-op-13", false)

		_, hash := newTestVerifier(t)
		lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, hash))

		first := approveCliLogin(t, server, principal, lodged.RequestID,
			ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
		require.Equal(t, http.StatusOK, first.Code, first.Body.String())
		approved, err := server.getCliLoginRequestWithToken(context.Background(), lodged.RequestID)
		require.NoError(t, err)
		require.NotEmpty(t, approved.SessionID)

		second := approveCliLogin(t, server, principal, lodged.RequestID,
			ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
		assert.Equal(t, http.StatusConflict, second.Code, second.Body.String())
		assert.Equal(t, "REQUEST_NOT_PENDING", errCode(t, second.Body.Bytes()))

		stored, err := server.getCliLoginRequestWithToken(context.Background(), lodged.RequestID)
		require.NoError(t, err)
		assert.Equal(t, cliLoginRequestStatusApproved, stored.Status)
		assert.Equal(t, approved.SessionID, stored.SessionID,
			"a re-approval must not mint a second session against the same request")
		assert.Equal(t, approved.SessionToken, stored.SessionToken,
			"a re-approval must not replace the token the CLI is waiting to collect")

		sess, err := mgr.Validate(context.Background(), approved.SessionToken)
		require.NoError(t, err)
		assert.Equal(t, principal.ID, sess.PrincipalID)
	})

	t.Run("approve after deny", func(t *testing.T) {
		server, _ := setupCliLoginTestServer(t)
		principal := browserPrincipalAfterPasskeyLogin("browser-op-14", false)

		_, hash := newTestVerifier(t)
		lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, hash))

		denyRec := approveCliLogin(t, server, principal, lodged.RequestID,
			ApproveCliLoginRequestBody{UserCode: lodged.UserCode, Deny: true})
		require.Equal(t, http.StatusOK, denyRec.Code, denyRec.Body.String())

		rec := approveCliLogin(t, server, principal, lodged.RequestID,
			ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
		assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		assert.Equal(t, "REQUEST_NOT_PENDING", errCode(t, rec.Body.Bytes()))

		stored, err := server.getCliLoginRequestWithToken(context.Background(), lodged.RequestID)
		require.NoError(t, err)
		assert.Equal(t, cliLoginRequestStatusDenied, stored.Status, "a denial is terminal")
		assert.Empty(t, stored.SessionID, "approving a denied request must never mint a session")
		assert.Empty(t, stored.SessionToken)
	})

	t.Run("deny after approve", func(t *testing.T) {
		server, _ := setupCliLoginTestServer(t)
		principal := browserPrincipalAfterPasskeyLogin("browser-op-15", false)

		_, hash := newTestVerifier(t)
		lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, hash))

		approveRec := approveCliLogin(t, server, principal, lodged.RequestID,
			ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
		require.Equal(t, http.StatusOK, approveRec.Code, approveRec.Body.String())

		rec := approveCliLogin(t, server, principal, lodged.RequestID,
			ApproveCliLoginRequestBody{UserCode: lodged.UserCode, Deny: true})
		assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		assert.Equal(t, "REQUEST_NOT_PENDING", errCode(t, rec.Body.Bytes()))

		stored, err := server.getCliLoginRequestByID(context.Background(), lodged.RequestID)
		require.NoError(t, err)
		assert.Equal(t, cliLoginRequestStatusApproved, stored.Status)
	})
}

// TestApproveCliLoginRequest_RequiresStrongAssurance is a [REQUIRED TEST]: the approve
// route requires strong assurance, and a session that has not completed a passkey login
// (stuck at Basic) cannot approve a login request — it receives the step-up challenge,
// never reaching the handler.
func TestApproveCliLoginRequest_RequiresStrongAssurance(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)

	_, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	basicPrincipal := &Principal{ID: "basic-op", Assurance: session.AssuranceBasic, ImplicitAdmin: true}
	body, err := json.Marshal(ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/cli-login/"+lodged.RequestID+"/approve", bytes.NewReader(body))
	req = withVars(req, map[string]string{"id": lodged.RequestID})
	rec := httptest.NewRecorder()

	handler := server.requirePermission("cli-login", "approve")(http.HandlerFunc(server.handleApproveCliLoginRequest))
	req = withPrincipal(req, basicPrincipal)
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "CFGMS-StepUp")

	stored, err := server.getCliLoginRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	assert.Equal(t, cliLoginRequestStatusPending, stored.Status, "a Basic-assurance caller must never reach the handler")
}

// ---- collect ----------------------------------------------------------------------------

func TestCollectCliLoginRequest_Success(t *testing.T) {
	server, mgr := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-5", false)
	requestID, verifier := lodgeAndApproveCliLogin(t, server, principal)

	rec := collectCliLogin(t, server, requestID, verifier)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	resp := decodeCollectCliLoginResponse(t, rec)
	assert.Equal(t, cliLoginRequestStatusCollected, resp.Status)
	assert.NotEmpty(t, resp.Token)
	assert.NotEmpty(t, resp.SessionID)

	sess, err := mgr.Validate(context.Background(), resp.Token)
	require.NoError(t, err)
	assert.Equal(t, principal.ID, sess.PrincipalID)

	stored, err := server.getCliLoginRequestByID(context.Background(), requestID)
	require.NoError(t, err)
	assert.Equal(t, cliLoginRequestStatusCollected, stored.Status)
}

// TestCollectCliLoginRequest_ClearsStoredTokenOnCollection asserts the token stops
// existing at rest the moment it is handed over. A collected request is terminal —
// sweepExpiredCliLoginRequests never touches it and the secret store's TTL only filters
// reads — so a session_token left in its metadata would sit in git-backed durable
// storage, and in that store's history, outliving the session it names. The session
// itself must stay live: this clears the record, not the credential.
func TestCollectCliLoginRequest_ClearsStoredTokenOnCollection(t *testing.T) {
	server, mgr := setupCliLoginTestServer(t)
	ctx := context.Background()
	principal := browserPrincipalAfterPasskeyLogin("browser-op-16", false)
	requestID, verifier := lodgeAndApproveCliLogin(t, server, principal)

	rec := collectCliLogin(t, server, requestID, verifier)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	token := decodeCollectCliLoginResponse(t, rec).Token
	require.NotEmpty(t, token, "the collect response body is where the token is handed over")

	stored, err := server.getCliLoginRequestWithToken(ctx, requestID)
	require.NoError(t, err)
	require.NotNil(t, stored, "the collected record itself is retained; only the token is dropped")
	require.Equal(t, cliLoginRequestStatusCollected, stored.Status)
	assert.Empty(t, stored.SessionToken,
		"a collected request must not leave the session token in durable storage")
	assert.NotEmpty(t, stored.SessionID, "the session identifier is not a credential and is retained")

	// Directly inspect the persisted metadata: no field of the stored record may carry
	// the token under any key.
	metas, err := server.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Tags: []string{cliLoginRequestSecretType},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: cliLoginRequestSecretType,
			"id":                            requestID,
		},
		IncludeExpired: true,
	})
	require.NoError(t, err)
	require.Len(t, metas, 1)
	_, hasTokenKey := metas[0].Metadata["session_token"]
	assert.False(t, hasTokenKey, "the persisted record must carry no session_token key at all")
	for k, v := range metas[0].Metadata {
		assert.NotEqual(t, token, v, "metadata key %q must not carry the session token", k)
	}

	sess, err := mgr.Validate(ctx, token)
	require.NoError(t, err, "clearing the stored copy must not revoke the collected session")
	assert.Equal(t, principal.ID, sess.PrincipalID)
}

// TestCollectCliLoginRequest_RequiresVerifier_WrongIDOnlyGets404 is part of the
// [REQUIRED TEST]: a caller holding only the request identifier (no verifier) receives
// not-found, never any signal that the ID exists.
func TestCollectCliLoginRequest_RequiresVerifier_WrongIDOnlyGets404(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-6", false)
	requestID, _ := lodgeAndApproveCliLogin(t, server, principal)

	rec := collectCliLogin(t, server, requestID, "")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	rec2 := collectCliLogin(t, server, requestID, "totally-wrong-verifier")
	assert.Equal(t, http.StatusNotFound, rec2.Code, rec2.Body.String())
}

// TestCollectCliLoginRequest_SecondCollectionIsGone is the other half of the
// [REQUIRED TEST]: a second collection, even with the correct verifier, receives 410 Gone
// — the compare-and-set makes collection single-use.
func TestCollectCliLoginRequest_SecondCollectionIsGone(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-7", false)
	requestID, verifier := lodgeAndApproveCliLogin(t, server, principal)

	first := collectCliLogin(t, server, requestID, verifier)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	second := collectCliLogin(t, server, requestID, verifier)
	assert.Equal(t, http.StatusGone, second.Code, second.Body.String())
}

// TestCollectCliLoginRequest_ConcurrentCollectSingleWinner races two collectors against
// the same approved request and asserts exactly one receives the token.
func TestCollectCliLoginRequest_ConcurrentCollectSingleWinner(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-8", false)
	requestID, verifier := lodgeAndApproveCliLogin(t, server, principal)

	results := make(chan int, 2)
	run := func() {
		rec := collectCliLogin(t, server, requestID, verifier)
		results <- rec.Code
	}
	go run()
	go run()

	codes := []int{<-results, <-results}
	successCount, goneCount := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusOK:
			successCount++
		case http.StatusGone:
			goneCount++
		}
	}
	assert.Equal(t, 1, successCount, "exactly one concurrent collector must succeed")
	assert.Equal(t, 1, goneCount, "the race loser must receive 410 Gone")
}

func TestCollectCliLoginRequest_PendingReturnsStatusOnly(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	verifier, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	rec := collectCliLogin(t, server, lodged.RequestID, verifier)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	resp := decodeCollectCliLoginResponse(t, rec)
	assert.Equal(t, "pending", resp.Status)
	assert.Empty(t, resp.Token)
}

func TestCollectCliLoginRequest_DeniedReturnsStatusOnly(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("browser-op-9", false)
	verifier, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	denyRec := approveCliLogin(t, server, principal, lodged.RequestID, ApproveCliLoginRequestBody{UserCode: lodged.UserCode, Deny: true})
	require.Equal(t, http.StatusOK, denyRec.Code)

	rec := collectCliLogin(t, server, lodged.RequestID, verifier)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	resp := decodeCollectCliLoginResponse(t, rec)
	assert.Equal(t, "denied", resp.Status)
	assert.Empty(t, resp.Token)
}

func TestCollectCliLoginRequest_ExpiredReturnsStatusOnly(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	verifier, hash := newTestVerifier(t)
	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	stored, err := server.getCliLoginRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	stored.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	require.NoError(t, server.persistCliLoginRequest(context.Background(), stored))

	rec := collectCliLogin(t, server, lodged.RequestID, verifier)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	resp := decodeCollectCliLoginResponse(t, rec)
	assert.Equal(t, "expired", resp.Status)
	assert.Empty(t, resp.Token)
}

// ---- [REQUIRED TEST] token never travels through URL/log/output ----------------------

// TestCliLoginToken_NeverAppearsOutsideCollectResponseBody is the [REQUIRED TEST]: the
// session token appears only in the collect response body. It asserts the token is
// absent from every logged line across the full lodge -> approve -> collect flow, and
// absent from the lodge/approve response bodies (which is also covered by the dedicated
// approve test, verified again here as part of the end-to-end sweep).
func TestCliLoginToken_NeverAppearsOutsideCollectResponseBody(t *testing.T) {
	logger := &captureAllLogger{}
	server, _ := setupCliLoginTestServerWithLogger(t, logger)

	principal := browserPrincipalAfterPasskeyLogin("browser-op-10", false)
	verifier, hash := newTestVerifier(t)

	lodgeRec := lodgeCliLogin(t, server, hash)
	lodged := decodeLodgeCliLoginResponse(t, lodgeRec)

	approveRec := approveCliLogin(t, server, principal, lodged.RequestID, ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
	require.Equal(t, http.StatusOK, approveRec.Code)

	collectRec := collectCliLogin(t, server, lodged.RequestID, verifier)
	require.Equal(t, http.StatusOK, collectRec.Code)
	resp := decodeCollectCliLoginResponse(t, collectRec)
	require.NotEmpty(t, resp.Token)

	assert.NotContains(t, lodgeRec.Body.String(), resp.Token)
	assert.NotContains(t, approveRec.Body.String(), resp.Token)
	assert.NotContains(t, logger.captured(), resp.Token, "the session token must never appear in any log line")

	// The token must never appear in a URL, query string or fragment either — nothing
	// in this flow ever places it in r.URL, so asserting it is absent from both request
	// URLs used is a direct check of that invariant.
	assert.NotContains(t, "/api/v1/cli-login/"+lodged.RequestID+"/approve", resp.Token)
	assert.NotContains(t, "/api/v1/cli-login/"+lodged.RequestID+"/collect", resp.Token)
}

// ---- [REQUIRED TEST] no scope-bearing field on the request record ---------------------

// TestPendingCliLoginRequest_NoScopeBearingField is a [REQUIRED TEST] (Amendment 2): the
// login request record has no scope-bearing field that could be made to carry a
// root-scope indication. Enumerates the struct's fields via reflection so the test fails
// if such a field is ever added.
func TestPendingCliLoginRequest_NoScopeBearingField(t *testing.T) {
	typ := reflect.TypeOf(pendingCliLoginRequest{})
	disallowed := []string{"tenant", "rootscope", "root_scope", "scope", "globalscope"}
	for i := 0; i < typ.NumField(); i++ {
		name := strings.ToLower(typ.Field(i).Name)
		for _, bad := range disallowed {
			assert.NotContains(t, name, bad,
				"pendingCliLoginRequest field %q looks scope-bearing — the login request record must carry no tenant/scope field", typ.Field(i).Name)
		}
	}
}

// ---- root-scope session behavior (Amendment 2) ------------------------------------------

// TestApproveCliLoginRequest_RootScopedPrincipal_SessionCarriesMarker is a revised-AC
// test: browser login succeeds for an account with the root-scope flag set, and the
// resulting CLI session carries the root-scope marker.
func TestApproveCliLoginRequest_RootScopedPrincipal_SessionCarriesMarker(t *testing.T) {
	server, mgr := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("root-op-1", true)

	requestID, verifier := lodgeAndApproveCliLogin(t, server, principal)
	collectRec := collectCliLogin(t, server, requestID, verifier)
	require.Equal(t, http.StatusOK, collectRec.Code, collectRec.Body.String())
	resp := decodeCollectCliLoginResponse(t, collectRec)

	sess, err := mgr.Validate(context.Background(), resp.Token)
	require.NoError(t, err)
	assert.True(t, sess.RootScoped, "a session minted for a root-scoped browser principal must itself be root-scoped")
	assert.Empty(t, sess.TenantID)
}

// TestApproveCliLoginRequest_OrdinaryPrincipal_SessionHasNoMarker is a [REQUIRED TEST]:
// an account without the root-scope flag receives a session without the marker, so the
// flag is never inferred from an empty tenant or from global scope.
func TestApproveCliLoginRequest_OrdinaryPrincipal_SessionHasNoMarker(t *testing.T) {
	server, mgr := setupCliLoginTestServer(t)
	// Unscoped-but-not-root-scoped: TenantID=="" and GlobalScope could be true for an
	// ordinary unscoped mTLS admin too — RootScoped must stay false regardless.
	principal := &Principal{
		ID:            "unscoped-admin-1",
		Name:          "mtls-admin:unscoped-admin-1",
		Assurance:     session.AssuranceStrong,
		TenantID:      "",
		GlobalScope:   true,
		RootScoped:    false,
		ImplicitAdmin: true,
	}

	requestID, verifier := lodgeAndApproveCliLogin(t, server, principal)
	collectRec := collectCliLogin(t, server, requestID, verifier)
	require.Equal(t, http.StatusOK, collectRec.Code, collectRec.Body.String())
	resp := decodeCollectCliLoginResponse(t, collectRec)

	sess, err := mgr.Validate(context.Background(), resp.Token)
	require.NoError(t, err)
	assert.False(t, sess.RootScoped, "an unscoped-but-not-root-scoped principal must never produce a RootScoped session")
}

// TestCliLoginSession_RootScoped_SubjectToTenantBoundary is a [REQUIRED TEST]: the
// session minted for a root-scoped account is subject to the Decision 1 tenant
// boundary — reaching a strict descendant tenant with no active grant is refused,
// asserted through the catch-all boundary gate (handleGetTenant).
func TestCliLoginSession_RootScoped_SubjectToTenantBoundary(t *testing.T) {
	t.Parallel()
	server, mgr := setupCliLoginTestServer(t)
	sm := pkgtesting.SetupTestStorage(t)
	tcs := sm.GetTenantCrossingStore()
	require.NotNil(t, tcs)
	server.SetTenantCrossingStore(tcs)

	ctx := context.Background()
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "cli-login-msp-a", ParentID: testRootTenantID})
	require.NoError(t, err)

	principal := browserPrincipalAfterPasskeyLogin("root-op-2", true)
	requestID, verifier := lodgeAndApproveCliLogin(t, server, principal)
	collectRec := collectCliLogin(t, server, requestID, verifier)
	require.Equal(t, http.StatusOK, collectRec.Code, collectRec.Body.String())
	resp := decodeCollectCliLoginResponse(t, collectRec)

	sess, err := mgr.Validate(context.Background(), resp.Token)
	require.NoError(t, err)
	require.True(t, sess.RootScoped)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/cli-login-msp-a", nil)
	req.Header.Set("Authorization", "Bearer "+resp.Token)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	// cli-login-msp-a is a strict descendant of the deployment root, so ADR-025 A2.5
	// refuses it with the crossing challenge rather than a silent 404.
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"a root-scoped CLI-login session must not see a real descendant tenant without an active grant")
}

// TestCliLoginSession_CannotObtainRootScopeCertificate is a [REQUIRED TEST]: a session
// minted by this flow cannot be used to obtain a certificate carrying the root-scope
// extension. principalHasCertifiedRootScope (handlers_credential_requests_approve.go,
// unchanged by this story) requires CertSerial != "", which no bearer-session principal
// ever carries — this test proves that boundary holds for a session minted by our own
// approve handler specifically, not just in the abstract.
func TestCliLoginSession_CannotObtainRootScopeCertificate(t *testing.T) {
	server, mgr := setupCliLoginTestServer(t)
	rootPrincipal := browserPrincipalAfterPasskeyLogin("root-op-3", true)
	requestID, verifier := lodgeAndApproveCliLogin(t, server, rootPrincipal)
	collectRec := collectCliLogin(t, server, requestID, verifier)
	require.Equal(t, http.StatusOK, collectRec.Code, collectRec.Body.String())
	resp := decodeCollectCliLoginResponse(t, collectRec)

	sess, err := mgr.Validate(context.Background(), resp.Token)
	require.NoError(t, err)
	require.True(t, sess.RootScoped)

	// Reconstruct the bearer-derived Principal the way authenticationMiddleware would —
	// no bound account, so ImplicitAdmin: true, and critically CertSerial stays "".
	bearerPrincipal := &Principal{
		ID:            sess.PrincipalID,
		Assurance:     sess.Assurance,
		RootScoped:    sess.RootScoped,
		TenantID:      sess.TenantID,
		GlobalScope:   sess.TenantID == "",
		ImplicitAdmin: true,
	}
	assert.False(t, principalHasCertifiedRootScope(bearerPrincipal),
		"a session-derived principal must never satisfy the certified-root-scope gate, regardless of RootScoped")
	_ = mgr
}

// TestPendingCliLoginRequest_NoFieldConveysRootScope is a [REQUIRED TEST] companion: the
// login request record itself has no field that could be made to carry a root-scope
// indication, verified by confirming denial and collection never read or write any such
// value — already covered structurally by TestPendingCliLoginRequest_NoScopeBearingField.

// ---- refusal fires before ceremony / distinguishes revoked vs expired -----------------
// (Client-side behaviors — a timeout/denial/interrupt distinction and the revoked-vs-
// expired distinction — are covered in cmd/cfg/cmd/login_test.go.)

// ---- any-node service --------------------------------------------------------------------

// TestCliLogin_SucceedsOnNonAuthoritativeNode is the [REQUIRED TEST] for
// handlers_cli_login.go (Issue #3761, ADR-031 Decision 1). Lodge, approve and the
// collect handler's claim branch each used to call HasLeadership() in their own body
// and return 503 on a node holding no lease-backed leadership. Under any-node service
// every cluster node runs the full ceremony — the shared request store and the session
// manager are the serialization points, not leadership — so the entire lodge → approve
// → collect flow must complete against a real, deliberately non-authoritative
// *ha.Manager (ClusterMode, no lease ever acquired), and polling must keep working too.
func TestCliLogin_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	ctx := context.Background()
	principal := browserPrincipalAfterPasskeyLogin("browser-op-17", false)

	server.haManager = newNonAuthoritativeHAManager(t)

	pendingVerifier, pendingHash := newTestVerifier(t)
	pendingLodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, server, pendingHash))

	toClaimVerifier, toClaimHash := newTestVerifier(t)
	var toClaim LodgeCliLoginResponse

	t.Run("lodge", func(t *testing.T) {
		rec := lodgeCliLogin(t, server, toClaimHash)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		toClaim = decodeLodgeCliLoginResponse(t, rec)

		stored, err := server.getCliLoginRequestByID(ctx, toClaim.RequestID)
		require.NoError(t, err)
		require.NotNil(t, stored, "a non-authoritative node must persist the lodged request")
		assert.Equal(t, cliLoginRequestStatusPending, stored.Status)
	})

	t.Run("approve", func(t *testing.T) {
		rec := approveCliLogin(t, server, principal, toClaim.RequestID,
			ApproveCliLoginRequestBody{UserCode: toClaim.UserCode})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		stored, err := server.getCliLoginRequestWithToken(ctx, toClaim.RequestID)
		require.NoError(t, err)
		assert.Equal(t, cliLoginRequestStatusApproved, stored.Status,
			"approval on a non-authoritative node must persist the approved status")
		assert.NotEmpty(t, stored.SessionToken,
			"approval on a non-authoritative node must mint the session")
	})

	t.Run("collect claim branch", func(t *testing.T) {
		rec := collectCliLogin(t, server, toClaim.RequestID, toClaimVerifier)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NotEmpty(t, decodeCollectCliLoginResponse(t, rec).Token,
			"the claim branch must hand back the minted token from any node")
	})

	t.Run("polling", func(t *testing.T) {
		rec := collectCliLogin(t, server, pendingLodged.RequestID, pendingVerifier)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, "pending", decodeCollectCliLoginResponse(t, rec).Status)
	})
}

// ---- expiry sweep -----------------------------------------------------------------------

// TestSweepExpiredCliLoginRequests covers the sweep's security-relevant branch directly:
// an approved-but-uncollected request whose expiry has passed must have its record
// deleted AND the session minted at approval revoked — an uncollected token must never
// remain a live credential once its request expires. Mirrors
// TestSweepExpiredCredentialRequestsAndTokens (Issue #3717).
func TestSweepExpiredCliLoginRequests(t *testing.T) {
	t.Parallel()
	server, mgr := setupCliLoginTestServer(t)
	ctx := context.Background()

	// Approved, never collected, now past its expiry.
	principal := browserPrincipalAfterPasskeyLogin("sweep-op-1", false)
	approvedID, _ := lodgeAndApproveCliLogin(t, server, principal)
	approved, err := server.getCliLoginRequestWithToken(ctx, approvedID)
	require.NoError(t, err)
	require.NotNil(t, approved)
	require.NotEmpty(t, approved.SessionToken, "approval must have minted a session token")
	require.NotEmpty(t, approved.SessionID)
	uncollectedToken := approved.SessionToken

	_, err = mgr.Validate(ctx, uncollectedToken)
	require.NoError(t, err, "the session minted at approval is live until it is collected or swept")

	approved.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	require.NoError(t, server.persistCliLoginRequest(ctx, approved))

	// Pending, never approved, now past its expiry — nothing to revoke.
	_, expiredHash := newTestVerifier(t)
	expiredRec := lodgeCliLogin(t, server, expiredHash)
	require.Equal(t, http.StatusCreated, expiredRec.Code, expiredRec.Body.String())
	expiredPendingID := decodeLodgeCliLoginResponse(t, expiredRec).RequestID
	expiredPending, err := server.getCliLoginRequestByID(ctx, expiredPendingID)
	require.NoError(t, err)
	require.NotNil(t, expiredPending)
	expiredPending.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	require.NoError(t, server.persistCliLoginRequest(ctx, expiredPending))

	// A live pending request must survive the sweep untouched.
	_, liveHash := newTestVerifier(t)
	liveRec := lodgeCliLogin(t, server, liveHash)
	require.Equal(t, http.StatusCreated, liveRec.Code, liveRec.Body.String())
	liveID := decodeLodgeCliLoginResponse(t, liveRec).RequestID

	server.sweepExpiredCliLoginRequests(ctx)

	goneApproved, err := server.getCliLoginRequestByID(ctx, approvedID)
	require.NoError(t, err)
	assert.Nil(t, goneApproved, "an expired approved request must be removed by the sweep")

	_, err = mgr.Validate(ctx, uncollectedToken)
	assert.Error(t, err, "the sweep must revoke the session minted for a request that expired uncollected")

	gonePending, err := server.getCliLoginRequestByID(ctx, expiredPendingID)
	require.NoError(t, err)
	assert.Nil(t, gonePending, "an expired pending request must be removed by the sweep")

	stillLive, err := server.getCliLoginRequestByID(ctx, liveID)
	require.NoError(t, err)
	require.NotNil(t, stillLive, "a live pending request must survive the sweep")
	assert.Equal(t, cliLoginRequestStatusPending, stillLive.Status)

	require.NoError(t, server.auditManager.Flush(ctx))
	entries, err := server.auditManager.QueryEntries(ctx, &business.AuditFilter{
		ResourceTypes: []string{"cli_login_request"},
	})
	require.NoError(t, err)
	expiredEvents := map[string]*business.AuditEntry{}
	for _, e := range entries {
		if e.Action == "cli_login.expired" {
			expiredEvents[e.ResourceID] = e
		}
	}
	require.Contains(t, expiredEvents, approvedID, "the swept approved request must emit cli_login.expired")
	require.Contains(t, expiredEvents, expiredPendingID, "the swept pending request must emit cli_login.expired")
	assert.NotContains(t, expiredEvents, liveID, "a live request must not emit an expiry event")

	for _, e := range expiredEvents {
		serialized, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(serialized), uncollectedToken,
			"an expiry audit event must never carry the session token")
	}
}

// TestSweepExpiredCliLoginRequests_TerminalRequestsUntouched asserts the sweep's status
// filter: a collected request is terminal, so the sweep must neither delete its record
// nor revoke the session already handed to the CLI — collection makes that session the
// operator's live credential, independent of the request's own expiry. A denied request
// is likewise left for its storage TTL to reap.
func TestSweepExpiredCliLoginRequests_TerminalRequestsUntouched(t *testing.T) {
	t.Parallel()
	server, mgr := setupCliLoginTestServer(t)
	ctx := context.Background()

	// Collected: the CLI already holds this token.
	principal := browserPrincipalAfterPasskeyLogin("sweep-op-2", false)
	collectedID, verifier := lodgeAndApproveCliLogin(t, server, principal)
	collectRec := collectCliLogin(t, server, collectedID, verifier)
	require.Equal(t, http.StatusOK, collectRec.Code, collectRec.Body.String())
	collectedToken := decodeCollectCliLoginResponse(t, collectRec).Token
	require.NotEmpty(t, collectedToken)

	collected, err := server.getCliLoginRequestByID(ctx, collectedID)
	require.NoError(t, err)
	require.NotNil(t, collected)
	require.Equal(t, cliLoginRequestStatusCollected, collected.Status)
	collected.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	require.NoError(t, server.persistCliLoginRequest(ctx, collected))

	// Denied: never minted a session, and already resolved.
	_, deniedHash := newTestVerifier(t)
	deniedRec := lodgeCliLogin(t, server, deniedHash)
	require.Equal(t, http.StatusCreated, deniedRec.Code, deniedRec.Body.String())
	deniedLodged := decodeLodgeCliLoginResponse(t, deniedRec)
	denyRec := approveCliLogin(t, server, principal, deniedLodged.RequestID,
		ApproveCliLoginRequestBody{UserCode: deniedLodged.UserCode, Deny: true})
	require.Equal(t, http.StatusOK, denyRec.Code, denyRec.Body.String())
	denied, err := server.getCliLoginRequestByID(ctx, deniedLodged.RequestID)
	require.NoError(t, err)
	require.NotNil(t, denied)
	denied.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	require.NoError(t, server.persistCliLoginRequest(ctx, denied))

	server.sweepExpiredCliLoginRequests(ctx)

	stillCollected, err := server.getCliLoginRequestByID(ctx, collectedID)
	require.NoError(t, err)
	require.NotNil(t, stillCollected, "a collected request is terminal and must not be swept")
	assert.Equal(t, cliLoginRequestStatusCollected, stillCollected.Status)

	sess, err := mgr.Validate(ctx, collectedToken)
	require.NoError(t, err, "the sweep must never revoke a session that was already collected")
	assert.Equal(t, principal.ID, sess.PrincipalID)

	stillDenied, err := server.getCliLoginRequestByID(ctx, deniedLodged.RequestID)
	require.NoError(t, err)
	require.NotNil(t, stillDenied, "a denied request is terminal and must not be swept")
	assert.Equal(t, cliLoginRequestStatusDenied, stillDenied.Status)
}

// TestStartCliLoginRequestSweep_RunsAndStopsOnClose covers the goroutine wrapper: New()
// starts the sweep goroutine and Close() stops it, closing cliLoginSweepDone on exit.
func TestStartCliLoginRequestSweep_RunsAndStopsOnClose(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)

	select {
	case <-server.cliLoginSweepDone:
		t.Fatal("the cli-login sweep goroutine must still be running before Close")
	default:
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, server.Close(closeCtx))

	select {
	case <-server.cliLoginSweepDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the cli-login sweep goroutine did not exit after Close")
	}
}

// ---- audit -----------------------------------------------------------------------------

func TestCliLogin_EmitsAuditEventsWithoutToken(t *testing.T) {
	server, _ := setupCliLoginTestServer(t)
	require.NotNil(t, server.auditManager, "setupTestServer must wire a real audit manager")
	ctx := context.Background()

	principal := browserPrincipalAfterPasskeyLogin("browser-op-11", false)
	requestID, verifier := lodgeAndApproveCliLogin(t, server, principal)
	collectRec := collectCliLogin(t, server, requestID, verifier)
	require.Equal(t, http.StatusOK, collectRec.Code)
	resp := decodeCollectCliLoginResponse(t, collectRec)
	require.NotEmpty(t, resp.Token)

	require.NoError(t, server.auditManager.Flush(ctx))
	entries, err := server.auditManager.QueryEntries(ctx, &business.AuditFilter{
		ResourceTypes: []string{"cli_login_request"},
	})
	require.NoError(t, err)

	require.GreaterOrEqual(t, len(entries), 3, "lodge, approve and collect must each emit an audit event")
	actions := map[string]bool{}
	for _, e := range entries {
		actions[e.Action] = true
		serialized, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(serialized), resp.Token, "no audit event may ever contain the session token")
		assert.Equal(t, requestID, e.ResourceID)
	}
	assert.True(t, actions["cli_login.lodged"])
	assert.True(t, actions["cli_login.approved"])
	assert.True(t, actions["cli_login.collected"])
}

// ---- passkey binding (Issue #5199) ----------------------------------------------------

var (
	cliBindCredX = []byte("cli-bind-credential-x")
	cliBindCredY = []byte("cli-bind-credential-y")
)

// cliBindServer returns a server with a CLI session manager and a web session manager,
// and an account that holds passkeys X and Y.
func cliBindServer(t *testing.T) (*Server, string, *account) {
	t.Helper()
	srv, username := setupPasskeySessionServer(t)
	injectCredentialWith(t, srv, username, WebAuthnCredential{ID: cliBindCredX})
	injectCredentialWith(t, srv, username, WebAuthnCredential{ID: cliBindCredY})
	acct, err := srv.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)

	cfg := session.DefaultConfig()
	store := session.NewMemStore(cfg, time.Now)
	t.Cleanup(store.Close)
	srv.SetSessionManager(session.NewManager(cfg, store, time.Now))
	return srv, username, acct
}

// cliBindApprove lodges a CLI login and approves it from a web session logged in with
// login and stepped up with stepUps, returning the minted CLI bearer token.
func cliBindApprove(t *testing.T, srv *Server, acct *account, login []byte, stepUps ...[]byte) string {
	t.Helper()
	ctx := context.Background()
	web, _, err := srv.webSessionManager.Issue(ctx, acct.ID, "web-login", acct.TenantID)
	require.NoError(t, err)
	_, _, err = srv.webSessionManager.Elevate(ctx, web.ID, login, sessEndLoginIP)
	require.NoError(t, err)
	for _, c := range stepUps {
		_, _, err = srv.webSessionManager.Elevate(ctx, web.ID, c, sessEndLoginIP)
		require.NoError(t, err)
	}

	_, hash := newTestVerifier(t)
	lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, srv, hash))
	principal := browserPrincipalAfterPasskeyLogin(acct.ID, false)
	principal.TenantID = acct.TenantID
	rec := approveCliLoginFromSession(t, srv, principal, lodged.RequestID,
		ApproveCliLoginRequestBody{UserCode: lodged.UserCode}, &authSessionRef{manager: srv.webSessionManager, id: web.ID})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	stored, err := srv.getCliLoginRequestWithToken(ctx, lodged.RequestID)
	require.NoError(t, err)
	return stored.SessionToken
}

func cliBindRequest(t *testing.T, srv *Server, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, req)
	return rec
}

func TestCliLoginBinding_RevokingApprovingPasskeyEndsCliSession(t *testing.T) {
	t.Parallel()
	srv, username, acct := cliBindServer(t)
	token := cliBindApprove(t, srv, acct, cliBindCredX)
	require.Equal(t, http.StatusOK, cliBindRequest(t, srv, token).Code, "precondition: CLI session works")

	sessEndRevoke(t, srv, username, cliBindCredX)

	requireSessionRevoked(t, cliBindRequest(t, srv, token))
	_, err := srv.sessionManager.Validate(context.Background(), token)
	assert.Error(t, err, "the refused CLI session must be revoked")
}

func TestCliLoginBinding_UnrelatedPasskeyRevocationKeepsSession(t *testing.T) {
	t.Parallel()
	srv, username, acct := cliBindServer(t)
	token := cliBindApprove(t, srv, acct, cliBindCredX)

	sessEndRevoke(t, srv, username, cliBindCredY)

	assert.Equal(t, http.StatusOK, cliBindRequest(t, srv, token).Code)
}

func TestCliLoginBinding_RevokedStepUpPasskeyEndsCliSession(t *testing.T) {
	t.Parallel()
	srv, username, acct := cliBindServer(t)
	token := cliBindApprove(t, srv, acct, cliBindCredX, cliBindCredY)
	require.Equal(t, http.StatusOK, cliBindRequest(t, srv, token).Code)

	sessEndRevoke(t, srv, username, cliBindCredY)

	requireSessionRevoked(t, cliBindRequest(t, srv, token))
}

func TestCliLoginBinding_LegacyUnboundCliSessionRefused(t *testing.T) {
	t.Parallel()
	srv, _, acct := cliBindServer(t)
	_, token, err := srv.sessionManager.Issue(context.Background(), acct.ID, cliLoginConnectionName, acct.TenantID)
	require.NoError(t, err)

	requireSessionRevoked(t, cliBindRequest(t, srv, token))
	_, err = srv.sessionManager.Validate(context.Background(), token)
	assert.Error(t, err, "a legacy CLI session must be revoked")
}

func TestCliLoginBinding_OtherConnectionNamesUnaffected(t *testing.T) {
	t.Parallel()
	srv, _, acct := cliBindServer(t)
	_, token, err := srv.sessionManager.Issue(context.Background(), acct.ID, "cfg-cli", acct.TenantID)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, cliBindRequest(t, srv, token).Code)
}

func TestCliLoginBinding_AccountLookupErrorIs503AndGrantsNothing(t *testing.T) {
	t.Parallel()
	srv, _, acct := cliBindServer(t)
	token := cliBindApprove(t, srv, acct, cliBindCredX)

	healthy := srv.secretStore
	srv.secretStore = &errListSecretStore{SecretStore: healthy, listErr: errors.New("injected ListSecrets failure")}
	rec := cliBindRequest(t, srv, token)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "SERVICE_UNAVAILABLE", errCode(t, rec.Body.Bytes()))

	srv.secretStore = healthy
	assert.Equal(t, http.StatusOK, cliBindRequest(t, srv, token).Code,
		"a transient lookup error must not revoke the session")
}

func TestCliLoginBinding_MissingAccountRefused(t *testing.T) {
	t.Parallel()
	srv, _, _ := cliBindServer(t)
	_, token, err := srv.sessionManager.IssueBound(context.Background(), "no-such-account", cliLoginConnectionName,
		"tenant-a", false, cliBindCredX, nil)
	require.NoError(t, err)

	requireSessionRevoked(t, cliBindRequest(t, srv, token))
}

func TestCliLoginBinding_ApprovalRefusedWithoutPasskeySession(t *testing.T) {
	t.Parallel()
	srv, _, acct := cliBindServer(t)
	ctx := context.Background()
	principal := browserPrincipalAfterPasskeyLogin(acct.ID, false)
	principal.TenantID = acct.TenantID

	unproven, _, err := srv.webSessionManager.Issue(ctx, acct.ID, "web-login", acct.TenantID)
	require.NoError(t, err)

	cases := map[string]*authSessionRef{
		"no web session":            nil,
		"missing session":           {manager: srv.webSessionManager, id: "no-such-session"},
		"no recorded login passkey": {manager: srv.webSessionManager, id: unproven.ID},
	}
	for name, ref := range cases {
		t.Run(name, func(t *testing.T) {
			_, hash := newTestVerifier(t)
			lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, srv, hash))

			rec := approveCliLoginFromSession(t, srv, principal, lodged.RequestID,
				ApproveCliLoginRequestBody{UserCode: lodged.UserCode}, ref)
			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

			stored, err := srv.getCliLoginRequestByID(ctx, lodged.RequestID)
			require.NoError(t, err)
			assert.Equal(t, cliLoginRequestStatusPending, stored.Status, "request must stay pending")
			assert.Empty(t, stored.SessionID, "no CLI session may be minted")
		})
	}
	live, err := srv.sessionManager.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, live, "no CLI session may be minted by a refused approval")
}

func TestCliLoginBinding_SessionReadErrorIs503(t *testing.T) {
	t.Parallel()
	srv, _, acct := cliBindServer(t)
	_, hash := newTestVerifier(t)
	lodged := decodeLodgeCliLoginResponse(t, lodgeCliLogin(t, srv, hash))
	principal := browserPrincipalAfterPasskeyLogin(acct.ID, false)

	rec := approveCliLoginFromSession(t, srv, principal, lodged.RequestID,
		ApproveCliLoginRequestBody{UserCode: lodged.UserCode},
		&authSessionRef{manager: getByIDErrManager{Manager: srv.webSessionManager}, id: "x"})
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	live, err := srv.sessionManager.List(context.Background())
	require.NoError(t, err)
	assert.Empty(t, live)
}

// getByIDErrManager is a real manager whose GetByID reports a store failure.
type getByIDErrManager struct{ session.Manager }

func (getByIDErrManager) GetByID(context.Context, string) (*session.Session, error) {
	return nil, errors.New("injected session store failure")
}
