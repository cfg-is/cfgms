// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #2993: tests for passkey-only web login/logout, pre-session CSRF on begin,
// session-bound CSRF middleware, and sanitized audit events (ADR-018 §3, ADR-021 §3).
//
// All success-path tests drive the handlers directly using W3C NoneES256 spec vectors
// (see handlers_webauthn_elevate_test.go) injected into s.passkeyLoginSessions so we
// can deterministically control the challenge without calling handlePasskeyLoginBegin.
// No mocks; all WebAuthn verification runs through the real go-webauthn library.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// --- helpers ---

// setupPasskeySessionServer creates a server with WebAuthn configured for the
// NoneES256 spec-vector RP, a web session manager, and the spec-vector credential
// injected into the test account. Use this for tests that need a successful login.
func setupPasskeySessionServer(t *testing.T) (*Server, string) {
	t.Helper()
	server, username := setupWebAuthnServer(t, svAuthRPID, []string{svAuthOrigin})

	webCfg := session.Config{
		IdleTimeout:     60 * time.Minute,
		AbsoluteTimeout: 12 * time.Hour,
		GraceWindow:     30 * time.Second,
	}
	store := session.NewMemStore(webCfg, time.Now)
	t.Cleanup(store.Close)
	server.SetWebSessionManager(session.NewManager(webCfg, store, time.Now))

	credIDBytes, err := hex.DecodeString(svAuthCredentialIDHex)
	require.NoError(t, err)
	pubKeyBytes, err := hex.DecodeString(svAuthPublicKeyHex)
	require.NoError(t, err)
	injectCredentialWithPublicKey(t, server, username, credIDBytes, pubKeyBytes, 0)

	return server, username
}

// doPasskeyLogin drives a complete passkey-login finish using the NoneES256 spec vectors.
// It injects a passkeyLoginSession directly (bypassing begin), then calls
// handlePasskeyLoginFinish. Callers can pass an existingSession token to verify
// session-fixation revocation.
//
// The injected session is always discoverable (UserID = nil, AllowedCredentialIDs = nil),
// matching the always-discoverable begin flow (Issue #2993). The assertion includes
// userHandle = acct.ID so that FinishDiscoverableLogin can resolve the account.
func doPasskeyLogin(t *testing.T, srv *Server, username, existingSession string) *httptest.ResponseRecorder {
	t.Helper()
	acct, lookupErr := srv.getAccount(context.Background(), username)
	require.NoError(t, lookupErr)
	require.NotNil(t, acct, "account %q must exist before passkey login", username)
	return doPasskeyLoginAs(t, srv, username, acct.ID, existingSession)
}

// doPasskeyLoginAs is doPasskeyLogin with the assertion's userHandle set to accountID,
// so a login can be attempted for an account that no longer exists.
func doPasskeyLoginAs(t *testing.T, srv *Server, username, accountID, existingSession string) *httptest.ResponseRecorder {
	t.Helper()

	credIDBytes, err := hex.DecodeString(svAuthCredentialIDHex)
	require.NoError(t, err)
	challengeBytes, err := hex.DecodeString(svAuthChallengeHex)
	require.NoError(t, err)
	authDataBytes, err := hex.DecodeString(svAuthAuthDataHex)
	require.NoError(t, err)
	clientDataJSONBytes, err := hex.DecodeString(svAuthClientDataJSONHex)
	require.NoError(t, err)
	sigBytes, err := hex.DecodeString(svAuthSignatureHex)
	require.NoError(t, err)

	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes)
	// Discoverable session: UserID = nil (required by FinishDiscoverableLogin).
	sd := webauthn.SessionData{
		Challenge:        challenge,
		RelyingPartyID:   svAuthRPID,
		UserVerification: protocol.VerificationPreferred,
		Expires:          time.Now().Add(10 * time.Minute),
	}

	ceremonyID, genErr := generateCeremonyID()
	require.NoError(t, genErr)
	srv.passkeyLoginSessions.Store(ceremonyID, &passkeyLoginSession{
		data:         sd,
		expires:      time.Now().Add(passkeyLoginCeremonyMaxAge * time.Second),
		accountID:    username,
		discoverable: true,
	})

	// Include userHandle so FinishDiscoverableLogin can resolve the account by UUID.
	body := bytes.NewReader(webauthntest.RawAssertionBody(credIDBytes, authDataBytes, clientDataJSONBytes, sigBytes, []byte(accountID)))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", body)
	req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: ceremonyID})
	if existingSession != "" {
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: existingSession})
	}
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)
	return rec
}

// doPasskeyLoginBegin calls handlePasskeyLoginBegin directly with the given pre-session
// CSRF token (both cookie and header). If csrfToken is empty, neither is sent.
func doPasskeyLoginBegin(t *testing.T, srv *Server, csrfToken, username string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyBytes []byte
	if username != "" {
		var err error
		bodyBytes, err = json.Marshal(PasskeyLoginBeginRequest{Username: username})
		require.NoError(t, err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	if csrfToken != "" {
		req.Header.Set(headerCSRFToken, csrfToken)
		req.AddCookie(&http.Cookie{Name: cookieCSRFPre, Value: csrfToken})
	}
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginBegin(rec, req)
	return rec
}

// doCSRF calls GET /api/v1/web/csrf and returns the pre-session CSRF cookie value.
func doCSRF(t *testing.T, srv *Server) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/web/csrf", nil)
	rec := httptest.NewRecorder()
	srv.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, "GET /csrf body: %s", rec.Body.String())

	var tok string
	for _, c := range readSetCookies(t, rec) {
		if c.Name == cookieCSRFPre {
			tok = c.Value
			break
		}
	}
	require.NotEmpty(t, tok, "GET /csrf must set %s cookie", cookieCSRFPre)
	return tok
}

// extractCookie returns the named cookie value from the Set-Cookie response headers.
func extractCookie(rec *httptest.ResponseRecorder, name string) string {
	for _, c := range readSetCookies(nil, rec) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// readSetCookies parses Set-Cookie headers from the recorder response.
func readSetCookies(_ *testing.T, rec *httptest.ResponseRecorder) []*http.Cookie {
	resp := &http.Response{Header: rec.Result().Header}
	return resp.Cookies()
}

// doLogout sends POST /api/v1/web/logout with the session + CSRF cookies and header.
func doLogout(t *testing.T, srv *Server, sessionTok, csrfTok string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/logout", nil)
	req.Header.Set(headerCSRFToken, csrfTok)
	req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: sessionTok})
	req.AddCookie(&http.Cookie{Name: cookieCSRFSession, Value: csrfTok})
	rec := httptest.NewRecorder()
	srv.router.ServeHTTP(rec, req)
	return rec
}

// --- tests ---

func TestWebSessionEnforcesAccountPermissionsAndTenantScope(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)
	acct, err := srv.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)
	acct.Permissions = []string{"steward:list"}
	// Persist the permission grant to the store so that the Issue #3311 re-verify
	// path in getAccount/getAccountByID reads the updated value from disk.
	require.NoError(t, srv.persistAccount(context.Background(), acct, "test"))
	srv.cacheAccount(acct)

	loginRec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, loginRec.Code, "login failed: %s", loginRec.Body.String())
	sessionToken := extractCookie(loginRec, cookieWebSession)
	require.NotEmpty(t, sessionToken)

	allowedReq := httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil)
	allowedReq.AddCookie(&http.Cookie{Name: cookieWebSession, Value: sessionToken})
	allowedRec := httptest.NewRecorder()
	srv.router.ServeHTTP(allowedRec, allowedReq)
	assert.Equal(t, http.StatusOK, allowedRec.Code,
		"account's explicit steward:list grant should be honored: %s", allowedRec.Body.String())

	deniedReq := httptest.NewRequest(http.MethodGet, "/api/v1/rbac/permissions", nil)
	deniedReq.AddCookie(&http.Cookie{Name: cookieWebSession, Value: sessionToken})
	deniedRec := httptest.NewRecorder()
	srv.router.ServeHTTP(deniedRec, deniedReq)
	assert.Equal(t, http.StatusForbidden, deniedRec.Code,
		"strong human assurance must not grant permissions absent from the web account: %s", deniedRec.Body.String())

	var response ErrorResponse
	require.NoError(t, json.NewDecoder(deniedRec.Body).Decode(&response))
	require.NotNil(t, response.Error)
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", response.Error.Code)
}

// TestPasskeyLogin_SuccessSetsBothCookies verifies that a valid passkey assertion sets
// cfgms_session (HttpOnly) and cfgms_csrf (non-HttpOnly), the body contains no token
// (security A5.5), the ceremony and pre-CSRF cookies are cleared, and the session
// is immediately AssuranceStrong (ADR-021 Decision 3).
func TestPasskeyLogin_SuccessSetsBothCookies(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)
	rec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, rec.Code, "login body: %s", rec.Body.String())

	cookieMap := make(map[string]*http.Cookie)
	for _, c := range readSetCookies(nil, rec) {
		cookieMap[c.Name] = c
	}

	// cfgms_session: HttpOnly, Secure, SameSite=Strict.
	sess, ok := cookieMap[cookieWebSession]
	require.True(t, ok, "cfgms_session must be set")
	assert.True(t, sess.HttpOnly, "cfgms_session must be HttpOnly")
	assert.True(t, sess.Secure, "cfgms_session must be Secure")
	assert.Equal(t, http.SameSiteStrictMode, sess.SameSite)
	assert.NotEmpty(t, sess.Value)

	// cfgms_csrf: NOT HttpOnly (JS must read it to set X-CSRF-Token), Secure, Strict.
	csrf, ok := cookieMap[cookieCSRFSession]
	require.True(t, ok, "cfgms_csrf must be set")
	assert.False(t, csrf.HttpOnly, "cfgms_csrf must NOT be HttpOnly (JS reads it)")
	assert.True(t, csrf.Secure)
	assert.Equal(t, http.SameSiteStrictMode, csrf.SameSite)
	assert.NotEmpty(t, csrf.Value)

	// Ceremony and pre-CSRF cookies must be cleared.
	if ceremony, ok := cookieMap[cookiePasskeyCeremony]; ok {
		assert.LessOrEqual(t, ceremony.MaxAge, 0, "ceremony cookie must be cleared on success")
	}
	if pre, ok := cookieMap[cookieCSRFPre]; ok {
		assert.LessOrEqual(t, pre.MaxAge, 0, "pre-CSRF cookie must be cleared on success")
	}

	// Response body must not contain session or CSRF tokens (security A5.5).
	body := rec.Body.String()
	assert.NotContains(t, body, sess.Value, "response body must not contain the session token")
	assert.NotContains(t, body, csrf.Value, "response body must not contain the CSRF token")

	// The issued session must validate as AssuranceStrong (ADR-021 Decision 3).
	srv.mu.RLock()
	mgr := srv.webSessionManager
	srv.mu.RUnlock()
	webSess, err := mgr.Validate(context.Background(), sess.Value)
	require.NoError(t, err)
	assert.Equal(t, session.AssuranceStrong, webSess.Assurance,
		"session must be AssuranceStrong immediately after passkey login")
}

// TestPasskeyLogin_ResponseCarriesExpiresAt verifies the finish response
// exposes a future expires_at equal to the issued session's absolute expiry.
func TestPasskeyLogin_ResponseCarriesExpiresAt(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)
	rec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	var env struct {
		Data PasskeyLoginFinishResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	assert.Contains(t, rec.Body.String(), `"expires_at"`)
	assert.True(t, env.Data.ExpiresAt.After(time.Now()), "expires_at must be in the future")

	var sessCookie string
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieWebSession {
			sessCookie = c.Value
		}
	}
	require.NotEmpty(t, sessCookie)
	srv.mu.RLock()
	mgr := srv.webSessionManager
	srv.mu.RUnlock()
	webSess, err := mgr.Validate(context.Background(), sessCookie)
	require.NoError(t, err)
	assert.True(t, webSess.AbsoluteExpiresAt.Equal(env.Data.ExpiresAt),
		"expires_at %s must equal session AbsoluteExpiresAt %s", env.Data.ExpiresAt, webSess.AbsoluteExpiresAt)
}

// TestPasskeyLogin_ResponseCarriesTenantScope verifies that the finish response
// body exposes tenant_id and root_scope. Both the tenant-scoped and root-scoped
// shapes are asserted (Issue #2919).
func TestPasskeyLogin_ResponseCarriesTenantScope(t *testing.T) {
	t.Parallel()
	decodeScope := func(t *testing.T, rec *httptest.ResponseRecorder) (string, bool) {
		t.Helper()
		var env struct {
			Data PasskeyLoginFinishResponse `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env), "body: %s", rec.Body.String())
		require.True(t, env.Data.OK, "response must report ok=true")
		return env.Data.TenantID, env.Data.RootScope
	}

	t.Run("tenant-scoped account returns tenant_id and root_scope=false", func(t *testing.T) {
		srv, username := setupPasskeySessionServer(t)
		rec := doPasskeyLogin(t, srv, username, "")
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		// setupWebAuthnServer creates accounts without a tenant; check from the account.
		acct, err := srv.getAccount(context.Background(), username)
		require.NoError(t, err)
		tenantID, rootScope := decodeScope(t, rec)
		assert.Equal(t, acct.TenantID, tenantID)
		assert.False(t, rootScope, "tenant-scoped login must report root_scope=false")
	})

	t.Run("root-scoped account returns empty tenant_id and root_scope=true", func(t *testing.T) {
		srv, _ := setupPasskeySessionServer(t)
		const rootUser = "root-passkey-user"
		rec := postAccount(t, srv, testAdminPrincipal(), AccountRequest{
			Username:  rootUser,
			RootScope: true,
		})
		require.Equal(t, http.StatusCreated, rec.Code, "root account setup: %s", rec.Body.String())

		credIDBytes, err := hex.DecodeString(svAuthCredentialIDHex)
		require.NoError(t, err)
		pubKeyBytes, err := hex.DecodeString(svAuthPublicKeyHex)
		require.NoError(t, err)
		injectCredentialWithPublicKey(t, srv, rootUser, credIDBytes, pubKeyBytes, 0)

		loginRec := doPasskeyLogin(t, srv, rootUser, "")
		require.Equal(t, http.StatusOK, loginRec.Code, "body: %s", loginRec.Body.String())
		tenantID, rootScope := decodeScope(t, loginRec)
		assert.Equal(t, testRootTenantID, tenantID, "a root-scoped login returns the root tenant it is bound to (Issue #4665)")
		assert.True(t, rootScope, "root-scoped login must report root_scope=true")
	})
}

// TestPasskeyLogin_PreSessionCSRFRequired verifies that begin returns 403 when
// the pre-session CSRF double-submit check fails (cookie absent, header absent,
// or header value mismatched). SameSite=Strict on the ceremony cookie handles
// the finish endpoint; no CSRF check is performed there.
func TestPasskeyLogin_PreSessionCSRFRequired(t *testing.T) {
	srv, _ := setupPasskeySessionServer(t)

	t.Run("no CSRF cookie or header", func(t *testing.T) {
		rec := doPasskeyLoginBegin(t, srv, "" /* no token */, "")
		assert.Equal(t, http.StatusForbidden, rec.Code, "absent CSRF must yield 403")
		assert.Contains(t, rec.Body.String(), "CSRF")
	})

	t.Run("CSRF cookie present but no header", func(t *testing.T) {
		csrfToken := doCSRF(t, srv)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
		req.AddCookie(&http.Cookie{Name: cookieCSRFPre, Value: csrfToken})
		// no X-CSRF-Token header
		rec := httptest.NewRecorder()
		srv.handlePasskeyLoginBegin(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, "missing header must yield 403")
	})

	t.Run("CSRF cookie with mismatched header", func(t *testing.T) {
		csrfToken := doCSRF(t, srv)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
		req.Header.Set(headerCSRFToken, "tampered-csrf-value")
		req.AddCookie(&http.Cookie{Name: cookieCSRFPre, Value: csrfToken})
		rec := httptest.NewRecorder()
		srv.handlePasskeyLoginBegin(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, "mismatched CSRF must yield 403")
	})

	t.Run("valid CSRF passes the gate", func(t *testing.T) {
		csrfToken := doCSRF(t, srv)
		rec := doPasskeyLoginBegin(t, srv, csrfToken, "")
		// Without a username, begins a discoverable ceremony → 200 with challenge JSON.
		assert.Equal(t, http.StatusOK, rec.Code, "valid CSRF must pass the gate; body: %s", rec.Body.String())
		// A ceremony cookie must be set.
		var found bool
		for _, c := range readSetCookies(nil, rec) {
			if c.Name == cookiePasskeyCeremony {
				found = true
				assert.True(t, c.HttpOnly, "ceremony cookie must be HttpOnly")
				assert.True(t, c.Secure, "ceremony cookie must be Secure")
				assert.Equal(t, http.SameSiteStrictMode, c.SameSite)
				assert.Equal(t, passkeyLoginCeremonyMaxAge, c.MaxAge)
			}
		}
		assert.True(t, found, "begin must set cfgms_passkey_ceremony cookie on success")
	})
}

// TestPasskeyLogin_SessionFixation verifies that:
// (a) Two successful logins produce distinct session tokens.
// (b) A cfgms_session cookie from before a new login is revoked (session-fixation defence).
func TestPasskeyLogin_SessionFixation(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)

	rec1 := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, rec1.Code, "first login body: %s", rec1.Body.String())
	tok1 := extractCookie(rec1, cookieWebSession)
	require.NotEmpty(t, tok1, "first login must set cfgms_session")

	// Second login carries tok1 in the session cookie → handler must revoke it.
	rec2 := doPasskeyLogin(t, srv, username, tok1)
	require.Equal(t, http.StatusOK, rec2.Code, "second login body: %s", rec2.Body.String())
	tok2 := extractCookie(rec2, cookieWebSession)
	require.NotEmpty(t, tok2, "second login must set cfgms_session")

	assert.NotEqual(t, tok1, tok2, "two logins must produce distinct session tokens")

	// tok1 must have been revoked by the second login.
	srv.mu.RLock()
	mgr := srv.webSessionManager
	srv.mu.RUnlock()
	_, err := mgr.Validate(context.Background(), tok1)
	assert.Error(t, err, "pre-login token must be invalidated by a subsequent login (session-fixation defence)")
}

// TestPasskeyLogin_NoWebAuthn_503 verifies that both begin and finish return 503 when
// WebAuthn is not configured on the server.
func TestPasskeyLogin_NoWebAuthn_503(t *testing.T) {
	srv := setupTestServer(t)
	// No WebAuthn configured.

	t.Run("begin", func(t *testing.T) {
		rec := httptest.NewRecorder()
		srv.handlePasskeyLoginBegin(rec, httptest.NewRequest(http.MethodPost, "/", nil))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("finish", func(t *testing.T) {
		rec := httptest.NewRecorder()
		srv.handlePasskeyLoginFinish(rec, httptest.NewRequest(http.MethodPost, "/", nil))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", errCode(t, rec.Body.Bytes()))
	})
}

// TestPasskeyLogin_NoSessionManager_503 verifies that both begin and finish return 503
// when the session manager has not been configured on the server.
func TestPasskeyLogin_NoSessionManager_503(t *testing.T) {
	srv := setupTestServer(t)
	wa, err := NewWebAuthnFromConfig(svAuthRPID, svAuthRPID, []string{svAuthOrigin})
	require.NoError(t, err)
	srv.SetWebAuthn(wa)
	// No webSessionManager set.

	csrfToken := "any-csrf-token"

	t.Run("begin", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Header.Set(headerCSRFToken, csrfToken)
		req.AddCookie(&http.Cookie{Name: cookieCSRFPre, Value: csrfToken})
		rec := httptest.NewRecorder()
		srv.handlePasskeyLoginBegin(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "SESSION_UNAVAILABLE", errCode(t, rec.Body.Bytes()))
	})

	t.Run("finish", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: "any-id"})
		rec := httptest.NewRecorder()
		srv.handlePasskeyLoginFinish(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "SESSION_UNAVAILABLE", errCode(t, rec.Body.Bytes()))
	})
}

// TestPasskeyLogin_NoCeremonyCookie_400 verifies that finish returns 400 when the
// cfgms_passkey_ceremony cookie is absent.
func TestPasskeyLogin_NoCeremonyCookie_400(t *testing.T) {
	srv, _ := setupPasskeySessionServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", nil)
	// no ceremony cookie
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "NO_ACTIVE_LOGIN_SESSION", errCode(t, rec.Body.Bytes()))
}

// TestPasskeyLogin_UnknownCeremonyID_400 verifies that finish returns 400 when the
// ceremony cookie value is not in the pending-sessions map.
func TestPasskeyLogin_UnknownCeremonyID_400(t *testing.T) {
	srv, _ := setupPasskeySessionServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", nil)
	req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: "not-a-real-ceremony-id"})
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "NO_ACTIVE_LOGIN_SESSION", errCode(t, rec.Body.Bytes()))
}

// TestPasskeyLogin_ExpiredCeremony_400 verifies that finish returns 400 when the
// ceremony session exists but has already expired.
func TestPasskeyLogin_ExpiredCeremony_400(t *testing.T) {
	srv, _ := setupPasskeySessionServer(t)

	const ceremonyID = "expired-ceremony-id"
	srv.passkeyLoginSessions.Store(ceremonyID, &passkeyLoginSession{
		data:         webauthn.SessionData{},
		expires:      time.Now().Add(-1 * time.Second), // already expired
		accountID:    "any-user",
		discoverable: false,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", nil)
	req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: ceremonyID})
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "SESSION_EXPIRED", errCode(t, rec.Body.Bytes()))
}

// TestPasskeyLogin_Throttled_429 verifies that finish returns 429 when the
// per-account throttle has accumulated enough failures.
func TestPasskeyLogin_Throttled_429(t *testing.T) {
	srv, username := setupPasskeySessionServer(t)

	const ceremonyID = "throttle-ceremony-id"
	// Accumulate enough failures on the account key to trigger backoff.
	for i := 0; i < 4; i++ {
		srv.recordPasskeyLoginFailure("account:" + username)
	}

	// Inject a fresh, non-expired session with accountID set so the per-account check fires.
	srv.passkeyLoginSessions.Store(ceremonyID, &passkeyLoginSession{
		data:         webauthn.SessionData{},
		expires:      time.Now().Add(5 * time.Minute),
		accountID:    username,
		discoverable: true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", nil)
	req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: ceremonyID})
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "THROTTLED", errCode(t, rec.Body.Bytes()))
}

// TestPasskeyLogin_IPThrottled_429 verifies that finish returns 429 when the per-IP
// throttle has accumulated enough failures, even when no account throttle is set.
func TestPasskeyLogin_IPThrottled_429(t *testing.T) {
	srv, _ := setupPasskeySessionServer(t)

	// Accumulate per-IP failures to trigger throttle.
	const fakeIP = "10.0.0.42"
	for i := 0; i < 4; i++ {
		srv.recordPasskeyLoginFailure("ip:" + fakeIP)
	}

	const ceremonyID = "ip-throttle-ceremony-id"
	srv.passkeyLoginSessions.Store(ceremonyID, &passkeyLoginSession{
		data:         webauthn.SessionData{},
		expires:      time.Now().Add(5 * time.Minute),
		accountID:    "",
		discoverable: true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", nil)
	req.RemoteAddr = fakeIP + ":12345"
	req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: ceremonyID})
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "THROTTLED", errCode(t, rec.Body.Bytes()))
}

// TestPasskeyLogin_AssuranceStrongAfterLogin is the [REQUIRED TEST] for ADR-021
// Decision 3: the session issued at passkey login carries AssuranceStrong immediately
// (Issue + Elevate in the same handler).
func TestPasskeyLogin_AssuranceStrongAfterLogin(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)
	rec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	sessionTok := extractCookie(rec, cookieWebSession)
	require.NotEmpty(t, sessionTok)

	srv.mu.RLock()
	mgr := srv.webSessionManager
	srv.mu.RUnlock()

	webSess, err := mgr.Validate(context.Background(), sessionTok)
	require.NoError(t, err)
	assert.Equal(t, session.AssuranceStrong, webSess.Assurance,
		"session must carry AssuranceStrong immediately after passkey login (ADR-021 §3)")
}

// TestWebLogout_RevokesSessionAndClearsCookies verifies that logout revokes the
// server-side session (subsequent use returns an error), and both session and CSRF
// cookies are cleared in the response.
func TestWebLogout_RevokesSessionAndClearsCookies(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)

	loginRec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, loginRec.Code)

	sessionTok := extractCookie(loginRec, cookieWebSession)
	csrfTok := extractCookie(loginRec, cookieCSRFSession)
	require.NotEmpty(t, sessionTok)
	require.NotEmpty(t, csrfTok)

	logoutRec := doLogout(t, srv, sessionTok, csrfTok)
	assert.Equal(t, http.StatusOK, logoutRec.Code, "logout body: %s", logoutRec.Body.String())

	// Both session and CSRF cookies must be cleared (MaxAge ≤ 0).
	cookieMap := make(map[string]*http.Cookie)
	for _, c := range readSetCookies(nil, logoutRec) {
		cookieMap[c.Name] = c
	}
	for _, name := range []string{cookieWebSession, cookieCSRFSession} {
		c, ok := cookieMap[name]
		if assert.True(t, ok, "Set-Cookie must include %s on logout", name) {
			assert.LessOrEqual(t, c.MaxAge, 0, "%s must be cleared (Max-Age ≤ 0)", name)
		}
	}

	// cfgms_session deletion cookie must carry HttpOnly.
	if sess, ok := cookieMap[cookieWebSession]; ok {
		assert.True(t, sess.HttpOnly, "cfgms_session deletion cookie must be HttpOnly")
	}
	// cfgms_csrf deletion cookie must NOT be HttpOnly (matches its login-time design).
	if csrfCk, ok := cookieMap[cookieCSRFSession]; ok {
		assert.False(t, csrfCk.HttpOnly, "cfgms_csrf deletion cookie must NOT be HttpOnly")
	}

	// Server-side session must be revoked.
	srv.mu.RLock()
	mgr := srv.webSessionManager
	srv.mu.RUnlock()
	_, err := mgr.Validate(context.Background(), sessionTok)
	assert.Error(t, err, "revoked session must not validate after logout")
}

// deleteErrSessionStore wraps a real session store and fails Delete while err is set.
type deleteErrSessionStore struct {
	session.Store
	err atomic.Pointer[error]
}

func (d *deleteErrSessionStore) Delete(ctx context.Context, id string) error {
	if v := d.err.Load(); v != nil {
		return *v
	}
	return d.Store.Delete(ctx, id)
}

// TestWebLogout_RevokeFailureAnswers503AndRetryEndsTheSession verifies that a logout
// whose session record cannot be deleted answers 503 (cookies still cleared, failure
// audit) and leaves the session live, and that a retried logout with the same cookie
// and CSRF token deletes the record and answers 200 (Issue #6759).
func TestWebLogout_RevokeFailureAnswers503AndRetryEndsTheSession(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)
	webCfg := session.Config{
		IdleTimeout:     60 * time.Minute,
		AbsoluteTimeout: 12 * time.Hour,
		GraceWindow:     30 * time.Second,
	}
	mem := session.NewMemStore(webCfg, time.Now)
	t.Cleanup(mem.Close)
	store := &deleteErrSessionStore{Store: mem}
	mgr := session.NewManager(webCfg, store, time.Now)
	srv.SetWebSessionManager(mgr)

	loginRec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, loginRec.Code, "login body: %s", loginRec.Body.String())
	sessionTok := extractCookie(loginRec, cookieWebSession)
	csrfTok := extractCookie(loginRec, cookieCSRFSession)
	require.NotEmpty(t, sessionTok)
	require.NotEmpty(t, csrfTok)
	sess, err := mgr.Validate(context.Background(), sessionTok)
	require.NoError(t, err)

	injected := errors.New("session store unreachable")
	store.err.Store(&injected)
	failRec := doLogout(t, srv, sessionTok, csrfTok)
	assert.Equal(t, http.StatusServiceUnavailable, failRec.Code, "logout body: %s", failRec.Body.String())
	assert.Contains(t, failRec.Body.String(), "SERVICE_UNAVAILABLE")
	assert.NotContains(t, failRec.Body.String(), injected.Error(), "the body must not carry the store error")
	cleared := make(map[string]*http.Cookie)
	for _, c := range readSetCookies(nil, failRec) {
		cleared[c.Name] = c
	}
	for _, name := range []string{cookieWebSession, cookieCSRFSession} {
		c, ok := cleared[name]
		if assert.True(t, ok, "Set-Cookie must include %s on a failed logout", name) {
			assert.LessOrEqual(t, c.MaxAge, 0, "%s must be cleared (Max-Age ≤ 0)", name)
		}
	}
	require.NoError(t, srv.auditManager.Flush(context.Background()))
	entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{
		Actions: []string{"web.logout"},
	})
	require.NoError(t, err)
	require.Len(t, entries, 1, "a failed logout must emit exactly one web.logout entry")
	assert.Equal(t, business.AuditResultFailure, entries[0].Result)

	store.err.Store(nil)
	retryRec := doLogout(t, srv, sessionTok, csrfTok)
	assert.Equal(t, http.StatusOK, retryRec.Code, "retried logout body: %s", retryRec.Body.String())
	_, err = mem.GetByID(context.Background(), sess.ID)
	assert.ErrorIs(t, err, session.ErrSessionNotFound, "the retried logout must delete the session record")
	_, err = mgr.Validate(context.Background(), sessionTok)
	assert.Error(t, err, "the session must not validate after the retried logout")
}

// TestWebLogout_CSRFRequired verifies that logout returns 403 when X-CSRF-Token is
// missing or mismatched.
func TestWebLogout_CSRFRequired(t *testing.T) {
	srv, username := setupPasskeySessionServer(t)

	loginRec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, loginRec.Code)

	sessionTok := extractCookie(loginRec, cookieWebSession)
	csrfTok := extractCookie(loginRec, cookieCSRFSession)
	require.NotEmpty(t, sessionTok)
	require.NotEmpty(t, csrfTok)

	t.Run("missing X-CSRF-Token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/logout", nil)
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: sessionTok})
		// no X-CSRF-Token header
		rec := httptest.NewRecorder()
		srv.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("wrong X-CSRF-Token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/logout", nil)
		req.Header.Set(headerCSRFToken, "tampered")
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: sessionTok})
		rec := httptest.NewRecorder()
		srv.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	// Clean up.
	doLogout(t, srv, sessionTok, csrfTok)
}

// TestCSRFMiddleware_SessionBound verifies the session-bound CSRF middleware on the
// api subrouter: GET is exempt; cookie-auth POST without CSRF header → 403;
// cookie-auth POST with correct CSRF header → passes; API-key POST is never checked.
func TestCSRFMiddleware_SessionBound(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)

	// Issue a session directly and inject a CSRF token (no need for passkey ceremony here).
	acct, err := srv.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)
	credID, err := hex.DecodeString(svAuthCredentialIDHex)
	require.NoError(t, err)
	sess, _, err := srv.webSessionManager.Issue(context.Background(), acct.ID, "test", acct.TenantID)
	require.NoError(t, err)

	// Bind the CSRF token hash to the durable session record before Elevate, as the
	// login path does, so both rows Elevate leaves live carry it (Issue #6321).
	csrfTok, err := generateCSRFToken()
	require.NoError(t, err)
	csrfSum := sha256.Sum256([]byte(csrfTok))
	require.NoError(t, srv.webSessionManager.BindCSRFTokenHash(context.Background(), sess.ID, hex.EncodeToString(csrfSum[:])))

	_, token, err := srv.webSessionManager.Elevate(context.Background(), sess.ID, credID, "198.51.100.77")
	require.NoError(t, err)
	_, err = srv.webSessionManager.Validate(context.Background(), token)
	require.NoError(t, err)

	// Build the handler stack: auth → CSRF → synthetic handler.
	var reached bool
	syntheticHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})
	stack := srv.authenticationMiddleware(srv.csrfMiddleware(syntheticHandler))

	t.Run("GET is exempt", func(t *testing.T) {
		reached = false
		req := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: token})
		rec := httptest.NewRecorder()
		stack.ServeHTTP(rec, req)
		assert.True(t, reached, "GET must pass through CSRF middleware")
	})

	t.Run("cookie-auth POST without CSRF header → 403", func(t *testing.T) {
		reached = false
		req := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: token})
		rec := httptest.NewRecorder()
		stack.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.False(t, reached, "handler must not be reached when CSRF fails")
	})

	t.Run("cookie-auth POST with correct CSRF header → passes", func(t *testing.T) {
		reached = false
		req := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: token})
		req.Header.Set(headerCSRFToken, csrfTok)
		rec := httptest.NewRecorder()
		stack.ServeHTTP(rec, req)
		assert.True(t, reached, "handler must be reached when CSRF is correct")
		assert.NotEqual(t, http.StatusForbidden, rec.Code)
	})

	t.Run("API-key authenticated POST is never CSRF-checked", func(t *testing.T) {
		reached = false
		apiKey := NewTestKey(t, srv, []string{"steward:list"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
		req.Header.Set("X-API-Key", apiKey)
		// no X-CSRF-Token header
		rec := httptest.NewRecorder()
		stack.ServeHTTP(rec, req)
		assert.NotEqual(t, http.StatusForbidden, rec.Code,
			"API-key requests must not be blocked by CSRF middleware")
	})
}

// TestWebEndpoints_PublicBaseRouterRegistrations asserts that the passkey login
// endpoints and the legacy non-passkey endpoints are registered as expected.
func TestWebEndpoints_PublicBaseRouterRegistrations(t *testing.T) {
	t.Parallel()
	srv, _ := setupPasskeySessionServer(t)

	t.Run("GET /api/v1/web/csrf is accessible", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/web/csrf", nil)
		rec := httptest.NewRecorder()
		srv.router.ServeHTTP(rec, req)
		assert.NotEqual(t, http.StatusNotFound, rec.Code, "GET /api/v1/web/csrf must be registered")
	})

	t.Run("POST /api/v1/web/passkey/login/begin is CSRF-gated (not 404)", func(t *testing.T) {
		// No CSRF → 403; confirms endpoint is registered and publicly reachable.
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
		rec := httptest.NewRecorder()
		srv.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code,
			"POST /api/v1/web/passkey/login/begin must be CSRF-gated (not 404)")
	})

	t.Run("POST /api/v1/web/passkey/login/finish is ceremony-cookie-gated (not 404)", func(t *testing.T) {
		// No ceremony cookie → 400; confirms endpoint is registered.
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", nil)
		rec := httptest.NewRecorder()
		srv.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code,
			"POST /api/v1/web/passkey/login/finish must be ceremony-gated (not 404)")
	})

	t.Run("POST /api/v1/web/logout is accessible", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/logout", nil)
		rec := httptest.NewRecorder()
		srv.router.ServeHTTP(rec, req)
		assert.NotEqual(t, http.StatusNotFound, rec.Code, "POST /api/v1/web/logout must be registered")
	})

	t.Run("POST /api/v1/web/login is 404 (password login removed, Issue #2993)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/login", nil)
		rec := httptest.NewRecorder()
		srv.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusNotFound, rec.Code,
			"POST /api/v1/web/login must be 404 — password login retired (Issue #2993)")
	})
}

// TestPasskeyLogin_RateLimited verifies that repeated unauthenticated requests to
// the passkey login begin endpoint are eventually rate-limited (429) by
// authDefense.Middleware.
func TestPasskeyLogin_RateLimited(t *testing.T) {
	t.Parallel()
	srv, _ := setupPasskeySessionServer(t)

	var got429 bool
	for i := 0; i < 200; i++ {
		// Hammer POST /passkey/login/begin without CSRF → 403 each time until rate-limiter fires.
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
		rec := httptest.NewRecorder()
		srv.router.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
		// Rate limiter may also fire on /csrf.
		csrfReq := httptest.NewRequest(http.MethodGet, "/api/v1/web/csrf", nil)
		csrfRec := httptest.NewRecorder()
		srv.router.ServeHTTP(csrfRec, csrfReq)
		if csrfRec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	assert.True(t, got429, "repeated requests must be rate-limited (429) by authDefense.Middleware")
}

// TestPasskeyLogin_AuditEvents verifies that a successful passkey login and a
// subsequent logout each emit the expected authentication audit entry.
func TestPasskeyLogin_AuditEvents(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)

	loginRec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, loginRec.Code, "login body: %s", loginRec.Body.String())
	sessionTok := extractCookie(loginRec, cookieWebSession)
	csrfTok := extractCookie(loginRec, cookieCSRFSession)
	require.NotEmpty(t, sessionTok)
	require.NotEmpty(t, csrfTok)

	logoutRec := doLogout(t, srv, sessionTok, csrfTok)
	require.Equal(t, http.StatusOK, logoutRec.Code, "logout body: %s", logoutRec.Body.String())

	require.NoError(t, srv.auditManager.Flush(context.Background()))

	t.Run("login success emits authentication audit event", func(t *testing.T) {
		entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{
			Actions: []string{"web.passkey.login.success"},
		})
		require.NoError(t, err)
		require.NotEmpty(t, entries, "passkey login must emit an audit entry")
		e := entries[0]
		assert.Equal(t, business.AuditEventAuthentication, e.EventType,
			"audit entry must be of type authentication")
		assert.Equal(t, business.AuditResultSuccess, e.Result)
	})

	t.Run("logout emits authentication audit event", func(t *testing.T) {
		entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{
			Actions: []string{"web.logout"},
		})
		require.NoError(t, err)
		require.NotEmpty(t, entries, "logout must emit an audit entry")
		e := entries[0]
		assert.Equal(t, business.AuditEventAuthentication, e.EventType)
		assert.Equal(t, business.AuditResultSuccess, e.Result)
	})

	t.Run("failed assertion emits failure audit event", func(t *testing.T) {
		// Inject a session and send an empty body, triggering FinishDiscoverableLogin failure.
		const failCeremonyID = "audit-failure-ceremony"
		srv.passkeyLoginSessions.Store(failCeremonyID, &passkeyLoginSession{
			data:         webauthn.SessionData{},
			expires:      time.Now().Add(5 * time.Minute),
			accountID:    username,
			discoverable: true,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", bytes.NewReader(nil))
		req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: failCeremonyID})
		rec := httptest.NewRecorder()
		srv.handlePasskeyLoginFinish(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code)

		require.NoError(t, srv.auditManager.Flush(context.Background()))

		entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{
			Actions: []string{"web.passkey.login.failure"},
		})
		require.NoError(t, err)
		require.NotEmpty(t, entries, "failed passkey login must emit a failure audit entry")
		e := entries[0]
		assert.Equal(t, business.AuditEventAuthentication, e.EventType)
		assert.Equal(t, business.AuditResultFailure, e.Result)
	})
}

// TestPasskeyLoginBegin_NamedFlow covers the named-username branch of handlePasskeyLoginBegin.
// Since begin always returns a discoverable challenge regardless of account state, the
// response shape is uniform for all callers (Issue #2993 AC: no account-enumeration oracle).
func TestPasskeyLoginBegin_NamedFlow(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)

	// verifyChallengeResponse asserts that the response is a well-formed WebAuthn
	// assertion challenge (not an error body) with a ceremony cookie set.
	verifyChallengeResponse := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		var resp APIResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp), "body must be valid JSON: %s", rec.Body.String())
		require.NotNil(t, resp.Data, "challenge response must have a data field, not an error; body: %s", rec.Body.String())
		opts, ok := resp.Data.(map[string]interface{})
		require.True(t, ok, "response.data must be an object, not %T", resp.Data)
		pk, ok := opts["publicKey"].(map[string]interface{})
		require.True(t, ok, "response.data.publicKey must be present")
		assert.NotEmpty(t, pk["challenge"], "begin must include a challenge")
		// UV=required is a security-critical property for phishing resistance.
		assert.Equal(t, "required", pk["userVerification"], "begin must enforce userVerification=required")
		// Always discoverable: allowCredentials must be absent or empty (no enumeration).
		if creds, ok := pk["allowCredentials"]; ok {
			if slice, ok := creds.([]interface{}); ok {
				assert.Empty(t, slice, "discoverable begin must not populate allowCredentials")
			}
		}

		var found bool
		for _, c := range readSetCookies(nil, rec) {
			if c.Name == cookiePasskeyCeremony {
				found = true
				assert.True(t, c.HttpOnly)
				assert.True(t, c.Secure)
				assert.Equal(t, http.SameSiteStrictMode, c.SameSite)
				assert.Equal(t, passkeyLoginCeremonyMaxAge, c.MaxAge)
			}
		}
		assert.True(t, found, "begin must set the ceremony cookie")
	}

	t.Run("invalid username returns 400", func(t *testing.T) {
		// "xy" fails the validateUsername regex (fewer than 3 characters).
		// This is a format check and does not reveal account existence.
		csrfToken := doCSRF(t, srv)
		rec := doPasskeyLoginBegin(t, srv, csrfToken, "xy")
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "INVALID_USERNAME", errCode(t, rec.Body.Bytes()))
	})

	t.Run("non-existent account returns uniform challenge (no enumeration)", func(t *testing.T) {
		// A well-formed username that was never created must return a challenge, not an error.
		// This makes the response indistinguishable from a valid enrolled account.
		csrfToken := doCSRF(t, srv)
		rec := doPasskeyLoginBegin(t, srv, csrfToken, "no-such-user-xyz")
		verifyChallengeResponse(t, rec)
	})

	t.Run("account with no credentials returns uniform challenge (no enumeration)", func(t *testing.T) {
		// An account with no passkeys enrolled must also return a challenge, not an error.
		const noCredUser = "no-cred-begin-user"
		rec := postAccount(t, srv, testAdminPrincipal(), AccountRequest{Username: noCredUser})
		require.Equal(t, http.StatusCreated, rec.Code, "account setup: %s", rec.Body.String())

		csrfToken := doCSRF(t, srv)
		beginRec := doPasskeyLoginBegin(t, srv, csrfToken, noCredUser)
		verifyChallengeResponse(t, beginRec)
	})

	t.Run("enrolled account returns uniform challenge (no enumeration)", func(t *testing.T) {
		// An enrolled account also returns the same discoverable challenge shape.
		csrfToken := doCSRF(t, srv)
		rec := doPasskeyLoginBegin(t, srv, csrfToken, username)
		verifyChallengeResponse(t, rec)
	})
}

// TestPasskeyLoginFinish_DiscoverableFlow_VerifyError covers the discoverable path
// of handlePasskeyLoginFinish. An injected discoverable session with an invalid assertion
// body triggers FinishDiscoverableLogin to fail, exercising the WEBAUTHN_VERIFY_ERROR path.
func TestPasskeyLoginFinish_DiscoverableFlow_VerifyError(t *testing.T) {
	t.Parallel()
	srv, _ := setupPasskeySessionServer(t)

	const ceremonyID = "discoverable-ceremony-id"
	srv.passkeyLoginSessions.Store(ceremonyID, &passkeyLoginSession{
		data:         webauthn.SessionData{},
		expires:      time.Now().Add(5 * time.Minute),
		accountID:    "",
		discoverable: true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", bytes.NewReader(nil))
	req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: ceremonyID})
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, "WEBAUTHN_VERIFY_ERROR", errCode(t, rec.Body.Bytes()),
		"invalid assertion body in discoverable flow must return WEBAUTHN_VERIFY_ERROR")
}

// TestPasskeyLoginFinish_SignCountClone_400 verifies that a passkey login finish
// where the stored sign count exceeds the assertion response sign count is rejected.
// Uses the NoneES256 spec vector (asserting sign count 0) with a stored sign count of 100
// to trigger the authenticator-clone detection branch.
//
// The session is always discoverable (matching the always-discoverable begin). The assertion
// includes userHandle so FinishDiscoverableLogin can resolve the account, and the sign count
// check then fires after successful cryptographic verification.
func TestPasskeyLoginFinish_SignCountClone_400(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)

	credIDBytes, err := hex.DecodeString(svAuthCredentialIDHex)
	require.NoError(t, err)
	pubKeyBytes, err := hex.DecodeString(svAuthPublicKeyHex)
	require.NoError(t, err)

	// Overwrite the injected credential with SignCount=100.
	// The spec vector's assertion returns SignCount=0, triggering clone detection.
	acct, err := srv.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)
	acct.Credentials = nil
	require.NoError(t, srv.persistAccount(context.Background(), acct, "test"))
	injectCredentialWithPublicKey(t, srv, username, credIDBytes, pubKeyBytes, 100)

	challengeBytes, err := hex.DecodeString(svAuthChallengeHex)
	require.NoError(t, err)
	authDataBytes, err := hex.DecodeString(svAuthAuthDataHex)
	require.NoError(t, err)
	clientDataJSONBytes, err := hex.DecodeString(svAuthClientDataJSONHex)
	require.NoError(t, err)
	sigBytes, err := hex.DecodeString(svAuthSignatureHex)
	require.NoError(t, err)

	reloaded, err := srv.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, reloaded)

	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes)
	// Discoverable session: UserID = nil (required by FinishDiscoverableLogin).
	sd := webauthn.SessionData{
		Challenge:        challenge,
		RelyingPartyID:   svAuthRPID,
		UserVerification: protocol.VerificationPreferred,
		Expires:          time.Now().Add(10 * time.Minute),
	}

	ceremonyID, genErr := generateCeremonyID()
	require.NoError(t, genErr)
	srv.passkeyLoginSessions.Store(ceremonyID, &passkeyLoginSession{
		data:         sd,
		expires:      time.Now().Add(passkeyLoginCeremonyMaxAge * time.Second),
		accountID:    username,
		discoverable: true,
	})

	// Include userHandle so FinishDiscoverableLogin can resolve the account.
	// The sign count check fires after cryptographic verification passes.
	body := bytes.NewReader(webauthntest.RawAssertionBody(credIDBytes, authDataBytes, clientDataJSONBytes, sigBytes, []byte(reloaded.ID)))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", body)
	req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: ceremonyID})
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, "WEBAUTHN_VERIFY_ERROR", errCode(t, rec.Body.Bytes()),
		"non-advancing sign count must be rejected (authenticator clone detection)")
}

// --- GET /api/v1/web/session ---

// getWebSessionEndpoint drives GET /api/v1/web/session through the real router and
// authentication middleware with the given credential setup.
func getWebSessionEndpoint(srv *Server, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/web/session", nil)
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	srv.router.ServeHTTP(rec, req)
	return rec
}

// webSessionServerWithAccount returns a passkey-session server and a cookie for a session
// minted as passkey login mints it, for a fresh account created with req.
func webSessionServerWithAccount(t *testing.T, req AccountRequest) (*Server, *account, *http.Cookie) {
	t.Helper()
	srv, _ := setupPasskeySessionServer(t)
	rec := postAccount(t, srv, testAdminPrincipal(), req)
	require.Equal(t, http.StatusCreated, rec.Code, "account setup: %s", rec.Body.String())
	injectCredentialWith(t, srv, req.Username, WebAuthnCredential{ID: sessEndCredX})
	acct, err := srv.getAccount(context.Background(), req.Username)
	require.NoError(t, err)
	require.NotNil(t, acct)
	return srv, acct, sessEndLogin(t, srv.webSessionManager, acct, sessEndCredX)
}

// TestWebSessionEndpoint covers GET /api/v1/web/session: the signed-in session's own
// principal, restored after a page reload, with no permission list and no session or
// CSRF identifier.
func TestWebSessionEndpoint(t *testing.T) {
	t.Parallel()
	decode := func(t *testing.T, rec *httptest.ResponseRecorder) PasskeyLoginFinishResponse {
		t.Helper()
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		var env struct {
			Data PasskeyLoginFinishResponse `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env), "body: %s", rec.Body.String())
		return env.Data
	}

	t.Run("MSP-tenant session returns that tenant and root_scope=false", func(t *testing.T) {
		srv, acct, cookie := webSessionServerWithAccount(t, AccountRequest{Username: "msp-user", TenantID: "tenant-a"})
		rec := getWebSessionEndpoint(srv, func(r *http.Request) { r.AddCookie(cookie) })
		got := decode(t, rec)

		assert.True(t, got.OK)
		assert.Equal(t, "msp-user", got.Username)
		assert.Equal(t, "tenant-a", got.TenantID)
		assert.False(t, got.RootScope)

		sess, err := srv.webSessionManager.GetByID(context.Background(), webSessionIDFor(t, srv, cookie))
		require.NoError(t, err)
		assert.True(t, sess.AbsoluteExpiresAt.Equal(got.ExpiresAt),
			"expires_at %s must equal the session's AbsoluteExpiresAt %s", got.ExpiresAt, sess.AbsoluteExpiresAt)
		want := srv.webPrincipalResponse(context.Background(), acct, sess.AbsoluteExpiresAt)
		assert.True(t, want.ExpiresAt.Equal(got.ExpiresAt))
		want.ExpiresAt = got.ExpiresAt // same instant; the JSON round trip drops the location
		assert.Equal(t, want, got,
			"the endpoint body must equal what the shared login helper builds for the same account and session")
	})

	t.Run("root-scope session returns the root tenant and root_scope=true", func(t *testing.T) {
		srv, _, cookie := webSessionServerWithAccount(t, AccountRequest{Username: "root-user", RootScope: true})
		got := decode(t, getWebSessionEndpoint(srv, func(r *http.Request) { r.AddCookie(cookie) }))

		assert.True(t, got.OK)
		assert.Equal(t, "root-user", got.Username)
		assert.Equal(t, testRootTenantID, got.TenantID)
		assert.True(t, got.RootScope)
	})

	t.Run("no cookie returns 401", func(t *testing.T) {
		srv, _ := setupPasskeySessionServer(t)
		rec := getWebSessionEndpoint(srv, nil)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "body: %s", rec.Body.String())
	})

	t.Run("an unknown session cookie returns 401", func(t *testing.T) {
		srv, _ := setupPasskeySessionServer(t)
		rec := getWebSessionEndpoint(srv, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: cookieWebSession, Value: "not-a-live-session-token"})
		})
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "body: %s", rec.Body.String())
	})

	t.Run("an API-key caller gets 401 SESSION_REQUIRED", func(t *testing.T) {
		srv, _ := setupPasskeySessionServer(t)
		key := NewEphemeralTestKey(t, srv, []string{"steward:list"}, testRootTenantID, 5*time.Minute)
		rec := getWebSessionEndpoint(srv, func(r *http.Request) { r.Header.Set("X-API-Key", key) })
		require.Equal(t, http.StatusUnauthorized, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "SESSION_REQUIRED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("a principal without a web session ID gets 401 SESSION_REQUIRED", func(t *testing.T) {
		srv, _ := setupPasskeySessionServer(t)
		req := withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/web/session", nil), testAdminPrincipal())
		rec := httptest.NewRecorder()
		srv.handleGetWebSession(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "SESSION_REQUIRED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("a handler call with no principal gets 401", func(t *testing.T) {
		srv, _ := setupPasskeySessionServer(t)
		rec := httptest.NewRecorder()
		srv.handleGetWebSession(rec, httptest.NewRequest(http.MethodGet, "/api/v1/web/session", nil))
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "body: %s", rec.Body.String())
	})

	t.Run("a session that no longer resolves gets the non-distinguishing 401", func(t *testing.T) {
		srv, acct, _ := webSessionServerWithAccount(t, AccountRequest{Username: "gone-user", TenantID: "tenant-a"})
		ctx := context.WithValue(context.Background(), principalContextKey, &Principal{ID: acct.ID, Name: acct.Username})
		ctx = context.WithValue(ctx, webSessionIDContextKey, "no-such-session-id")
		req := httptest.NewRequest(http.MethodGet, "/api/v1/web/session", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		srv.handleGetWebSession(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "INVALID_SESSION_TOKEN", errCode(t, rec.Body.Bytes()))
	})

	t.Run("the body carries no permissions key and no session or CSRF token", func(t *testing.T) {
		srv, _, cookie := webSessionServerWithAccount(t, AccountRequest{
			Username: "perm-user", TenantID: "tenant-a", Permissions: []string{"steward:list"},
		})
		rec := getWebSessionEndpoint(srv, func(r *http.Request) { r.AddCookie(cookie) })
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		var env struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
		keys := make([]string, 0, len(env.Data))
		for k := range env.Data {
			keys = append(keys, k)
		}
		assert.ElementsMatch(t, []string{"ok", "username", "tenant_id", "root_scope", "expires_at"}, keys)
		assert.NotContains(t, env.Data, "permissions")

		body := rec.Body.String()
		assert.NotContains(t, body, cookie.Value, "the session token must not appear in the body")
		assert.NotContains(t, body, "steward:list", "no permission may appear in the body")
		assert.NotContains(t, body, "csrf")
		assert.NotContains(t, body, "session_id")
		for _, c := range rec.Result().Cookies() {
			assert.NotEqual(t, cookieCSRFSession, c.Name, "a read must not mint a CSRF cookie")
			assert.NotContains(t, body, c.Value, "no cookie value may appear in the body")
		}
	})
}

// webSessionIDFor resolves the server-side session ID behind a session cookie.
func webSessionIDFor(t *testing.T, srv *Server, cookie *http.Cookie) string {
	t.Helper()
	sess, err := srv.webSessionManager.Validate(context.Background(), cookie.Value)
	require.NoError(t, err)
	return sess.ID
}
