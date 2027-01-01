// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Device-bound sessions on the web channel (ADR-014 Amendment 1, A1.1, A1.7, A1.8;
// Issue #6648): passkey login finish and web logout.
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

const (
	sbLoginPath  = "/api/v1/web/passkey/login/finish"
	sbReadPath   = "/api/v1/web/session"
	sbLogoutPath = "/api/v1/web/logout"
)

// sbLoginFinish is doPasskeyLogin (handlers_web_session_test.go) with an optional DPoP
// header: it injects the spec-vector ceremony and calls handlePasskeyLoginFinish. proof
// is the whole header value, "" for a browser.
func sbLoginFinish(t *testing.T, srv *Server, username, existingSession, proof string) *httptest.ResponseRecorder {
	t.Helper()
	credID, err := hex.DecodeString(svAuthCredentialIDHex)
	require.NoError(t, err)
	challenge, err := hex.DecodeString(svAuthChallengeHex)
	require.NoError(t, err)
	authData, err := hex.DecodeString(svAuthAuthDataHex)
	require.NoError(t, err)
	clientData, err := hex.DecodeString(svAuthClientDataJSONHex)
	require.NoError(t, err)
	sig, err := hex.DecodeString(svAuthSignatureHex)
	require.NoError(t, err)
	acct, err := srv.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)

	ceremonyID, err := generateCeremonyID()
	require.NoError(t, err)
	srv.passkeyLoginSessions.Store(ceremonyID, sbCeremony(base64.RawURLEncoding.EncodeToString(challenge), username))

	body := bytes.NewReader(webauthntest.RawAssertionBody(credID, authData, clientData, sig, []byte(acct.ID)))
	req := httptest.NewRequest(http.MethodPost, sbHost+sbLoginPath, body)
	req.AddCookie(&http.Cookie{Name: cookiePasskeyCeremony, Value: ceremonyID})
	if existingSession != "" {
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: existingSession})
	}
	if proof != "" {
		req.Header.Set(dpop.HeaderName, proof)
	}
	rec := httptest.NewRecorder()
	srv.handlePasskeyLoginFinish(rec, req)
	return rec
}

// sbCeremony is the discoverable pending login of doPasskeyLogin for the spec-vector challenge.
func sbCeremony(challenge, username string) *passkeyLoginSession {
	return &passkeyLoginSession{
		data: webauthn.SessionData{
			Challenge:        challenge,
			RelyingPartyID:   svAuthRPID,
			UserVerification: protocol.VerificationPreferred,
			Expires:          time.Now().Add(10 * time.Minute),
		},
		expires:      time.Now().Add(passkeyLoginCeremonyMaxAge * time.Second),
		accountID:    username,
		discoverable: true,
	}
}

// sbWebRequest sends GET sbReadPath with the session cookie through the authentication
// middleware, with a proof header when proof is not "".
func sbWebRequest(srv *Server, cookie, proof string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, sbHost+sbReadPath, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: cookie})
	}
	if proof != "" {
		req.Header.Set(dpop.HeaderName, proof)
	}
	return sbAuthenticated(srv, req)
}

func sbWebLogout(srv *Server, cookie, csrf, proof string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, sbHost+sbLogoutPath, nil)
	req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: cookie})
	req.Header.Set(headerCSRFToken, csrf)
	if proof != "" {
		req.Header.Set(dpop.HeaderName, proof)
	}
	rec := httptest.NewRecorder()
	srv.handleWebLogout(rec, req)
	return rec
}

func sbCSRFCookie(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieCSRFSession {
			return c.Value
		}
	}
	return ""
}

// sbKeyedLogin logs in with a proof from key (no existing cookie) and returns the response.
func sbKeyedLogin(t *testing.T, srv *Server, username string, key *ecdsa.PrivateKey) *httptest.ResponseRecorder {
	t.Helper()
	rec := sbLoginFinish(t, srv, username, "", sbProof(t, key, http.MethodPost, sbLoginPath, ""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotEmpty(t, sbSessionCookie(rec))
	return rec
}

func sbSessions(t *testing.T, srv *Server) []*session.Session {
	t.Helper()
	list, err := srv.webSessionManager.List(context.Background())
	require.NoError(t, err)
	return list
}

func TestWebChannel_BrowserSessionNeedsNoProofAndAuthenticatorSessionDoes(t *testing.T) {
	srv, username := setupPasskeySessionServer(t)

	t.Run("browser login needs no proof", func(t *testing.T) {
		rec := sbLoginFinish(t, srv, username, "", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		cookie := sbSessionCookie(rec)
		require.NotEmpty(t, cookie)

		sessions := sbSessions(t, srv)
		require.Len(t, sessions, 1)
		assert.Empty(t, sessions[0].KeyThumbprint)

		got := sbWebRequest(srv, cookie, "")
		assert.Equal(t, http.StatusOK, got.Code, got.Body.String())
		rotated := sbSessionCookie(got)
		assert.NotEmpty(t, rotated, "the cookie rotates")
		assert.NotEqual(t, cookie, rotated)
	})

	t.Run("authenticator login binds the key", func(t *testing.T) {
		key := sbNewKey(t)
		other := sbNewKey(t)
		before := len(sbSessions(t, srv))
		rec := sbKeyedLogin(t, srv, username, key)
		cookie := sbSessionCookie(rec)

		var keyed *session.Session
		for _, s := range sbSessions(t, srv) {
			if s.KeyThumbprint != "" {
				keyed = s
			}
		}
		require.NotNil(t, keyed)
		assert.Len(t, sbSessions(t, srv), before+1)
		assert.Equal(t, sbThumbprint(t, key), keyed.KeyThumbprint)

		unknown := sbWebRequest(srv, "no-such-cookie-value", "")
		noProof := sbWebRequest(srv, cookie, "")
		require.Equal(t, http.StatusUnauthorized, noProof.Code)
		assert.Equal(t, sbErrorBody(t, unknown), sbErrorBody(t, noProof))
		assert.Empty(t, noProof.Result().Header.Values("Set-Cookie"))

		wrongKey := sbWebRequest(srv, cookie, sbProof(t, other, http.MethodGet, sbReadPath, cookie))
		assert.Equal(t, http.StatusUnauthorized, wrongKey.Code)

		ok := sbWebRequest(srv, cookie, sbProof(t, key, http.MethodGet, sbReadPath, cookie))
		require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
		rotated := sbSessionCookie(ok)
		require.NotEmpty(t, rotated)
		require.NotEqual(t, cookie, rotated)

		assert.Equal(t, http.StatusUnauthorized, sbWebRequest(srv, rotated, "").Code)
		assert.Equal(t, http.StatusOK, sbWebRequest(srv, rotated, sbProof(t, key, http.MethodGet, sbReadPath, rotated)).Code)
	})
}

func TestWebChannel_LoginFinishRefusesAnInvalidProof(t *testing.T) {
	t.Parallel()
	key := sbNewKey(t)

	used := sbProof(t, key, http.MethodPost, sbLoginPath, "")
	cases := []struct {
		name  string
		proof string
	}{
		{name: "wrong url", proof: sbProof(t, key, http.MethodPost, "/api/v1/other", "")},
		{name: "wrong method", proof: sbProof(t, key, http.MethodGet, sbLoginPath, "")},
		{name: "stale by 61 seconds", proof: sbProofAt(t, key, http.MethodPost, sbLoginPath, "", time.Now().Add(-61*time.Second))},
		{name: "token the request does not carry", proof: sbProof(t, key, http.MethodPost, sbLoginPath, "some-session-token")},
		{name: "not a proof", proof: "not-a-jwt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh server per case: each refusal counts as a failed login, and a few
			// of them trip the throttle.
			srv, username := setupPasskeySessionServer(t)
			rec := sbLoginFinish(t, srv, username, "", tc.proof)
			assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			assert.Equal(t, codeInvalidProof, sbErrorCode(t, rec))
			assert.Empty(t, sbSessionCookie(rec))
			assert.Empty(t, sbSessions(t, srv))
		})
	}

	t.Run("used twice", func(t *testing.T) {
		srv, username := setupPasskeySessionServer(t)
		first := sbLoginFinish(t, srv, username, "", used)
		require.Equal(t, http.StatusOK, first.Code, first.Body.String())
		require.Len(t, sbSessions(t, srv), 1)

		second := sbLoginFinish(t, srv, username, "", used)
		assert.Equal(t, http.StatusUnauthorized, second.Code)
		assert.Equal(t, codeInvalidProof, sbErrorCode(t, second))
		assert.Empty(t, sbSessionCookie(second))
		assert.Len(t, sbSessions(t, srv), 1)
	})
}

func TestWebChannel_LoginFinishStaleProofByClock(t *testing.T) {
	srv, username := setupPasskeySessionServer(t)
	key := sbNewKey(t)
	proof := sbProof(t, key, http.MethodPost, sbLoginPath, "")
	srv.proofClock = func() time.Time { return time.Now().Add(61 * time.Second) }

	rec := sbLoginFinish(t, srv, username, "", proof)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, codeInvalidProof, sbErrorCode(t, rec))
	assert.Empty(t, sbSessionCookie(rec))
	assert.Empty(t, sbSessions(t, srv))
}

func TestWebChannel_LoginFinishRevokesTheOldSessionOfTheSameKey(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)
	key := sbNewKey(t)
	oldCookie := sbSessionCookie(sbKeyedLogin(t, srv, username, key))
	require.Len(t, sbSessions(t, srv), 1)
	oldID := sbSessions(t, srv)[0].ID

	t.Run("another key cannot revoke it", func(t *testing.T) {
		other := sbNewKey(t)
		rec := sbLoginFinish(t, srv, username, oldCookie, sbProof(t, other, http.MethodPost, sbLoginPath, oldCookie))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Len(t, sbSessions(t, srv), 2, "the old keyed session stays")
	})

	t.Run("the same key revokes it", func(t *testing.T) {
		rec := sbLoginFinish(t, srv, username, oldCookie, sbProof(t, key, http.MethodPost, sbLoginPath, oldCookie))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		for _, s := range sbSessions(t, srv) {
			assert.NotEqual(t, oldID, s.ID, "the old session is revoked")
		}
		var found bool
		for _, s := range sbSessions(t, srv) {
			if s.KeyThumbprint == sbThumbprint(t, key) {
				found = true
			}
		}
		assert.True(t, found, "the new session is keyed")
	})
}

func TestWebChannel_ElevationKeepsTheKey(t *testing.T) {
	srv, username := setupPasskeySessionServer(t)
	key := sbNewKey(t)
	cookie := sbSessionCookie(sbKeyedLogin(t, srv, username, key))
	sessions := sbSessions(t, srv)
	require.Len(t, sessions, 1)

	credID, err := hex.DecodeString(svAuthCredentialIDHex)
	require.NoError(t, err)
	proofCtx := srv.withRequestProof(context.Background(), proofRequest(t, key, cookie), cookie)
	_, newToken, err := srv.webSessionManager.Elevate(proofCtx, sessions[0].ID, credID, "203.0.113.9")
	require.NoError(t, err)
	require.NotEmpty(t, newToken)

	assert.Equal(t, http.StatusUnauthorized, sbWebRequest(srv, newToken, "").Code)
	ok := sbWebRequest(srv, newToken, sbProof(t, key, http.MethodGet, sbReadPath, newToken))
	assert.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
}

// proofRequest builds a request to sbReadPath carrying a proof from key for token, to
// read the proof the way the server does.
func proofRequest(t *testing.T, key *ecdsa.PrivateKey, token string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, sbHost+sbReadPath, nil)
	req.Header.Set(dpop.HeaderName, sbProof(t, key, http.MethodGet, sbReadPath, token))
	return req
}

func TestWebChannel_LogoutOfAKeyedSessionNeedsTheKey(t *testing.T) {
	srv, username := setupPasskeySessionServer(t)
	key := sbNewKey(t)
	rec := sbKeyedLogin(t, srv, username, key)
	cookie, csrf := sbSessionCookie(rec), sbCSRFCookie(rec)
	require.NotEmpty(t, csrf)

	refused := sbWebLogout(srv, cookie, csrf, "")
	assert.Equal(t, http.StatusUnauthorized, refused.Code)
	assert.Equal(t, "SESSION_INVALID", sbErrorCode(t, refused))
	require.Len(t, sbSessions(t, srv), 1, "the session is still alive")

	wrongKey := sbWebLogout(srv, cookie, csrf, sbProof(t, sbNewKey(t), http.MethodPost, sbLogoutPath, cookie))
	assert.Equal(t, http.StatusUnauthorized, wrongKey.Code)
	require.Len(t, sbSessions(t, srv), 1)

	// A request with a proof still works, and the logout then goes with the rotated cookie.
	ok := sbWebRequest(srv, cookie, sbProof(t, key, http.MethodGet, sbReadPath, cookie))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	rotated := sbSessionCookie(ok)
	require.NotEmpty(t, rotated)

	out := sbWebLogout(srv, rotated, csrf, sbProof(t, key, http.MethodPost, sbLogoutPath, rotated))
	assert.Equal(t, http.StatusOK, out.Code, out.Body.String())
	assert.Empty(t, sbSessions(t, srv), "the session is gone")
}

func TestWebChannel_LogoutOfAnUnkeyedSessionNeedsNoProof(t *testing.T) {
	srv, username := setupPasskeySessionServer(t)
	rec := sbLoginFinish(t, srv, username, "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	out := sbWebLogout(srv, sbSessionCookie(rec), sbCSRFCookie(rec), "")
	assert.Equal(t, http.StatusOK, out.Code, out.Body.String())
	assert.Empty(t, sbSessions(t, srv))
}
