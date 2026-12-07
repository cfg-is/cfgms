// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #2782: tests for WebAuthn passkey / FIDO2 registration.
//
// Coverage:
//   - begin: account-not-found, invalid username (INVALID_USERNAME), happy-path (session stored server-side)
//   - finish: invalid username, stale challenge (SESSION_EXPIRED), reused challenge (single-use via
//     LoadAndDelete), origin mismatch, RP-ID mismatch, client-supplied assurance field ignored,
//     happy-path (HTTP 201, credential persisted) using W3C spec vectors
//   - TOTP / AssuranceStrong separation (source-level grep — ADR-021 Decision 2)
//
// Server setups are shared across related subtests to bound total test runtime on
// 2-vCPU CI runners with race instrumentation: 4 setups instead of 9.
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/softauthn"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// Test vectors from github.com/go-webauthn/webauthn@v0.17.0/protocol/credential_test.go.
// Real device attestations for the webauthn.io Relying Party (none-format, ES256).
const (
	tvChallenge         = "W8GzFU8pGjhoRbWrLDlamAfq_y4S1CZG1VuoeRLARrE"
	tvCredentialID      = "6xrtBhJQW6QU4tOaB4rrHaS2Ks0yDDL_q8jDC16DEjZ-VLVf4kCRkvl2xp2D71sTPYns-exsHQHTy3G-zJRK8g"
	tvClientDataJSON    = "eyJjaGFsbGVuZ2UiOiJXOEd6RlU4cEdqaG9SYldyTERsYW1BZnFfeTRTMUNaRzFWdW9lUkxBUnJFIiwib3JpZ2luIjoiaHR0cHM6Ly93ZWJhdXRobi5pbyIsInR5cGUiOiJ3ZWJhdXRobi5jcmVhdGUifQ"
	tvAttestationObject = "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjEdKbqkhPJnC90siSSsyDPQCYqlMGpUKA5fyklC2CEHvBBAAAAAAAAAAAAAAAAAAAAAAAAAAAAQOsa7QYSUFukFOLTmgeK6x2ktirNMgwy_6vIwwtegxI2flS1X-JAkZL5dsadg-9bEz2J7PnsbB0B08txvsyUSvKlAQIDJiABIVggLKF5xS0_BntttUIrm2Z2tgZ4uQDwllbdIfrrBMABCNciWCDHwin8Zdkr56iSIh0MrB5qZiEzYLQpEOREhMUkY6q4Vw"
	tvRPID              = "webauthn.io"
	tvOrigin            = "https://webauthn.io"
)

// setupWebAuthnServer returns a test Server with the WebAuthn RP configured using the
// supplied rpID/rpOrigins, and a pre-created web account for webauthnTestUsername.
func setupWebAuthnServer(t *testing.T, rpID string, rpOrigins []string) (*Server, string) {
	t.Helper()
	const username = "webauthn-test-user"

	server := setupTestServer(t)

	wa, err := NewWebAuthnFromConfig(rpID, rpID, rpOrigins)
	require.NoError(t, err)
	server.SetWebAuthn(wa)

	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{
		Username: username,
	})
	require.Equal(t, http.StatusCreated, rec.Code, "create account: %s", rec.Body.String())

	return server, username
}

// principalForAccount builds a Principal whose ID is username's real account ID
// (uuid.New(), not the username string) — the identifier handlePresenceBegin and
// handlePresenceFinish actually resolve via getAccountByID (Issue #4287 fix).
func principalForAccount(t *testing.T, server *Server, username string) *Principal {
	t.Helper()
	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct, "account %q must exist", username)
	return &Principal{ID: acct.ID, Name: username}
}

// tvSession builds a minimal webauthn.SessionData keyed to the test-vector challenge.
func tvSession(userID []byte, rpID string) webauthn.SessionData {
	return webauthn.SessionData{
		Challenge:        tvChallenge,
		RelyingPartyID:   rpID,
		UserID:           userID,
		UserVerification: protocol.VerificationRequired,
		Expires:          time.Now().Add(10 * time.Minute),
	}
}

// injectSession stores a webAuthnPendingSession directly, bypassing the begin step.
func injectSession(s *Server, username string, session webauthn.SessionData, ttl time.Duration) {
	s.webAuthnSessions.Store(username, &webAuthnPendingSession{
		data:    session,
		expires: time.Now().Add(ttl),
	})
}

// finishBody builds a JSON PublicKeyCredential registration response body.
// clientDataJSON and attestationObject are base64url-encoded strings.
func finishBody(t *testing.T, credID, clientDataJSON, attObj string) *bytes.Reader {
	t.Helper()
	type inner struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
	}
	type outer struct {
		ID       string `json:"id"`
		RawID    string `json:"rawId"`
		Type     string `json:"type"`
		Response inner  `json:"response"`
	}
	b, err := json.Marshal(outer{
		ID: credID, RawID: credID, Type: "public-key",
		Response: inner{ClientDataJSON: clientDataJSON, AttestationObject: attObj},
	})
	require.NoError(t, err)
	return bytes.NewReader(b)
}

// doBegin calls handleWebAuthnRegisterBegin directly.
func doBegin(t *testing.T, server *Server, username string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("/api/v1/accounts/%s/webauthn/register/begin", username), nil)
	req = withVars(req, map[string]string{"username": username})
	req = withPrincipal(req, testAdminPrincipal())
	rec := httptest.NewRecorder()
	server.handleWebAuthnRegisterBegin(rec, req)
	return rec
}

// doFinish calls handleWebAuthnRegisterFinish directly.
func doFinish(t *testing.T, server *Server, username string, body *bytes.Reader) *httptest.ResponseRecorder {
	t.Helper()
	if body == nil {
		body = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("/api/v1/accounts/%s/webauthn/register/finish", username), body)
	req = withVars(req, map[string]string{"username": username})
	req = withPrincipal(req, testAdminPrincipal())
	rec := httptest.NewRecorder()
	server.handleWebAuthnRegisterFinish(rec, req)
	return rec
}

// errCode unmarshals the error code from a JSON error-response body.
func errCode(t *testing.T, body []byte) string {
	t.Helper()
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(body, &resp), "parse error response: %s", string(body))
	require.NotNil(t, resp.Error)
	return resp.Error.Code
}

// TestWebAuthnNotConfigured verifies that both begin and finish return
// 503/WEBAUTHN_NOT_CONFIGURED when no WebAuthn instance has been set on the server.
// Uses a single plain server (no SetWebAuthn) shared for both assertions.
func TestWebAuthnNotConfigured(t *testing.T) {
	server := setupTestServer(t)

	rec := doBegin(t, server, "any-user")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", errCode(t, rec.Body.Bytes()))

	rec2 := doFinish(t, server, "any-user", nil)
	assert.Equal(t, http.StatusServiceUnavailable, rec2.Code)
	assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", errCode(t, rec2.Body.Bytes()))
}

// TestWebAuthnRegistration groups begin and finish tests under a single shared server
// (tvRPID + tvOrigin). Subtests run sequentially; each injectSession call overwrites
// any leftover session from a prior subtest, so there is no cross-subtest interference.
// A separate server is created only for the RPID-mismatch case which needs a different
// RPID configuration.
func TestWebAuthnRegistration(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})

	// Fetch account ID once; all subtests that need it reference this variable.
	// None of the negative finish tests register a credential, so the account is stable.
	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)
	userID := []byte(acct.ID)

	// --- Begin subtests ---

	t.Run("Begin_AccountNotFound", func(t *testing.T) {
		rec := doBegin(t, server, "no-such-user")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "ACCOUNT_NOT_FOUND", errCode(t, rec.Body.Bytes()))
	})

	t.Run("Begin_InvalidUsername", func(t *testing.T) {
		// "xy" is two chars — fails ^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$ (min 3 chars total).
		rec := doBegin(t, server, "xy")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "INVALID_USERNAME", errCode(t, rec.Body.Bytes()))
	})

	t.Run("Finish_InvalidUsername", func(t *testing.T) {
		rec := doFinish(t, server, "xy", nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "INVALID_USERNAME", errCode(t, rec.Body.Bytes()))
	})

	t.Run("Begin_Success", func(t *testing.T) {
		rec := doBegin(t, server, username)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		var resp APIResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		opts, ok := resp.Data.(map[string]interface{})
		require.True(t, ok, "response.data must be an object")
		pk, ok := opts["publicKey"].(map[string]interface{})
		require.True(t, ok, "response.data.publicKey must be present")
		assert.NotEmpty(t, pk["challenge"], "server must include a challenge in the creation options")

		// The pending session must be stored server-side (not trusted from the client).
		rawSession, loaded := server.webAuthnSessions.Load(username)
		require.True(t, loaded, "session must be stored after begin")
		pending, ok := rawSession.(*webAuthnPendingSession)
		require.True(t, ok)
		assert.False(t, time.Now().After(pending.expires), "freshly created session must not be expired")
		assert.NotEmpty(t, pending.data.Challenge, "server-side session must carry the challenge")
	})

	// --- Finish negative subtests (three distinct per issue AC) ---

	// TestWebAuthnFinish_StaleChallenge: session past its TTL is rejected with SESSION_EXPIRED
	// before FinishRegistration runs.
	t.Run("Finish_StaleChallenge", func(t *testing.T) {
		// Session whose TTL has already elapsed (negative duration → past).
		injectSession(server, username, tvSession(userID, tvRPID), -1*time.Second)

		rec := doFinish(t, server, username, nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "SESSION_EXPIRED", errCode(t, rec.Body.Bytes()))
	})

	// TestWebAuthnFinish_ReusedChallenge: single-use enforcement — the pending session is
	// deleted on every finish attempt (LoadAndDelete), so a second call returns
	// NO_ACTIVE_REGISTRATION regardless of the first call's outcome.
	t.Run("Finish_ReusedChallenge", func(t *testing.T) {
		injectSession(server, username, tvSession(userID, tvRPID), 10*time.Minute)

		// First call: session exists → LoadAndDelete consumes it → FinishRegistration fails
		// on the empty body (WEBAUTHN_VERIFY_ERROR), but the session is gone either way.
		firstRec := doFinish(t, server, username, nil)
		assert.Equal(t, http.StatusBadRequest, firstRec.Code)
		assert.NotEqual(t, "NO_ACTIVE_REGISTRATION", errCode(t, firstRec.Body.Bytes()),
			"first call must find the session (not return NO_ACTIVE_REGISTRATION)")

		// Second call: session was already consumed — must return NO_ACTIVE_REGISTRATION.
		secondRec := doFinish(t, server, username, nil)
		assert.Equal(t, http.StatusBadRequest, secondRec.Code)
		assert.Equal(t, "NO_ACTIVE_REGISTRATION", errCode(t, secondRec.Body.Bytes()),
			"session consumed on first call; second call must fail immediately")
	})

	// TestWebAuthnFinish_OriginMismatch: a clientDataJSON whose origin field does not appear
	// in RPOrigins is rejected. Distinct from RPIDMismatch: only origin is wrong here.
	t.Run("Finish_OriginMismatch", func(t *testing.T) {
		injectSession(server, username, tvSession(userID, tvRPID), 10*time.Minute)

		// clientDataJSON with correct challenge but wrong origin. The attestationObject
		// carries the webauthn.io RPID hash (correct for this test — only origin is wrong).
		wrongOriginCDJ := base64.RawURLEncoding.EncodeToString([]byte(
			`{"challenge":"` + tvChallenge + `","origin":"https://evil.example.com","type":"webauthn.create"}`,
		))
		rec := doFinish(t, server, username, finishBody(t, tvCredentialID, wrongOriginCDJ, tvAttestationObject))

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "WEBAUTHN_VERIFY_ERROR", errCode(t, rec.Body.Bytes()),
			"origin mismatch must produce WEBAUTHN_VERIFY_ERROR")
	})

	// TestWebAuthnFinish_RPIDMismatch: a response whose authData carries an RP-ID hash for
	// a different domain is rejected even when the origin is allowed. Needs its own server
	// because the RPID is different from the shared server's RPID.
	t.Run("Finish_RPIDMismatch", func(t *testing.T) {
		// Configure the server with a different RPID but add the test-vector origin to
		// RPOrigins so the origin check passes and only the RPID hash check fails.
		const wrongRPID = "wrong.example.com"
		mismatchServer, mismatchUsername := setupWebAuthnServer(t, wrongRPID, []string{tvOrigin})

		mismatchAcct, err := mismatchServer.getAccount(context.Background(), mismatchUsername)
		require.NoError(t, err)
		require.NotNil(t, mismatchAcct)

		injectSession(mismatchServer, mismatchUsername, tvSession([]byte(mismatchAcct.ID), wrongRPID), 10*time.Minute)

		// tvClientDataJSON has origin=https://webauthn.io (allowed) and challenge=tvChallenge (matching).
		// tvAttestationObject's authData carries sha256("webauthn.io") as rpIdHash.
		// The server expects sha256("wrong.example.com") — mismatch → WEBAUTHN_VERIFY_ERROR.
		rec := doFinish(t, mismatchServer, mismatchUsername, finishBody(t, tvCredentialID, tvClientDataJSON, tvAttestationObject))

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "WEBAUTHN_VERIFY_ERROR", errCode(t, rec.Body.Bytes()),
			"RP-ID mismatch must produce WEBAUTHN_VERIFY_ERROR")
	})

	// TestWebAuthnFinish_ClientAssuranceIgnored: an extra "assurance":"strong" field in the
	// request body is silently ignored — the server fails for a legitimate WebAuthn reason
	// (origin mismatch here), not because it tried to act on the assurance claim.
	// ADR-021 Decision 1: AssuranceStrong is derived from cryptographic verification only.
	t.Run("Finish_ClientAssuranceIgnored", func(t *testing.T) {
		injectSession(server, username, tvSession(userID, tvRPID), 10*time.Minute)

		// Include an extra top-level "assurance":"strong" field that the handler must ignore.
		// Wrong origin ensures FinishRegistration fails for a known WebAuthn reason.
		wrongOriginCDJ := base64.RawURLEncoding.EncodeToString([]byte(
			`{"challenge":"` + tvChallenge + `","origin":"https://evil.example.com","type":"webauthn.create"}`,
		))
		type bodyWithAssurance struct {
			ID        string `json:"id"`
			RawID     string `json:"rawId"`
			Type      string `json:"type"`
			Assurance string `json:"assurance"` // client-supplied; must be silently discarded
			Response  struct {
				ClientDataJSON    string `json:"clientDataJSON"`
				AttestationObject string `json:"attestationObject"`
			} `json:"response"`
		}
		payload, err := json.Marshal(bodyWithAssurance{
			ID: tvCredentialID, RawID: tvCredentialID, Type: "public-key",
			Assurance: "strong",
			Response: struct {
				ClientDataJSON    string `json:"clientDataJSON"`
				AttestationObject string `json:"attestationObject"`
			}{ClientDataJSON: wrongOriginCDJ, AttestationObject: tvAttestationObject},
		})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost,
			"/api/v1/accounts/"+username+"/webauthn/register/finish",
			bytes.NewReader(payload))
		req = withVars(req, map[string]string{"username": username})
		req = withPrincipal(req, testAdminPrincipal())
		rec := httptest.NewRecorder()
		server.handleWebAuthnRegisterFinish(rec, req)

		// Must fail for WebAuthn verification (origin mismatch), NOT for "invalid assurance"
		// or any error stemming from the server trying to interpret the assurance claim.
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "WEBAUTHN_VERIFY_ERROR", errCode(t, rec.Body.Bytes()),
			"only the WebAuthn verification result may drive the error code; assurance field is ignored")
	})

	// Finish_Success: happy path — valid credential is accepted, persisted, and the handler
	// returns HTTP 201 Created. Uses the W3C Level 3 §16.2 NoneES256 spec test vector
	// (https://www.w3.org/TR/webauthn-3/#sctn-test-vectors-none-es256). A fresh server
	// is required because the spec vector's RPID and origin differ from the shared server.
	//
	// The session uses VerificationPreferred (not Required) so that the spec vector
	// credential (UV flag not set by the spec's test authenticator) passes FinishRegistration.
	// UV enforcement in the production flow is ensured by BeginRegistration using
	// UserVerification: VerificationRequired — this test is exercising the credential
	// serialization and persistence path (persistAccount / loadAccountFromStore).
	t.Run("Finish_Success", func(t *testing.T) {
		const (
			svRPID   = "example.org"
			svOrigin = "https://example.org"
			// W3C Level 3 §16.2 NoneES256 spec test vector (hex-encoded).
			svAttObjectHex  = "a363666d74646e6f6e656761747453746d74a068617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b559000000008446ccb9ab1db374750b2367ff6f3a1f0020f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220" //nolint:gosec // W3C Level 3 §16.2 spec test vector, not a real credential secret
			svClientDataHex = "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a22414d4d507434557878475453746e63647134313759447742466938767049612d7077386f4f755657345441222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a20426b5165446a646354427258426941774a544c453551227d"
			svCredIDHex     = "f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4" //nolint:gosec // W3C Level 3 §16.2 spec test vector credential ID, not a real credential secret
			svChallengeHex  = "00c30fb78531c464d2b6771dab8d7b603c01162f2fa486bea70f283ae556e130"
		)

		svServer, svUsername := setupWebAuthnServer(t, svRPID, []string{svOrigin})
		svAcct, err := svServer.getAccount(context.Background(), svUsername)
		require.NoError(t, err)

		svAttObj, err := hex.DecodeString(svAttObjectHex)
		require.NoError(t, err)
		svCDJ, err := hex.DecodeString(svClientDataHex)
		require.NoError(t, err)
		svCredIDBytes, err := hex.DecodeString(svCredIDHex)
		require.NoError(t, err)
		svChallengeBytes, err := hex.DecodeString(svChallengeHex)
		require.NoError(t, err)

		svCredIDStr := base64.RawURLEncoding.EncodeToString(svCredIDBytes)
		svChallenge := base64.RawURLEncoding.EncodeToString(svChallengeBytes)

		session := webauthn.SessionData{
			Challenge:        svChallenge,
			UserID:           []byte(svAcct.ID),
			UserVerification: protocol.VerificationPreferred,
			RelyingPartyID:   svRPID,
			// CredParams is populated by BeginRegistration in the real flow;
			// injected sessions must include it so FinishRegistration can verify
			// the credential's public key algorithm. ES256 matches the spec vector.
			CredParams: []protocol.CredentialParameter{
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			},
		}
		injectSession(svServer, svUsername, session, 10*time.Minute)

		body := finishBody(t, svCredIDStr,
			base64.RawURLEncoding.EncodeToString(svCDJ),
			base64.RawURLEncoding.EncodeToString(svAttObj))
		rec := doFinish(t, svServer, svUsername, body)
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())

		updated, err := svServer.getAccount(context.Background(), svUsername)
		require.NoError(t, err)
		require.Len(t, updated.Credentials, 1, "credential must be persisted after successful registration")
		assert.Equal(t, svCredIDBytes, updated.Credentials[0].ID,
			"persisted credential ID must match the spec test vector")
	})
}

// --- Issue #2783: list and revoke endpoint tests ---

// doListCredentials calls handleWebAuthnListCredentials directly.
func doListCredentials(t *testing.T, server *Server, username string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/v1/accounts/%s/webauthn/credentials", username), nil)
	req = withVars(req, map[string]string{"username": username})
	req = withPrincipal(req, testAdminPrincipal())
	rec := httptest.NewRecorder()
	server.handleWebAuthnListCredentials(rec, req)
	return rec
}

// doRevokeCredential calls handleWebAuthnRevokeCredential directly.
func doRevokeCredential(t *testing.T, server *Server, username, credIDParam string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("/api/v1/accounts/%s/webauthn/revoke/%s", username, credIDParam), nil)
	req = withVars(req, map[string]string{"username": username, "credential_id": credIDParam})
	req = withPrincipal(req, testAdminPrincipal())
	rec := httptest.NewRecorder()
	server.handleWebAuthnRevokeCredential(rec, req)
	return rec
}

// injectCredential adds a synthetic WebAuthn credential directly to a web account,
// bypassing the full registration ceremony.
func injectCredential(t *testing.T, server *Server, username string, credID []byte) {
	t.Helper()
	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct, "account %q must exist before injecting a credential", username)
	acct.Credentials = append(acct.Credentials, WebAuthnCredential{
		ID:           credID,
		Label:        "injected-test-credential",
		RegisteredAt: time.Now(),
	})
	require.NoError(t, server.persistAccount(context.Background(), acct, "test-injector"))
}

// TestWebAuthnListCredentials verifies handleWebAuthnListCredentials (Issue #2783).
func TestWebAuthnListCredentials(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})

	t.Run("empty list when no credentials registered", func(t *testing.T) {
		rec := doListCredentials(t, server, username)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		var envelope struct {
			Data WebAuthnListResponse `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope))
		assert.Equal(t, username, envelope.Data.Username)
		assert.Empty(t, envelope.Data.Credentials, "newly-created account has no credentials")
	})

	credID := []byte("test-credential-id-bytes")
	injectCredential(t, server, username, credID)

	t.Run("lists injected credential with base64url ID", func(t *testing.T) {
		rec := doListCredentials(t, server, username)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		var envelope struct {
			Data WebAuthnListResponse `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope))
		require.Len(t, envelope.Data.Credentials, 1)
		assert.Equal(t, base64.RawURLEncoding.EncodeToString(credID), envelope.Data.Credentials[0].ID)
	})

	t.Run("account not found returns 404", func(t *testing.T) {
		rec := doListCredentials(t, server, "no-such-user")
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("invalid username returns 400", func(t *testing.T) {
		// Use a placeholder URL path; inject the invalid username via withVars so
		// httptest.NewRequest doesn't panic on the special characters.
		req := httptest.NewRequest(http.MethodGet,
			"/api/v1/accounts/placeholder/webauthn/credentials", nil)
		req = withVars(req, map[string]string{"username": "bad user!"})
		req = withPrincipal(req, testAdminPrincipal())
		rec := httptest.NewRecorder()
		server.handleWebAuthnListCredentials(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

// TestWebAuthnAdminPath_TenantScope_CrossTenantReturns404 is the [REQUIRED TEST] for
// Issue #4334: resolveAccountForCredentials' admin (mTLS/API-key) path resolved the
// target account by path username with no tenant check at all — a caller scoped to
// tenant-a must be refused (404, to avoid disclosing existence) when listing WebAuthn
// credentials for an account in sibling tenant tenant-b. This must succeed (list the
// credentials) before the fix and be refused after.
func TestWebAuthnAdminPath_TenantScope_CrossTenantReturns404(t *testing.T) {
	server := setupTestServer(t)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	server.SetWebAuthn(wa)

	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{
		Username: "tenant-b-webauthn-user",
		TenantID: "tenant-b",
	})
	require.Equal(t, http.StatusCreated, rec.Code, "setup: create account in tenant-b")

	req := httptest.NewRequest(http.MethodGet,
		"/api/v1/accounts/tenant-b-webauthn-user/webauthn/credentials", nil)
	req = withVars(req, map[string]string{"username": "tenant-b-webauthn-user"})
	req = withPrincipal(req, &Principal{
		ID: "tenant-a-admin", TenantID: "tenant-a", Assurance: session.AssuranceStrong, ImplicitAdmin: true,
	})
	rec = httptest.NewRecorder()
	server.handleWebAuthnListCredentials(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
}

// TestWebAuthnAdminPath_TenantScope_OwnTenantSucceeds verifies a caller scoped to
// tenant-a CAN list WebAuthn credentials for an account in its own tenant.
func TestWebAuthnAdminPath_TenantScope_OwnTenantSucceeds(t *testing.T) {
	server := setupTestServer(t)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	server.SetWebAuthn(wa)

	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{
		Username: "tenant-a-webauthn-user",
		TenantID: "tenant-a",
	})
	require.Equal(t, http.StatusCreated, rec.Code, "setup: create account in tenant-a")

	req := httptest.NewRequest(http.MethodGet,
		"/api/v1/accounts/tenant-a-webauthn-user/webauthn/credentials", nil)
	req = withVars(req, map[string]string{"username": "tenant-a-webauthn-user"})
	req = withPrincipal(req, &Principal{
		ID: "tenant-a-admin", TenantID: "tenant-a", Assurance: session.AssuranceStrong, ImplicitAdmin: true,
	})
	rec = httptest.NewRecorder()
	server.handleWebAuthnListCredentials(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
}

// TestWebAuthnAdminPath_UnsetScope_Returns404 verifies the fail-closed contract
// (Issue #4316): a request reaching resolveAccountForCredentials' admin path with no
// TenantScope ever established is refused, never treated as unrestricted root access.
func TestWebAuthnAdminPath_UnsetScope_Returns404(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})

	req := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/v1/accounts/%s/webauthn/credentials", username), nil)
	req = withVars(req, map[string]string{"username": username})
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, &Principal{
		ID: "unset-scope-admin", Assurance: session.AssuranceStrong,
	}))
	rec := httptest.NewRecorder()
	server.handleWebAuthnListCredentials(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
}

// TestWebAuthnRevokeCredential verifies handleWebAuthnRevokeCredential (Issue #2783).
func TestWebAuthnRevokeCredential(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})

	credID := []byte("revokable-credential-id")
	credIDParam := base64.RawURLEncoding.EncodeToString(credID)
	injectCredential(t, server, username, credID)

	t.Run("revokes existing credential and returns 204", func(t *testing.T) {
		rec := doRevokeCredential(t, server, username, credIDParam)
		assert.Equal(t, http.StatusNoContent, rec.Code, "body: %s", rec.Body.String())

		// Verify the credential is gone.
		acct, err := server.getAccount(context.Background(), username)
		require.NoError(t, err)
		assert.Empty(t, acct.Credentials, "credential must be removed after revocation")
	})

	t.Run("credential already revoked returns 404", func(t *testing.T) {
		rec := doRevokeCredential(t, server, username, credIDParam)
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("invalid base64url credential_id returns 400", func(t *testing.T) {
		rec := doRevokeCredential(t, server, username, "not!!valid$$base64")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("account not found returns 404", func(t *testing.T) {
		rec := doRevokeCredential(t, server, "no-such-user", credIDParam)
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("mTLS admin revoke last credential succeeds (no anti-lockout guard for non-cookie-auth)", func(t *testing.T) {
		// mTLS/API-key principals have no cookieAuthContextKey — the anti-lockout guard
		// (LAST_CREDENTIAL / 409) only applies to cookie-auth (human web) accounts.
		// An mTLS admin retains alternative access paths (ADR-021 §7), so the server
		// permits removal of the last credential for non-cookie-auth callers.
		_, secondUsername := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		lastCredID := []byte("last-credential")
		lastCredIDParam := base64.RawURLEncoding.EncodeToString(lastCredID)
		injectCredential(t, server, secondUsername, lastCredID)

		rec := doRevokeCredential(t, server, secondUsername, lastCredIDParam)
		assert.Equal(t, http.StatusNoContent, rec.Code,
			"mTLS admin (cookieAuth=false) must be allowed to revoke the last credential")
	})
}

// --- Issue #2992: IDOR fix, anti-lockout guard, and CAS atomicity tests ---

// withCookieAuth returns a request with cookieAuthContextKey=true and a principal
// whose ID is the given web account's UUID — matching the session layout set by
// authenticationMiddleware for cookie-authenticated requests.
func withCookieAuth(req *http.Request, acct *account) *http.Request {
	ctx := context.WithValue(req.Context(), cookieAuthContextKey, true)
	ctx = context.WithValue(ctx, principalContextKey, &Principal{
		ID:        acct.ID,
		Name:      acct.Username,
		Assurance: session.AssuranceStrong,
	})
	return req.WithContext(ctx)
}

// doListCredentialsCookieAuth calls handleWebAuthnListCredentials as the account owner
// via a cookie-authenticated session.
func doListCredentialsCookieAuth(t *testing.T, server *Server, acct *account, pathUsername string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/v1/accounts/%s/webauthn/credentials", pathUsername), nil)
	req = withVars(req, map[string]string{"username": pathUsername})
	req = withCookieAuth(req, acct)
	rec := httptest.NewRecorder()
	server.handleWebAuthnListCredentials(rec, req)
	return rec
}

// doRevokeCredentialCookieAuth calls handleWebAuthnRevokeCredential as the account
// owner via a cookie-authenticated session.
func doRevokeCredentialCookieAuth(t *testing.T, server *Server, acct *account, pathUsername, credIDParam string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("/api/v1/accounts/%s/webauthn/revoke/%s", pathUsername, credIDParam), nil)
	req = withVars(req, map[string]string{"username": pathUsername, "credential_id": credIDParam})
	req = withCookieAuth(req, acct)
	rec := httptest.NewRecorder()
	server.handleWebAuthnRevokeCredential(rec, req)
	return rec
}

// TestWebAuthnCredentialIDOR verifies that cookie-auth principals are confined to their
// own account (Issue #2992 IDOR fix).
func TestWebAuthnCredentialIDOR(t *testing.T) {
	server, usernameA := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})

	// Create a second account.
	recB := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "idor-account-b"})
	require.Equal(t, http.StatusCreated, recB.Code)

	acctA, err := server.getAccount(context.Background(), usernameA)
	require.NoError(t, err)
	require.NotNil(t, acctA)

	acctB, err := server.getAccount(context.Background(), "idor-account-b")
	require.NoError(t, err)
	require.NotNil(t, acctB)

	credID := []byte("idor-target-cred")
	injectCredential(t, server, acctB.Username, credID)
	credIDParam := base64.RawURLEncoding.EncodeToString(credID)

	t.Run("cookie-auth list returns 403 when path username != session account", func(t *testing.T) {
		// acctA's session, acctB's path — must be rejected.
		rec := doListCredentialsCookieAuth(t, server, acctA, acctB.Username)
		assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "FORBIDDEN", errCode(t, rec.Body.Bytes()))
	})

	t.Run("cookie-auth revoke returns 403 when path username != session account", func(t *testing.T) {
		rec := doRevokeCredentialCookieAuth(t, server, acctA, acctB.Username, credIDParam)
		assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "FORBIDDEN", errCode(t, rec.Body.Bytes()))
	})

	t.Run("cookie-auth list succeeds when path username matches session account", func(t *testing.T) {
		// acctA listing their own account — path matches session.
		rec := doListCredentialsCookieAuth(t, server, acctA, acctA.Username)
		assert.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	})

	t.Run("credential on acctB still present after blocked revoke attempts", func(t *testing.T) {
		freshB, err := server.getAccount(context.Background(), acctB.Username)
		require.NoError(t, err)
		require.Len(t, freshB.Credentials, 1, "acctB credential must not have been touched")
	})
}

// TestWebAuthnAntiLockout verifies the server-side anti-lockout guard for cookie-auth
// principals (Issue #2992).
func TestWebAuthnAntiLockout(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})

	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)

	credID := []byte("only-passkey")
	injectCredential(t, server, username, credID)
	credIDParam := base64.RawURLEncoding.EncodeToString(credID)

	t.Run("cookie-auth last credential returns 409 LAST_CREDENTIAL", func(t *testing.T) {
		rec := doRevokeCredentialCookieAuth(t, server, acct, username, credIDParam)
		assert.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "LAST_CREDENTIAL", errCode(t, rec.Body.Bytes()))
	})

	t.Run("credential still present after blocked revoke", func(t *testing.T) {
		fresh, err := server.getAccount(context.Background(), username)
		require.NoError(t, err)
		require.Len(t, fresh.Credentials, 1, "credential must not have been removed")
	})

	t.Run("cookie-auth revoke succeeds when two credentials exist", func(t *testing.T) {
		// Add a second credential so the first can be revoked.
		secondCredID := []byte("backup-passkey")
		injectCredential(t, server, username, secondCredID)

		// Reload the account (cache may have stale credential count).
		acct, err = server.getAccount(context.Background(), username)
		require.NoError(t, err)

		rec := doRevokeCredentialCookieAuth(t, server, acct, username, credIDParam)
		assert.Equal(t, http.StatusNoContent, rec.Code, "body: %s", rec.Body.String())

		fresh, err := server.getAccount(context.Background(), username)
		require.NoError(t, err)
		assert.Len(t, fresh.Credentials, 1, "exactly one credential must remain")
	})
}

// TestWebAuthnRevokeCAS verifies that two concurrent revokes on a two-credential
// account leave exactly one credential — the CAS mutex prevents both from
// racing past the last-credential guard and zeroing the account (Issue #2992).
func TestWebAuthnRevokeCAS(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})

	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)

	credA := []byte("cas-cred-a")
	credB := []byte("cas-cred-b")
	injectCredential(t, server, username, credA)
	injectCredential(t, server, username, credB)

	credAParam := base64.RawURLEncoding.EncodeToString(credA)
	credBParam := base64.RawURLEncoding.EncodeToString(credB)

	// Reload after injection so the in-memory cache is consistent.
	acct, err = server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.Len(t, acct.Credentials, 2)

	// Two goroutines each try to revoke one credential concurrently.
	// The account starts with 2 credentials. Each revoke brings it to 1.
	// Both should succeed — neither should see LAST_CREDENTIAL.
	// After both complete, exactly 0 credentials remain (each saw 2→1, then 1→0).
	// The CAS mutex serialises them, so the post-conditions are deterministic.
	type result struct {
		code int
		body []byte
	}
	ch := make(chan result, 2)

	go func() {
		rec := doRevokeCredentialCookieAuth(t, server, acct, username, credAParam)
		ch <- result{rec.Code, rec.Body.Bytes()}
	}()
	go func() {
		rec := doRevokeCredentialCookieAuth(t, server, acct, username, credBParam)
		ch <- result{rec.Code, rec.Body.Bytes()}
	}()

	r1 := <-ch
	r2 := <-ch

	// Both revokes target distinct credentials on a 2-credential account.
	// The serialized order is: first removes one (1 left), second removes the other (0 left).
	// With cookie-auth the last-credential guard fires if count reaches 0 during a revoke.
	// The first goroutine sees 2 credentials and removes one → 1 remains.
	// The second goroutine (now running with a fresh reload) sees 1 credential and its target
	// is the other, leaving 0 — which triggers LAST_CREDENTIAL if cookieAuth.
	//
	// Correct behaviour: exactly one of the two returns 204, the other returns 409.
	codes := []int{r1.code, r2.code}
	noContent := 0
	conflict := 0
	for _, c := range codes {
		switch c {
		case http.StatusNoContent:
			noContent++
		case http.StatusConflict:
			conflict++
		}
	}
	assert.Equal(t, 1, noContent, "exactly one revoke must succeed (204)")
	assert.Equal(t, 1, conflict, "exactly one revoke must be blocked by the anti-lockout guard (409)")

	// The account must have exactly one credential remaining.
	final, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	assert.Len(t, final.Credentials, 1, "CAS must leave exactly one credential")
}

// --- Issue #2784: presence ceremony handler error-path tests ---

// doPresenceBegin calls handlePresenceBegin directly. Pass nil principal to omit
// the principal from the request context, exercising the 401 path.
func doPresenceBegin(t *testing.T, server *Server, principal *Principal) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/presence/begin", nil)
	if principal != nil {
		req = withPrincipal(req, principal)
	}
	rec := httptest.NewRecorder()
	server.handlePresenceBegin(rec, req)
	return rec
}

// doPresenceBeginForRelay calls handlePresenceBegin the way the relay page does:
// with the cli_presence_request_id query parameter and no body (Issue #5272).
func doPresenceBeginForRelay(t *testing.T, server *Server, principal *Principal, relayRequestID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/webauthn/presence/begin?"+cliPresenceRequestIDParam+"="+relayRequestID, nil)
	req = withPrincipal(req, principal)
	rec := httptest.NewRecorder()
	server.handlePresenceBegin(rec, req)
	return rec
}

// doPresenceBeginWithAction calls handlePresenceBegin with the action binding the
// browser step-up flow names (Issue #5142).
func doPresenceBeginWithAction(t *testing.T, server *Server, principal *Principal, action presenceActionBinding) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(action)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/presence/begin", bytes.NewReader(body))
	req = withPrincipal(req, principal)
	rec := httptest.NewRecorder()
	server.handlePresenceBegin(rec, req)
	return rec
}

// doPresenceFinish calls handlePresenceFinish directly with an empty body.
// Pass nil principal to omit the principal from the request context.
func doPresenceFinish(t *testing.T, server *Server, principal *Principal) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/presence/finish", bytes.NewReader(nil))
	if principal != nil {
		req = withPrincipal(req, principal)
	}
	rec := httptest.NewRecorder()
	server.handlePresenceFinish(rec, req)
	return rec
}

// injectPresenceSession stores a pending presence session directly into the server,
// bypassing handlePresenceBegin. Keyed by principalID (not a URL path variable).
func injectPresenceSession(s *Server, principalID string, sd webauthn.SessionData, ttl time.Duration) {
	s.webAuthnPresenceSessions.Store(principalID, &webAuthnPendingSession{
		data:    sd,
		expires: time.Now().Add(ttl),
	})
}

// TestWebAuthnPresenceBegin covers handlePresenceBegin, including the success path.
// BeginLogin only derives an assertion challenge from the account's registered credential
// IDs and stores server-side session data — it does not touch hardware. Hardware
// verification happens in FinishLogin (exercised in TestWebAuthnPresenceFinish). The
// happy path is therefore fully testable here with a synthetic injected credential.
func TestWebAuthnPresenceBegin(t *testing.T) {
	t.Run("Success_200_IssuesChallengeAndStoresSession", func(t *testing.T) {
		server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})

		// BeginLogin needs at least one registered credential ID. Inject one
		// synthetically to reach the success branch without a real ceremony.
		credID := []byte("presence-begin-cred-id")
		injectCredential(t, server, username, credID)

		// Principal ID must be the account's real ID — handlePresenceBegin resolves
		// it via getAccountByID (Issue #4287 fix).
		principal := principalForAccount(t, server, username)
		rec := doPresenceBegin(t, server, principal)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		// Response must carry a non-empty assertion challenge.
		var resp APIResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		opts, ok := resp.Data.(map[string]interface{})
		require.True(t, ok, "response.data must be an object")
		pk, ok := opts["publicKey"].(map[string]interface{})
		require.True(t, ok, "response.data.publicKey must be present")
		assert.NotEmpty(t, pk["challenge"], "BeginLogin must issue an assertion challenge")

		// Security-critical (ADR-021 Decision 4): the challenge must demand user
		// verification. A regression to "preferred"/"discouraged" — or dropping the
		// option — silently defeats the presence guarantee, so assert it explicitly.
		assert.Equal(t, "required", pk["userVerification"],
			"presence ceremony must require user verification (WithUserVerification(VerificationRequired))")

		// A single-use, time-bounded presence session must be stored keyed by principal ID.
		raw, ok := server.webAuthnPresenceSessions.Load(principal.ID)
		require.True(t, ok, "a presence session must be stored after begin")
		pending, ok := raw.(*webAuthnPendingSession)
		require.True(t, ok, "stored value must be a *webAuthnPendingSession")
		assert.False(t, time.Now().After(pending.expires), "freshly created session must not be expired")
		assert.NotEmpty(t, pending.data.Challenge, "server-side session must retain the challenge for FinishLogin")
	})

	t.Run("Not_Configured_503", func(t *testing.T) {
		server := setupTestServer(t)
		rec := doPresenceBegin(t, server, testAdminPrincipal())
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("No_Principal_401", func(t *testing.T) {
		server, _ := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		rec := doPresenceBegin(t, server, nil) // no principal in context
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "AUTHENTICATION_REQUIRED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("AccountNotFound_404", func(t *testing.T) {
		server, _ := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		// testAdminPrincipal has ID="test-mtls-admin"; no web account exists with that name.
		rec := doPresenceBegin(t, server, testAdminPrincipal())
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "ACCOUNT_NOT_FOUND", errCode(t, rec.Body.Bytes()))
	})

	t.Run("NoCredentials_409", func(t *testing.T) {
		server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		// A freshly-created account has zero credentials.
		principal := principalForAccount(t, server, username)
		rec := doPresenceBegin(t, server, principal)
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, "NO_CREDENTIALS", errCode(t, rec.Body.Bytes()))
	})
}

// TestWebAuthnPresenceFinish covers handlePresenceFinish error paths (Issue #2784).
// The success path (assertion verified + presence token minted) requires a real
// authenticator ceremony and is covered by the integration test suite.
func TestWebAuthnPresenceFinish(t *testing.T) {
	t.Run("Not_Configured_503", func(t *testing.T) {
		server := setupTestServer(t)
		rec := doPresenceFinish(t, server, testAdminPrincipal())
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("No_Principal_401", func(t *testing.T) {
		server, _ := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		rec := doPresenceFinish(t, server, nil) // no principal in context
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "AUTHENTICATION_REQUIRED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("AccountNotFound_404", func(t *testing.T) {
		server, _ := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		// testAdminPrincipal has ID="test-mtls-admin"; no web account with that name.
		rec := doPresenceFinish(t, server, testAdminPrincipal())
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "ACCOUNT_NOT_FOUND", errCode(t, rec.Body.Bytes()))
	})

	t.Run("NoActiveSession_400", func(t *testing.T) {
		server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		// Account exists but begin was never called — no presence session stored.
		principal := principalForAccount(t, server, username)
		rec := doPresenceFinish(t, server, principal)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "NO_ACTIVE_PRESENCE_SESSION", errCode(t, rec.Body.Bytes()))
	})

	t.Run("SessionExpired_400", func(t *testing.T) {
		server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		principal := principalForAccount(t, server, username)

		// Inject a presence session whose TTL has already elapsed, keyed by the same
		// real account ID handlePresenceFinish looks up.
		injectPresenceSession(server, principal.ID, tvSession([]byte(principal.ID), tvRPID), -1*time.Second)

		rec := doPresenceFinish(t, server, principal)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "SESSION_EXPIRED", errCode(t, rec.Body.Bytes()))
	})
}

// --- Issue #4287: CLI presence-relay action binding on handlePresenceFinish ---

// doPresenceFinishWithCliRequest calls handlePresenceFinish with cliPresenceRequestIDParam
// set, optionally with a request body (nil = empty body, matching doPresenceFinish).
func doPresenceFinishWithCliRequest(t *testing.T, server *Server, principal *Principal, cliRequestID string, body *bytes.Reader) *httptest.ResponseRecorder {
	t.Helper()
	if body == nil {
		body = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/webauthn/presence/finish?"+cliPresenceRequestIDParam+"="+cliRequestID, body)
	if principal != nil {
		req = withPrincipal(req, principal)
	}
	rec := httptest.NewRecorder()
	server.handlePresenceFinish(rec, req)
	return rec
}

// TestWebAuthnPresenceFinish_CliRelay_UnknownRequest_404 verifies that an unknown or
// expired cli-presence request is rejected before any WebAuthn session is touched.
func TestWebAuthnPresenceFinish_CliRelay_UnknownRequest_404(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	principal := principalForAccount(t, server, username)

	rec := doPresenceFinishWithCliRequest(t, server, principal, "cli-presence-does-not-exist", nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, "REQUEST_NOT_FOUND", errCode(t, rec.Body.Bytes()))
}

// TestWebAuthnPresenceFinish_CliRelay_AccountMismatch_403 is the [REQUIRED TEST] for
// Desired State 3: the browser session running the ceremony must resolve to the same
// account that lodged the cli-presence request. Checked before the WebAuthn session is
// consumed — no begin/assertion is set up here, proving the fail-fast ordering.
func TestWebAuthnPresenceFinish_CliRelay_AccountMismatch_403(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	lodger := principalForAccount(t, server, username)
	lodger.Assurance = session.AssuranceStrong
	lodger.Channel = AuthChannelCfgBearer

	lodged := lodgeAndDecode(t, server, lodger, LodgeCliPresenceRequestBody{
		Method:     http.MethodPost,
		Path:       "/api/v1/modules/approvals/test-address/approve",
		BodyHash:   emptyBodyHashHex,
		Permission: "module:approve",
	})

	// A second, real account — otherwise the earlier ACCOUNT_NOT_FOUND check would
	// fire first and this test would not actually exercise the account-match check.
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "webauthn-test-user-2"})
	require.Equal(t, http.StatusCreated, rec.Code, "create second account: %s", rec.Body.String())
	otherApprover := principalForAccount(t, server, "webauthn-test-user-2")
	otherApprover.Assurance = session.AssuranceStrong

	finishRec := doPresenceFinishWithCliRequest(t, server, otherApprover, lodged.RequestID, nil)
	assert.Equal(t, http.StatusForbidden, finishRec.Code)
	assert.Equal(t, "REQUEST_ACCOUNT_MISMATCH", errCode(t, finishRec.Body.Bytes()))
}

// TestWebAuthnPresenceFinish_CliRelay_Success is the real end-to-end success path
// (Issue #4287, Desired State 2): a real ECDSA P-256 assertion, verified by
// wa.FinishLogin exactly as production does, mints an action-bound presence token and
// hands it to the durable cli-presence request record for the CLI's collect poll.
func TestWebAuthnPresenceFinish_CliRelay_Success(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	priv, pubKey := generateSyntheticCredential(t)
	credID := []byte("cli-presence-cred-1")
	injectSignCredential(t, server, username, credID, pubKey, 0)

	principal := principalForAccount(t, server, username)
	principal.Assurance = session.AssuranceStrong
	principal.Channel = AuthChannelCfgBearer

	lodged := lodgeAndDecode(t, server, principal, LodgeCliPresenceRequestBody{
		Method:     http.MethodPost,
		Path:       "/api/v1/modules/approvals/test-address/approve",
		BodyHash:   emptyBodyHashHex,
		Permission: "module:approve",
	})

	beginRec := doPresenceBeginForRelay(t, server, principal, lodged.RequestID)
	require.Equal(t, http.StatusOK, beginRec.Code, "body: %s", beginRec.Body.String())
	var beginResp APIResponse
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))
	optsMap, ok := beginResp.Data.(map[string]interface{})
	require.True(t, ok)
	pk, ok := optsMap["publicKey"].(map[string]interface{})
	require.True(t, ok)
	challengeB64, _ := pk["challenge"].(string)
	require.NotEmpty(t, challengeB64)

	assertionBody := webauthntest.Assert(t, priv, credID, tvRPID, tvOrigin, challengeB64, webauthntest.WithSignCount(1)).Reader()

	rec := doPresenceFinishWithCliRequest(t, server, principal, lodged.RequestID, assertionBody)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	var finishResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &finishResp))
	data, err := json.Marshal(finishResp.Data)
	require.NoError(t, err)
	var out WebAuthnPresenceFinishResponse
	require.NoError(t, json.Unmarshal(data, &out))
	require.NotEmpty(t, out.PresenceToken)

	// The minted token must carry the action binding read verbatim from the lodged
	// request — never from anything this "browser" request itself supplied.
	tokenHash := hashPresenceToken(out.PresenceToken)
	raw, found := server.presenceTokens.Load(tokenHash)
	require.True(t, found, "the minted token must still be present (not yet consumed by requirePermission)")
	record, ok := raw.(*presenceTokenRecord)
	require.True(t, ok)
	assert.Equal(t, http.MethodPost, record.boundMethod)
	assert.Equal(t, "/api/v1/modules/approvals/test-address/approve", record.boundPath)
	assert.Equal(t, emptyBodyHashHex, record.boundBodyHash)
	assert.Equal(t, "module:approve", record.boundPermissionID)

	// The durable cli-presence request must now be "approved" and carry the same
	// token, ready for the CLI's collect poll.
	stored, err := server.getCliPresenceRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, cliPresenceRequestStatusApproved, stored.Status)
	assert.Equal(t, out.PresenceToken, stored.PresenceToken)
	assert.Equal(t, principal.ID, stored.ApprovedBy)
}

// runBrowserPresenceCeremony runs begin (with action, if non-nil) and a real signed
// finish with no cli_presence_request_id, returning the finish recorder.
func runBrowserPresenceCeremony(t *testing.T, server *Server, username string, action *presenceActionBinding) (*httptest.ResponseRecorder, *Principal) {
	t.Helper()
	priv, pubKey := generateSyntheticCredential(t)
	credID := []byte("browser-presence-cred-1")
	injectSignCredential(t, server, username, credID, pubKey, 0)
	principal := principalForAccount(t, server, username)
	principal.Assurance = session.AssuranceStrong

	var beginRec *httptest.ResponseRecorder
	if action != nil {
		beginRec = doPresenceBeginWithAction(t, server, principal, *action)
	} else {
		beginRec = doPresenceBegin(t, server, principal)
	}
	require.Equal(t, http.StatusOK, beginRec.Code, "body: %s", beginRec.Body.String())
	var beginResp APIResponse
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))
	optsMap, ok := beginResp.Data.(map[string]interface{})
	require.True(t, ok)
	pk, ok := optsMap["publicKey"].(map[string]interface{})
	require.True(t, ok)
	challengeB64, _ := pk["challenge"].(string)
	require.NotEmpty(t, challengeB64)

	assertionBody := webauthntest.Assert(t, priv, credID, tvRPID, tvOrigin, challengeB64, webauthntest.WithSignCount(1)).Reader()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/presence/finish", assertionBody)
	req = withPrincipal(req, principal)
	rec := httptest.NewRecorder()
	server.handlePresenceFinish(rec, req)
	return rec, principal
}

// [REQUIRED TEST] Issue #5142: the browser presence finish path (no
// cli_presence_request_id) mints a token carrying the action named at begin.
func TestWebAuthnPresenceFinish_Browser_BindsActionFromBegin(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	action := presenceActionBinding{
		Method:       http.MethodPost,
		Path:         "/api/v1/modules/approvals/test-address/approve",
		BodyHash:     emptyBodyHashHex,
		PermissionID: "module:approve",
	}
	rec, _ := runBrowserPresenceCeremony(t, server, username, &action)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	var finishResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &finishResp))
	data, err := json.Marshal(finishResp.Data)
	require.NoError(t, err)
	var out WebAuthnPresenceFinishResponse
	require.NoError(t, json.Unmarshal(data, &out))
	require.NotEmpty(t, out.PresenceToken)

	raw, found := server.presenceTokens.Load(hashPresenceToken(out.PresenceToken))
	require.True(t, found)
	record, ok := raw.(*presenceTokenRecord)
	require.True(t, ok)
	assert.Equal(t, action.Method, record.boundMethod)
	assert.Equal(t, action.Path, record.boundPath)
	assert.Equal(t, action.BodyHash, record.boundBodyHash)
	assert.Equal(t, action.PermissionID, record.boundPermissionID)
}

// lodgeModuleApprove lodges a module:approve relay request as a cfg Bearer principal.
func lodgeModuleApprove(t *testing.T, server *Server, principal *Principal) string {
	t.Helper()
	return lodgeAndDecode(t, server, principal, LodgeCliPresenceRequestBody{
		Method:     http.MethodPost,
		Path:       "/api/v1/modules/approvals/test-address/approve",
		BodyHash:   emptyBodyHashHex,
		Permission: "module:approve",
	}).RequestID
}

// [REQUIRED TEST] Issue #5272: a relay request ID attaches only to the ceremony the
// relay started. Each mismatch is refused with REQUEST_CEREMONY_MISMATCH and no token
// is minted.
func TestWebAuthnPresenceFinish_RelayRequestCeremonyMismatch_403(t *testing.T) {
	cases := []struct {
		name     string
		beginID  func(a, b string) string
		finishID func(a, b string) string
	}{
		{"begin without id, finish with id", func(a, b string) string { return "" }, func(a, b string) string { return a }},
		{"begin with id, finish without id", func(a, b string) string { return a }, func(a, b string) string { return "" }},
		{"two different ids", func(a, b string) string { return a }, func(a, b string) string { return b }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
			_, pubKey := generateSyntheticCredential(t)
			injectSignCredential(t, server, username, []byte("mismatch-cred"), pubKey, 0)
			principal := principalForAccount(t, server, username)
			principal.Assurance = session.AssuranceStrong
			principal.Channel = AuthChannelCfgBearer

			idA := lodgeModuleApprove(t, server, principal)
			idB := lodgeModuleApprove(t, server, principal)

			var beginRec *httptest.ResponseRecorder
			if id := tc.beginID(idA, idB); id != "" {
				beginRec = doPresenceBeginForRelay(t, server, principal, id)
			} else {
				beginRec = doPresenceBegin(t, server, principal)
			}
			require.Equal(t, http.StatusOK, beginRec.Code, "body: %s", beginRec.Body.String())

			var rec *httptest.ResponseRecorder
			if id := tc.finishID(idA, idB); id != "" {
				rec = doPresenceFinishWithCliRequest(t, server, principal, id, nil)
			} else {
				rec = doPresenceFinish(t, server, principal)
			}
			assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
			assert.Equal(t, "REQUEST_CEREMONY_MISMATCH", errCode(t, rec.Body.Bytes()))
			count := 0
			server.presenceTokens.Range(func(_, _ any) bool { count++; return true })
			assert.Zero(t, count, "a mismatched ceremony must mint no token")
			_, stillPending := server.webAuthnPresenceSessions.Load(principal.ID)
			assert.True(t, stillPending, "a refused mismatch must leave the ceremony intact")
		})
	}
}

// A ceremony begun without a binding mints no token at all.
func TestWebAuthnPresenceFinish_Browser_NoBindingMintsNothing(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	rec, _ := runBrowserPresenceCeremony(t, server, username, nil)
	require.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, "PRESENCE_BINDING_REQUIRED", errCode(t, rec.Body.Bytes()))
	count := 0
	server.presenceTokens.Range(func(_, _ any) bool { count++; return true })
	assert.Zero(t, count, "no presence token may be minted without a binding")
}

// A begin body naming a partial binding is rejected up front.
func TestWebAuthnPresenceBegin_PartialBindingRejected(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	_, pubKey := generateSyntheticCredential(t)
	injectSignCredential(t, server, username, []byte("partial-cred"), pubKey, 0)
	principal := principalForAccount(t, server, username)
	rec := doPresenceBeginWithAction(t, server, principal, presenceActionBinding{Method: http.MethodPost, Path: "/x"})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// A begin body whose path is not an absolute, parseable request path is rejected up front.
func TestWebAuthnPresenceBegin_UnparsableBindingPathRejected(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	_, pubKey := generateSyntheticCredential(t)
	injectSignCredential(t, server, username, []byte("bad-path-cred"), pubKey, 0)
	principal := principalForAccount(t, server, username)
	for name, path := range map[string]string{
		"bad percent escape": "/api/v1/test/presence-action/bad%zzid",
		"relative path":      "api/v1/test/presence-action/x",
		"absolute URL":       "https://controller.example/api/v1/test/presence-action/x",
		"semicolon in query": "/api/v1/test/presence-action/x?a=1;b=2",
		"bad query escape":   "/api/v1/test/presence-action/x?a=%zz",
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(func() { server.webAuthnPresenceSessions.Delete(principal.ID) })
			rec := doPresenceBeginWithAction(t, server, principal, presenceActionBinding{
				Method: http.MethodPost, Path: path, BodyHash: emptyBodyHashHex, PermissionID: "module:approve",
			})
			require.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
			assert.Equal(t, "INVALID_REQUEST", errCode(t, rec.Body.Bytes()))
			_, pending := server.webAuthnPresenceSessions.Load(principal.ID)
			assert.False(t, pending, "a refused begin must leave no pending ceremony")
		})
	}
}

// --- Issue #2966: first-passkey enrollment via magic link ---

// setupEnrollServer creates a test server with a WebAuthn RP configured for the
// supplied rpID/origins, pre-creates a web account for the given username, and
// returns the server, username, and the raw enrollment magic-link token. The token
// is minted by handleCreateAccount (which issues it for zero-cred accounts).
func setupEnrollServer(t *testing.T, rpID string, rpOrigins []string, username string) (*Server, string, string) {
	t.Helper()
	server := setupTestServer(t)
	wa, err := NewWebAuthnFromConfig(rpID, rpID, rpOrigins)
	require.NoError(t, err)
	server.SetWebAuthn(wa)

	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username})
	require.Equal(t, http.StatusCreated, rec.Code, "create account: %s", rec.Body.String())

	var outer APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &outer))
	raw := outer.Data.(map[string]interface{})
	rawToken, _ := raw["enrollment_magic_link"].(string)
	require.NotEmpty(t, rawToken, "enrollment magic link must be minted on account creation")
	return server, username, rawToken
}

// doEnrollBegin calls handlePasskeyEnrollBegin directly with the supplied raw token.
func doEnrollBegin(t *testing.T, server *Server, rawToken string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/enroll/begin", nil)
	req.Header.Set(enrollmentTokenHeader, rawToken)
	rec := httptest.NewRecorder()
	server.handlePasskeyEnrollBegin(rec, req)
	return rec
}

// doEnrollFinish calls handlePasskeyEnrollFinish directly with the supplied raw token and body.
func doEnrollFinish(t *testing.T, server *Server, rawToken string, body *bytes.Reader) *httptest.ResponseRecorder {
	t.Helper()
	if body == nil {
		body = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/enroll/finish", body)
	req.Header.Set(enrollmentTokenHeader, rawToken)
	rec := httptest.NewRecorder()
	server.handlePasskeyEnrollFinish(rec, req)
	return rec
}

// injectEnrollSession stores a pending enrollment session keyed by the token's hash,
// bypassing the begin step — mirrors injectSession for the regular registration path.
func injectEnrollSession(s *Server, rawToken string, sess webauthn.SessionData, ttl time.Duration) {
	tokenHash := hashEnrollmentToken(rawToken)
	s.passkeyEnrollSessions.Store(tokenHash, &webAuthnPendingSession{
		data:    sess,
		expires: time.Now().Add(ttl),
	})
}

// TestPasskeyEnrollBegin tests the begin handler error paths and the happy path.
func TestPasskeyEnrollBegin(t *testing.T) {
	const username = "enroll-begin-user"
	server, _, rawToken := setupEnrollServer(t, tvRPID, []string{tvOrigin}, username)

	t.Run("NoWebAuthn", func(t *testing.T) {
		noWaServer := setupTestServer(t)
		rec := doEnrollBegin(t, noWaServer, rawToken)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("MissingToken", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/enroll/begin", nil)
		rec := httptest.NewRecorder()
		server.handlePasskeyEnrollBegin(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "MISSING_ENROLLMENT_TOKEN", errCode(t, rec.Body.Bytes()))
	})

	t.Run("InvalidToken", func(t *testing.T) {
		rec := doEnrollBegin(t, server, "aabbccddeeff001122334455667788990011223344") // valid length, wrong value
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "TOKEN_INVALID", errCode(t, rec.Body.Bytes()))
	})

	t.Run("ExpiredToken", func(t *testing.T) {
		// Create a separate account and manually expire the enrollment link.
		srv2, _, tok2 := setupEnrollServer(t, tvRPID, []string{tvOrigin}, "enroll-expired-user")
		acct2, err := srv2.getAccount(context.Background(), "enroll-expired-user")
		require.NoError(t, err)
		// Backdate the expiry by an hour so the token is already expired.
		acct2.EnrollmentLinkExpiresAt = acct2.EnrollmentLinkExpiresAt.Add(-73 * time.Hour)
		require.NoError(t, srv2.persistAccount(context.Background(), acct2, "test"))
		srv2.cacheAccount(acct2)

		rec := doEnrollBegin(t, srv2, tok2)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "TOKEN_INVALID", errCode(t, rec.Body.Bytes()))
	})

	t.Run("RevokedToken", func(t *testing.T) {
		srv3, _, tok3 := setupEnrollServer(t, tvRPID, []string{tvOrigin}, "enroll-revoked-user")
		acct3, err := srv3.getAccount(context.Background(), "enroll-revoked-user")
		require.NoError(t, err)
		acct3.EnrollmentLinkRevoked = true
		require.NoError(t, srv3.persistAccount(context.Background(), acct3, "test"))
		srv3.cacheAccount(acct3)

		rec := doEnrollBegin(t, srv3, tok3)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "TOKEN_INVALID", errCode(t, rec.Body.Bytes()))
	})

	t.Run("Success", func(t *testing.T) {
		rec := doEnrollBegin(t, server, rawToken)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

		// Verify the session is keyed by tokenHash, not by username.
		tokenHash := hashEnrollmentToken(rawToken)
		raw, loaded := server.passkeyEnrollSessions.Load(tokenHash)
		require.True(t, loaded, "session must be stored under tokenHash after enroll begin")
		pending, ok := raw.(*webAuthnPendingSession)
		require.True(t, ok)
		assert.False(t, time.Now().After(pending.expires), "session must not be expired")
		assert.NotEmpty(t, pending.data.Challenge, "server-side session must carry a challenge")

		// The session must NOT be stored under the username (self-scoping invariant).
		_, usernameKeyed := server.passkeyEnrollSessions.Load(username)
		assert.False(t, usernameKeyed, "session must be keyed by tokenHash, not username")
	})
}

// TestPasskeyEnrollFinish tests the finish handler error paths and the happy path.
func TestPasskeyEnrollFinish(t *testing.T) {
	// --- W3C Level 3 §16.2 NoneES256 spec test vector (same as Finish_Success above) ---
	const (
		svRPID          = "example.org"
		svOrigin        = "https://example.org"
		svAttObjectHex  = "a363666d74646e6f6e656761747453746d74a068617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b559000000008446ccb9ab1db374750b2367ff6f3a1f0020f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220" //nolint:gosec // W3C Level 3 §16.2 spec test vector, not a real credential secret
		svClientDataHex = "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a22414d4d507434557878475453746e63647134313759447742466938767049612d7077386f4f755657345441222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a20426b5165446a646354427258426941774a544c453551227d"
		svCredIDHex     = "f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4" //nolint:gosec // W3C Level 3 §16.2 spec test vector credential ID, not a real credential secret
		svChallengeHex  = "00c30fb78531c464d2b6771dab8d7b603c01162f2fa486bea70f283ae556e130"
		svUsername      = "enroll-finish-user"
	)

	svAttObj, err := hex.DecodeString(svAttObjectHex)
	require.NoError(t, err, "decode svAttObjectHex")
	svCDJ, err := hex.DecodeString(svClientDataHex)
	require.NoError(t, err, "decode svClientDataHex")
	svCredIDBytes, err := hex.DecodeString(svCredIDHex)
	require.NoError(t, err, "decode svCredIDHex")
	svChallengeBytes, err := hex.DecodeString(svChallengeHex)
	require.NoError(t, err, "decode svChallengeHex")
	svCredIDStr := base64.RawURLEncoding.EncodeToString(svCredIDBytes)
	svChallenge := base64.RawURLEncoding.EncodeToString(svChallengeBytes)

	t.Run("NoWebAuthn", func(t *testing.T) {
		noWaServer := setupTestServer(t)
		rec := doEnrollFinish(t, noWaServer, "aabbccddeeff001122334455667788990011223344", nil)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("MissingToken", func(t *testing.T) {
		srv, _, _ := setupEnrollServer(t, svRPID, []string{svOrigin}, "enroll-notoken-user")
		req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/enroll/finish", nil)
		rec := httptest.NewRecorder()
		srv.handlePasskeyEnrollFinish(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "MISSING_ENROLLMENT_TOKEN", errCode(t, rec.Body.Bytes()))
	})

	t.Run("NoActiveCeremony", func(t *testing.T) {
		srv, _, rawToken := setupEnrollServer(t, svRPID, []string{svOrigin}, "enroll-noceremony-user")
		// No begin call — no session in the map.
		rec := doEnrollFinish(t, srv, rawToken, nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "NO_ACTIVE_ENROLLMENT", errCode(t, rec.Body.Bytes()))
	})

	// TestPasskeyEnrollFinish_ConcurrentRedeem: LoadAndDelete is atomic, so only the
	// first finish call gets the session data. The second gets NO_ACTIVE_ENROLLMENT.
	t.Run("ConcurrentRedeem_SecondFailsWithNoActiveCeremony", func(t *testing.T) {
		srv, _, rawToken := setupEnrollServer(t, svRPID, []string{svOrigin}, "enroll-concurrent-user")
		acct, err := srv.getAccount(context.Background(), "enroll-concurrent-user")
		require.NoError(t, err)

		sess := webauthn.SessionData{
			Challenge:        svChallenge,
			UserID:           []byte(acct.ID),
			UserVerification: protocol.VerificationPreferred,
			RelyingPartyID:   svRPID,
			CredParams: []protocol.CredentialParameter{
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			},
		}
		injectEnrollSession(srv, rawToken, sess, 10*time.Minute)

		// First finish: session is consumed (body is wrong, so WebAuthn verify fails
		// with WEBAUTHN_VERIFY_ERROR — but the session is still deleted).
		first := doEnrollFinish(t, srv, rawToken, bytes.NewReader(nil))
		require.NotEqual(t, "NO_ACTIVE_ENROLLMENT", errCode(t, first.Body.Bytes()),
			"first call must find the session (not return NO_ACTIVE_ENROLLMENT)")

		// Second finish: session already consumed — must get NO_ACTIVE_ENROLLMENT.
		second := doEnrollFinish(t, srv, rawToken, bytes.NewReader(nil))
		assert.Equal(t, http.StatusBadRequest, second.Code)
		assert.Equal(t, "NO_ACTIVE_ENROLLMENT", errCode(t, second.Body.Bytes()),
			"second call must fail immediately because session was consumed by first")
	})

	t.Run("ExpiredSession", func(t *testing.T) {
		srv, _, rawToken := setupEnrollServer(t, svRPID, []string{svOrigin}, "enroll-expiredsession-user")
		acct, err := srv.getAccount(context.Background(), "enroll-expiredsession-user")
		require.NoError(t, err)

		sess := webauthn.SessionData{
			Challenge:      svChallenge,
			UserID:         []byte(acct.ID),
			RelyingPartyID: svRPID,
		}
		injectEnrollSession(srv, rawToken, sess, -1*time.Second) // already expired
		rec := doEnrollFinish(t, srv, rawToken, bytes.NewReader(nil))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "SESSION_EXPIRED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("TokenInvalidAtFinish", func(t *testing.T) {
		// Token is revoked between begin and finish: CAS check at finish rejects it.
		srv, _, rawToken := setupEnrollServer(t, svRPID, []string{svOrigin}, "enroll-tokeninvalid-user")
		acct, err := srv.getAccount(context.Background(), "enroll-tokeninvalid-user")
		require.NoError(t, err)

		sess := webauthn.SessionData{
			Challenge:      svChallenge,
			UserID:         []byte(acct.ID),
			RelyingPartyID: svRPID,
			CredParams: []protocol.CredentialParameter{
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			},
		}
		injectEnrollSession(srv, rawToken, sess, 10*time.Minute)

		// Revoke the token (simulating admin action between begin and finish).
		acct.EnrollmentLinkRevoked = true
		require.NoError(t, srv.persistAccount(context.Background(), acct, "test-admin"))
		srv.cacheAccount(acct)

		// Finish should fail with TOKEN_INVALID.
		// verifyEnrollmentToken runs before wa.FinishRegistration, so the result
		// is determinate: 401 TOKEN_INVALID, not a WebAuthn verification error.
		rec := doEnrollFinish(t, srv, rawToken,
			finishBody(t, svCredIDStr,
				base64.RawURLEncoding.EncodeToString(svCDJ),
				base64.RawURLEncoding.EncodeToString(svAttObj)))
		assert.Equal(t, http.StatusUnauthorized, rec.Code,
			"revoked token must produce 401 before WebAuthn verification is reached")
		assert.Equal(t, "TOKEN_INVALID", errCode(t, rec.Body.Bytes()),
			"revoked token must return TOKEN_INVALID error code")
	})

	t.Run("AlreadyEnrolled_CASPreconditionAtFinish", func(t *testing.T) {
		// A credential is added between begin and finish: CAS check at finish rejects it.
		srv, _, rawToken := setupEnrollServer(t, svRPID, []string{svOrigin}, "enroll-cas-user")
		acct, err := srv.getAccount(context.Background(), "enroll-cas-user")
		require.NoError(t, err)

		sess := webauthn.SessionData{
			Challenge:        svChallenge,
			UserID:           []byte(acct.ID),
			UserVerification: protocol.VerificationPreferred,
			RelyingPartyID:   svRPID,
			CredParams: []protocol.CredentialParameter{
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			},
		}
		injectEnrollSession(srv, rawToken, sess, 10*time.Minute)

		// Inject a credential directly (simulating another path adding a credential).
		injectCredential(t, srv, acct.Username, []byte("injected-credential"))

		// The finish should be rejected by the CAS check: account now has credentials.
		// WebAuthn verification passes first (server is configured for svRPID/svOrigin);
		// the CAS store-reload then finds the injected credential and returns 409.
		rec := doEnrollFinish(t, srv, rawToken,
			finishBody(t, svCredIDStr,
				base64.RawURLEncoding.EncodeToString(svCDJ),
				base64.RawURLEncoding.EncodeToString(svAttObj)))
		assert.Equal(t, http.StatusConflict, rec.Code,
			"CAS precondition must fire 409 when credentials exist in the store at finish time")
		assert.Equal(t, "ALREADY_ENROLLED", errCode(t, rec.Body.Bytes()),
			"CAS precondition must return ALREADY_ENROLLED error code")
	})

	// Success test: uses the W3C Level 3 §16.2 NoneES256 spec vector.
	t.Run("Success_FirstPasskeyPersisted", func(t *testing.T) {
		srv, _, rawToken := setupEnrollServer(t, svRPID, []string{svOrigin}, svUsername)
		acct, err := srv.getAccount(context.Background(), svUsername)
		require.NoError(t, err)

		sess := webauthn.SessionData{
			Challenge:        svChallenge,
			UserID:           []byte(acct.ID),
			UserVerification: protocol.VerificationPreferred,
			RelyingPartyID:   svRPID,
			CredParams: []protocol.CredentialParameter{
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			},
		}
		injectEnrollSession(srv, rawToken, sess, 10*time.Minute)

		body := finishBody(t, svCredIDStr,
			base64.RawURLEncoding.EncodeToString(svCDJ),
			base64.RawURLEncoding.EncodeToString(svAttObj))
		rec := doEnrollFinish(t, srv, rawToken, body)
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())

		// Credential must be persisted.
		updated, err := srv.getAccount(context.Background(), svUsername)
		require.NoError(t, err)
		require.Len(t, updated.Credentials, 1, "exactly one credential after enrollment")
		assert.Equal(t, svCredIDBytes, updated.Credentials[0].ID,
			"persisted credential ID must match the spec vector")

		// Enrollment token must be consumed (revoked).
		assert.True(t, updated.EnrollmentLinkRevoked,
			"enrollment token must be marked as consumed after successful enrollment")

		// Token must no longer be usable for a second enrollment begin.
		rec2 := doEnrollBegin(t, srv, rawToken)
		assert.Equal(t, http.StatusUnauthorized, rec2.Code,
			"token must be unusable after enrollment (single-use)")

		// Audit event must have been written.
		require.NoError(t, srv.auditManager.Flush(context.Background()))
		entries, err := srv.auditManager.QueryEntries(context.Background(),
			&business.AuditFilter{Actions: []string{"account.passkey_enrolled"}})
		require.NoError(t, err)
		require.NotEmpty(t, entries, "account.passkey_enrolled audit entry must be written on success")
		e := entries[0]
		assert.Equal(t, "account.passkey_enrolled", e.Action)
		assert.Equal(t, svUsername, e.ResourceID)
	})
}

// TestPasskeyEnroll_SelfScopedToTokenAccount verifies that the enrollment handlers
// resolve the target account from the TOKEN, not from any caller-supplied identifier.
// This is the core fix for the cross-account credential injection vulnerability.
func TestPasskeyEnroll_SelfScopedToTokenAccount(t *testing.T) {
	// Create two separate accounts: A and B, each with their own enrollment token.
	server := setupTestServer(t)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	server.SetWebAuthn(wa)

	recA := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "enroll-account-a"})
	require.Equal(t, http.StatusCreated, recA.Code)
	var outerA APIResponse
	require.NoError(t, json.Unmarshal(recA.Body.Bytes(), &outerA))
	tokenA := outerA.Data.(map[string]interface{})["enrollment_magic_link"].(string)

	recB := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "enroll-account-b"})
	require.Equal(t, http.StatusCreated, recB.Code)
	var outerB APIResponse
	require.NoError(t, json.Unmarshal(recB.Body.Bytes(), &outerB))
	tokenB := outerB.Data.(map[string]interface{})["enrollment_magic_link"].(string)

	// Call begin with account A's token: the ceremony is set up for account A.
	recBegin := doEnrollBegin(t, server, tokenA)
	require.Equal(t, http.StatusOK, recBegin.Code)

	// The session is keyed by tokenA's hash — not by username "enroll-account-b".
	hashA := hashEnrollmentToken(tokenA)
	_, loadedByHashA := server.passkeyEnrollSessions.Load(hashA)
	assert.True(t, loadedByHashA, "session must be stored under account-A's token hash")

	// Account B's token hash must NOT have a session (its begin was never called).
	hashB := hashEnrollmentToken(tokenB)
	_, loadedByHashB := server.passkeyEnrollSessions.Load(hashB)
	assert.False(t, loadedByHashB, "account-B's token hash must not have a session")

	// Using account B's token on finish with account A's active session must fail:
	// no session exists under tokenB's hash.
	recFinish := doEnrollFinish(t, server, tokenB, nil)
	assert.Equal(t, http.StatusBadRequest, recFinish.Code)
	assert.Equal(t, "NO_ACTIVE_ENROLLMENT", errCode(t, recFinish.Body.Bytes()),
		"presenting account-B's token when only account-A has an active session must fail")
}

// TestEnrollmentConfinement tests the enrollmentConfinementMiddleware server-side gate.
// AC: a zero-passkey cookie-auth session is refused all api routes; once enrolled (>0
// passkeys), the same request passes the confinement check.
func TestEnrollmentConfinement(t *testing.T) {
	server := setupTestServer(t)

	// A handler that always succeeds — we only test whether confinement blocks it.
	successHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	withCookieSession := func(req *http.Request, count int) *http.Request {
		ctx := context.WithValue(req.Context(), cookieAuthContextKey, true)
		ctx = context.WithValue(ctx, principalContextKey, &Principal{
			ID:                 "web-session-user",
			Assurance:          session.AssuranceBasic,
			AuthenticatorCount: count,
		})
		return req.WithContext(ctx)
	}

	t.Run("ZeroPasskeys_Blocked", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
		req = withCookieSession(req, 0)
		rec := httptest.NewRecorder()
		server.enrollmentConfinementMiddleware(successHandler).ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "ENROLLMENT_REQUIRED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("NegativeAuthenticatorCount_Blocked", func(t *testing.T) {
		// -1 means account load failed; fail-closed.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
		req = withCookieSession(req, -1)
		rec := httptest.NewRecorder()
		server.enrollmentConfinementMiddleware(successHandler).ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "ENROLLMENT_REQUIRED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("OnePasskey_Allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
		req = withCookieSession(req, 1)
		rec := httptest.NewRecorder()
		server.enrollmentConfinementMiddleware(successHandler).ServeHTTP(rec, req)
		// Confinement passes; the handler is reached.
		assert.Equal(t, http.StatusOK, rec.Code,
			"one passkey enrolled: confinement must allow the request")
	})

	t.Run("mTLSAdmin_NotBlockedByConfinement", func(t *testing.T) {
		// mTLS principal: cookieAuth is false → confinement does not apply.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
		ctx := context.WithValue(req.Context(), cookieAuthContextKey, false)
		ctx = context.WithValue(ctx, principalContextKey, &Principal{
			ID:                 "mtls-admin",
			Assurance:          session.AssuranceStrong,
			AuthenticatorCount: 0, // default zero for non-web-session principals
		})
		req = req.WithContext(ctx)
		rec := httptest.NewRecorder()
		server.enrollmentConfinementMiddleware(successHandler).ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code,
			"mTLS admin (cookieAuth=false) must not be blocked even with AuthenticatorCount=0")
	})

	t.Run("NoCookieAuth_NotBlocked", func(t *testing.T) {
		// Request with no cookie auth context at all.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
		rec := httptest.NewRecorder()
		server.enrollmentConfinementMiddleware(successHandler).ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code,
			"no cookie auth context must pass through confinement")
	})
}

// TestPasskeyEnroll_TokenHashing verifies that the enrollment token is never stored
// or compared in plaintext — the implementation must use hashEnrollmentToken (SHA-256)
// and constant-time compare (via verifyEnrollmentToken).
func TestPasskeyEnroll_TokenHashing(t *testing.T) {
	server := setupTestServer(t)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	server.SetWebAuthn(wa)

	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "token-hash-user"})
	require.Equal(t, http.StatusCreated, rec.Code)

	var outer APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &outer))
	rawToken := outer.Data.(map[string]interface{})["enrollment_magic_link"].(string)

	// The stored hash must differ from the raw token.
	acct, err := server.getAccount(context.Background(), "token-hash-user")
	require.NoError(t, err)
	assert.NotEqual(t, rawToken, acct.EnrollmentLinkHash,
		"stored hash must not equal the raw token (must be hashed)")

	// The hash must equal SHA-256(rawToken).
	expectedHash := hashEnrollmentToken(rawToken)
	assert.Equal(t, expectedHash, acct.EnrollmentLinkHash,
		"stored hash must be SHA-256 of the raw token")

	// The passkeyEnrollSessions sync.Map key (after begin) must be the token hash.
	recBegin := doEnrollBegin(t, server, rawToken)
	require.Equal(t, http.StatusOK, recBegin.Code)

	_, byHash := server.passkeyEnrollSessions.Load(hashEnrollmentToken(rawToken))
	assert.True(t, byHash, "session must be stored under the token hash, not the raw token")

	_, byRaw := server.passkeyEnrollSessions.Load(rawToken)
	assert.False(t, byRaw, "session must NOT be stored under the raw token")
}

// TestWebAuthnRegisterStaysAtAssuranceStrong verifies that the existing
// webauthn:register (add-to-existing) permission is NOT lowered by Issue #2966.
// The enrollment redemption routes are separate and have no entry in permissionAssurance.
func TestWebAuthnRegisterStaysAtAssuranceStrong(t *testing.T) {
	req, ok := permissionAssurance["webauthn:register"]
	require.True(t, ok, "webauthn:register must remain in permissionAssurance")
	assert.Equal(t, session.AssuranceStrong, req.Min,
		"webauthn:register must stay at AssuranceStrong (Issue #2966 must not lower it)")
}

// TestWebAuthnTOTPSeparation confirms that the WebAuthn registration code and the
// permission-assurance registry contain no reference to TOTP. ADR-021 Decision 2:
// TOTP must never satisfy AssuranceStrong; these subsystems must remain unconnected.
func TestWebAuthnTOTPSeparation(t *testing.T) {
	files := []struct {
		path string
		desc string
	}{
		{"handlers_webauthn.go", "WebAuthn handlers"},
		{"assurance.go", "permission-assurance registry"},
	}
	for _, f := range files {
		data, err := os.ReadFile(f.path)
		require.NoError(t, err, "read %s", f.path)
		content := string(data)
		assert.NotContains(t, content, "AuthFactorTOTP",
			"%s (%s) must not reference AuthFactorTOTP", f.path, f.desc)
		assert.NotContains(t, content, "TOTP",
			"%s (%s) must not reference TOTP", f.path, f.desc)
		assert.NotContains(t, content, "totp",
			"%s (%s) must not reference totp", f.path, f.desc)
	}
}

// --- Issue #3713: NewWebAuthnFromConfig constructor validation ---
//
// These are the tests referenced by Issue #3713's acceptance criteria: the
// constructor (previously delegated all validation to the go-webauthn library) must
// itself refuse an insecure origin and an empty origin list, tightening the surface
// that cmd/controller/main.go now calls at real startup.

// TestNewWebAuthnFromConfig_RejectsEmptyRPID verifies the constructor refuses an
// empty relying-party identifier rather than deferring to the library's error.
func TestNewWebAuthnFromConfig_RejectsEmptyRPID(t *testing.T) {
	wa, err := NewWebAuthnFromConfig("", "Display Name", []string{"https://cfgms.example.com"})
	require.Error(t, err)
	assert.Nil(t, wa)
	assert.Contains(t, err.Error(), "rp_id must not be empty")
}

// TestNewWebAuthnFromConfig_RejectsEmptyOrigins is a REQUIRED test (Issue #3713 AC):
// a configuration setting the identifier with an empty origin list is rejected.
func TestNewWebAuthnFromConfig_RejectsEmptyOrigins(t *testing.T) {
	wa, err := NewWebAuthnFromConfig("cfgms.example.com", "Display Name", nil)
	require.Error(t, err)
	assert.Nil(t, wa)
	assert.Contains(t, err.Error(), "rp_origins must not be empty")
}

// TestNewWebAuthnFromConfig_RejectsNonHTTPSOrigin is a REQUIRED test (Issue #3713 AC):
// a configuration listing a non-HTTPS origin is rejected.
func TestNewWebAuthnFromConfig_RejectsNonHTTPSOrigin(t *testing.T) {
	wa, err := NewWebAuthnFromConfig("cfgms.example.com", "Display Name",
		[]string{"http://cfgms.example.com"})
	require.Error(t, err)
	assert.Nil(t, wa)
	assert.Contains(t, err.Error(), "must use https")
}

// TestNewWebAuthnFromConfig_RejectsLoopbackHTTPOrigin guards the specific
// resolution the Issue #3713 amendment forbids: the constructor must refuse a bare
// http://127.0.0.1 origin exactly like any other insecure origin. Making the CLI's
// loopback relay ceremonies work by admitting a loopback origin here would make a
// plaintext loopback origin permanently valid for every ceremony the controller ever
// runs — there is no exception path for it.
func TestNewWebAuthnFromConfig_RejectsLoopbackHTTPOrigin(t *testing.T) {
	wa, err := NewWebAuthnFromConfig("cfgms.example.com", "Display Name",
		[]string{"http://127.0.0.1"})
	require.Error(t, err)
	assert.Nil(t, wa)
	assert.Contains(t, err.Error(), "must use https")
}

// TestNewWebAuthnFromConfig_RejectsIPAddressRPID is a REQUIRED test (Issue #3827 AC 4):
// go-webauthn v0.18.0 rejects a Config whose relying-party id is an IP address rather
// than a domain, where v0.17.4 accepted it. The rejection comes from the library's own
// Config validation, so this test pins the behavioral change the bump introduces rather
// than a check this repository added.
//
// No supported deployment path configures an IP: both walkthroughs specify rp_id as the
// controller's public hostname, "no scheme, no port"
// (docs/deployment/single-controller/walkthrough.md). This test exists so that a future
// change introducing one fails here instead of at an operator's first passkey ceremony.
func TestNewWebAuthnFromConfig_RejectsIPAddressRPID(t *testing.T) {
	for _, rpID := range []string{"192.168.1.10", "10.0.0.1", "::1"} {
		t.Run(rpID, func(t *testing.T) {
			wa, err := NewWebAuthnFromConfig(rpID, "Display Name",
				[]string{"https://cfgms.example.com"})
			require.Error(t, err)
			assert.Nil(t, wa)
			assert.Contains(t, err.Error(), "must be a domain and not an IP address")
		})
	}
}

// TestNewWebAuthnFromConfig_AcceptsValidHTTPSConfig verifies the constructor still
// accepts a well-formed HTTPS relying-party configuration — the tightened validation
// must not reject the shape every existing test in this package already uses.
func TestNewWebAuthnFromConfig_AcceptsValidHTTPSConfig(t *testing.T) {
	wa, err := NewWebAuthnFromConfig("cfgms.example.com", "CFGMS Controller",
		[]string{"https://cfgms.example.com"})
	require.NoError(t, err)
	require.NotNil(t, wa)
	assert.Equal(t, "cfgms.example.com", wa.Config.RPID)
}

// TestHandlePasskeyLoginBegin_AnswersWithWiredWebAuthn is a REQUIRED test
// (Issue #3713 AC): once a representative production relying party is constructed
// and installed via SetWebAuthn — the exact call shape cmd/controller/main.go now
// performs at startup — POST /api/v1/web/passkey/login/begin must answer with
// something other than 503 WEBAUTHN_NOT_CONFIGURED.
func TestHandlePasskeyLoginBegin_AnswersWithWiredWebAuthn(t *testing.T) {
	server, _ := setupWebAuthnServer(t, "cfgms.example.com", []string{"https://cfgms.example.com"})
	server.SetWebSessionManager(session.NewManager(
		session.Config{IdleTimeout: 60 * time.Minute, AbsoluteTimeout: 12 * time.Hour, GraceWindow: 30 * time.Second},
		session.NewMemStore(session.Config{IdleTimeout: 60 * time.Minute, AbsoluteTimeout: 12 * time.Hour, GraceWindow: 30 * time.Second}, time.Now),
		time.Now,
	))

	csrfReq := httptest.NewRequest(http.MethodGet, "/api/v1/web/csrf", nil)
	csrfRec := httptest.NewRecorder()
	server.router.ServeHTTP(csrfRec, csrfReq)
	require.Equal(t, http.StatusOK, csrfRec.Code)

	resp := &http.Response{Header: csrfRec.Result().Header}
	var csrfToken string
	for _, c := range resp.Cookies() {
		if c.Name == cookieCSRFPre {
			csrfToken = c.Value
		}
	}
	require.NotEmpty(t, csrfToken)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(&http.Cookie{Name: cookieCSRFPre, Value: csrfToken})
	rec := httptest.NewRecorder()
	server.handlePasskeyLoginBegin(rec, req)

	assert.NotEqual(t, http.StatusServiceUnavailable, rec.Code,
		"a wired relying party must not leave the passkey login begin endpoint at 503")
}

// TestWebAuthnRegistration_RejectsRawIDMismatch is a REQUIRED test (Issue #3827 AC 4):
// go-webauthn v0.18.0 rejects a registration credential response whose `id` and `rawId`
// disagree, or which omits `rawId` entirely. v0.17.4 accepted both.
//
// The check is discriminating, not merely "a bad body is refused". All three subtests
// send the same W3C Level 3 §16.2 NoneES256 spec vector against the same session, and
// differ only in the identifier fields. The matching case registers successfully (201),
// so a 400 in the other two is attributable to the identifier fields and nothing else.
// This matters because the handler deliberately returns one generic
// WEBAUTHN_VERIFY_ERROR for every verification failure — it discloses no detail — so
// the error body alone cannot tell a rawId rejection from an attestation rejection.
//
// Each subtest builds its own server: the matching case persists a credential, and
// sharing one server would let that registration change what the later subtests see.
func TestWebAuthnRegistration_RejectsRawIDMismatch(t *testing.T) {
	const (
		svRPID   = "example.org"
		svOrigin = "https://example.org"
		// W3C Level 3 §16.2 NoneES256 spec test vector (hex-encoded), the same vector
		// TestWebAuthnRegistration/Finish_Success uses.
		svAttObjectHex  = "a363666d74646e6f6e656761747453746d74a068617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b559000000008446ccb9ab1db374750b2367ff6f3a1f0020f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220" //nolint:gosec // W3C Level 3 §16.2 spec test vector, not a real credential secret
		svClientDataHex = "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a22414d4d507434557878475453746e63647134313759447742466938767049612d7077386f4f755657345441222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a20426b5165446a646354427258426941774a544c453551227d"
		svCredIDHex     = "f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4" //nolint:gosec // W3C Level 3 §16.2 spec test vector credential ID, not a real credential secret
		svChallengeHex  = "00c30fb78531c464d2b6771dab8d7b603c01162f2fa486bea70f283ae556e130"
	)

	svAttObj, err := hex.DecodeString(svAttObjectHex)
	require.NoError(t, err)
	svCDJ, err := hex.DecodeString(svClientDataHex)
	require.NoError(t, err)
	svCredIDBytes, err := hex.DecodeString(svCredIDHex)
	require.NoError(t, err)
	svChallengeBytes, err := hex.DecodeString(svChallengeHex)
	require.NoError(t, err)

	svCredIDStr := base64.RawURLEncoding.EncodeToString(svCredIDBytes)
	svChallenge := base64.RawURLEncoding.EncodeToString(svChallengeBytes)
	otherCredentialID := base64.RawURLEncoding.EncodeToString([]byte("a-different-credential"))

	// finish stands up a fresh server, injects the spec-vector session, and posts a
	// registration-finish body whose id and rawId are supplied independently.
	// omitRawID drops the field entirely rather than sending it empty, which is the
	// second shape v0.18.0 refuses.
	finish := func(t *testing.T, id, rawID string, omitRawID bool) *httptest.ResponseRecorder {
		t.Helper()
		server, username := setupWebAuthnServer(t, svRPID, []string{svOrigin})
		acct, err := server.getAccount(context.Background(), username)
		require.NoError(t, err)

		injectSession(server, username, webauthn.SessionData{
			Challenge:        svChallenge,
			UserID:           []byte(acct.ID),
			UserVerification: protocol.VerificationPreferred,
			RelyingPartyID:   svRPID,
			CredParams: []protocol.CredentialParameter{
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			},
		}, 10*time.Minute)

		outer := map[string]any{
			"id":   id,
			"type": "public-key",
			"response": map[string]string{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString(svCDJ),
				"attestationObject": base64.RawURLEncoding.EncodeToString(svAttObj),
			},
		}
		if !omitRawID {
			outer["rawId"] = rawID
		}
		b, err := json.Marshal(outer)
		require.NoError(t, err)

		return doFinish(t, server, username, bytes.NewReader(b))
	}

	// Control. Establishes that this vector, session and body shape do register
	// successfully, so the two rejections below isolate the identifier fields.
	t.Run("MatchingIDAndRawIDRegisters", func(t *testing.T) {
		rec := finish(t, svCredIDStr, svCredIDStr, false)
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
	})

	t.Run("IDAndRawIDDisagreeRejected", func(t *testing.T) {
		rec := finish(t, svCredIDStr, otherCredentialID, false)
		assert.Equal(t, http.StatusBadRequest, rec.Code,
			"a credential whose id and rawId disagree must be refused; body: %s", rec.Body.String())
	})

	t.Run("RawIDOmittedRejected", func(t *testing.T) {
		rec := finish(t, svCredIDStr, "", true)
		assert.Equal(t, http.StatusBadRequest, rec.Code,
			"a credential omitting rawId must be refused; body: %s", rec.Body.String())
	})
}

// authenticatorSelectionOf decodes data.publicKey.authenticatorSelection from a
// registration begin response.
func authenticatorSelectionOf(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var resp struct {
		Data struct {
			PublicKey struct {
				AuthenticatorSelection map[string]interface{} `json:"authenticatorSelection"`
			} `json:"publicKey"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &resp))
	require.NotNil(t, resp.Data.PublicKey.AuthenticatorSelection, "begin response must carry authenticatorSelection")
	return resp.Data.PublicKey.AuthenticatorSelection
}

// TestRegistrationBegin_RequiresDiscoverableCredential guards Issue #4505: passkey
// login is usernameless (BeginDiscoverableLogin sends an empty allowCredentials),
// so a non-discoverable credential can be registered but never used to sign in.
// Both registration paths must require a resident key.
func TestRegistrationBegin_RequiresDiscoverableCredential(t *testing.T) {
	assertResident := func(t *testing.T, sel map[string]interface{}) {
		t.Helper()
		assert.Equal(t, "required", sel["residentKey"], "residentKey must be required")
		assert.Equal(t, true, sel["requireResidentKey"], "requireResidentKey must be true for Level 1 authenticators")
		assert.Equal(t, "required", sel["userVerification"], "user verification stays required")
	}

	t.Run("FirstPasskeyEnrollment", func(t *testing.T) {
		server, _, rawToken := setupEnrollServer(t, tvRPID, []string{tvOrigin}, "enroll-resident-user")
		rec := doEnrollBegin(t, server, rawToken)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assertResident(t, authenticatorSelectionOf(t, rec.Body.Bytes()))
	})

	t.Run("SelfServiceRegistration", func(t *testing.T) {
		server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
		rec := doBegin(t, server, username)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assertResident(t, authenticatorSelectionOf(t, rec.Body.Bytes()))
	})
}

// --- Issue #4626: rename, device type, synced and current-device flag ---

func injectCredentialWith(t *testing.T, server *Server, username string, cred WebAuthnCredential) {
	t.Helper()
	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)
	if cred.RegisteredAt.IsZero() {
		cred.RegisteredAt = time.Now()
	}
	acct.Credentials = append(acct.Credentials, cred)
	require.NoError(t, server.persistAccount(context.Background(), acct, "test-injector"))
}

func doRenameCredential(t *testing.T, server *Server, req *http.Request, username, credIDParam string) *httptest.ResponseRecorder {
	t.Helper()
	req = withVars(req, map[string]string{"username": username, "credential_id": credIDParam})
	rec := httptest.NewRecorder()
	server.handleWebAuthnRenameCredential(rec, req)
	return rec
}

func newRenameRequest(username, credIDParam, body string) *http.Request {
	return httptest.NewRequest(http.MethodPatch,
		fmt.Sprintf("/api/v1/accounts/%s/webauthn/credentials/%s", username, credIDParam),
		strings.NewReader(body))
}

func listCredentialInfos(t *testing.T, rec *httptest.ResponseRecorder) map[string]WebAuthnCredentialInfo {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	var envelope struct {
		Data WebAuthnListResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope))
	out := map[string]WebAuthnCredentialInfo{}
	for _, c := range envelope.Data.Credentials {
		out[c.ID] = c
	}
	return out
}

func TestWebAuthnRenameCredential(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	credID := []byte("rename-cred")
	param := base64.RawURLEncoding.EncodeToString(credID)
	injectCredentialWith(t, server, username, WebAuthnCredential{ID: credID, Label: "old"})

	t.Run("rename updates label and list reflects it", func(t *testing.T) {
		req := withPrincipal(newRenameRequest(username, param, `{"label":"  Work\u0007 laptop \n"}`), testAdminPrincipal())
		rec := doRenameCredential(t, server, req, username, param)
		require.Equal(t, http.StatusNoContent, rec.Code, "body: %s", rec.Body.String())

		infos := listCredentialInfos(t, doListCredentials(t, server, username))
		assert.Equal(t, "Work laptop", infos[param].Label)
	})

	t.Run("label is truncated to 64 runes", func(t *testing.T) {
		req := withPrincipal(newRenameRequest(username, param, `{"label":"`+strings.Repeat("é", 100)+`"}`), testAdminPrincipal())
		require.Equal(t, http.StatusNoContent, doRenameCredential(t, server, req, username, param).Code)
		infos := listCredentialInfos(t, doListCredentials(t, server, username))
		assert.Len(t, []rune(infos[param].Label), 64)
	})

	t.Run("empty label is rejected", func(t *testing.T) {
		req := withPrincipal(newRenameRequest(username, param, `{"label":" \t"}`), testAdminPrincipal())
		assert.Equal(t, http.StatusBadRequest, doRenameCredential(t, server, req, username, param).Code)
	})

	t.Run("malformed body is rejected", func(t *testing.T) {
		req := withPrincipal(newRenameRequest(username, param, `{`), testAdminPrincipal())
		assert.Equal(t, http.StatusBadRequest, doRenameCredential(t, server, req, username, param).Code)
	})

	t.Run("unknown credential returns 404", func(t *testing.T) {
		other := base64.RawURLEncoding.EncodeToString([]byte("nope"))
		req := withPrincipal(newRenameRequest(username, other, `{"label":"x"}`), testAdminPrincipal())
		assert.Equal(t, http.StatusNotFound, doRenameCredential(t, server, req, username, other).Code)
	})

	t.Run("renaming another account's credential is refused", func(t *testing.T) {
		recB := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "rename-account-b"})
		require.Equal(t, http.StatusCreated, recB.Code)
		acctB, err := server.getAccount(context.Background(), "rename-account-b")
		require.NoError(t, err)
		acctA, err := server.getAccount(context.Background(), username)
		require.NoError(t, err)

		// B's cookie session targeting A's path: self-scoped, so refused.
		req := withCookieAuth(newRenameRequest(username, param, `{"label":"hijack"}`), acctB)
		rec := doRenameCredential(t, server, req, username, param)
		assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())

		acctA, err = server.getAccount(context.Background(), acctA.Username)
		require.NoError(t, err)
		assert.NotEqual(t, "hijack", acctA.Credentials[0].Label)
	})
}

// The route-level step-up refusal (401 CFGMS-StepUp for Basic callers) is exercised for
// this route by TestF2_AssuranceGate_ParityWithPermissionRegistry (strongAssuranceRouteTable).
func TestWebAuthnRenameCredential_RequiresStrongAssurance(t *testing.T) {
	assert.Equal(t, session.AssuranceStrong, permissionAssurance["webauthn:rename"].Min)
	assert.True(t, knownPermissions["webauthn:rename"])
}

func TestWebAuthnListCredentials_DeviceTypeAndSync(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	cases := []struct {
		id        string
		transport []string
		be, bs    bool
		want      string
	}{
		{"c-platform", []string{"internal"}, false, false, "platform"},
		{"c-usb", []string{"usb"}, true, false, "security_key"},
		{"c-hybrid", []string{"hybrid"}, true, true, "phone_or_other"},
		{"c-empty", nil, false, false, "unknown"},
	}
	for _, c := range cases {
		injectCredentialWith(t, server, username, WebAuthnCredential{
			ID: []byte(c.id), Transport: c.transport, BackupEligible: c.be, BackupState: c.bs,
		})
	}
	infos := listCredentialInfos(t, doListCredentials(t, server, username))
	for _, c := range cases {
		got := infos[base64.RawURLEncoding.EncodeToString([]byte(c.id))]
		assert.Equal(t, c.want, got.DeviceType, c.id)
		assert.Equal(t, c.bs, got.Synced, c.id)
		assert.Equal(t, c.be, got.SyncCapable, c.id)
		assert.False(t, got.Current, "Bearer/mTLS caller has no web session: %s", c.id)
	}
}

func TestWebAuthnListCredentials_CurrentMarksSessionCredential(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	idA, idB := []byte("cur-a"), []byte("cur-b")
	injectCredentialWith(t, server, username, WebAuthnCredential{ID: idA})
	injectCredentialWith(t, server, username, WebAuthnCredential{ID: idB})
	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)

	webCfg := session.Config{IdleTimeout: 60 * time.Minute, AbsoluteTimeout: 12 * time.Hour, GraceWindow: 30 * time.Second}
	store := session.NewMemStore(webCfg, time.Now)
	t.Cleanup(store.Close)
	server.SetWebSessionManager(session.NewManager(webCfg, store, time.Now))

	ctx := context.Background()
	_, token, err := server.webSessionManager.Issue(ctx, acct.ID, "web-login", acct.TenantID)
	require.NoError(t, err)
	sess, err := server.webSessionManager.Validate(ctx, token)
	require.NoError(t, err)
	_, _, err = server.webSessionManager.Elevate(ctx, sess.ID, idB, "127.0.0.1")
	require.NoError(t, err)

	list := func(sessID string) map[string]WebAuthnCredentialInfo {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts/"+username+"/webauthn/credentials", nil)
		req = withVars(req, map[string]string{"username": username})
		req = withCookieAuth(req, acct)
		if sessID != "" {
			req = req.WithContext(context.WithValue(req.Context(), webSessionIDContextKey, sessID))
		}
		rec := httptest.NewRecorder()
		server.handleWebAuthnListCredentials(rec, req)
		return listCredentialInfos(t, rec)
	}

	infos := list(sess.ID)
	assert.False(t, infos[base64.RawURLEncoding.EncodeToString(idA)].Current)
	assert.True(t, infos[base64.RawURLEncoding.EncodeToString(idB)].Current)

	for id, info := range list("") {
		assert.False(t, info.Current, "no web session => current false for %s", id)
	}
	for id, info := range list("unknown-session") {
		assert.False(t, info.Current, "unknown session => current false for %s", id)
	}
}

// TestWebAuthnAdminPath_RootTenantBoundCaller_CannotReachRootScopeAccount verifies
// that a tenant-scoped principal bound to the root tenant itself — for example an
// API key created by a root caller without tenant_id, which is scoped as a tenant,
// not root — cannot register, list or otherwise touch the passkeys of a root_scope
// operator account. Enrolling a passkey there would let it sign in as the root
// operator. Only a root-scope caller reaches a root-scope account's passkeys.
func TestWebAuthnAdminPath_RootTenantBoundCaller_CannotReachRootScopeAccount(t *testing.T) {
	server := setupTestServer(t)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	server.SetWebAuthn(wa)

	const rootOperator = "root-operator-webauthn"
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{
		Username:  rootOperator,
		RootScope: true,
	})
	require.Equal(t, http.StatusCreated, rec.Code, "setup: create root-scope account: %s", rec.Body.String())
	require.Equal(t, testRootTenantID, server.rootTenantID(context.Background()),
		"precondition: the root tenant resolves")

	// withRootTenantKey injects the context authenticationMiddleware builds for a
	// root-tenant-bound API key: tenant ID = root tenant, scope = tenant (not root).
	withRootTenantKey := func(req *http.Request) *http.Request {
		p := &Principal{
			ID: "root-tenant-api-key", TenantID: testRootTenantID,
			Assurance: session.AssuranceStrong, ImplicitAdmin: true,
		}
		ctx := context.WithValue(req.Context(), principalContextKey, p)
		ctx = context.WithValue(ctx, ctxkeys.TenantID, testRootTenantID)
		ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(testRootTenantID))
		return req.WithContext(ctx)
	}

	t.Run("register begin returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost,
			fmt.Sprintf("/api/v1/accounts/%s/webauthn/register/begin", rootOperator), nil)
		req = withVars(req, map[string]string{"username": rootOperator})
		req = withRootTenantKey(req)
		rec := httptest.NewRecorder()
		server.handleWebAuthnRegisterBegin(rec, req)
		assert.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "ACCOUNT_NOT_FOUND", errCode(t, rec.Body.Bytes()))
	})

	t.Run("list credentials returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet,
			fmt.Sprintf("/api/v1/accounts/%s/webauthn/credentials", rootOperator), nil)
		req = withVars(req, map[string]string{"username": rootOperator})
		req = withRootTenantKey(req)
		rec := httptest.NewRecorder()
		server.handleWebAuthnListCredentials(rec, req)
		assert.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "ACCOUNT_NOT_FOUND", errCode(t, rec.Body.Bytes()))
	})

	t.Run("root-scope caller still reaches the account", func(t *testing.T) {
		rec := doListCredentials(t, server, rootOperator)
		assert.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		rec = doBegin(t, server, rootOperator)
		assert.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	})
}

// --- Issue #5158: register-finish reloads the account and writes with CAS ---

// Spec test vector (W3C Level 3 §16.2 NoneES256) used by the register-finish
// concurrency tests below; same fixture as TestWebAuthnRegistration/Finish_Success.
const (
	rfRPID          = "example.org"
	rfOrigin        = "https://example.org"
	rfAttObjectHex  = "a363666d74646e6f6e656761747453746d74a068617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b559000000008446ccb9ab1db374750b2367ff6f3a1f0020f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220" //nolint:gosec // W3C spec test vector, not a real secret
	rfClientDataHex = "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a22414d4d507434557878475453746e63647134313759447742466938767049612d7077386f4f755657345441222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a20426b5165446a646354427258426941774a544c453551227d"
	rfCredIDHex     = "f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4" //nolint:gosec // W3C spec test vector credential ID
	rfChallengeHex  = "00c30fb78531c464d2b6771dab8d7b603c01162f2fa486bea70f283ae556e130"
)

// rfPrepareFinish injects a pending registration session for the spec vector and
// returns the matching finish request body and the credential ID the finish adds.
func rfPrepareFinish(t *testing.T, server *Server, username string) (*bytes.Reader, []byte) {
	t.Helper()
	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)

	attObj, err := hex.DecodeString(rfAttObjectHex)
	require.NoError(t, err)
	cdj, err := hex.DecodeString(rfClientDataHex)
	require.NoError(t, err)
	credID, err := hex.DecodeString(rfCredIDHex)
	require.NoError(t, err)
	challenge, err := hex.DecodeString(rfChallengeHex)
	require.NoError(t, err)

	injectSession(server, username, webauthn.SessionData{
		Challenge:        base64.RawURLEncoding.EncodeToString(challenge),
		UserID:           []byte(acct.ID),
		UserVerification: protocol.VerificationPreferred,
		RelyingPartyID:   rfRPID,
		CredParams: []protocol.CredentialParameter{
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
		},
	}, 10*time.Minute)

	body := finishBody(t, base64.RawURLEncoding.EncodeToString(credID),
		base64.RawURLEncoding.EncodeToString(cdj),
		base64.RawURLEncoding.EncodeToString(attObj))
	return body, credID
}

// storeOnlyWrite reads the durable record, applies mutate and writes it straight
// to the store, bypassing cacheAccount so the cached copy stays stale.
func storeOnlyWrite(t *testing.T, server *Server, username string, mutate func(a *account)) {
	t.Helper()
	cached, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	fresh, err := server.loadAccountFromStore(context.Background(), username, accountStorageTenant(cached.TenantID))
	require.NoError(t, err)
	require.NotNil(t, fresh)
	mutate(fresh)
	_, ok, err := server.persistAccountCAS(context.Background(), fresh, "test-direct-write")
	require.NoError(t, err)
	require.True(t, ok)
	// loadAccountFromStore re-cached the pre-mutation record; restore the stale copy.
	server.cacheAccount(cached)
}

func TestWebAuthnRegisterFinish_ReloadsAccountFromStore(t *testing.T) {
	credX := []byte("credential-x-removed-by-admin")

	t.Run("removed credential is not restored", func(t *testing.T) {
		server, username := setupWebAuthnServer(t, rfRPID, []string{rfOrigin})
		injectCredential(t, server, username, credX)
		body, newID := rfPrepareFinish(t, server, username)

		// Admin removes X directly in the store; the cache still holds it.
		storeOnlyWrite(t, server, username, func(a *account) { a.Credentials = nil })
		server.mu.RLock()
		cached := server.accounts[username]
		server.mu.RUnlock()
		require.NotNil(t, cached)
		require.Len(t, cached.Credentials, 1, "precondition: cache is stale and still holds X")

		rec := doFinish(t, server, username, body)
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())

		stored, err := server.loadAccountFromStore(context.Background(), username, accountStorageTenant(cached.TenantID))
		require.NoError(t, err)
		require.Len(t, stored.Credentials, 1)
		assert.Equal(t, newID, stored.Credentials[0].ID)
		for _, c := range stored.Credentials {
			assert.NotEqual(t, credX, c.ID, "admin-removed credential must not be restored")
		}
	})

	t.Run("account disabled in store is refused", func(t *testing.T) {
		server, username := setupWebAuthnServer(t, rfRPID, []string{rfOrigin})
		body, _ := rfPrepareFinish(t, server, username)

		storeOnlyWrite(t, server, username, func(a *account) { a.Disabled = true })

		rec := doFinish(t, server, username, body)
		require.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "ACCOUNT_DISABLED", errCode(t, rec.Body.Bytes()))

		cached, err := server.getAccount(context.Background(), username)
		require.NoError(t, err)
		stored, err := server.loadAccountFromStore(context.Background(), username, accountStorageTenant(cached.TenantID))
		require.NoError(t, err)
		assert.True(t, stored.Disabled, "account must stay disabled")
		assert.Empty(t, stored.Credentials, "nothing may be written")
	})
}

// TestWebAuthnRegisterFinish_ConcurrentWriterNeverLosesCredential races a register
// finish against a second credential being written to the same account. Either both
// credentials survive, or the finish reports 409 ACCOUNT_MODIFIED and the other
// credential survives; a silent loss is the failure.
func TestWebAuthnRegisterFinish_ConcurrentWriterNeverLosesCredential(t *testing.T) {
	for i := 0; i < 20; i++ {
		server, username := setupWebAuthnServer(t, rfRPID, []string{rfOrigin})
		body, newID := rfPrepareFinish(t, server, username)
		otherID := []byte("concurrent-credential")

		acct, err := server.getAccount(context.Background(), username)
		require.NoError(t, err)
		tenant := accountStorageTenant(acct.TenantID)

		var wg sync.WaitGroup
		var rec *httptest.ResponseRecorder
		var casOK bool
		var casErr error
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			rec = doFinish(t, server, username, body)
		}()
		go func() {
			defer wg.Done()
			<-start
			fresh, err := server.loadAccountFromStore(context.Background(), username, tenant)
			if err != nil || fresh == nil {
				casErr = fmt.Errorf("reload failed: %v", err)
				return
			}
			upd := *fresh
			upd.Credentials = append(append([]WebAuthnCredential(nil), fresh.Credentials...),
				WebAuthnCredential{ID: otherID, Label: "other", RegisteredAt: time.Now()})
			_, casOK, casErr = server.persistAccountCAS(context.Background(), &upd, "test-concurrent")
		}()
		close(start)
		wg.Wait()
		require.NoError(t, casErr)

		stored, err := server.loadAccountFromStore(context.Background(), username, tenant)
		require.NoError(t, err)
		has := func(id []byte) bool {
			for _, c := range stored.Credentials {
				if bytes.Equal(c.ID, id) {
					return true
				}
			}
			return false
		}
		switch rec.Code {
		case http.StatusCreated:
			assert.True(t, has(newID), "finish reported success but credential missing")
			if casOK {
				assert.True(t, has(otherID), "concurrent credential silently lost")
			}
		case http.StatusConflict:
			assert.Equal(t, "ACCOUNT_MODIFIED", errCode(t, rec.Body.Bytes()))
			assert.False(t, has(newID))
			assert.True(t, has(otherID))
		default:
			t.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
		}
	}
}

// TestWebAuthnRegisterFinish_LostSwap_Returns409 forces the compare-and-swap loss
// deterministically: an administrator write lands immediately after the handler's
// reload from the store, so the version the handler read is stale when it swaps.
// The finish must report 409 ACCOUNT_MODIFIED, write nothing, and leave the
// administrator's write intact.
func TestWebAuthnRegisterFinish_LostSwap_Returns409(t *testing.T) {
	server, username := setupWebAuthnServer(t, rfRPID, []string{rfOrigin})
	body, newID := rfPrepareFinish(t, server, username)
	otherID := []byte("admin-written-credential")

	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	tenant := accountStorageTenant(acct.TenantID)
	before, err := server.loadAccountFromStore(context.Background(), username, tenant)
	require.NoError(t, err)
	require.NotNil(t, before)

	rs := installRacingStore(t, server)
	hookRan := false
	rs.mu.Lock()
	// The handler lists the store twice: getAccount in resolveAccountForCredentials,
	// then the reload in handleWebAuthnRegisterFinish. Fire right after the reload.
	// A hook that fired any earlier would be seen by the reload and yield 201, so a
	// mis-count fails this test rather than passing it.
	rs.fireOnList = 2
	rs.hook = func() {
		hookRan = true
		cur, err := server.loadAccountFromStore(context.Background(), username, tenant)
		require.NoError(t, err)
		require.NotNil(t, cur)
		cur.Credentials = append(cur.Credentials,
			WebAuthnCredential{ID: otherID, Label: "admin", RegisteredAt: time.Now().UTC()})
		_, ok, err := server.persistAccountCAS(context.Background(), cur, "test-admin")
		require.NoError(t, err)
		require.True(t, ok, "administrator write must win the swap")
	}
	rs.mu.Unlock()

	rec := doFinish(t, server, username, body)
	require.True(t, hookRan, "administrator write must have run between reload and swap")
	require.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, "ACCOUNT_MODIFIED", errCode(t, rec.Body.Bytes()))

	rs.mu.Lock()
	casCalls := rs.casCalls
	rs.mu.Unlock()
	assert.Equal(t, 2, casCalls, "administrator swap plus the handler's losing swap")

	stored, err := server.loadAccountFromStore(context.Background(), username, tenant)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, before.Version+1, stored.Version, "only the administrator write may land")
	require.Len(t, stored.Credentials, 1)
	assert.Equal(t, otherID, stored.Credentials[0].ID, "administrator credential must survive")
	for _, c := range stored.Credentials {
		assert.NotEqual(t, newID, c.ID, "the losing registration must not be written")
	}
}

// TestPasskeyAuditEvents_Characterization pins the fields of the passkey-added and
// passkey-revoked audit events (Issue #5797): they differ only in action and severity.
func TestPasskeyAuditEvents_Characterization(t *testing.T) {
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	acct := &account{ID: "acct-1", Username: username, TenantID: ""}

	cases := []struct {
		action   string
		severity business.AuditSeverity
		emit     func(context.Context, *account, string, string)
	}{
		{"account.passkey_added", business.AuditSeverityMedium, func(ctx context.Context, a *account, credID, principalID string) {
			server.emitPasskeyAddedAudit(ctx, a, credID, principalID, &WebAuthnCredential{})
		}},
		{"account.passkey_revoked", business.AuditSeverityHigh, server.emitPasskeyRevokedAudit},
	}

	for _, tc := range cases {
		t.Run(tc.action, func(t *testing.T) {
			ctx := context.Background()
			tc.emit(ctx, acct, "cred-1", "acct-1")
			tc.emit(ctx, acct, "cred-2", "admin-9")
			require.NoError(t, server.auditManager.Flush(ctx))

			entries, err := server.auditManager.QueryEntries(ctx, &business.AuditFilter{Actions: []string{tc.action}})
			require.NoError(t, err)
			require.Len(t, entries, 2)

			// Keyed by whether the event carries an acting_principal detail.
			byCred := map[string]*business.AuditEntry{}
			for _, e := range entries {
				_, delegated := e.Details["acting_principal"]
				byCred[fmt.Sprint(delegated)] = e
			}
			for _, e := range byCred {
				assert.Equal(t, audit.SystemTenantID, e.TenantID, "empty account tenant falls back to the system tenant")
				assert.Equal(t, business.AuditEventSystemAccess, e.EventType)
				assert.Equal(t, "acct-1", e.UserID)
				assert.Equal(t, business.AuditUserTypeHuman, e.UserType)
				assert.Equal(t, "account", e.ResourceType)
				assert.Equal(t, username, e.ResourceID)
				assert.Equal(t, business.AuditResultSuccess, e.Result)
				assert.Equal(t, tc.severity, e.Severity)
			}
			require.Len(t, byCred, 2)
			assert.Equal(t, "admin-9", byCred["true"].Details["acting_principal"])
			assert.Contains(t, byCred["false"].Details, "credential_id")
		})
	}
}

// --- Issue #6137: AAGUID and attestation format recorded at registration ---

const (
	aaguidRPID   = "cfgms.example.org"
	aaguidOrigin = "https://cfgms.example.org"
)

// newSoftAuthenticator builds a pkg/softauthn authenticator with a key generated
// at test time. aaguid nil means the CFGMS AAGUID.
func newSoftAuthenticator(t *testing.T, aaguid *[16]byte) *softauthn.Authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	credID := make([]byte, 32)
	_, err = rand.Read(credID)
	require.NoError(t, err)
	a, err := softauthn.New(softauthn.Config{
		Signer:       key,
		RPID:         aaguidRPID,
		Origin:       aaguidOrigin,
		CredentialID: credID,
		AAGUID:       aaguid,
	})
	require.NoError(t, err)
	return a
}

// beginData returns the "data" member of a successful begin response, which is the
// creation options the authenticator answers.
func beginData(t *testing.T, rec *httptest.ResponseRecorder) []byte {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, "begin: %s", rec.Body.String())
	var outer struct {
		Data json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &outer))
	require.NotEmpty(t, outer.Data)
	return outer.Data
}

// registerViaAdminRoute runs begin, the authenticator and finish on the admin route.
func registerViaAdminRoute(t *testing.T, server *Server, username string, auth *softauthn.Authenticator) {
	t.Helper()
	resp, err := auth.Register(beginData(t, doBegin(t, server, username)))
	require.NoError(t, err)
	rec := doFinish(t, server, username, bytes.NewReader(resp))
	require.Equal(t, http.StatusCreated, rec.Code, "finish: %s", rec.Body.String())
}

// registerViaEnrollment runs begin, the authenticator and finish on the
// enrollment-token route.
func registerViaEnrollment(t *testing.T, server *Server, rawToken string, auth *softauthn.Authenticator) {
	t.Helper()
	resp, err := auth.Register(beginData(t, doEnrollBegin(t, server, rawToken)))
	require.NoError(t, err)
	rec := doEnrollFinish(t, server, rawToken, bytes.NewReader(resp))
	require.Equal(t, http.StatusCreated, rec.Code, "finish: %s", rec.Body.String())
}

// storedCredentialFromStore reads the account's only credential from the durable
// store, not the cache.
func storedCredentialFromStore(t *testing.T, server *Server, username string) (*account, WebAuthnCredential) {
	t.Helper()
	cached, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	fresh, err := server.loadAccountFromStore(context.Background(), username, accountStorageTenant(cached.TenantID))
	require.NoError(t, err)
	require.NotNil(t, fresh)
	require.Len(t, fresh.Credentials, 1)
	return fresh, fresh.Credentials[0]
}

// auditDetailsFor returns the details of the single audit event with action.
func auditDetailsFor(t *testing.T, server *Server, action string) map[string]interface{} {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, server.auditManager.Flush(ctx))
	entries, err := server.auditManager.QueryEntries(ctx, &business.AuditFilter{Actions: []string{action}})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	return entries[0].Details
}

// assertSoftwareAuthenticatorDetail checks the software_authenticator audit detail.
// The audit manager's deny-list matches "auth" as a substring of every key not on
// its attribution allow-list, so the persisted value of this key reads
// "[REDACTED]" (pkg/audit/manager.go, outside this story's scope). The key must be
// present on the persisted event; its value is asserted on the details the handler
// builds, before the audit layer redacts them.
func assertSoftwareAuthenticatorDetail(t *testing.T, persisted map[string]interface{}, want bool) {
	t.Helper()
	assert.Contains(t, persisted, "software_authenticator")
	cred := WebAuthnCredential{}
	if want {
		cred.AAGUID = softauthn.AAGUID[:]
	}
	built := registrationAuditDetails(map[string]interface{}{}, &cred)
	assert.Equal(t, want, built["software_authenticator"])
}

func TestPasskeyEnroll_RecordsSoftwareAuthenticatorAAGUID(t *testing.T) {
	// A software authenticator needs a permitted account (Issue #6140).
	server, rawToken := newPolicyServer(t, []string{"msp-a"}, policyAccountSpec{tenantID: "msp-a", flag: true})
	registerViaEnrollment(t, server, rawToken, newSoftAuthenticator(t, nil))

	acct, cred := storedCredentialFromStore(t, server, policyUser)
	assert.Equal(t, softauthn.AAGUID[:], cred.AAGUID, "AAGUID survives the durable store round trip")
	assert.Equal(t, "none", cred.AttestationFormat)
	assert.True(t, cred.isSoftwareAuthenticator())
	assert.True(t, acct.hasSoftwareCredential())

	rec := doListCredentials(t, server, policyUser)
	require.Equal(t, http.StatusOK, rec.Code)
	infos := listCredentialInfos(t, rec)
	require.Len(t, infos, 1)
	for _, info := range infos {
		assert.True(t, info.Software, "list reports the CFGMS AAGUID as software")
		assert.Equal(t, hex.EncodeToString(softauthn.AAGUID[:]), info.AAGUID)
	}

	details := auditDetailsFor(t, server, "account.passkey_enrolled")
	assert.Equal(t, hex.EncodeToString(softauthn.AAGUID[:]), details["aaguid"])
	assert.Equal(t, "none", details["attestation_format"])
	assertSoftwareAuthenticatorDetail(t, details, true)
}

func TestWebAuthnRegister_RecordsNonCFGMSAAGUID(t *testing.T) {
	server, username := setupWebAuthnServer(t, aaguidRPID, []string{aaguidOrigin})
	other := [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	registerViaAdminRoute(t, server, username, newSoftAuthenticator(t, &other))

	acct, cred := storedCredentialFromStore(t, server, username)
	assert.Equal(t, other[:], cred.AAGUID)
	assert.Equal(t, "none", cred.AttestationFormat)
	assert.False(t, cred.isSoftwareAuthenticator())
	assert.False(t, acct.hasSoftwareCredential())

	infos := listCredentialInfos(t, doListCredentials(t, server, username))
	require.Len(t, infos, 1)
	for _, info := range infos {
		assert.False(t, info.Software)
		assert.Equal(t, hex.EncodeToString(other[:]), info.AAGUID)
	}

	details := auditDetailsFor(t, server, "account.passkey_added")
	assert.Equal(t, hex.EncodeToString(other[:]), details["aaguid"])
	assert.Equal(t, "none", details["attestation_format"])
	assertSoftwareAuthenticatorDetail(t, details, false)
}

func TestWebAuthnRegister_SoftwareAAGUIDAuditViaAdminRoute(t *testing.T) {
	// A software authenticator needs a permitted account (Issue #6140).
	server, _ := newPolicyServer(t, []string{"msp-a"}, policyAccountSpec{tenantID: "msp-a", flag: true})
	registerViaAdminRoute(t, server, policyUser, newSoftAuthenticator(t, nil))

	acct, cred := storedCredentialFromStore(t, server, policyUser)
	assert.True(t, cred.isSoftwareAuthenticator())
	assert.True(t, acct.hasSoftwareCredential())

	details := auditDetailsFor(t, server, "account.passkey_added")
	assert.Equal(t, hex.EncodeToString(softauthn.AAGUID[:]), details["aaguid"])
	assert.Equal(t, "none", details["attestation_format"])
	assertSoftwareAuthenticatorDetail(t, details, true)
}

func TestWebAuthnCredential_LegacyRecordIsNotSoftware(t *testing.T) {
	// Records written before the AAGUID was recorded carry none.
	var cred WebAuthnCredential
	require.NoError(t, json.Unmarshal([]byte(`{"id":"AQ==","public_key":"Ag=="}`), &cred))
	assert.Empty(t, cred.AAGUID)
	assert.False(t, cred.isSoftwareAuthenticator())
	assert.False(t, (&account{Credentials: []WebAuthnCredential{cred}}).hasSoftwareCredential())

	short := WebAuthnCredential{AAGUID: softauthn.AAGUID[:4]}
	assert.False(t, short.isSoftwareAuthenticator(), "a truncated AAGUID is not the CFGMS AAGUID")
}

func TestNewStoredCredential_CopiesAllFields(t *testing.T) {
	now := time.Now().UTC()
	in := &webauthn.Credential{
		ID:                []byte("id"),
		PublicKey:         []byte("pk"),
		Transport:         []protocol.AuthenticatorTransport{protocol.Internal},
		Flags:             webauthn.CredentialFlags{BackupEligible: true, BackupState: true},
		Authenticator:     webauthn.Authenticator{SignCount: 7, AAGUID: append([]byte(nil), softauthn.AAGUID[:]...)},
		AttestationFormat: "packed",
	}
	got := newStoredCredential(in, "my key", now)
	assert.Equal(t, WebAuthnCredential{
		ID: []byte("id"), PublicKey: []byte("pk"), SignCount: 7,
		Transport: []string{"internal"}, Label: "my key", RegisteredAt: now,
		BackupEligible: true, BackupState: true,
		AAGUID: softauthn.AAGUID[:], AttestationFormat: "packed",
	}, got)

	in.Authenticator.AAGUID[0] ^= 0xff
	assert.Equal(t, softauthn.AAGUID[0], got.AAGUID[0], "the stored AAGUID is a copy")
}
