// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Go-live of device-bound cfg sessions (ADR-014 Amendment 1, A1.1, A1.3, A1.8, A1.9;
// Issue #6648): on production wiring (SetDurableSessionStore) the controller issues no
// cfg session without a device key and accepts none, and a web session that
// cfg --authenticator opens is refused without a proof, while a browser session is not.
package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// goLiveAlgs is the challenge a refused session-issuing request carries.
const goLiveAlgs = `DPoP algs="ES384 ES256"`

// goLiveWire wires srv's session managers as the controller does
// (SetDurableSessionStore), both on one store, and returns the store.
func goLiveWire(t *testing.T, srv *Server) *session.MemStore {
	t.Helper()
	store := session.NewMemStore(session.DefaultConfig(), time.Now)
	t.Cleanup(store.Close)
	srv.SetDurableSessionStore(store)
	return store
}

// newGoLiveBindingEnv is a binding environment on production wiring: the server's own
// managers, built by SetDurableSessionStore on one store with the real clock.
func newGoLiveBindingEnv(t *testing.T) *bindingEnv {
	t.Helper()
	srv := setupTestServer(t)
	store := goLiveWire(t, srv)
	return &bindingEnv{srv: srv, mgr: srv.sessionManager, webMgr: srv.webSessionManager,
		clock: &bindingClock{real: true}, cliStore: store}
}

// requireGoLiveRefusal requires the answer to a session-issuing request without a usable proof.
func requireGoLiveRefusal(t *testing.T, rec *httptest.ResponseRecorder, msg string) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, rec.Code, "%s: %s", msg, rec.Body.String())
	assert.Equal(t, codeInvalidProof, sbErrorCode(t, rec), msg)
	assert.Equal(t, goLiveAlgs, rec.Header().Get("WWW-Authenticate"), msg)
	assert.Empty(t, sbSessionCookie(rec), "%s: no session cookie", msg)
}

// goLiveApprove approves a lodged cli-login request from a passkey web session minted on
// the server's web session manager, as passkey login mints it.
func goLiveApprove(t *testing.T, srv *Server, principal *Principal, lodged LodgeCliLoginResponse) *httptest.ResponseRecorder {
	t.Helper()
	ctx := context.Background()
	web, _, err := srv.webSessionManager.Issue(ctx, principal.ID, "web-login", principal.TenantID)
	require.NoError(t, err)
	_, _, err = srv.webSessionManager.Elevate(ctx, web.ID, cliApproverCred, "198.51.100.5")
	require.NoError(t, err)
	return approveCliLoginFromSession(t, srv, principal, lodged.RequestID,
		ApproveCliLoginRequestBody{UserCode: lodged.UserCode}, &authSessionRef{manager: srv.webSessionManager, id: web.ID})
}

func goLiveSessions(t *testing.T, mgr session.Manager) []*session.Session {
	t.Helper()
	list, err := mgr.List(context.Background())
	require.NoError(t, err)
	return list
}

// [criterion 1] Each issuing path refuses a request without a proof and creates
// nothing; with a proof each issues a session bound to the proof's key.
func TestGoLive_NoCfgSessionIsIssuedWithoutAKey(t *testing.T) {
	t.Parallel()
	f := newEnfFixture(t, true, false)
	srv := f.server
	goLiveWire(t, srv)
	principal := browserPrincipalAfterPasskeyLogin("alice", false)

	t.Run("without a proof", func(t *testing.T) {
		requireGoLiveRefusal(t, postSession(srv, nil), "POST /api/v1/sessions")
		_, hash := newTestVerifier(t)
		requireGoLiveRefusal(t, sbLodge(t, srv, hash, ""), "cli-login lodge")
		assert.Zero(t, sbPendingRecordCount(t, srv), "a refused lodge stores nothing")
		requireGoLiveRefusal(t, f.passkeyLoginProved(t, true, ""), "software-authenticator passkey login")

		assert.Empty(t, goLiveSessions(t, srv.sessionManager), "no cfg session was issued")
		assert.Empty(t, goLiveSessions(t, srv.webSessionManager), "no web session was issued")
	})

	t.Run("with a proof", func(t *testing.T) {
		key := newBindingKey(t, elliptic.P256())
		created := postSession(srv, func(r *http.Request) {
			r.Header.Set(dpop.HeaderName, proofFor(t, key, r, "", time.Now()))
		})
		require.Equal(t, http.StatusCreated, created.Code, created.Body.String())
		var resp sessionCreateResponse
		require.NoError(t, json.Unmarshal(created.Body.Bytes(), &resp))
		sess, err := srv.sessionManager.GetByID(context.Background(), resp.SessionID)
		require.NoError(t, err)
		assert.Equal(t, sbThumbprint(t, key), sess.KeyThumbprint, "POST /api/v1/sessions binds the key")

		cliKey := sbNewKey(t)
		verifier, hash := newTestVerifier(t)
		lodge := sbLodge(t, srv, hash, sbProof(t, cliKey, http.MethodPost, sbLodgePath, ""))
		require.Equal(t, http.StatusCreated, lodge.Code, lodge.Body.String())
		lodged := decodeLodgeCliLoginResponse(t, lodge)
		approve := goLiveApprove(t, srv, principal, lodged)
		require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())
		collect := sbCollectWithKey(t, srv, lodged.RequestID, verifier, cliKey)
		require.Equal(t, http.StatusOK, collect.Code, collect.Body.String())
		collected := decodeCollectCliLoginResponse(t, collect)
		sess, err = srv.sessionManager.GetByID(context.Background(), collected.SessionID)
		require.NoError(t, err)
		assert.Equal(t, sbThumbprint(t, cliKey), sess.KeyThumbprint, "cli-login binds the lodged key")

		login := f.passkeyLogin(t, true)
		require.Equal(t, http.StatusOK, login.Code, login.Body.String())
		require.NotEmpty(t, sbSessionCookie(login))
		web, err := srv.webSessionManager.GetByID(context.Background(), f.boundWebSessionID(t))
		require.NoError(t, err)
		assert.Equal(t, sbThumbprint(t, f.deviceKey), web.KeyThumbprint, "the authenticator login binds the key")
	})
}

// A cli session stored with no key (issued before go-live) is refused on every request,
// whatever the scheme, exactly as an unknown token is, and is not touched.
func TestGoLive_UnboundCliSessionIsRefused(t *testing.T) {
	srv := setupTestServer(t)
	store := goLiveWire(t, srv)
	cfg := session.DefaultConfig()
	cfg.Channel = "cli"
	legacy := session.NewManager(cfg, store, time.Now)
	sess, token, err := legacy.IssueWith(context.Background(), session.IssueParams{
		PrincipalID: "root-operator-1", ConnectionName: "cfg-cli", RootScoped: true})
	require.NoError(t, err)
	require.Empty(t, sess.KeyThumbprint)
	before, err := legacy.GetByID(context.Background(), sess.ID)
	require.NoError(t, err)
	key := newBindingKey(t, elliptic.P256())

	cases := map[string]func(token string) *http.Request{
		"Bearer": func(token string) *http.Request {
			return authorized(bindingRequest(http.MethodGet, "/a"), "Bearer", token, "")
		},
		"DPoP without a proof": func(token string) *http.Request {
			return authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, token, "")
		},
		"DPoP with a valid proof": func(token string) *http.Request {
			r := bindingRequest(http.MethodGet, "/a")
			return authorized(r, dpop.AuthScheme, token, proofFor(t, key, r, token, time.Now()))
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			got := serveAuthenticated(srv, build(token))
			unknown := serveAuthenticated(srv, build(randomSessionToken(t)))
			requireGenericRefusal(t, got, unknown, "a keyless cli session is refused as an unknown token")
		})
	}

	after, err := legacy.GetByID(context.Background(), sess.ID)
	require.NoError(t, err)
	assert.Equal(t, before.LastActivity, after.LastActivity, "a refused session is not renewed")
}

// A cli-login request lodged without a key (before go-live) cannot be approved: nothing
// is minted and the request stays pending.
func TestGoLive_CliLoginApproveOfAKeylessRequestMintsNothing(t *testing.T) {
	srv, _ := setupCliLoginTestServer(t)
	_, hash := newTestVerifier(t)
	lodge := sbLodge(t, srv, hash, "")
	require.Equal(t, http.StatusCreated, lodge.Code, "a lodge without a key, as before go-live: %s", lodge.Body.String())
	lodged := decodeLodgeCliLoginResponse(t, lodge)

	goLiveWire(t, srv)
	rec := goLiveApprove(t, srv, browserPrincipalAfterPasskeyLogin("alice", false), lodged)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "REQUEST_NOT_PENDING", sbErrorCode(t, rec))

	assert.Empty(t, goLiveSessions(t, srv.sessionManager), "no cli session was minted")
	stored, err := srv.getCliLoginRequestWithToken(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	assert.Equal(t, cliLoginRequestStatusPending, stored.Status)
	assert.Empty(t, stored.SessionToken)
}

// goLiveThrottleFails returns the failure counts the passkey login throttle holds for
// the account and for client IPs.
func goLiveThrottleFails(srv *Server, username string) (account, ip int) {
	srv.passkeyLoginThrottle.Range(func(k, v any) bool {
		rec := v.(*elevateThrottleRecord)
		rec.mu.Lock()
		defer rec.mu.Unlock()
		switch key := k.(string); {
		case key == "account:"+username:
			account += rec.fails
		case strings.HasPrefix(key, "ip:"):
			ip += rec.fails
		}
		return true
	})
	return account, ip
}

// goLiveLoginFailures returns the reasons of the passkey login failure events.
func goLiveLoginFailures(t *testing.T, srv *Server) []interface{} {
	t.Helper()
	require.NoError(t, srv.auditManager.Flush(context.Background()))
	entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{Actions: []string{"web.passkey.login.failure"}})
	require.NoError(t, err)
	var reasons []interface{}
	for _, e := range entries {
		reasons = append(reasons, e.Details[auditKeyReason])
	}
	return reasons
}

// [criterion 8] A browser login needs no proof and its cookie works alone; a
// cfg --authenticator login needs a proof, and its cookie works only with one.
func TestGoLive_BrowserLoginIsUnchangedAndAuthenticatorLoginNeedsAKey(t *testing.T) {
	t.Parallel()
	t.Run("browser", func(t *testing.T) {
		srv, username := setupPasskeySessionServer(t)
		goLiveWire(t, srv)
		login := sbLoginFinish(t, srv, username, "", "")
		require.Equal(t, http.StatusOK, login.Code, login.Body.String())
		cookie := sbSessionCookie(login)
		require.NotEmpty(t, cookie)
		list := goLiveSessions(t, srv.webSessionManager)
		require.Len(t, list, 1)
		assert.Empty(t, list[0].KeyThumbprint, "a browser session has no key")

		first := sbWebRequest(srv, cookie, "")
		require.Equal(t, http.StatusOK, first.Code, first.Body.String())
		next := sbSessionCookie(first)
		require.NotEmpty(t, next, "the cookie rotates")
		require.NotEqual(t, cookie, next)
		second := sbWebRequest(srv, next, "")
		assert.Equal(t, http.StatusOK, second.Code, second.Body.String())
	})

	t.Run("software authenticator", func(t *testing.T) {
		f := newEnfFixture(t, true, false)
		srv := f.server
		goLiveWire(t, srv)

		requireGoLiveRefusal(t, f.passkeyLoginProved(t, true, ""), "a login without a proof")
		assert.Equal(t, []interface{}{auditReasonMissingProof}, goLiveLoginFailures(t, srv))
		acctFails, ipFails := goLiveThrottleFails(srv, f.username)
		assert.Equal(t, 1, acctFails, "the account throttle counts the refusal")
		assert.Equal(t, 1, ipFails, "the client throttle counts the refusal")

		requireGoLiveRefusal(t, f.passkeyLoginProved(t, true, "not-a-proof"), "a login with an invalid proof")
		assert.ElementsMatch(t, []interface{}{auditReasonMissingProof, auditReasonInvalidProof}, goLiveLoginFailures(t, srv))
		acctFails, ipFails = goLiveThrottleFails(srv, f.username)
		assert.Equal(t, 2, acctFails, "a missing proof counts as an invalid one does")
		assert.Equal(t, 2, ipFails)
		assert.Empty(t, goLiveSessions(t, srv.webSessionManager))
		clearPasskeyLoginThrottle(srv)

		login := f.passkeyLogin(t, true)
		require.Equal(t, http.StatusOK, login.Code, login.Body.String())
		cookie := &http.Cookie{Name: cookieWebSession, Value: sbSessionCookie(login)}
		f.boundWebSessionID(t)
		alone := sessEndRequest(t, srv, cookie)
		require.Equal(t, http.StatusUnauthorized, alone.Code, alone.Body.String())
		assert.Equal(t, "INVALID_SESSION_TOKEN", sbErrorCode(t, alone), "the cookie alone is an invalid session")
		proved := f.cookieRequest(t, cookie)
		assert.Equal(t, http.StatusOK, proved.Code, proved.Body.String())
	})
}

func clearPasskeyLoginThrottle(srv *Server) {
	srv.passkeyLoginThrottle.Range(func(k, _ any) bool {
		srv.passkeyLoginThrottle.Delete(k)
		return true
	})
}

// goLiveUnboundAuthenticatorSession issues, on the web manager, a session with no key
// whose login credential is the software credential cred (a session opened before
// go-live), and returns its token.
func goLiveUnboundAuthenticatorSession(t *testing.T, mgr session.Manager, acct *account, cred []byte) string {
	t.Helper()
	sess, _, err := mgr.IssueWith(context.Background(), session.IssueParams{
		PrincipalID: acct.ID, ConnectionName: "web-login", TenantID: acct.TenantID})
	require.NoError(t, err)
	_, token, err := mgr.Elevate(context.Background(), sess.ID, cred, sessEndLoginIP)
	require.NoError(t, err)
	return token
}

// A web session with no key whose login credential is a software authenticator (opened
// before go-live) is refused on every request exactly as an unknown cookie is, and is
// neither rotated nor revoked. The same account's bound session works; a browser
// session with no key keeps working.
func TestGoLive_UnboundAuthenticatorWebSessionIsRefused(t *testing.T) {
	f := newEnfFixture(t, true, true)
	srv := f.server
	// The web channel rule does not depend on the cli wiring; the binding environment
	// gives the web manager a clock the test can move.
	env := newBindingEnvOn(t, srv)
	acct := f.storedAccount(t)
	token := goLiveUnboundAuthenticatorSession(t, srv.webSessionManager, acct, f.softID)
	cookie := &http.Cookie{Name: cookieWebSession, Value: token}
	unknownCookie := func() *http.Cookie {
		return &http.Cookie{Name: cookieWebSession, Value: randomSessionToken(t)}
	}

	// cfg sends a proof with every request; the refusal is the same with or without one.
	for _, key := range []*ecdsa.PrivateKey{f.deviceKey, nil} {
		for i := 1; i <= 3; i++ {
			got := sessEndRequestProved(t, srv, cookie, key)
			unknown := sessEndRequestProved(t, srv, unknownCookie(), key)
			requireGenericRefusal(t, got, unknown, fmt.Sprintf("request %d (proof: %v)", i, key != nil))
			assert.Empty(t, got.Header().Values("Set-Cookie"), "request %d sets no cookie", i)
		}
	}
	// The manager still accepts the same token with no proof (a session with no key
	// needs none): it was neither rotated nor revoked. Only the HTTP layer refuses it.
	_, err := srv.webSessionManager.Validate(context.Background(), token)
	require.NoError(t, err, "the stored session was not rotated or revoked")

	// Past the grace window a rotated-away token would be expired; this one is still
	// the generic refusal.
	env.clock.Advance(31 * time.Second)
	requireGenericRefusal(t, sessEndRequestProved(t, srv, cookie, f.deviceKey),
		sessEndRequestProved(t, srv, unknownCookie(), f.deviceKey), "after 31 s")

	bound := f.webLogin(t, acct, f.softID)
	assert.Equal(t, http.StatusOK, f.cookieRequest(t, bound).Code, "the same account's bound session works with a proof")

	browser := sessEndLogin(t, srv.webSessionManager, acct, f.hwID)
	rec := sessEndRequest(t, srv, browser)
	require.Equal(t, http.StatusOK, rec.Code, "a browser session needs no key: %s", rec.Body.String())
	next := sbSessionCookie(rec)
	assert.NotEmpty(t, next, "the browser session rotates")
	assert.NotEqual(t, browser.Value, next)
}

// When the account lookup fails, a keyless software-authenticator session gets today's
// answer for a failed lookup (503, the session left intact), as any web session does.
func TestGoLive_UnboundAuthenticatorWebSessionWithFailedAccountLookup(t *testing.T) {
	f := newEnfFixture(t, true, false)
	srv := f.server
	acct := f.storedAccount(t)
	token := goLiveUnboundAuthenticatorSession(t, srv.webSessionManager, acct, f.softID)

	srv.secretStore = &errListSecretStore{SecretStore: srv.secretStore, listErr: errors.New("injected ListSecrets failure")}
	rec := sessEndRequest(t, srv, &http.Cookie{Name: cookieWebSession, Value: token})
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "SERVICE_UNAVAILABLE", sbErrorCode(t, rec))
	_, err := srv.webSessionManager.Validate(context.Background(), token)
	assert.NoError(t, err, "the session is left intact")
}

// The properties of a bound cfg session hold on production wiring: only the key's
// holder can use the token, its renewed and prior tokens stay bound, and a proof is good
// for one request to one place. (A proof's age is covered by
// TestBoundSession_CapturedProofIsRefusedElsewhereAndLater, which has a clock to move.)
func TestGoLive_BoundCliSessionNeedsItsKeyOnProductionWiring(t *testing.T) {
	e := newGoLiveBindingEnv(t)
	owner := e.newDevice(t, elliptic.P256())
	sess, err := e.mgr.GetByID(context.Background(), owner.sessionID)
	require.NoError(t, err)
	require.Equal(t, sbThumbprint(t, owner.key), sess.KeyThumbprint)
	unknown := func(scheme string) *httptest.ResponseRecorder {
		return e.serve(authorized(bindingRequest(http.MethodGet, "/a"), scheme, randomSessionToken(t), ""))
	}
	step := func(method, path, token, proofToken string, key *ecdsa.PrivateKey) *httptest.ResponseRecorder {
		r := bindingRequest(method, path)
		proof := ""
		if key != nil {
			proof = proofFor(t, key, r, proofToken, time.Now())
		}
		return e.serve(authorized(r, dpop.AuthScheme, token, proof))
	}

	// (1) The owner's request is accepted and renews.
	first := step(http.MethodGet, "/a", owner.token, owner.token, owner.key)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	renewed := first.Header().Get("X-Session-Token")
	require.NotEmpty(t, renewed)

	// (2) A copy of the token without the key is an unknown token.
	thief := newBindingKey(t, elliptic.P256())
	requireGenericRefusal(t, step(http.MethodGet, "/a", renewed, "", nil), unknown(dpop.AuthScheme), "copy, no proof")
	requireGenericRefusal(t, step(http.MethodGet, "/a", renewed, renewed, thief), unknown(dpop.AuthScheme), "copy, the thief's own key")
	requireGenericRefusal(t, e.serve(authorized(bindingRequest(http.MethodGet, "/a"), "Bearer", renewed, "")), unknown("Bearer"), "copy under Bearer")

	// (3) The renewed token is bound.
	assert.Equal(t, http.StatusUnauthorized, step(http.MethodGet, "/a", renewed, "", nil).Code, "renewed token without a proof")
	second := step(http.MethodGet, "/a", renewed, renewed, owner.key)
	require.Equal(t, http.StatusOK, second.Code, "renewed token with a proof for it: %s", second.Body.String())
	current := second.Header().Get("X-Session-Token")
	require.NotEmpty(t, current)

	// (4) The prior token, inside its grace window, is bound too.
	assert.Equal(t, http.StatusUnauthorized, step(http.MethodGet, "/a", renewed, "", nil).Code, "prior token without a proof")
	grace := step(http.MethodGet, "/a", renewed, renewed, owner.key)
	assert.Equal(t, http.StatusOK, grace.Code, "prior token with a proof for it: %s", grace.Body.String())

	// (5) A proof is good for one request to one place.
	get := bindingRequest(http.MethodGet, "/a")
	p := proofFor(t, owner.key, get, current, time.Now())
	requireGenericRefusal(t, e.serve(authorized(bindingRequest(http.MethodDelete, "/a"), dpop.AuthScheme, current, p)), unknown(dpop.AuthScheme), "proof for GET on DELETE")
	p = proofFor(t, owner.key, bindingRequest(http.MethodGet, "/a"), current, time.Now())
	requireGenericRefusal(t, e.serve(authorized(bindingRequest(http.MethodGet, "/b"), dpop.AuthScheme, current, p)), unknown(dpop.AuthScheme), "proof for /a on /b")
	used := proofFor(t, owner.key, bindingRequest(http.MethodGet, "/a"), current, time.Now())
	once := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, current, used))
	require.Equal(t, http.StatusOK, once.Code, once.Body.String())
	requireGenericRefusal(t, e.serve(authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, current, used)), unknown(dpop.AuthScheme), "a proof used twice")
}
