// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Helpers for the device-bound session tests (ADR-014 Amendment 1, Issue #6648):
// a controllable clock, device keys, proofs, and requests that go through the real
// authentication middleware and the real POST /api/v1/sessions handler.
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// bindingHost is the host of every request the binding tests build.
const bindingHost = "localhost:8080"

// bindingClock is a clock the test advances by hand, or the real clock when real is set
// (an environment on production wiring, whose managers use time.Now).
type bindingClock struct {
	mu   sync.Mutex
	now  time.Time
	real bool
}

func newBindingClock() *bindingClock {
	return &bindingClock{now: time.Now().UTC().Truncate(time.Second)}
}

func (c *bindingClock) Now() time.Time {
	if c.real {
		return time.Now()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *bindingClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// bindingEnv is one controller API server whose CLI and web session managers and
// proof checks run on one controllable clock.
type bindingEnv struct {
	srv      *Server
	mgr      session.Manager
	webMgr   session.Manager
	clock    *bindingClock
	cliStore *session.MemStore
}

func newBindingEnv(t *testing.T) *bindingEnv {
	t.Helper()
	return newBindingEnvOn(t, setupTestServer(t))
}

// newBindingEnvOn wires the clock and session managers of a binding environment into srv.
func newBindingEnvOn(t *testing.T, srv *Server) *bindingEnv {
	t.Helper()
	clock := newBindingClock()
	cliCfg := session.DefaultConfig()
	cliStore := session.NewMemStore(cliCfg, clock.Now)
	t.Cleanup(cliStore.Close)
	// Both managers share one store, as SetDurableSessionStore wires them in the
	// controller: the proof IDs one of them spends are seen by the other.
	webCfg := session.Config{IdleTimeout: 60 * time.Minute, AbsoluteTimeout: 12 * time.Hour, GraceWindow: 30 * time.Second, Channel: "web"}
	cliCfg.Channel = "cli"

	e := &bindingEnv{
		srv:      srv,
		mgr:      session.NewManager(cliCfg, cliStore, clock.Now),
		webMgr:   session.NewManager(webCfg, cliStore, clock.Now),
		clock:    clock,
		cliStore: cliStore,
	}
	srv.SetSessionManager(e.mgr)
	srv.SetWebSessionManager(e.webMgr)
	srv.proofClock = clock.Now
	return e
}

func newBindingKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return key
}

func randomSessionToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(b)
}

// bindingRequest builds a request for path on bindingHost. The request has no TLS
// state, so its URL reads http://localhost:8080<path>.
func bindingRequest(method, path string) *http.Request {
	return httptest.NewRequest(method, "http://"+bindingHost+path, nil)
}

// proofFor signs a proof of key for r carrying token ("" for none) at time at.
func proofFor(t *testing.T, key *ecdsa.PrivateKey, r *http.Request, token string, at time.Time) string {
	t.Helper()
	return proofForURL(t, key, r.Method, requestURL(r), token, at)
}

func proofForURL(t *testing.T, key *ecdsa.PrivateKey, method, url, token string, at time.Time) string {
	t.Helper()
	proof, err := dpop.Sign(key, dpop.Request{Method: method, URL: url, Token: token, Time: at})
	require.NoError(t, err)
	return proof
}

// authorized returns r with the given Authorization scheme and token, and a DPoP
// header when proof is not "".
func authorized(r *http.Request, scheme, token, proof string) *http.Request {
	r.Header.Set("Authorization", scheme+" "+token)
	if proof != "" {
		r.Header.Set(dpop.HeaderName, proof)
	}
	return r
}

// serve runs r through the real authentication middleware in front of a handler that
// answers 200.
func (e *bindingEnv) serve(r *http.Request) *httptest.ResponseRecorder {
	return serveAuthenticated(e.srv, r)
}

// serveAuthenticated is serve for any API server.
func serveAuthenticated(srv *Server, r *http.Request) *httptest.ResponseRecorder {
	h := srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// rootPrincipalContext returns ctx carrying the root-scoped admin principal that
// reaches POST /api/v1/sessions after the router's permission gate.
func rootPrincipalContext(ctx context.Context) context.Context {
	p := &Principal{ID: "root-operator-1", Name: "mtls-admin:root-operator-1", Assurance: session.AssuranceStrong, RootScoped: true}
	ctx = context.WithValue(ctx, principalContextKey, p)
	return context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(p.TenantID))
}

// postSession calls the real handleSessionCreate. headers is applied to the request
// after it is built (proofs, Authorization).
func postSession(srv *Server, build func(r *http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "http://"+bindingHost+"/api/v1/sessions",
		bytes.NewBufferString(`{"connection_name":"binding-test"}`))
	r = r.WithContext(rootPrincipalContext(r.Context()))
	if build != nil {
		build(r)
	}
	rec := httptest.NewRecorder()
	srv.handleSessionCreate(rec, r)
	return rec
}

// createBoundSession creates a session through handleSessionCreate with a proof of key
// made at the clock's time, and returns the response.
func (e *bindingEnv) createBoundSession(t *testing.T, key *ecdsa.PrivateKey) sessionCreateResponse {
	t.Helper()
	rec := postSession(e.srv, func(r *http.Request) {
		r.Header.Set(dpop.HeaderName, proofFor(t, key, r, "", e.clock.Now()))
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var resp sessionCreateResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	return resp
}

// device is the owner of a bound session: its key and the token it holds now.
type device struct {
	env       *bindingEnv
	key       *ecdsa.PrivateKey
	token     string
	sessionID string
}

func (e *bindingEnv) newDevice(t *testing.T, curve elliptic.Curve) *device {
	t.Helper()
	key := newBindingKey(t, curve)
	resp := e.createBoundSession(t, key)
	return &device{env: e, key: key, token: resp.Token, sessionID: resp.SessionID}
}

// get sends the owner's GET path with a fresh proof for the token it holds, and keeps
// the rotated token when the response carries one.
func (d *device) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := bindingRequest(http.MethodGet, path)
	authorized(r, dpop.AuthScheme, d.token, proofFor(t, d.key, r, d.token, d.env.clock.Now()))
	rec := d.env.serve(r)
	if next := rec.Header().Get("X-Session-Token"); rec.Code == http.StatusOK && next != "" {
		d.token = next
	}
	return rec
}

// refusalShape is a response reduced to what a client can tell apart.
type refusalShape struct {
	Status  int
	Headers http.Header
	Body    map[string]any
}

func shapeOf(t *testing.T, rec *httptest.ResponseRecorder) refusalShape {
	t.Helper()
	h := rec.Header().Clone()
	h.Del("Date")
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	delete(body, "timestamp")
	return refusalShape{Status: rec.Code, Headers: h, Body: body}
}

// requireGenericRefusal requires got to be the answer an unknown token gets.
func requireGenericRefusal(t *testing.T, got, unknown *httptest.ResponseRecorder, msg string) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, unknown.Code, "the unknown-token reference must be a 401")
	require.Equal(t, shapeOf(t, unknown), shapeOf(t, got), msg)
}

// webKeyedSession issues a web session bound to key and makes it usable the way a
// passkey login does (account holds the login credential, session elevated).
func (e *bindingEnv) webKeyedSession(t *testing.T, principalID, tenantID string, key *ecdsa.PrivateKey) string {
	t.Helper()
	ensureAccountHoldsCredential(e.srv, principalID, tenantID, fixtureCredentialID)
	params := session.IssueParams{PrincipalID: principalID, ConnectionName: "web-login", TenantID: tenantID}
	if key != nil {
		thumb, err := dpop.Thumbprint(&key.PublicKey)
		require.NoError(t, err)
		alg, err := dpop.AlgorithmFor(&key.PublicKey)
		require.NoError(t, err)
		params.Key = &session.KeyBinding{Thumbprint: thumb, Algorithm: alg}
	}
	sess, _, err := e.webMgr.IssueWith(context.Background(), params)
	require.NoError(t, err)
	_, tok, err := e.webMgr.Elevate(context.Background(), sess.ID, fixtureCredentialID, fixtureLoginSourceIP)
	require.NoError(t, err)
	return tok
}
