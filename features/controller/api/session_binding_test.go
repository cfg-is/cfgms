// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Device-bound sessions in the authentication middleware and POST /api/v1/sessions
// (ADR-014 Amendment 1, A1.3 to A1.8; Issue #6648). Every test drives the real
// handler or middleware with real session managers and real signed proofs.
package api

import (
	"context"
	"crypto/elliptic"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// TestBoundSession_CopiedTokenIsRefusedWithoutTheKey: a client holding only a copy of
// a bound session's token is refused in every way it can present it, with the answer
// an unknown token gets, and the owner's session is left as it was.
func TestBoundSession_CopiedTokenIsRefusedWithoutTheKey(t *testing.T) {
	e := newBindingEnv(t)
	owner := e.newDevice(t, elliptic.P256())
	require.Equal(t, http.StatusOK, owner.get(t, "/a").Code, "the owner's own request is accepted")
	copied := owner.token // the current token, as a thief who read it from the owner's memory has it
	thief := newBindingKey(t, elliptic.P256())

	before, err := e.mgr.GetByID(context.Background(), owner.sessionID)
	require.NoError(t, err)

	cases := []struct {
		name   string
		scheme string
		proof  bool
	}{
		{"DPoP scheme and no DPoP header", dpop.AuthScheme, false},
		{"DPoP scheme and a proof signed by the thief's own key", dpop.AuthScheme, true},
		{"Bearer scheme and no proof", "Bearer", false},
		{"Bearer scheme and a proof signed by the thief's own key", "Bearer", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e.clock.Advance(time.Second)
			r := bindingRequest(http.MethodGet, "/a")
			proof := ""
			if tc.proof {
				proof = proofFor(t, thief, r, copied, e.clock.Now())
			}
			got := e.serve(authorized(r, tc.scheme, copied, proof))

			unknown := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), tc.scheme, randomSessionToken(t), ""))
			requireGenericRefusal(t, got, unknown, "a copied bound token must be refused like an unknown token")
			assert.Empty(t, got.Header().Get("X-Session-Token"), "a refused request must not rotate the token")
		})
	}

	t.Run("Bearer scheme with a valid proof of the owner's own key", func(t *testing.T) {
		// A bound token sent with the Bearer scheme is refused whatever else is sent (A1.4).
		r := bindingRequest(http.MethodGet, "/a")
		got := e.serve(authorized(r, "Bearer", copied, proofFor(t, owner.key, r, copied, e.clock.Now())))
		unknown := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), "Bearer", randomSessionToken(t), ""))
		requireGenericRefusal(t, got, unknown, "a bound token under the Bearer scheme is refused")
	})

	after, err := e.mgr.GetByID(context.Background(), owner.sessionID)
	require.NoError(t, err)
	assert.True(t, before.LastActivity.Equal(after.LastActivity), "refused requests must not touch the session: %v -> %v", before.LastActivity, after.LastActivity)

	e.clock.Advance(time.Second)
	rec := owner.get(t, "/a")
	require.Equal(t, http.StatusOK, rec.Code, "the owner's token is still current after the refusals")
	assert.NotEmpty(t, rec.Header().Get("X-Session-Token"), "the owner's next request still renews")
}

// TestBoundSession_CapturedProofIsRefusedElsewhereAndLater: a proof the owner made is
// good for one request, to one place, for a short time. Each case uses one proof in
// exactly one wrong way.
func TestBoundSession_CapturedProofIsRefusedElsewhereAndLater(t *testing.T) {
	e := newBindingEnv(t)
	owner := e.newDevice(t, elliptic.P256())
	unknown := func(t *testing.T) *httptest.ResponseRecorder {
		return e.serve(authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, randomSessionToken(t), ""))
	}

	t.Run("replay of a proof already used", func(t *testing.T) {
		// Isolates the one-time ID: method, URL, token and age are all right the second time.
		r := bindingRequest(http.MethodGet, "/a")
		used := proofFor(t, owner.key, r, owner.token, e.clock.Now())
		oldToken := owner.token
		first := e.serve(authorized(r, dpop.AuthScheme, oldToken, used))
		require.Equal(t, http.StatusOK, first.Code)
		owner.token = first.Header().Get("X-Session-Token")
		require.NotEmpty(t, owner.token)

		again := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, oldToken, used))
		requireGenericRefusal(t, again, unknown(t), "a spent proof is refused")
	})

	t.Run("proof for another method", func(t *testing.T) {
		// Isolates "htm": same URL, token, key and time, unused ID.
		get := bindingRequest(http.MethodGet, "/a")
		p := proofFor(t, owner.key, get, owner.token, e.clock.Now())
		got := e.serve(authorized(bindingRequest(http.MethodDelete, "/a"), dpop.AuthScheme, owner.token, p))
		requireGenericRefusal(t, got, unknown(t), "a proof for GET is refused on DELETE")
	})

	t.Run("proof for another path", func(t *testing.T) {
		// Isolates the path of "htu": same method and host.
		p := proofFor(t, owner.key, bindingRequest(http.MethodGet, "/a"), owner.token, e.clock.Now())
		got := e.serve(authorized(bindingRequest(http.MethodGet, "/b"), dpop.AuthScheme, owner.token, p))
		requireGenericRefusal(t, got, unknown(t), "a proof for /a is refused on /b")
	})

	t.Run("proof for another host", func(t *testing.T) {
		// Isolates the host of "htu": same method and path, and other.example is also a
		// name of this controller, so the request is not refused for its Host alone.
		e.srv.publicAPILeaf = bindingLeaf(t, []string{"other.example"})
		p := proofFor(t, owner.key, bindingRequest(http.MethodGet, "/a"), owner.token, e.clock.Now())
		other := httptest.NewRequest(http.MethodGet, "http://other.example/a", nil)
		got := e.serve(authorized(other, dpop.AuthScheme, owner.token, p))
		requireGenericRefusal(t, got, unknown(t), "a proof for "+bindingHost+" is refused for Host other.example")
	})

	t.Run("proof 61 seconds old", func(t *testing.T) {
		// Isolates age: everything else is right, only iat is 61 s behind the controller clock.
		r := bindingRequest(http.MethodGet, "/a")
		p := proofFor(t, owner.key, r, owner.token, e.clock.Now())
		e.clock.Advance(61 * time.Second)
		got := e.serve(authorized(r, dpop.AuthScheme, owner.token, p))
		requireGenericRefusal(t, got, unknown(t), "a proof older than 60 s is refused")
	})

	t.Run("proof 59 seconds old is still accepted", func(t *testing.T) {
		// The other side of the age bound: the same request, 59 s after iat, succeeds.
		r := bindingRequest(http.MethodGet, "/a")
		p := proofFor(t, owner.key, r, owner.token, e.clock.Now())
		e.clock.Advance(59 * time.Second)
		got := e.serve(authorized(r, dpop.AuthScheme, owner.token, p))
		assert.Equal(t, http.StatusOK, got.Code, got.Body.String())
	})
}

// TestBoundSession_RenewalKeepsTheKey: the token a renewal hands out stays bound to
// the same key, and the previous token inside its grace window is bound too.
func TestBoundSession_RenewalKeepsTheKey(t *testing.T) {
	e := newBindingEnv(t)
	owner := e.newDevice(t, elliptic.P256())

	step := func(token, proofToken string, withProof bool) *httptest.ResponseRecorder {
		r := bindingRequest(http.MethodGet, "/a")
		proof := ""
		if withProof {
			proof = proofFor(t, owner.key, r, proofToken, e.clock.Now())
		}
		return e.serve(authorized(r, dpop.AuthScheme, token, proof))
	}

	first := step(owner.token, owner.token, true)
	require.Equal(t, http.StatusOK, first.Code)
	t2 := first.Header().Get("X-Session-Token")
	require.NotEmpty(t, t2)

	assert.Equal(t, http.StatusUnauthorized, step(t2, "", false).Code, "the renewed token without a proof is refused")
	second := step(t2, t2, true)
	require.Equal(t, http.StatusOK, second.Code, "the renewed token with a proof for it is accepted")
	t3 := second.Header().Get("X-Session-Token")
	require.NotEmpty(t, t3)

	// t2 is now the previous token, inside its 30 s grace window.
	assert.Equal(t, http.StatusUnauthorized, step(t2, "", false).Code, "the previous token without a proof is refused")
	grace := step(t2, t2, true)
	assert.Equal(t, http.StatusOK, grace.Code, "the previous token with a proof for it is accepted")
	assert.Empty(t, grace.Header().Get("X-Session-Token"), "the grace path publishes no new token")

	assert.Equal(t, http.StatusUnauthorized, step(t3, t2, true).Code, "a proof made for the old token does not serve the new one")
}

// TestBoundSession_CreateWithProofBindsTheKey: POST /api/v1/sessions binds the key of
// the proof, a request without a proof gets an unbound session in this slice, and an
// unusable proof gets the refusal and creates nothing.
func TestBoundSession_CreateWithProofBindsTheKey(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			e := newBindingEnv(t)
			key := newBindingKey(t, curve)
			resp := e.createBoundSession(t, key)
			sess, err := e.mgr.GetByID(context.Background(), resp.SessionID)
			require.NoError(t, err)
			thumb, err := dpop.Thumbprint(&key.PublicKey)
			require.NoError(t, err)
			alg, err := dpop.AlgorithmFor(&key.PublicKey)
			require.NoError(t, err)
			assert.Equal(t, thumb, sess.KeyThumbprint)
			assert.Equal(t, alg, sess.KeyAlgorithm)
		})
	}

	t.Run("no DPoP header gets an unbound session", func(t *testing.T) {
		e := newBindingEnv(t)
		rec := postSession(e.srv, nil)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var resp sessionCreateResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		sess, err := e.mgr.GetByID(context.Background(), resp.SessionID)
		require.NoError(t, err)
		assert.Empty(t, sess.KeyThumbprint)
		assert.Empty(t, sess.KeyAlgorithm)
	})

	refusals := []struct {
		name  string
		build func(t *testing.T, e *bindingEnv, r *http.Request)
	}{
		{"malformed proof", func(_ *testing.T, _ *bindingEnv, r *http.Request) { r.Header.Set(dpop.HeaderName, "not-a-proof") }},
		{"proof for another URL", func(t *testing.T, e *bindingEnv, r *http.Request) {
			r.Header.Set(dpop.HeaderName, proofForURL(t, newBindingKey(t, elliptic.P256()), r.Method, "http://"+bindingHost+"/api/v1/other", "", e.clock.Now()))
		}},
		{"stale proof", func(t *testing.T, e *bindingEnv, r *http.Request) {
			r.Header.Set(dpop.HeaderName, proofFor(t, newBindingKey(t, elliptic.P256()), r, "", e.clock.Now().Add(-61*time.Second)))
		}},
		{"two DPoP headers", func(t *testing.T, e *bindingEnv, r *http.Request) {
			key := newBindingKey(t, elliptic.P256())
			r.Header.Add(dpop.HeaderName, proofFor(t, key, r, "", e.clock.Now()))
			r.Header.Add(dpop.HeaderName, proofFor(t, key, r, "", e.clock.Now()))
		}},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			e := newBindingEnv(t)
			before, err := e.mgr.List(context.Background())
			require.NoError(t, err)
			rec := postSession(e.srv, func(r *http.Request) { tc.build(t, e, r) })
			requireProofRefusal(t, rec, `DPoP algs="ES384 ES256"`)
			after, err := e.mgr.List(context.Background())
			require.NoError(t, err)
			assert.Len(t, after, len(before), "a refused proof must create no session")
		})
	}

	t.Run("proof used twice", func(t *testing.T) {
		e := newBindingEnv(t)
		key := newBindingKey(t, elliptic.P256())
		var proof string
		first := postSession(e.srv, func(r *http.Request) {
			proof = proofFor(t, key, r, "", e.clock.Now())
			r.Header.Set(dpop.HeaderName, proof)
		})
		require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
		before, err := e.mgr.List(context.Background())
		require.NoError(t, err)

		second := postSession(e.srv, func(r *http.Request) { r.Header.Set(dpop.HeaderName, proof) })
		requireProofRefusal(t, second, `DPoP algs="ES384 ES256"`)
		after, err := e.mgr.List(context.Background())
		require.NoError(t, err)
		assert.Len(t, after, len(before))
	})
}

func requireProofRefusal(t *testing.T, rec *httptest.ResponseRecorder, wantChallenge string) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Equal(t, wantChallenge, rec.Header().Get("WWW-Authenticate"))
	var body ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.NotNil(t, body.Error)
	assert.Equal(t, "INVALID_DPOP_PROOF", body.Error.Code)
}

// TestBoundSession_AlgorithmAllowlist: removing an algorithm from the allowlist
// refuses every session bound with it, on a node that shares the store.
func TestBoundSession_AlgorithmAllowlist(t *testing.T) {
	cfg := session.DefaultConfig()
	store := session.NewMemStore(cfg, time.Now)
	t.Cleanup(store.Close)

	open := setupTestServer(t)
	open.SetDurableSessionStore(store)
	restricted := setupTestServer(t)
	require.NoError(t, restricted.SetSessionKeyAlgorithms([]string{session.KeyAlgorithmES384}))
	restricted.SetDurableSessionStore(store)

	create := func(srv *Server, curve elliptic.Curve) (*httptest.ResponseRecorder, sessionCreateResponse, *device) {
		key := newBindingKey(t, curve)
		rec := postSession(srv, func(r *http.Request) { r.Header.Set(dpop.HeaderName, proofFor(t, key, r, "", time.Now())) })
		var resp sessionCreateResponse
		if rec.Code == http.StatusCreated {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		}
		return rec, resp, &device{key: key, token: resp.Token, sessionID: resp.SessionID}
	}
	use := func(srv *Server, d *device) *httptest.ResponseRecorder {
		r := bindingRequest(http.MethodGet, "/a")
		rec := serveAuthenticated(srv, authorized(r, dpop.AuthScheme, d.token, proofFor(t, d.key, r, d.token, time.Now())))
		if next := rec.Header().Get("X-Session-Token"); rec.Code == http.StatusOK && next != "" {
			d.token = next
		}
		return rec
	}

	t.Run("creation with a key outside the allowlist is refused and names the allowed ones", func(t *testing.T) {
		rec, _, _ := create(restricted, elliptic.P256())
		requireProofRefusal(t, rec, `DPoP algs="ES384"`)
	})

	t.Run("a session bound with a removed algorithm is refused with the generic answer", func(t *testing.T) {
		rec, _, d := create(open, elliptic.P256())
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		got := use(restricted, d)
		unknown := serveAuthenticated(restricted, authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, randomSessionToken(t), ""))
		requireGenericRefusal(t, got, unknown, "an ES256 session on the ES384-only node, even with a correct proof")
		assert.Equal(t, http.StatusOK, use(open, d).Code, "the node that still allows ES256 accepts it")
	})

	t.Run("a session bound with an allowed algorithm works on both", func(t *testing.T) {
		rec, _, d := create(restricted, elliptic.P384())
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		assert.Equal(t, http.StatusOK, use(restricted, d).Code)
		assert.Equal(t, http.StatusOK, use(open, d).Code)
	})

	t.Run("SetSessionKeyAlgorithms refuses what it does not know", func(t *testing.T) {
		srv := setupTestServer(t)
		srv.SetDurableSessionStore(store)
		for _, bad := range [][]string{{"none"}, {""}, {}, {session.KeyAlgorithmES384, "RS256"}} {
			assert.Error(t, srv.SetSessionKeyAlgorithms(bad), "%q", bad)
		}
		challenge := func(srv *Server) string {
			rec := postSession(srv, func(r *http.Request) { r.Header.Set(dpop.HeaderName, "not-a-proof") })
			return rec.Header().Get("WWW-Authenticate")
		}
		assert.Equal(t, `DPoP algs="ES384 ES256"`, challenge(srv), "a refused list changes nothing")
		require.NoError(t, srv.SetSessionKeyAlgorithms(nil))
		assert.Equal(t, `DPoP algs="ES384 ES256"`, challenge(srv))
		require.NoError(t, srv.SetSessionKeyAlgorithms([]string{session.KeyAlgorithmES384}))
		assert.Equal(t, `DPoP algs="ES384"`, challenge(srv))
	})
}

// TestBoundSession_NoDriftForUnboundClients: clients that carry no device key behave
// as before this change.
func TestBoundSession_NoDriftForUnboundClients(t *testing.T) {
	e := newBindingEnv(t)
	issue := func() string {
		_, tok, issueErr := e.mgr.IssueWith(context.Background(), session.IssueParams{
			PrincipalID: "root-operator-1", ConnectionName: "cfg-cli", RootScoped: true})
		require.NoError(t, issueErr)
		return tok
	}

	t.Run("unbound Bearer session works without a proof and rotates", func(t *testing.T) {
		rec := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), "Bearer", issue(), ""))
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NotEmpty(t, rec.Header().Get("X-Session-Token"))
	})

	t.Run("API key in the Bearer header still authenticates", func(t *testing.T) {
		key := NewTestKey(t, e.srv, []string{"steward:read"})
		rec := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), "Bearer", key, ""))
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("unbound session with the DPoP scheme and no proof works in this slice", func(t *testing.T) {
		rec := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, issue(), ""))
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("DPoP scheme with an API-key-length value is an invalid session, not an API key", func(t *testing.T) {
		key := NewTestKey(t, e.srv, []string{"steward:read"})
		rec := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, key, ""))
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		var body ErrorResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, "INVALID_SESSION_TOKEN", body.Error.Code)
	})

	t.Run("admin certificate with a DPoP-scheme header conflicts", func(t *testing.T) {
		r := requestWithTLSCert(http.MethodGet, "/api/v1/stewards/test", makeSelfSignedAdminCert(t))
		r.Header.Set("Authorization", "DPoP x")
		rec := e.serve(r)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "CONFLICTING_CREDENTIALS")
	})

	t.Run("a DPoP-scheme header makes the cookie be ignored", func(t *testing.T) {
		cookieToken := e.webKeyedSession(t, "alice", "tenant-a", nil)
		r := bindingRequest(http.MethodGet, "/a")
		r.AddCookie(&http.Cookie{Name: cookieWebSession, Value: cookieToken})
		rec := e.serve(authorized(r, dpop.AuthScheme, randomSessionToken(t), ""))
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "the unknown DPoP token decides; the valid cookie is not consulted")
		assert.Empty(t, rec.Result().Cookies(), "no cookie is renewed")
	})
}

// TestBoundSession_WebCookie: the middleware part of a bound web session. A browser
// with a session that has no key is unaffected.
func TestBoundSession_WebCookie(t *testing.T) {
	cookieReq := func(t *testing.T, value, proof string) *http.Request {
		r := bindingRequest(http.MethodGet, "/a")
		r.AddCookie(&http.Cookie{Name: cookieWebSession, Value: value})
		if proof != "" {
			r.Header.Set(dpop.HeaderName, proof)
		}
		return r
	}
	rotated := func(rec *httptest.ResponseRecorder) string {
		for _, c := range rec.Result().Cookies() {
			if c.Name == cookieWebSession {
				return c.Value
			}
		}
		return ""
	}

	t.Run("bound cookie", func(t *testing.T) {
		e := newBindingEnv(t)
		key := newBindingKey(t, elliptic.P384())
		tok := e.webKeyedSession(t, "alice", "tenant-a", key)

		noProof := e.serve(cookieReq(t, tok, ""))
		assert.Equal(t, http.StatusUnauthorized, noProof.Code, "a bound cookie without a proof is refused")
		assert.Empty(t, noProof.Result().Cookies(), "a refusal sets no cookie")

		r := cookieReq(t, tok, "")
		r.Header.Set(dpop.HeaderName, proofFor(t, key, r, tok, e.clock.Now()))
		ok := e.serve(r)
		require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
		next := rotated(ok)
		require.NotEmpty(t, next, "the accepted request rotates the cookie")

		assert.Equal(t, http.StatusUnauthorized, e.serve(cookieReq(t, next, "")).Code, "the rotated cookie is bound too")
	})

	t.Run("cookie without a key is unaffected, whatever DPoP header comes with it", func(t *testing.T) {
		e := newBindingEnv(t)
		tok := e.webKeyedSession(t, "bob", "tenant-a", nil)
		assert.Equal(t, http.StatusOK, e.serve(cookieReq(t, tok, "")).Code)
		tok2 := e.webKeyedSession(t, "carol", "tenant-a", nil)
		assert.Equal(t, http.StatusOK, e.serve(cookieReq(t, tok2, "garbage")).Code)
	})
}

// TestBoundSession_RefusedProofIsNotLogged: a proof refused on a session request
// leaves no header value in the logs.
func TestBoundSession_RefusedProofIsNotLogged(t *testing.T) {
	logger := &captureAllLogger{}
	e := newBindingEnvOn(t, setupTestServerWithLogger(t, logger))
	const marker = "marker-proof-value-0123456789"
	r := bindingRequest(http.MethodGet, "/a")
	rec := e.serve(authorized(r, dpop.AuthScheme, randomSessionToken(t), marker))
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.NotContains(t, logger.captured(), marker)
}

// TestBoundSession_ProofRefusalIsAHardRefusalAndLooksLikeAnUnknownToken: Renew refusing
// a missing proof ends the request, and the error answer is the unknown-token one.
func TestBoundSession_ProofRefusalIsAHardRefusalAndLooksLikeAnUnknownToken(t *testing.T) {
	e := newBindingEnv(t)
	owner := e.newDevice(t, elliptic.P256())

	rec := httptest.NewRecorder()
	// A context with no proof: Renew of a bound session refuses it.
	newToken, ok := e.srv.renewSession(context.Background(), rec, e.mgr, owner.token)
	assert.False(t, ok, "a refused proof at Renew must stop the request")
	assert.Empty(t, newToken)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "INVALID_SESSION_TOKEN")

	proofRefused := httptest.NewRecorder()
	e.srv.writeSessionValidationError(proofRefused, session.ErrSessionProofInvalid)
	notFound := httptest.NewRecorder()
	e.srv.writeSessionValidationError(notFound, session.ErrSessionNotFound)
	require.Equal(t, shapeOf(t, notFound), shapeOf(t, proofRefused))
}

// TestBoundSession_AuthorizationHeaderValidation: the DPoP scheme token and the DPoP
// header get the checks a Bearer token and a custom header get.
func TestBoundSession_AuthorizationHeaderValidation(t *testing.T) {
	s := &Server{}
	run := func(set func(r *http.Request)) *security.ValidationResult {
		r := bindingRequest(http.MethodGet, "/a")
		set(r)
		result := &security.ValidationResult{Valid: true}
		s.validateRequestHeaders(security.NewEnhancedValidator(nil), result, r)
		return result
	}
	assert.True(t, run(func(r *http.Request) { r.Header.Set("Authorization", "DPoP "+randomSessionToken(t)) }).Valid)
	assert.False(t, run(func(r *http.Request) { r.Header.Set("Authorization", "DPoP bad token;<script>") }).Valid, "a DPoP-scheme token gets the Bearer charset check")
	assert.Equal(t, run(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 2049)) }).Valid, run(func(r *http.Request) { r.Header.Set("Authorization", "DPoP "+strings.Repeat("a", 2049)) }).Valid, "and the same length outcome as Bearer")
	assert.True(t, run(func(r *http.Request) { r.Header.Set(dpop.HeaderName, strings.Repeat("a", 4096)) }).Valid)
	assert.False(t, run(func(r *http.Request) { r.Header.Set(dpop.HeaderName, strings.Repeat("a", 4097)) }).Valid, "a DPoP header over 4096 characters is refused")
	assert.False(t, run(func(r *http.Request) { r.Header.Set(dpop.HeaderName, "abc\x01def") }).Valid, "a DPoP header with a control character is refused")
}

// TestBoundSession_KeyedSessionCanCreateASession: POST /api/v1/sessions authenticated by
// a keyed web session spends the request's one proof once, and the new cli session is
// bound to the same key.
func TestBoundSession_KeyedSessionCanCreateASession(t *testing.T) {
	e := newBindingEnv(t)
	key := newBindingKey(t, elliptic.P256())
	tok := e.webKeyedSession(t, "alice", "tenant-a", key)

	h := e.srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Stand in for the router's permission gate: the principal is the session's.
		p, _ := r.Context().Value(principalContextKey).(*Principal)
		require.NotNil(t, p)
		e.srv.handleSessionCreate(w, r)
	}))
	r := httptest.NewRequest(http.MethodPost, "http://"+bindingHost+"/api/v1/sessions", strings.NewReader(`{"connection_name":"x"}`))
	r.AddCookie(&http.Cookie{Name: cookieWebSession, Value: tok})
	r.Header.Set(dpop.HeaderName, proofFor(t, key, r, tok, e.clock.Now()))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var resp sessionCreateResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	sess, err := e.mgr.GetByID(context.Background(), resp.SessionID)
	require.NoError(t, err)
	thumb, err := dpop.Thumbprint(&key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, thumb, sess.KeyThumbprint)
}

// TestBoundSession_UnkeyedSessionSpendsTheProofOfTheSessionItCreates: a session with no
// key ignores a proof on its own requests, so the manager does not spend it. When that
// request creates a session, the handler must: the same proof cannot bind a second
// session.
func TestBoundSession_UnkeyedSessionSpendsTheProofOfTheSessionItCreates(t *testing.T) {
	e := newBindingEnv(t)
	key := newBindingKey(t, elliptic.P256())
	tok := e.webKeyedSession(t, "alice", "tenant-a", nil)
	h := e.srv.authenticationMiddleware(http.HandlerFunc(e.srv.handleSessionCreate))

	create := func(cookie, proof string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://"+bindingHost+"/api/v1/sessions", strings.NewReader(`{"connection_name":"x"}`))
		r.AddCookie(&http.Cookie{Name: cookieWebSession, Value: cookie})
		r.Header.Set(dpop.HeaderName, proof)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	shape := httptest.NewRequest(http.MethodPost, "http://"+bindingHost+"/api/v1/sessions", nil)
	proof := proofFor(t, key, shape, tok, e.clock.Now())

	first := create(tok, proof)
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
	var resp sessionCreateResponse
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &resp))
	sess, err := e.mgr.GetByID(context.Background(), resp.SessionID)
	require.NoError(t, err)
	thumb, err := dpop.Thumbprint(&key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, thumb, sess.KeyThumbprint)

	// The first request rotated the cookie; the one it was sent with is still accepted
	// inside the grace window, so only the spent proof can refuse the replay.
	replay := create(tok, proof)
	require.Equal(t, http.StatusUnauthorized, replay.Code, replay.Body.String())
	assert.Contains(t, replay.Body.String(), codeInvalidProof)
}

// TestBoundSession_DPoPSchemeIsCaseInsensitive: the scheme name matches in any letter
// case (RFC 7235); Bearer is untouched.
func TestBoundSession_DPoPSchemeIsCaseInsensitive(t *testing.T) {
	e := newBindingEnv(t)
	owner := e.newDevice(t, elliptic.P256())

	r := bindingRequest(http.MethodGet, "/a")
	assert.Equal(t, http.StatusOK, e.serve(authorized(r, "dpop", owner.token, proofFor(t, owner.key, r, owner.token, e.clock.Now()))).Code)

	unknown := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), "dpop", randomSessionToken(t), ""))
	reference := e.serve(authorized(bindingRequest(http.MethodGet, "/a"), "DPoP", randomSessionToken(t), ""))
	requireGenericRefusal(t, unknown, reference, "a lower-case dpop unknown token is the generic refusal")

	c := requestWithTLSCert(http.MethodGet, "/api/v1/stewards/test", makeSelfSignedAdminCert(t))
	c.Header.Set("Authorization", "dPoP x")
	conflict := e.serve(c)
	assert.Equal(t, http.StatusBadRequest, conflict.Code)
	assert.Contains(t, conflict.Body.String(), "CONFLICTING_CREDENTIALS")

	cr := bindingRequest(http.MethodGet, "/a")
	cr.AddCookie(&http.Cookie{Name: cookieWebSession, Value: e.webKeyedSession(t, "dave", "tenant-a", nil)})
	assert.Equal(t, http.StatusUnauthorized, e.serve(authorized(cr, "DPOP", randomSessionToken(t), "")).Code, "the cookie is ignored")
}
