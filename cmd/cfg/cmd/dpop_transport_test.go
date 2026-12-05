// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

const refusalBody = `{"error":{"code":"INVALID_SESSION_TOKEN","message":"x"}}`

// proofSeen is what a test server recorded about one request.
type proofSeen struct {
	method, path, authorization, thumbprint, body string
	proofErr                                      error
}

// proofServer is a TLS test server that checks the proof of every request with the
// real verifier and records the outcome. A request whose proof fails gets a 401.
type proofServer struct {
	*httptest.Server
	verifier *proofVerifier
	mu       sync.Mutex
	seen     []proofSeen
	// writeDates makes the server answer with its own (possibly skewed) clock.
	writeDates bool
	// alwaysRefuse answers 401 without looking at the proof.
	alwaysRefuse bool
	// onRequest runs before the answer is written; it may set headers.
	onRequest func(w http.ResponseWriter, r *http.Request)
	// override answers instead of the verifier when set.
	override func(w http.ResponseWriter, r *http.Request)
}

func newProofServer(t *testing.T) *proofServer {
	t.Helper()
	ps := &proofServer{verifier: newProofVerifier(), writeDates: true}
	ps.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if ps.override != nil {
			ps.override(w, r)
			return
		}
		if ps.writeDates {
			ps.verifier.writeDate(w)
		}
		if ps.onRequest != nil {
			ps.onRequest(w, r)
		}
		var thumbprint string
		var err error
		if !ps.alwaysRefuse {
			thumbprint, _, err = ps.verifier.check(r)
		}
		ps.mu.Lock()
		ps.seen = append(ps.seen, proofSeen{
			method: r.Method, path: r.URL.EscapedPath(), authorization: r.Header.Get("Authorization"),
			thumbprint: thumbprint, body: string(body), proofErr: err,
		})
		ps.mu.Unlock()
		if err != nil || ps.alwaysRefuse {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(refusalBody))
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(ps.Close)
	return ps
}

func (ps *proofServer) requests() []proofSeen {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return append([]proofSeen(nil), ps.seen...)
}

func (ps *proofServer) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ps.Certificate().Raw})
}

func (ps *proofServer) client(t *testing.T, cfg APIClientConfig) *APIClient {
	t.Helper()
	cfg.BaseURL = ps.URL
	cfg.CACertPEM = ps.caPEM()
	c, err := NewAPIClient(&cfg)
	require.NoError(t, err)
	return c
}

func do(t *testing.T, c *APIClient, method, path, body string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	resp, err := c.doRequest(context.Background(), method, path, r)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(t, resp.Body.Close())
	return resp
}

func TestDPoPTransport_SessionTokenClientProvesEveryRequest(t *testing.T) {
	ps := newProofServer(t)
	key := newTestDeviceKey(t)
	c := ps.client(t, APIClientConfig{SessionToken: "session-token-value", DeviceKey: key})

	do(t, c, http.MethodGet, "/api/v1/things?filter=a&b=c", "")
	do(t, c, http.MethodPost, "/api/v1/things", `{"a":1}`)
	do(t, c, http.MethodDelete, "/api/v1/things/7", "")
	do(t, c, http.MethodGet, "/api/v1/things/a%2Fb?x=1", "")

	seen := ps.requests()
	require.Len(t, seen, 4)
	for _, s := range seen {
		require.NoError(t, s.proofErr, "%s %s", s.method, s.path)
		assert.Equal(t, "DPoP session-token-value", s.authorization)
		assert.True(t, s.thumbprint == key.thumbprint, "proof made with another key")
	}
	assert.Equal(t, "/api/v1/things/a%2Fb", seen[3].path)
	assert.Equal(t, `{"a":1}`, seen[1].body)
}

func TestDPoPTransport_OtherCredentialsOfAKeyedClient(t *testing.T) {
	certPEM, keyPEM := generateTestClientCert(t)
	cases := map[string]struct {
		cfg            APIClientConfig
		wantAuth       string
		wantCredential bool
	}{
		"bearer":   {APIClientConfig{BearerToken: "verifier-value"}, "Bearer verifier-value", true},
		"key only": {APIClientConfig{}, "", false},
		"mtls":     {APIClientConfig{ClientCertPEM: certPEM, ClientKeyPEM: keyPEM}, "", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ps := newProofServer(t)
			key := newTestDeviceKey(t)
			tc.cfg.DeviceKey = key
			c := ps.client(t, tc.cfg)
			do(t, c, http.MethodPost, "/api/v1/x", `{}`)
			seen := ps.requests()
			require.Len(t, seen, 1)
			require.NoError(t, seen[0].proofErr)
			assert.Equal(t, tc.wantAuth, seen[0].authorization)
			assert.True(t, seen[0].thumbprint == key.thumbprint)
		})
	}
}

func TestDPoPTransport_ClientWithoutKeyIsUnchanged(t *testing.T) {
	var header http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Clone()
	}))
	t.Cleanup(srv.Close)
	c, err := NewAPIClient(&APIClientConfig{
		BaseURL: srv.URL, BearerToken: "tok",
		CACertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
	})
	require.NoError(t, err)
	_, isPlain := c.httpClient.Transport.(*http.Transport)
	assert.True(t, isPlain, "a client without a device key keeps the plain transport")
	do(t, c, http.MethodGet, "/x", "")

	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, name)
	}
	sort.Strings(names)
	assert.Equal(t, []string{"Accept", "Accept-Encoding", "Authorization", "Content-Type", "User-Agent"}, names)
	assert.Empty(t, header.Get(dpop.HeaderName))
}

// webProofClient is a web-session client with a seeded cookie.
func webProofClient(t *testing.T, ps *proofServer, cookie string) *APIClient {
	t.Helper()
	return ps.client(t, APIClientConfig{
		WebSession: true, DeviceKey: newTestDeviceKey(t),
		WebSessionCookie: cookie, WebCSRFToken: "csrf",
	})
}

// rotateCookie makes the server answer every request with a new session cookie and
// returns the list of values it has issued.
func rotateCookie(ps *proofServer, first string) (issued func(string) bool) {
	var mu sync.Mutex
	values := map[string]bool{first: true}
	var n int
	ps.onRequest = func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		next := fmt.Sprintf("cookie-%d", n)
		if c, err := r.Cookie(webSessionCookieName); err != nil || !values[c.Value] {
			// An unknown cookie: the proof check below still runs; the test fails on it.
			next = "unknown-cookie"
		}
		values[next] = true
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: webSessionCookieName, Value: next, Path: "/", Secure: true, HttpOnly: true})
	}
	return func(v string) bool { mu.Lock(); defer mu.Unlock(); return values[v] }
}

func TestDPoPTransport_WebSessionProofCoversTheCookieSent(t *testing.T) {
	ps := newProofServer(t)
	rotateCookie(ps, "cookie-seed")
	c := webProofClient(t, ps, "cookie-seed")

	for i := 0; i < 3; i++ {
		do(t, c, http.MethodPost, "/api/v1/x", `{}`)
	}
	seen := ps.requests()
	require.Len(t, seen, 3)
	for _, s := range seen {
		require.NoError(t, s.proofErr)
	}
	assert.Equal(t, "cookie-3", c.cookieValue(webSessionCookieName))
}

func TestDPoPTransport_ConcurrentRotatingCookie(t *testing.T) {
	ps := newProofServer(t)
	rotateCookie(ps, "cookie-seed")
	c := webProofClient(t, ps, "cookie-seed")

	var wg sync.WaitGroup
	var failures atomic.Int32
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				resp, err := c.doRequest(context.Background(), http.MethodGet, "/api/v1/x", nil)
				if err != nil {
					failures.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					failures.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	assert.Zero(t, failures.Load())
	seen := ps.requests()
	assert.Len(t, seen, 320)
	for _, s := range seen {
		require.NoError(t, s.proofErr)
	}
}

func TestDPoPTransport_ProofsAreNeverReused(t *testing.T) {
	ps := newProofServer(t)
	c := ps.client(t, APIClientConfig{SessionToken: "tok", DeviceKey: newTestDeviceKey(t)})
	for i := 0; i < 50; i++ {
		resp := do(t, c, http.MethodGet, "/api/v1/x", "")
		require.Equal(t, http.StatusOK, resp.StatusCode, "request %d", i)
	}
	assert.Len(t, ps.requests(), 50)
}

func TestDPoPTransport_SetDeviceKeySwapsTheSigningKey(t *testing.T) {
	ps := newProofServer(t)
	first, second := newTestDeviceKey(t), newTestDeviceKey(t)
	c := ps.client(t, APIClientConfig{SessionToken: "tok", DeviceKey: first})
	do(t, c, http.MethodGet, "/x", "")
	c.setDeviceKey(second)
	assert.True(t, c.currentDeviceKey() == second)
	do(t, c, http.MethodGet, "/x", "")

	seen := ps.requests()
	require.Len(t, seen, 2)
	assert.True(t, seen[0].thumbprint == first.thumbprint)
	assert.True(t, seen[1].thumbprint == second.thumbprint)
}

func TestDPoPTransport_ClockCorrection(t *testing.T) {
	type offsetCalls struct {
		mu    sync.Mutex
		calls []time.Duration
	}
	newClient := func(t *testing.T, ps *proofServer, initial time.Duration) (*APIClient, *offsetCalls) {
		calls := &offsetCalls{}
		c := ps.client(t, APIClientConfig{
			SessionToken: "tok", DeviceKey: newTestDeviceKey(t), ClockOffset: initial,
			OnClockOffset: func(o time.Duration) { calls.mu.Lock(); calls.calls = append(calls.calls, o); calls.mu.Unlock() },
		})
		return c, calls
	}
	near := func(t *testing.T, want, got, tolerance time.Duration) {
		t.Helper()
		diff := want - got
		if diff < 0 {
			diff = -diff
		}
		assert.True(t, diff <= tolerance, "offset %v is not within %v of %v", got, tolerance, want)
	}

	for name, skew := range map[string]time.Duration{"ahead": 10 * time.Minute, "behind": -10 * time.Minute} {
		t.Run("skew "+name, func(t *testing.T) {
			ps := newProofServer(t)
			ps.verifier.setSkew(skew)
			c, calls := newClient(t, ps, 0)
			resp := do(t, c, http.MethodGet, "/x", "")
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			seen := ps.requests()
			require.Len(t, seen, 2)
			assert.Error(t, seen[0].proofErr)
			assert.NoError(t, seen[1].proofErr)
			require.Len(t, calls.calls, 1)
			near(t, skew, calls.calls[0], 3*time.Second)
			assert.Equal(t, calls.calls[0], c.clockOffset())
		})
	}

	t.Run("known offset needs no retry", func(t *testing.T) {
		ps := newProofServer(t)
		ps.verifier.setSkew(10 * time.Minute)
		c, calls := newClient(t, ps, 10*time.Minute)
		resp := do(t, c, http.MethodGet, "/x", "")
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Len(t, ps.requests(), 1)
		assert.Empty(t, calls.calls)
	})

	t.Run("401 with matching clocks is returned", func(t *testing.T) {
		ps := newProofServer(t)
		ps.alwaysRefuse = true
		c, _ := newClient(t, ps, 0)
		resp := do(t, c, http.MethodGet, "/x", "")
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Len(t, ps.requests(), 1)
	})

	t.Run("body is sent again", func(t *testing.T) {
		ps := newProofServer(t)
		ps.verifier.setSkew(10 * time.Minute)
		c, _ := newClient(t, ps, 0)
		resp := do(t, c, http.MethodPost, "/x", `{"k":"v"}`)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		seen := ps.requests()
		require.Len(t, seen, 2)
		assert.Equal(t, `{"k":"v"}`, seen[0].body)
		assert.Equal(t, seen[0].body, seen[1].body)
	})

	t.Run("a refusal that stays is returned after one retry", func(t *testing.T) {
		ps := newProofServer(t)
		ps.verifier.setSkew(10 * time.Minute)
		ps.alwaysRefuse = true
		c, _ := newClient(t, ps, 0)
		resp := do(t, c, http.MethodGet, "/x", "")
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Len(t, ps.requests(), 2)
	})

	t.Run("skew inside the window is learned without a retry", func(t *testing.T) {
		ps := newProofServer(t)
		ps.verifier.setSkew(3 * time.Second)
		c, calls := newClient(t, ps, 0)
		resp := do(t, c, http.MethodGet, "/x", "")
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Len(t, ps.requests(), 1)
		require.Len(t, calls.calls, 1)
		near(t, 3*time.Second, calls.calls[0], time.Second)
	})
}

// A request body that cannot be read again is not retried.
func TestDPoPTransport_NoRetryWithoutReplayableBody(t *testing.T) {
	ps := newProofServer(t)
	ps.verifier.setSkew(10 * time.Minute)
	c := ps.client(t, APIClientConfig{SessionToken: "tok", DeviceKey: newTestDeviceKey(t)})
	req, err := http.NewRequest(http.MethodPost, ps.URL+"/x", io.NopCloser(strings.NewReader("data")))
	require.NoError(t, err)
	resp, err := c.httpClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Len(t, ps.requests(), 1)
}

// The transport signs a copy: the caller's request is left as it was.
func TestDPoPTransport_DoesNotChangeTheCallersRequest(t *testing.T) {
	ps := newProofServer(t)
	c := ps.client(t, APIClientConfig{SessionToken: "tok", DeviceKey: newTestDeviceKey(t)})
	tr := c.httpClient.Transport
	req, err := http.NewRequest(http.MethodGet, ps.URL+"/x", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "DPoP tok")
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Empty(t, req.Header.Get(dpop.HeaderName))
}

func TestNewAPIClient_DeviceKeyRules(t *testing.T) {
	key := newTestDeviceKey(t)
	certPEM, keyPEM := generateTestClientCert(t)
	base := "https://c.example.test"
	refused := map[string]*APIClientConfig{
		"session token without key":     {BaseURL: base, SessionToken: "t"},
		"web session without key":       {BaseURL: base, WebSession: true},
		"session token and bearer":      {BaseURL: base, SessionToken: "t", BearerToken: "b", DeviceKey: key},
		"session token and web session": {BaseURL: base, SessionToken: "t", WebSession: true, DeviceKey: key},
		"session token and certificate": {BaseURL: base, SessionToken: "t", ClientCertPEM: certPEM, ClientKeyPEM: keyPEM, DeviceKey: key},
	}
	for name, cfg := range refused {
		t.Run("refuses "+name, func(t *testing.T) {
			c, err := NewAPIClient(cfg)
			assert.Error(t, err)
			assert.Nil(t, c)
		})
	}
	allowed := map[string]*APIClientConfig{
		"session token with key":    {BaseURL: base, SessionToken: "t", DeviceKey: key},
		"web session with key":      {BaseURL: base, WebSession: true, DeviceKey: key},
		"key with certificate":      {BaseURL: base, ClientCertPEM: certPEM, ClientKeyPEM: keyPEM, DeviceKey: key},
		"key with bearer":           {BaseURL: base, BearerToken: "b", DeviceKey: key},
		"key alone":                 {BaseURL: base, DeviceKey: key},
		"certificate without a key": {BaseURL: base, ClientCertPEM: certPEM, ClientKeyPEM: keyPEM},
	}
	for name, cfg := range allowed {
		t.Run("allows "+name, func(t *testing.T) {
			c, err := NewAPIClient(cfg)
			require.NoError(t, err)
			assert.Equal(t, cfg.SessionToken != "", c.holdsBearerSession())
		})
	}
}

func TestSetCredentialHeaders_SchemeOfASessionToken(t *testing.T) {
	key := newTestDeviceKey(t)
	session, err := NewAPIClient(&APIClientConfig{BaseURL: "https://c.example.test", SessionToken: "tok", DeviceKey: key})
	require.NoError(t, err)
	bearer, err := NewAPIClient(&APIClientConfig{BaseURL: "https://c.example.test", BearerToken: "tok"})
	require.NoError(t, err)
	req, _ := http.NewRequest(http.MethodGet, "https://c.example.test/x", nil)
	session.setCredentialHeaders(req, "")
	assert.Equal(t, "DPoP tok", req.Header.Get("Authorization"))
	req, _ = http.NewRequest(http.MethodGet, "https://c.example.test/x", nil)
	bearer.setCredentialHeaders(req, "")
	assert.Equal(t, "Bearer tok", req.Header.Get("Authorization"))
}

func TestProofRefusal_FromSignInCalls(t *testing.T) {
	respond := func(t *testing.T, status int, code, challenge string) *APIClient {
		ps := newProofServer(t)
		ps.override = func(w http.ResponseWriter, _ *http.Request) {
			if challenge != "" {
				w.Header().Set("WWW-Authenticate", challenge)
			}
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"message":"x"}}`, code)
		}
		return ps.client(t, APIClientConfig{DeviceKey: newTestDeviceKey(t)})
	}
	calls := map[string]func(c *APIClient) error{
		"IssueSession":    func(c *APIClient) error { _, err := c.IssueSession(context.Background(), "n"); return err },
		"LodgeCliLogin":   func(c *APIClient) error { _, err := c.LodgeCliLogin(context.Background(), "h"); return err },
		"CollectCliLogin": func(c *APIClient) error { _, err := c.CollectCliLogin(context.Background(), "id"); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			c := respond(t, http.StatusUnauthorized, "INVALID_DPOP_PROOF", `DPoP algs="ES256"`)
			var refused *proofRefusedError
			err := call(c)
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, []string{"ES256"}, refused.algorithms)
			assert.Contains(t, err.Error(), "INVALID_DPOP_PROOF")

			c = respond(t, http.StatusUnauthorized, "INVALID_DPOP_PROOF", `DPoP algs="ES384 ES256"`)
			require.ErrorAs(t, call(c), &refused)
			assert.Equal(t, []string{"ES384", "ES256"}, refused.algorithms)

			c = respond(t, http.StatusUnauthorized, "INVALID_DPOP_PROOF", "")
			require.ErrorAs(t, call(c), &refused)
			assert.Empty(t, refused.algorithms)

			c = respond(t, http.StatusUnauthorized, "INVALID_SESSION_TOKEN", `DPoP algs="ES256"`)
			err = call(c)
			require.Error(t, err)
			assert.False(t, asRefused(err))

			c = respond(t, http.StatusForbidden, "INVALID_DPOP_PROOF", `DPoP algs="ES256"`)
			assert.False(t, asRefused(call(c)))
		})
	}
}

func asRefused(err error) bool {
	var refused *proofRefusedError
	return errors.As(err, &refused)
}

// TLS 1.2 minimum is part of the client's contract and must survive the wrapper.
func TestDPoPTransport_KeepsTheBaseTransportTLSConfig(t *testing.T) {
	ps := newProofServer(t)
	c := ps.client(t, APIClientConfig{SessionToken: "tok", DeviceKey: newTestDeviceKey(t)})
	wrapper, ok := c.httpClient.Transport.(*dpopTransport)
	require.True(t, ok)
	base, ok := wrapper.base.(*http.Transport)
	require.True(t, ok)
	assert.GreaterOrEqual(t, int(base.TLSClientConfig.MinVersion), tls.VersionTLS12)
}

// A controller that has retired ES384 refuses an ES384 proof at sign-in and names the
// algorithms it accepts; a new key of one of them signs in.
func TestProofRefusal_RetiredAlgorithmEndsWithAWeakerKey(t *testing.T) {
	ps := newProofServer(t)
	ps.verifier.setAlgorithms(dpop.AlgES256)
	ps.override = func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := ps.verifier.check(r); err != nil {
			w.Header().Set("WWW-Authenticate", dpop.AuthScheme+` algs="`+ps.verifier.acceptedAlgorithms()+`"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"INVALID_DPOP_PROOF","message":"x"}}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{}`))
	}
	var calls int
	key, err := withNewDeviceKey(func(k *deviceKey) error {
		calls++
		_, err := ps.client(t, APIClientConfig{DeviceKey: k}).IssueSession(context.Background(), "n")
		return err
	})
	require.NoError(t, err)
	assert.Equal(t, dpop.AlgES256, key.algorithm)
	assert.Equal(t, 2, calls)
}

// Under a clock skew only a refusal of the session or the proof is retried; the clock
// is learned from every answer.
func TestDPoPTransport_RetryOnlyForSessionOrProofRefusals(t *testing.T) {
	const stepUpBody = `{"error":{"code":"STEP_UP_REQUIRED","message":"step-up needed"}}`
	cases := map[string]struct {
		code, challenge, body string
		wantRequests          int
	}{
		"session token refused": {code: "INVALID_SESSION_TOKEN", wantRequests: 2},
		"proof refused":         {code: "INVALID_DPOP_PROOF", wantRequests: 2},
		"web logout refused":    {code: "SESSION_INVALID", wantRequests: 2},
		"step-up challenge": {code: "STEP_UP_REQUIRED", body: stepUpBody, wantRequests: 1,
			challenge: `CFGMS-StepUp realm="cfgms", required="strong"`},
		"handler refusal": {code: "MISSING_API_KEY", wantRequests: 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ps := newProofServer(t)
			ps.verifier.setSkew(10 * time.Minute)
			var n atomic.Int32
			ps.override = func(w http.ResponseWriter, r *http.Request) {
				ps.verifier.writeDate(w)
				ps.mu.Lock()
				ps.seen = append(ps.seen, proofSeen{method: r.Method})
				ps.mu.Unlock()
				_, _, err := ps.verifier.check(r)
				if n.Add(1) == 1 || err != nil {
					if tc.challenge != "" {
						w.Header().Set("WWW-Authenticate", tc.challenge)
					}
					w.WriteHeader(http.StatusUnauthorized)
					body := tc.body
					if body == "" {
						body = fmt.Sprintf(`{"error":{"code":%q,"message":"x"}}`, tc.code)
					}
					_, _ = w.Write([]byte(body))
					return
				}
				_, _ = w.Write([]byte(`{"second":"answer, read in full"}`))
			}
			var offsets atomic.Int32
			c := ps.client(t, APIClientConfig{
				SessionToken: "tok", DeviceKey: newTestDeviceKey(t),
				OnClockOffset: func(time.Duration) { offsets.Add(1) },
			})
			resp, err := c.doRequest(context.Background(), http.MethodGet, "/x", nil)
			require.NoError(t, err)
			got, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			_ = resp.Body.Close()

			assert.Len(t, ps.requests(), tc.wantRequests)
			assert.Equal(t, int32(1), offsets.Load())
			if tc.wantRequests == 2 {
				assert.Equal(t, http.StatusOK, resp.StatusCode)
				assert.Equal(t, `{"second":"answer, read in full"}`, string(got))
				return
			}
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			wantBody := tc.body
			if wantBody == "" {
				wantBody = fmt.Sprintf(`{"error":{"code":%q,"message":"x"}}`, tc.code)
			}
			assert.Equal(t, wantBody, string(got))
		})
	}
}
