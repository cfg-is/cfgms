// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package controller

// A web session is two strings: the session cookie value and the CSRF token. The cfg
// CLI keeps them in the OS keychain and rebuilds the session in a later process. This
// proves against a real running controller that a client holding only those two strings
// is the same session: reads work, CSRF-guarded writes work, the cookie rotates while
// the CSRF token does not, the prior cookie value stays valid inside the grace window,
// and logout ends the session for every holder.

import (
	"bytes"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wsrRebuild returns a client with a fresh jar seeded with the cookie value and the CSRF
// token. The device key is not in the jar: the caller passes it to wsrDo.
func wsrRebuild(t *testing.T, e *swaEnv, sessionValue, csrf string) (*http.Client, *url.URL) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	u, err := url.Parse(e.base)
	require.NoError(t, err)
	jar.SetCookies(u, []*http.Cookie{
		{Name: swaCookieSession, Value: sessionValue, Path: "/", Secure: true},
		{Name: swaCookieCSRF, Value: csrf, Path: "/", Secure: true},
	})
	return e.plainClient(jar), u
}

// wsrDo sends one request and returns the response with its Set-Cookie values.
func wsrDo(t *testing.T, c *http.Client, key *deviceKey, method, target string, body []byte, csrf string) (swaResp, []*http.Cookie) {
	t.Helper()
	hdr := map[string]string{}
	if csrf != "" {
		hdr["X-CSRF-Token"] = csrf
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, target, reader)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	key.prove(t, c, req)
	resp, err := c.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return swaResp{Status: resp.StatusCode, Header: resp.Header, Body: b}, resp.Cookies()
}

func wsrSessionCookie(cookies []*http.Cookie) string {
	for _, c := range cookies {
		if c.Name == swaCookieSession {
			return c.Value
		}
	}
	return ""
}

func wsrJarSession(c *http.Client, u *url.URL) string {
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == swaCookieSession {
			return ck.Value
		}
	}
	return ""
}

func TestWebSession_RebuiltByAnotherClient(t *testing.T) {
	e := newSWAEnv(t)
	e.api.SetSoftwareAuthenticatorTenants([]string{swaTenant})
	agent := e.newAgent("wsr", swaTenant)
	e.mustSetFlag(agent.username, true)
	enrolled := agent.enroll()
	require.Equal(t, http.StatusCreated, enrolled.Status, "software enrollment: %s", enrolled)
	original, finish := agent.login()
	require.NotNil(t, original, "passkey login with the software authenticator: %s", finish)

	// The finish response carries the session's absolute expiry: cfg stores it.
	var principal struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	finish.data(t, &principal)
	require.False(t, principal.ExpiresAt.IsZero(), "login finish carries expires_at: %s", finish)
	assert.True(t, principal.ExpiresAt.After(time.Now()), "expires_at is in the future")

	// Only these two strings and the device key leave the first session.
	v0 := original.cookie(swaCookieSession)
	csrf := original.cookie(swaCookieCSRF)
	key := original.key // the device key the session is bound to; cfg keeps it with the two strings
	require.NotNil(t, key)
	require.NotEmpty(t, v0)
	require.NotEmpty(t, csrf)

	// A route that needs no passkey tap and is guarded by CSRF for cookie sessions: the
	// operator-payload sign begin the agent holds operator-payload:sign for. The CSRF
	// check runs before the handler, so a wrong token is the only reason for a 403.
	signPath := e.base + "/api/v1/operator-payload/sign/begin"
	signBody := swaJSON(t, map[string]interface{}{
		"selector": "all", "content": []byte("echo hello"), "shell": "bash",
	})

	rebuilt, u := wsrRebuild(t, e, v0, csrf)

	var v1 string
	t.Run("authenticated GET rotates the session cookie", func(t *testing.T) {
		resp, cookies := wsrDo(t, rebuilt, key, http.MethodGet, e.base+"/api/v1/workflows", nil, "")
		require.Equal(t, http.StatusOK, resp.Status, "%s", resp)
		v1 = wsrSessionCookie(cookies)
		require.NotEmpty(t, v1, "the renewing response sets a new session cookie")
		assert.NotEqual(t, v0, v1)
		assert.Equal(t, v1, wsrJarSession(rebuilt, u))
	})
	require.NotEmpty(t, v1)

	t.Run("prior cookie is accepted in the grace window without a new cookie", func(t *testing.T) {
		prior, _ := wsrRebuild(t, e, v0, csrf)
		resp, cookies := wsrDo(t, prior, key, http.MethodGet, e.base+"/api/v1/workflows", nil, "")
		assert.Equal(t, http.StatusOK, resp.Status, "%s", resp)
		assert.Empty(t, wsrSessionCookie(cookies), "the grace path issues no cookie")
	})

	var v2 string
	t.Run("the rotated cookie works from a third client", func(t *testing.T) {
		third, _ := wsrRebuild(t, e, v1, csrf)
		resp, cookies := wsrDo(t, third, key, http.MethodGet, e.base+"/api/v1/workflows", nil, "")
		require.Equal(t, http.StatusOK, resp.Status, "%s", resp)
		v2 = wsrSessionCookie(cookies)
		require.NotEmpty(t, v2)
		// The third client rotated v1, so v1 is now the prior value: continue with the
		// newest value so the next requests on the rebuilt client rotate it again.
		rebuilt.Jar.SetCookies(u, []*http.Cookie{
			{Name: swaCookieSession, Value: v2, Path: "/", Secure: true},
		})
	})

	t.Run("cookie and CSRF token without the device key are refused", func(t *testing.T) {
		// The code an unknown cookie gets on this route is the reference: a refused
		// proof must be indistinguishable from it.
		unknown, _ := wsrRebuild(t, e, "not-a-session-cookie", csrf)
		ref, _ := wsrDo(t, unknown, nil, http.MethodGet, e.base+"/api/v1/workflows", nil, "")
		require.Equal(t, http.StatusUnauthorized, ref.Status, "%s", ref)
		require.NotEmpty(t, ref.errCode())
		unknown, _ = wsrRebuild(t, e, "not-a-session-cookie", csrf)
		refLogout, _ := wsrDo(t, unknown, nil, http.MethodPost, e.base+"/api/v1/web/logout", nil, csrf)
		require.Equal(t, http.StatusUnauthorized, refLogout.Status, "%s", refLogout)
		require.NotEmpty(t, refLogout.errCode())

		current := wsrJarSession(rebuilt, u)
		require.NotEmpty(t, current)
		other := newDeviceKey(t)
		for name, k := range map[string]*deviceKey{"no key": nil, "another key": other} {
			c, _ := wsrRebuild(t, e, current, csrf)
			resp, cookies := wsrDo(t, c, k, http.MethodGet, e.base+"/api/v1/workflows", nil, "")
			assert.Equal(t, http.StatusUnauthorized, resp.Status, "%s: %s", name, resp)
			assert.Equal(t, ref.errCode(), resp.errCode(), "%s", name)
			assert.Empty(t, wsrSessionCookie(cookies), "%s: no cookie is issued", name)

			c, _ = wsrRebuild(t, e, current, csrf)
			resp, _ = wsrDo(t, c, k, http.MethodPost, signPath, signBody, csrf)
			assert.Equal(t, http.StatusUnauthorized, resp.Status, "%s write: %s", name, resp)

			c, _ = wsrRebuild(t, e, current, csrf)
			resp, _ = wsrDo(t, c, k, http.MethodPost, e.base+"/api/v1/web/logout", nil, csrf)
			assert.Equal(t, http.StatusUnauthorized, resp.Status, "%s logout: %s", name, resp)
			assert.Equal(t, refLogout.errCode(), resp.errCode(), "%s logout", name)
		}

		// The refusals did not end the session: the holder of the key still uses it.
		resp, _ := wsrDo(t, rebuilt, key, http.MethodGet, e.base+"/api/v1/workflows", nil, "")
		assert.Equal(t, http.StatusOK, resp.Status, "the session is still usable with its key: %s", resp)
	})

	t.Run("CSRF-guarded POST needs the token", func(t *testing.T) {
		resp, _ := wsrDo(t, rebuilt, key, http.MethodPost, signPath, signBody, csrf)
		assert.Equal(t, http.StatusOK, resp.Status, "%s", resp)

		resp, _ = wsrDo(t, rebuilt, key, http.MethodPost, signPath, signBody, "")
		assert.Equal(t, http.StatusForbidden, resp.Status, "%s", resp)
		assert.Equal(t, "CSRF_MISMATCH", resp.errCode())

		resp, _ = wsrDo(t, rebuilt, key, http.MethodPost, signPath, signBody, csrf+"x")
		assert.Equal(t, http.StatusForbidden, resp.Status, "%s", resp)
		assert.Equal(t, "CSRF_MISMATCH", resp.errCode())
	})

	t.Run("CSRF token is unchanged by cookie rotation", func(t *testing.T) {
		before := wsrJarSession(rebuilt, u)
		resp, _ := wsrDo(t, rebuilt, key, http.MethodGet, e.base+"/api/v1/workflows", nil, "")
		require.Equal(t, http.StatusOK, resp.Status, "%s", resp)
		require.NotEqual(t, before, wsrJarSession(rebuilt, u), "the cookie rotated")
		resp, _ = wsrDo(t, rebuilt, key, http.MethodPost, signPath, signBody, csrf)
		assert.Equal(t, http.StatusOK, resp.Status, "%s", resp)
	})

	t.Run("logout ends the session", func(t *testing.T) {
		last := wsrJarSession(rebuilt, u)
		require.NotEmpty(t, last)
		resp, _ := wsrDo(t, rebuilt, key, http.MethodPost, e.base+"/api/v1/web/logout", nil, csrf)
		require.Less(t, resp.Status, 300, "%s", resp)

		again, _ := wsrRebuild(t, e, last, csrf)
		resp, _ = wsrDo(t, again, key, http.MethodGet, e.base+"/api/v1/workflows", nil, "")
		assert.Equal(t, http.StatusUnauthorized, resp.Status, "%s", resp)

		// Logging out a session that has already ended answers 401, not 200, and the
		// error code says why.
		again, _ = wsrRebuild(t, e, last, csrf)
		resp, _ = wsrDo(t, again, key, http.MethodPost, e.base+"/api/v1/web/logout", nil, csrf)
		assert.Equal(t, http.StatusUnauthorized, resp.Status, "%s", resp)
		assert.Equal(t, "SESSION_REVOKED", resp.errCode(), "%s", resp)
	})
}
