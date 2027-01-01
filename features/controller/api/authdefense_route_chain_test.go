// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #6631: the base-router web routes pass through the auth-defense
// middleware once per request, so one refused request is one failure against
// the source address (IPRateLimit: "Max failed auth attempts per IP within window").
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// No trusted proxy is configured on the test server, so auth-defense keys its
// per-IP budget on the peer address itself.
const (
	routeChainSourceAddr = "198.51.100.23:40000"
	routeChainSourceKey  = "ip:198.51.100.23"
)

func TestWebLogout_RefusedRequestCountsOnce(t *testing.T) {
	srv, _ := setupPasskeySessionServer(t)

	require.Empty(t, srv.authDefense.FailedAudit.Flush(),
		"a fresh server must hold no recorded auth failure")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/logout", nil)
	req.RemoteAddr = routeChainSourceAddr
	req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: "no-such-session"})
	rec := httptest.NewRecorder()
	srv.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusUnauthorized, rec.Code,
		"logout with a cookie that names no session must be refused: %s", rec.Body.String())

	failures := srv.authDefense.FailedAudit.Flush()
	require.Len(t, failures, 1, "one refused request must be recorded for exactly one source")
	assert.Equal(t, routeChainSourceKey, failures[0].Key,
		"the failure must be recorded against the request's source address")
	assert.Equal(t, uint32(1), failures[0].Count,
		"one refused request must count as one failure, not one per middleware pass")
}

func TestBaseRouterWebRoutes_PassAuthDefenseOnce(t *testing.T) {
	t.Parallel()
	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/web/csrf"},
		{http.MethodPost, "/api/v1/web/logout"},
		{http.MethodPost, "/api/v1/web/passkey/login/begin"},
		{http.MethodPost, "/api/v1/web/passkey/login/finish"},
		{http.MethodPost, "/api/v1/web/passkey/enroll/begin"},
		{http.MethodPost, "/api/v1/web/passkey/enroll/finish"},
		{http.MethodPost, "/api/v1/web/passkey/enroll-key/begin"},
		{http.MethodPost, "/api/v1/web/passkey/enroll-key/finish"},
	}

	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			srv, _ := setupPasskeySessionServer(t)
			before := srv.authDefense.Metrics.TotalProcessed.Load()

			req := httptest.NewRequest(rt.method, rt.path, nil)
			req.RemoteAddr = routeChainSourceAddr
			rec := httptest.NewRecorder()
			srv.router.ServeHTTP(rec, req)

			// An unmatched path or method is answered by the router's own
			// 404/405 handlers, which run no middleware at all.
			require.NotEqual(t, http.StatusNotFound, rec.Code, "route must be registered")
			require.NotEqual(t, http.StatusMethodNotAllowed, rec.Code, "route must accept %s", rt.method)

			assert.Equal(t, int64(1), srv.authDefense.Metrics.TotalProcessed.Load()-before,
				"one request must pass the auth-defense check exactly once (handler answered %d)", rec.Code)
		})
	}
}
