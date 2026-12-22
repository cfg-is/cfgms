// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckRequestPath(t *testing.T) {
	tests := []struct {
		path    string
		refused bool
	}{
		{"/api/v1/x/.", true},
		{"/api/v1/x/..", true},
		{"/api/v1/x/%2e%2e", true},
		{"/api/v1/x/..%2Fy", true},
		{"/api/v1/x/a%5C..%5Cb", true},
		{"/api/v1/x/%zz", true},
		{"/api/v1/x/v1.2.3", false},
		{"/api/v1/x/a.b", false},
		{"/api/v1/x/10.0.0.0%2F8", false},
		{"/api/v1/x/y?v=..", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			err := checkRequestPath(tt.path)
			if !tt.refused {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.True(t, strings.HasSuffix(err.Error(), "nothing was sent"), "error: %v", err)
		})
	}
}

func TestCheckRequestPath_NamesTheDecodedPathEscaped(t *testing.T) {
	err := checkRequestPath("/api/v1/jobs/a%20b%2F..%2Fc/pause")
	require.Error(t, err)
	assert.Equal(t, `request path "/api/v1/jobs/a b/../c/pause" has a ".." component, which the controller would read as a different path; nothing was sent`, err.Error())

	err = checkRequestPath("/api/v1/x/%1b%2F.")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b")
	assert.Contains(t, err.Error(), `request path "/api/v1/x/\x1b/." has a "." component`)
}

// requestRecorder is an httptest server that records "METHOD request-URI" of every request.
type requestRecorder struct {
	*httptest.Server
	mu   sync.Mutex
	seen []string
}

func newRequestRecorder(t *testing.T, body string) *requestRecorder {
	t.Helper()
	rec := &requestRecorder{}
	rec.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.seen = append(rec.seen, r.Method+" "+r.RequestURI)
		rec.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(rec.Close)
	return rec
}

func (rec *requestRecorder) requests() []string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]string(nil), rec.seen...)
}

func assertNothingSent(t *testing.T, err error, srv *requestRecorder) {
	t.Helper()
	if assert.Error(t, err) {
		assert.True(t, strings.HasSuffix(err.Error(), "nothing was sent"), "error: %v", err)
	}
	assert.Empty(t, srv.requests())
}

func TestAPIClientGet_DotSegmentPathNeverSent(t *testing.T) {
	tests := []struct {
		path    string
		refused bool
	}{
		{"/api/v1/x/..", true},
		{"/api/v1/x/%2e%2e", true},
		{"/api/v1/ip-trust/10.0.0.0%2F8", false},
		{"/api/v1/x/v1.2.3", false},
		{"/api/v1/x/y?v=..", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			srv := newRequestRecorder(t, `{}`)
			client, err := NewAPIClient(&APIClientConfig{BaseURL: srv.URL, TLSInsecure: true})
			require.NoError(t, err)

			resp, err := client.Get(context.Background(), tt.path)
			if tt.refused {
				assertNothingSent(t, err, srv)
				return
			}
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			assert.Equal(t, []string{"GET " + tt.path}, srv.requests())
		})
	}
}

// runRootCommand runs args through rootCmd with stdout captured and returns its error.
func runRootCommand(t *testing.T, args ...string) error {
	t.Helper()
	t.Cleanup(func() { rootCmd.SetArgs(nil) })
	var err error
	captureStdout(t, func() {
		rootCmd.SetArgs(args)
		err = rootCmd.Execute()
	})
	return err
}

func TestCommands_DotSegmentArgumentNeverSent(t *testing.T) {
	tests := []struct {
		verb      []string
		bad, good string
		wantGood  string
	}{
		{[]string{"tenant", "get"}, "..", "t1", "GET /api/v1/tenants/t1"},
		{[]string{"token", "revoke"}, "..", "tok1", "POST /api/v1/registration/tokens/tok1/revoke"},
		{[]string{"registration", "approve"}, "..", "pending-1", "POST /api/v1/registration/pending-1/approve"},
		{[]string{"steward", "run-status"}, "../x", "run-1", "GET /api/v1/runs/run-1"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.verb, " "), func(t *testing.T) {
			origTenant, origTenantInsecure, origTenantJSON := tenantAPIURL, tenantTLSInsecure, tenantJSONOutput
			origToken, origTokenInsecure := tokenAPIURL, tokenTLSInsecure
			origReg, origRegInsecure := registrationAPIURL, registrationTLSInsecure
			origSteward, origStewardInsecure := stewardURL, stewardTLSInsecure
			origAuthenticator := authenticatorSelection
			t.Cleanup(func() {
				tenantAPIURL, tenantTLSInsecure, tenantJSONOutput = origTenant, origTenantInsecure, origTenantJSON
				tokenAPIURL, tokenTLSInsecure = origToken, origTokenInsecure
				registrationAPIURL, registrationTLSInsecure = origReg, origRegInsecure
				stewardURL, stewardTLSInsecure = origSteward, origStewardInsecure
				authenticatorSelection = origAuthenticator
			})
			tenantJSONOutput, authenticatorSelection = false, ""
			t.Setenv("CFGMS_API_URL", "")
			t.Setenv("CFGMS_AUTHENTICATOR", "")
			t.Setenv("CFGMS_TLS_INSECURE", "")

			srv := newRequestRecorder(t, `{"data":{"id":"x","run_id":"x","status":"running"},"token":"x"}`)
			isolateBundleLookup(t)
			withTokenTestBundle(t, srv.URL)
			run := func(value string) error {
				args := append(append([]string(nil), tt.verb...), value, "--url", srv.URL)
				return runRootCommand(t, args...)
			}

			assertNothingSent(t, run(tt.bad), srv)

			require.NoError(t, run(tt.good))
			assert.Equal(t, []string{tt.wantGood}, srv.requests())
		})
	}
}

func TestJobPause_EncodedDotSegmentNeverSent(t *testing.T) {
	f := newJobControlFixture(t, http.StatusOK, jobRecord("paused"))
	_, _, err := runJobVerb(t, "pause", "", "a b/../c")
	if assert.Error(t, err) {
		assert.True(t, strings.HasSuffix(err.Error(), "nothing was sent"), "error: %v", err)
	}
	assert.Empty(t, f.requests)
}
