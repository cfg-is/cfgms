// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Tests that controller start-up hands session_key_algorithms to the API server
// (ADR-014 Amendment 1, A1.5).
package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
)

// proofChallenge sends an unauthenticated request with a malformed DPoP header to the
// real router and returns the WWW-Authenticate header of the answer.
func proofChallenge(t *testing.T, srv *Server) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/cli-login/lodge", strings.NewReader(`{"verifier_hash":"`+strings.Repeat("a", 64)+`"}`))
	req.Header.Set("DPoP", "not-a-proof")
	rec := httptest.NewRecorder()
	srv.httpServer.GetRouter().ServeHTTP(rec, req)
	return rec.Header().Get("WWW-Authenticate")
}

func TestNew_SessionKeyAlgorithmsDefaultAndConfigured(t *testing.T) {
	t.Parallel()
	def := servernewCharNewServer(t, servernewCharConfig(t), logging.NewNoopLogger())
	assert.Equal(t, `DPoP algs="ES384 ES256"`, proofChallenge(t, def))

	cfg := servernewCharConfig(t)
	cfg.SessionKeyAlgorithms = []string{session.KeyAlgorithmES384}
	srv := servernewCharNewServer(t, cfg, logging.NewNoopLogger())
	assert.Equal(t, `DPoP algs="ES384"`, proofChallenge(t, srv))
}

func TestNew_UnknownSessionKeyAlgorithmFailsStartup(t *testing.T) {
	t.Parallel()
	cfg := servernewCharConfig(t)
	cfg.SessionKeyAlgorithms = []string{"none"}
	srv, err := New(cfg, logging.NewNoopLogger())
	if srv != nil {
		t.Cleanup(func() { _ = srv.Stop() })
	}
	require.Error(t, err)
	assert.Contains(t, err.Error(), "session key algorithms")
}
