// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestServer_New_WiresCasesStoreIntoAPIServer is the REQUIRED COMPOSITION-ROOT
// WIRING TEST from Issue #3605 AC #7: the real startup path in
// features/controller/server/server.go (New) must result in a non-nil
// Server.casesStore when storageManager.GetCaseStore() returns a store.
// Without this test, the same gap that caused /registration/ip-trust to 503
// indefinitely (Issue #3096) can silently occur for /api/v1/cases.
func TestServer_New_WiresCasesStoreIntoAPIServer(t *testing.T) {
	t.Parallel()
	srv, _ := sharedServer(t, transportShape)

	require.NotNil(t, srv.httpServer, "API server must be initialized")

	assert.NotNil(t, srv.httpServer.CasesStore(),
		"cases store must be wired into the API server (else /api/v1/cases 503s at runtime)")
}
