// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestServer_New_WiresScriptLibrary is the composition-root wiring test for the
// script library (Issue #5422): New must give the execution queue and the API
// server the tenant script library, and the API server its privilege store.
func TestServer_New_WiresScriptLibrary(t *testing.T) {
	t.Parallel()
	srv, _ := sharedServer(t, transportShape)

	require.NotNil(t, srv.httpServer, "API server must be initialized")
	require.NotNil(t, srv.executionQueue, "execution queue must be initialized")

	assert.NotNil(t, srv.executionQueue.ScriptRepository(),
		"the execution queue needs the script library (else a library run resolves no content)")
	assert.NotNil(t, srv.httpServer.ScriptRepository(),
		"the script library must be wired into the API server (else /api/v1/scripts 503s)")
	assert.NotNil(t, srv.httpServer.PrivilegeStore(),
		"the privilege store must be wired into the API server (else PUT .../privilege 503s)")
}
