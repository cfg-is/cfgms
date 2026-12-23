// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package server

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// unexportedField returns the unexported field name of the struct v points to.
func unexportedField(t *testing.T, v reflect.Value, name string) reflect.Value {
	t.Helper()
	require.Equal(t, reflect.Pointer, v.Kind(), "%s: not a pointer", name)
	require.False(t, v.IsNil(), "%s: nil pointer", name)
	field := v.Elem().FieldByName(name)
	require.True(t, field.IsValid(), "field %s", name)
	return field
}

// [REQUIRED TEST] Epic #6900: the controller New builds sends a person's WebAuthn run
// signature to a locked steward with that steward's roster manifest, which the run
// step builds through the API server's manifest builder. Without it the run step
// records no WebAuthn run signature and every locked target of a WebAuthn-signed run
// ends locked_run_unsigned.
func TestServer_New_WiresTheLockedRunManifestLookup(t *testing.T) {
	t.Parallel()
	srv := servernewCharNewServer(t, approverWiringConfig(t), logging.NewNoopLogger())
	require.NotNil(t, srv.workflowEngine, "the workflow engine must be wired")

	executor := unexportedField(t, reflect.ValueOf(srv.workflowEngine), "scriptExecutor")
	require.False(t, executor.IsNil(), "the engine has a script step executor")
	manifests := unexportedField(t, executor.Elem(), "operatorManifests")
	require.False(t, manifests.IsNil(), "the run step's operator manifest lookup must be wired")
	assert.Equal(t, reflect.ValueOf(srv.httpServer.BuildWebAuthnManifestForSteward).Pointer(), manifests.Pointer(),
		"the lookup is the API server's roster manifest builder")
}

// [REQUIRED TEST] Epic #6900: the API server New builds verifies a run signature on a
// run now; without a verifier such a run is answered 503.
func TestServer_New_WiresTheRunSignatureVerifier(t *testing.T) {
	t.Parallel()
	srv := servernewCharNewServer(t, approverWiringConfig(t), logging.NewNoopLogger())
	require.NotNil(t, srv.httpServer)

	handler := unexportedField(t, reflect.ValueOf(srv.httpServer), "workflowHandler")
	verifier := unexportedField(t, handler, "runSignatures")
	assert.False(t, verifier.IsNil(), "the workflow handler's run signature verifier must be wired")
}
