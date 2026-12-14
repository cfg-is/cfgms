// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package commands

import (
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// relayHelperScript calls cfgms_api twice through the relay, then once with an
// unreachable socket, printing each call's return code and CFGMS_API_STATUS.
const relayHelperScript = `cfgms_api GET /api/v1/x
rc=$?
printf '\nRC1=%s STATUS1=%s\n' "$rc" "$CFGMS_API_STATUS"
cfgms_api POST /api/v1/y -d '{"a":1}'
rc=$?
printf '\nRC2=%s STATUS2=%s\n' "$rc" "$CFGMS_API_STATUS"
CFGMS_API_SOCKET=/nonexistent-cfgms-dir/api.sock
cfgms_api GET /api/v1/x
rc=$?
printf 'RC3=%s\n' "$rc"
`

// relayHelperStrictScript runs under set -eu (plus pipefail in bash, set by the
// test): a 403 and an unreachable relay are reported through the return code
// without ending the script, and a method or path containing a space, CR or LF
// is refused with return code 2 before anything is sent.
const relayHelperStrictScript = `rc=0
cfgms_api POST /api/v1/y -d '{"a":1}' || rc=$?
printf '\nRC2=%s STATUS2=%s\n' "$rc" "$CFGMS_API_STATUS"
rc=0
cfgms_api 'GET /x' /api/v1/x || rc=$?
printf 'RC4=%s\n' "$rc"
rc=0
cfgms_api GET '/api/v1/x HTTP/1.0' || rc=$?
printf 'RC5=%s\n' "$rc"
rc=0
cfgms_api GET "/api/v1/x$(printf '\r')" || rc=$?
printf 'RC6=%s\n' "$rc"
rc=0
cfgms_api GET '/api/v1/x
Injected: 1' || rc=$?
printf 'RC7=%s\n' "$rc"
CFGMS_API_SOCKET=/nonexistent-cfgms-dir/api.sock
rc=0
cfgms_api GET /api/v1/x || rc=$?
printf 'RC3=%s STATUS3=%s\n' "$rc" "$CFGMS_API_STATUS"
echo END
`

// TestScriptRelayWire_ShellHelperUnderSetEU proves the helper keeps its return
// codes under set -eu (and pipefail in bash) and refuses a method or path that
// would break the HTTP request line.
func TestScriptRelayWire_ShellHelperUnderSetEU(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("cfgms_api relays through curl, which is not installed on this host")
	}
	strict := map[string]string{"bash": "set -euo pipefail\n", "sh": "set -eu\n"}
	for _, shell := range []string{"bash", "sh"} {
		t.Run(shell, func(t *testing.T) {
			fx := newRelayWireFx(t, map[string]relayAnswer{
				"/api/v1/y": {status: 403, body: `{"error":"forbidden"}`},
			})
			completed := fx.run(t, shell, strict[shell]+relayHelperStrictScript, "exec-relay-strict-"+shell)
			out := fx.scriptOutput(completed)

			require.Equal(t, 0, completed.Details["exit_code"], out)
			require.Equal(t,
				`{"error":"forbidden"}`+"\nRC2=22 STATUS2=403\n"+
					"RC4=2\nRC5=2\nRC6=2\nRC7=2\n"+
					"RC3=7 STATUS3=0\nEND\n",
				completed.Details["stdout"], out)
			fx.requireSeenRequest(t, 0, "POST", "/api/v1/y", `{"a":1}`, out)
			require.Len(t, fx.seenRequests(), 1, "refused calls must not reach the relay\n%s", out)
		})
	}
}

// TestScriptRelayWire_ShellHelperReportsStatus runs a library script whose
// cfgms_api calls are answered 200 and 403 by the test controller: the bodies are
// printed, the calls return 0 and 22, CFGMS_API_STATUS holds the status, an
// unreachable relay returns curl's own code (7), and the controller saw the
// method, path and body the script sent.
func TestScriptRelayWire_ShellHelperReportsStatus(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("cfgms_api relays through curl, which is not installed on this host")
	}
	for _, shell := range []string{"bash", "sh"} {
		t.Run(shell, func(t *testing.T) {
			fx := newRelayWireFx(t, map[string]relayAnswer{
				"/api/v1/x": {status: 200, body: `{"items":[1,2]}`},
				"/api/v1/y": {status: 403, body: `{"error":"forbidden"}`},
			})
			completed := fx.run(t, shell, relayHelperScript, "exec-relay-wire-"+shell)
			out := fx.scriptOutput(completed)

			require.Equal(t, 0, completed.Details["exit_code"], out)
			require.Equal(t,
				`{"items":[1,2]}`+"\nRC1=0 STATUS1=200\n"+
					`{"error":"forbidden"}`+"\nRC2=22 STATUS2=403\n"+
					"RC3=7\n",
				completed.Details["stdout"], out)

			fx.requireSeenRequest(t, 0, "GET", "/api/v1/x", "", out)
			fx.requireSeenRequest(t, 1, "POST", "/api/v1/y", `{"a":1}`, out)
			require.Len(t, fx.seenRequests(), 2, out)
		})
	}
}

// TestExecuteScriptHandler_LibraryParameters_BashEnvVar proves a library
// script's parameters reach the script as CFGMS_PARAM_<NAME> environment
// variables, byte for byte, even with spaces and quotes in the value.
func TestExecuteScriptHandler_LibraryParameters_BashEnvVar(t *testing.T) {
	events, _ := runParamScript(t, "bash", paramProbeBody(), map[string]interface{}{
		"script_id":  "lib-1",
		"parameters": map[string]interface{}{"target_host": "a b'c"},
	})
	require.Nil(t, firstEventOfType(events, cpTypes.EventCommandFailed))
	done := firstEventOfType(events, cpTypes.EventScriptCompleted)
	require.NotNil(t, done)
	require.Equal(t, 0, done.Details["exit_code"])
	require.Equal(t, "V[a b'c]", done.Details["stdout"])
}
