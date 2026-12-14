// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package commands

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// relayPowerShellScript calls Invoke-CfgApi three times through the relay: a GET
// answered 200, a POST answered 403 (which must throw), and a POST answered 201,
// then passes a path containing a space, which must be refused before sending.
const relayPowerShellScript = `$ErrorActionPreference = 'Stop'
Write-Output ('PSMAJOR=' + $PSVersionTable.PSVersion.Major)
$r1 = Invoke-CfgApi -Method 'GET' -Path '/api/v1/x'
Write-Output ('BODY1=' + $r1)
Write-Output ('STATUS1=' + $global:CfgApiStatus)
try {
    $null = Invoke-CfgApi -Method 'POST' -Path '/api/v1/y' -Body '{"a":1}'
    Write-Output 'NOTHROW2'
} catch {
    Write-Output ('CAUGHT2=' + $_.Exception.Message)
    Write-Output ('STATUS2=' + $global:CfgApiStatus)
}
$r3 = Invoke-CfgApi -Method 'POST' -Path '/api/v1/z' -Body '{"b":[1,2]}'
Write-Output ('BODY3=' + $r3)
Write-Output ('STATUS3=' + $global:CfgApiStatus)
try {
    $null = Invoke-CfgApi -Method 'GET' -Path '/api/v1/x y'
    Write-Output 'NOTHROW4'
} catch {
    Write-Output ('CAUGHT4=' + $_.Exception.Message)
}
`

// TestScriptRelayWire_WindowsPowerShell51HelperReportsStatus runs a library
// script under Windows PowerShell 5.1 (powershell.exe) whose Invoke-CfgApi calls
// go over the relay named pipe: a 200 answer is returned, a 403 answer throws with
// the status and body and sets $global:CfgApiStatus to 403, and POST bodies reach
// the test controller intact.
func TestScriptRelayWire_WindowsPowerShell51HelperReportsStatus(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("Windows PowerShell 5.1 (powershell.exe) is not installed on this host")
	}
	fx := newRelayWireFx(t, map[string]relayAnswer{
		"/api/v1/x": {status: 200, body: `{"items":[1,2]}`},
		"/api/v1/y": {status: 403, body: `{"error":"forbidden"}`},
		"/api/v1/z": {status: 201, body: `{"id":7}`},
	})
	completed := fx.run(t, "powershell", relayPowerShellScript, "exec-relay-wire-ps51")
	out := fx.scriptOutput(completed)

	require.Equal(t, 0, completed.Details["exit_code"], out)
	stdout, _ := completed.Details["stdout"].(string)
	lines := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			lines[k] = v
		}
	}
	require.Equal(t, "5", lines["PSMAJOR"], "the helper must be proven on Windows PowerShell 5.1, not PowerShell 7\n%s", out)
	require.Equal(t, `{"items":[1,2]}`, lines["BODY1"], out)
	require.Equal(t, "200", lines["STATUS1"], out)
	require.NotContains(t, stdout, "NOTHROW2", "a 403 answer must throw\n%s", out)
	require.Contains(t, lines["CAUGHT2"], "403", out)
	require.Contains(t, lines["CAUGHT2"], `{"error":"forbidden"}`, out)
	require.Equal(t, "403", lines["STATUS2"], out)
	require.Equal(t, `{"id":7}`, lines["BODY3"], out)
	require.Equal(t, "201", lines["STATUS3"], out)
	require.NotContains(t, stdout, "NOTHROW4", "a path containing a space must be refused\n%s", out)
	require.Contains(t, lines["CAUGHT4"], "must not contain a space", out)

	fx.requireSeenRequest(t, 0, "GET", "/api/v1/x", "", out)
	fx.requireSeenRequest(t, 1, "POST", "/api/v1/y", `{"a":1}`, out)
	fx.requireSeenRequest(t, 2, "POST", "/api/v1/z", `{"b":[1,2]}`, out)
	require.Len(t, fx.seenRequests(), 3, out)
}

// TestExecuteScriptHandler_LibraryParameters_PowerShellEnvVar proves a library
// script's parameters reach Windows PowerShell 5.1 as CFGMS_PARAM_<NAME>
// environment variables, with spaces and quotes in the value intact.
func TestExecuteScriptHandler_LibraryParameters_PowerShellEnvVar(t *testing.T) {
	events, _ := runParamScript(t, "powershell", paramProbeBody(), map[string]interface{}{
		"script_id":  "lib-1",
		"parameters": map[string]interface{}{"target_host": "a b'c"},
	})
	require.Nil(t, firstEventOfType(events, cpTypes.EventCommandFailed), "events: %+v", events)
	done := firstEventOfType(events, cpTypes.EventScriptCompleted)
	require.NotNil(t, done, "events: %+v", events)
	require.Equal(t, "V[a b'c]", paramProbeLine(t, done))
	require.Equal(t, 0, done.Details["exit_code"], "stderr: %q", done.Details["stderr"])
}
