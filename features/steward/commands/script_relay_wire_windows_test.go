// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package commands

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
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
Write-Output ('MODULE=' + (Get-Command Invoke-CfgApi).ModuleName)
Write-Output ('MODULEBASE=' + (Get-Module CfgmsApi).ModuleBase)
foreach ($entry in $env:PSModulePath.Split(';')) { Write-Output ('MODULEPATHENTRY=' + $entry) }
`

// TestScriptRelayWire_WindowsPowerShell51HelperReportsStatus runs a library
// script under Windows PowerShell 5.1 (powershell.exe) whose Invoke-CfgApi calls
// go over the relay named pipe: a 200 answer is returned, a 403 answer throws with
// the status and body and sets $global:CfgApiStatus to 403, and POST bodies reach
// the test controller intact. The script has no import line: Invoke-CfgApi is
// auto-loaded from the CfgmsApi module in the helper directory that is first on
// PSModulePath, and that directory is gone when the run is done.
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
	require.Equal(t, "CfgmsApi", lines["MODULE"], "Invoke-CfgApi must come from the helper module\n%s", out)
	moduleBase := lines["MODULEBASE"]
	require.True(t, strings.EqualFold(filepath.Base(moduleBase), "CfgmsApi"), out)
	helperDir := filepath.Dir(moduleBase)
	// The steward puts the helper directory first; PowerShell may insert its own
	// user, shared and system module paths ahead of it at startup, so only its
	// presence is asserted here (the order is asserted by TestHelperEnv).
	onModulePath := false
	for _, line := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		if entry, ok := strings.CutPrefix(line, "MODULEPATHENTRY="); ok && strings.EqualFold(filepath.Clean(entry), filepath.Clean(helperDir)) {
			onModulePath = true
		}
	}
	require.True(t, onModulePath, "the helper directory must be on PSModulePath\n%s", out)
	require.True(t, strings.HasPrefix(strings.ToLower(filepath.Base(helperDir)), "cfgms-api-"), out)
	_, err := os.Lstat(helperDir)
	require.True(t, os.IsNotExist(err), "the helper directory %q must be removed when the run is done", helperDir)

	fx.requireSeenRequest(t, 0, "GET", "/api/v1/x", "", out)
	fx.requireSeenRequest(t, 1, "POST", "/api/v1/y", `{"a":1}`, out)
	fx.requireSeenRequest(t, 2, "POST", "/api/v1/z", `{"b":[1,2]}`, out)
	require.Len(t, fx.seenRequests(), 3, out)
}

// selfDumpLine is a PowerShell line that prints the script's own file as base64
// between markers, so other text PowerShell 5.1 writes to stdout is ignored.
const selfDumpLine = "Write-Output ('B64[' + [Convert]::ToBase64String([IO.File]::ReadAllBytes($PSCommandPath)) + ']')"

// selfDumpPowerShellScripts are library script bodies that print their own file:
// with a trailing newline, without one, with CRLF line ends, and with a UTF-8 BOM
// and CRLF line ends as a signed script is often saved.
var selfDumpPowerShellScripts = map[string]string{
	"trailing newline":    selfDumpLine + "\n",
	"no trailing newline": selfDumpLine,
	"crlf":                "# first line\r\n" + selfDumpLine + "\r\n# last line\r\n",
	"bom crlf":            "\ufeff# first line\r\n" + selfDumpLine + "\r\n",
}

// TestScriptRelayWire_WindowsPowerShellScriptTextUnchanged proves a library
// script with a relay runs under Windows PowerShell 5.1 byte for byte as the
// command carried it: the script reads its own file and prints it, and the
// bytes equal the content sent.
func TestScriptRelayWire_WindowsPowerShellScriptTextUnchanged(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("Windows PowerShell 5.1 (powershell.exe) is not installed on this host")
	}
	for name, content := range selfDumpPowerShellScripts {
		t.Run(name, func(t *testing.T) {
			fx := newRelayWireFx(t, nil)
			completed := fx.run(t, "powershell", content, "exec-relay-bytes-ps51")
			out := fx.scriptOutput(completed)
			require.Equal(t, 0, completed.Details["exit_code"], out)

			stdout, _ := completed.Details["stdout"].(string)
			encoded := ""
			for _, line := range strings.Split(stdout, "\n") {
				line = strings.TrimRight(line, "\r")
				if strings.HasPrefix(line, "B64[") && strings.HasSuffix(line, "]") {
					encoded = strings.TrimSuffix(strings.TrimPrefix(line, "B64["), "]")
				}
			}
			require.NotEmpty(t, encoded, "no B64[...] line in script output\n%s", out)
			got, err := base64.StdEncoding.DecodeString(encoded)
			require.NoError(t, err, out)
			require.Equal(t, []byte(content), got, "PowerShell must run exactly the bytes the command carried\n%s", out)
		})
	}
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
