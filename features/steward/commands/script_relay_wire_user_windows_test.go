// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package commands

// How to run TestScriptRelayWire_PeerCheck_LoggedInUser by hand.
//
// The script runs in the logged-in user's session, and starting a process with
// another session's user token (WTSQueryUserToken) needs SE_TCB_NAME, which
// only LocalSystem holds. A person on a Windows host with a user signed in at
// the console:
//
//	go test -c -o commands.test.exe ./features/steward/commands/
//	psexec -s -i 0 -w <directory of the repository> commands.test.exe -test.run "^TestScriptRelayWire_PeerCheck_LoggedInUser$" -test.v
//
// (psexec -s runs the test as LocalSystem.) Run as any other account, or with
// nobody signed in at the console, the test skips. The Unix twin is in
// script_relay_wire_user_unix_test.go.

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	winio "github.com/Microsoft/go-winio"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// relayUserPeerPowerShellScript is relayPeerPowerShellScript for a script whose
// environment is the one the steward builds for the logged-in user (the test's
// own variables do not reach it): the two file paths are substituted into the
// text. It prints the account it runs as, then the helper call's answer.
const relayUserPeerPowerShellScript = `$ErrorActionPreference = 'Stop'
Write-Output ('WHO=' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
[IO.File]::WriteAllText('@SOCKET@', $env:CFGMS_API_SOCKET)
$i = 0
while (-not (Test-Path -LiteralPath '@GATE@') -and $i -lt 1200) { Start-Sleep -Milliseconds 50; $i++ }
$r = Invoke-CfgApi -Method 'GET' -Path '/api/v1/x'
Write-Output ('BODY=' + $r)
`

// isLocalSystem reports whether this process runs as LocalSystem.
func isLocalSystem() bool {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

// TestScriptRelayWire_PeerCheck_LoggedInUser is the peer check of
// TestScriptRelayWire_PeerCheck_WindowsJobOnly with the script running in the
// logged-in user's session (execution_context logged_in_user). While the script
// waits: a process of the same user, started by the test with the same user
// token but outside the run's Job Object, and the test process itself (SYSTEM)
// are both closed unanswered; the script's own Invoke-CfgApi call is served;
// only that request reaches the test controller; and the script ran as the
// session user, not as SYSTEM.
//
// Runs only as LocalSystem with a user signed in at the console; otherwise it
// skips.
func TestScriptRelayWire_PeerCheck_LoggedInUser(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("Windows PowerShell 5.1 (powershell.exe) is not installed on this host")
	}
	if !isLocalSystem() {
		t.Skip("needs LocalSystem (SE_TCB_NAME) to start a process with the logged-in user's token; run it as SYSTEM, see the top of this file")
	}
	runAs, err := script.ResolveExecutionUser(script.ExecutionContextLoggedInUser)
	if err != nil {
		t.Skipf("needs a user signed in at the console: %v", err)
	}
	require.NotEmpty(t, runAs.SID)
	require.NotEqual(t, "S-1-5-18", runAs.SID, "the console user must not be SYSTEM")

	// A directory under Public, which the session user can reach.
	public := os.Getenv("PUBLIC")
	if public == "" {
		t.Skip("PUBLIC is not set, so there is no directory the console user can write")
	}
	dir, err := os.MkdirTemp(public, "cfgms-relay-user-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	// Grant the console user modify on the directory (inherited by the files
	// it creates), not relying on the default ACLs of Public.
	grant := exec.Command("icacls.exe", dir, "/grant", "*"+runAs.SID+":(OI)(CI)M") // #nosec G204 -- a test directory and the SID the executor resolved
	grantOut, grantErr := grant.CombinedOutput()
	require.NoError(t, grantErr, "grant the console user modify on the test directory: %s", grantOut)
	socketOut, gate := filepath.Join(dir, "socket"), filepath.Join(dir, "gate")
	content := strings.ReplaceAll(relayUserPeerPowerShellScript, "@SOCKET@", socketOut)
	content = strings.ReplaceAll(content, "@GATE@", gate)

	fx := newRelayWireFx(t, map[string]relayAnswer{"/api/v1/x": {status: 200, body: `{"items":[1]}`}})
	openGate := func() { _ = os.WriteFile(gate, nil, 0o600) }
	t.Cleanup(openGate)
	done := fx.runAsync(t, "powershell", content, "exec-relay-peer-user-ps51",
		map[string]interface{}{"execution_context": string(script.ExecutionContextLoggedInUser)})

	var pipe string
	require.Eventually(t, func() bool {
		b, rerr := os.ReadFile(socketOut) // #nosec G304 -- the test's own temp file
		pipe = strings.TrimSpace(string(b))
		return rerr == nil && strings.HasPrefix(pipe, `\\.\pipe\`)
	}, 120*time.Second, 50*time.Millisecond, "the script must report its relay pipe")

	// The test process (SYSTEM): connected, request written, no answer.
	timeout := 5 * time.Second
	conn, err := winio.DialPipe(pipe, &timeout)
	require.NoError(t, err)
	_, _ = conn.Write([]byte("GET /api/v1/from-system HTTP/1.1\r\nHost: cfgms\r\nConnection: close\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	reply, _ := io.ReadAll(conn)
	_ = conn.Close()
	require.Empty(t, reply, "SYSTEM outside the run's job gets no answer")

	// A process of the same user, outside the run's job: a PowerShell client
	// of the pipe started with the session user's token.
	sessionID := windows.WTSGetActiveConsoleSessionId()
	var token windows.Token
	require.NoError(t, windows.WTSQueryUserToken(sessionID, &token))
	defer func() { _ = token.Close() }()
	// The pipe name is substituted into the client text (-Command does not
	// fill $args). CONNECTED is printed only after Connect() returned.
	pipeName := strings.TrimPrefix(pipe, `\\.\pipe\`)
	client := strings.ReplaceAll(`$p = New-Object System.IO.Pipes.NamedPipeClientStream('.', '@PIPE@', [System.IO.Pipes.PipeDirection]::InOut)
$p.Connect(5000)
Write-Output 'CONNECTED'
$w = New-Object System.IO.StreamWriter($p); $w.Write("GET /api/v1/from-same-user HTTP/1.1`+"`r`n"+`Host: cfgms`+"`r`n"+`Connection: close`+"`r`n`r`n"+`"); $w.Flush()
$r = New-Object System.IO.StreamReader($p); $reply = $r.ReadToEnd()
Write-Output ('REPLY=[' + $reply + ']')
`, "@PIPE@", strings.ReplaceAll(pipeName, "'", "''"))
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	sibling := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", client) // #nosec G204 -- fixed test text, the pipe name the relay reported
	sibling.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token), HideWindow: true}
	sibOut, sibErr := sibling.CombinedOutput()
	var exitErr *exec.ExitError
	if sibErr != nil {
		require.True(t, errors.As(sibErr, &exitErr), "the same-user process must run: %v\n%s", sibErr, sibOut)
	}
	require.Contains(t, string(sibOut), "CONNECTED", "the same-user process must connect to the pipe: %s", sibOut)
	require.Contains(t, string(sibOut), "REPLY=[]", "the same-user process must be closed unanswered: %s", sibOut)
	require.NotContains(t, string(sibOut), "HTTP/1.1 200", "a same-user process outside the job gets no answer: %s", sibOut)
	require.NotContains(t, string(sibOut), `items`, "a same-user process outside the job gets no answer: %s", sibOut)

	openGate()
	completed := awaitRun(t, done, 3*time.Minute)
	out := fx.scriptOutput(completed)
	require.Equal(t, 0, completed.Details["exit_code"], out)
	stdout, _ := completed.Details["stdout"].(string)
	who, body := "", ""
	for _, line := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		if v, ok := strings.CutPrefix(line, "WHO="); ok {
			who = v
		}
		if v, ok := strings.CutPrefix(line, "BODY="); ok {
			body = v
		}
	}
	require.Equal(t, runAs.SID, who, "the script runs as the console user\n"+out)
	require.Equal(t, `{"items":[1]}`, body, out)
	reqs := fx.seenRequests()
	require.Len(t, reqs, 1, "only the script's own request reaches the controller\n%s", out)
	require.Equal(t, "/api/v1/x", reqs[0].path, out)
}
