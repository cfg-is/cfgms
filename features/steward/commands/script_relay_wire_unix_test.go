// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package commands

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// relayHelperScript calls cfgms_api twice through the relay, then once with an
// unreachable socket, printing each call's return code.
const relayHelperScript = `cfgms_api GET /api/v1/x
rc=$?
printf '\nRC1=%s\n' "$rc"
cfgms_api POST /api/v1/y -d '{"a":1}'
rc=$?
printf '\nRC2=%s\n' "$rc"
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
printf '\nRC2=%s\n' "$rc"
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
printf 'RC3=%s\n' "$rc"
echo END
`

// relayUnixShells are the shells the cfgms_api helper serves, with the
// interpreter path the executor runs each with. A shell whose interpreter is
// not installed is skipped; /bin/sh is dash on Debian and Ubuntu.
var relayUnixShells = []struct{ shell, path, strict string }{
	{"bash", "/bin/bash", "set -euo pipefail\n"},
	{"sh", "/bin/sh", "set -eu\n"},
	{"zsh", "/bin/zsh", "set -eu\n"},
}

// requireRelayShell skips when curl or the shell's interpreter is absent.
func requireRelayShell(t *testing.T, path string) {
	t.Helper()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("cfgms_api relays through curl, which is not installed on this host")
	}
	if _, err := os.Stat(path); err != nil {
		t.Skipf("%s is not installed on this host", path)
	}
}

// TestScriptRelayWire_ShellHelperUnderSetEU proves the helper keeps its return
// codes under set -eu (and pipefail in bash) and refuses a method or path that
// would break the HTTP request line.
func TestScriptRelayWire_ShellHelperUnderSetEU(t *testing.T) {
	for _, sh := range relayUnixShells {
		t.Run(sh.shell, func(t *testing.T) {
			requireRelayShell(t, sh.path)
			fx := newRelayWireFx(t, map[string]relayAnswer{
				"/api/v1/y": {status: 403, body: `{"error":"forbidden"}`},
			})
			completed := fx.run(t, sh.shell, sh.strict+relayHelperStrictScript, "exec-relay-strict-"+sh.shell)
			out := fx.scriptOutput(completed)

			require.Equal(t, 0, completed.Details["exit_code"], out)
			require.Equal(t,
				`{"error":"forbidden"}`+"\nRC2=22\n"+
					"RC4=2\nRC5=2\nRC6=2\nRC7=2\n"+
					"RC3=7\nEND\n",
				completed.Details["stdout"], out)
			fx.requireSeenRequest(t, 0, "POST", "/api/v1/y", `{"a":1}`, out)
			require.Len(t, fx.seenRequests(), 1, "refused calls must not reach the relay\n%s", out)
		})
	}
}

// TestScriptRelayWire_ShellHelperReportsStatus runs a library script whose
// cfgms_api calls are answered 200 and 403 by the test controller: the bodies are
// printed, the calls return 0 and 22, an unreachable relay returns curl's own
// code (7), and the controller saw the method, path and body the script sent.
func TestScriptRelayWire_ShellHelperReportsStatus(t *testing.T) {
	for _, sh := range relayUnixShells {
		t.Run(sh.shell, func(t *testing.T) {
			requireRelayShell(t, sh.path)
			fx := newRelayWireFx(t, map[string]relayAnswer{
				"/api/v1/x": {status: 200, body: `{"items":[1,2]}`},
				"/api/v1/y": {status: 403, body: `{"error":"forbidden"}`},
			})
			completed := fx.run(t, sh.shell, relayHelperScript, "exec-relay-wire-"+sh.shell)
			out := fx.scriptOutput(completed)

			require.Equal(t, 0, completed.Details["exit_code"], out)
			require.Equal(t,
				`{"items":[1,2]}`+"\nRC1=0\n"+
					`{"error":"forbidden"}`+"\nRC2=22\n"+
					"RC3=7\n",
				completed.Details["stdout"], out)

			fx.requireSeenRequest(t, 0, "GET", "/api/v1/x", "", out)
			fx.requireSeenRequest(t, 1, "POST", "/api/v1/y", `{"a":1}`, out)
			require.Len(t, fx.seenRequests(), 2, out)
		})
	}
}

// relayHelperLocationScript prints where cfgms_api resolves and the PATH the
// script got.
const relayHelperLocationScript = `printf 'HELPER=%s\n' "$(command -v cfgms_api)"
printf 'PATH=%s\n' "$PATH"
`

// TestScriptRelayWire_HelperOnPathThenRemoved proves cfgms_api reaches the script
// through PATH only: it resolves to the file in a private helper directory in
// the handler's ScriptHelperDir (never the temporary directory the script is
// staged in), that directory is first on PATH with the steward's own PATH after
// it unchanged, and the directory is gone when the run is done.
func TestScriptRelayWire_HelperOnPathThenRemoved(t *testing.T) {
	for _, sh := range relayUnixShells {
		t.Run(sh.shell, func(t *testing.T) {
			if _, err := os.Stat(sh.path); err != nil {
				t.Skipf("%s is not installed on this host", sh.path)
			}
			fx := newRelayWireFx(t, nil)
			completed := fx.run(t, sh.shell, relayHelperLocationScript, "exec-relay-path-"+sh.shell)
			out := fx.scriptOutput(completed)
			require.Equal(t, 0, completed.Details["exit_code"], out)

			lines := map[string]string{}
			stdout, _ := completed.Details["stdout"].(string)
			for _, line := range strings.Split(stdout, "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					lines[k] = v
				}
			}
			helper := lines["HELPER"]
			require.Equal(t, "cfgms_api", filepath.Base(helper), out)
			dir := filepath.Dir(helper)
			require.Equal(t, fx.helperDir, filepath.Dir(dir), "the helper directory is in the handler's ScriptHelperDir\n%s", out)
			require.True(t, strings.HasPrefix(filepath.Base(dir), "cfgms-api-"), out)
			require.Equal(t, dir+":"+os.Getenv("PATH"), lines["PATH"], "the helper directory goes first and the inherited PATH follows unchanged\n%s", out)

			_, err := os.Lstat(dir)
			require.True(t, os.IsNotExist(err), "the helper directory %q must be removed when the run is done", dir)
		})
	}
}

// selfDumpScripts are library script bodies that print their own file as hex
// with od: with a trailing newline, without one, with CRLF line ends and with
// UTF-8 text. The CR of each CRLF line ends a comment, so the shell never sees
// it in a command.
var selfDumpScripts = map[string]string{
	"trailing newline":    "od -An -tx1 -v < \"$0\"\n",
	"no trailing newline": "od -An -tx1 -v < \"$0\"",
	"crlf":                "# first line\r\nod -An -tx1 -v < \"$0\" #\r\n# last line\r\n",
	"utf-8":               "# caf\u00e9 \u2713\nod -An -tx1 -v < \"$0\"\n",
}

// TestScriptRelayWire_ScriptTextUnchanged proves a library script with a relay
// runs byte for byte as the command carried it: the script reads its own file
// and prints it, and the bytes equal the content sent.
func TestScriptRelayWire_ScriptTextUnchanged(t *testing.T) {
	if _, err := exec.LookPath("od"); err != nil {
		t.Skip("od is not installed on this host")
	}
	for _, sh := range relayUnixShells[:2] {
		for name, content := range selfDumpScripts {
			t.Run(sh.shell+"/"+name, func(t *testing.T) {
				fx := newRelayWireFx(t, nil)
				completed := fx.run(t, sh.shell, content, "exec-relay-bytes-"+sh.shell)
				out := fx.scriptOutput(completed)
				require.Equal(t, 0, completed.Details["exit_code"], out)

				stdout, _ := completed.Details["stdout"].(string)
				got, err := hex.DecodeString(strings.Join(strings.Fields(stdout), ""))
				require.NoError(t, err, out)
				require.Equal(t, []byte(content), got, "the shell must run exactly the bytes the command carried\n%s", out)
			})
		}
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

// relayPeerScript writes the relay socket path where the test can read it,
// waits for the test's gate file, then calls cfgms_api (bash -> cfgms_api ->
// curl: the request comes from a grandchild of the script process).
const relayPeerScript = `printf '%s' "$CFGMS_API_SOCKET" > "$CFGMS_TEST_SOCKET_OUT"
i=0
while [ ! -e "$CFGMS_TEST_GATE" ] && [ "$i" -lt 1200 ]; do sleep 0.05; i=$((i+1)); done
cfgms_api GET /api/v1/x
printf '\nRC=%s\n' "$?"
`

// TestScriptRelayWire_PeerCheck_OnlyTheScriptTreeIsServed runs a library script
// through the real handler, executor and relay. While it runs, the test process
// dials the relay socket and a sibling process (curl started by the test, not
// by the script) calls it: both are refused and neither request reaches the
// test controller. The script's own helper call, made by a descendant of the
// script process, is served.
func TestScriptRelayWire_PeerCheck_OnlyTheScriptTreeIsServed(t *testing.T) {
	requireRelayShell(t, "/bin/bash")
	dir := t.TempDir()
	socketOut, gate := filepath.Join(dir, "socket"), filepath.Join(dir, "gate")
	t.Setenv("CFGMS_TEST_SOCKET_OUT", socketOut)
	t.Setenv("CFGMS_TEST_GATE", gate)

	fx := newRelayWireFx(t, map[string]relayAnswer{"/api/v1/x": {status: 200, body: `{"items":[1]}`}})
	// The script never waits on the gate past the test, whatever fails first.
	// Registered after the fixture, so it runs before the fixture's cleanup
	// waits for the run.
	openGate := func() { _ = os.WriteFile(gate, nil, 0o600) }
	t.Cleanup(openGate)
	done := make(chan *cpTypes.Event, 1)
	go func() { done <- fx.run(t, "bash", relayPeerScript, "exec-relay-peer") }()

	var socketPath string
	require.Eventually(t, func() bool {
		b, err := os.ReadFile(socketOut) // #nosec G304 -- the test's own temp file
		socketPath = string(b)
		return err == nil && socketPath != ""
	}, 60*time.Second, 20*time.Millisecond, "the script must report its relay socket")

	// The test process: connected, request written, closed unanswered (an
	// end of stream, or a reset because the request was never read).
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	require.NoError(t, err)
	// The relay may close the refused connection before the request is written
	// (EPIPE or a reset on the write) or after (an end of stream or a reset on
	// the read); either way no answer comes back.
	_, err = fmt.Fprintf(conn, "GET /api/v1/from-test HTTP/1.1\r\nHost: cfgms\r\nConnection: close\r\n\r\n")
	if err != nil {
		require.True(t, errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET),
			"the relay closes a refused connection: %v", err)
	} else {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		reply, readErr := io.ReadAll(conn)
		if readErr != nil {
			require.ErrorIs(t, readErr, syscall.ECONNRESET, "the relay closes a refused connection rather than leaving it open")
		}
		require.Empty(t, reply, "a process outside the script's tree gets no answer")
	}
	_ = conn.Close()

	// A sibling process of the script.
	sibling := exec.Command("curl", "--silent", "--show-error", "--max-time", "30", "--unix-socket", socketPath, "http://localhost/api/v1/from-sibling") // #nosec G204 -- fixed test arguments
	sibOut, sibErr := sibling.CombinedOutput()
	require.Error(t, sibErr, "a sibling process gets no answer: %s", sibOut)

	openGate()
	completed := <-done
	out := fx.scriptOutput(completed)
	require.Equal(t, 0, completed.Details["exit_code"], out)
	require.Equal(t, `{"items":[1]}`+"\nRC=0\n", completed.Details["stdout"], out)
	reqs := fx.seenRequests()
	require.Len(t, reqs, 1, "only the script's own request reaches the controller\n%s", out)
	require.Equal(t, "/api/v1/x", reqs[0].path, out)
}
