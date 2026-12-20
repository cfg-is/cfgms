// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package commands

// How to run TestScriptRelayWire_PeerCheck_LoggedInUser by hand.
//
// The test runs a library script as a second, real account (execution_context
// logged_in_user), which needs root to change the script's credentials.
//
//	Linux, as root (or any shell with root):
//	  sudo env "PATH=$PATH" "HOME=$HOME" TMPDIR=/tmp \
//	    go test ./features/steward/commands/ -run '^TestScriptRelayWire_PeerCheck_LoggedInUser$' -count=1 -v
//	  or build once and run the binary as root:
//	  go test -c -o /tmp/commands.test ./features/steward/commands/ && \
//	    sudo env TMPDIR=/tmp /tmp/commands.test -test.run '^TestScriptRelayWire_PeerCheck_LoggedInUser$' -test.v
//
//	macOS: the same commands; on GitHub-hosted runners the test is started
//	  without root and re-runs itself under passwordless sudo.
//
// Without root (and outside a GitHub-hosted runner with passwordless sudo) the
// test skips. The Windows twin is in script_relay_wire_user_windows_test.go.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// relayUserChildEnv marks the re-executed test process, so it never re-executes
// again.
const relayUserChildEnv = "CFGMS_TEST_RELAY_USER_CHILD"

const relayUserTestName = "TestScriptRelayWire_PeerCheck_LoggedInUser"

// relayUserPeerScript is relayPeerScript for a script whose environment is the
// one the steward builds for another account (the test's own variables do not
// reach it): the two file paths are substituted into the text. It prints the
// uid it runs as, then the helper call's answer and return code.
const relayUserPeerScript = `printf 'UID=%s\n' "$(id -u)"
printf '%s' "$CFGMS_API_SOCKET" > '@SOCKET@'
i=0
while [ ! -e '@GATE@' ] && [ "$i" -lt 1200 ]; do sleep 0.05; i=$((i+1)); done
cfgms_api GET /api/v1/x
printf '\nRC=%s\n' "$?"
`

// secondAccount returns a real account other than root that a script can run
// as: nobody, else daemon. The executor accepts an id of 31 bits at most, and
// nobody on some macOS versions is 4294967294.
func secondAccount(t *testing.T) *user.User {
	t.Helper()
	for _, name := range []string{"nobody", "daemon"} {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		uid, uerr := strconv.ParseUint(u.Uid, 10, 31)
		_, gerr := strconv.ParseUint(u.Gid, 10, 31)
		if uerr == nil && gerr == nil && uid != 0 {
			return u
		}
	}
	t.Skip("no account named nobody or daemon with a usable id on this host")
	return nil
}

// reRunAsRoot runs this test again as root through passwordless sudo and fails
// the parent test when the child fails. Only the variables the harness needs
// are passed (sudo resets the rest).
func reRunAsRoot(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// TMPDIR is pinned to /tmp: a per-user TMPDIR (macOS) is 0700 and the
	// second account could not traverse it. GOCOVERDIR is not passed, so the
	// child writes no root-owned coverage files.
	args := []string{"-n", "env",
		"PATH=" + os.Getenv("PATH"),
		"TMPDIR=/tmp",
		relayUserChildEnv + "=1",
		exe, "-test.run", "^" + relayUserTestName + "$", "-test.v", "-test.count=1", "-test.timeout=4m"}
	cmd := exec.CommandContext(ctx, "sudo", args...) // #nosec G204 -- the test binary and fixed arguments
	// sudo relays SIGTERM to the root child; WaitDelay bounds the wait after it.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()
	t.Logf("re-run as root (sudo):\n%s", out.String())
	require.NoError(t, runErr, "the test failed when run as root")
	require.NotContains(t, out.String(), "--- SKIP", "the test skipped when run as root, so it proved nothing")
}

// TestScriptRelayWire_PeerCheck_LoggedInUser is the peer check of
// TestScriptRelayWire_PeerCheck_OnlyTheScriptTreeIsServed with the script
// running as a second real account (execution_context logged_in_user). While
// the script waits: a process of the same account that is not in the script's
// tree and the root test process are both refused; the script's own helper
// call, made by a grandchild of the script process, is served; only that
// request reaches the test controller; and the script ran as the account.
//
// Needs root: it runs as root directly, or on a GitHub-hosted runner as a
// non-root user with passwordless sudo it re-runs itself as root. Otherwise it
// skips.
func TestScriptRelayWire_PeerCheck_LoggedInUser(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv(relayUserChildEnv) == "1" {
			t.Fatal("the re-run under sudo is not root")
		}
		if os.Getenv("GITHUB_ACTIONS") == "true" && exec.Command("sudo", "-n", "true").Run() == nil { // #nosec G204 -- fixed arguments
			reRunAsRoot(t)
			return
		}
		t.Skip("needs root to run a script as a second account; runs as root under sudo on GitHub-hosted runners")
	}
	requireRelayShell(t, "/bin/bash")
	// The second account must traverse every temp directory the run makes
	// (staging, helper base): a per-user TMPDIR (macOS) is 0700.
	t.Setenv("TMPDIR", "/tmp")
	acct := secondAccount(t)
	uid, err := strconv.Atoi(acct.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(acct.Gid)
	require.NoError(t, err)
	require.NotEqual(t, os.Geteuid(), uid, "the script must run as an account other than the steward's")

	restore := script.OverrideLoggedInUserDetection(func() (string, error) { return acct.Username, nil })
	t.Cleanup(restore)

	// A base the account can traverse: t.TempDir sits under a 0700 parent.
	// The root holds files only root created here, and the parent removes it.
	base, err := os.MkdirTemp("", "cfgms-relay-user-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	require.NoError(t, os.Chmod(base, 0o755)) // #nosec G302 -- a test directory the second account must traverse
	// The helper base is the production shape: steward-owned 0711.
	helperBase := filepath.Join(base, "helpers")
	require.NoError(t, os.Mkdir(helperBase, 0o711)) // #nosec G301 -- production helper base mode
	require.NoError(t, os.Chmod(helperBase, 0o711)) // #nosec G302 -- as above, past the umask
	// Where the script, as the account, reports its socket.
	outDir := filepath.Join(base, "out")
	require.NoError(t, os.Mkdir(outDir, 0o777)) // #nosec G301 -- the account writes here
	require.NoError(t, os.Chmod(outDir, 0o777)) // #nosec G302 -- past the umask
	socketOut, gate := filepath.Join(outDir, "socket"), filepath.Join(outDir, "gate")

	content := relayUserPeerScript
	content = strings.ReplaceAll(content, "@SOCKET@", socketOut)
	content = strings.ReplaceAll(content, "@GATE@", gate)

	fx := newRelayWireFxIn(t, map[string]relayAnswer{"/api/v1/x": {status: 200, body: `{"items":[1]}`}}, helperBase)
	openGate := func() { _ = os.WriteFile(gate, nil, 0o644) } // #nosec G306 -- a gate file the account only tests for
	t.Cleanup(openGate)
	done := fx.runAsync(t, "bash", content, "exec-relay-peer-user",
		map[string]interface{}{"execution_context": string(script.ExecutionContextLoggedInUser)})

	var socketPath string
	require.Eventually(t, func() bool {
		b, rerr := os.ReadFile(socketOut) // #nosec G304 -- the test's own temp file
		socketPath = string(b)
		return rerr == nil && socketPath != ""
	}, 60*time.Second, 20*time.Millisecond, "the script must report its relay socket")

	// (3) The root test process: connected, request written, no answer.
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	require.NoError(t, err, "root reaches the socket; the peer check refuses it")
	_, werr := fmt.Fprintf(conn, "GET /api/v1/from-root HTTP/1.1\r\nHost: cfgms\r\nConnection: close\r\n\r\n")
	if werr != nil {
		require.True(t, errors.Is(werr, syscall.EPIPE) || errors.Is(werr, syscall.ECONNRESET) || errors.Is(werr, syscall.EPROTOTYPE), "the relay closes a refused connection: %v", werr)
	} else {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		buf := make([]byte, 4096)
		n, rerr := conn.Read(buf)
		require.Zero(t, n, "a root process outside the script's tree gets no answer: %q", buf[:n])
		if rerr != nil {
			require.True(t, errors.Is(rerr, syscall.ECONNRESET) || errors.Is(rerr, syscall.EPROTOTYPE) || errors.Is(rerr, io.EOF), "the relay closes the connection: %v", rerr)
		}
	}
	_ = conn.Close()

	// (2) A process of the same account, started by the test and not by the
	// script. It must get as far as the relay (not be stopped by file
	// permissions) and still get no answer: curl exits 52 (empty reply), 55
	// (send failure) or 56 (receive failure); 7 would mean it never connected.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sibling := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--max-time", "30", "--unix-socket", socketPath, "http://localhost/api/v1/from-same-user-sibling") // #nosec G204 -- fixed test arguments
	sibling.Dir = "/"
	sibling.Env = []string{"PATH=" + os.Getenv("PATH")}
	sibling.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}} // #nosec G115 -- ids parsed within 31 bits
	sibOut, sibErr := sibling.CombinedOutput()
	var exitErr *exec.ExitError
	require.ErrorAs(t, sibErr, &exitErr, "a same-account process outside the tree gets no answer: %s", sibOut)
	require.Contains(t, []int{52, 55, 56}, exitErr.ExitCode(), "the same-account process must reach the relay and be refused there: %s", sibOut)

	openGate()
	completed := awaitRun(t, done, 2*time.Minute)
	out := fx.scriptOutput(completed)
	require.Equal(t, 0, completed.Details["exit_code"], out)
	// (5) the script ran as the account, (1) its own call was served.
	require.Equal(t, "UID="+acct.Uid+"\n"+`{"items":[1]}`+"\nRC=0\n", completed.Details["stdout"], out)
	// (4)
	reqs := fx.seenRequests()
	require.Len(t, reqs, 1, "only the script's own request reaches the controller\n%s", out)
	require.Equal(t, "/api/v1/x", reqs[0].path, out)
}
