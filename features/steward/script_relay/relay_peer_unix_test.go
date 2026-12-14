// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build linux || darwin

package scriptrelay

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// procTable is a process table for the ancestry walk: pid -> procInfo.
type procTable map[int]procInfo

func (pt procTable) stat(pid int) (procInfo, error) {
	info, ok := pt[pid]
	if !ok {
		return procInfo{}, os.ErrNotExist
	}
	return info, nil
}

// TestCheckAncestry walks parent chains built from a process table, covering
// the root itself, descendants, unrelated processes and every reused-id case
// the start times expose.
func TestCheckAncestry(t *testing.T) {
	root := processRoot{pid: 100, start: 1000}
	// 1 (init) -> 50 (steward) -> 100 (root) -> 200 -> 300; 50 -> 400 (sibling)
	table := procTable{
		1:   {ppid: 0, start: 1},
		50:  {ppid: 1, start: 500},
		100: {ppid: 50, start: 1000},
		200: {ppid: 100, start: 1001},
		300: {ppid: 200, start: 1001},
		400: {ppid: 50, start: 1200},
	}
	const acceptedAt = 2000

	cases := []struct {
		name    string
		peer    int
		table   procTable
		root    processRoot
		accept  uint64
		wantErr error
	}{
		{name: "root itself", peer: 100},
		{name: "child", peer: 200},
		{name: "grandchild started in the same tick as its parent", peer: 300},
		{name: "sibling of the root", peer: 400, wantErr: errNotDescendant},
		{name: "parent of the root", peer: 50, wantErr: errNotDescendant},
		{name: "init", peer: 1, wantErr: errNotDescendant},
		{name: "unknown peer id", peer: 0, wantErr: errNotDescendant},
		{
			name: "peer started after the connection was accepted (reused id)", peer: 200,
			accept: 1000, wantErr: errPeerReused,
		},
		{
			name: "root id now held by another process", peer: 200,
			root: processRoot{pid: 100, start: 999}, wantErr: errRootReused,
		},
		{
			name: "parent id reused by a process younger than the child", peer: 200,
			table: procTable{200: {ppid: 100, start: 1001}, 100: {ppid: 50, start: 1500}}, wantErr: errAncestorReused,
		},
		{
			name: "orphan reparented to init", peer: 600,
			table: procTable{600: {ppid: 1, start: 1100}, 1: {ppid: 0, start: 1}}, wantErr: errNotDescendant,
		},
		{
			name: "process that is its own parent", peer: 700,
			table: procTable{700: {ppid: 700, start: 1100}}, wantErr: errNotDescendant,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tbl, rt, acc := table, root, uint64(acceptedAt)
			if tc.table != nil {
				tbl = tc.table
			}
			if tc.root.pid != 0 {
				rt = tc.root
			}
			if tc.accept != 0 {
				acc = tc.accept
			}
			err := checkAncestry(tc.peer, acc, rt, tbl.stat)
			if tc.wantErr == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.wantErr)
			}
		})
	}

	t.Run("a vanished process in the chain refuses", func(t *testing.T) {
		err := checkAncestry(200, acceptedAt, root, procTable{200: {ppid: 100, start: 1001}}.stat)
		require.Error(t, err)
		assert.True(t, errors.Is(err, os.ErrNotExist))
	})
	t.Run("a chain deeper than the bound refuses", func(t *testing.T) {
		deep := procTable{}
		for pid := 2; pid < 2+maxAncestryDepth+5; pid++ {
			deep[pid] = procInfo{ppid: pid + 1, start: 10}
		}
		assert.ErrorIs(t, checkAncestry(2, acceptedAt, processRoot{pid: 1, start: 1}, deep.stat), errNotDescendant)
	})
}

// TestReadProcInfo_RealProcesses reads the test process and a child it starts
// from the kernel: the parent ids match, the child did not start before its
// parent, and nothing started after now.
func TestReadProcInfo_RealProcesses(t *testing.T) {
	self, err := readProcInfo(os.Getpid())
	require.NoError(t, err)
	assert.Equal(t, os.Getppid(), self.ppid)
	assert.LessOrEqual(t, self.start, peerClockNow())

	child := startIdleProcess(t)
	info, err := readProcInfo(child.Process.Pid)
	require.NoError(t, err)
	assert.Equal(t, os.Getpid(), info.ppid)
	assert.GreaterOrEqual(t, info.start, self.start)
	assert.LessOrEqual(t, info.start, peerClockNow())

	require.NoError(t, checkAncestry(child.Process.Pid, peerClockNow(), processRoot{pid: os.Getpid(), start: self.start}, readProcInfo),
		"a real child is a descendant of the test process")
	assert.ErrorIs(t, checkAncestry(os.Getpid(), peerClockNow(), processRoot{pid: child.Process.Pid, start: info.start}, readProcInfo),
		errNotDescendant, "the parent is not a descendant of its child")
}

// startIdleProcess starts a child that waits on its stdin until the test ends.
func startIdleProcess(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/bin/cat") // #nosec G204 -- fixed test binary
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	return cmd
}

// answeringRelay is a relay whose controller side answers every request 200
// with body "ok", and records what it was asked.
type answeringRelay struct {
	*Relay
	mu       sync.Mutex
	requests []string
}

func newAnsweringRelay(t *testing.T, base string) *answeringRelay {
	t.Helper()
	return newAnsweringRelayWithHold(t, base, 0)
}

// newAnsweringRelayWithHold is newAnsweringRelay with the read timeout (which
// also bounds how long a connection is held) set to hold when it is not 0.
func newAnsweringRelayWithHold(t *testing.T, base string, hold time.Duration) *answeringRelay {
	t.Helper()
	ar := &answeringRelay{}
	execID := uniqueExecID(base)
	r, err := NewRelay(execID, "steward-1", nil, func(_ context.Context, e *cpTypes.Event) {
		ar.mu.Lock()
		path, _ := e.Details["path"].(string)
		ar.requests = append(ar.requests, path)
		ar.mu.Unlock()
		seq, _ := e.Details["sequence"].(int64)
		go ar.DeliverRelayResponse(relayResponse(execID, float64(seq), 200, "ok", nil))
	}, logging.NewNoopLogger())
	require.NoError(t, err)
	ar.Relay = r
	if hold != 0 {
		r.readTimeout = hold
	}
	r.Start(context.Background())
	t.Cleanup(r.Stop)
	return ar
}

func (ar *answeringRelay) seen() []string {
	ar.mu.Lock()
	defer ar.mu.Unlock()
	return append([]string(nil), ar.requests...)
}

// requireRefused asserts a relay call got no HTTP answer at all: the relay
// closed the connection without reading the request.
func requireRefused(t *testing.T, got relayCallResult) {
	t.Helper()
	require.Error(t, got.err, "a refused connection gets no HTTP response")
	assert.Zero(t, got.status)
}

// writeTestScript writes an executable /bin/sh script for the test to run.
func writeTestScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.sh")
	require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700)) // #nosec G306 -- the test runs this script
	return p
}

func requireCurl(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed; the descendant and sibling clients are curl")
	}
}

// TestRelay_PeerCheck_DescendantServedOthersRefused reports a real script
// process as the root: its grandchild (sh -> sh -> curl) is served, while the
// test process (the root's parent) dialing the socket and a sibling curl the
// test starts are refused, and their requests never reach the controller.
func TestRelay_PeerCheck_DescendantServedOthersRefused(t *testing.T) {
	requireCurl(t)
	ar := newAnsweringRelay(t, "test-peer-tree")
	gate := filepath.Join(t.TempDir(), "go")
	inner := writeTestScript(t, `curl --silent --show-error --unix-socket "$SOCK" http://localhost/api/v1/from-descendant
`)
	root := writeTestScript(t, `while [ ! -e "$GATE" ]; do sleep 0.05; done
/bin/sh "$INNER"
`)
	cmd := exec.Command("/bin/sh", root) // #nosec G204 -- test script
	cmd.Env = append(os.Environ(), "SOCK="+ar.SocketPath(), "GATE="+gate, "INNER="+inner)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	require.NoError(t, cmd.Start())
	ar.ScriptStarted(script.StartedProcess{PID: cmd.Process.Pid})

	// The test process is the root's parent, not in its tree.
	requireRefused(t, relayCall(ar.SocketPath(), "GET", "/api/v1/from-test", ""))
	// A sibling of the root.
	sibling := exec.Command("curl", "--silent", "--show-error", "--max-time", "10", "--unix-socket", ar.SocketPath(), "http://localhost/api/v1/from-sibling") // #nosec G204 -- fixed test arguments
	sibOut, sibErr := sibling.CombinedOutput()
	require.Error(t, sibErr, "the sibling must get no answer: %s", sibOut)

	require.NoError(t, os.WriteFile(gate, nil, 0o600))
	require.NoError(t, cmd.Wait(), out.String())
	assert.Equal(t, "ok", out.String(), "the root's grandchild is served")
	assert.Equal(t, []string{"/api/v1/from-descendant"}, ar.seen(), "only the descendant's request reaches the controller")
}

// TestRelay_PeerCheck_HeldUntilScriptStarted connects before the executor has
// reported the script process: the connection is held, nothing is read or
// published, and once the process is reported it is judged and served.
func TestRelay_PeerCheck_HeldUntilScriptStarted(t *testing.T) {
	ar := newAnsweringRelay(t, "test-peer-held")
	ch := make(chan relayCallResult, 1)
	go func() { ch <- relayCall(ar.SocketPath(), "GET", "/api/v1/held", "") }()

	time.Sleep(300 * time.Millisecond)
	select {
	case got := <-ch:
		t.Fatalf("a connection before the script process is reported must be held, got %+v", got)
	default:
	}
	assert.Empty(t, ar.seen(), "nothing is published while the connection is held")

	ar.ScriptStarted(script.StartedProcess{PID: os.Getpid()})
	got := recvResult(t, ch)
	require.NoError(t, got.err)
	assert.Equal(t, 200, got.status)
	assert.Equal(t, []string{"/api/v1/held"}, ar.seen())
}

// TestRelay_PeerCheck_HeldThenRefused connects before the script process is
// reported; the reported process is not the connecting one's ancestor, so the
// held connection is refused.
func TestRelay_PeerCheck_HeldThenRefused(t *testing.T) {
	ar := newAnsweringRelay(t, "test-peer-held-refused")
	ch := make(chan relayCallResult, 1)
	go func() { ch <- relayCall(ar.SocketPath(), "GET", "/api/v1/held", "") }()
	time.Sleep(200 * time.Millisecond)

	other := startIdleProcess(t)
	ar.ScriptStarted(script.StartedProcess{PID: other.Process.Pid})
	requireRefused(t, recvResult(t, ch))
	assert.Empty(t, ar.seen())
}

// TestRelay_PeerCheck_HoldIsBounded proves a connection is refused when the
// script process is never reported within the read timeout.
func TestRelay_PeerCheck_HoldIsBounded(t *testing.T) {
	ar := newAnsweringRelayWithHold(t, "test-peer-hold-timeout", 300*time.Millisecond)
	start := time.Now()
	requireRefused(t, relayCall(ar.SocketPath(), "GET", "/api/v1/never", ""))
	assert.GreaterOrEqual(t, time.Since(start), 250*time.Millisecond, "the connection is held before it is refused")
	assert.Empty(t, ar.seen())
}

// TestRelay_PeerCheck_UnrecordableRootRefusesAll reports a process that has
// already exited and been waited for: nothing can be checked against it, so
// every connection is refused, even from the test process.
func TestRelay_PeerCheck_UnrecordableRootRefusesAll(t *testing.T) {
	gone := exec.Command("/bin/sh", writeTestScript(t, "exit 0\n")) // #nosec G204 -- test script
	require.NoError(t, gone.Run())
	ar := newAnsweringRelay(t, "test-peer-gone")
	ar.ScriptStarted(script.StartedProcess{PID: gone.Process.Pid})
	requireRefused(t, relayCall(ar.SocketPath(), "GET", "/api/v1/x", ""))
	assert.Empty(t, ar.seen())

	// A later report does not replace the first.
	ar.ScriptStarted(script.StartedProcess{PID: os.Getpid()})
	requireRefused(t, relayCall(ar.SocketPath(), "GET", "/api/v1/x", ""))
	assert.Empty(t, ar.seen())
}

// TestProcessRoot_PeerUID proves the peer's user id, read from the socket, must
// be the run's: the test process connecting to a real socket is served as a
// root running as itself, and refused when the run's account is another one.
func TestProcessRoot_PeerUID(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err := net.Dial("unix", sock)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	server := <-accepted
	require.NotNil(t, server)
	defer func() { _ = server.Close() }()

	pid, uid, err := peerCred(server)
	require.NoError(t, err)
	assert.Equal(t, os.Getpid(), pid)
	assert.Equal(t, os.Geteuid(), uid)

	self, err := newProcessRoot(script.StartedProcess{PID: os.Getpid()}, os.Geteuid())
	require.NoError(t, err)
	assert.NoError(t, self.admits(server, peerClockNow()))

	other, err := newProcessRoot(script.StartedProcess{PID: os.Getpid()}, os.Geteuid()+4242)
	require.NoError(t, err)
	assert.ErrorIs(t, other.admits(server, peerClockNow()), errPeerUID, "a peer running as another account is refused even inside the tree")

	_, err = newProcessRoot(script.StartedProcess{PID: os.Getpid()}, -1)
	assert.Error(t, err)
}
