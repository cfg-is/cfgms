// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package scriptrelay

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// testIDCounter guarantees each execution ID minted within a single test
// binary is distinct.
var testIDCounter int64

// uniqueExecID returns a process-unique execution ID derived from base. The
// socket directory name is random, so the ID no longer affects the socket path;
// it stays unique so event attribution in concurrent test binaries is distinct.
func uniqueExecID(base string) string {
	return fmt.Sprintf("%s-%d-%d", base, os.Getpid(), atomic.AddInt64(&testIDCounter, 1))
}

// newTestRelay creates a Relay for testing. It captures published events and
// returns a thread-safe accessor function for reading them. The relay serves a
// script that runs as the steward's own account, and the test process is
// reported as the script's root process, so the test's own connections are
// those of the script.
func newTestRelay(t *testing.T, executionID string) (*Relay, func() []cpTypes.Event) {
	t.Helper()
	r, events := newUnstartedTestRelay(t, executionID, nil)
	r.ScriptStarted(script.StartedProcess{PID: os.Getpid()})
	return r, events
}

// newUnstartedTestRelay is newTestRelay for a script that runs as runAs, with
// no script process reported yet.
func newUnstartedTestRelay(t *testing.T, executionID string, runAs *script.ExecutionUser) (*Relay, func() []cpTypes.Event) {
	t.Helper()
	var mu sync.Mutex
	var events []cpTypes.Event

	publish := func(_ context.Context, event *cpTypes.Event) {
		mu.Lock()
		events = append(events, *event)
		mu.Unlock()
	}

	r, err := NewRelay(executionID, "steward-1", runAs, publish, logging.NewNoopLogger())
	require.NoError(t, err)
	getEvents := func() []cpTypes.Event {
		mu.Lock()
		defer mu.Unlock()
		out := make([]cpTypes.Event, len(events))
		copy(out, events)
		return out
	}
	return r, getEvents
}

// statUID returns the owning UID of path via the underlying syscall.Stat_t.
func statUID(t *testing.T, path string) uint32 {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok, "expected *syscall.Stat_t for %s", path)
	return st.Uid
}

// TestRelay_SocketCreation verifies that Start creates a 0700 directory and
// 0600 socket owned by the steward process user, and that Stop removes them
// (AC1 — socket lifecycle and ownership).
func TestRelay_SocketCreation(t *testing.T) {
	execID := uniqueExecID("test-exec-socket")
	r, _ := newTestRelay(t, execID)

	sockPath := r.SocketPath()
	require.NotEmpty(t, sockPath)

	sockDir := filepath.Dir(sockPath)
	assert.True(t, strings.HasPrefix(filepath.Base(sockDir), "cfgms-"+execIDLabel(execID)+"-"),
		"socket directory %q must be labelled with the execution ID", sockDir)

	// Directory must exist with mode 0700.
	dirInfo, err := os.Stat(sockDir)
	require.NoError(t, err, "socket directory must exist")
	assert.Equal(t, os.FileMode(0700), dirInfo.Mode().Perm(), "socket directory must be 0700")

	// Socket file must exist with mode 0600.
	sockInfo, err := os.Stat(sockPath)
	require.NoError(t, err, "socket file must exist")
	assert.Equal(t, os.FileMode(0600), sockInfo.Mode().Perm(), "socket file must be 0600")

	// Directory and socket must be owned by the steward process user.
	wantUID := uint32(os.Geteuid())
	assert.Equal(t, wantUID, statUID(t, sockDir), "socket directory must be owned by the steward process user")
	assert.Equal(t, wantUID, statUID(t, sockPath), "socket file must be owned by the steward process user")

	// Stop must remove both the socket and the directory.
	r.Stop()
	_, err = os.Stat(sockDir)
	assert.True(t, os.IsNotExist(err), "socket directory must be removed after Stop")
}

// shareUser returns an account the test process may give its files to: as
// root an unprivileged UID (65534), else the test user itself.
func shareUser(t *testing.T) *script.ExecutionUser {
	t.Helper()
	if os.Geteuid() == 0 {
		return &script.ExecutionUser{Name: "nobody", UID: 65534, GID: 65534}
	}
	return &script.ExecutionUser{Name: "cfgms-test", UID: os.Geteuid(), GID: os.Getegid()}
}

// TestRelay_SocketCreation_SharedWithUser verifies that for a logged_in_user
// script the socket is the user's (mode 0600) inside a directory that stays the
// steward's with mode 0711: the user reaches the socket by its path but can
// neither list the directory nor replace the socket, and no other account can
// connect.
func TestRelay_SocketCreation_SharedWithUser(t *testing.T) {
	runAs := shareUser(t)
	r, _ := newUnstartedTestRelay(t, uniqueExecID("test-exec-user"), runAs)
	defer r.Stop()

	sockPath := r.SocketPath()
	sockDir := filepath.Dir(sockPath)
	for path, want := range map[string]struct {
		owner uint32
		mode  os.FileMode
	}{
		sockDir:  {uint32(os.Geteuid()), 0o711},
		sockPath: {uint32(runAs.UID), 0o600},
	} {
		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.Equal(t, want.mode, info.Mode().Perm(), "mode of %s", path)
		assert.Equal(t, want.owner, statUID(t, path), "owner of %s", path)
	}
}

// TestNewRelay_ForeignUserFails verifies NewRelay returns an error (rather
// than silently producing a socket the script cannot reach) when the socket
// cannot be given to the script user, and leaves no directory behind. As
// non-root, giving a file to another account is denied by the kernel.
func TestNewRelay_ForeignUserFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: a file can be given to any account, cannot exercise the failure path")
	}

	// The relay puts its socket directory in os.TempDir(). The reachability check
	// refuses a temporary directory the script user cannot search before the
	// ownership change is tried, and a CI or container TMPDIR is often private
	// (for example under a 0700 home). Point TMPDIR at a fresh directory that
	// any account can search, so this test reaches the ownership change it is
	// about on every host.
	useSearchableTempDir(t)

	publish := func(_ context.Context, _ *cpTypes.Event) {}
	execID := uniqueExecID("test-exec-baduser")
	before, beforeErr := filepath.Glob(filepath.Join(os.TempDir(), "cfgms-"+execIDLabel(execID)+"-*"))
	require.NoError(t, beforeErr)
	_, err := NewRelay(execID, "steward-1", &script.ExecutionUser{Name: "x", UID: 65533, GID: 65533}, publish, logging.NewNoopLogger())
	require.Error(t, err, "NewRelay must fail when the socket cannot be given to the script user")
	assert.Contains(t, err.Error(), "give socket")

	pattern := filepath.Join(os.TempDir(), "cfgms-"+execIDLabel(execID)+"-*")
	matches, globErr := filepath.Glob(pattern)
	require.NoError(t, globErr)
	assert.Equal(t, before, matches, "socket directory must be removed after a failed ownership change")
}

// TestRelay_RequestResponseCycle tests the full steward-side relay lifecycle:
// script connects, sends HTTP request, relay publishes event, response is
// delivered, script receives HTTP response.
func TestRelay_RequestResponseCycle(t *testing.T) {
	execID := uniqueExecID("test-exec-cycle")
	r, capturedEvents := newTestRelay(t, execID)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r.Start(ctx)
	defer r.Stop()

	// Act as the script would: connect and send an HTTP request.
	var wg sync.WaitGroup
	wg.Add(1)
	var gotResponseBody, gotContentType string
	go func() {
		defer wg.Done()

		conn, err := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
		if err != nil {
			t.Errorf("dial relay socket: %v", err)
			return
		}
		defer func() { _ = conn.Close() }()

		// Write a minimal HTTP GET request.
		_, _ = fmt.Fprintf(conn, "GET /api/v1/runs HTTP/1.1\r\nHost: cfgms\r\nConnection: close\r\n\r\n")

		// Read back the HTTP response.
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Errorf("read relay response: %v", err)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		gotResponseBody = string(b)
		gotContentType = resp.Header.Get("Content-Type")
	}()

	// Wait for the relay to publish an event, then inject a response.
	var event cpTypes.Event
	require.Eventually(t, func() bool {
		events := capturedEvents()
		if len(events) == 0 {
			return false
		}
		event = events[0]
		return true
	}, 3*time.Second, 50*time.Millisecond, "relay must publish EventRelayRequest")

	assert.Equal(t, cpTypes.EventRelayRequest, event.Type)
	assert.Equal(t, execID, event.Details["execution_id"])
	assert.Equal(t, "GET", event.Details["method"])
	assert.Equal(t, "/api/v1/runs", event.Details["path"])

	// Deliver the response command.
	responseCmd := &cpTypes.Command{
		ID:        "cmd-relay-1",
		Type:      cpTypes.CommandRelayResponse,
		StewardID: "steward-1",
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"execution_id": execID,
			"sequence":     float64(1),
			"status":       float64(200),
			"headers":      map[string]interface{}{"Content-Type": "application/json"},
			"body":         cpTypes.EncodeRelayBody([]byte(`{"ok":true}`)),
		},
	}
	r.DeliverRelayResponse(responseCmd)

	wg.Wait()
	assert.Equal(t, `{"ok":true}`, gotResponseBody)
	assert.Equal(t, "application/json", gotContentType)
}

// TestRelay_StopCancelsWaiting verifies that Stop unblocks a relay goroutine
// waiting for a response.
func TestRelay_StopCancelsWaiting(t *testing.T) {
	execID := uniqueExecID("test-exec-stop")
	r, events := newTestRelay(t, execID)

	ctx := context.Background()
	r.Start(ctx)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprintf(conn, "GET /api/v1/runs HTTP/1.1\r\nHost: cfgms\r\nConnection: close\r\n\r\n")
		resp, _ := http.ReadResponse(bufio.NewReader(conn), nil)
		if resp != nil {
			_ = resp.Body.Close()
			// Expect 503 or similar when relay is stopped mid-flight.
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		}
	}()

	// The request event is published once the relay waits for the answer.
	waitForEvents(t, events, 1)
	r.Stop()
	wg.Wait()
}

// TestRelay_ExecutionIDInEvent verifies the execution_id in the event Details
// matches the relay's bound execution_id (never from the request body).
func TestRelay_ExecutionIDInEvent(t *testing.T) {
	execID := uniqueExecID("bound-exec-id")
	r, capturedEvents := newTestRelay(t, execID)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r.Start(ctx)
	defer r.Stop()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, _ := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
		if conn == nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprintf(conn, "GET /api/v1/runs HTTP/1.1\r\nHost: cfgms\r\nConnection: close\r\n\r\n")
		// Drain response so the goroutine exits cleanly.
		resp, _ := http.ReadResponse(bufio.NewReader(conn), nil)
		if resp != nil {
			_ = resp.Body.Close()
		}
	}()

	// Wait for event then inject response.
	require.Eventually(t, func() bool {
		return len(capturedEvents()) > 0
	}, 2*time.Second, 20*time.Millisecond)

	event := capturedEvents()[0]
	// execution_id in event must be the relay's bound ID, not anything from the request.
	assert.Equal(t, execID, event.Details["execution_id"])

	r.DeliverRelayResponse(&cpTypes.Command{
		ID:        "resp-1",
		Type:      cpTypes.CommandRelayResponse,
		StewardID: "steward-1",
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"execution_id": execID,
			"sequence":     float64(1),
			"status":       float64(200),
			"headers":      map[string]interface{}{},
			"body":         cpTypes.EncodeRelayBody([]byte(`{}`)),
		},
	})

	wg.Wait()
}

// TestNewRelay_IgnoresPlantedPredictablePath verifies a directory (or symlink)
// planted at the old predictable path is never used: the socket lives in a
// fresh directory and the planted one stays untouched.
func TestNewRelay_IgnoresPlantedPredictablePath(t *testing.T) {
	execID := uniqueExecID("test-exec-planted")
	planted := filepath.Join(os.TempDir(), "cfgms-"+execID)
	require.NoError(t, os.Mkdir(planted, 0777))
	t.Cleanup(func() { _ = os.RemoveAll(planted) })

	r, _ := newTestRelay(t, execID)
	r.Start(context.Background())
	defer r.Stop()

	assert.NotEqual(t, planted, filepath.Dir(r.SocketPath()))
	entries, err := os.ReadDir(planted)
	require.NoError(t, err)
	assert.Empty(t, entries, "planted directory must not receive the socket")
}

func TestCheckPrivateDir(t *testing.T) {
	base := t.TempDir()

	good := filepath.Join(base, "good")
	require.NoError(t, os.Mkdir(good, 0700))
	require.NoError(t, os.Chmod(good, 0700))
	assert.NoError(t, checkPrivateDir(good))

	loose := filepath.Join(base, "loose")
	require.NoError(t, os.Mkdir(loose, 0700))
	require.NoError(t, os.Chmod(loose, 0755))
	assert.Error(t, checkPrivateDir(loose), "mode other than 0700 must be refused")

	link := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(good, link))
	assert.Error(t, checkPrivateDir(link), "symlink must be refused")

	file := filepath.Join(base, "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))
	assert.Error(t, checkPrivateDir(file), "non-directory must be refused")

	assert.Error(t, checkPrivateDir(filepath.Join(base, "missing")))

	// A directory owned by another user is refused (needs root to create).
	if os.Getuid() == 0 {
		other := filepath.Join(base, "other")
		require.NoError(t, os.Mkdir(other, 0700))
		require.NoError(t, os.Chown(other, 12345, -1))
		assert.Error(t, checkPrivateDir(other), "foreign-owned directory must be refused")
	}
}

// TestSocketPathFitsMacOSLimit verifies the socket path for a UUID execution ID
// under a macOS-length temp base stays below the 104-byte sun_path limit.
func TestSocketPathFitsMacOSLimit(t *testing.T) {
	const macTmp = "/var/folders/zz/abcdefghijklmnopqrstuvwxyz012345/T" // 49 bytes
	const randSuffix = "4294967295"                                     // max os.MkdirTemp suffix
	execID := "123e4567-e89b-12d3-a456-426614174000"
	path := macTmp + "/cfgms-" + execIDLabel(execID) + "-" + randSuffix + "/api.sock"
	assert.Less(t, len(path), 104)
}

// TestSocketDir_TraversalExecID verifies a traversal-shaped execution ID still
// yields a socket directory directly under the temp root.
func TestSocketDir_TraversalExecID(t *testing.T) {
	r, _ := newTestRelay(t, "../"+uniqueExecID("trav"))
	defer r.Stop()
	assert.Equal(t, filepath.Clean(os.TempDir()), filepath.Dir(filepath.Dir(r.SocketPath())))
}

// useSearchableTempDir sets TMPDIR for the test to a new 0755 directory in /tmp,
// removed at cleanup. It skips the test when /tmp itself is not searchable by
// other accounts, since no such directory can then be made.
func useSearchableTempDir(t *testing.T) {
	t.Helper()
	info, err := os.Stat("/tmp")
	if err != nil || info.Mode().Perm()&0o001 == 0 {
		t.Skip("/tmp is not searchable by other accounts on this host")
	}
	dir, err := os.MkdirTemp("/tmp", "cfgms-relay-test-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, os.Chmod(dir, 0o755))
	t.Setenv("TMPDIR", dir)
}
