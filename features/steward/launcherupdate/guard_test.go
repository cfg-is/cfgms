// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// testService stands in for the OS service manager (systemd, launchd, the
// SCM), which is an OS facility, not CFGMS code. It counts restarts and runs
// onRestart, which may play the part of a launcher that comes up.
type testService struct {
	mu        sync.Mutex
	restarts  int
	onRestart func(n int) error
}

func (s *testService) Restart(context.Context) error {
	s.mu.Lock()
	s.restarts++
	n := s.restarts
	s.mu.Unlock()
	if s.onRestart != nil {
		return s.onRestart(n)
	}
	return nil
}

func (s *testService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restarts
}

// lockedBuffer is a log writer that a guard running in another goroutine may
// write to while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// changeFixture is a launcher change as Place leaves it: the new launcher at
// the fixed path, the old one under launchers/previous/ and pending.json.
type changeFixture struct {
	p        Paths
	pending  Pending
	newBytes []byte
	oldBytes []byte
}

func newChangeFixture(t *testing.T, restartedAt time.Time) *changeFixture {
	t.Helper()
	ciReportOnFailure(t)
	f := &changeFixture{
		p: Paths{
			Root:         t.TempDir(),
			LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"),
			LauncherName: "cfgms-steward-launcher",
		},
		newBytes: []byte("new launcher bytes"),
		oldBytes: []byte("old launcher bytes"),
	}
	writeFile(t, f.p.LauncherPath, f.newBytes)
	writeFile(t, f.p.PreviousPath(), f.oldBytes)
	f.pending = Pending{
		Version:         "1.1.0",
		SHA256:          sha256Hex(f.newBytes),
		PreviousVersion: "1.0.0",
		PreviousSHA256:  sha256Hex(f.oldBytes),
		PlacedAt:        time.Now().Add(-time.Second),
		RestartedAt:     restartedAt,
	}
	if err := WritePending(f.p, f.pending); err != nil {
		t.Fatal(err)
	}
	trustDirs(t, f.p)
	return f
}

// trustDirs makes the launcher directories pass the guard's trusted-dir
// check (trustTestDir: 0755 on POSIX, a SYSTEM and Administrators ACL on
// Windows), whatever the umask or inherited ACL of the test run.
func trustDirs(t *testing.T, p Paths) {
	t.Helper()
	for _, dir := range trustedDirList(p) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		trustTestDir(t, dir)
	}
}

// trustedGuardExe writes a guard executable at root/versions/<rel> as the OS
// would start it (trustGuardExe).
func trustedGuardExe(t *testing.T, root, rel string) string {
	t.Helper()
	exe := filepath.Join(root, "versions", rel)
	writeFile(t, exe, []byte("guard"))
	trustGuardExe(t, root, exe)
	return exe
}

// trustGuardExe makes every directory from root/versions/ down to exe pass
// detachedjob.CheckTrustedDir (trustTestDir) and exe pass detachedjob.CheckTrustedFile
// (trustTestFile): on POSIX mode 0755 whatever the umask of the test run, on
// Windows owner Administrators and a SYSTEM and Administrators DACL whatever
// the test account and the inherited ACL.
func trustGuardExe(t *testing.T, root, exe string) {
	t.Helper()
	versions := filepath.Join(root, "versions")
	for dir := filepath.Dir(exe); ; dir = filepath.Dir(dir) {
		trustTestDir(t, dir)
		if dir == versions || len(dir) <= len(versions) {
			break
		}
	}
	trustTestFile(t, exe)
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o755); err != nil { //nolint:gosec // test executable fixture
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test temp path
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (f *changeFixture) guard(svc ServiceController, timeout time.Duration, log *lockedBuffer) *Guard {
	return &Guard{Paths: f.p, Service: svc, CommitTimeout: timeout, RespawnCommitTimeout: timeout,
		PollInterval: 10 * time.Millisecond, Log: log}
}

func requirePending(t *testing.T, p Paths) *Pending {
	t.Helper()
	got, err := ReadPending(p)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("pending.json is gone; the change must stay pending")
	}
	return got
}

func requireNoPending(t *testing.T, p Paths) {
	t.Helper()
	got, err := ReadPending(p)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("pending.json still holds %+v", *got)
	}
}

func requireResult(t *testing.T, p Paths, want State, version string) *Result {
	t.Helper()
	r, err := ReadResult(p)
	if err != nil {
		t.Fatal(err)
	}
	if r == nil || r.State != want || r.Version != version {
		t.Fatalf("result = %+v, want state %s version %s", r, want, version)
	}
	return r
}

func TestGuard_NoPendingChange_DoesNothing(t *testing.T) {
	p := Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "l"), LauncherName: "l"}
	if err := os.MkdirAll(p.Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	svc := &testService{}
	state, err := (&Guard{Paths: p, Service: svc}).Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil", state, err)
	}
	if svc.count() != 0 {
		t.Fatalf("restarts = %d, want 0", svc.count())
	}
}

func TestGuard_NoLaunchersDir_DoesNothing(t *testing.T) {
	p := Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "l"), LauncherName: "l"}
	svc := &testService{}
	state, err := (&Guard{Paths: p, Service: svc}).Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil", state, err)
	}
	if _, statErr := os.Stat(p.Dir()); statErr == nil {
		t.Fatal("the guard created the launchers directory")
	}
	if svc.count() != 0 {
		t.Fatalf("restarts = %d, want 0", svc.count())
	}
}

// TestGuard_FirstGuard_CommitsOnMarkerFromNewLauncher: the first guard records
// RestartedAt before it restarts, and a marker with the new launcher's hash
// written after the restart commits the change.
func TestGuard_FirstGuard_CommitsOnMarkerFromNewLauncher(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{}
	svc.onRestart = func(int) error {
		pending := requirePending(t, f.p)
		if pending.RestartedAt.IsZero() {
			t.Error("RestartedAt was not recorded before the restart")
		}
		return WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, Version: "v1.1.0", CommittedAt: time.Now()})
	}
	log := &lockedBuffer{}
	state, err := f.guard(svc, 10*time.Second, log).Run(context.Background())
	if state != StateCommitted || err != nil {
		t.Fatalf("Run = %q, %v; want committed; log:\n%s", state, err, log)
	}
	if svc.count() != 1 {
		t.Fatalf("restarts = %d, want 1", svc.count())
	}
	requireNoPending(t, f.p)
	requireResult(t, f.p, StateCommitted, "1.1.0")
	if !bytes.Equal(readFile(t, f.p.LauncherPath), f.newBytes) {
		t.Fatal("the committed launcher was replaced")
	}
	if !strings.Contains(log.String(), `launcher-guard: launcher "1.1.0" committed`) {
		t.Fatalf("log has no commit line:\n%s", log)
	}
}

// TestGuard_SecondGuardWhileOneRuns_DoesNothing: a guard that finds
// guard.lock held returns at once without a restart; the first one keeps the
// change pending when it is stopped.
func TestGuard_SecondGuardWhileOneRuns_DoesNothing(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	firstSvc := &testService{}
	restarted := make(chan struct{})
	firstSvc.onRestart = func(int) error { close(restarted); return nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		state State
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		s, err := f.guard(firstSvc, time.Hour, &lockedBuffer{}).Run(ctx)
		done <- outcome{s, err}
	}()
	select {
	case <-restarted:
	case <-time.After(10 * time.Second):
		t.Fatal("first guard never restarted the service")
	}

	secondSvc := &testService{}
	log := &lockedBuffer{}
	state, err := f.guard(secondSvc, time.Hour, log).Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("second Run = %q, %v; want \"\", nil", state, err)
	}
	if secondSvc.count() != 0 {
		t.Fatalf("second guard restarted the service %d times", secondSvc.count())
	}
	if !strings.Contains(log.String(), "another launcher guard is running") {
		t.Fatalf("second guard log:\n%s", log)
	}

	cancel()
	select {
	case o := <-done:
		if o.state != StatePending || !errors.Is(o.err, context.Canceled) {
			t.Fatalf("first Run after cancel = %q, %v; want pending, context.Canceled", o.state, o.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first guard did not stop on cancel")
	}
	if requirePending(t, f.p).RestartedAt.IsZero() {
		t.Fatal("RestartedAt lost; a re-spawned guard would restart again")
	}
	if firstSvc.count() != 1 {
		t.Fatalf("first guard restarts = %d, want 1", firstSvc.count())
	}
}

// TestGuard_LockHeldByAnotherProcessHandle_DoesNothing holds guard.lock through
// its own handle, as a guard in another process would.
func TestGuard_LockHeldByAnotherProcessHandle_DoesNothing(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	unlock, err := atomicfile.LockFile(context.Background(), f.p.GuardLockPath())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	svc := &testService{}
	state, err := f.guard(svc, time.Hour, &lockedBuffer{}).Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil", state, err)
	}
	if got := requirePending(t, f.p); !got.RestartedAt.IsZero() {
		t.Fatal("a guard without the lock changed pending.json")
	}
	if svc.count() != 0 {
		t.Fatalf("restarts = %d, want 0", svc.count())
	}
}

// TestGuard_RestoreFails_KeepsPendingAndErrors: when previous cannot be put
// back (missing, or not the bytes recorded), the fixed path keeps the new
// launcher, the change stays pending for a later guard and Run errors.
func TestGuard_RestoreFails_KeepsPendingAndErrors(t *testing.T) {
	cases := map[string]struct {
		breakPrevious func(t *testing.T, f *changeFixture)
		wantErr       error
	}{
		"previous missing": {
			breakPrevious: func(t *testing.T, f *changeFixture) {
				if err := os.Remove(f.p.PreviousPath()); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: os.ErrNotExist,
		},
		"previous has other bytes": {
			breakPrevious: func(t *testing.T, f *changeFixture) {
				writeFile(t, f.p.PreviousPath(), []byte("tampered previous launcher"))
			},
			wantErr: ErrHashMismatch,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newChangeFixture(t, time.Time{})
			tc.breakPrevious(t, f)
			svc := &testService{}
			log := &lockedBuffer{}
			state, err := f.guard(svc, 50*time.Millisecond, log).Run(context.Background())
			if state != StatePending || !errors.Is(err, tc.wantErr) {
				t.Fatalf("Run = %q, %v; want pending and %v; log:\n%s", state, err, tc.wantErr, log)
			}
			requirePending(t, f.p)
			if r, _ := ReadResult(f.p); r != nil {
				t.Fatalf("result written for a change that did not end: %+v", *r)
			}
			if !bytes.Equal(readFile(t, f.p.LauncherPath), f.newBytes) {
				t.Fatal("fixed path changed although the restore failed")
			}
			if _, statErr := os.Stat(f.p.IncomingPath()); statErr == nil {
				t.Fatal("incoming temp file left next to the fixed path")
			}
			if svc.count() != 1 {
				t.Fatalf("restarts = %d, want only the first restart", svc.count())
			}
			if !strings.Contains(log.String(), "the change stays pending") {
				t.Fatalf("log has no restore failure line:\n%s", log)
			}
		})
	}
}

// TestGuard_RespawnedGuard_CommitsOnEarlierMarker: a re-spawned guard (the
// first one was lost after the restart) commits on a marker the new launcher
// wrote after PlacedAt, without restarting the service.
func TestGuard_RespawnedGuard_CommitsOnEarlierMarker(t *testing.T) {
	f := newChangeFixture(t, time.Now().Add(-500*time.Millisecond))
	if err := WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: time.Now().Add(-100 * time.Millisecond)}); err != nil {
		t.Fatal(err)
	}
	svc := &testService{}
	state, err := f.guard(svc, 10*time.Second, &lockedBuffer{}).Run(context.Background())
	if state != StateCommitted || err != nil {
		t.Fatalf("Run = %q, %v; want committed", state, err)
	}
	if svc.count() != 0 {
		t.Fatalf("re-spawned guard restarted the service %d times", svc.count())
	}
	requireNoPending(t, f.p)
	requireResult(t, f.p, StateCommitted, "1.1.0")
}

func TestGuard_Defaults(t *testing.T) {
	g := &Guard{}
	g.defaults()
	if g.CommitTimeout != 3*time.Minute || g.RespawnCommitTimeout != 10*time.Minute ||
		g.PollInterval != time.Second || g.Now == nil || g.Log == nil {
		t.Fatalf("defaults = %+v", g)
	}
}

// TestGuard_MarkerAtRestartTime_Counts: a marker stamped with the very restart
// time counts (a coarse clock can give both the same value).
func TestGuard_MarkerAtRestartTime_Counts(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{}
	svc.onRestart = func(int) error {
		pending := requirePending(t, f.p)
		return WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: pending.RestartedAt})
	}
	state, err := f.guard(svc, 10*time.Second, &lockedBuffer{}).Run(context.Background())
	if state != StateCommitted || err != nil {
		t.Fatalf("Run = %q, %v; want committed", state, err)
	}
}

// TestGuard_ChangeCancelledOrReplaced_DoesNotAct: when pending.json is gone or
// names another change by the time the guard would commit or roll back, the
// guard leaves everything as it is.
func TestGuard_ChangeCancelledOrReplaced_DoesNotAct(t *testing.T) {
	other := Pending{Version: "1.2.0", SHA256: sha256Hex([]byte("another launcher")),
		PreviousSHA256: sha256Hex([]byte("x")), PlacedAt: time.Now()}
	cases := map[string]func(t *testing.T, f *changeFixture) error{
		"cancelled while waiting": func(t *testing.T, f *changeFixture) error {
			return RemovePending(f.p)
		},
		"replaced while waiting": func(t *testing.T, f *changeFixture) error {
			return WritePending(f.p, other)
		},
		"replaced after the marker came": func(t *testing.T, f *changeFixture) error {
			if err := WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: time.Now().Add(time.Millisecond)}); err != nil {
				return err
			}
			return WritePending(f.p, other)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newChangeFixture(t, time.Time{})
			svc := &testService{}
			svc.onRestart = func(int) error { return change(t, f) }
			log := &lockedBuffer{}
			state, err := f.guard(svc, 100*time.Millisecond, log).Run(context.Background())
			if state != "" || err != nil {
				t.Fatalf("Run = %q, %v; want \"\", nil; log:\n%s", state, err, log)
			}
			if !strings.Contains(log.String(), "change cancelled or replaced") {
				t.Fatalf("log:\n%s", log)
			}
			if !bytes.Equal(readFile(t, f.p.LauncherPath), f.newBytes) {
				t.Fatal("the guard touched the fixed path")
			}
			if r, _ := ReadResult(f.p); r != nil {
				t.Fatalf("result written: %+v", *r)
			}
			if svc.count() != 1 {
				t.Fatalf("restarts = %d, want 1", svc.count())
			}
		})
	}
}

// TestGuard_LogQuotesUntrustedValues: the version from pending.json is logged
// quoted, so a crafted value cannot forge a log line.
func TestGuard_LogQuotesUntrustedValues(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	f.pending.Version = "1.1.0\nlauncher-guard: forged"
	if err := WritePending(f.p, f.pending); err != nil {
		t.Fatal(err)
	}
	svc := &testService{}
	svc.onRestart = func(int) error {
		return WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: time.Now().Add(time.Millisecond)})
	}
	log := &lockedBuffer{}
	if _, err := f.guard(svc, 10*time.Second, log).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), "\nlauncher-guard: forged") {
		t.Fatalf("raw newline from pending.json reached the log:\n%s", log)
	}
}
