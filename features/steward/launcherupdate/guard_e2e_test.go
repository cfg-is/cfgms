// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// End-to-end guard tests: the real launcher (built from
// cmd/cfgms-steward-launcher) runs under a service runner from a temporary
// fixed path and supervises a small real steward stand-in. The service runner
// uses POSIX process groups, so they build on Linux and macOS. The Windows
// mechanism (rename-aside, SCM restart, scheduled-task guard) has its own
// real-mechanism tests in *_windows_test.go; a Windows end-to-end run comes
// separately.

//go:build !windows

package launcherupdate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const launcherPkg = "../../../cmd/cfgms-steward-launcher"

// launcherService stands in for systemd: it runs the binary at the fixed path
// as `run --root <root> ...` in its own process group, and Restart kills that
// group (launcher and steward, as KillMode=control-group does) and starts the
// fixed path again.
type launcherService struct {
	p        Paths
	certDir  string
	logPath  string
	mu       sync.Mutex
	cmd      *exec.Cmd
	exited   chan struct{}
	restarts int
}

func newLauncherService(t *testing.T, p Paths) *launcherService {
	t.Helper()
	s := &launcherService{p: p, certDir: t.TempDir(), logPath: filepath.Join(t.TempDir(), "service.log")}
	t.Cleanup(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stopLocked()
	})
	return s
}

// start starts the service without counting a restart (boot).
func (s *launcherService) start(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.startLocked(); err != nil {
		t.Fatal(err)
	}
}

func (s *launcherService) Restart(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.restarts++
	s.stopLocked()
	return s.startLocked()
}

func (s *launcherService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restarts
}

func (s *launcherService) startLocked() error {
	logFile, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	// #nosec G204 -- test: the binary at the temp fixed path with fixed arguments.
	cmd := exec.Command(s.p.LauncherPath, "run",
		"--root", s.p.Root,
		"--startup-window", "300ms",
		"--cert-store-dir", s.certDir)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	setParentDeathSignal(cmd.SysProcAttr)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		_ = logFile.Close()
		close(exited)
	}()
	s.cmd, s.exited = cmd, exited
	return nil
}

func (s *launcherService) stopLocked() {
	if s.cmd == nil {
		return
	}
	_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
	<-s.exited
	s.cmd = nil
}

func (s *launcherService) log() string {
	data, _ := os.ReadFile(s.logPath)
	return string(data)
}

// e2eFixture is an installed launcher root: steward v1 (fakeproc, which
// stays up) as current, the old launcher (version 1.0.0) at the fixed path.
type e2eFixture struct {
	p        Paths
	svc      *launcherService
	oldBytes []byte
}

func newE2EFixture(t *testing.T) *e2eFixture {
	t.Helper()
	p := Paths{
		Root:         t.TempDir(),
		LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"),
		LauncherName: "cfgms-steward-launcher",
	}
	steward := buildBinary(t, "fakeproc", "./testdata/fakeproc", "")
	writeFile(t, filepath.Join(p.Root, "versions", "v1", "cfgms-steward"), readFile(t, steward))
	if err := os.WriteFile(filepath.Join(p.Root, "state.json"), []byte(`{"current":"v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	old := readFile(t, buildBinary(t, "launcher-1.0.0", launcherPkg, "1.0.0"))
	writeFile(t, p.LauncherPath, old)
	return &e2eFixture{p: p, svc: newLauncherService(t, p), oldBytes: old}
}

// place does what Place does: previous copy, new launcher at the fixed path,
// pending.json. restartedAt set means a guard already restarted the service.
func (f *e2eFixture) place(t *testing.T, newLauncher string, restartedAt time.Time) Pending {
	t.Helper()
	writeFile(t, f.p.PreviousPath(), f.oldBytes)
	newHash, err := FileSHA256(newLauncher)
	if err != nil {
		t.Fatal(err)
	}
	if err := putAtFixedPath(f.p, newLauncher, newHash); err != nil {
		t.Fatal(err)
	}
	pending := Pending{
		Version:         "1.1.0",
		SHA256:          newHash,
		PreviousVersion: "1.0.0",
		PreviousSHA256:  sha256Hex(f.oldBytes),
		PlacedAt:        time.Now(),
		RestartedAt:     restartedAt,
	}
	if err := WritePending(f.p, pending); err != nil {
		t.Fatal(err)
	}
	trustDirs(t, f.p)
	return pending
}

func (f *e2eFixture) run(t *testing.T, timeout time.Duration) (State, string, error) {
	t.Helper()
	log := &lockedBuffer{}
	g := &Guard{Paths: f.p, Service: f.svc, CommitTimeout: timeout, PollInterval: 20 * time.Millisecond, Log: log}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+30*time.Second)
	defer cancel()
	state, err := g.Run(ctx)
	return state, log.String() + "\n--- service log ---\n" + f.svc.log(), err
}

// TestGuardE2E_RealNewLauncher_Commits (i): the guard restarts the service,
// the real new launcher brings the steward up and writes the commit marker
// with its own hash, and the change is committed.
func TestGuardE2E_RealNewLauncher_Commits(t *testing.T) {
	f := newE2EFixture(t)
	f.svc.start(t) // the old launcher runs
	newLauncher := buildBinary(t, "launcher-1.1.0", launcherPkg, "1.1.0")
	pending := f.place(t, newLauncher, time.Time{})

	state, logs, err := f.run(t, 30*time.Second)
	if state != StateCommitted || err != nil {
		t.Fatalf("Run = %q, %v; want committed\n%s", state, err, logs)
	}
	c, err := ReadCommit(f.p)
	if err != nil || c == nil {
		t.Fatalf("commit marker = %v, %v", c, err)
	}
	if c.SHA256 != pending.SHA256 || c.Version != "v1.1.0" {
		t.Fatalf("commit marker = %+v, want the new launcher's hash %s and version v1.1.0", *c, pending.SHA256)
	}
	requireNoPending(t, f.p)
	requireResult(t, f.p, StateCommitted, "1.1.0")
	if f.svc.count() != 1 {
		t.Fatalf("restarts = %d, want 1", f.svc.count())
	}
	if !bytes.Equal(readFile(t, f.p.LauncherPath), readFile(t, newLauncher)) {
		t.Fatal("the committed launcher is not at the fixed path")
	}
}

// TestGuardE2E_LauncherThatCannotStart_RollsBack (ii): a "launcher" that
// exits 1 at once never commits; the guard puts the old launcher back byte
// for byte and restarts the service.
func TestGuardE2E_LauncherThatCannotStart_RollsBack(t *testing.T) {
	f := newE2EFixture(t)
	f.svc.start(t)
	broken := buildBinary(t, "fakeproc", "./testdata/fakeproc", "")
	f.place(t, broken, time.Time{})

	state, logs, err := f.run(t, 1500*time.Millisecond)
	if state != StateRolledBack || err != nil {
		t.Fatalf("Run = %q, %v; want rolled_back\n%s", state, err, logs)
	}
	if !bytes.Equal(readFile(t, f.p.LauncherPath), f.oldBytes) {
		t.Fatal("the previous launcher is not back at the fixed path byte for byte")
	}
	if f.svc.count() != 2 {
		t.Fatalf("restarts = %d, want 2 (change, then rollback)", f.svc.count())
	}
	requireNoPending(t, f.p)
	r := requireResult(t, f.p, StateRolledBack, "1.1.0")
	if !strings.Contains(r.Reason, "no commit marker") {
		t.Fatalf("reason = %q", r.Reason)
	}
	if !strings.Contains(logs, "previous launcher restored at the fixed path") {
		t.Fatalf("guard log has no restore line:\n%s", logs)
	}
}

// TestGuardE2E_RespawnedGuard_CommitsWithoutRestart (iv): after a reboot the
// service already runs the new launcher; a re-spawned guard restarts nothing,
// its wait starts at its own start (RestartedAt is an hour old), and it
// commits when the marker comes.
func TestGuardE2E_RespawnedGuard_CommitsWithoutRestart(t *testing.T) {
	f := newE2EFixture(t)
	newLauncher := buildBinary(t, "launcher-1.1.0", launcherPkg, "1.1.0")
	pending := f.place(t, newLauncher, time.Now().Add(-time.Hour))
	f.svc.start(t) // boot: the new launcher starts

	state, logs, err := f.run(t, 30*time.Second)
	if state != StateCommitted || err != nil {
		t.Fatalf("Run = %q, %v; want committed\n%s", state, err, logs)
	}
	if f.svc.count() != 0 {
		t.Fatalf("re-spawned guard restarted the service %d times", f.svc.count())
	}
	c, err := ReadCommit(f.p)
	if err != nil || c == nil || c.SHA256 != pending.SHA256 {
		t.Fatalf("commit marker = %+v, %v; want the new launcher's hash", c, err)
	}
	requireNoPending(t, f.p)
	requireResult(t, f.p, StateCommitted, "1.1.0")
}

// TestGuardE2E_SecondGuardWhileFirstWaits_DoesNothing (iii): while one guard
// waits for the real launcher, a second guard returns at once without a
// restart, and the first still commits.
func TestGuardE2E_SecondGuardWhileFirstWaits_DoesNothing(t *testing.T) {
	f := newE2EFixture(t)
	f.svc.start(t)
	newLauncher := buildBinary(t, "launcher-1.1.0", launcherPkg, "1.1.0")
	f.place(t, newLauncher, time.Time{})

	type outcome struct {
		state State
		err   error
		logs  string
	}
	done := make(chan outcome, 1)
	go func() {
		s, logs, err := f.run(t, 30*time.Second)
		done <- outcome{s, err, logs}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for f.svc.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("first guard never restarted the service")
		}
		time.Sleep(5 * time.Millisecond)
	}
	second := &Guard{Paths: f.p, Service: f.svc, CommitTimeout: time.Second, Log: &lockedBuffer{}}
	state, err := second.Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("second Run = %q, %v; want \"\", nil", state, err)
	}
	o := <-done
	if o.state != StateCommitted || o.err != nil {
		t.Fatalf("first Run = %q, %v; want committed\n%s", o.state, o.err, o.logs)
	}
	if f.svc.count() != 1 {
		t.Fatalf("restarts = %d, want only the first guard's", f.svc.count())
	}
}

// TestGuardE2E_RestoreFails_KeepsPending (v): with previous gone the guard
// cannot roll back; the change stays pending and Run errors.
func TestGuardE2E_RestoreFails_KeepsPending(t *testing.T) {
	f := newE2EFixture(t)
	f.svc.start(t)
	broken := buildBinary(t, "fakeproc", "./testdata/fakeproc", "")
	f.place(t, broken, time.Time{})
	if err := os.Remove(f.p.PreviousPath()); err != nil {
		t.Fatal(err)
	}
	state, logs, err := f.run(t, 1*time.Second)
	if state != StatePending || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Run = %q, %v; want pending and a not-exist error\n%s", state, err, logs)
	}
	got := requirePending(t, f.p)
	if got.RestartedAt.IsZero() {
		t.Fatal("RestartedAt lost; a later guard would restart again")
	}
	if !bytes.Equal(readFile(t, f.p.LauncherPath), readFile(t, broken)) {
		t.Fatal("fixed path changed although the restore failed")
	}
}
