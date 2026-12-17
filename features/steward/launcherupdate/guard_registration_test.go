// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// These tests show when a guard removes the OS registration that starts it
// (ADR-013 Amendment 1, point 6): only once no pending.json is left, and
// never while the change stays pending or another guard owns it.

package launcherupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// testRegistration stands in for the OS registration of the guard (a systemd
// unit, a LaunchDaemon), which is an OS facility, not CFGMS code. It counts
// removals, runs onRemove (which may inspect the launcher files at that
// moment) and returns err.
type testRegistration struct {
	mu       sync.Mutex
	removes  int
	err      error
	onRemove func()
}

func (r *testRegistration) Remove(context.Context) error {
	r.mu.Lock()
	r.removes++
	r.mu.Unlock()
	if r.onRemove != nil {
		r.onRemove()
	}
	return r.err
}

func (r *testRegistration) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.removes
}

func (f *changeFixture) registeredGuard(svc ServiceController, timeout time.Duration, reg *testRegistration) (*Guard, *lockedBuffer) {
	log := &lockedBuffer{}
	g := f.guard(svc, timeout, log)
	g.Registration = reg
	return g, log
}

func requireRemoves(t *testing.T, reg *testRegistration, want int, log *lockedBuffer) {
	t.Helper()
	if got := reg.count(); got != want {
		t.Fatalf("registration removed %d times, want %d; log:\n%s", got, want, log)
	}
}

func TestGuard_NoPending_RemovesRegistration(t *testing.T) {
	p := Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "l"), LauncherName: "l"}
	if err := os.MkdirAll(p.Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	reg := &testRegistration{}
	log := &lockedBuffer{}
	state, err := (&Guard{Paths: p, Service: &testService{}, Registration: reg, Log: log}).Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil", state, err)
	}
	requireRemoves(t, reg, 1, log)
}

func TestGuard_NoLaunchersDir_RemovesRegistration(t *testing.T) {
	p := Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "l"), LauncherName: "l"}
	reg := &testRegistration{}
	log := &lockedBuffer{}
	state, err := (&Guard{Paths: p, Service: &testService{}, Registration: reg, Log: log}).Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil", state, err)
	}
	requireRemoves(t, reg, 1, log)
	if _, statErr := os.Stat(p.Dir()); statErr == nil {
		t.Fatal("the guard created the launchers directory")
	}
}

// TestGuard_ChangeAppearsWhileRegistrationIsRemoved: a guard that found no
// launchers directory removes its registration; when a placement created the
// directory and pending.json meanwhile (its Spawn saw this guard still
// running), the guard has no registration any more and must not act on that
// change: it exits successfully, holding nothing, and leaves the change, its
// pending.json untouched, to the placement, which spawns a registered guard.
func TestGuard_ChangeAppearsWhileRegistrationIsRemoved(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	aside := filepath.Join(t.TempDir(), "launchers")
	if err := os.Rename(f.p.Dir(), aside); err != nil {
		t.Fatal(err)
	}
	reg := &testRegistration{onRemove: func() {
		// The placement lands while the registration is being removed.
		if _, err := os.Stat(aside); err == nil {
			if err := os.Rename(aside, f.p.Dir()); err != nil {
				t.Error(err)
			}
		}
	}}
	svc := &testService{}
	g, log := f.registeredGuard(svc, 10*time.Second, reg)
	state, err := g.Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil (a successful exit); log:\n%s", state, err, log)
	}
	if GuardExitStatus(err) != 0 {
		t.Fatal("the guard must exit successfully, so neither systemd nor launchd starts it again")
	}
	if svc.count() != 0 {
		t.Fatalf("service restarted %d times by a guard without a registration", svc.count())
	}
	if got := requirePending(t, f.p); !got.RestartedAt.IsZero() {
		t.Fatal("a guard without a registration took the change")
	}
	requireRemoves(t, reg, 1, log)
	if held, err := guardLockHeld(context.Background(), f.p); err != nil || held {
		t.Fatalf("guard.lock held = %v, %v after the guard exited", held, err)
	}
}

// TestGuard_ChangeAppearsWhileRegistrationIsRemoved_PlacementSpawnsRegisteredGuard:
// the whole race. A placement lands while a guard that found no launchers
// directory removes its registration; the placement's Spawn sees that guard
// running (ErrGuardRunning). The guard exits without acting, guard.lock is
// free, and the placement spawns again, which in production registers the
// guard (unit or LaunchDaemon) before it starts it.
func TestGuard_ChangeAppearsWhileRegistrationIsRemoved_PlacementSpawnsRegisteredGuard(t *testing.T) {
	wait, poll := runningGuardWait, runningGuardPoll
	runningGuardWait, runningGuardPoll = 10*time.Second, 10*time.Millisecond
	t.Cleanup(func() { runningGuardWait, runningGuardPoll = wait, poll })

	f := newPlaceFixture(t)
	var guardExited atomic.Bool
	firstSpawn := make(chan struct{})
	sp := &recordingSpawner{onSpawn: func(n int) error {
		// Read the old guard's state before firstSpawn is closed: closing it
		// lets the guard return and the test mark it exited, which must not
		// turn this first spawn into a success.
		oldGuardRuns := !guardExited.Load()
		if n == 1 {
			close(firstSpawn)
		}
		if oldGuardRuns {
			return ErrGuardRunning // the old guard (its unit) still runs
		}
		return nil
	}}
	placeErr := make(chan error, 1)
	reg := &testRegistration{onRemove: func() {
		go func() { placeErr <- Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow) }()
		select {
		case <-firstSpawn: // launchers/ and pending.json exist now
		case <-time.After(10 * time.Second):
			t.Error("the placement did not spawn")
		}
	}}
	svc := &testService{}
	log := &lockedBuffer{}
	g := &Guard{Paths: f.p, Service: svc, Registration: reg, Log: log}
	state, err := g.Run(context.Background())
	guardExited.Store(true)
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil; log:\n%s", state, err, log)
	}
	if err := <-placeErr; err != nil {
		t.Fatalf("Place = %v; want the change handed to a newly spawned guard", err)
	}
	if svc.count() != 0 {
		t.Fatal("the unregistered guard restarted the service")
	}
	if n := len(sp.spawned()); n < 2 {
		t.Fatalf("Place spawned %d times; it must spawn again once the old guard exited", n)
	}
	got := requirePending(t, f.p)
	if got.SHA256 != f.newSHA || !got.RestartedAt.IsZero() {
		t.Fatalf("pending = %+v; want the new change, left for the newly spawned guard", got)
	}
	if !bytes.Equal(readFile(t, f.p.LauncherPath), f.newBytes) {
		t.Fatal("the new launcher is not at the fixed path")
	}
	requireRemoves(t, reg, 1, log)
}

// TestEnsureGuard_GuardRunningThenExits_SpawnsAgain: EnsureGuard that finds a
// guard running (one that may be exiting without acting) waits for it and
// spawns again once guard.lock is free, so the pending change ends up with a
// registered guard.
func TestEnsureGuard_GuardRunningThenExits_SpawnsAgain(t *testing.T) {
	wait, poll := runningGuardWait, runningGuardPoll
	runningGuardWait, runningGuardPoll = 10*time.Second, 10*time.Millisecond
	t.Cleanup(func() { runningGuardWait, runningGuardPoll = wait, poll })

	f := newPlaceFixture(t)
	f.pendingChange(t)
	sp := &recordingSpawner{onSpawn: func(n int) error {
		if n < 3 {
			return ErrGuardRunning
		}
		return nil
	}}
	if err := EnsureGuard(context.Background(), f.p, sp, testStewardExe); err != nil {
		t.Fatalf("EnsureGuard = %v", err)
	}
	if n := len(sp.spawned()); n != 3 {
		t.Fatalf("EnsureGuard spawned %d times, want 3 (until a guard was started)", n)
	}
}

// TestGuard_ChangeWithdrawnBeforeRestart_WritesNothing: a placement withdrew
// the change (it put previous back and removed pending.json) after the guard
// read pending.json but before the guard recorded its restart. The guard must
// not write pending.json back, nor restart the service onto a launcher that
// is no longer the change: it exits successfully and, with no pending.json
// left, removes its registration.
func TestGuard_ChangeWithdrawnBeforeRestart_WritesNothing(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	reg := &testRegistration{}
	svc := &testService{}
	g, log := f.registeredGuard(svc, 10*time.Second, reg)
	// OpenLog runs after Run read pending.json and before begin.
	g.OpenLog = func() (io.WriteCloser, error) {
		if err := RemovePending(f.p); err != nil {
			t.Error(err)
		}
		return nopWriteCloser{io.Discard}, nil
	}
	state, err := g.Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil; log:\n%s", state, err, log)
	}
	requireNoPending(t, f.p)
	if svc.count() != 0 {
		t.Fatal("the service was restarted for a withdrawn change")
	}
	requireRemoves(t, reg, 1, log)
}

// TestGuard_ChangeReplacedBeforeRestart_LeavesTheNewChange: the change was
// replaced by another one before the guard recorded its restart; the guard
// leaves the new pending.json as it is, keeps the registration and restarts
// nothing (the new placement starts its own guard).
func TestGuard_ChangeReplacedBeforeRestart_LeavesTheNewChange(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	reg := &testRegistration{}
	svc := &testService{}
	g, log := f.registeredGuard(svc, 10*time.Second, reg)
	replaced := f.pending
	replaced.Version, replaced.PlacedAt = "1.2.0", time.Now()
	g.OpenLog = func() (io.WriteCloser, error) {
		if err := WritePending(f.p, replaced); err != nil {
			t.Error(err)
		}
		return nopWriteCloser{io.Discard}, nil
	}
	state, err := g.Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil; log:\n%s", state, err, log)
	}
	got := requirePending(t, f.p)
	if got.Version != "1.2.0" || !got.RestartedAt.IsZero() {
		t.Fatalf("pending = %+v; want the replacing change untouched", got)
	}
	if svc.count() != 0 {
		t.Fatal("the service was restarted for a replaced change")
	}
	requireRemoves(t, reg, 0, log)
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// TestGuard_NoLaunchersDir_NothingAppears_RemovesOnce: without a placement in
// between, the guard removes its registration once and exits.
func TestGuard_NoLaunchersDir_NothingAppears_RemovesOnce(t *testing.T) {
	p := Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "l"), LauncherName: "l"}
	reg := &testRegistration{}
	log := &lockedBuffer{}
	svc := &testService{}
	state, err := (&Guard{Paths: p, Service: svc, Registration: reg, Log: log}).Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil", state, err)
	}
	requireRemoves(t, reg, 1, log)
	if svc.count() != 0 {
		t.Fatal("the service was restarted without a change")
	}
}

// TestGuard_Committed_RemovesRegistrationLast: the registration goes only
// after the result is written and pending.json is gone, because on macOS
// its removal ends the guard itself.
func TestGuard_Committed_RemovesRegistrationLast(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{onRestart: func(int) error {
		return WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: time.Now().Add(time.Millisecond)})
	}}
	reg := &testRegistration{}
	reg.onRemove = func() {
		requireNoPending(t, f.p)
		requireResult(t, f.p, StateCommitted, "1.1.0")
	}
	g, log := f.registeredGuard(svc, 10*time.Second, reg)
	state, err := g.Run(context.Background())
	if state != StateCommitted || err != nil {
		t.Fatalf("Run = %q, %v; want committed; log:\n%s", state, err, log)
	}
	requireRemoves(t, reg, 1, log)
}

func TestGuard_RolledBack_RemovesRegistrationLast(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{}
	reg := &testRegistration{}
	reg.onRemove = func() {
		requireNoPending(t, f.p)
		requireResult(t, f.p, StateRolledBack, "1.1.0")
		if svc.count() != 2 {
			t.Errorf("registration removed before the restart after rollback (restarts %d)", svc.count())
		}
	}
	g, log := f.registeredGuard(svc, 50*time.Millisecond, reg)
	state, err := g.Run(context.Background())
	requireRolledBack(t, f, svc, 2, state, err, log)
	requireRemoves(t, reg, 1, log)
}

// TestGuard_RolledBackButResultNotWritten_KeepsRegistration: when the result
// cannot be written, pending.json stays for a later guard, so the
// registration that brings that guard back stays too.
func TestGuard_RolledBackButResultNotWritten_KeepsRegistration(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	// A directory at result.json makes the result write fail.
	if err := os.MkdirAll(filepath.Join(f.p.ResultPath(), "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	reg := &testRegistration{}
	g, log := f.registeredGuard(&testService{}, 50*time.Millisecond, reg)
	state, err := g.Run(context.Background())
	if state != StateRolledBack || err == nil {
		t.Fatalf("Run = %q, %v; want rolled_back with an error; log:\n%s", state, err, log)
	}
	requirePending(t, f.p)
	requireRemoves(t, reg, 0, log)
}

func TestGuard_RestoreFails_KeepsRegistration(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	if err := os.Remove(f.p.PreviousPath()); err != nil {
		t.Fatal(err)
	}
	reg := &testRegistration{}
	g, log := f.registeredGuard(&testService{}, 50*time.Millisecond, reg)
	state, err := g.Run(context.Background())
	if state != StatePending || err == nil {
		t.Fatalf("Run = %q, %v; want pending with an error; log:\n%s", state, err, log)
	}
	requirePending(t, f.p)
	requireRemoves(t, reg, 0, log)
}

func TestGuard_Cancelled_KeepsRegistration(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	ctx, cancel := context.WithCancel(context.Background())
	svc := &testService{onRestart: func(int) error { cancel(); return nil }}
	reg := &testRegistration{}
	g, log := f.registeredGuard(svc, time.Hour, reg)
	state, err := g.Run(ctx)
	if state != StatePending || !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %q, %v; want pending, context.Canceled; log:\n%s", state, err, log)
	}
	requireRemoves(t, reg, 0, log)
}

// TestGuard_LockHeldByAnother_KeepsRegistration: the guard that holds
// guard.lock owns the registration; a second one leaves it alone.
func TestGuard_LockHeldByAnother_KeepsRegistration(t *testing.T) {
	for name, pending := range map[string]bool{"change pending": true, "no change pending": false} {
		t.Run(name, func(t *testing.T) {
			f := newChangeFixture(t, time.Time{})
			if !pending {
				if err := RemovePending(f.p); err != nil {
					t.Fatal(err)
				}
			}
			unlock, err := atomicfile.LockFile(context.Background(), f.p.GuardLockPath())
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			reg := &testRegistration{}
			g, log := f.registeredGuard(&testService{}, time.Hour, reg)
			state, err := g.Run(context.Background())
			if state != "" || err != nil {
				t.Fatalf("Run = %q, %v; want \"\", nil", state, err)
			}
			requireRemoves(t, reg, 0, log)
		})
	}
}

func TestGuard_PendingUnreadable_KeepsRegistration(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	writeFile(t, f.p.PendingPath(), []byte("{not json"))
	reg := &testRegistration{}
	g, log := f.registeredGuard(&testService{}, time.Hour, reg)
	if _, err := g.Run(context.Background()); err == nil {
		t.Fatal("Run accepted an unreadable pending.json")
	}
	requireRemoves(t, reg, 0, log)
}

// TestGuard_ChangeCancelledOrReplaced_Registration: a change cancelled while
// the guard waited leaves no pending.json, so the registration goes; a change
// replaced by another one is still pending, so it stays.
func TestGuard_ChangeCancelledOrReplaced_Registration(t *testing.T) {
	other := Pending{Version: "1.2.0", SHA256: sha256Hex([]byte("another launcher")),
		PreviousSHA256: sha256Hex([]byte("x")), PlacedAt: time.Now()}
	cases := map[string]struct {
		change      func(f *changeFixture) error
		wantRemoves int
	}{
		"cancelled": {change: func(f *changeFixture) error { return RemovePending(f.p) }, wantRemoves: 1},
		"replaced":  {change: func(f *changeFixture) error { return WritePending(f.p, other) }, wantRemoves: 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newChangeFixture(t, time.Time{})
			svc := &testService{onRestart: func(int) error { return tc.change(f) }}
			reg := &testRegistration{}
			g, log := f.registeredGuard(svc, 100*time.Millisecond, reg)
			state, err := g.Run(context.Background())
			if state != "" || err != nil {
				t.Fatalf("Run = %q, %v; want \"\", nil; log:\n%s", state, err, log)
			}
			requireRemoves(t, reg, tc.wantRemoves, log)
		})
	}
}

// TestGuard_RemovalFailure_DoesNotUndoTheChange: a registration that cannot be
// removed is logged and returned, but the commit stands.
func TestGuard_RemovalFailure_DoesNotUndoTheChange(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{onRestart: func(int) error {
		return WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: time.Now().Add(time.Millisecond)})
	}}
	removeErr := errors.New("registration stuck")
	reg := &testRegistration{err: removeErr}
	g, log := f.registeredGuard(svc, 10*time.Second, reg)
	state, err := g.Run(context.Background())
	if state != StateCommitted || !errors.Is(err, removeErr) {
		t.Fatalf("Run = %q, %v; want committed and the removal error; log:\n%s", state, err, log)
	}
	requireNoPending(t, f.p)
	requireResult(t, f.p, StateCommitted, "1.1.0")
	if !strings.Contains(log.String(), "remove the guard registration: registration stuck") {
		t.Fatalf("removal failure not logged:\n%s", log)
	}
}

func TestGuard_NoPending_RemovalFailureIsReturned(t *testing.T) {
	p := Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "l"), LauncherName: "l"}
	if err := os.MkdirAll(p.Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	removeErr := errors.New("registration stuck")
	state, err := (&Guard{Paths: p, Service: &testService{}, Registration: &testRegistration{err: removeErr}}).Run(context.Background())
	if state != "" || !errors.Is(err, removeErr) {
		t.Fatalf("Run = %q, %v; want \"\" and the removal error", state, err)
	}
}

// TestGuard_NilRegistration_RemovesNothing: a guard without a registration
// (Windows keeps its task until the next change replaces it) still ends.
func TestGuard_NilRegistration_RemovesNothing(t *testing.T) {
	p := Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "l"), LauncherName: "l"}
	state, err := (&Guard{Paths: p, Service: &testService{}}).Run(context.Background())
	if state != "" || err != nil {
		t.Fatalf("Run = %q, %v; want \"\", nil", state, err)
	}
}

// TestGuard_ErrorsThatCannotRetry: a pending.json that cannot be read is an
// error a restarted guard would only repeat, so it carries ErrGuardCannotRetry
// (the guard's exit status then keeps systemd from restarting it); the
// registration stays so that each boot tries once.
func TestGuard_ErrorsThatCannotRetry(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	writeFile(t, f.p.PendingPath(), []byte("{not json"))
	reg := &testRegistration{}
	g, log := f.registeredGuard(&testService{}, time.Hour, reg)
	_, err := g.Run(context.Background())
	if !errors.Is(err, ErrGuardCannotRetry) {
		t.Fatalf("Run = %v, want ErrGuardCannotRetry", err)
	}
	want := GuardExitCannotRetry
	if runtime.GOOS == "darwin" {
		want = 0 // launchd has no RestartPreventExitStatus (TestGuardExitStatus_Darwin)
	}
	if GuardExitStatus(err) != want {
		t.Fatalf("exit status %d, want %d", GuardExitStatus(err), want)
	}
	requireRemoves(t, reg, 0, log)
}

// TestGuard_RetryableErrorsDoNotCarryCannotRetry: a failed restore and a
// stopped guard may succeed when the guard runs again.
func TestGuard_RetryableErrorsDoNotCarryCannotRetry(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	if err := os.Remove(f.p.PreviousPath()); err != nil {
		t.Fatal(err)
	}
	g, _ := f.registeredGuard(&testService{}, 50*time.Millisecond, &testRegistration{})
	_, err := g.Run(context.Background())
	if err == nil || errors.Is(err, ErrGuardCannotRetry) || GuardExitStatus(err) != 1 {
		t.Fatalf("restore failure = %v (exit %d), want a retryable error with exit 1", err, GuardExitStatus(err))
	}

	f = newChangeFixture(t, time.Time{})
	ctx, cancel := context.WithCancel(context.Background())
	g, _ = f.registeredGuard(&testService{onRestart: func(int) error { cancel(); return nil }}, time.Hour, &testRegistration{})
	if _, err := g.Run(ctx); err == nil || errors.Is(err, ErrGuardCannotRetry) {
		t.Fatalf("cancelled guard = %v, want a retryable error", err)
	}
}

func TestGuardExitStatus(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		for _, tc := range []struct {
			err  error
			want int
		}{
			{nil, 0},
			{errors.New("restart failed"), 1},
			{fmt.Errorf("wrapped: %w", fmt.Errorf("%w: x", ErrGuardCannotRetry)), GuardExitCannotRetry},
		} {
			if got := guardExitStatus(goos, tc.err); got != tc.want {
				t.Errorf("%s: guardExitStatus(%v) = %d, want %d", goos, tc.err, got, tc.want)
			}
		}
	}
	cannot := fmt.Errorf("%w: x", ErrGuardCannotRetry)
	if GuardExitStatus(cannot) != guardExitStatus(runtime.GOOS, cannot) {
		t.Fatal("GuardExitStatus does not use the running OS")
	}
	if GuardExitCannotRetry == 0 || GuardExitCannotRetry == 1 || GuardExitCannotRetry == 2 {
		t.Fatalf("GuardExitCannotRetry %d clashes with success, a plain error or a Go panic", GuardExitCannotRetry)
	}
}

// TestGuardExitStatus_Darwin: launchd has no RestartPreventExitStatus and
// restarts the guard job on any unsuccessful exit (KeepAlive SuccessfulExit
// false), so on macOS an error a restart cannot fix exits 0: launchd leaves
// the guard alone and its registration brings it back at the next boot.
// Every other error still exits 1 and is restarted.
func TestGuardExitStatus_Darwin(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{nil, 0},
		{errors.New("restore previous launcher: missing"), 1},
		{fmt.Errorf("wrapped: %w", fmt.Errorf("%w: x", ErrGuardCannotRetry)), 0},
	} {
		if got := guardExitStatus("darwin", tc.err); got != tc.want {
			t.Errorf("guardExitStatus(darwin, %v) = %d, want %d", tc.err, got, tc.want)
		}
	}
}
