// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// These tests put the previous launcher back at the fixed path, on every OS
// (on Windows through the rename-aside move). The directory-trust refusals
// set up with POSIX modes and symlinks are in guard_rollback_posix_test.go.

package launcherupdate

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func requireRolledBack(t *testing.T, f *changeFixture, svc *testService, wantRestarts int, state State, err error, log *lockedBuffer) {
	t.Helper()
	if state != StateRolledBack || err != nil {
		t.Fatalf("Run = %q, %v; want rolled_back; log:\n%s", state, err, log)
	}
	if !bytes.Equal(readFile(t, f.p.LauncherPath), f.oldBytes) {
		t.Fatal("the previous launcher is not back at the fixed path byte for byte")
	}
	info, statErr := os.Stat(f.p.LauncherPath)
	if statErr != nil {
		t.Fatalf("restored launcher: %v", statErr)
	}
	// Windows file modes carry no execute bit.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("restored launcher is not executable: %v", info.Mode())
	}
	if _, statErr := os.Stat(f.p.IncomingPath()); statErr == nil {
		t.Fatal("incoming temp file left next to the fixed path")
	}
	requireNoPending(t, f.p)
	r := requireResult(t, f.p, StateRolledBack, "1.1.0")
	if r.SHA256 != f.pending.SHA256 || !strings.Contains(r.Reason, "no commit marker") {
		t.Fatalf("result = %+v", *r)
	}
	if svc.count() != wantRestarts {
		t.Fatalf("restarts = %d, want %d", svc.count(), wantRestarts)
	}
}

// TestGuard_NoMarker_RestoresPreviousAndRestarts: without a commit marker the
// first guard restores previous, records rolled_back and restarts again.
func TestGuard_NoMarker_RestoresPreviousAndRestarts(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{}
	log := &lockedBuffer{}
	state, err := f.guard(svc, 100*time.Millisecond, log).Run(context.Background())
	requireRolledBack(t, f, svc, 2, state, err, log)
}

// TestGuard_StaleMarkers_DoNotCommit: a marker counts only with the new
// launcher's hash and a time after the restart (re-spawned guard: after
// PlacedAt). Every stale marker below ends in a rollback.
func TestGuard_StaleMarkers_DoNotCommit(t *testing.T) {
	t.Run("first guard removes a marker that predates it", func(t *testing.T) {
		f := newChangeFixture(t, time.Time{})
		// Same hash, written before the guard: it must be removed, not counted.
		if err := WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		svc := &testService{}
		svc.onRestart = func(n int) error {
			if n == 1 {
				if c, _ := ReadCommit(f.p); c != nil {
					t.Error("stale commit marker still present at the restart")
				}
			}
			return nil
		}
		log := &lockedBuffer{}
		state, err := f.guard(svc, 100*time.Millisecond, log).Run(context.Background())
		requireRolledBack(t, f, svc, 2, state, err, log)
	})
	t.Run("first guard, marker from before the restart", func(t *testing.T) {
		f := newChangeFixture(t, time.Time{})
		svc := &testService{}
		svc.onRestart = func(n int) error {
			if n != 1 {
				return nil
			}
			pending := requirePending(t, f.p)
			return WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: pending.RestartedAt.Add(-time.Millisecond)})
		}
		log := &lockedBuffer{}
		state, err := f.guard(svc, 100*time.Millisecond, log).Run(context.Background())
		requireRolledBack(t, f, svc, 2, state, err, log)
	})
	t.Run("first guard, marker from the old launcher", func(t *testing.T) {
		f := newChangeFixture(t, time.Time{})
		svc := &testService{}
		svc.onRestart = func(n int) error {
			if n != 1 {
				return nil
			}
			return WriteCommit(f.p, Commit{SHA256: f.pending.PreviousSHA256, CommittedAt: time.Now().Add(time.Millisecond)})
		}
		log := &lockedBuffer{}
		state, err := f.guard(svc, 100*time.Millisecond, log).Run(context.Background())
		requireRolledBack(t, f, svc, 2, state, err, log)
	})
	t.Run("re-spawned guard, marker from before PlacedAt", func(t *testing.T) {
		f := newChangeFixture(t, time.Now())
		if err := WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: f.pending.PlacedAt.Add(-time.Second)}); err != nil {
			t.Fatal(err)
		}
		svc := &testService{}
		log := &lockedBuffer{}
		state, err := f.guard(svc, 100*time.Millisecond, log).Run(context.Background())
		requireRolledBack(t, f, svc, 1, state, err, log)
	})
	t.Run("re-spawned guard, fresh marker with another hash", func(t *testing.T) {
		f := newChangeFixture(t, time.Now())
		if err := WriteCommit(f.p, Commit{SHA256: f.pending.PreviousSHA256, CommittedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		svc := &testService{}
		log := &lockedBuffer{}
		state, err := f.guard(svc, 100*time.Millisecond, log).Run(context.Background())
		requireRolledBack(t, f, svc, 1, state, err, log)
	})
}

// TestGuard_RespawnedGuard_WindowStartsAtGuardStart: a re-spawned guard whose
// RestartedAt is long past (a reboot during the change) still waits its full
// CommitTimeout before it rolls back.
func TestGuard_RespawnedGuard_WindowStartsAtGuardStart(t *testing.T) {
	f := newChangeFixture(t, time.Now().Add(-time.Hour))
	svc := &testService{}
	const timeout = 300 * time.Millisecond
	start := time.Now()
	log := &lockedBuffer{}
	state, err := f.guard(svc, timeout, log).Run(context.Background())
	if waited := time.Since(start); waited < timeout {
		t.Fatalf("guard waited %s, want at least %s from its own start", waited, timeout)
	}
	requireRolledBack(t, f, svc, 1, state, err, log)
}

// TestGuard_MarkerButOtherBytesAtFixedPath_RollsBack: a marker with the right
// hash does not commit when the fixed path no longer holds those bytes.
func TestGuard_MarkerButOtherBytesAtFixedPath_RollsBack(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{}
	svc.onRestart = func(n int) error {
		if n != 1 {
			return nil
		}
		writeFile(t, f.p.LauncherPath, []byte("something else at the fixed path"))
		return WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, CommittedAt: time.Now().Add(time.Millisecond)})
	}
	log := &lockedBuffer{}
	state, err := f.guard(svc, 200*time.Millisecond, log).Run(context.Background())
	requireRolledBack(t, f, svc, 2, state, err, log)
}

// TestGuard_RollBack_RemovesPendingLast: at the rollback restart the result is
// written and the commit marker gone, but pending.json still exists, so a new
// change cannot start while this guard still acts.
func TestGuard_RollBack_RemovesPendingLast(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{}
	svc.onRestart = func(n int) error {
		switch n {
		case 1:
			// A marker from the old launcher, to see that rollback removes it.
			return WriteCommit(f.p, Commit{SHA256: f.pending.PreviousSHA256, CommittedAt: time.Now().Add(time.Millisecond)})
		case 2:
			requirePending(t, f.p)
			if r, _ := ReadResult(f.p); r == nil || r.State != StateRolledBack {
				t.Errorf("result at the rollback restart = %+v, want rolled_back", r)
			}
			if c, _ := ReadCommit(f.p); c != nil {
				t.Errorf("commit marker still present at the rollback restart: %+v", *c)
			}
		}
		return nil
	}
	log := &lockedBuffer{}
	state, err := f.guard(svc, 100*time.Millisecond, log).Run(context.Background())
	requireRolledBack(t, f, svc, 2, state, err, log)
}

// TestGuard_RespawnedGuard_WaitsRespawnCommitTimeout: a re-spawned guard (for
// example one the boot registration started before the service is up) waits
// RespawnCommitTimeout, not the first guard's CommitTimeout, before it rolls
// back.
func TestGuard_RespawnedGuard_WaitsRespawnCommitTimeout(t *testing.T) {
	f := newChangeFixture(t, time.Now().Add(-time.Hour))
	svc := &testService{}
	log := &lockedBuffer{}
	g := &Guard{Paths: f.p, Service: svc, CommitTimeout: 50 * time.Millisecond, RespawnCommitTimeout: 600 * time.Millisecond,
		PollInterval: 10 * time.Millisecond, Log: log}
	start := time.Now()
	state, err := g.Run(context.Background())
	if waited := time.Since(start); waited < 600*time.Millisecond {
		t.Fatalf("re-spawned guard waited %s, want at least RespawnCommitTimeout (600ms)", waited)
	}
	requireRolledBack(t, f, svc, 1, state, err, log)
	if r := requireResult(t, f.p, StateRolledBack, "1.1.0"); !strings.Contains(r.Reason, "within 600ms") {
		t.Fatalf("reason = %q, want the re-spawn window", r.Reason)
	}
}

// TestGuard_FirstGuard_WaitsCommitTimeout: the first guard of a change keeps
// CommitTimeout; RespawnCommitTimeout does not lengthen its wait.
func TestGuard_FirstGuard_WaitsCommitTimeout(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{}
	log := &lockedBuffer{}
	g := &Guard{Paths: f.p, Service: svc, CommitTimeout: 100 * time.Millisecond, RespawnCommitTimeout: time.Minute,
		PollInterval: 10 * time.Millisecond, Log: log}
	start := time.Now()
	state, err := g.Run(context.Background())
	if waited := time.Since(start); waited > 30*time.Second {
		t.Fatalf("first guard waited %s, want about CommitTimeout (100ms)", waited)
	}
	requireRolledBack(t, f, svc, 2, state, err, log)
	if r := requireResult(t, f.p, StateRolledBack, "1.1.0"); !strings.Contains(r.Reason, "within 100ms") {
		t.Fatalf("reason = %q, want the first guard's window", r.Reason)
	}
}
