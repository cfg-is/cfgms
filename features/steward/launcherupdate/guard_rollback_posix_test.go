// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// These refusals are set up with POSIX modes and symlinks. The Windows
// directory rules (owner and ACL) are tested in trust_windows_test.go.

//go:build !windows

package launcherupdate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestGuard_UntrustedDirectories_Refuses: the guard acts only when the launcher
// root, launchers/ and launchers/previous are real directories owned by its
// effective uid and not writable by group or other.
func TestGuard_UntrustedDirectories_Refuses(t *testing.T) {
	cases := map[string]func(t *testing.T, f *changeFixture){
		"root writable by others": func(t *testing.T, f *changeFixture) {
			chmod(t, f.p.Root, 0o777)
		},
		"launchers group writable": func(t *testing.T, f *changeFixture) {
			chmod(t, f.p.Dir(), 0o775)
		},
		"previous writable by others": func(t *testing.T, f *changeFixture) {
			chmod(t, filepath.Dir(f.p.PreviousPath()), 0o757)
		},
		"previous is a symlink": func(t *testing.T, f *changeFixture) {
			prev := filepath.Dir(f.p.PreviousPath())
			elsewhere := filepath.Join(t.TempDir(), "previous")
			if err := os.Rename(prev, elsewhere); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, prev); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, breakDir := range cases {
		t.Run(name, func(t *testing.T) {
			f := newChangeFixture(t, time.Time{})
			breakDir(t, f)
			svc := &testService{}
			reg := &testRegistration{}
			g, log := f.registeredGuard(svc, 50*time.Millisecond, reg)
			state, err := g.Run(context.Background())
			if state != "" || !errors.Is(err, ErrUntrustedDir) || !errors.Is(err, ErrGuardCannotRetry) {
				t.Fatalf("Run = %q, %v; want \"\", ErrUntrustedDir; log:\n%s", state, err, log)
			}
			if svc.count() != 0 {
				t.Fatalf("restarts = %d, want 0", svc.count())
			}
			// The change stays pending, so its registration stays too.
			requireRemoves(t, reg, 0, log)
			if got := requirePending(t, f.p); !got.RestartedAt.IsZero() {
				t.Fatal("the guard changed pending.json")
			}
			if !bytes.Equal(readFile(t, f.p.LauncherPath), f.newBytes) {
				t.Fatal("the guard touched the fixed path")
			}
		})
	}
}

// TestGuard_LockOpenErrorCannotRetry: guard.lock that cannot be opened (here
// a directory in its place) is not "another guard runs" and not "no change":
// the guard fails with ErrGuardCannotRetry and keeps its registration.
func TestGuard_LockOpenErrorCannotRetry(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	if err := os.Mkdir(f.p.GuardLockPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	reg := &testRegistration{}
	g, log := f.registeredGuard(&testService{}, time.Hour, reg)
	state, err := g.Run(context.Background())
	if state != "" || !errors.Is(err, ErrGuardCannotRetry) {
		t.Fatalf("Run = %q, %v; want ErrGuardCannotRetry", state, err)
	}
	requireRemoves(t, reg, 0, log)
	requirePending(t, f.p)
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
}
