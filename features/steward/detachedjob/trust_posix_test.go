// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package detachedjob

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeExe(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil { //nolint:gosec // test: an executable is 0755
		t.Fatal(err)
	}
}

// trustedExe creates rel below base with every directory from base down to it
// at mode 0755, whatever the umask.
func trustedExe(t *testing.T, base, rel string) string {
	t.Helper()
	exe := filepath.Join(base, rel)
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	for dir := filepath.Dir(exe); ; dir = filepath.Dir(dir) {
		if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // test: the check requires 0755 directories
			t.Fatal(err)
		}
		if dir == base {
			break
		}
	}
	writeExe(t, exe)
	return exe
}

// TestCheckExeTrusted: the OS starts a job as root from its path,
// also at boot, so every directory from base down to it and the
// executable must be owned by the effective uid, not writable by group or
// other, and not a symlink.
func TestCheckExeTrusted(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "releases")
	exe := trustedExe(t, base, filepath.Join("1.2.3", "sub", "acme-collector"))
	if err := CheckExeTrusted(base, exe); err != nil {
		t.Fatalf("trusted exe refused: %v", err)
	}

	for name, change := range map[string]func(t *testing.T) (undo func()){
		"group-writable base":    chmodFor(base, 0o775),
		"world-writable version": chmodFor(filepath.Join(base, "1.2.3"), 0o777),
		"group-writable sub dir": chmodFor(filepath.Join(base, "1.2.3", "sub"), 0o775),
		"group-writable exe":     chmodFor(exe, 0o775),
		"world-writable exe":     chmodFor(exe, 0o757),
		"exe is a symlink": func(t *testing.T) func() {
			target := filepath.Join(base, "1.2.3", "real-collector")
			writeExe(t, target)
			mustRename(t, exe, exe+".moved")
			if err := os.Symlink(target, exe); err != nil {
				t.Fatal(err)
			}
			return func() { _ = os.Remove(exe); mustRename(t, exe+".moved", exe) }
		},
		"version dir is a symlink": func(t *testing.T) func() {
			dir := filepath.Join(base, "1.2.3")
			real := filepath.Join(base, "real")
			mustRename(t, dir, real)
			if err := os.Symlink(real, dir); err != nil {
				t.Fatal(err)
			}
			return func() { _ = os.Remove(dir); mustRename(t, real, dir) }
		},
		"exe missing": func(t *testing.T) func() {
			mustRename(t, exe, exe+".moved")
			return func() { mustRename(t, exe+".moved", exe) }
		},
	} {
		undo := change(t)
		if err := CheckExeTrusted(base, exe); !errors.Is(err, ErrUntrustedDir) {
			t.Errorf("%s: CheckExeTrusted = %v, want ErrUntrustedDir", name, err)
		}
		undo()
		if err := CheckExeTrusted(base, exe); err != nil {
			t.Fatalf("after %s was undone: %v", name, err)
		}
	}
}

func chmodFor(path string, mode os.FileMode) func(t *testing.T) func() {
	return func(t *testing.T) func() {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.Chmod(path, 0o755); err != nil { //nolint:gosec // test: restore the trusted mode
				t.Fatal(err)
			}
		}
	}
}

func mustRename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}
