// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateGuardExe_PathShapes(t *testing.T) {
	root := "/opt/cfgms"
	ok := "/opt/cfgms/versions/1.2.3/cfgms-steward"
	if err := validateGuardExe(root, ok); err != nil {
		t.Fatalf("valid exe rejected: %v", err)
	}
	for _, bad := range []string{
		"", "cfgms-steward", "versions/1/x",
		"/opt/cfgms/versions/../bin/x", "/opt/cfgms/versions//1/x", "/opt/cfgms/versions/1/x/",
		"/opt/cfgms/versions", "/opt/cfgms/versionsx/1/x", "/usr/local/bin/x", "/tmp/opt/cfgms/versions/1/x",
	} {
		if err := validateGuardExe(root, bad); err == nil {
			t.Errorf("exe %q accepted", bad)
		}
	}
}

// TestCheckGuardExeTrusted: the OS starts the guard as root from its path,
// also at boot, so every directory from <root>/versions/ down to it and the
// executable must be owned by the effective uid, not writable by group or
// other, and not a symlink.
func TestCheckGuardExeTrusted(t *testing.T) {
	root := t.TempDir()
	trustDirs(t, guardPaths(root))
	exe := trustedGuardExe(t, root, filepath.Join("1.2.3", "sub", "cfgms-steward"))
	if err := checkGuardExeTrusted(root, exe); err != nil {
		t.Fatalf("trusted guard exe refused: %v", err)
	}

	for name, change := range map[string]func(t *testing.T) (undo func()){
		"group-writable versions": chmodFor(filepath.Join(root, "versions"), 0o775),
		"world-writable version":  chmodFor(filepath.Join(root, "versions", "1.2.3"), 0o777),
		"group-writable sub dir":  chmodFor(filepath.Join(root, "versions", "1.2.3", "sub"), 0o775),
		"group-writable exe":      chmodFor(exe, 0o775),
		"world-writable exe":      chmodFor(exe, 0o757),
		"exe is a symlink": func(t *testing.T) func() {
			target := filepath.Join(root, "versions", "1.2.3", "real-steward")
			writeFile(t, target, []byte("guard"))
			mustRename(t, exe, exe+".moved")
			if err := os.Symlink(target, exe); err != nil {
				t.Fatal(err)
			}
			return func() { _ = os.Remove(exe); mustRename(t, exe+".moved", exe) }
		},
		"version dir is a symlink": func(t *testing.T) func() {
			dir := filepath.Join(root, "versions", "1.2.3")
			real := filepath.Join(root, "versions", "real")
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
		if err := checkGuardExeTrusted(root, exe); !errors.Is(err, ErrUntrustedDir) {
			t.Errorf("%s: checkGuardExeTrusted = %v, want ErrUntrustedDir", name, err)
		}
		undo()
		if err := checkGuardExeTrusted(root, exe); err != nil {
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
