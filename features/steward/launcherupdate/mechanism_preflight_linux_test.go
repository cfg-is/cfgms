// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// preflightSpawner returns a systemdSpawner whose systemctl is a file in a
// temp dir (present) or a name that does not exist (missing), whose unit file
// goes into an existing temp dir, and a trusted steward exe under its
// versions/.
func preflightSpawner(t *testing.T, systemctlPresent bool) (systemdSpawner, string) {
	t.Helper()
	dir := t.TempDir()
	systemctl := filepath.Join(dir, "bin", "systemctl")
	if systemctlPresent {
		if err := os.MkdirAll(filepath.Dir(systemctl), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(systemctl, []byte("tool"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(dir, "root")
	trustDirs(t, guardPaths(root))
	exe := trustedGuardExe(t, root, filepath.Join("v1.2.3", "cfgms-steward"))
	s := systemdSpawner{root: root, systemctl: systemctl, unitPath: filepath.Join(t.TempDir(), guardServiceUnit)}
	return s, exe
}

func TestSystemdPreflight(t *testing.T) {
	t.Run("systemctl and unit dir present and exe under versions", func(t *testing.T) {
		s, exe := preflightSpawner(t, true)
		if err := s.Preflight(exe); err != nil {
			t.Fatalf("Preflight = %v, want nil", err)
		}
	})
	t.Run("systemctl missing", func(t *testing.T) {
		s, exe := preflightSpawner(t, false)
		if err := s.Preflight(exe); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Preflight = %v, want ErrUnsupported", err)
		}
	})
	t.Run("systemctl path is a directory", func(t *testing.T) {
		s, exe := preflightSpawner(t, true)
		s.systemctl = t.TempDir()
		if err := s.Preflight(exe); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Preflight = %v, want ErrUnsupported", err)
		}
	})
	t.Run("unit directory missing", func(t *testing.T) {
		s, exe := preflightSpawner(t, true)
		s.unitPath = filepath.Join(t.TempDir(), "missing", guardServiceUnit)
		if err := s.Preflight(exe); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Preflight = %v, want ErrUnsupported", err)
		}
	})
	t.Run("exe outside versions", func(t *testing.T) {
		s, _ := preflightSpawner(t, true)
		if err := s.Preflight("/tmp/elsewhere/cfgms-steward"); err == nil {
			t.Fatal("Preflight accepted an exe outside <root>/versions/")
		}
	})
	t.Run("untrusted guard exe", func(t *testing.T) {
		s, exe := preflightSpawner(t, true)
		if err := os.Chmod(exe, 0o775); err != nil { //nolint:gosec // test: a group-writable guard executable
			t.Fatal(err)
		}
		if err := s.Preflight(exe); !errors.Is(err, ErrUntrustedDir) {
			t.Fatalf("Preflight = %v, want ErrUntrustedDir", err)
		}
	})
	t.Run("Preflight writes nothing", func(t *testing.T) {
		s, exe := preflightSpawner(t, true)
		_ = s.Preflight(exe)
		if !fileGone(s.unitPath) {
			t.Fatal("Preflight wrote the unit file")
		}
	})
}

// TestPlace_UntrustedGuardExe_RefusedBeforeAnythingIsWritten: a guard
// executable another account could replace would be refused by Spawn after
// the swap; the systemd Preflight refuses it first, so Place writes no
// pending.json and leaves the running launcher at the fixed path.
func TestPlace_UntrustedGuardExe_RefusedBeforeAnythingIsWritten(t *testing.T) {
	f := newPlaceFixture(t)
	s, _ := preflightSpawner(t, true)
	s.root = f.p.Root
	exe := trustedGuardExe(t, f.p.Root, filepath.Join("v1.5.0", "cfgms-steward"))
	if err := os.Chmod(exe, 0o775); err != nil { //nolint:gosec // test: a group-writable guard executable
		t.Fatal(err)
	}
	req := f.request("v1.1.0", "v1.0.0")
	req.StewardExe = exe
	if err := Place(context.Background(), f.p, req, s, fixedNow); !errors.Is(err, ErrUntrustedDir) {
		t.Fatalf("Place = %v, want ErrUntrustedDir", err)
	}
	if got := readFile(t, f.p.LauncherPath); string(got) != string(f.oldBytes) {
		t.Fatal("the fixed path changed although the guard executable is untrusted")
	}
	if _, err := os.Stat(f.p.Dir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("launchers/ was written (stat: %v)", err)
	}
	if !fileGone(s.unitPath) {
		t.Fatal("the unit file was written")
	}
}
