// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// preflightSpawner returns a systemdSpawner whose tools are files in a temp
// dir (present) or names that do not exist (missing), and a steward exe under
// its versions/.
func preflightSpawner(t *testing.T, systemctlPresent, systemdRunPresent bool) (systemdSpawner, string) {
	t.Helper()
	dir := t.TempDir()
	tool := func(name string, present bool) string {
		path := filepath.Join(dir, "bin", name)
		if present {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("tool"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	root := filepath.Join(dir, "root")
	s := systemdSpawner{
		root:       root,
		systemctl:  tool("systemctl", systemctlPresent),
		systemdRun: tool("systemd-run", systemdRunPresent),
	}
	return s, filepath.Join(root, "versions", "v1.2.3", "cfgms-steward")
}

func TestSystemdPreflight(t *testing.T) {
	t.Run("both tools present and exe under versions", func(t *testing.T) {
		s, exe := preflightSpawner(t, true, true)
		if err := s.Preflight(exe); err != nil {
			t.Fatalf("Preflight = %v, want nil", err)
		}
	})
	t.Run("systemd-run missing", func(t *testing.T) {
		s, exe := preflightSpawner(t, true, false)
		if err := s.Preflight(exe); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Preflight = %v, want ErrUnsupported", err)
		}
	})
	t.Run("systemctl missing", func(t *testing.T) {
		s, exe := preflightSpawner(t, false, true)
		if err := s.Preflight(exe); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Preflight = %v, want ErrUnsupported", err)
		}
	})
	t.Run("tool path is a directory", func(t *testing.T) {
		s, exe := preflightSpawner(t, true, true)
		s.systemdRun = t.TempDir()
		if err := s.Preflight(exe); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Preflight = %v, want ErrUnsupported", err)
		}
	})
	t.Run("exe outside versions", func(t *testing.T) {
		s, _ := preflightSpawner(t, true, true)
		if err := s.Preflight("/tmp/elsewhere/cfgms-steward"); err == nil {
			t.Fatal("Preflight accepted an exe outside <root>/versions/")
		}
	})
}
