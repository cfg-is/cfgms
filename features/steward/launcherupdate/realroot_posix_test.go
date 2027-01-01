// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// realMechanismRoot returns a launcher root for the tests that hand a guard
// executable to the real OS mechanism (systemd, launchd). t.TempDir names its
// directory after the test, underscores included, and os.TempDir can be a
// per-user directory, so the root is made under /tmp with symlinks resolved
// and must pass the guard path character rule.
func realMechanismRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cfgms-launcher-real-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := detachedjob.ValidatePOSIXExe(filepath.Dir(resolved), resolved); err != nil {
		t.Fatalf("real-mechanism root %q has a character a guard path may not hold: %v", resolved, err)
	}
	return resolved
}
