// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"os"
	"path/filepath"
	"testing"
)

// realMechanismRoot returns a fresh, empty launcher root for the TestReal*
// tests, which hand a guard executable under it to systemd or launchd. A guard
// executable path may hold only [A-Za-z0-9._+/-] (validateGuardExe), but
// t.TempDir() names its directory after the test, underscores included, and
// os.TempDir() can be a per-user directory with other characters; so the root
// is made under /tmp, with symlinks resolved (/tmp is /private/tmp on macOS).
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
	if !guardExeChars(resolved) {
		t.Fatalf("real-mechanism root %q has a character a guard path may not hold", resolved)
	}
	return resolved
}
