// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"os"
	"path/filepath"
	"testing"
)

// requireRealMechanismEnv, set to 1, makes the real-mechanism tests
// (TestRealSystemd*, TestRealLaunchd*) fail where they would skip: the CI
// jobs that run them as root set it, so a runner without root or without
// systemd as PID 1 fails instead of passing on skipped tests.
const requireRealMechanismEnv = "CFGMS_REQUIRE_REAL_MECHANISM"

// realMechanismRequired reports whether requireRealMechanismEnv is "1".
func realMechanismRequired() bool { return os.Getenv(requireRealMechanismEnv) == "1" }

// skipRealMechanism skips the test with reason, or fails it when
// realMechanismRequired.
func skipRealMechanism(t *testing.T, reason string) {
	t.Helper()
	if realMechanismRequired() {
		t.Fatalf("%s (%s=1 requires the real-mechanism tests to run)", reason, requireRealMechanismEnv)
	}
	t.Skip(reason)
}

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
	if !guardExeChars(resolved) {
		t.Fatalf("real-mechanism root %q has a character a guard path may not hold", resolved)
	}
	return resolved
}

// TestRealMechanismRequired: CFGMS_REQUIRE_REAL_MECHANISM=1, and only that
// value, makes a missing root or service manager fail the real-mechanism
// tests instead of skipping them.
func TestRealMechanismRequired(t *testing.T) {
	for value, want := range map[string]bool{"1": true, "": false, "0": false, "true": false} {
		t.Setenv(requireRealMechanismEnv, value)
		if got := realMechanismRequired(); got != want {
			t.Errorf("%s=%q: required = %v, want %v", requireRealMechanismEnv, value, got, want)
		}
	}
}
