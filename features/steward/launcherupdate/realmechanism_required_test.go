// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"fmt"
	"os"
	"testing"
)

// requireRealMechanismEnv, set to 1, makes the real-mechanism tests
// (TestRealSystemd*, TestRealLaunchd*, TestRealWindows*) fail where they would
// skip: the CI jobs that run them as root or Administrator set it, so a runner
// without root or elevation, or without systemd as PID 1, fails instead of
// passing on skipped tests.
const requireRealMechanismEnv = "CFGMS_REQUIRE_REAL_MECHANISM"

// realMechanismRequired reports whether requireRealMechanismEnv is "1".
func realMechanismRequired() bool { return os.Getenv(requireRealMechanismEnv) == "1" }

// skipRealMechanism skips the test with reason, or fails it (with a CI
// annotation on Windows) when realMechanismRequired.
func skipRealMechanism(t *testing.T, reason string) {
	t.Helper()
	if realMechanismRequired() {
		msg := fmt.Sprintf("%s (%s=1 requires the real-mechanism tests to run)", reason, requireRealMechanismEnv)
		ciAnnotate(t, msg)
		t.Fatal(msg)
	}
	t.Skip(reason)
}

// TestRealMechanismRequired: CFGMS_REQUIRE_REAL_MECHANISM=1, and only that
// value, makes a missing root, elevation or service manager fail the
// real-mechanism tests instead of skipping them.
func TestRealMechanismRequired(t *testing.T) {
	for value, want := range map[string]bool{"1": true, "": false, "0": false, "true": false} {
		t.Setenv(requireRealMechanismEnv, value)
		if got := realMechanismRequired(); got != want {
			t.Errorf("%s=%q: required = %v, want %v", requireRealMechanismEnv, value, got, want)
		}
	}
}
