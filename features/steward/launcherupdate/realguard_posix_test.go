// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The Linux and macOS side of the test guard program (realguard_test.go):
// init dispatches it, before the testing package parses flags.

//go:build !windows

package launcherupdate

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// guardModeExit is a test guard program mode (realguard_test.go) that records
// the run and exits 0.
const guardModeExit = "exit"

// The file names of the steward and launcher in a real-mechanism test root
// (realGuardPaths, installTestGuard).
const (
	testStewardFile  = "cfgms-steward"
	testLauncherFile = "cfgms-launcher"
	testLauncherName = "cfgms-steward-launcher"
)

func init() {
	if len(os.Args) == 2 && os.Args[1] == GuardSubcommand {
		os.Exit(runTestGuardProgram())
	}
}

// writeServiceFile writes a throwaway service's unit file or plist, mode 0644
// whatever the umask, as the service managers require.
func writeServiceFile(path string, data []byte) error {
	// #nosec G306 -- the service manager needs a readable file.
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	return os.Chmod(path, 0o644) // #nosec G302 -- see above
}

// logMechanismOnFailure logs the OS service manager's view of the unit or
// label name (realMechanismReport) when the test failed. Unit and job
// cleanups call it first, while the unit still exists.
func logMechanismOnFailure(t *testing.T, name string) {
	t.Helper()
	if t.Failed() {
		t.Logf("--- %s ---\n%s", name, realMechanismReport(name))
	}
}

// guardRunLine is the run record of the test guard program: uid, parent PID
// and the cgroup on Linux.
func guardRunLine() string {
	cgroup, _ := os.ReadFile("/proc/self/cgroup")
	return fmt.Sprintf("uid=%d ppid=%d cgroup=%s", os.Getuid(), os.Getppid(),
		strings.ReplaceAll(strings.TrimSpace(string(cgroup)), "\n", ";"))
}

// requireGuardHoldsLock checks, right after Spawn returned, that the started
// guard holds guard.lock: Spawn waited for that sign, since RestartedAt set
// before the spawn does not count.
func requireGuardHoldsLock(t *testing.T, p Paths) {
	t.Helper()
	held, err := guardLockHeld(context.Background(), p)
	if err != nil || !held {
		t.Fatalf("guard.lock held = %v, %v right after Spawn returned; want held", held, err)
	}
}

// waitUntil polls cond until it holds or limit passes, then fails with what.
func waitUntil(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", limit, what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
