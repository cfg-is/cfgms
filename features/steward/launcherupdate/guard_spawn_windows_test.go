// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Real Task Scheduler tests of a Spawn that finds the guard task registered
// and running already, as at boot: Task Scheduler started the guard from its
// boot trigger, and the steward service, started at boot too, calls
// EnsureGuard before that guard has taken guard.lock. Spawn must never end
// that guard (ADR-013 Amendment 1, point 6: only one guard runs for a pending
// change, however it was started). The running guard is the test guard
// program in guardModeHold, which never takes guard.lock, so it stands for a
// guard in that window for as long as the test needs.

// startHoldingTask installs the test guard program in guardModeHold under a
// fresh root with a pending change, registers it as a throwaway guard task
// through the production code, runs the task and waits until Task Scheduler
// runs it. It returns the spawner of that task and the guard executable.
func startHoldingTask(t *testing.T) (windowsGuardSpawner, string) {
	t.Helper()
	root, exe := installTestGuard(t, guardModeHold)
	sp := throwawayTaskSpawner(t, root, exe)
	p := Paths{Root: root}
	mustNoError(t, WritePending(p, Pending{Version: "2"}))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	mustNoError(t, createGuardTask(ctx, schtasksPath(), sp.taskName, p, exe), "register the guard task")
	mustNoError(t, runSchtasks(ctx, schtasksPath(), schtasksRunArgs(sp.taskName)), "run the guard task")
	waitGuardRuns(t, exe, 1, time.Minute)
	requireTaskRunning(t, sp.taskName, exe, true, "Task Scheduler runs the guard task")
	return sp, exe
}

// waitGuardRuns waits until the test guard program recorded n runs.
func waitGuardRuns(t *testing.T, exe string, n int, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for len(guardRuns(exe)) < n {
		if time.Now().After(deadline) {
			msg := fmt.Sprintf("the guard recorded %d runs after %s, want %d\n%s", len(guardRuns(exe)), limit, n, taskDiagnostics(exe))
			ciAnnotate(t, msg)
			t.Fatal(msg)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// requireTaskRunning checks guardTaskRunning against want.
func requireTaskRunning(t *testing.T, taskName, exe string, want bool, what string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	running, err := guardTaskRunning(ctx, taskName)
	mustNoError(t, err, "read the state of the guard task")
	if running != want {
		msg := fmt.Sprintf("%s: task running=%v, want %v\n%s", what, running, want, taskDiagnostics(exe))
		ciAnnotate(t, msg)
		t.Fatal(msg)
	}
}

// releaseHoldingTask lets the holding guard exit and waits until Task
// Scheduler no longer runs the task.
func releaseHoldingTask(t *testing.T, sp windowsGuardSpawner, exe string) {
	t.Helper()
	writeFile(t, filepath.Join(filepath.Dir(exe), "release"), []byte("release"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for {
		running, err := guardTaskRunning(ctx, sp.taskName)
		mustNoError(t, err, "read the state of the guard task")
		if !running {
			return
		}
		select {
		case <-ctx.Done():
			msg := "the released guard task still runs\n" + taskDiagnostics(exe)
			ciAnnotate(t, msg)
			t.Fatal(msg)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// requireRegisteredFor checks that the registered task verifies for exe.
func requireRegisteredFor(t *testing.T, taskName, exe, what string) {
	t.Helper()
	// #nosec G204 -- fixed schtasks argv, test task name
	def, err := exec.Command(schtasksPath(), schtasksQueryXMLArgs(taskName)...).Output()
	mustNoError(t, err, "read back the guard task")
	mustNoError(t, verifyGuardTask(def, exe), what)
}

// TestRealWindowsGuardTaskRunning_FollowsTheTask: guardTaskRunning reports a
// task that is not registered, and one that is registered but not running, as
// not running, and a task whose program Task Scheduler runs as running.
func TestRealWindowsGuardTaskRunning_FollowsTheTask(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	running, err := guardTaskRunning(ctx, fmt.Sprintf(`\CFGMSLauncherGuardTest_none_%d`, time.Now().UnixNano()))
	mustNoError(t, err, "an unregistered task")
	assert.False(t, running, "an unregistered task does not run")

	sp, exe := startHoldingTask(t)
	releaseHoldingTask(t, sp, exe)
	assert.True(t, guardTaskRegistered(sp.taskName), "the finished task stays registered")
	requireTaskRunning(t, sp.taskName, exe, false, "a registered task whose program exited")
}

// TestRealWindowsGuardSpawner_RunsVerifiedTaskWithoutEndingItsGuard: when the
// registered task verifies for the steward executable, Spawn keeps it and
// only runs it. Its IgnoreNew policy makes that run a no-op (and a /Run that
// fails while the task runs is no error): the guard Task Scheduler runs
// already is not ended and no second instance starts. (This
// holding guard never takes guard.lock, so Spawn reports ErrGuardNotStarted;
// a real guard takes the lock and Spawn returns nil.)
func TestRealWindowsGuardSpawner_RunsVerifiedTaskWithoutEndingItsGuard(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	sp, exe := startHoldingTask(t)
	sp.startWait = 3 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.ErrorIs(t, sp.Spawn(ctx, exe), ErrGuardNotStarted, "the holding guard never takes guard.lock")
	requireTaskRunning(t, sp.taskName, exe, true, "Spawn did not end the guard Task Scheduler runs")
	require.Len(t, guardRuns(exe), 1, "no second guard instance started")
	requireRegisteredFor(t, sp.taskName, exe, "the registration is kept")
	releaseHoldingTask(t, sp, exe)
}

// TestRealWindowsGuardSpawner_NeverReplacesARunningTask: a registered task
// for another steward executable is replaced, but not while Task Scheduler
// runs it. Spawn waits (bounded) for that guard to take guard.lock and then
// returns ErrGuardRunning, leaving the guard and its registration alone. Once
// that guard has exited, the next Spawn replaces the registration and runs
// the new executable.
func TestRealWindowsGuardSpawner_NeverReplacesARunningTask(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	sp, exe := startHoldingTask(t)
	sp.busyWait = 3 * time.Second
	sp.startWait = time.Minute
	// Without a guard-mode file the copy is the stand-in guard, which takes
	// guard.lock (runGuardHelper).
	other := filepath.Join(sp.root, "versions", "other", testStewardFile)
	copySelf(t, other)
	trustDirs(t, Paths{Root: sp.root})
	trustGuardExe(t, sp.root, other)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	start := time.Now()
	err := sp.Spawn(ctx, other)
	require.ErrorIs(t, err, ErrGuardRunning, "a running task of another executable is not replaced")
	assert.GreaterOrEqual(t, time.Since(start), sp.busyWait, "Spawn waited for the running guard to take guard.lock")
	requireTaskRunning(t, sp.taskName, exe, true, "Spawn did not end the guard Task Scheduler runs")
	require.Len(t, guardRuns(exe), 1, "no second guard instance started")
	requireRegisteredFor(t, sp.taskName, exe, "the registration of the running guard is kept")

	releaseHoldingTask(t, sp, exe)
	mustNoError(t, sp.Spawn(ctx, other), "a task that no longer runs is replaced")
	requireRegisteredFor(t, sp.taskName, other, "the registration now runs the other executable")
	assert.Equal(t, "S-1-5-18", waitForFile(t, filepath.Join(filepath.Dir(other), guardRanFile), 60*time.Second))
}

// TestSplitTaskName: a task path splits into its Task Scheduler folder and
// its name; a task at the root is in folder \.
func TestSplitTaskName(t *testing.T) {
	for in, want := range map[string][2]string{
		`\CFGMS\LauncherGuard`:        {`\CFGMS`, "LauncherGuard"},
		`\CFGMSLauncherGuardTest_1_2`: {`\`, "CFGMSLauncherGuardTest_1_2"},
		`\A\B\C`:                      {`\A\B`, "C"},
		`NoFolder`:                    {`\`, "NoFolder"},
	} {
		folder, name := splitTaskName(in)
		assert.Equal(t, want, [2]string{folder, name}, in)
	}
}
