// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// Real Task Scheduler tests of the guard task's registration lifetime
// (ADR-013 Amendment 1, point 6): the guard runs the test guard program
// (realguard_test.go) as SYSTEM from a throwaway task, registered through the
// production spawner, and removes that task through the production
// registration (windowsTaskRegistration).

// spawnTaskGuard installs the test guard program in mode under a fresh root,
// names a throwaway task for it (the task file next to it, which
// realGuardRegistration reads), registers cleanup that ends the guard and
// removes the task, and spawns it through the production spawner code (only
// the task name and the launcher root differ). It returns the spawner and the
// guard executable.
func spawnTaskGuard(t *testing.T, mode string, prepare func(root string)) (windowsGuardSpawner, string) {
	t.Helper()
	root, exe := installTestGuard(t, mode)
	sp := throwawayTaskSpawner(t, root, exe)
	if prepare != nil {
		prepare(root)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	mustNoError(t, sp.Spawn(ctx, exe), "Spawn")
	return sp, exe
}

// throwawayTaskSpawner returns the production spawner for root with a
// throwaway task name, writes that name next to the guard executable exe, and
// registers cleanup that ends the guard, removes the task and checks it is
// gone.
func throwawayTaskSpawner(t *testing.T, root, exe string) windowsGuardSpawner {
	t.Helper()
	name := fmt.Sprintf(`\CFGMSLauncherGuardTest_%d_%d`, os.Getpid(), time.Now().UnixNano())
	writeFile(t, filepath.Join(filepath.Dir(exe), guardTaskFile), []byte(name))
	sp := windowsGuardSpawner{taskName: name, root: root}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := sp.stop(ctx); err != nil {
			ciAnnotate(t, fmt.Sprintf("cleanup: stop the guard task: %v", err))
			t.Errorf("cleanup: stop the guard task: %v", err)
		}
		assert.False(t, guardTaskRegistered(name), "the throwaway task is gone after cleanup")
		removeWhenNotRunning(t, exe, 30*time.Second)
	})
	return sp
}

// taskDiagnostics is the guard's run record and log, for a failure message.
func taskDiagnostics(exe string) string {
	dir := filepath.Dir(exe)
	var out string
	for _, name := range []string{"runs.txt", "guard.log", "exit.txt", "removed.txt"} {
		data, _ := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- test temp path
		out += fmt.Sprintf("--- %s ---\n%s\n", name, data)
	}
	return out
}

// waitTaskGone waits until the guard deleted its task and released
// guard.lock, failing with the guard's files when it does not.
func waitTaskGone(t *testing.T, sp windowsGuardSpawner, exe string, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		// guard.lock is probed only once the task is gone, so the probe never
		// competes with a guard that is starting.
		registered := guardTaskRegistered(sp.taskName)
		held, err := false, error(nil)
		if !registered {
			held, err = guardLockHeld(context.Background(), Paths{Root: sp.root})
			if err == nil && !held {
				return
			}
		}
		if time.Now().After(deadline) {
			msg := fmt.Sprintf("after %s the task is registered=%v, guard.lock held=%v (%v)\n%s",
				limit, registered, held, err, taskDiagnostics(exe))
			ciAnnotate(t, msg)
			t.Fatal(msg)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// requireGuardExitIfWritten checks exit.txt when the guard wrote it within
// a few seconds after its task was deleted. When Task Scheduler ends the
// running instance of a deleted task, the guard never writes it; how the
// change ended is then checked from result.json by the caller.
func requireGuardExitIfWritten(t *testing.T, exe, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for guardExit(exe) == "" && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if got := guardExit(exe); got != "" && got != want {
		msg := fmt.Sprintf("guard ended with %q, want %q\n%s", got, want, taskDiagnostics(exe))
		ciAnnotate(t, msg)
		t.Fatal(msg)
	}
	if guardExit(exe) == "" {
		t.Log("the guard wrote no exit.txt: Task Scheduler ended it when it deleted its own task")
	}
}

// TestRealWindowsGuardTask_RemovesItsOwnTask: a process Task Scheduler runs
// from the guard task deletes that task through the production registration
// (windowsTaskRegistration.Remove, which never runs /End). The guard calls
// Remove as its very last step, after everything else is final, so the design
// holds whether or not Task Scheduler ends the running instance of a deleted
// task. Which one it does is recorded (lingered.txt is written
// removeSelfLinger after Remove returned) as a CI notice. An observation that
// contradicts the design fails the test with an annotation
// (requireSelfRemovalOutcome).
func TestRealWindowsGuardTask_RemovesItsOwnTask(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	sp, exe := spawnTaskGuard(t, guardModeRemoveSelf, nil)
	waitTaskGone(t, sp, exe, time.Minute)

	dir := filepath.Dir(exe)
	lingered := filepath.Join(dir, "lingered.txt")
	deadline := time.Now().Add(removeSelfLinger + 15*time.Second)
	for fileGone(lingered) && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	removed, removedErr := os.ReadFile(filepath.Join(dir, "removed.txt")) // #nosec G304 -- test temp path
	obs := selfRemoval{
		definitionGone: fileGone(guardTaskDefinitionPath(Paths{Root: sp.root})),
		removeReturned: removedErr == nil,
		removeResult:   string(removed),
		lingered:       !fileGone(lingered),
		// The instance no longer runs once its executable can be deleted.
		ended: imageReleased(exe, 15*time.Second),
		runs:  len(guardRuns(exe)),
	}
	outcome := requireSelfRemovalOutcome(t, obs, taskDiagnostics(exe))
	t.Log(outcome)
	ciNotice(t, outcome)
}

// selfRemoval is what TestRealWindowsGuardTask_RemovesItsOwnTask observed
// after the task was gone.
type selfRemoval struct {
	definitionGone bool   // guard-task.xml is removed
	removeReturned bool   // removed.txt was written: Remove returned inside the task
	removeResult   string // its content
	lingered       bool   // lingered.txt was written: the instance outlived Remove
	ended          bool   // no process runs the guard executable any more
	runs           int    // how often the task ran
}

// requireSelfRemovalOutcome fails the test, with an annotation, when the
// observation contradicts the design: Remove deletes the definition file and
// then the task, so both are gone; when it returns inside the task it reports
// no error; the instance either outlives Remove (lingered.txt) or is ended by
// the deletion, but it never stays running without getting past Remove; and
// the task ran once. It returns which of the two allowed outcomes it saw.
func requireSelfRemovalOutcome(t *testing.T, o selfRemoval, diagnostics string) string {
	t.Helper()
	if contradiction := o.contradiction(); contradiction != "" {
		msg := "the guard's self-removal contradicts the design (Remove is the guard's last step; " +
			"the task and its definition file are gone whether or not the deletion ends the instance): " +
			contradiction + "\n" + diagnostics
		ciAnnotate(t, msg)
		t.Fatal(msg)
	}
	switch {
	case o.lingered:
		return "the running instance outlived the deletion of its own task"
	case o.removeReturned:
		return "Task Scheduler ended the running instance after Remove returned"
	default:
		return "Task Scheduler ended the running instance when its task was deleted (before Remove returned)"
	}
}

// contradiction names what in o contradicts the design, or is empty.
func (o selfRemoval) contradiction() string {
	switch {
	case !o.definitionGone:
		return "the task is deleted but its definition file remains"
	case o.removeReturned && o.removeResult != "err=<nil>":
		return fmt.Sprintf("Remove inside the task returned %q", o.removeResult)
	case o.lingered && !o.removeReturned:
		return "lingered.txt was written although Remove never returned"
	case !o.lingered && !o.ended:
		return "the instance still runs, but it neither outlived Remove (lingered.txt) nor was ended"
	case o.runs != 1:
		return fmt.Sprintf("the task ran %d times, want once", o.runs)
	}
	return ""
}

// TestSelfRemovalContradiction: the outcomes the design allows pass, and each
// contradiction is named.
func TestSelfRemovalContradiction(t *testing.T) {
	ciReportOnFailure(t)
	outlived := selfRemoval{definitionGone: true, removeReturned: true, removeResult: "err=<nil>", lingered: true, ended: true, runs: 1}
	endedAfter := selfRemoval{definitionGone: true, removeReturned: true, removeResult: "err=<nil>", ended: true, runs: 1}
	endedDuring := selfRemoval{definitionGone: true, ended: true, runs: 1}
	for name, o := range map[string]selfRemoval{"outlived": outlived, "ended after Remove": endedAfter, "ended during Remove": endedDuring} {
		assert.Empty(t, o.contradiction(), name)
	}
	contradictions := map[string]selfRemoval{
		"definition file remains": {removeReturned: true, removeResult: "err=<nil>", lingered: true, ended: true, runs: 1},
		"Remove failed":           {definitionGone: true, removeReturned: true, removeResult: "err=access denied", lingered: true, ended: true, runs: 1},
		"lingered without Remove": {definitionGone: true, lingered: true, ended: true, runs: 1},
		"still running":           {definitionGone: true, removeReturned: true, removeResult: "err=<nil>", runs: 1},
		"ran twice":               {definitionGone: true, ended: true, runs: 2},
	}
	for name, o := range contradictions {
		assert.NotEmpty(t, o.contradiction(), name)
	}
}

// imageReleased reports whether exe can be deleted within limit, that is,
// whether no process runs it any more (Windows refuses to delete a running
// image). It deletes exe when it can.
func imageReleased(exe string, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		err := os.Remove(exe)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestRealWindowsGuard_NoPendingRemovesRegistrationAndExits: a guard that
// starts (as at boot) with no pending.json deletes its task and exits 0.
func TestRealWindowsGuard_NoPendingRemovesRegistrationAndExits(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	sp, exe := spawnTaskGuard(t, guardModeGuard, nil)
	waitTaskGone(t, sp, exe, time.Minute)
	assert.True(t, fileGone(guardTaskDefinitionPath(Paths{Root: sp.root})), "the task definition file is removed")
	requireGuardExitIfWritten(t, exe, "state= err=<nil>")
	assert.True(t, fileGone(filepath.Join(filepath.Dir(exe), "restarted.txt")), "no service restart without a change")
}

// TestRealWindowsGuard_FinishedChangeRemovesRegistration: a guard that commits
// the change deletes its task as its last step, after result.json is written
// and pending.json removed.
func TestRealWindowsGuard_FinishedChangeRemovesRegistration(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	var p Paths
	sp, exe := spawnTaskGuard(t, guardModeGuard, func(root string) { p = placeCommittedChange(t, root) })
	waitTaskGone(t, sp, exe, time.Minute)
	requireNoPending(t, p)
	requireResult(t, p, StateCommitted, "1.1.0")
	requireGuardExitIfWritten(t, exe, "state=committed err=<nil>")
}
