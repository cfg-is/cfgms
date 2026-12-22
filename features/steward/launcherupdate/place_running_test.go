// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// shortRunningGuardWait shortens Place's wait for a running guard for one
// test whose guard never takes the change, so the wait runs out.
func shortRunningGuardWait(t *testing.T) {
	t.Helper()
	setRunningGuardWait(t, 600*time.Millisecond)
}

// setRunningGuardWait sets Place's wait for a running guard for one test.
// A test whose guard does take the change uses a wait far longer than the
// guard needs: Place returns as soon as the change is taken, so the long
// wait costs nothing on a fast machine and keeps a loaded runner from
// failing the test.
func setRunningGuardWait(t *testing.T, wait time.Duration) {
	t.Helper()
	prevWait, prevPoll := runningGuardWait, runningGuardPoll
	runningGuardWait, runningGuardPoll = wait, 20*time.Millisecond
	t.Cleanup(func() { runningGuardWait, runningGuardPoll = prevWait, prevPoll })
}

// holdGuardLockOnce takes guard.lock through its own handle on the first
// Spawn (n == 1), as a guard running in another process holds it, until the
// test ends.
func holdGuardLockOnce(t *testing.T, p Paths, n int) {
	t.Helper()
	if n != 1 {
		return
	}
	unlock, err := atomicfile.LockFile(context.Background(), p.GuardLockPath())
	require.NoError(t, err)
	t.Cleanup(unlock)
}

// requireChangeKept: the new launcher stays at the fixed path with its
// pending.json, for the guard that runs it.
func requireChangeKept(t *testing.T, f placeFixture) {
	t.Helper()
	assert.Equal(t, f.newBytes, readFile(t, f.p.LauncherPath))
	pending, err := ReadPending(f.p)
	require.NoError(t, err)
	require.NotNil(t, pending, "the change stays pending for its guard")
	assert.Equal(t, f.newSHA, pending.SHA256)
}

// TestPlace_GuardRunning_LockFreed_SpawnsAgain: a guard that was still
// running when Place spawned (ErrGuardRunning) and then ended leaves
// guard.lock free; Place spawns once more, the normal path, and the change
// goes ahead.
func TestPlace_GuardRunning_LockFreed_SpawnsAgain(t *testing.T) {
	shortRunningGuardWait(t)
	f := newPlaceFixture(t)
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{onSpawn: func(n int) error {
		if n == 1 {
			return ErrGuardRunning
		}
		return nil
	}}}
	require.NoError(t, Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow))
	assert.Equal(t, []string{testStewardExe, testStewardExe}, sp.spawned())
	assert.Equal(t, 0, sp.withdrawn())
	requireChangeKept(t, f)
}

// TestPlace_GuardRunning_ItTookTheChange_LeavesItToThatGuard: a guard that
// runs (it holds guard.lock) and records RestartedAt for the new change owns
// it. Place returns nil and does not put the previous launcher back under
// that guard.
func TestPlace_GuardRunning_ItTookTheChange_LeavesItToThatGuard(t *testing.T) {
	// The guard below records the change about 100ms after the spawn; the
	// wait must outlast that on a loaded runner (a 600ms wait failed on
	// Windows CI).
	setRunningGuardWait(t, 10*time.Second)
	f := newPlaceFixture(t)
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{onSpawn: func(n int) error {
		holdGuardLockOnce(t, f.p, n)
		go func() {
			time.Sleep(100 * time.Millisecond)
			pending, err := ReadPending(f.p)
			if err != nil || pending == nil {
				t.Errorf("read pending: %v, %v", pending, err)
				return
			}
			pending.RestartedAt = time.Now()
			if err := WritePending(f.p, *pending); err != nil {
				t.Error(err)
			}
		}()
		return ErrGuardRunning
	}}}
	require.NoError(t, Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow))
	assert.Len(t, sp.spawned(), 1, "a held guard.lock is not spawned over")
	assert.Equal(t, 0, sp.withdrawn())
	requireChangeKept(t, f)
}

// TestPlace_GuardRunning_LockFreeButUnitStillActive_Restores: guard.lock is
// free but every Spawn still reports a running guard (on Linux a guard unit
// that is still active) until the wait ends: no guard owns the change, so
// Place puts the previous launcher back as before.
func TestPlace_GuardRunning_LockFreeButUnitStillActive_Restores(t *testing.T) {
	shortRunningGuardWait(t)
	f := newPlaceFixture(t)
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{err: ErrGuardRunning}}
	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrGuardRunning)
	assert.Greater(t, len(sp.spawned()), 1, "Place spawns again while guard.lock is free")
	assert.Equal(t, 0, sp.withdrawn())
	assert.Equal(t, f.oldBytes, readFile(t, f.p.LauncherPath))
	assert.NoFileExists(t, f.p.PendingPath())
}

// TestRunningGuardWaitFor: on macOS the wait for a running guard covers
// launchd's ThrottleInterval for the guard job plus a margin, because a guard
// job held back by the throttle makes Spawn report ErrGuardRunning without
// anyone holding guard.lock; elsewhere it is the margin alone.
func TestRunningGuardWaitFor(t *testing.T) {
	darwin := runningGuardWaitFor("darwin")
	assert.GreaterOrEqual(t, darwin, guardRestartThrottle*time.Second+runningGuardMargin)
	assert.Greater(t, runningGuardMargin, time.Duration(0))
	for _, goos := range []string{"linux", "windows"} {
		assert.Equal(t, runningGuardMargin, runningGuardWaitFor(goos), goos)
	}
}

// TestPlace_GuardRunning_ThrottledGuardTakesTheChange: guard.lock is free but
// Spawn keeps reporting a running guard (on macOS a guard job launchd holds
// back for its ThrottleInterval). Place keeps polling; when the held-back
// guard starts, it takes guard.lock and the change, and Place leaves the
// change to it.
func TestPlace_GuardRunning_ThrottledGuardTakesTheChange(t *testing.T) {
	wait, poll := runningGuardWait, runningGuardPoll
	runningGuardWait, runningGuardPoll = 10*time.Second, 10*time.Millisecond
	t.Cleanup(func() { runningGuardWait, runningGuardPoll = wait, poll })

	f := newPlaceFixture(t)
	guardDone := make(chan State, 1)
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{onSpawn: func(n int) error {
		if n == 3 {
			// The throttle ends: launchd starts the held-back guard.
			go func() {
				g := &Guard{Paths: f.p, CommitTimeout: 10 * time.Second, PollInterval: 10 * time.Millisecond,
					Service: &testService{onRestart: func(int) error {
						return WriteCommit(f.p, Commit{SHA256: f.newSHA, CommittedAt: time.Now().Add(time.Millisecond)})
					}}}
				state, err := g.Run(context.Background())
				if err != nil {
					t.Error(err)
				}
				guardDone <- state
			}()
		}
		return ErrGuardRunning
	}}}
	require.NoError(t, Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow))
	assert.Equal(t, StateCommitted, <-guardDone)
	assert.Equal(t, 0, sp.withdrawn())
	assert.Equal(t, f.newBytes, readFile(t, f.p.LauncherPath), "the guard committed the new launcher")
	assert.NoFileExists(t, f.p.PendingPath())
}

// TestGuardNotStarted_GuardTookTheChangeAtTheDeadline: holding guard.lock,
// Place looks at pending.json once more before it restores; a guard that took
// the change just before the wait ended (RestartedAt) keeps it.
func TestGuardNotStarted_GuardTookTheChangeAtTheDeadline(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &withdrawingSpawner{}
	require.NoError(t, Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow))
	pending, err := ReadPending(f.p)
	require.NoError(t, err)
	pending.RestartedAt = time.Now()
	require.NoError(t, WritePending(f.p, *pending))

	cause := fmt.Errorf("%w: it did not take the change within %s", ErrGuardRunning, runningGuardWait)
	require.NoError(t, guardNotStarted(context.Background(), f.p, f.oldSHA, sp, cause))
	requireChangeKept(t, f)
	assert.Equal(t, 0, sp.withdrawn())
}

// TestGuardNotStarted_RestoresHoldingTheGuardLock: the restore runs while
// Place holds guard.lock, so no guard can take the change meanwhile; the lock
// is released afterwards.
func TestGuardNotStarted_RestoresHoldingTheGuardLock(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &withdrawingSpawner{}
	require.NoError(t, Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow))
	var heldDuringWithdraw bool
	startErr := errors.New("systemctl start failed")
	sp.onWithdraw = func() {
		held, err := guardLockHeld(context.Background(), f.p)
		require.NoError(t, err)
		heldDuringWithdraw = held
	}
	err := guardNotStarted(context.Background(), f.p, f.oldSHA, sp, startErr)
	require.ErrorIs(t, err, startErr)
	assert.False(t, heldDuringWithdraw, "the lock is taken after the withdrawal, which waits for the guard to stop")
	assert.Equal(t, f.oldBytes, readFile(t, f.p.LauncherPath))
	assert.NoFileExists(t, f.p.PendingPath())
	held, err := guardLockHeld(context.Background(), f.p)
	require.NoError(t, err)
	assert.False(t, held, "guard.lock is released after the restore")
}

// TestGuardNotStarted_LockHeld_LeavesTheChange: after a successful withdrawal
// a guard still holds guard.lock (it may act): Place does not restore under
// it and leaves the change pending.
func TestGuardNotStarted_LockHeld_LeavesTheChange(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &withdrawingSpawner{}
	require.NoError(t, Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow))
	unlock, err := atomicfile.LockFile(context.Background(), f.p.GuardLockPath())
	require.NoError(t, err)
	t.Cleanup(unlock)

	startErr := errors.New("systemctl start failed")
	err = guardNotStarted(context.Background(), f.p, f.oldSHA, sp, startErr)
	require.ErrorIs(t, err, startErr)
	require.ErrorIs(t, err, errGuardHoldsLock)
	requireChangeKept(t, f)
}

// TestPlace_GuardRunning_SpawnAgainFails_NormalFailurePath: when the second
// Spawn fails for another reason, Place withdraws that registration and puts
// the previous launcher back, as for any failed start.
func TestPlace_GuardRunning_SpawnAgainFails_NormalFailurePath(t *testing.T) {
	shortRunningGuardWait(t)
	f := newPlaceFixture(t)
	startErr := errors.New("systemctl start failed")
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{onSpawn: func(n int) error {
		if n == 1 {
			return ErrGuardRunning
		}
		return startErr
	}}}
	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, startErr)
	assert.Len(t, sp.spawned(), 2)
	assert.Equal(t, 1, sp.withdrawn())
	assert.Equal(t, f.oldBytes, readFile(t, f.p.LauncherPath))
	assert.NoFileExists(t, f.p.PendingPath())
}
