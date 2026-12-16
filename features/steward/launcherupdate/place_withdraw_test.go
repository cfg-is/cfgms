// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withdrawingSpawner is a recordingSpawner whose registration outlives a
// failed Spawn, as on Linux and macOS (GuardWithdrawer). It counts Withdraw
// calls, runs onWithdraw and returns withdrawErr.
type withdrawingSpawner struct {
	recordingSpawner
	wmu         sync.Mutex
	withdraws   int
	onWithdraw  func()
	withdrawErr error
}

func (s *withdrawingSpawner) Withdraw(context.Context) error {
	s.wmu.Lock()
	s.withdraws++
	s.wmu.Unlock()
	if s.onWithdraw != nil {
		s.onWithdraw()
	}
	return s.withdrawErr
}

func (s *withdrawingSpawner) withdrawn() int {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.withdraws
}

// TestPlace_SpawnFailureWithdrawsTheRegistration: when the guard could not be
// started, Place stops any guard the failed start left and removes its
// registration before it puts the previous launcher back, so no unit or plist
// stays registered for a change that no longer exists.
func TestPlace_SpawnFailureWithdrawsTheRegistration(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{err: ErrGuardNotStarted}}
	sp.onWithdraw = func() {
		assert.Equal(t, f.newBytes, readFile(t, f.p.LauncherPath), "withdrawn before the restore")
	}
	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrGuardNotStarted)
	assert.Equal(t, 1, sp.withdrawn())
	assert.Equal(t, f.oldBytes, readFile(t, f.p.LauncherPath))
	assert.NoFileExists(t, f.p.PendingPath())
}

// TestPlace_GuardRunningKeepsTheRegistration: ErrGuardRunning means another
// guard owns the registration; Place leaves it alone. That guard holds
// guard.lock for the whole wait, so it may still act: Place does not put the
// previous launcher back underneath it but leaves the change pending, with
// previous, for that registered guard, and reports why.
func TestPlace_GuardRunningKeepsTheRegistration(t *testing.T) {
	shortRunningGuardWait(t)
	f := newPlaceFixture(t)
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{onSpawn: func(n int) error {
		holdGuardLockOnce(t, f.p, n)
		return ErrGuardRunning
	}}}
	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrGuardRunning)
	require.ErrorIs(t, err, errGuardHoldsLock)
	assert.Equal(t, 0, sp.withdrawn())
	requireChangeKept(t, f)
	assert.Equal(t, f.oldBytes, readFile(t, f.p.PreviousPath()), "previous stays for the guard's rollback")
}

// TestPlace_WithdrawFailureLeavesTheChangeToTheGuard: when the registration
// cannot be withdrawn, a guard the failed start left may still run or be
// stopping, and it owns the change: Place does not put the previous launcher
// back, keeps pending.json (and previous) for that guard's rollback, and
// reports both failures.
func TestPlace_WithdrawFailureLeavesTheChangeToTheGuard(t *testing.T) {
	f := newPlaceFixture(t)
	spawnErr := errors.New("systemctl start failed")
	withdrawErr := errors.New("unit stuck")
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{err: spawnErr}, withdrawErr: withdrawErr}
	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, withdrawErr)
	require.ErrorIs(t, err, spawnErr)
	assert.Equal(t, 1, sp.withdrawn())
	assert.Equal(t, f.newBytes, readFile(t, f.p.LauncherPath), "the guard, not Place, restores the previous launcher")
	assert.Equal(t, f.oldBytes, readFile(t, f.p.PreviousPath()), "previous stays for the guard's rollback")
	got, readErr := ReadPending(f.p)
	require.NoError(t, readErr)
	require.NotNil(t, got, "pending.json stays for the guard")
	assert.Equal(t, "v1.1.0", got.Version)
}

// TestEnsureGuard_SpawnFailureKeepsTheRegistration: EnsureGuard's change stays
// pending after a failed start, so the registration that brings a guard back
// at boot stays too.
func TestEnsureGuard_SpawnFailureKeepsTheRegistration(t *testing.T) {
	f := newPlaceFixture(t)
	f.pendingChange(t)
	sp := &withdrawingSpawner{recordingSpawner: recordingSpawner{err: ErrGuardNotStarted}}
	require.ErrorIs(t, EnsureGuard(context.Background(), f.p, sp, testStewardExe), ErrGuardNotStarted)
	assert.Equal(t, 0, sp.withdrawn())
	_, err := os.Stat(f.p.PendingPath())
	require.NoError(t, err)
}
