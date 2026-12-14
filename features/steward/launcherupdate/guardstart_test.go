// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Not built on Windows yet: the Windows launcher-guard mechanism (rename-aside
// move, guard start and log, trusted-directory check) lands in its own slice,
// which enables these tests there.

//go:build !windows

package launcherupdate

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

func guardStartPaths(t *testing.T) Paths {
	t.Helper()
	root := filepath.Join(t.TempDir(), "CFGMS")
	p := Paths{Root: root, LauncherPath: filepath.Join(root, "launcher"), LauncherName: "launcher"}
	require.NoError(t, os.MkdirAll(p.Dir(), 0o755))
	return p
}

func TestGuardLockHeld(t *testing.T) {
	p := guardStartPaths(t)
	ctx := context.Background()

	held, err := guardLockHeld(ctx, p)
	require.NoError(t, err)
	assert.False(t, held, "a free lock is not held")

	unlock, err := atomicfile.LockFile(ctx, p.GuardLockPath())
	require.NoError(t, err, "guardLockHeld must release the lock it took")
	held, err = guardLockHeld(ctx, p)
	require.NoError(t, err)
	assert.True(t, held, "a lock another holder has is held")
	unlock()

	missing := Paths{Root: filepath.Join(t.TempDir(), "absent")}
	held, err = guardLockHeld(ctx, missing)
	require.NoError(t, err)
	assert.False(t, held, "no launchers directory: no guard can run")
}

func TestWaitGuardStarted_LockHeld(t *testing.T) {
	p := guardStartPaths(t)
	require.NoError(t, WritePending(p, Pending{Version: "2"}))
	unlock, err := atomicfile.LockFile(context.Background(), p.GuardLockPath())
	require.NoError(t, err)
	defer unlock()
	require.NoError(t, waitGuardStarted(context.Background(), p, false, 5*time.Second, 10*time.Millisecond))
}

func TestWaitGuardStarted_RestartedAtSet(t *testing.T) {
	p := guardStartPaths(t)
	require.NoError(t, WritePending(p, Pending{Version: "2"}))
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = WritePending(p, Pending{Version: "2", RestartedAt: time.Now()})
	}()
	require.NoError(t, waitGuardStarted(context.Background(), p, false, 5*time.Second, 10*time.Millisecond))
}

func TestWaitGuardStarted_PendingGoneCountsAsStarted(t *testing.T) {
	p := guardStartPaths(t)
	require.NoError(t, waitGuardStarted(context.Background(), p, false, time.Second, 10*time.Millisecond))
}

func TestWaitGuardStarted_NoSignOfGuardFails(t *testing.T) {
	p := guardStartPaths(t)
	require.NoError(t, WritePending(p, Pending{Version: "2"}))
	err := waitGuardStarted(context.Background(), p, false, 200*time.Millisecond, 10*time.Millisecond)
	require.ErrorIs(t, err, ErrGuardNotStarted)
}

func TestWaitGuardStarted_HonoursContext(t *testing.T) {
	p := guardStartPaths(t)
	require.NoError(t, WritePending(p, Pending{Version: "2"}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := waitGuardStarted(ctx, p, false, 5*time.Second, 10*time.Millisecond)
	require.ErrorIs(t, err, context.Canceled)
}

func TestWaitGuardStopped(t *testing.T) {
	p := guardStartPaths(t)
	ctx := context.Background()
	require.NoError(t, WaitGuardStopped(ctx, p), "a free lock returns at once")

	unlock, err := atomicfile.LockFile(ctx, p.GuardLockPath())
	require.NoError(t, err)
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	assert.Error(t, WaitGuardStopped(short, p), "a held lock times out")

	go func() { time.Sleep(300 * time.Millisecond); unlock() }()
	long, cancel2 := context.WithTimeout(ctx, 10*time.Second)
	defer cancel2()
	assert.NoError(t, WaitGuardStopped(long, p), "returns once the lock is released")
}

// A re-spawn finds RestartedAt set by the earlier guard: that is no sign the
// new guard started, only the lock or a finished change is.
func TestWaitGuardStarted_RestartedAtSetBeforeSpawnDoesNotCount(t *testing.T) {
	p := guardStartPaths(t)
	require.NoError(t, WritePending(p, Pending{Version: "2", RestartedAt: time.Now()}))
	restarted, err := pendingRestarted(p)
	require.NoError(t, err)
	require.True(t, restarted)
	require.ErrorIs(t, waitGuardStarted(context.Background(), p, restarted, 200*time.Millisecond, 10*time.Millisecond), ErrGuardNotStarted)

	unlock, err := atomicfile.LockFile(context.Background(), p.GuardLockPath())
	require.NoError(t, err)
	defer unlock()
	require.NoError(t, waitGuardStarted(context.Background(), p, restarted, 5*time.Second, 10*time.Millisecond))
}

func TestPendingRestarted_NoPendingIsFalse(t *testing.T) {
	restarted, err := pendingRestarted(guardStartPaths(t))
	require.NoError(t, err)
	require.False(t, restarted)
}
