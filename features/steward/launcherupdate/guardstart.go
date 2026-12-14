// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Used by the Linux and macOS guard spawners; the Windows mechanism, in its
// own slice, uses it there too.

//go:build !windows

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// guardLockProbe is how long guardLockHeld tries to take guard.lock.
const guardLockProbe = 100 * time.Millisecond

// guardLockHeld reports whether another process holds guard.lock, the lock
// the one running guard holds for its whole run. It takes the lock for at most
// guardLockProbe and releases it at once. No launchers directory means no
// guard can be running.
func guardLockHeld(ctx context.Context, p Paths) (bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, guardLockProbe)
	defer cancel()
	unlock, err := atomicfile.LockFile(probeCtx, p.GuardLockPath())
	switch {
	case err == nil:
		unlock()
		return false, nil
	case ctx.Err() != nil:
		return false, ctx.Err()
	case errors.Is(err, context.DeadlineExceeded):
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("launcherupdate: probe guard lock: %w", err)
	}
}

// ErrGuardNotStarted is returned by a spawner when the OS facility accepted
// the guard but no sign of a running guard came in time.
var ErrGuardNotStarted = errors.New("launcherupdate: launcher guard did not start")

// pendingRestarted reports whether pending.json already records a restart.
// Spawners read it before they start a guard and pass it to
// waitGuardStarted.
func pendingRestarted(p Paths) (bool, error) {
	pending, err := ReadPending(p)
	if err != nil || pending == nil {
		return false, err
	}
	return !pending.RestartedAt.IsZero(), nil
}

// waitGuardStarted waits, at most timeout and while ctx lasts, for a sign that
// a started guard runs: guard.lock held by another process, pending.json gone
// (a guard already finished the change), or RestartedAt set in pending.json.
// RestartedAt counts only when it was not set already before the spawn
// (restartedBefore): a re-spawned guard finds it set by the earlier one.
// Without such a sign it returns an error.
func waitGuardStarted(ctx context.Context, p Paths, restartedBefore bool, timeout, poll time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		started, err := guardStartedOnce(ctx, p, restartedBefore)
		if err != nil || started {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w within %s", ErrGuardNotStarted, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

func guardStartedOnce(ctx context.Context, p Paths, restartedBefore bool) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	held, err := guardLockHeld(ctx, p)
	if err != nil || held {
		return held, err
	}
	pending, err := ReadPending(p)
	if err != nil {
		return false, err
	}
	return pending == nil || (!restartedBefore && !pending.RestartedAt.IsZero()), nil
}

// guardStopPoll is how often WaitGuardStopped looks at guard.lock.
const guardStopPoll = 100 * time.Millisecond

// WaitGuardStopped waits, while ctx lasts, until no process holds guard.lock,
// that is, until a guard that was told to stop has ended. Callers bound it
// with a context deadline.
func WaitGuardStopped(ctx context.Context, p Paths) error {
	for {
		held, err := guardLockHeld(ctx, p)
		if err != nil {
			return err
		}
		if !held {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("launcherupdate: launcher guard still running: %w", ctx.Err())
		case <-time.After(guardStopPoll):
		}
	}
}
