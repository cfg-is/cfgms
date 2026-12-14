// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

const (
	// DefaultCommitTimeout is how long a guard waits for the new launcher's
	// commit marker before it restores the previous launcher. It covers the
	// service restart plus the launcher's startup window (30 s by default).
	DefaultCommitTimeout = 3 * time.Minute
	// DefaultPollInterval is how often a guard looks for the commit marker.
	DefaultPollInterval = time.Second
	// guardLockWait bounds the wait for guard.lock. A guard that cannot take
	// it at once knows another guard runs and leaves the change to it.
	guardLockWait = 200 * time.Millisecond
)

// ErrUntrustedDir is returned when a launcher directory could be changed by
// an account other than the one the guard runs as; the guard then does nothing.
var ErrUntrustedDir = errors.New("launcherupdate: launcher directory is not trusted")

// Guard finishes a launcher change that Place started (ADR-013 Amendment 1,
// point 6). It runs outside the steward service as
// `cfgms-steward launcher-guard`.
type Guard struct {
	Paths   Paths
	Service ServiceController
	// CommitTimeout is how long the guard waits for the commit marker;
	// zero means DefaultCommitTimeout.
	CommitTimeout time.Duration
	// PollInterval is how often the guard reads the commit marker; zero
	// means DefaultPollInterval.
	PollInterval time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Log receives one plain line per step; nil discards them.
	Log io.Writer
	// OpenLog, when set, opens a log file that the guard also writes to once
	// it holds guard.lock and the launcher directories passed the trust
	// check. A failure to open it is logged and the guard goes on.
	OpenLog func() (io.WriteCloser, error)
}

// RunGuard is the production guard: the fixed paths and the real service
// controller of the running OS.
func RunGuard(ctx context.Context, log io.Writer) error {
	p := DefaultPaths()
	g := &Guard{
		Paths: p, Service: NewServiceController(), Log: log,
		OpenLog: func() (io.WriteCloser, error) { return OpenGuardLog(p) },
	}
	_, err := g.Run(ctx)
	return err
}

// Run finishes the pending launcher change, if there is one, and returns how
// it ended. It returns "" and no error when there is nothing to do: no change
// is pending, or another guard holds guard.lock.
//
// The first guard of a change records RestartedAt, removes a stale commit
// marker and restarts the service. A guard that finds RestartedAt set was
// re-spawned (at steward start, or after a guard was lost) and does not
// restart: its wait starts at its own start, so a reboot during the change
// does not roll back a launcher that works.
//
// When a commit marker with the new launcher's SHA-256 and a time after the
// restart appears in time, the change is committed. Otherwise the previous
// launcher is put back at the fixed path and the service is restarted. When
// that restore fails, pending.json stays so that a later guard retries.
func (g *Guard) Run(ctx context.Context) (State, error) {
	g.defaults()
	started := g.Now()

	unlock, held, err := g.lock(ctx)
	if err != nil || !held {
		return "", err
	}
	defer unlock()

	pending, err := ReadPending(g.Paths)
	if err != nil {
		g.logf("read pending change: %v", err)
		return "", fmt.Errorf("launcherupdate: read pending change: %w", err)
	}
	if pending == nil {
		g.logf("no pending launcher change")
		return "", nil
	}
	g.logf("pending launcher change to version %q (sha256 %q)", pending.Version, pending.SHA256)
	if err := checkTrustedDirs(g.Paths); err != nil {
		g.logf("refusing to act: %v", err)
		return "", err
	}
	defer g.attachLogFile(started)()

	windowStart, notBefore, err := g.begin(ctx, pending, started)
	if err != nil {
		return StatePending, err
	}
	deadline := windowStart.Add(g.CommitTimeout)
	committed, err := g.awaitCommit(ctx, pending, notBefore, deadline)
	if err != nil {
		return StatePending, err
	}
	return g.finish(ctx, pending, committed)
}

// finish commits or rolls back, but only while pending.json still names this
// change: an install, an uninstall or a new placement may have cancelled or
// replaced it while the guard waited, and then the guard leaves everything as
// it is.
func (g *Guard) finish(ctx context.Context, pending *Pending, committed bool) (State, error) {
	if !g.sameChange(pending) {
		g.logf("change cancelled or replaced; leaving the fixed path as it is")
		return "", nil
	}
	if committed {
		return g.commit(pending)
	}
	return g.rollBack(ctx, pending,
		fmt.Sprintf("no commit marker from launcher %q within %s", pending.Version, g.CommitTimeout))
}

// sameChange reports whether pending.json still holds the change the guard
// started with (same version, hash and placement time).
func (g *Guard) sameChange(pending *Pending) bool {
	cur, err := ReadPending(g.Paths)
	if err != nil {
		g.logf("re-read pending change: %v", err)
		return false
	}
	return cur != nil && cur.Version == pending.Version && cur.SHA256 == pending.SHA256 &&
		cur.PlacedAt.Equal(pending.PlacedAt)
}

func (g *Guard) defaults() {
	if g.CommitTimeout <= 0 {
		g.CommitTimeout = DefaultCommitTimeout
	}
	if g.PollInterval <= 0 {
		g.PollInterval = DefaultPollInterval
	}
	if g.Now == nil {
		g.Now = time.Now
	}
	if g.Log == nil {
		g.Log = io.Discard
	}
}

// attachLogFile opens the log file (OpenLog), writes a run header to it and
// sends the following log lines to it as well. It returns the function that
// closes the file.
func (g *Guard) attachLogFile(started time.Time) func() {
	if g.OpenLog == nil {
		return func() {}
	}
	f, err := g.OpenLog()
	if err != nil {
		g.logf("open guard log file: %v", err)
		return func() {}
	}
	_, _ = fmt.Fprintf(f, "launcher-guard: run started %s (pid %d)\n", started.UTC().Format(time.RFC3339), os.Getpid())
	g.Log = io.MultiWriter(g.Log, f)
	return func() { _ = f.Close() }
}

func (g *Guard) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(g.Log, "launcher-guard: "+format+"\n", args...)
}

// lock takes guard.lock. held is false, with no error, when another guard
// holds it or when the launchers directory does not exist (then no change can
// be pending).
func (g *Guard) lock(ctx context.Context) (unlock func(), held bool, err error) {
	lockCtx, cancel := context.WithTimeout(ctx, guardLockWait)
	defer cancel()
	unlock, err = atomicfile.LockFile(lockCtx, g.Paths.GuardLockPath())
	switch {
	case err == nil:
		return unlock, true, nil
	case ctx.Err() != nil:
		return nil, false, ctx.Err()
	case errors.Is(err, context.DeadlineExceeded):
		g.logf("another launcher guard is running; nothing to do")
		return nil, false, nil
	case errors.Is(err, fs.ErrNotExist):
		g.logf("no launcher change directory; nothing to do")
		return nil, false, nil
	default:
		g.logf("take guard lock: %v", err)
		return nil, false, fmt.Errorf("launcherupdate: take guard lock: %w", err)
	}
}

// begin starts the wait. The first guard records RestartedAt, removes a stale
// commit marker and restarts the service; its window starts at the restart and
// a marker counts only after it. A re-spawned guard restarts nothing; its
// window starts at its own start and a marker counts after PlacedAt.
func (g *Guard) begin(ctx context.Context, pending *Pending, started time.Time) (windowStart, notBefore time.Time, err error) {
	if !pending.RestartedAt.IsZero() {
		g.logf("service was restarted for this change at %s; waiting for the commit marker without a restart",
			pending.RestartedAt.UTC().Format(time.RFC3339))
		return started, pending.PlacedAt, nil
	}
	pending.RestartedAt = g.Now()
	if err := WritePending(g.Paths, *pending); err != nil {
		g.logf("record restart time: %v", err)
		return time.Time{}, time.Time{}, fmt.Errorf("launcherupdate: record restart time: %w", err)
	}
	if err := RemoveCommit(g.Paths); err != nil {
		g.logf("remove stale commit marker: %v", err)
		return time.Time{}, time.Time{}, fmt.Errorf("launcherupdate: remove stale commit marker: %w", err)
	}
	g.logf("restarting the steward service")
	if err := g.Service.Restart(ctx); err != nil {
		// The new launcher may still have started; the wait decides.
		g.logf("restart the steward service: %v", err)
	}
	return pending.RestartedAt, pending.RestartedAt, nil
}

// awaitCommit polls the commit marker until it counts or deadline passes.
func (g *Guard) awaitCommit(ctx context.Context, pending *Pending, notBefore, deadline time.Time) (bool, error) {
	g.logf("waiting for the commit marker until %s", deadline.UTC().Format(time.RFC3339))
	for {
		if g.commitCounts(pending, notBefore) {
			return true, nil
		}
		if !g.Now().Before(deadline) {
			return false, nil
		}
		t := time.NewTimer(g.PollInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			g.logf("stopped while waiting; the change stays pending")
			return false, ctx.Err()
		case <-t.C:
		}
	}
}

// commitCounts reports whether the commit marker was written by the new
// launcher not before notBefore (a coarse clock may stamp both with the same
// time) while the fixed path still holds the new launcher. An unreadable
// marker does not count yet.
func (g *Guard) commitCounts(pending *Pending, notBefore time.Time) bool {
	c, err := ReadCommit(g.Paths)
	if err != nil {
		g.logf("read commit marker: %v", err)
		return false
	}
	if c == nil || c.SHA256 != pending.SHA256 || c.CommittedAt.Before(notBefore) {
		return false
	}
	atFixedPath, err := FileSHA256(g.Paths.LauncherPath)
	if err != nil || atFixedPath != pending.SHA256 {
		g.logf("commit marker found, but the fixed path does not hold launcher %q", pending.Version)
		return false
	}
	return true
}

func (g *Guard) commit(pending *Pending) (State, error) {
	g.logf("launcher %q committed", pending.Version)
	if err := WriteResult(g.Paths, Result{
		Version: pending.Version, SHA256: pending.SHA256, State: StateCommitted, At: g.Now(),
	}); err != nil {
		g.logf("write result: %v", err)
		return StatePending, fmt.Errorf("launcherupdate: write result: %w", err)
	}
	if err := RemovePending(g.Paths); err != nil {
		g.logf("remove pending change: %v", err)
		return StateCommitted, fmt.Errorf("launcherupdate: remove pending change: %w", err)
	}
	return StateCommitted, nil
}

// rollBack puts the previous launcher back at the fixed path, removes the
// commit marker, records the result, restarts the service and ends the change
// last: while pending.json exists no new change can be placed, so none starts
// while this guard still acts. When the restore fails, or the result cannot be
// written, the change stays pending for a later guard.
func (g *Guard) rollBack(ctx context.Context, pending *Pending, reason string) (State, error) {
	g.logf("%s; restoring the previous launcher", reason)
	if err := putAtFixedPath(g.Paths, g.Paths.PreviousPath(), pending.PreviousSHA256); err != nil {
		g.logf("restore the previous launcher: %v; the change stays pending", err)
		return StatePending, fmt.Errorf("launcherupdate: restore previous launcher: %w", err)
	}
	g.logf("previous launcher restored at the fixed path")
	var errs []error
	g.collect(&errs, "remove commit marker", RemoveCommit(g.Paths))
	resultErr := WriteResult(g.Paths, Result{
		Version: pending.Version, SHA256: pending.SHA256, State: StateRolledBack, At: g.Now(), Reason: reason,
	})
	g.collect(&errs, "write result", resultErr)
	g.logf("restarting the steward service")
	g.collect(&errs, "restart after rollback", g.Service.Restart(ctx))
	if resultErr == nil {
		g.collect(&errs, "remove pending change", RemovePending(g.Paths))
	}
	return StateRolledBack, errors.Join(errs...)
}

// collect logs a failed step and adds it to errs.
func (g *Guard) collect(errs *[]error, step string, err error) {
	if err == nil {
		return
	}
	g.logf("%s: %v", step, err)
	*errs = append(*errs, fmt.Errorf("launcherupdate: %s: %w", step, err))
}
