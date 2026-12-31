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
	"runtime"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
	"github.com/cfgis/cfgms/pkg/atomicfile"
)

const (
	// DefaultStartupWindow is the launcher's default startup window (its
	// --startup-window flag): a steward run that ends sooner, a service stop
	// included, counts as a failed startup, and the launcher rolls the steward
	// back unless that steward version is already known-good. No installed
	// service definition sets the flag. The floor launcher (v0.10.5) has the
	// same 30 s default. The steward waits past it before it places a declared
	// launcher, because the guard's service restart would otherwise roll back
	// a steward version that has just started.
	DefaultStartupWindow = 30 * time.Second
	// DefaultCommitTimeout is how long a guard waits for the new launcher's
	// commit marker before it restores the previous launcher. It covers the
	// service restart plus the launcher's startup window (DefaultStartupWindow).
	DefaultCommitTimeout = 3 * time.Minute
	// DefaultRespawnCommitTimeout is how long a re-spawned guard (one that
	// finds RestartedAt set, for example started by its boot registration
	// before the steward service is up) waits for the commit marker. It is
	// longer than DefaultCommitTimeout because a booting host may take a while
	// to start the service and bring the steward up.
	DefaultRespawnCommitTimeout = 10 * time.Minute
	// DefaultPollInterval is how often a guard looks for the commit marker.
	DefaultPollInterval = time.Second
	// guardLockWait bounds the wait for guard.lock. A guard that cannot take
	// it at once knows another guard runs and leaves the change to it.
	guardLockWait = 200 * time.Millisecond
)

// ErrUntrustedDir is returned when a launcher directory could be changed by
// an account other than the one the guard runs as; the guard then does nothing.
var ErrUntrustedDir = detachedjob.ErrUntrustedDir

// ErrGuardCannotRetry marks a guard failure that running the guard again at
// once would only repeat: pending.json cannot be read, the launcher
// directories are not trusted, or guard.lock cannot be opened. The guard then
// exits with GuardExitCannotRetry, which the Linux guard unit lists in
// RestartPreventExitStatus=, so systemd does not restart it in a loop. On
// macOS the guard command exits 0 instead, as launchd has no such list; Task
// Scheduler never restarts a guard that exited (the task has no
// RestartOnFailure). The registration stays, so the guard tries once more at
// the next boot.
var ErrGuardCannotRetry = errors.New("launcherupdate: the launcher guard cannot finish the change by retrying")

// GuardExitCannotRetry is the exit status of `cfgms-steward launcher-guard`
// for an error that carries ErrGuardCannotRetry.
const GuardExitCannotRetry = 78

// GuardExitStatus is the exit status of the guard command for err on this OS
// (guardExitStatus).
func GuardExitStatus(err error) int { return guardExitStatus(runtime.GOOS, err) }

// guardExitStatus is the guard's exit status for err on goos: 0 for nil,
// GuardExitCannotRetry for an error carrying ErrGuardCannotRetry, 1 otherwise.
// On darwin an error carrying ErrGuardCannotRetry exits 0: launchd has no
// RestartPreventExitStatus and restarts the guard job on any unsuccessful
// exit (detachedjob.Job.Plist), so only a successful exit keeps it from restarting in a
// loop; the registration stays for the next boot.
func guardExitStatus(goos string, err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrGuardCannotRetry) && goos == "darwin":
		return 0
	case errors.Is(err, ErrGuardCannotRetry):
		return GuardExitCannotRetry
	default:
		return 1
	}
}

// cannotRetry marks err with ErrGuardCannotRetry.
func cannotRetry(err error) error { return fmt.Errorf("%w: %w", ErrGuardCannotRetry, err) }

// Guard finishes a launcher change that Place started (ADR-013 Amendment 1,
// point 6). It runs outside the steward service as
// `cfgms-steward launcher-guard`.
type Guard struct {
	Paths   Paths
	Service ServiceController
	// CommitTimeout is how long the first guard of a change waits for the
	// commit marker after it restarted the service; zero means
	// DefaultCommitTimeout.
	CommitTimeout time.Duration
	// RespawnCommitTimeout is how long a re-spawned guard (RestartedAt
	// already set) waits from its own start; zero means
	// DefaultRespawnCommitTimeout.
	RespawnCommitTimeout time.Duration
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
	// Registration is the OS registration that starts this guard, also at
	// boot; the guard removes it once no change is pending. Nil means there
	// is nothing to remove.
	Registration GuardRegistration

	// window is the commit wait begin chose: CommitTimeout or
	// RespawnCommitTimeout.
	window time.Duration
}

// RunGuard is the production guard: the fixed paths and the real service
// controller of the running OS.
func RunGuard(ctx context.Context, log io.Writer) error {
	p := DefaultPaths()
	g := &Guard{
		Paths: p, Service: NewServiceController(), Log: log,
		OpenLog:      func() (io.WriteCloser, error) { return OpenGuardLog(p) },
		Registration: defaultGuardRegistration(),
	}
	_, err := g.Run(ctx)
	return err
}

// Run finishes the pending launcher change, if there is one, and returns how
// it ended. It returns "" and no error when there is nothing to do: no change
// is pending, another guard holds guard.lock, or the change was withdrawn or
// replaced before this guard recorded its restart.
//
// The guard's OS registration (Registration) is kept while the change is
// pending, so that a guard comes back at boot. Run removes it as its last step
// when it ends with no pending.json left: none at the start (also when the
// launchers directory does not exist), committed, rolled back, or cancelled.
// It keeps it when the change stays pending and when another guard holds
// guard.lock (that guard owns it). A failed removal is logged and returned
// with the state the change ended in; it never undoes a commit or rollback.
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

	unlock, done, err := g.lockOrUnregister(ctx)
	if done {
		return "", err
	}
	defer unlock()

	pending, err := ReadPending(g.Paths)
	if err != nil {
		g.logf("read pending change: %v", err)
		return "", cannotRetry(fmt.Errorf("launcherupdate: read pending change: %w", err))
	}
	if pending == nil {
		g.logf("no pending launcher change")
		return "", g.removeRegistration(ctx)
	}
	g.logf("pending launcher change to version %q (sha256 %q)", pending.Version, pending.SHA256)
	if err := checkTrustedDirs(g.Paths); err != nil {
		g.logf("refusing to act: %v", err)
		return "", cannotRetry(err)
	}
	defer g.attachLogFile(started)()

	windowStart, notBefore, err := g.begin(ctx, pending, started)
	if errors.Is(err, errChangeGone) {
		return "", g.endRegistration(ctx, nil)
	}
	if err != nil {
		return StatePending, err
	}
	deadline := windowStart.Add(g.window)
	committed, err := g.awaitCommit(ctx, pending, notBefore, deadline)
	if err != nil {
		return StatePending, err
	}
	state, err := g.finish(ctx, pending, committed)
	return state, g.endRegistration(ctx, err)
}

// GuardRegistration is the OS registration that starts the guard, also at
// boot, while a launcher change is pending (ADR-013 Amendment 1, point 6): the
// systemd unit cfgms-launcher-guard.service on Linux, the LaunchDaemon
// com.cfgms.launcher-guard on macOS, the scheduled task \CFGMS\LauncherGuard
// on Windows. Remove deletes it; a registration that is already gone is not
// an error. On macOS removing it ends the calling guard, and Task Scheduler
// may end the running instance of a task that is deleted, so the guard calls
// Remove last.
type GuardRegistration interface {
	Remove(ctx context.Context) error
}

// endRegistration removes the registration after finish when no pending.json
// is left; while one is (the change stays pending, or another change replaced
// it) the registration stays. err is what finish returned.
func (g *Guard) endRegistration(ctx context.Context, err error) error {
	pending, readErr := ReadPending(g.Paths)
	if readErr != nil || pending != nil {
		return err
	}
	return errors.Join(err, g.removeRegistration(ctx))
}

// removeRegistration removes the guard's OS registration, logging a failure.
func (g *Guard) removeRegistration(ctx context.Context) error {
	if g.Registration == nil {
		return nil
	}
	g.logf("no launcher change pending; removing the guard registration")
	if err := g.Registration.Remove(ctx); err != nil {
		g.logf("remove the guard registration: %v", err)
		return fmt.Errorf("launcherupdate: remove guard registration: %w", err)
	}
	g.logf("guard registration removed")
	return nil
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
		fmt.Sprintf("no commit marker from launcher %q within %s", pending.Version, g.window))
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
	if g.RespawnCommitTimeout <= 0 {
		g.RespawnCommitTimeout = DefaultRespawnCommitTimeout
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

// lockStatus is the outcome of taking guard.lock.
type lockStatus int

const (
	// lockHeld: this guard holds guard.lock.
	lockHeld lockStatus = iota
	// lockBusy: another guard holds it, and owns the change.
	lockBusy
	// lockNoDir: the launchers directory does not exist, so no change can be
	// pending.
	lockNoDir
)

// lockOrUnregister takes guard.lock (lock); done reports that Run has nothing
// more to do. Without a launchers directory it removes the registration and
// exits successfully, holding nothing. When the directory exists after that,
// a placement created it while the registration was removed; this guard no
// longer has a registration (no unit, no boot link), so it does not act on
// that change: a reboot inside the commit window would leave the new launcher
// without a guard. The placement's Spawn saw this guard running
// (ErrGuardRunning) and waits for it (awaitRunningGuard); once this guard has
// exited, guard.lock is free and the unit inactive, and the placement spawns
// a registered guard for the change. EnsureGuard waits the same way.
func (g *Guard) lockOrUnregister(ctx context.Context) (unlock func(), done bool, err error) {
	unlock, status, err := g.lock(ctx)
	if err != nil || status == lockBusy {
		return nil, true, err
	}
	if status == lockHeld {
		return unlock, false, nil
	}
	if err := g.removeRegistration(ctx); err != nil {
		return nil, true, err
	}
	if _, statErr := os.Stat(g.Paths.Dir()); statErr == nil {
		g.logf("a launcher change directory appeared while the registration was removed; " +
			"exiting without acting, so the placement starts a registered guard for it")
	}
	return nil, true, nil
}

// lock takes guard.lock. With lockBusy or lockNoDir there is no error and
// nothing to unlock.
func (g *Guard) lock(ctx context.Context) (unlock func(), status lockStatus, err error) {
	lockCtx, cancel := context.WithTimeout(ctx, guardLockWait)
	defer cancel()
	unlock, err = atomicfile.LockFile(lockCtx, g.Paths.GuardLockPath())
	switch {
	case err == nil:
		return unlock, lockHeld, nil
	case ctx.Err() != nil:
		return nil, lockBusy, ctx.Err()
	case errors.Is(err, context.DeadlineExceeded):
		g.logf("another launcher guard is running; nothing to do")
		return nil, lockBusy, nil
	case errors.Is(err, fs.ErrNotExist):
		g.logf("no launcher change directory; nothing to do")
		return nil, lockNoDir, nil
	default:
		g.logf("take guard lock: %v", err)
		return nil, lockBusy, cannotRetry(fmt.Errorf("launcherupdate: take guard lock: %w", err))
	}
}

// errChangeGone: begin found that pending.json no longer describes the change
// Run read (it was withdrawn or replaced), and did nothing.
var errChangeGone = errors.New("launcherupdate: the pending change was withdrawn or replaced")

// begin starts the wait and sets its length (g.window). The first guard
// records RestartedAt, removes a stale commit marker and restarts the
// service; its window (CommitTimeout) starts at the restart and a marker
// counts only after it. It first checks that pending.json still describes the
// change, and returns errChangeGone without writing anything when it does
// not. A re-spawned guard restarts nothing; its window
// (RespawnCommitTimeout) starts at its own start and a marker counts after
// PlacedAt.
func (g *Guard) begin(ctx context.Context, pending *Pending, started time.Time) (windowStart, notBefore time.Time, err error) {
	if !pending.RestartedAt.IsZero() {
		g.window = g.RespawnCommitTimeout
		g.logf("service was restarted for this change at %s; waiting for the commit marker without a restart",
			pending.RestartedAt.UTC().Format(time.RFC3339))
		return started, pending.PlacedAt, nil
	}
	g.window = g.CommitTimeout
	// pending.json may have been withdrawn or replaced since Run read it;
	// writing it now would bring a change back that no longer exists.
	if !g.sameChange(pending) {
		g.logf("change withdrawn or replaced before the restart; leaving everything as it is")
		return time.Time{}, time.Time{}, errChangeGone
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
