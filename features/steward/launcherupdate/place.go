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
	"runtime"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/version"
)

var (
	// ErrChangePending is returned while pending.json records a launcher change
	// that its guard has not committed or rolled back yet.
	ErrChangePending = errors.New("launcherupdate: a launcher change is already pending")
	// ErrDowngradeRefused is returned for a candidate older than the running
	// launcher (or one that cannot be compared with it) when the rollout did not
	// authorize a rollback (ADR-013 Amendment 1, point 3).
	ErrDowngradeRefused = errors.New("launcherupdate: launcher downgrade not authorized")
	// ErrAlreadyCurrent is returned when the fixed path already holds the
	// requested version with the requested bytes. Nothing was changed.
	ErrAlreadyCurrent = errors.New("launcherupdate: launcher is already current")
	// ErrPreviousNotRestored: CancelPending could not put launchers/previous/
	// back at the fixed path because it is missing or not the recorded
	// SHA-256 (no other failure); the change stays pending.
	ErrPreviousNotRestored = errors.New("launcherupdate: the previous launcher could not be put back")
)

// PlaceRequest is one verified launcher to place. The caller has already
// verified the publisher signature over SHA256 and the version, platform and
// arch it asked for; Place checks that SourcePath still has that SHA-256.
type PlaceRequest struct {
	// Version is the candidate launcher's semantic version.
	Version string
	// SHA256 is the lowercase hex SHA-256 the publisher signature covers.
	SHA256 string
	// SourcePath is the downloaded candidate.
	SourcePath string
	// RunningVersion is the version of the launcher that runs now; empty for a
	// launcher that predates version reporting, which admits any semantic
	// candidate. A non-empty RunningVersion that is not a semantic version
	// cannot be compared, so Place treats it like a newer running launcher and
	// refuses the candidate unless DowngradeAuthorized is set.
	RunningVersion string
	// StewardExe is the steward binary the guard runs from.
	StewardExe string
	// DowngradeAuthorized admits a candidate older than RunningVersion (or one
	// that cannot be compared with it).
	DowngradeAuthorized bool
}

// moveToFixedPath is putAtFixedPath. Tests wrap it to observe the files at the
// moment of the move and to stop the process right after it.
var moveToFixedPath = putAtFixedPath

// Place stages a verified launcher under <Root>/launchers/<version>/, keeps a
// copy of the running launcher as <Root>/launchers/previous/, writes
// pending.json, moves the new launcher into the fixed path and starts the guard
// (ADR-013 Amendment 1, point 5).
//
// Before it writes anything, Place asks the spawner whether a guard can run on
// this host (GuardSpawner.Preflight) and, once launchers/ exists, refuses a
// launcher root another account could change (the guard's own check).
//
// pending.json records the intent before the move, so a crash at any point
// after the move leaves a change that EnsureGuard hands to a guard at the next
// steward start; a crash before the move leaves pending.json with the old bytes
// still at the fixed path, and the guard's rollback to previous restores the
// same bytes. If the move fails, pending.json is removed; if the move may have
// left the fixed path empty, previous is put back, and when even that fails
// pending.json stays and a guard is started to retry the restore. When another
// guard is still running, Place waits for it (awaitRunningGuard): that guard
// may take the new change, or end so that the guard can be started after all.
// If the guard cannot be started, its registration is withdrawn (GuardWithdrawer), and,
// holding guard.lock, the previous launcher is put back and then pending.json
// is removed, so a new launcher never stays at the fixed path without a
// guard. When the withdrawal fails, or a guard holds guard.lock, a guard may
// still act and owns the change: Place leaves the new launcher, previous and
// pending.json to that guard (or to the guard its registration or the next
// steward start brings back) and returns both errors (guardNotStarted).
func Place(ctx context.Context, p Paths, req PlaceRequest, spawner GuardSpawner, now func() time.Time) error {
	if err := checkPlaceable(p, req); err != nil {
		return err
	}
	// Learn that no guard can run before anything is written.
	if err := spawner.Preflight(req.StewardExe); err != nil {
		return fmt.Errorf("%w: %w", ErrNoGuardCanRun, err)
	}
	staged, err := stageCandidate(p, req)
	if err != nil {
		return err
	}
	prevSHA, err := keepPrevious(p)
	if err != nil {
		return err
	}
	pending := Pending{
		Version:         req.Version,
		SHA256:          req.SHA256,
		PreviousVersion: req.RunningVersion,
		PreviousSHA256:  prevSHA,
		PlacedAt:        now(),
	}
	if err := WritePending(p, pending); err != nil {
		return fmt.Errorf("launcherupdate: write pending change: %w", err)
	}
	if err := moveToFixedPath(p, staged, req.SHA256); err != nil {
		if errors.Is(err, ErrFixedPathMayBeEmpty) {
			return recoverEmptyFixedPath(ctx, p, prevSHA, err, spawner, req.StewardExe)
		}
		return withdrawPending(p, err)
	}
	return startGuard(ctx, p, prevSHA, spawner, req.StewardExe)
}

// runningGuardMargin is how long Place waits for a guard that was already
// running when it spawned one, beyond the time the OS may hold back a guard
// restart (runningGuardWaitFor).
const runningGuardMargin = 30 * time.Second

// runningGuardWaitFor is the wait for a running guard on goos: on darwin
// launchd may hold a guard job that exited unsuccessfully for its
// ThrottleInterval (guardRestartThrottle) before it starts it again, and
// Spawn reports ErrGuardRunning for that whole time without anyone holding
// guard.lock, so the wait covers the throttle plus runningGuardMargin.
// Elsewhere it is runningGuardMargin.
func runningGuardWaitFor(goos string) time.Duration {
	if goos == "darwin" {
		return guardRestartThrottle*time.Second + runningGuardMargin
	}
	return runningGuardMargin
}

// runningGuardWait bounds how long Place waits for a guard that was already
// running when it spawned one (awaitRunningGuard); runningGuardPoll is how
// often it looks. Variables so tests can shorten them.
var (
	runningGuardWait = runningGuardWaitFor(runtime.GOOS)
	runningGuardPoll = 250 * time.Millisecond
)

// startGuard starts the guard for the change Place just placed. When another
// guard runs (ErrGuardRunning), it waits for that guard (awaitRunningGuard)
// instead of restoring the previous launcher underneath a guard that may have
// taken the new change. A guard that could not be started ends the placement
// (guardNotStarted).
func startGuard(ctx context.Context, p Paths, prevSHA string, spawner GuardSpawner, stewardExe string) error {
	err := spawner.Spawn(ctx, stewardExe)
	if errors.Is(err, ErrGuardRunning) {
		err = awaitRunningGuard(ctx, p, spawner, stewardExe)
	}
	if err != nil {
		return guardNotStarted(ctx, p, prevSHA, spawner, err)
	}
	return nil
}

// guardOwnsChange reports whether pending.json records that a guard restarted
// the service for the change (RestartedAt), or is gone because the change
// ended. An unreadable pending.json counts as neither.
func guardOwnsChange(p Paths) bool {
	pending, err := ReadPending(p)
	return err == nil && (pending == nil || !pending.RestartedAt.IsZero())
}

// awaitRunningGuard waits, at most runningGuardWait, after a Spawn found
// another guard running. It returns nil when that guard took the change
// (pending.json records RestartedAt) or the change already ended
// (pending.json gone). When guard.lock is free, the other guard has ended:
// it spawns once more, the normal path, and returns that result unless it is
// ErrGuardRunning again (on Linux a guard unit that is still active, on macOS
// a guard job launchd holds back for its ThrottleInterval), in which case it
// keeps waiting until the deadline. After the wait it returns an error
// wrapping ErrGuardRunning; Place then ends the change only if it can take
// guard.lock (guardNotStarted), without withdrawing the other guard's
// registration.
func awaitRunningGuard(ctx context.Context, p Paths, spawner GuardSpawner, stewardExe string) error {
	deadline := time.Now().Add(runningGuardWait)
	for {
		if guardOwnsChange(p) {
			return nil
		}
		if held, err := guardLockHeld(ctx, p); err == nil && !held {
			if err := spawner.Spawn(ctx, stewardExe); !errors.Is(err, ErrGuardRunning) {
				return err
			}
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: it did not take the change within %s", ErrGuardRunning, runningGuardWait)
		}
		select {
		case <-ctx.Done():
			return errors.Join(ErrGuardRunning, ctx.Err())
		case <-time.After(runningGuardPoll):
		}
	}
}

// guardNotStarted ends a placement whose guard could not be started (spawnErr):
// it withdraws the guard registration (unless another guard runs,
// ErrGuardRunning, and did not take the change within runningGuardWait) and
// then, holding guard.lock, puts the previous launcher back and removes
// pending.json. It never restores while a guard may act:
//
//   - When the withdrawal fails, a guard the failed start left may still run
//     or be stopping: it owns the change, and its rollback restores previous.
//   - When guard.lock is held, a guard runs; it is registered and will commit
//     or roll back the change.
//
// In both cases the change stays pending for that guard (leaveToGuard). While
// Place holds guard.lock no guard can act, and a guard that took the change
// just before (ErrGuardRunning, and pending.json now records RestartedAt or
// is gone) keeps it: Place returns nil as awaitRunningGuard would.
func guardNotStarted(ctx context.Context, p Paths, prevSHA string, spawner GuardSpawner, spawnErr error) error {
	cause := fmt.Errorf("%w: %w", ErrGuardStartFailed, spawnErr)
	guardRunning := errors.Is(spawnErr, ErrGuardRunning)
	if !guardRunning {
		if err := withdrawGuard(ctx, spawner); err != nil {
			return leaveToGuard(cause, err)
		}
	}
	unlock, err := lockForRestore(ctx, p)
	if err != nil {
		return leaveToGuard(cause, err)
	}
	defer unlock()
	if guardRunning && guardOwnsChange(p) {
		return nil
	}
	return restorePrevious(p, prevSHA, cause)
}

// errGuardHoldsLock: Place could not take guard.lock to end a change whose
// guard did not start, because a guard holds it.
var errGuardHoldsLock = errors.New("launcherupdate: a launcher guard holds guard.lock; the change is left to it")

// lockForRestore takes guard.lock without waiting (guardLockProbe), so no
// guard acts while Place puts the previous launcher back. It returns
// errGuardHoldsLock when a guard holds it. When the lock cannot be opened at
// all, no guard can hold it either (a guard exits without acting then), so
// the restore goes ahead without it; ctx being cancelled does not stop it.
func lockForRestore(ctx context.Context, p Paths) (unlock func(), err error) {
	lockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), guardLockProbe)
	defer cancel()
	unlock, err = atomicfile.LockFile(lockCtx, p.GuardLockPath())
	switch {
	case err == nil:
		return unlock, nil
	case errors.Is(err, context.DeadlineExceeded):
		return nil, errGuardHoldsLock
	default:
		return func() {}, nil
	}
}

// leaveToGuard is the result of a placement that leaves its change pending,
// with the new launcher and launchers/previous/ in place, to a guard that may
// still act (or to the one its registration or the next steward start brings
// back): cause joined with the reason (err).
func leaveToGuard(cause, err error) error {
	return errors.Join(cause, err)
}

// GuardWithdrawer is implemented by a GuardSpawner whose OS registration
// outlives a failed Spawn (the Linux unit, the macOS LaunchDaemon, the Windows
// scheduled task). Withdraw
// stops a guard the failed Spawn may still have started and removes the
// registration, as StopGuard does.
type GuardWithdrawer interface {
	Withdraw(ctx context.Context) error
}

// withdrawGuard withdraws the guard registration of a Spawn that failed for
// any reason but ErrGuardRunning (then another guard owns it), before Place
// puts the previous launcher back, so no registration stays for a change that
// ends here and no late guard acts during the restore. It returns the
// withdraw failure, if any.
func withdrawGuard(ctx context.Context, spawner GuardSpawner) error {
	w, ok := spawner.(GuardWithdrawer)
	if !ok {
		return nil
	}
	if err := w.Withdraw(ctx); err != nil {
		return fmt.Errorf("launcherupdate: withdraw launcher guard registration: %w", err)
	}
	return nil
}

// EnsureGuard starts the guard when a launcher change is pending, for a
// steward that starts while its guard is gone (for example after a reboot).
// When a guard already runs (ErrGuardRunning) it waits for it as Place does
// (awaitRunningGuard): a guard that runs may be exiting without acting (one
// that removed its registration when it found no launchers directory), so
// once guard.lock is free it spawns again, which registers the guard. A guard
// that took the change, or one still reported running when the wait ends,
// is not an error; a second guard exits on its own when another one holds
// the guard lock.
func EnsureGuard(ctx context.Context, p Paths, spawner GuardSpawner, stewardExe string) error {
	pending, err := ReadPending(p)
	if err != nil {
		return fmt.Errorf("launcherupdate: read pending change: %w", err)
	}
	if pending == nil {
		return nil
	}
	// The guard acts on these directories as SYSTEM or root: never start one
	// on a launcher root another account could change.
	if err := checkTrustedDirs(p); err != nil {
		return err
	}
	if err := spawner.Preflight(stewardExe); err != nil {
		return fmt.Errorf("%w: %w", ErrNoGuardCanRun, err)
	}
	err = spawner.Spawn(ctx, stewardExe)
	if errors.Is(err, ErrGuardRunning) {
		err = awaitRunningGuard(ctx, p, spawner, stewardExe)
	}
	if err != nil && !errors.Is(err, ErrGuardRunning) {
		return fmt.Errorf("%w: %w", ErrGuardStartFailed, err)
	}
	return nil
}

// checkPlaceable refuses a candidate while a change is pending, a candidate
// that is not a semantic version, an unauthorized downgrade, and a candidate
// the fixed path already holds.
func checkPlaceable(p Paths, req PlaceRequest) error {
	pending, err := ReadPending(p)
	if err != nil {
		return fmt.Errorf("launcherupdate: read pending change: %w", err)
	}
	if pending != nil {
		return fmt.Errorf("%w (version %s)", ErrChangePending, pending.Version)
	}
	if err := checkDowngrade(req); err != nil {
		return err
	}
	return checkAlreadyCurrent(p, req)
}

// CheckDowngrade applies Place's downgrade rule to a candidate version before
// anything is downloaded: it returns ErrDowngradeRefused for a candidate older
// than running (or one that cannot be compared with it) unless authorized, and
// ErrInvalidVersion for a candidate that is not a semantic version.
func CheckDowngrade(candidate, running string, authorized bool) error {
	return checkDowngrade(PlaceRequest{Version: candidate, RunningVersion: running, DowngradeAuthorized: authorized})
}

// checkDowngrade applies ADR-013 Amendment 1, point 3. An empty running
// version (a launcher that predates version reporting) admits any semantic
// candidate. A running version that is not semantic cannot be compared, so it
// is treated like an older candidate and needs the rollout's authorization.
func checkDowngrade(req PlaceRequest) error {
	if !version.IsSemantic(req.Version) {
		return fmt.Errorf("%w: %q", ErrInvalidVersion, req.Version)
	}
	if req.RunningVersion == "" || req.DowngradeAuthorized {
		return nil
	}
	cmp, err := version.CompareSemantic(req.Version, req.RunningVersion)
	if err != nil {
		return fmt.Errorf("%w: running launcher version %q cannot be compared", ErrDowngradeRefused, req.RunningVersion)
	}
	if cmp < 0 {
		return fmt.Errorf("%w: %s is older than the running %s", ErrDowngradeRefused, req.Version, req.RunningVersion)
	}
	return nil
}

// checkAlreadyCurrent reports ErrAlreadyCurrent when the running launcher has
// the candidate's version and the fixed path holds the candidate's bytes.
func checkAlreadyCurrent(p Paths, req PlaceRequest) error {
	if req.RunningVersion == "" {
		return nil
	}
	if cmp, err := version.CompareSemantic(req.Version, req.RunningVersion); err != nil || cmp != 0 {
		return nil
	}
	got, err := FileSHA256(p.LauncherPath)
	if err == nil && got == req.SHA256 {
		return ErrAlreadyCurrent
	}
	return nil
}

// stageCandidate checks the candidate's SHA-256 before it writes anything,
// copies it into <Root>/launchers/<version>/ and checks the SHA-256 of the
// bytes it wrote, returning the staged path. A mismatch after the copy (the
// source changed in between) removes the staged copy.
func stageCandidate(p Paths, req PlaceRequest) (string, error) {
	got, err := FileSHA256(req.SourcePath)
	if err != nil {
		return "", fmt.Errorf("launcherupdate: hash downloaded launcher: %w", err)
	}
	if got != req.SHA256 {
		return "", fmt.Errorf("%w: have %s, want %s", ErrHashMismatch, got, req.SHA256)
	}
	staged, err := prepareStageDir(p, req.Version)
	if err != nil {
		return "", err
	}
	got, err = copyExecutable(req.SourcePath, staged)
	if err != nil {
		return "", fmt.Errorf("launcherupdate: stage launcher: %w", err)
	}
	if got != req.SHA256 {
		_ = os.Remove(staged)
		return "", fmt.Errorf("%w: have %s, want %s", ErrHashMismatch, got, req.SHA256)
	}
	return staged, nil
}

// keepPrevious copies the launcher at the fixed path to
// <Root>/launchers/previous/ and returns the copy's SHA-256.
func keepPrevious(p Paths) (string, error) {
	sum, err := copyExecutable(p.LauncherPath, p.PreviousPath())
	if err != nil {
		return "", fmt.Errorf("launcherupdate: keep a copy of the running launcher: %w", err)
	}
	return sum, nil
}

// withdrawPending removes pending.json after a move that left the fixed path
// as it was. It returns cause joined with any removal failure.
func withdrawPending(p Paths, cause error) error {
	if err := RemovePending(p); err != nil {
		return errors.Join(cause, fmt.Errorf("launcherupdate: remove pending change: %w", err))
	}
	return cause
}

// recoverEmptyFixedPath handles a move that may have left the fixed path
// empty: it puts launchers/previous/ back and ends the change. When even that
// fails, pending.json stays and a guard is started, whose rollback retries
// the restore and restarts the service.
func recoverEmptyFixedPath(ctx context.Context, p Paths, prevSHA string, cause error, spawner GuardSpawner, stewardExe string) error {
	err := putAtFixedPath(p, p.PreviousPath(), prevSHA)
	if err == nil {
		return withdrawPending(p, cause)
	}
	cause = errors.Join(cause, fmt.Errorf("launcherupdate: restore previous launcher: %w", err))
	if err := spawner.Spawn(ctx, stewardExe); err != nil && !errors.Is(err, ErrGuardRunning) {
		return errors.Join(cause, fmt.Errorf("launcherupdate: start launcher guard: %w", err))
	}
	return cause
}

// CancelPending ends a launcher change that no guard will finish, for an
// install or uninstall that has stopped the guard: it puts
// <Root>/launchers/previous/ back at the fixed path, checked against the
// SHA-256 recorded in pending.json, and then removes pending.json, so a
// service started afterwards runs the launcher that worked and never an
// uncommitted new one. Nothing pending is not an error.
//
// When the previous launcher cannot be put back because it is missing or not
// the recorded SHA-256, pending.json stays and the error wraps
// ErrPreviousNotRestored: an install can still go on and write its own
// launcher to the fixed path (and end the change only after that write), and
// an uninstall can drop the change (RemovePending). Any other restore failure
// (an I/O error at the fixed path, ErrFixedPathMayBeEmpty) also keeps
// pending.json but does not wrap ErrPreviousNotRestored, so install and
// uninstall fail instead of dropping a change previous could still end.
//
// Like the guard, it first refuses a launcher root another account could
// change (checkTrustedDirs): such an account could forge pending.json's
// PreviousSHA256 and launchers/previous/ together and so have its binary put
// at the fixed path the service runs as root or SYSTEM. It then restores
// nothing, keeps pending.json and returns an error wrapping ErrUntrustedDir.
func CancelPending(p Paths) error {
	pending, err := ReadPending(p)
	if err != nil {
		return fmt.Errorf("launcherupdate: read pending change: %w", err)
	}
	if pending == nil {
		return nil
	}
	if err := checkTrustedDirs(p); err != nil {
		return fmt.Errorf("launcherupdate: refusing to restore the previous launcher: %w", err)
	}
	if err := putAtFixedPath(p, p.PreviousPath(), pending.PreviousSHA256); err != nil {
		if previousBroken(p, err) {
			return fmt.Errorf("%w: %w", ErrPreviousNotRestored, err)
		}
		return fmt.Errorf("launcherupdate: restore previous launcher: %w", err)
	}
	return withdrawPending(p, nil)
}

// previousBroken reports whether a failed restore (err from putAtFixedPath)
// failed because launchers/previous/ itself is unusable: it is missing, or its
// bytes are not the recorded SHA-256. Any other failure (an I/O error at the
// fixed path, ErrFixedPathMayBeEmpty) may pass on a retry, so it is not
// reported as ErrPreviousNotRestored, which lets install and uninstall go on
// without the previous launcher.
func previousBroken(p Paths, err error) bool {
	if errors.Is(err, ErrFixedPathMayBeEmpty) {
		return false
	}
	if errors.Is(err, ErrHashMismatch) {
		return true
	}
	_, statErr := os.Lstat(p.PreviousPath())
	return errors.Is(err, fs.ErrNotExist) && errors.Is(statErr, fs.ErrNotExist)
}

// restorePrevious puts <Root>/launchers/previous/ back at the fixed path and
// then removes pending.json, after a placement that could not be guarded. When
// the restore itself fails, pending.json stays so that EnsureGuard starts a
// guard for the new launcher at the next steward start. It returns cause
// joined with any restore failure.
func restorePrevious(p Paths, prevSHA string, cause error) error {
	if err := putAtFixedPath(p, p.PreviousPath(), prevSHA); err != nil {
		return errors.Join(cause, fmt.Errorf("launcherupdate: restore previous launcher: %w", err))
	}
	return withdrawPending(p, cause)
}

// prepareStageDir creates launchers/ and launchers/previous/, refuses a
// launcher root another account could change (checkTrustedDirs, the check the
// guard makes before it acts), then creates launchers/<version>/ and returns
// the staged launcher's path in it.
func prepareStageDir(p Paths, version string) (string, error) {
	staged, err := p.StagedPath(version)
	if err != nil {
		return "", err
	}
	if err := ensureDirs0755(p.Dir()); err != nil {
		return "", err
	}
	// launchers\ gets its private ACL (Windows) before anything is created
	// in it, so everything below inherits it.
	if err := detachedjob.SecurePrivateDir(p.Dir()); err != nil {
		return "", fmt.Errorf("launcherupdate: secure %s: %w", p.Dir(), err)
	}
	previous := filepath.Dir(p.PreviousPath())
	if err := ensureDirs0755(previous); err != nil {
		return "", err
	}
	// previous\ gets the private ACL and owner explicitly too (Windows): a
	// directory takes its owner from the creating token, not from launchers\,
	// and the guard trusts only a SYSTEM or Administrators owner.
	if err := detachedjob.SecurePrivateDir(previous); err != nil {
		return "", fmt.Errorf("launcherupdate: secure %s: %w", previous, err)
	}
	if err := checkTrustedDirs(p); err != nil {
		return "", err
	}
	if err := ensureDirs0755(filepath.Dir(staged)); err != nil {
		return "", err
	}
	return staged, nil
}

// ensureDirs0755 creates each dir with mode 0755 whatever the umask is,
// because the guard refuses to act on a launcher directory that is group or
// other writable.
func ensureDirs0755(dirs ...string) error {
	for _, dir := range dirs {
		// #nosec G301 -- launcher directories must stay traversable like versions/.
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("launcherupdate: create %s: %w", filepath.Base(dir), err)
		}
		// #nosec G302 -- see above; Chmod undoes a permissive umask.
		if err := os.Chmod(dir, 0o755); err != nil {
			return fmt.Errorf("launcherupdate: set mode of %s: %w", filepath.Base(dir), err)
		}
	}
	return nil
}
