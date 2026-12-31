// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	// maxAttempts is how often a removal is started before it counts as failed.
	maxAttempts = 10
	// goWait bounds the wait for the steward to report that the removal started.
	goWait = time.Minute
	// lockWait bounds the wait for job.lock. Starter and Withdraw hold it only
	// for a moment, a running job for its whole run.
	lockWait = 5 * time.Second
	// identityTries is how often one run tries to remove the identity, and
	// identityEvery the wait between two tries.
	identityTries = 3
	identityEvery = 5 * time.Second
	// removalTries is how often one run tries a removal that failed after the
	// service was removed, and removalEvery the wait between two tries.
	removalTries = 3
	removalEvery = 30 * time.Second
	// tryAgainNote ends the reason of a failure that the job goes on trying.
	tryAgainNote = "the device tries again at its next start"
)

var (
	errLockHeld = errors.New("removaljob: another job runs")
	// errDiscarded means that the steward took back the removal before the job
	// began it.
	errDiscarded = errors.New("removaljob: the removal was discarded")
)

// Runner is the job.
type Runner struct {
	// Folder is DefaultFolder in production, Job NewJob of it.
	Folder string
	Job    Job
	// Remove removes the agent. It calls uninstalled as soon as it has removed
	// the service, and hook once, while the identity is still on the device: with what is left so far and nil when only the identity is
	// left, or with the failure. It removes the identity only when hook returns
	// nil, and then only if nothing failed before. left names what stays on the
	// device.
	Remove func(uninstalled func(), hook func(left []string, err error) error) (left []string, err error)
	// RemoveIdentity removes the identity alone, which is all that a job does
	// whose removal is finished.
	RemoveIdentity func() error
	// ServiceInstalled reports whether a steward service is installed. It tells
	// a new installation from what a removal left.
	ServiceInstalled func() (bool, error)
	// Report sends one report to the controller of m, once.
	Report ReportFunc
	// StewardID reads the steward ID of the identity stored in certStoreDir.
	// Another one than the marker's means that the device was enrolled again.
	// An error, or "", does not stop the job.
	StewardID func(certStoreDir string) (string, error)
	// DeleteAtRestart is removal.DeleteAtRestart() in production: nil except on
	// Windows, where the running program cannot be deleted.
	DeleteAtRestart func(path string) error
	// RetryIdentityEvery and RetryRemovalEvery override identityEvery and
	// removalEvery; zero means the default.
	RetryIdentityEvery time.Duration
	RetryRemovalEvery  time.Duration
	// The waits and report retries; zero means the default.
	GoWait         time.Duration
	LockWait       time.Duration
	AttemptTimeout time.Duration
	RetryFirst     time.Duration
	RetryMax       time.Duration
	FinishedFor    time.Duration
	FailedFor      time.Duration
	DeniedFor      time.Duration
	// Log may be nil.
	Log logging.Logger
}

// Run runs the job. It removes nothing without a valid marker. It returns nil
// when there is nothing left to do, and an error when the job has to run again;
// ExitStatus gives the exit status. Cancelling ctx, as a shutdown does, keeps
// the identity and the registration. Every error it returns is a runError.
func (r *Runner) Run(ctx context.Context) error {
	if err := r.run(ctx); err != nil {
		return runError{err}
	}
	return nil
}

func (r *Runner) run(ctx context.Context) error {
	if !r.complete() {
		return noRestart(errors.New("removaljob: the runner is not complete"))
	}
	if _, err := loadMarker(r.Folder); err != nil {
		return r.abandon(ctx, err)
	}
	unlock, err := r.lock(ctx)
	if errors.Is(err, errLockHeld) {
		return nil
	}
	if err != nil {
		return noLaunchdRestart(err)
	}
	defer unlock()
	return r.runLocked(ctx)
}

// runLocked is the run of the job that holds job.lock.
func (r *Runner) runLocked(ctx context.Context) error {
	// Read again: the job that held the lock may have changed it.
	m, err := loadMarker(r.Folder)
	if err != nil {
		return r.drop(ctx, err)
	}
	if err := r.checkTrust(); err != nil {
		return noRestart(err)
	}
	m.Attempts++
	m.noService = m.State == StateFinished || m.ServiceRemoved
	if err := saveMarker(r.Folder, m); err != nil {
		return noLaunchdRestart(err)
	}
	return r.ended(r.resume(ctx, &m), m.Attempts)
}

// ended is the result of a run, the attempts-th, that resume ended with err.
func (r *Runner) ended(err error, attempts int) error {
	switch {
	case errors.Is(err, errDiscarded):
		logger(r.Log).Info(errDiscarded.Error())
		return nil
	case err != nil && attempts > maxAttempts:
		// The OS must not start the job again and again.
		return noRestart(err)
	}
	return err
}

// complete reports whether every part the job needs is set.
func (r *Runner) complete() bool {
	return r.Job != nil && r.Report != nil && r.StewardID != nil &&
		r.Remove != nil && r.RemoveIdentity != nil && r.ServiceInstalled != nil
}

// resume goes on where the marker says the removal is.
func (r *Runner) resume(ctx context.Context, m *Marker) error {
	switch {
	case r.enrolledAgain(*m):
		return r.cleanUp(ctx, StateFailed)
	case m.State == StateFailed && m.Attempts > maxAttempts:
		return r.cleanUp(ctx, StateFailed)
	case m.State == StateFailed:
		return r.endFailed(ctx, m)
	case m.noService:
		return r.resumeBegun(ctx, m)
	case m.Attempts > maxAttempts:
		return r.giveUp(ctx, m)
	}
	if err := r.awaitGo(ctx); err != nil {
		return err
	}
	return r.remove(ctx, m)
}

// resumeBegun goes on with a removal after which a steward service that is
// installed is a new one: of which only the identity is left, or that failed or
// was interrupted after the service was removed. Without knowing whether there is one, nothing is removed.
func (r *Runner) resumeBegun(ctx context.Context, m *Marker) error {
	_, err := r.installation(m)
	switch {
	case replaced(err):
		return r.leave(ctx, m, err)
	case m.Attempts > maxAttempts:
		return r.giveUp(ctx, m)
	case err != nil && m.State == StateFinished:
		return noRestart(fmt.Errorf("removaljob: %w", err))
	case err != nil:
		return r.deferRemoval(ctx, m, err, m.Left)
	}
	if err := r.awaitGo(ctx); err != nil {
		return err
	}
	if m.State == StateFinished {
		return r.endIdentity(ctx, m, r.identityStage(ctx, m))
	}
	return r.remove(ctx, m)
}

// giveUp ends a job at the run limit. It reports the failure, with that of the
// last run that recorded one, unless the controller has it already. Of a
// finished removal only the identity can be left, which the log then names.
func (r *Runner) giveUp(ctx context.Context, m *Marker) error {
	if m.State == StateFinished {
		r.logIdentityLeft(*m)
		return r.cleanUp(ctx, StateFinished)
	}
	logger(r.Log).Error("removaljob: the removal did not succeed, the job gives up",
		"starts", m.Attempts-1)
	if m.RetryReported {
		return r.cleanUp(ctx, StateFailed)
	}
	reason := fmt.Sprintf("the removal was interrupted %d times", maxAttempts)
	if m.Reason != "" {
		reason = fmt.Sprintf("gave up after %d starts: %s", maxAttempts, m.Reason)
	}
	return r.fail(ctx, m, reason, m.Left)
}

// serviceRemoved records, at once, that the steward service is gone.
func (r *Runner) serviceRemoved(m *Marker) {
	if m.ServiceRemoved {
		return
	}
	m.ServiceRemoved = true
	r.record(*m, "removaljob: the removal of the service was not recorded")
}

// identityStage reports, if that is still to do, and removes the identity.
func (r *Runner) identityStage(ctx context.Context, m *Marker) error {
	if err := r.onlyIdentityLeft(ctx, m, m.Left); err != nil {
		return err
	}
	return r.RemoveIdentity()
}

// endIdentity ends the job by the result of the identity stage, and tries that
// stage again before it leaves it to the next boot.
func (r *Runner) endIdentity(ctx context.Context, m *Marker, err error) error {
	for try := 1; ; try++ {
		switch {
		case err == nil:
			return r.cleanUp(ctx, StateFinished)
		case replaced(err):
			return r.leave(ctx, m, err)
		case ctx.Err() != nil:
			return fmt.Errorf("removaljob: interrupted: %w", errors.Join(ctx.Err(), err))
		case try == identityTries:
			return noRestart(fmt.Errorf("removaljob: the identity was not removed: %w", err))
		}
		logger(r.Log).Warn("removaljob: the identity was not removed, trying again",
			"error", logging.SanitizeLogValue(err.Error()))
		if pause(ctx, orDefault(r.RetryIdentityEvery, identityEvery)) {
			err = r.identityStage(ctx, m)
		}
	}
}

// logIdentityLeft names the identity folder of a job that gives up, when it is
// still there.
func (r *Runner) logIdentityLeft(m Marker) {
	if _, err := os.Lstat(m.CertStoreDir); errors.Is(err, fs.ErrNotExist) {
		return
	}
	logger(r.Log).Error("removaljob: the identity was not removed; remove this folder by hand",
		"folder", logging.SanitizeLogValue(m.CertStoreDir))
}

// pause waits for d and reports false when ctx ends first.
func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// abandon ends a job that has no valid marker, unless another job runs.
func (r *Runner) abandon(ctx context.Context, cause error) error {
	held, err := lockHeld(ctx, r.Folder)
	if err != nil || held {
		return noLaunchdRestart(err)
	}
	return r.drop(ctx, cause)
}

// drop cleans up after a marker that is not there or has invalid content. A
// marker that could not be read is an error, so that the job runs again.
func (r *Runner) drop(ctx context.Context, cause error) error {
	missing := errors.Is(cause, fs.ErrNotExist)
	if !missing && !errors.Is(cause, errInvalidMarker) {
		return noLaunchdRestart(fmt.Errorf("removaljob: the marker was not read: %w", cause))
	}
	if !missing {
		logger(r.Log).Error("removaljob: the marker cannot be used, nothing is removed",
			"error", logging.SanitizeLogValue(cause.Error()))
	}
	return r.cleanUp(ctx, StateFailed)
}

// lock takes job.lock.
func (r *Runner) lock(ctx context.Context) (func(), error) {
	wait, cancel := context.WithTimeout(ctx, orDefault(r.LockWait, lockWait))
	defer cancel()
	unlock, err := atomicfile.LockFile(wait, filepath.Join(r.Folder, lockName))
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return nil, errLockHeld
	}
	if err != nil {
		return nil, fmt.Errorf("removaljob: take job.lock: %w", err)
	}
	return unlock, nil
}

// checkTrust refuses a folder or program another account could change.
func (r *Runner) checkTrust() error {
	if err := detachedjob.CheckPrivateDir(r.Folder); err != nil {
		return fmt.Errorf("removaljob: %w", err)
	}
	if err := detachedjob.CheckExeTrusted(r.Folder, CopyPath(r.Folder)); err != nil {
		return fmt.Errorf("removaljob: %w", err)
	}
	return nil
}

// awaitGo waits until the steward has reported the start, and no longer than
// goWait: a job that runs again after a restart of the device goes on. A marker
// that the steward deleted means that it discarded the removal.
func (r *Runner) awaitGo(ctx context.Context) error {
	discarded := false
	_, err := waitFor(ctx, orDefault(r.GoWait, goWait), func() (bool, error) {
		_, err := os.Lstat(filepath.Join(r.Folder, markerName))
		discarded = errors.Is(err, fs.ErrNotExist)
		_, err = os.Lstat(filepath.Join(r.Folder, goName))
		return discarded || err == nil, nil
	})
	if err != nil || ctx.Err() != nil {
		return fmt.Errorf("removaljob: stopped before the removal: %w", errors.Join(ctx.Err(), err))
	}
	if discarded {
		return errDiscarded
	}
	return nil
}

// remove runs the removal and ends the job by its result. Once the service is
// removed nobody can ask the device again, so a failure from then on is tried
// again, as is one after which the service cannot be looked up.
func (r *Runner) remove(ctx context.Context, m *Marker) error {
	for try := 1; ; try++ {
		left, err := r.removeOnce(ctx, m)
		var listed bool
		var now error
		if err != nil {
			listed, now = r.installation(m)
		}
		switch {
		case decidedByIdentity(ctx, *m, err):
			return r.endIdentity(ctx, m, err)
		case replaced(now):
			return r.leave(ctx, m, now)
		case listed && !m.ServiceRemoved:
			return r.fail(ctx, m, err.Error(), left)
		case try == removalTries:
			return r.deferRemoval(ctx, m, err, left)
		}
		if !r.waitToRetry(ctx, err) {
			return fmt.Errorf("removaljob: interrupted: %w", errors.Join(ctx.Err(), err))
		}
		if now := r.stillThere(m); now != nil {
			return r.leave(ctx, m, now)
		}
	}
}

// waitToRetry waits before the next try and reports false when ctx ends first.
func (r *Runner) waitToRetry(ctx context.Context, cause error) bool {
	logger(r.Log).Warn("removaljob: the removal failed, trying again",
		"error", logging.SanitizeLogValue(cause.Error()))
	return pause(ctx, orDefault(r.RetryRemovalEvery, removalEvery))
}

// removeOnce runs the removal once.
func (r *Runner) removeOnce(ctx context.Context, m *Marker) ([]string, error) {
	return r.Remove(func() { r.serviceRemoved(m) }, func(left []string, failed error) error {
		if failed != nil {
			return failed
		}
		return r.onlyIdentityLeft(ctx, m, left)
	})
}

// decidedByIdentity reports whether endIdentity ends a removal with err: it
// succeeded, was stopped, or got as far as the identity.
func decidedByIdentity(ctx context.Context, m Marker, err error) bool {
	return err == nil || replaced(err) || ctx.Err() != nil || m.State == StateFinished
}

// deferRemoval leaves a failed removal to the next boot, and reports the
// failure once. The marker and the registration stay; the marker keeps the
// failure, and is saved also when an earlier save of it failed.
func (r *Runner) deferRemoval(ctx context.Context, m *Marker, cause error, left []string) error {
	logger(r.Log).Error("removaljob: the removal failed, "+tryAgainNote,
		"error", logging.SanitizeLogValue(cause.Error()))
	m.Reason, m.Left = failedReason(cause.Error()), cleanNotes(left, maxNotes)
	r.record(*m, "removaljob: the failure was not recorded")
	if !m.RetryReported {
		err := r.send(ctx, *m, deferredReport(*m, cause.Error(), left), orDefault(r.FailedFor, failedFor))
		switch {
		case err == nil:
			m.RetryReported = true
			r.record(*m, "removaljob: the sent report was not recorded")
		case ctx.Err() != nil:
			return fmt.Errorf("removaljob: interrupted while reporting: %w", ctx.Err())
		default:
			logger(r.Log).Warn("removaljob: the removal was not reported",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	return noRestart(fmt.Errorf("removaljob: the removal failed: %w", cause))
}

// record saves the marker and logs msg when that fails.
func (r *Runner) record(m Marker, msg string) {
	if err := saveMarker(r.Folder, m); err != nil {
		logger(r.Log).Warn(msg, "error", logging.SanitizeLogValue(err.Error()))
	}
}

// onlyIdentityLeft records that the removal is finished but for the identity
// and reports it while the identity can still sign the report. An error keeps
// the identity on the device. The installation is looked at before the report,
// which the identity signs, and after it, right before the identity is removed.
func (r *Runner) onlyIdentityLeft(ctx context.Context, m *Marker, left []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.stillThere(m); err != nil {
		return err
	}
	next := *m
	next.State, next.Left = StateFinished, cleanNotes(left, maxNotes)
	next.ServiceRemoved = true
	if err := saveMarker(r.Folder, next); err != nil {
		return err
	}
	*m = next
	// A later try of the same run does not send again: the run would outlast
	// the time limit of its task.
	if !m.Reported && !m.finishedSent {
		m.finishedSent = true
		err := r.send(ctx, *m, r.finishedReport(*m, left), orDefault(r.FinishedFor, finishedFor))
		if err == nil || ctx.Err() == nil {
			r.recordSent(m, err)
		}
	}
	// Cancelled, also just after the report went out: the identity stays.
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.stillThere(m)
}

// recordSent records a report the controller took, and logs one it did not.
func (r *Runner) recordSent(m *Marker, sendErr error) {
	if sendErr != nil {
		logger(r.Log).Warn("removaljob: the removal was not reported",
			"error", logging.SanitizeLogValue(sendErr.Error()))
		return
	}
	m.Reported = true
	r.record(*m, "removaljob: the sent report was not recorded")
}

// fail records a failed removal, reports it and cleans up.
func (r *Runner) fail(ctx context.Context, m *Marker, reason string, left []string) error {
	logger(r.Log).Error("removaljob: the removal failed", "error", logging.SanitizeLogValue(reason))
	m.State, m.Reported = StateFailed, false
	m.Reason, m.Left = failedReason(reason), cleanNotes(left, maxNotes)
	r.record(*m, "removaljob: the failure was not recorded")
	return r.endFailed(ctx, m)
}

// endFailed reports a failed removal and cleans up.
func (r *Runner) endFailed(ctx context.Context, m *Marker) error {
	if !m.Reported {
		err := r.send(ctx, *m, failedReport(*m), orDefault(r.FailedFor, failedFor))
		if ctx.Err() != nil && err != nil {
			return fmt.Errorf("removaljob: interrupted while reporting: %w", ctx.Err())
		}
		r.recordSent(m, err)
		if ctx.Err() != nil {
			// The report is recorded; the next run cleans up.
			return fmt.Errorf("removaljob: interrupted after reporting: %w", ctx.Err())
		}
	}
	return r.cleanUp(ctx, StateFailed)
}
