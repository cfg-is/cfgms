// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// On macOS a job is a LaunchDaemon defined by a plist in
// /Library/LaunchDaemons with RunAtLoad and KeepAlive SuccessfulExit false
// (Plist): Register writes the plist and Start bootstraps it, so the program
// runs outside the steward service, lives through a restart of it and comes
// back after a reboot while the plist is there. launchctl runs from its fixed
// path with fixed verbs, the fixed label and the fixed plist path.

const (
	// jobGoneTimeout bounds the wait, after a bootout, for launchd to unload
	// the job (waitJobGone).
	jobGoneTimeout = 10 * time.Second
	jobGonePoll    = 200 * time.Millisecond
	// bootstrapAttempts and bootstrapBackoff bound the retries of a bootstrap
	// that exits launchctlIOError (bootstrapRetrying).
	bootstrapAttempts = 4
	bootstrapBackoff  = 500 * time.Millisecond
)

// RunLaunchctl runs launchctl with fixed arguments and returns its combined
// output. argv[0] is always LaunchctlPath.
func RunLaunchctl(ctx context.Context, args ...string) ([]byte, error) {
	// #nosec G204 -- the binary is the fixed /bin/launchctl and the arguments are fixed verbs plus the fixed label and plist path.
	return exec.CommandContext(ctx, LaunchctlPath, args...).CombinedOutput()
}

func (j Job) plistPath() string {
	if j.PlistPath != "" {
		return j.PlistPath
	}
	return "/Library/LaunchDaemons/" + j.LaunchdLabel + ".plist"
}

// target is the job's launchd service target.
func (j Job) target() string { return "system/" + j.LaunchdLabel }

// Available reports, without running anything, whether this host can register
// and start the job: launchctl is at its fixed path.
func (j Job) Available() error { return requireRegularFile(LaunchctlPath) }

// ClearFinished makes room for a new Start: it returns ErrJobRunning while an
// earlier instance may still run, and boots out a finished one (also one
// loaded from another plist path with the same label) and waits until launchd
// has unloaded it. A job that is not loaded needs nothing.
func (j Job) ClearFinished(ctx context.Context) error {
	out, err := RunLaunchctl(ctx, "print", j.target())
	bootout, err := classifyJob(out, err)
	if err != nil || !bootout {
		return err
	}
	if bout, berr := RunLaunchctl(ctx, "bootout", j.target()); berr != nil && !bootoutDone(berr) {
		return fmt.Errorf("detachedjob: launchctl bootout %s: %w: %s", j.target(), berr, bout)
	}
	return j.WaitUnloaded(ctx)
}

// Register writes the plist (root:wheel 0644, atomically). launchd loads it at
// the next boot; Start loads it now.
func (j Job) Register(context.Context) error {
	plist, err := j.Plist()
	if err != nil {
		return err
	}
	return writeRegistrationFile(j.plistPath(), j.TempPrefix, plist)
}

// Start bootstraps the job from its plist. bootstrap returns before the
// program runs.
func (j Job) Start(ctx context.Context) error {
	return bootstrapRetrying(ctx, RunLaunchctl, j.plistPath(), bootstrapAttempts, bootstrapBackoff)
}

// WaitUnloaded waits (bounded) until launchd no longer has the job loaded.
func (j Job) WaitUnloaded(ctx context.Context) error {
	return waitJobGone(ctx, RunLaunchctl, j.target(), jobGoneTimeout, jobGonePoll)
}

// Unregister deletes the plist, the files of AlsoRemove and temp files an
// interrupted plist write left, then boots the job out of launchd, which ends
// a running instance. The bootout comes last because it ends a job that calls
// Unregister from inside: launchd stops the job's process. A plist or job that
// is already gone is not an error.
func (j Job) Unregister(ctx context.Context) error {
	return errors.Join(j.RemoveRegistrationFiles(), j.Bootout(ctx))
}

// RemoveRegistrationFiles is the first part of Unregister: it deletes the
// plist, the files of AlsoRemove and temp files an interrupted plist write
// left. A job that stays loaded runs on. A job that has more to delete from
// inside calls it, deletes, and calls Bootout last.
func (j Job) RemoveRegistrationFiles() error {
	var errs []error
	for _, path := range append([]string{j.plistPath()}, j.AlsoRemove...) {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("detachedjob: remove plist: %w", err))
		}
	}
	return errors.Join(append(errs, removeRegistrationTemps(filepath.Dir(j.plistPath()), j.TempPrefix))...)
}

// Bootout is the last part of Unregister: it boots the job out of launchd,
// which ends a running instance. A job that is not loaded is not an error.
func (j Job) Bootout(ctx context.Context) error { return bootoutJob(ctx, j.target()) }

// bootoutJob boots the job target out. A job that is still exiting, or not
// loaded, counts as gone. When the caller is the job itself, launchd's
// SIGTERM cancels ctx (the job's signal context) and ends launchctl; the job
// is then on its way out, which is no failure.
func bootoutJob(ctx context.Context, target string) error {
	out, err := RunLaunchctl(ctx, "bootout", target)
	if bootoutDone(err) || errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	// bootout reports a missing job with an exit status of its own; print is
	// the check that answers 113 for a job that is not loaded.
	pout, perr := RunLaunchctl(ctx, "print", target)
	if LaunchctlExitCode(perr) == LaunchctlNotFound {
		return nil
	}
	return fmt.Errorf("detachedjob: launchctl bootout %s: %w: %s%s", target, err, out, pout)
}
