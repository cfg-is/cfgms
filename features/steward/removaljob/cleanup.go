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
)

// cleanUp removes the registration and the folder; state is the outcome of the
// removal, StateFailed also when there was none.
func (r *Runner) cleanUp(ctx context.Context, state string) error {
	return noLaunchdRestart(r.removeJob(ctx, state))
}

// removeJob removes the registration and the folder in the order of this OS.
func (r *Runner) removeJob(ctx context.Context, state string) error {
	if split, ok := r.Job.(splitUnregister); ok {
		return r.cleanUpSplit(ctx, split, state)
	}
	if r.programLocked() {
		return r.cleanUpLocked(ctx, state)
	}
	unregister, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	// The folder stays while the registration does, so that the next run of
	// the job tries again.
	if err := r.Job.Unregister(unregister); err != nil {
		return fmt.Errorf("removaljob: remove the registration: %w", err)
	}
	return r.deleteFolder(state)
}

// cleanUpLocked is the order where the running program cannot be deleted
// (Windows): the files first and the registration last, because it is not
// known whether Task Scheduler ends a running instance when its task is
// deleted. While the state cannot be deleted the registration stays.
func (r *Runner) cleanUpLocked(ctx context.Context, state string) error {
	if err := r.deleteState(); err != nil {
		return err
	}
	return errors.Join(r.scheduleProgram(state), r.unregisterWithRetries(ctx))
}

// unregisterWithRetries tries unregisterTries times to remove the registration.
func (r *Runner) unregisterWithRetries(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	var err error
	for try := 1; ; try++ {
		if err = r.Job.Unregister(ctx); err == nil {
			return nil
		}
		if try == unregisterTries || ctx.Err() != nil {
			return fmt.Errorf("removaljob: remove the registration: %w", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(orDefault(r.RetryFirst, retryFirst)):
		}
	}
}

// cleanUpSplit boots the job out last, because that ends this process.
func (r *Runner) cleanUpSplit(ctx context.Context, job splitUnregister, state string) error {
	if err := job.RemoveRegistrationFiles(); err != nil {
		return fmt.Errorf("removaljob: remove the registration: %w", err)
	}
	err := r.deleteFolder(state)
	// ctx stays cancellable: launchd's SIGTERM, which the bootout causes,
	// cancels it, and that is how the bootout is known to have worked.
	if ctx.Err() != nil {
		ctx = context.WithoutCancel(ctx)
	}
	bootout, cancel := context.WithTimeout(ctx, cleanupTimeout)
	defer cancel()
	return errors.Join(err, job.Bootout(bootout))
}

// deleteFolder deletes the folder. Where the running program cannot be deleted
// it deletes the state and schedules the rest (scheduleProgram).
func (r *Runner) deleteFolder(state string) error {
	if !r.programLocked() {
		if err := os.RemoveAll(r.Folder); err != nil {
			return fmt.Errorf("removaljob: delete the folder: %w", err)
		}
		return nil
	}
	if err := r.deleteState(); err != nil {
		return err
	}
	return r.scheduleProgram(state)
}

// scheduleProgram schedules, after a finished removal, the program, job.lock
// and the folder for deletion at the next restart. After a failed one the
// program stays and a later Start replaces it.
func (r *Runner) scheduleProgram(state string) error {
	if state != StateFinished || r.DeleteAtRestart == nil {
		return nil
	}
	var errs []error
	// The folder comes last: it must be empty when its turn comes.
	for _, path := range []string{CopyPath(r.Folder), filepath.Join(r.Folder, lockName), r.Folder} {
		if err := r.DeleteAtRestart(path); err != nil {
			errs = append(errs, fmt.Errorf("removaljob: schedule a file for the next restart: %w", err))
		}
	}
	return errors.Join(errs...)
}

// deleteState deletes every file of the folder but the program and job.lock.
func (r *Runner) deleteState() error {
	temps, err := filepath.Glob(filepath.Join(r.Folder, markerTemp+"*"))
	if err != nil {
		return fmt.Errorf("removaljob: list the folder: %w", err)
	}
	var errs []error
	for _, name := range []string{markerName, goName, taskFileName} {
		temps = append(temps, filepath.Join(r.Folder, name))
	}
	for _, path := range temps {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("removaljob: delete the state: %w", err))
		}
	}
	return errors.Join(errs...)
}
