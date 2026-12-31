// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"errors"
	"fmt"
	"runtime"
)

// exitNoRestart is the exit status on which systemd does not start the job
// again, the value of launcherupdate.GuardExitCannotRetry.
const exitNoRestart = 78

// ErrNoRestart marks an error that starting the job again cannot fix now. The
// registration stays, so the job runs again at the next boot.
var ErrNoRestart = errors.New("removaljob: the job cannot finish by starting again")

func noRestart(err error) error { return fmt.Errorf("%w: %w", ErrNoRestart, err) }

// errNoLaunchdRestart marks an error after which launchd must not start the job
// again: it restarts a failed job every minute, without a limit.
var errNoLaunchdRestart = errors.New("removaljob: the job runs again at the next start of the device")

func noLaunchdRestart(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", errNoLaunchdRestart, err)
}

// runError marks an error of Runner.Run, whatever caused it.
type runError struct{ err error }

func (e runError) Error() string { return e.err.Error() }

func (e runError) Unwrap() error { return e.err }

// IsRunError reports whether err is one of Runner.Run, so that ExitStatusOn
// gives its exit status.
func IsRunError(err error) bool {
	var run runError
	return errors.As(err, &run)
}

// ExitStatus is the exit status of the agent-removal subcommand for the result
// of Runner.Run on this OS.
func ExitStatus(err error) int { return ExitStatusOn(runtime.GOOS, err) }

// ExitStatusOn is ExitStatus for the OS goos.
func ExitStatusOn(goos string, err error) int { return exitStatus(goos, err) }

// exitStatus is 0 for nil and 1 for an error, except that an error carrying
// ErrNoRestart is exitNoRestart, and 0 on macOS: launchd restarts a job on any
// unsuccessful exit. An error marked for launchd alone is 0 on macOS too.
func exitStatus(goos string, err error) int {
	switch {
	case err == nil:
		return 0
	case goos == "darwin" && (errors.Is(err, ErrNoRestart) || errors.Is(err, errNoLaunchdRestart)):
		return 0
	case !errors.Is(err, ErrNoRestart):
		return 1
	}
	return exitNoRestart
}
