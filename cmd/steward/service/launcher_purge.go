// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/logging"
)

// removeLauncherChangeFiles removes what a launcher change
// (features/steward/launcherupdate) leaves behind: <root>/launchers (staged
// and previous launchers, the change markers, the guard lock, the Windows
// aside directory), the incoming file next to the launcher's fixed path and
// any temp file an interrupted copy left there. Uninstall --purge calls it on
// every OS; missing files are not an error.
func removeLauncherChangeFiles(p launcherupdate.Paths) error {
	if _, err := os.Stat(p.Dir()); err == nil {
		fmt.Printf("Removing %s...\n", p.Dir())
		if err := os.RemoveAll(p.Dir()); err != nil {
			return fmt.Errorf("failed to remove launcher change directory: %w", err)
		}
	}
	for _, incoming := range incomingFiles(p) {
		fmt.Printf("Removing %s...\n", incoming)
		if err := os.Remove(incoming); err != nil {
			return fmt.Errorf("failed to remove incoming launcher file: %w", err)
		}
	}
	return nil
}

// incomingFiles lists the incoming launcher file and the temp files of an
// interrupted copy (names starting with p.IncomingTempPrefix()) in the fixed
// path's directory. Only that fixed prefix matches; no pattern is expanded.
func incomingFiles(p launcherupdate.Paths) []string {
	var files []string
	if _, err := os.Stat(p.IncomingPath()); err == nil {
		files = append(files, p.IncomingPath())
	}
	dir := filepath.Dir(p.LauncherPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return files
	}
	prefix := p.IncomingTempPrefix()
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	return files
}

// cancelLauncherChange ends an in-flight launcher change before an install or
// uninstall writes or removes the launcher or stops the service: it stops the
// guard and removes its OS registration (stopGuard, launcherupdate.StopGuard
// in production; nil skips it), then puts the previous launcher back at the
// fixed path and removes pending.json (launcherupdate.CancelPending), so an
// install that fails later and starts the service again never starts it on
// an uncommitted new launcher. On a launcher root another account could
// change, CancelPending restores nothing (the error wraps
// launcherupdate.ErrUntrustedDir). When the previous launcher cannot be put
// back, or the root is refused, the change stays pending and the error is
// returned.
func cancelLauncherChange(p launcherupdate.Paths, stopGuard func() error) error {
	if stopGuard != nil {
		if err := stopGuard(); err != nil {
			return fmt.Errorf("failed to stop the launcher guard: %w", err)
		}
	}
	if err := launcherupdate.CancelPending(p); err != nil {
		return fmt.Errorf("failed to cancel the pending launcher change: %w", err)
	}
	return nil
}

// stopServiceThenCancelLauncherChange is the order install and uninstall use:
// stop the steward service (stopService), stop the guard and remove its OS
// registration (stopGuard), stop the service again (the guard may have
// restarted it before it was stopped itself), and only then cancel the change
// (launcherupdate.CancelPending). pending.json stays in place until the
// service is down for good, so a steward that was still running cannot place
// a new launcher between the cancel and the second stop.
//
// When a step fails, restartService (install passes one, uninstall nil)
// starts the service again, best effort, so a failed install never leaves the
// endpoint without its steward; a failed start is printed (sanitized) and
// returned with the step's error. Without restartService the service stays
// stopped. A cancel that could not put the previous launcher back (the error
// wraps launcherupdate.ErrPreviousNotRestored) starts nothing: install and
// uninstall go on with the change still pending (launcherInstall,
// uninstallLauncherChange).
func stopServiceThenCancelLauncherChange(stopService func(), restartService func() error, p launcherupdate.Paths, stopGuard func() error) error {
	stopService()
	if stopGuard != nil {
		if err := stopGuard(); err != nil {
			return startServiceAgain(restartService, fmt.Errorf("failed to stop the launcher guard: %w", err))
		}
	}
	stopService()
	if err := launcherupdate.CancelPending(p); err != nil {
		err = fmt.Errorf("failed to cancel the pending launcher change: %w", err)
		if errors.Is(err, launcherupdate.ErrPreviousNotRestored) {
			return err
		}
		return startServiceAgain(restartService, err)
	}
	return nil
}

// startServiceAgain starts the steward service again after a failed step
// (restartService nil: it stays stopped) and returns cause, joined with the
// start error when the start fails too.
func startServiceAgain(restartService func() error, cause error) error {
	if restartService == nil {
		return cause
	}
	if startErr := restartService(); startErr != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not start the steward service again: %s\n",
			logging.SanitizeLogValue(startErr.Error()))
		return errors.Join(cause, fmt.Errorf("failed to start the steward service again: %w", startErr))
	}
	return cause
}
