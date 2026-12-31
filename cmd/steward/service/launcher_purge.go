// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/logging"
)

// ensureGuardTimeout bounds starting the launcher guard again after an aborted
// install (ensureLauncherGuard).
const ensureGuardTimeout = 2 * time.Minute

// launcherStateFiles are the files the launcher keeps directly under its root.
var launcherStateFiles = []string{"state.json", "state.lock", "current.txt", "previous.txt"}

// removeLauncherRootFiles removes what the launcher owns under p.Root (the
// versioned layout, its state files and the change files) and leaves every
// other file there.
func removeLauncherRootFiles(p launcherupdate.Paths) error {
	versions := filepath.Join(p.Root, "versions")
	if _, err := os.Stat(versions); err == nil {
		fmt.Printf("Removing %s...\n", versions)
		if err := os.RemoveAll(versions); err != nil {
			return fmt.Errorf("failed to remove launcher versions dir: %w", err)
		}
	}
	for _, name := range launcherStateFiles {
		if err := removeIfPresent(filepath.Join(p.Root, name), "launcher state file"); err != nil {
			return err
		}
	}
	return removeLauncherChangeFiles(p)
}

// removeIfPresent removes the file at path when it exists; what names it in the error.
func removeIfPresent(path, what string) error {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	fmt.Printf("Removing %s...\n", path)
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("failed to remove %s: %w", what, err)
	}
	return nil
}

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

// stopServiceThenCancelLauncherChange ends an in-flight launcher change
// before an install or uninstall writes or removes the launcher, in the order
// both use on every OS: stop the steward service (stopService), stop the guard
// and remove its OS registration (stopGuard, launcherupdate.StopGuard in
// production; nil skips it), stop the service again (the guard may have
// restarted it before it was stopped itself), and only then cancel the change
// (launcherupdate.CancelPending: put the previous launcher back at the fixed
// path and remove pending.json), so an install that fails later and starts
// the service again never starts it on an uncommitted new launcher.
// pending.json stays in place until the service is down for good, so a
// steward that was still running cannot place a new launcher between the
// cancel and the second stop. On a launcher root another account could
// change, CancelPending restores nothing and keeps the change (the error
// wraps launcherupdate.ErrUntrustedDir).
//
// When a step fails, restartService (an install passes one on every OS;
// uninstall passes nil) starts the service again, best effort, so a failed
// install never leaves the endpoint without its steward; a failed start is
// printed (sanitized) and returned with the step's error. Without
// restartService the service stays stopped. A cancel that could not put the previous launcher back (the error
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

// installLauncherBinary writes the install bundle's launcher to the fixed
// path and then ends a change the cancel left pending (in.launcherWritten).
// When the write fails, in.abort starts the service again and hands the
// still-pending change to a guard.
func installLauncherBinary(in *launcherInstall, src, dst string) error {
	fmt.Printf("Installing launcher to %s...\n", dst)
	if err := copyBinary(src, dst); err != nil {
		return in.abort(fmt.Errorf("failed to install launcher: %w", err))
	}
	return in.launcherWritten()
}

// installLauncherAndStage writes the launcher to its fixed path
// (installLauncherBinary) and then bootstraps the launcher layout: it stages
// the steward binary as the current version under <root>/versions/<ver>/ and
// records it in state.json. This reuses the launcher's own "swap" surface
// (fixed binary path and discrete argv, never a composed shell string), so the
// on-disk layout is identical to what a subsequent push-upgrade produces.
// A failed staging starts the service again (in.failAfterWrite).
func installLauncherAndStage(in *launcherInstall, launcherSrc, ver, stewardBinary string) error {
	if err := installLauncherBinary(in, launcherSrc, in.Paths.LauncherPath); err != nil {
		return err
	}
	fmt.Printf("Staging steward %s under %s...\n", ver, in.Paths.Root)
	// #nosec G204 -- launcher path and root are the fixed install constants
	// (linuxLauncherChangePaths, darwinLauncherChangePaths,
	// windowsLauncherChangePaths), ver is the installed binary's version, the
	// binary path is manager-owned, and no shell interprets arguments.
	if out, err := exec.Command(in.Paths.LauncherPath, "swap", "--root", in.Paths.Root, ver, stewardBinary).CombinedOutput(); err != nil {
		return in.failAfterWrite(fmt.Errorf("failed to stage steward binary via launcher: %w\n%s", err, out))
	}
	return nil
}

// ensureLauncherGuard starts the launcher guard for a change that is still
// pending after an install failed before writing its launcher
// (launcherupdate.EnsureGuard, which refuses an untrusted root). The guard
// runs as "<steward> launcher-guard" from the installed steward the launcher
// runs (installedStewardExe), never from the install bundle.
func ensureLauncherGuard(p launcherupdate.Paths) error {
	exe, err := installedStewardExe(p.Root)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), ensureGuardTimeout)
	defer cancel()
	return launcherupdate.EnsureGuard(ctx, p, launcherupdate.NewGuardSpawner(), exe)
}

// installedStewardExe returns <root>/versions/<current>/<stewardBinaryName>,
// with <current> read from the launcher's <root>/state.json ("current"; the
// document is pointerState in cmd/cfgms-steward-launcher/state.go). A version
// that could leave versions/ (empty, "..", a path separator) is refused, as
// the launcher refuses it.
func installedStewardExe(root string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "state.json")) //#nosec G304 -- fixed launcher root
	if err != nil {
		return "", fmt.Errorf("read launcher state: %w", err)
	}
	var state struct {
		Current string `json:"current"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return "", fmt.Errorf("parse launcher state: %w", err)
	}
	if state.Current == "" || strings.Contains(state.Current, "..") || strings.ContainsAny(state.Current, `/\`) {
		return "", fmt.Errorf("launcher state names no usable current version: %q", state.Current)
	}
	return filepath.Join(root, "versions", state.Current, stewardBinaryName), nil
}

// launcherInstall is the launcher change side of an install on every OS. A
// broken launchers/previous/ must not block a reinstall, the repair path:
// when the cancel cannot put the previous launcher back, the install goes on
// and writes its own launcher to the fixed path, and the change
// (pending.json) ends only once that write succeeded, so an install that
// fails before it starts the service again and leaves the change pending for
// a guard (abort). A step that fails after the write starts the service again
// as the steps before it do (failAfterWrite).
type launcherInstall struct {
	Paths launcherupdate.Paths
	// WasRunning: the steward service ran before the install (on Linux
	// active, activating or reloading, see linuxServiceStateRunning; on
	// Windows any state but Stopped, see serviceRunning).
	WasRunning  bool
	StopService func()
	// StartService starts the service again after a failed step (see
	// prepare, abort and failAfterWrite).
	StartService func() error
	// StopGuard stops the guard and removes its registration
	// (launcherupdate.StopGuard).
	StopGuard func() error
	// EnsureGuard starts a guard for the change that is still pending
	// (ensureLauncherGuard).
	EnsureGuard func() error

	restart      func() error
	stillPending bool
	// hadChange: prepare found a launcher change pending (or pending.json
	// unreadable), whether or not it could then cancel it.
	hadChange bool
}

// prepare stops the service and the guard and cancels the launcher change
// (stopServiceThenCancelLauncherChange). When a step fails it starts the
// service again if the service ran or a change was pending (a steward
// crash-looping on an uncommitted launcher is not "active"), and returns the
// error. When only the restore of the previous launcher failed, it prints a
// warning and returns nil with the change still pending.
func (in *launcherInstall) prepare() error {
	in.restart = nil
	in.hadChange = changePending(in.Paths)
	if in.WasRunning || in.hadChange {
		in.restart = in.StartService
	}
	err := stopServiceThenCancelLauncherChange(in.StopService, in.restart, in.Paths, in.StopGuard)
	in.stillPending = errors.Is(err, launcherupdate.ErrPreviousNotRestored)
	if in.stillPending {
		fmt.Fprintf(os.Stderr, "Warning: the previous launcher could not be put back; the install replaces it: %s\n",
			logging.SanitizeLogValue(err.Error()))
		return nil
	}
	return err
}

// launcherWritten ends a change prepare left pending, once the install has
// written its own launcher to the fixed path. When pending.json cannot be
// removed, the service is started again (failAfterWrite).
func (in *launcherInstall) launcherWritten() error {
	if !in.stillPending {
		return nil
	}
	if err := launcherupdate.RemovePending(in.Paths); err != nil {
		return in.failAfterWrite(fmt.Errorf("failed to end the pending launcher change: %w", err))
	}
	in.stillPending = false
	return nil
}

// abort is called when the install fails before its launcher is at the fixed
// path. A change prepare left pending always gets the service started again
// first (StartService), and only then its guard (EnsureGuard, best effort).
// The guard cannot be relied on to start the service: the change's
// pending.json may already record RestartedAt, and a guard that finds it set
// is a re-spawn that restarts nothing; on macOS prepare also unloaded the
// steward job, which a guard's kickstart cannot start. With the service
// running, the re-armed guard watches the uncommitted launcher at the fixed
// path and commits or rolls it back. It returns cause, joined with what
// failed.
func (in *launcherInstall) abort(cause error) error {
	if !in.stillPending {
		return cause
	}
	err := startServiceAgain(in.StartService, cause)
	if guardErr := in.EnsureGuard(); guardErr != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not start the launcher guard again: %s\n",
			logging.SanitizeLogValue(guardErr.Error()))
		err = errors.Join(err, fmt.Errorf("failed to start the launcher guard again: %w", guardErr))
	}
	return err
}

// failAfterWrite is called when a step after the launcher write fails
// (ending the pending change, staging the steward): it starts the service
// again, as the steps before the write do, if the service ran or a change
// was pending (in.restart), so a failed install never returns with the
// service stopped. It returns cause, joined with a failed start.
func (in *launcherInstall) failAfterWrite(cause error) error {
	return startServiceAgain(in.restart, cause)
}

// changePending reports whether pending.json records a launcher change; an
// unreadable one counts as pending.
func changePending(p launcherupdate.Paths) bool {
	pending, err := launcherupdate.ReadPending(p)
	return err != nil || pending != nil
}

// uninstallLauncherChange is the launcher change side of an uninstall on
// every OS (stopServiceThenCancelLauncherChange; the service stays stopped).
// An uninstall is a repair path too: when the previous launcher cannot be put
// back, it drops the change (pending.json) and goes on. A refused (untrusted)
// launcher root still fails it.
func uninstallLauncherChange(stopService func(), p launcherupdate.Paths, stopGuard func() error) error {
	err := stopServiceThenCancelLauncherChange(stopService, nil, p, stopGuard)
	if !errors.Is(err, launcherupdate.ErrPreviousNotRestored) {
		return err
	}
	fmt.Fprintf(os.Stderr, "Warning: the previous launcher could not be put back; dropping the launcher change: %s\n",
		logging.SanitizeLogValue(err.Error()))
	if err := launcherupdate.RemovePending(p); err != nil {
		return fmt.Errorf("failed to drop the pending launcher change: %w", err)
	}
	return nil
}
