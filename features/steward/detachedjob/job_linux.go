// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// On Linux a job is a systemd unit defined by a unit file: Register writes it
// and enables the unit for boot, Start starts it, so the program is not in the
// steward's cgroup, lives through a restart of the steward service, comes back
// after a reboot while the unit stays registered and is restarted by systemd
// when it fails. systemctl runs from a fixed absolute path with fixed verbs
// and the fixed unit name.

const (
	// RestartDelaySeconds is how long systemd waits before it restarts a job
	// that failed (Restart=on-failure).
	RestartDelaySeconds = 10
	// startLimitIntervalSec and startLimitBurst bound the restarts: at most
	// startLimitBurst starts per interval, so a job that keeps failing at once
	// stops being restarted.
	startLimitIntervalSec = 600
	startLimitBurst       = 10
	// systemctlUnitNotLoaded is the exit status of `systemctl stop` and
	// `systemctl reset-failed` for a unit that is not loaded.
	systemctlUnitNotLoaded = 5
)

// Fixed candidate paths: /usr/bin first (merged /usr), /bin for older layouts.
var systemctlCandidates = []string{"/usr/bin/systemctl", "/bin/systemctl"}

// activeStates are the `systemctl is-active` answers that mean a unit runs or
// is about to run (a failed job waiting for its restart is "activating"), so a
// second start must not be requested.
var activeStates = map[string]bool{
	"active": true, "activating": true, "deactivating": true, "reloading": true, "refreshing": true,
}

// firstExisting returns the first candidate that exists, or the first one
// (so the error names the expected path) when none does.
func firstExisting(candidates []string) string {
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// SystemctlPath is the fixed path of systemctl on this host, for callers
// that must not look it up in PATH.
func SystemctlPath() string { return firstExisting(systemctlCandidates) }

func (j Job) serviceUnit() string { return j.SystemdUnit + ".service" }

func (j Job) unitPath() string {
	if j.UnitPath != "" {
		return j.UnitPath
	}
	return "/etc/systemd/system/" + j.serviceUnit()
}

func (j Job) systemctl() string {
	if j.Systemctl != "" {
		return j.Systemctl
	}
	return SystemctlPath()
}

// The fixed systemctl argument lists for the job's unit.
func (j Job) isActiveArgv() []string    { return []string{"is-active", j.serviceUnit()} }
func daemonReloadArgv() []string        { return []string{"daemon-reload"} }
func (j Job) enableArgv() []string      { return []string{"enable", j.serviceUnit()} }
func (j Job) startArgv() []string       { return []string{"start", j.serviceUnit()} }
func (j Job) stopArgv() []string        { return []string{"stop", j.serviceUnit()} }
func (j Job) resetFailedArgv() []string { return []string{"reset-failed", j.serviceUnit()} }
func (j Job) disableArgv() []string     { return []string{"disable", j.serviceUnit()} }

// UnitFile renders the job's unit file from its fixed template. Exe must be an
// absolute clean path of the characters ValidatePOSIXExe allows, so it holds
// no whitespace, quote, $, % or backslash that systemd would interpret.
//
// After= orders a boot-time job behind that unit. Restart=on-failure brings
// back a job that failed; one that exits 0 is not restarted. Nothing restarts
// in a loop on a failure that a restart cannot fix:
// ConditionFileIsExecutable skips the start (a failed condition is no failure)
// when the executable is gone, RestartPreventExitStatus= lists NoRestartExit,
// and the start limit ends any other quick crash loop. The registration itself
// stays, so the job runs once more at the next boot.
func (j Job) UnitFile() ([]byte, error) {
	if err := checkPOSIXPath(j.Exe); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "[Unit]\nDescription=%s\n", j.Description)
	if j.After != "" {
		fmt.Fprintf(&b, "After=%s\n", j.After)
	}
	fmt.Fprintf(&b, "ConditionFileIsExecutable=%s\n", j.Exe)
	fmt.Fprintf(&b, "StartLimitIntervalSec=%d\nStartLimitBurst=%d\n\n", startLimitIntervalSec, startLimitBurst)
	fmt.Fprintf(&b, "[Service]\nType=simple\nExecStart=%s %s\nRestart=on-failure\nRestartSec=%d\n",
		j.Exe, j.Subcommand, RestartDelaySeconds)
	if j.NoRestartExit != 0 {
		fmt.Fprintf(&b, "RestartPreventExitStatus=%d\n", j.NoRestartExit)
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.Bytes(), nil
}

// RunSystemctl runs systemctl with fixed arguments and returns an error that
// quotes its output when it fails.
func RunSystemctl(ctx context.Context, systemctl string, args ...string) error {
	// #nosec G204 -- fixed systemctl path; the arguments are fixed argv lists.
	out, err := exec.CommandContext(ctx, systemctl, args...).CombinedOutput()
	if err != nil {
		return systemctlError(args, out, err)
	}
	return nil
}

func systemctlError(args []string, out []byte, err error) error {
	return fmt.Errorf("detachedjob: systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
}

// Available reports, without running anything, whether this host can register
// and start the job: systemctl is at its path and the unit file's directory
// exists.
func (j Job) Available() error {
	if err := requireRegularFile(j.systemctl()); err != nil {
		return err
	}
	dir := filepath.Dir(j.unitPath())
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("no systemd unit directory %s", dir)
	}
	return nil
}

// Active asks systemd whether the job's unit runs or is about to. is-active
// exits non-zero for every state but active, so its output decides, and a
// failure to ask counts as not active (Start then reports the error).
func (j Job) Active(ctx context.Context) bool {
	// #nosec G204 -- fixed systemctl path and fixed arguments.
	out, _ := exec.CommandContext(ctx, j.systemctl(), j.isActiveArgv()...).Output()
	return activeStates[strings.TrimSpace(string(out))]
}

// Register writes the unit file (atomically, root-owned 0644), reloads systemd
// and enables the unit for boot.
func (j Job) Register(ctx context.Context) error {
	unit, err := j.UnitFile()
	if err != nil {
		return err
	}
	if err := writeRegistrationFile(j.unitPath(), j.TempPrefix, unit); err != nil {
		return err
	}
	if err := RunSystemctl(ctx, j.systemctl(), daemonReloadArgv()...); err != nil {
		return err
	}
	return RunSystemctl(ctx, j.systemctl(), j.enableArgv()...)
}

// Start starts the registered unit. For a Type=simple unit it returns after
// the fork, not after the exec of the program.
func (j Job) Start(ctx context.Context) error {
	return RunSystemctl(ctx, j.systemctl(), j.startArgv()...)
}

// Stop stops the unit; one that is not loaded is stopped already. An explicit
// stop is never restarted by Restart=on-failure.
func (j Job) Stop(ctx context.Context) error {
	return j.runTolerateNotLoaded(ctx, j.stopArgv())
}

// ResetFailed clears a failed state of the unit, the start limit included, so
// that it blocks no later Start and leaves no stale failed entry. A unit that
// is not loaded has none.
func (j Job) ResetFailed(ctx context.Context) error {
	return j.runTolerateNotLoaded(ctx, j.resetFailedArgv())
}

// runTolerateNotLoaded runs systemctl with args (a verb on the job's unit)
// and accepts a unit that is not loaded (exit status 5, or the "not loaded"
// message): there is nothing to stop or reset then. Any other failure is an
// error.
func (j Job) runTolerateNotLoaded(ctx context.Context, args []string) error {
	// #nosec G204 -- fixed systemctl path and fixed arguments.
	out, err := exec.CommandContext(ctx, j.systemctl(), args...).CombinedOutput()
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if (errors.As(err, &ee) && ee.ExitCode() == systemctlUnitNotLoaded) || strings.Contains(string(out), "not loaded") {
		return nil
	}
	return systemctlError(args, out, err)
}

// Unregister disables the unit, removes its unit file and reloads systemd.
// It runs disable and daemon-reload also when the unit file is already gone
// (a removal that stopped half way); disable then has nothing to do and its
// failure is not an error, and the boot symlink (wantsLink) is removed if it
// is still there. Temp files an interrupted unit file write left are removed
// too. It is safe from inside the job: it does not stop the unit, and a job
// that then exits 0 is not restarted.
func (j Job) Unregister(ctx context.Context) error {
	_, statErr := os.Lstat(j.unitPath())
	unitFileGone := errors.Is(statErr, fs.ErrNotExist)
	if err := RunSystemctl(ctx, j.systemctl(), j.disableArgv()...); err != nil && !unitFileGone {
		return err
	}
	if err := removeSymlink(j.wantsLink()); err != nil {
		return err
	}
	if err := os.Remove(j.unitPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("detachedjob: remove unit file: %w", err)
	}
	if err := removeRegistrationTemps(filepath.Dir(j.unitPath()), j.TempPrefix); err != nil {
		return err
	}
	return RunSystemctl(ctx, j.systemctl(), daemonReloadArgv()...)
}

// wantsLink is the symlink `systemctl enable` creates for WantedBy=
// multi-user.target, next to the unit file.
func (j Job) wantsLink() string {
	return filepath.Join(filepath.Dir(j.unitPath()), "multi-user.target.wants", j.serviceUnit())
}

// removeSymlink removes path when it is a symlink; anything else, or nothing,
// is left alone.
func removeSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("detachedjob: remove boot symlink: %w", err)
	}
	return nil
}
