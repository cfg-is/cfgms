// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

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
	"time"
)

// The Linux mechanism (ADR-013 Amendment 1, point 6): the steward service is
// the systemd unit cfgms-steward.service, and the guard runs as the systemd
// unit cfgms-launcher-guard.service, defined by the fixed unit file
// guardUnitPath. Spawn writes that file, enables the unit for boot and starts
// it, so the guard is not in the steward's cgroup, lives through the service
// restart, comes back after a reboot while the change is pending and is
// restarted by systemd when it fails. The guard disables the unit and removes
// the file once no change is pending (systemdRegistration). systemctl runs
// from a fixed absolute path with fixed verbs and the fixed unit name; only
// the steward exe in the unit's ExecStart, which must lie under
// <root>/versions/, varies.

const (
	stewardServiceUnit = "cfgms-steward.service"
	guardUnitName      = "cfgms-launcher-guard"
	guardServiceUnit   = guardUnitName + ".service"
	guardDescription   = "CFGMS launcher guard"
	// guardUnitPath is the fixed, declared path of the guard's unit file.
	guardUnitPath = "/etc/systemd/system/" + guardServiceUnit
	// guardRestartSec is how long systemd waits before it restarts a guard
	// that failed (Restart=on-failure).
	guardRestartSec = 10
	// guardStartLimitIntervalSec and guardStartLimitBurst bound the restarts:
	// at most guardStartLimitBurst starts per interval, so a guard that keeps
	// failing at once stops being restarted. A guard that fails after a full
	// commit window (minutes) stays well inside the limit.
	guardStartLimitIntervalSec = 600
	guardStartLimitBurst       = 10
	// systemctlUnitNotLoaded is the exit status of `systemctl stop` and
	// `systemctl reset-failed` for a unit that is not loaded.
	systemctlUnitNotLoaded = 5
)

// Fixed candidate paths: /usr/bin first (merged /usr), /bin for older layouts.
var systemctlCandidates = []string{"/usr/bin/systemctl", "/bin/systemctl"}

// guardActiveStates are the `systemctl is-active` answers that mean a guard
// unit runs or is about to run (a failed guard waiting for its restart is
// "activating"), so a second start must not be requested.
var guardActiveStates = map[string]bool{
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

func restartArgv(unit string) []string { return []string{"restart", unit} }

// The fixed systemctl argument lists for the guard unit.
func isActiveArgv() []string     { return []string{"is-active", guardServiceUnit} }
func daemonReloadArgv() []string { return []string{"daemon-reload"} }
func enableArgv() []string       { return []string{"enable", guardServiceUnit} }
func startArgv() []string        { return []string{"start", guardServiceUnit} }
func stopArgv() []string         { return []string{"stop", guardServiceUnit} }
func resetFailedArgv() []string  { return []string{"reset-failed", guardServiceUnit} }
func disableArgv() []string      { return []string{"disable", guardServiceUnit} }

// guardUnitFile renders the guard's unit file from its fixed template. The
// only variable is stewardExe, which must pass validateGuardExe (so it holds
// no whitespace, quote, $, % or backslash that systemd would interpret).
//
// After= orders a boot-time guard behind the steward service, so its restart
// of the service does not race the service's own start. Restart=on-failure
// brings back a guard that failed while the change stays pending; a guard
// that ends the change exits 0 and is not restarted. Nothing restarts in a
// loop on a failure that a restart cannot fix: ConditionFileIsExecutable
// skips the start (a failed condition is no failure) when the steward exe is
// gone, RestartPreventExitStatus= lists GuardExitCannotRetry, and the start
// limit ends any other quick crash loop. The registration itself stays, so
// the guard tries once more at the next boot.
func guardUnitFile(root, stewardExe string) ([]byte, error) {
	if err := validateGuardExe(root, stewardExe); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "[Unit]\nDescription=%s\nAfter=%s\nConditionFileIsExecutable=%s\n", guardDescription, stewardServiceUnit, stewardExe)
	fmt.Fprintf(&b, "StartLimitIntervalSec=%d\nStartLimitBurst=%d\n\n", guardStartLimitIntervalSec, guardStartLimitBurst)
	fmt.Fprintf(&b, "[Service]\nType=simple\nExecStart=%s %s\nRestart=on-failure\nRestartSec=%d\nRestartPreventExitStatus=%d\n\n",
		stewardExe, GuardSubcommand, guardRestartSec, GuardExitCannotRetry)
	b.WriteString("[Install]\nWantedBy=multi-user.target\n")
	return b.Bytes(), nil
}

// systemctlRun runs systemctl with fixed arguments and returns an error that
// quotes its output when it fails.
func systemctlRun(ctx context.Context, systemctl string, args []string) error {
	// #nosec G204 -- fixed systemctl path; the arguments are the fixed argv
	// lists above.
	out, err := exec.CommandContext(ctx, systemctl, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launcherupdate: systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// systemdService restarts one systemd service unit. Production restarts
// cfgms-steward.service; the real-systemd test uses a throwaway unit.
type systemdService struct {
	systemctl string
	unit      string
}

// NewServiceController returns the controller of cfgms-steward.service.
func NewServiceController() ServiceController {
	return systemdService{systemctl: firstExisting(systemctlCandidates), unit: stewardServiceUnit}
}

// Restart runs `systemctl restart <unit>`, which returns once systemd has
// started the unit again.
func (s systemdService) Restart(ctx context.Context) error {
	return systemctlRun(ctx, s.systemctl, restartArgv(s.unit))
}

// systemdRegistration is the guard unit's registration: its unit file and
// its enablement.
type systemdRegistration struct {
	systemctl string
	unitPath  string
}

func defaultGuardRegistration() GuardRegistration {
	return systemdRegistration{systemctl: firstExisting(systemctlCandidates), unitPath: guardUnitPath}
}

// Remove disables the guard unit, removes its unit file and reloads systemd.
// It runs disable and daemon-reload also when the unit file is already gone
// (a removal that stopped half way); disable then has nothing to do and its
// failure is not an error, and the boot symlink (wantsLink) is removed if it
// is still there. Temp files an interrupted unit file write left are removed
// too. It is safe from inside the guard unit: it does not stop the
// unit, and the guard then exits 0, which Restart=on-failure does not
// restart.
func (r systemdRegistration) Remove(ctx context.Context) error {
	_, statErr := os.Lstat(r.unitPath)
	unitFileGone := errors.Is(statErr, fs.ErrNotExist)
	if err := systemctlRun(ctx, r.systemctl, disableArgv()); err != nil && !unitFileGone {
		return err
	}
	if err := removeSymlink(r.wantsLink()); err != nil {
		return err
	}
	if err := os.Remove(r.unitPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("launcherupdate: remove guard unit file: %w", err)
	}
	if err := removeRegistrationTemps(filepath.Dir(r.unitPath)); err != nil {
		return err
	}
	return systemctlRun(ctx, r.systemctl, daemonReloadArgv())
}

// wantsLink is the symlink `systemctl enable` creates for WantedBy=
// multi-user.target, next to the unit file.
func (r systemdRegistration) wantsLink() string {
	return filepath.Join(filepath.Dir(r.unitPath), "multi-user.target.wants", guardServiceUnit)
}

// removeSymlink removes path when it is a symlink; anything else, or nothing,
// is left alone.
func removeSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("launcherupdate: remove guard boot symlink: %w", err)
	}
	return nil
}

type systemdSpawner struct {
	root      string
	systemctl string
	// unitPath is guardUnitPath in production; tests that do not drive real
	// systemd point it into a temp dir.
	unitPath string
	// startWait bounds the wait for the started guard; zero means
	// guardStartTimeout.
	startWait time.Duration
}

// guardStartTimeout bounds the wait, after `systemctl start`, for the guard to
// take guard.lock or record RestartedAt: for a Type=simple unit, start
// returns after the fork, not after the exec of the guard.
const (
	guardStartTimeout = 30 * time.Second
	guardStartPoll    = 250 * time.Millisecond
	// stopGuardTimeout bounds StopGuard.
	stopGuardTimeout = 30 * time.Second
)

// GuardFacility names the OS facility the guard runs through on this OS.
// Preflight returns ErrUnsupported when it is not available on the host
// (systemctl not at its fixed path, or no systemd unit directory).
const GuardFacility = "systemd"

// NewGuardSpawner returns the spawner that starts the guard as the systemd
// unit cfgms-launcher-guard.service.
func NewGuardSpawner() GuardSpawner { return newSystemdSpawner(DefaultPaths().Root) }

// newSystemdSpawner is the seam for tests: root is the launcher root whose
// versions/ the guard executable must be under.
func newSystemdSpawner(root string) systemdSpawner {
	return systemdSpawner{root: root, systemctl: firstExisting(systemctlCandidates), unitPath: guardUnitPath}
}

func (s systemdSpawner) registration() systemdRegistration {
	return systemdRegistration{systemctl: s.systemctl, unitPath: s.unitPath}
}

// Preflight checks, without running anything, that stewardExe is a valid
// guard executable, that systemctl is at its fixed path and that the unit
// file's directory exists. A missing one is ErrUnsupported: without systemd
// there is no guard. Last it refuses, with ErrUntrustedDir, a guard
// executable another account could replace (checkGuardExeTrusted), the check
// Spawn repeats right before it writes the unit.
func (s systemdSpawner) Preflight(stewardExe string) error {
	if err := validateGuardExe(s.root, stewardExe); err != nil {
		return err
	}
	if err := requireRegularFile(s.systemctl); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	if info, err := os.Stat(filepath.Dir(s.unitPath)); err != nil || !info.IsDir() {
		return fmt.Errorf("%w: no systemd unit directory %s", ErrUnsupported, filepath.Dir(s.unitPath))
	}
	// Spawn refuses an executable another account could replace; learn that
	// before Place writes pending.json and moves the new launcher in.
	return checkGuardExeTrusted(s.root, stewardExe)
}

// Spawn registers `<stewardExe> launcher-guard` as the guard unit (unit file,
// daemon-reload, enable), starts it and waits until the guard runs, so a unit
// that fails to start is reported here. It returns ErrGuardRunning, without
// writing or enabling anything, when a guard holds guard.lock or the guard
// unit is active (or a failed guard waits for its restart): a running guard
// may be removing its own registration, which would remove a unit file
// written now, and it owns the change anyway.
func (s systemdSpawner) Spawn(ctx context.Context, stewardExe string) error {
	unit, err := guardUnitFile(s.root, stewardExe)
	if err != nil {
		return err
	}
	p := guardPaths(s.root)
	if err := checkGuardRegistrationTrusted(p, stewardExe); err != nil {
		return err
	}
	// RestartedAt already set (a re-spawn) is no sign of the new guard.
	restarted, err := pendingRestarted(p)
	if err != nil {
		return err
	}
	if held, err := guardLockHeld(ctx, p); err != nil || held {
		return guardHeldErr(err)
	}
	if s.guardActive(ctx) {
		return ErrGuardRunning
	}
	if err := s.register(ctx, unit); err != nil {
		return err
	}
	// An earlier guard that hit the start limit would block this start.
	if err := s.runTolerateNotLoaded(ctx, resetFailedArgv()); err != nil {
		return err
	}
	if err := systemctlRun(ctx, s.systemctl, startArgv()); err != nil {
		return err
	}
	// Confirm the guard runs, so that Place restores the previous launcher
	// when it never does.
	return waitGuardStarted(ctx, p, restarted, s.startTimeout(), guardStartPoll)
}

// guardHeldErr is the Spawn result for a guard.lock probe: its error, or
// ErrGuardRunning when the lock is held.
func guardHeldErr(err error) error {
	if err != nil {
		return err
	}
	return ErrGuardRunning
}

// register writes the unit file (atomically, root-owned 0644), reloads systemd
// and enables the unit for boot.
func (s systemdSpawner) register(ctx context.Context, unit []byte) error {
	if err := writeRegistrationFile(s.unitPath, unit); err != nil {
		return err
	}
	if err := systemctlRun(ctx, s.systemctl, daemonReloadArgv()); err != nil {
		return err
	}
	return systemctlRun(ctx, s.systemctl, enableArgv())
}

func (s systemdSpawner) startTimeout() time.Duration {
	if s.startWait > 0 {
		return s.startWait
	}
	return guardStartTimeout
}

// guardActive asks systemd whether the guard unit runs or is about to.
// is-active exits non-zero for every state but active, so its output decides,
// and a failure to ask counts as not active (start then reports the error).
func (s systemdSpawner) guardActive(ctx context.Context) bool {
	// #nosec G204 -- fixed systemctl path and fixed arguments.
	out, _ := exec.CommandContext(ctx, s.systemctl, isActiveArgv()...).Output()
	return guardActiveStates[strings.TrimSpace(string(out))]
}

// Withdraw stops a guard unit a failed Spawn may have started and removes its
// registration (GuardWithdrawer), bounded by stopGuardTimeout.
func (s systemdSpawner) Withdraw(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, stopGuardTimeout)
	defer cancel()
	return s.stop(ctx)
}

// StopGuard stops the guard unit, waits (bounded) until no guard holds
// guard.lock, removes the unit's registration and resets its failed state. A
// unit that is not loaded is already stopped. Install and uninstall call it
// before they cancel a launcher change.
func StopGuard() error {
	ctx, cancel := context.WithTimeout(context.Background(), stopGuardTimeout)
	defer cancel()
	return newSystemdSpawner(DefaultPaths().Root).stop(ctx)
}

// stop is StopGuard for any launcher root and unit file path. An explicit
// stop is never restarted by Restart=on-failure. After the removal it resets
// a failed state (a unit that is not loaded has none), so systemd keeps no
// stale failed entry of the guard.
func (s systemdSpawner) stop(ctx context.Context) error {
	if err := s.runTolerateNotLoaded(ctx, stopArgv()); err != nil {
		return err
	}
	if err := WaitGuardStopped(ctx, Paths{Root: s.root}); err != nil {
		return err
	}
	if err := s.registration().Remove(ctx); err != nil {
		return err
	}
	return s.runTolerateNotLoaded(ctx, resetFailedArgv())
}

// runTolerateNotLoaded runs systemctl with args (a verb on the guard unit)
// and accepts a unit that is not loaded (exit status 5, or the "not loaded"
// message): there is nothing to stop or reset then. Any other failure is an
// error.
func (s systemdSpawner) runTolerateNotLoaded(ctx context.Context, args []string) error {
	// #nosec G204 -- fixed systemctl path and fixed arguments.
	out, err := exec.CommandContext(ctx, s.systemctl, args...).CombinedOutput()
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if (errors.As(err, &ee) && ee.ExitCode() == systemctlUnitNotLoaded) || strings.Contains(string(out), "not loaded") {
		return nil
	}
	return fmt.Errorf("launcherupdate: systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
}
