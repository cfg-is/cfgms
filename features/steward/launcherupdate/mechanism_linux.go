// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// The Linux mechanism (ADR-013 Amendment 1, point 6): the steward service is
// the systemd unit cfgms-steward.service, and the guard runs as the systemd
// unit cfgms-launcher-guard.service, defined by the fixed unit file
// guardUnitPath (detachedjob.Job). Spawn writes that file, enables the unit
// for boot and starts it, so the guard is not in the steward's cgroup, lives
// through the service restart, comes back after a reboot while the change is
// pending and is restarted by systemd when it fails. The guard disables the
// unit and removes the file once no change is pending (jobRegistration). Only
// the steward exe in the unit's ExecStart, which must lie under
// <root>/versions/, varies.

const (
	guardServiceUnit = guardUnitName + ".service"
	// guardUnitPath is the fixed, declared path of the guard's unit file.
	guardUnitPath = "/etc/systemd/system/" + guardServiceUnit
)

// SystemctlPath is the fixed path of systemctl on this host, for callers
// that must not look it up in PATH.
func SystemctlPath() string { return detachedjob.SystemctlPath() }

func restartArgv(unit string) []string { return []string{"restart", unit} }

// systemdService restarts one systemd service unit. Production restarts
// cfgms-steward.service; the real-systemd test uses a throwaway unit.
type systemdService struct {
	systemctl string
	unit      string
}

// NewServiceController returns the controller of cfgms-steward.service.
func NewServiceController() ServiceController {
	return systemdService{systemctl: detachedjob.SystemctlPath(), unit: stewardServiceUnit}
}

// Restart runs `systemctl restart <unit>`, which returns once systemd has
// started the unit again.
func (s systemdService) Restart(ctx context.Context) error {
	return detachedjob.RunSystemctl(ctx, s.systemctl, restartArgv(s.unit)...)
}

func defaultGuardRegistration() GuardRegistration {
	return newSystemdSpawner(DefaultPaths().Root).registration()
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
	return systemdSpawner{root: root, systemctl: detachedjob.SystemctlPath(), unitPath: guardUnitPath}
}

// job is the guard unit of stewardExe with the spawner's tool and unit file.
func (s systemdSpawner) job(stewardExe string) detachedjob.Job {
	j := guardJob(stewardExe)
	j.Systemctl, j.UnitPath = s.systemctl, s.unitPath
	return j
}

// registration is the guard unit's registration: its unit file and its
// enablement. It does not depend on the steward executable.
func (s systemdSpawner) registration() jobRegistration { return jobRegistration{s.job("")} }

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
	if err := s.job(stewardExe).Available(); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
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
	if err := validateGuardExe(s.root, stewardExe); err != nil {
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
	job := s.job(stewardExe)
	if job.Active(ctx) {
		return ErrGuardRunning
	}
	if err := job.Register(ctx); err != nil {
		return err
	}
	// An earlier guard that hit the start limit would block this start.
	if err := job.ResetFailed(ctx); err != nil {
		return err
	}
	if err := job.Start(ctx); err != nil {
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

func (s systemdSpawner) startTimeout() time.Duration {
	if s.startWait > 0 {
		return s.startWait
	}
	return guardStartTimeout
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
	job := s.job("")
	if err := job.Stop(ctx); err != nil {
		return err
	}
	if err := WaitGuardStopped(ctx, Paths{Root: s.root}); err != nil {
		return err
	}
	if err := s.registration().Remove(ctx); err != nil {
		return err
	}
	return job.ResetFailed(ctx)
}
