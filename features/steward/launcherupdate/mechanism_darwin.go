// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// The macOS mechanism (ADR-013 Amendment 1, point 6): the steward service is
// the LaunchDaemon com.cfgms.steward, and the guard runs as the LaunchDaemon
// com.cfgms.launcher-guard, defined by the fixed plist guardPlistPath in
// /Library/LaunchDaemons with RunAtLoad and KeepAlive SuccessfulExit false
// (detachedjob.Job.Plist). Spawn writes the plist and bootstraps it (detachedjob.Job), so
// the guard runs outside the steward service, lives through the service
// restart and comes back after a reboot while the change is pending. The guard
// removes the plist and boots its job out once no change is pending
// (jobRegistration). Only the steward exe in the plist, which must lie under
// <root>/versions/, varies.

// launchdService restarts one LaunchDaemon. Production restarts
// com.cfgms.steward; the real-launchd end-to-end test uses a throwaway label.
type launchdService struct{ label string }

// kickstartTimeout bounds `launchctl kickstart`.
const kickstartTimeout = 60 * time.Second

// Restart kickstarts the LaunchDaemon, killing the running instance.
func (s launchdService) Restart(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, kickstartTimeout)
	defer cancel()
	argv := kickstartArgv(s.label)
	if out, err := detachedjob.RunLaunchctl(ctx, argv[1:]...); err != nil {
		return fmt.Errorf("launcherupdate: %v: %w: %s", argv, err, out)
	}
	return nil
}

// NewServiceController returns the steward service controller for darwin.
func NewServiceController() ServiceController { return launchdService{label: stewardServiceLabel} }

// launchdGuard starts the guard as the LaunchDaemon label from the plist at
// plistPath. Production uses guardLaunchdLabel and guardPlistPath; the fields
// let a test use a throwaway label and path through the same code.
type launchdGuard struct {
	root      string
	label     string
	plistPath string
	// startWait bounds the wait for the started guard; zero means
	// guardStartTimeout.
	startWait time.Duration
}

// guardStartTimeout bounds the wait, after bootstrap, for the guard to take
// guard.lock or record RestartedAt.
const (
	guardStartTimeout = 30 * time.Second
	guardStartPoll    = 250 * time.Millisecond
	// stopGuardTimeout bounds StopGuard's bootout and its wait for the guard.
	stopGuardTimeout = 30 * time.Second
)

// GuardFacility names the OS facility the guard runs through on this OS.
// Preflight returns ErrUnsupported when it is not available on the host
// (launchctl at its fixed path missing).
const GuardFacility = "launchd"

// NewGuardSpawner returns the guard spawner for darwin.
func NewGuardSpawner() GuardSpawner { return productionLaunchdGuard() }

func productionLaunchdGuard() launchdGuard {
	return launchdGuard{root: DefaultPaths().Root, label: guardLaunchdLabel, plistPath: guardPlistPath}
}

func defaultGuardRegistration() GuardRegistration { return productionLaunchdGuard().registration() }

// job is the guard job of stewardExe with the spawner's label and plist path.
// Unregistering it also removes the legacy plist.
func (g launchdGuard) job(stewardExe string) detachedjob.Job {
	j := guardJob(stewardExe)
	j.LaunchdLabel, j.PlistPath = g.label, g.plistPath
	j.AlsoRemove = []string{legacyGuardPlistPath(g.root)}
	return j
}

// Spawn writes the guard plist (root:wheel 0644, atomically), bootstraps the
// guard job from it and waits for the guard to start. It returns
// ErrGuardRunning when a guard holds guard.lock or the job is not explicitly
// finished, and boots out a finished earlier guard first (also one loaded
// from the legacy plist path, which has the same label).
func (g launchdGuard) Spawn(ctx context.Context, stewardExe string) error {
	if err := validateGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	p := guardPaths(g.root)
	if err := checkGuardRegistrationTrusted(p, stewardExe); err != nil {
		return err
	}
	// RestartedAt already set (a re-spawn) is no sign of the new guard.
	restarted, err := pendingRestarted(p)
	if err != nil {
		return err
	}
	job := g.job(stewardExe)
	if err := clearEarlierGuard(ctx, job, p); err != nil {
		return err
	}
	if err := job.Register(ctx); err != nil {
		return err
	}
	if err := job.Start(ctx); err != nil {
		return err
	}
	// bootstrap returns before the job runs. Confirm the guard runs, so that
	// Place restores the previous launcher when it never does.
	return waitGuardStarted(ctx, p, restarted, g.startTimeout(), guardStartPoll)
}

// clearEarlierGuard returns ErrGuardRunning while an earlier guard may still
// run, and boots out a finished one and waits until launchd has unloaded it.
func clearEarlierGuard(ctx context.Context, job detachedjob.Job, p Paths) error {
	held, err := guardLockHeld(ctx, p)
	if err != nil {
		return err
	}
	if held {
		return ErrGuardRunning
	}
	return asGuardRunning(job.ClearFinished(ctx))
}

func (g launchdGuard) startTimeout() time.Duration {
	if g.startWait > 0 {
		return g.startWait
	}
	return guardStartTimeout
}

// StopGuard removes the guard's registration (its plist, the legacy plist and
// the loaded job, which ends a running guard) and waits (bounded) until the
// guard has released guard.lock. A registration that is already gone is not
// an error. Install and uninstall call it before they cancel a launcher
// change.
func StopGuard() error {
	ctx, cancel := context.WithTimeout(context.Background(), stopGuardTimeout)
	defer cancel()
	return productionLaunchdGuard().stop(ctx)
}

// Withdraw removes the registration of a failed Spawn and ends a guard it may
// still have started (GuardWithdrawer), bounded by stopGuardTimeout.
func (g launchdGuard) Withdraw(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, stopGuardTimeout)
	defer cancel()
	return g.stop(ctx)
}

// stop removes the registration, waits until launchd has unloaded the job
// and until no guard holds guard.lock.
func (g launchdGuard) stop(ctx context.Context) error {
	if err := g.registration().Remove(ctx); err != nil {
		return err
	}
	if err := g.job("").WaitUnloaded(ctx); err != nil {
		return err
	}
	return WaitGuardStopped(ctx, Paths{Root: g.root})
}

// registration is the guard job's registration: its plist and the loaded job.
// It does not depend on the steward executable.
func (g launchdGuard) registration() jobRegistration { return jobRegistration{g.job("")} }

// Preflight reports whether a guard can be started for stewardExe without
// changing anything: the path must pass the guard path rules, launchctl
// must be a regular file at its fixed path, and the guard executable must not
// be replaceable by another account (checkGuardExeTrusted, ErrUntrustedDir),
// the check Spawn repeats right before it writes the plist.
func (g launchdGuard) Preflight(stewardExe string) error {
	if err := validateGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	if err := g.job(stewardExe).Available(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return checkGuardExeTrusted(g.root, stewardExe)
}
