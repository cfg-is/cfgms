// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// launchctlRun runs launchctl with fixed arguments and returns its combined
// output. argv[0] is always launchctlPath.
func launchctlRun(ctx context.Context, args ...string) ([]byte, error) {
	// #nosec G204 -- the binary is the fixed /bin/launchctl and the arguments are fixed verbs plus fixed labels and a plist path under the launcher root.
	return exec.CommandContext(ctx, launchctlPath, args...).CombinedOutput()
}

type launchdService struct{}

// kickstartTimeout bounds `launchctl kickstart`.
const kickstartTimeout = 60 * time.Second

// Restart kickstarts the steward LaunchDaemon, killing the running instance.
func (launchdService) Restart(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, kickstartTimeout)
	defer cancel()
	argv := restartServiceArgv()
	if out, err := launchctlRun(ctx, argv[1:]...); err != nil {
		return fmt.Errorf("launcherupdate: %v: %w: %s", argv, err, out)
	}
	return nil
}

// NewServiceController returns the steward service controller for darwin.
func NewServiceController() ServiceController { return launchdService{} }

// launchdGuard starts the guard as a one-shot LaunchDaemon. The job plist is
// written under the launcher root, not /Library/LaunchDaemons: launchd loads
// that directory at boot, and the guard must not outlive the boot it was
// started in (ADR-013 Amendment 1, point 6).
type launchdGuard struct {
	root  string
	label string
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

// NewGuardSpawner returns the guard spawner for darwin.
func NewGuardSpawner() GuardSpawner {
	return launchdGuard{root: DefaultPaths().Root, label: guardLaunchdLabel}
}

// Spawn bootstraps the one-shot guard job and waits for the guard to start.
// It returns ErrGuardRunning when a guard holds guard.lock or the job is not
// explicitly finished, and boots out a finished earlier guard first.
func (g launchdGuard) Spawn(ctx context.Context, stewardExe string) error {
	if err := validateGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	p := Paths{Root: g.root}
	if err := checkTrustedDirs(p); err != nil {
		return err
	}
	// RestartedAt already set (a re-spawn) is no sign of the new guard.
	restarted, err := pendingRestarted(p)
	if err != nil {
		return err
	}
	if err := g.clearEarlierGuard(ctx, p); err != nil {
		return err
	}
	plist, err := guardPlist(g.label, stewardExe)
	if err != nil {
		return err
	}
	path := guardPlistPath(g.root)
	if err := writeGuardPlist(path, plist); err != nil {
		return err
	}
	if out, err := launchctlRun(ctx, "bootstrap", "system", path); err != nil {
		return fmt.Errorf("launcherupdate: launchctl bootstrap %s: %w: %s", path, err, out)
	}
	// bootstrap returns before the job runs. Confirm the guard runs, so that
	// Place restores the previous launcher when it never does.
	return waitGuardStarted(ctx, p, restarted, g.startTimeout(), guardStartPoll)
}

// clearEarlierGuard returns ErrGuardRunning while an earlier guard may still
// run, and boots out a finished one.
func (g launchdGuard) clearEarlierGuard(ctx context.Context, p Paths) error {
	held, err := guardLockHeld(ctx, p)
	if err != nil {
		return err
	}
	if held {
		return ErrGuardRunning
	}
	target := "system/" + g.label
	out, err := launchctlRun(ctx, "print", target)
	bootout, err := classifyGuardJob(out, err)
	if err != nil || !bootout {
		return err
	}
	if bout, berr := launchctlRun(ctx, "bootout", target); berr != nil {
		return fmt.Errorf("launcherupdate: launchctl bootout %s: %w: %s", target, berr, bout)
	}
	return nil
}

func (g launchdGuard) startTimeout() time.Duration {
	if g.startWait > 0 {
		return g.startWait
	}
	return guardStartTimeout
}

// StopGuard boots the guard job out of launchd and waits (bounded) until the
// guard has released guard.lock. A job that is not loaded is not an error.
// Install and uninstall call it before they cancel a launcher change.
func StopGuard() error {
	ctx, cancel := context.WithTimeout(context.Background(), stopGuardTimeout)
	defer cancel()
	return launchdGuard{root: DefaultPaths().Root, label: guardLaunchdLabel}.stop(ctx)
}

func (g launchdGuard) stop(ctx context.Context) error {
	target := "system/" + g.label
	if out, err := launchctlRun(ctx, "bootout", target); err != nil {
		// bootout reports a missing job with an exit status of its own; print
		// is the check that answers 113 for a job that is not loaded.
		pout, perr := launchctlRun(ctx, "print", target)
		if launchctlExitCode(perr) != launchctlNotFound {
			return fmt.Errorf("launcherupdate: launchctl bootout %s: %w: %s%s", target, err, out, pout)
		}
	}
	return WaitGuardStopped(ctx, Paths{Root: g.root})
}

// Preflight reports whether a guard can be started for stewardExe without
// changing anything: the path must pass the guard path rules and launchctl
// must be a regular file at its fixed path.
func (g launchdGuard) Preflight(stewardExe string) error {
	if err := validateGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	if err := requireRegularFile(launchctlPath); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return nil
}
