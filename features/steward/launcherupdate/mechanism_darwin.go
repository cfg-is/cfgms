// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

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

// The macOS mechanism (ADR-013 Amendment 1, point 6): the steward service is
// the LaunchDaemon com.cfgms.steward, and the guard runs as the LaunchDaemon
// com.cfgms.launcher-guard, defined by the fixed plist guardPlistPath in
// /Library/LaunchDaemons with RunAtLoad and KeepAlive SuccessfulExit false
// (guardPlist). Spawn writes the plist and
// bootstraps it, so the guard runs outside the steward service, lives through
// the service restart and comes back after a reboot while the change is
// pending. The guard removes the plist and boots its job out once no change is
// pending (launchdRegistration). launchctl runs from its fixed path with fixed
// verbs, the fixed label and the fixed plist path; only the steward exe in the
// plist, which must lie under <root>/versions/, varies.

// launchctlRun runs launchctl with fixed arguments and returns its combined
// output. argv[0] is always launchctlPath.
func launchctlRun(ctx context.Context, args ...string) ([]byte, error) {
	// #nosec G204 -- the binary is the fixed /bin/launchctl and the arguments are fixed verbs plus the fixed label and plist path.
	return exec.CommandContext(ctx, launchctlPath, args...).CombinedOutput()
}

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
	if out, err := launchctlRun(ctx, argv[1:]...); err != nil {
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
	// jobGoneTimeout bounds the wait, after a bootout, for launchd to unload
	// the job (waitJobGone).
	jobGoneTimeout = 10 * time.Second
	jobGonePoll    = 200 * time.Millisecond
	// bootstrapAttempts and bootstrapBackoff bound the retries of a bootstrap
	// that exits launchctlIOError (bootstrapRetrying).
	bootstrapAttempts = 4
	bootstrapBackoff  = 500 * time.Millisecond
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
	if err := g.clearEarlierGuard(ctx, p); err != nil {
		return err
	}
	plist, err := guardPlist(g.label, stewardExe)
	if err != nil {
		return err
	}
	path := g.plistPath
	if err := writeRegistrationFile(path, plist); err != nil {
		return err
	}
	if err := bootstrapRetrying(ctx, launchctlRun, path, bootstrapAttempts, bootstrapBackoff); err != nil {
		return err
	}
	// bootstrap returns before the job runs. Confirm the guard runs, so that
	// Place restores the previous launcher when it never does.
	return waitGuardStarted(ctx, p, restarted, g.startTimeout(), guardStartPoll)
}

// clearEarlierGuard returns ErrGuardRunning while an earlier guard may still
// run, and boots out a finished one and waits until launchd has unloaded it.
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
	if bout, berr := launchctlRun(ctx, "bootout", target); berr != nil && !bootoutDone(berr) {
		return fmt.Errorf("launcherupdate: launchctl bootout %s: %w: %s", target, berr, bout)
	}
	return waitJobGone(ctx, launchctlRun, target, jobGoneTimeout, jobGonePoll)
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
	if err := waitJobGone(ctx, launchctlRun, "system/"+g.label, jobGoneTimeout, jobGonePoll); err != nil {
		return err
	}
	return WaitGuardStopped(ctx, Paths{Root: g.root})
}

func (g launchdGuard) registration() launchdRegistration {
	return launchdRegistration{label: g.label, plistPath: g.plistPath, legacyPlistPath: legacyGuardPlistPath(g.root)}
}

// launchdRegistration is the guard job's registration: its plist and the
// loaded job.
type launchdRegistration struct {
	label           string
	plistPath       string
	legacyPlistPath string
}

// Remove deletes the guard plist, the legacy one and temp files an
// interrupted plist write left, then boots the job out of launchd. The bootout comes last because it ends a guard that calls Remove
// from inside the job: launchd stops the job's process. A plist or job that
// is already gone is not an error.
func (r launchdRegistration) Remove(ctx context.Context) error {
	var errs []error
	for _, path := range []string{r.plistPath, r.legacyPlistPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("launcherupdate: remove guard plist: %w", err))
		}
	}
	errs = append(errs, removeRegistrationTemps(filepath.Dir(r.plistPath)))
	return errors.Join(append(errs, bootoutGuard(ctx, "system/"+r.label))...)
}

// bootoutGuard boots the job target out. A job that is still exiting, or not
// loaded, counts as gone. When the caller is the job itself, launchd's
// SIGTERM cancels ctx (the guard's signal context) and ends launchctl; the
// job is then on its way out, which is no failure.
func bootoutGuard(ctx context.Context, target string) error {
	out, err := launchctlRun(ctx, "bootout", target)
	if bootoutDone(err) || errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	// bootout reports a missing job with an exit status of its own; print is
	// the check that answers 113 for a job that is not loaded.
	pout, perr := launchctlRun(ctx, "print", target)
	if launchctlExitCode(perr) == launchctlNotFound {
		return nil
	}
	return fmt.Errorf("launcherupdate: launchctl bootout %s: %w: %s%s", target, err, out, pout)
}

// Preflight reports whether a guard can be started for stewardExe without
// changing anything: the path must pass the guard path rules, launchctl
// must be a regular file at its fixed path, and the guard executable must not
// be replaceable by another account (checkGuardExeTrusted, ErrUntrustedDir),
// the check Spawn repeats right before it writes the plist.
func (g launchdGuard) Preflight(stewardExe string) error {
	if err := validateGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	if err := requireRegularFile(launchctlPath); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return checkGuardExeTrusted(g.root, stewardExe)
}
