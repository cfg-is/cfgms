// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// The Linux mechanism (ADR-013 Amendment 1, point 6): the steward service is
// the systemd unit cfgms-steward.service, and the guard runs as the transient
// unit cfgms-launcher-guard.service started with systemd-run, so it is not in
// the steward's cgroup and lives through the service restart. Both tools run
// from fixed absolute paths with fixed arguments; only the steward exe, which
// must lie under <root>/versions/, varies.

const (
	stewardServiceUnit = "cfgms-steward.service"
	guardUnitName      = "cfgms-launcher-guard"
	guardServiceUnit   = guardUnitName + ".service"
	guardDescription   = "CFGMS launcher guard"
)

// Fixed candidate paths: /usr/bin first (merged /usr), /bin for older layouts.
var (
	systemctlCandidates  = []string{"/usr/bin/systemctl", "/bin/systemctl"}
	systemdRunCandidates = []string{"/usr/bin/systemd-run", "/bin/systemd-run"}
)

// guardActiveStates are the `systemctl is-active` answers that mean a guard
// unit is still there and would make a new one with the same name fail.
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

func restartArgv(unit string) []string { return []string{"restart", unit} }

func isActiveArgv() []string { return []string{"is-active", guardServiceUnit} }

func guardRunArgv(stewardExe string) []string {
	return []string{
		"--unit=" + guardUnitName,
		"--description=" + guardDescription,
		"--collect",
		"--quiet",
		"--",
		stewardExe,
		GuardSubcommand,
	}
}

// alreadyExists reports whether systemd-run failed because a unit with the
// guard's name is still loaded.
func alreadyExists(out []byte) bool {
	s := string(out)
	return strings.Contains(s, "already loaded") || strings.Contains(s, "already exists")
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
	// #nosec G204 -- fixed systemctl path; the unit name is a constant in production.
	out, err := exec.CommandContext(ctx, s.systemctl, restartArgv(s.unit)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launcherupdate: systemctl restart %s: %w: %s", s.unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

type systemdSpawner struct {
	root       string
	systemctl  string
	systemdRun string
	// startWait bounds the wait for the started guard; zero means
	// guardStartTimeout.
	startWait time.Duration
}

// guardStartTimeout bounds the wait, after systemd-run, for the guard to take
// guard.lock or record RestartedAt: systemd-run returns after the fork, not
// after the exec of the guard.
const (
	guardStartTimeout = 30 * time.Second
	guardStartPoll    = 250 * time.Millisecond
)

// NewGuardSpawner returns the spawner that starts the guard as the transient
// unit cfgms-launcher-guard.service.
func NewGuardSpawner() GuardSpawner { return newSystemdSpawner(DefaultPaths().Root) }

// newSystemdSpawner is the seam for tests: root is the launcher root whose
// versions/ the guard executable must be under.
func newSystemdSpawner(root string) systemdSpawner {
	return systemdSpawner{
		root:       root,
		systemctl:  firstExisting(systemctlCandidates),
		systemdRun: firstExisting(systemdRunCandidates),
	}
}

// Preflight checks, without running anything, that stewardExe is a valid
// guard executable and that systemd-run and systemctl are at their fixed
// paths. A missing tool is ErrUnsupported: without systemd there is no guard.
func (s systemdSpawner) Preflight(stewardExe string) error {
	if err := validateGuardExe(s.root, stewardExe); err != nil {
		return err
	}
	for _, tool := range []string{s.systemdRun, s.systemctl} {
		if err := requireRegularFile(tool); err != nil {
			return fmt.Errorf("%w: %w", ErrUnsupported, err)
		}
	}
	return nil
}

// Spawn starts `<stewardExe> launcher-guard` as a transient systemd unit and
// waits until systemd has started it, so a unit that fails to start is
// reported here. It returns ErrGuardRunning when the guard unit is still
// loaded. --collect unloads the unit after it ends, also when it failed.
func (s systemdSpawner) Spawn(ctx context.Context, stewardExe string) error {
	if err := validateGuardExe(s.root, stewardExe); err != nil {
		return err
	}
	if err := checkTrustedDirs(Paths{Root: s.root}); err != nil {
		return err
	}
	// RestartedAt already set (a re-spawn) is no sign of the new guard.
	restarted, err := pendingRestarted(Paths{Root: s.root})
	if err != nil {
		return err
	}
	if s.guardActive(ctx) {
		return ErrGuardRunning
	}
	// #nosec G204 -- fixed systemd-run path and fixed arguments; stewardExe is
	// validated to lie under <root>/versions/ and is passed as one argument.
	out, err := exec.CommandContext(ctx, s.systemdRun, guardRunArgv(stewardExe)...).CombinedOutput()
	if err != nil {
		if alreadyExists(out) {
			return ErrGuardRunning
		}
		return fmt.Errorf("launcherupdate: systemd-run %s: %w: %s", guardUnitName, err, strings.TrimSpace(string(out)))
	}
	// Confirm the guard runs, so that Place restores the previous launcher
	// when it never does.
	return waitGuardStarted(ctx, Paths{Root: s.root}, restarted, s.startTimeout(), guardStartPoll)
}

func (s systemdSpawner) startTimeout() time.Duration {
	if s.startWait > 0 {
		return s.startWait
	}
	return guardStartTimeout
}

// guardActive asks systemd whether the guard unit is still there. is-active
// exits non-zero for every state but active, so its output decides, and a
// failure to ask counts as not active (systemd-run then reports a clash).
func (s systemdSpawner) guardActive(ctx context.Context) bool {
	// #nosec G204 -- fixed systemctl path and fixed arguments.
	out, _ := exec.CommandContext(ctx, s.systemctl, isActiveArgv()...).Output()
	return guardActiveStates[strings.TrimSpace(string(out))]
}
