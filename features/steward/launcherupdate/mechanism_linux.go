// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// validateGuardExe accepts only an absolute, clean path strictly below
// <root>/versions/ (the steward binary at its versioned path) made of the
// characters A-Z a-z 0-9 . _ + / -, so that no whitespace, control character,
// quote, $ or % (a systemd specifier) reaches the unit's ExecStart.
func validateGuardExe(root, stewardExe string) error {
	if !guardExeChars(stewardExe) {
		return fmt.Errorf("launcherupdate: guard executable path has a character outside [A-Za-z0-9._+/-]: %q", stewardExe)
	}
	if !filepath.IsAbs(stewardExe) || filepath.Clean(stewardExe) != stewardExe {
		return fmt.Errorf("launcherupdate: guard executable must be an absolute clean path: %q", stewardExe)
	}
	versions := filepath.Join(root, "versions")
	rel, err := filepath.Rel(versions, stewardExe)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("launcherupdate: guard executable %q is not under %s", stewardExe, versions)
	}
	return nil
}

// guardExeChars reports whether s is non-empty and uses only A-Z a-z 0-9 . _ + / -.
func guardExeChars(s string) bool {
	return s != "" && strings.IndexFunc(s, notGuardExeChar) < 0
}

func notGuardExeChar(r rune) bool {
	switch {
	case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
		return false
	}
	return !strings.ContainsRune("._+/-", r)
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
}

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

// requireRegularFile reports an error unless path is a regular file.
func requireRegularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("launcherupdate: %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("launcherupdate: %s is not a regular file", path)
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
	return nil
}

// guardActive asks systemd whether the guard unit is still there. is-active
// exits non-zero for every state but active, so its output decides, and a
// failure to ask counts as not active (systemd-run then reports a clash).
func (s systemdSpawner) guardActive(ctx context.Context) bool {
	// #nosec G204 -- fixed systemctl path and fixed arguments.
	out, _ := exec.CommandContext(ctx, s.systemctl, isActiveArgv()...).Output()
	return guardActiveStates[strings.TrimSpace(string(out))]
}
