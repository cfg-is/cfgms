// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/version"
)

const (
	// linuxLauncherPath is where the launcher binary is installed. The steward's
	// push-upgrade handler execs "cfgms-launcher swap" at this exact path
	// (features/steward/client launcherPath()), so a launcher-managed install is
	// what makes a Linux steward upgradeable via the control plane. It must not change.
	linuxLauncherPath = "/usr/local/bin/cfgms-launcher"
	// linuxLauncherRoot is the launcher install root holding versions/ and
	// state.json. Matches the launcher's defaultRoot() on Linux.
	linuxLauncherRoot = "/opt/cfgms"
	// linuxLauncherBinaryName is the launcher binary as shipped in the install
	// bundle, expected alongside the cfgms-steward binary being installed.
	linuxLauncherBinaryName = "cfgms-steward-launcher"
	// linuxInstallPath is the legacy bare-steward binary path. Retained only so
	// Uninstall(purge) also cleans up pre-launcher (direct-service) installs.
	linuxInstallPath = "/usr/local/bin/cfgms-steward"
	linuxSystemdUnit = "/etc/systemd/system/cfgms-steward.service"
	linuxServiceName = "cfgms-steward"
	// linuxLauncherGuardUnit is the transient unit the launcher guard runs as
	// (guardServiceUnit in features/steward/launcherupdate/mechanism_linux.go).
	linuxLauncherGuardUnit = "cfgms-launcher-guard.service"
	linuxCACertPath        = "/etc/cfgms/controller-ca.crt"
	// linuxLogDir is the platform-conventional log directory for the CFGMS steward.
	// CFGMS_INSTALL_PREFIX is respected for test isolation (see platformLogDir).
	linuxLogDir = "/var/log/cfgms"
	// linuxServiceUser is the OS user that owns the log directory, matching the
	// user created by tier1-bootstrap.sh.
	linuxServiceUser = "cfgms"
)

// platformCACertPath returns the path where the CA cert is written, respecting
// CFGMS_INSTALL_PREFIX for test isolation.
func platformCACertPath() string {
	if prefix := os.Getenv("CFGMS_INSTALL_PREFIX"); prefix != "" {
		return filepath.Join(prefix, linuxCACertPath)
	}
	return linuxCACertPath
}

// platformLogDir returns the steward log directory, respecting CFGMS_INSTALL_PREFIX
// for test isolation.
func platformLogDir() string {
	if prefix := os.Getenv("CFGMS_INSTALL_PREFIX"); prefix != "" {
		return filepath.Join(prefix, linuxLogDir)
	}
	return linuxLogDir
}

// serviceUserIDs looks up the OS user by name and returns its uid and gid.
func serviceUserIDs(name string) (uid, gid int, err error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("service user %q not found: %w", name, err)
	}
	uid64, err := strconv.ParseInt(u.Uid, 10, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid uid %q for user %q: %w", u.Uid, name, err)
	}
	gid64, err := strconv.ParseInt(u.Gid, 10, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid gid %q for user %q: %w", u.Gid, name, err)
	}
	return int(uid64), int(gid64), nil
}

// createLogDir creates dir with mode 0750 and ownership uid:gid. Idempotent:
// if the directory already exists the mode and ownership are still applied.
func createLogDir(dir string, uid, gid int) error {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("failed to create log directory %s: %w", dir, err)
	}
	// Chmod explicitly to enforce 0750 regardless of process umask.
	// #nosec G302 -- this is a log directory; owner/group traversal is required
	// while "other" has no access, and log files retain stricter modes.
	if err := os.Chmod(dir, 0750); err != nil {
		return fmt.Errorf("failed to set permissions on log directory %s: %w", dir, err)
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		return fmt.Errorf("failed to set ownership of log directory %s: %w", dir, err)
	}
	return nil
}

func newManager(binaryPath string) Manager {
	return &linuxManager{binaryPath: binaryPath}
}

type linuxManager struct {
	binaryPath string
}

func (m *linuxManager) IsElevated() bool {
	return os.Getuid() == 0
}

// Install copies the binary to /usr/local/bin, writes the systemd unit, and
// enables/starts the service. Running Install on an already-installed service
// stops it first, replaces the binary, then restarts.
//
// When controllerURL is non-empty, it is embedded in ExecStart as --controller-url.
// If caCertPEM is non-empty, the CA cert is written to the platform-standard
// path before the service is registered. When expectedFingerprint is also
// non-empty, fingerprint verification runs first — a mismatch returns an error
// without any disk writes or service changes.
func (m *linuxManager) Install(token, controllerURL, caCertPEM, expectedFingerprint string) error {
	if err := validateToken(token); err != nil {
		return err
	}
	// Verify fingerprint before any privileged operations so the caller gets a
	// clear error without needing to undo partial changes.
	if err := verifyPinnedCACert(caCertPEM, expectedFingerprint); err != nil {
		return err
	}
	if !m.IsElevated() {
		return fmt.Errorf("install requires root privileges: re-run with sudo")
	}

	launcherSrc, err := m.prepareInstall()
	if err != nil {
		return err
	}

	ver := version.Short()

	fmt.Printf("Installing launcher to %s...\n", linuxLauncherPath)
	if err := copyBinary(launcherSrc, linuxLauncherPath); err != nil {
		return fmt.Errorf("failed to install launcher: %w", err)
	}

	// Bootstrap the launcher layout: stage the steward binary as the current
	// version under /opt/cfgms/versions/<ver>/ and record it in state.json. This
	// reuses the launcher's own "swap" surface, so the on-disk layout is identical
	// to what a subsequent push-upgrade produces.
	fmt.Printf("Staging steward %s under %s...\n", ver, linuxLauncherRoot)
	// #nosec G204 -- launcher path/root are fixed constants, version is parsed
	// semver, binary path is manager-owned, and no shell interprets arguments.
	if out, err := exec.Command(linuxLauncherPath, "swap", "--root", linuxLauncherRoot, ver, m.binaryPath).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to stage steward binary via launcher: %w\n%s", err, out)
	}

	// Create the log directory before registering the service. The systemd unit
	// sets CFGMS_LOG_DIR=/var/log/cfgms; the directory must exist when the service
	// starts or the steward falls back to the ephemeral /tmp/cfgms path (Issue #2483).
	uid, gid, err := serviceUserIDs(linuxServiceUser)
	if err != nil {
		return fmt.Errorf("service user lookup: %w — create the %q OS user before running install", err, linuxServiceUser)
	}
	logDir := platformLogDir()
	fmt.Printf("Creating log directory %s...\n", logDir)
	if err := createLogDir(logDir, uid, gid); err != nil {
		return fmt.Errorf("failed to prepare log directory: %w", err)
	}

	// Write CA cert before registering the service so the service finds it on first start.
	if err := writeCACertIfSet(caCertPEM, platformCACertPath()); err != nil {
		return err
	}

	tokenPath, err := installRegistrationToken(token)
	if err != nil {
		return err
	}

	fmt.Println("Writing systemd unit...")
	unit := generateSystemdUnit(tokenPath, controllerURL)
	if err := writeSystemdUnit(linuxSystemdUnit, []byte(unit)); err != nil {
		return fmt.Errorf("failed to write systemd unit %s: %w", linuxSystemdUnit, err)
	}

	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w\n%s", err, out)
	}

	fmt.Println("Enabling and starting service...")
	if out, err := exec.Command("systemctl", "enable", "--now", linuxServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now %s failed: %w\n%s", linuxServiceName, err, out)
	}

	fmt.Printf("\nDone. CFGMS Steward installed and running.\n")
	fmt.Printf("  Service name: %s\n", linuxServiceName)
	fmt.Printf("  Status:  cfgms-steward status\n")
	fmt.Printf("  Remove:  cfgms-steward uninstall\n")
	return nil
}

// prepareInstall finds the launcher in the install bundle, cancels an
// in-flight launcher change and stops the running service, before the
// installer writes anything.
//
// A launcher-managed install (steward supervised by cfgms-launcher, staged
// under /opt/cfgms/versions/) is what makes the steward upgradeable via the
// control plane: the push-upgrade handler execs "cfgms-launcher swap" and
// requires the launcher at linuxLauncherPath. A bare direct-service steward
// cannot be push-upgraded. The launcher binary ships alongside the steward
// binary in the install bundle.
func (m *linuxManager) prepareInstall() (string, error) {
	launcherSrc := filepath.Join(filepath.Dir(m.binaryPath), linuxLauncherBinaryName)
	if _, err := os.Stat(launcherSrc); err != nil {
		return "", fmt.Errorf("launcher binary %q not found next to the steward binary: %w\n"+
			"  a launcher-managed install requires %s in the install bundle",
			launcherSrc, err, linuxLauncherBinaryName)
	}
	if err := cancelLauncherChange(linuxLauncherChangePaths(), stopLinuxLauncherGuard); err != nil {
		return "", err
	}
	// Stop existing service if running (idempotent: ignore failure if not running).
	_ = exec.Command("systemctl", "stop", linuxServiceName).Run()
	return launcherSrc, nil
}

// linuxLauncherChangePaths are the launcher change files of this install
// (features/steward/launcherupdate, rooted at linuxLauncherRoot).
func linuxLauncherChangePaths() launcherupdate.Paths {
	return launcherupdate.Paths{Root: linuxLauncherRoot, LauncherPath: linuxLauncherPath}
}

// stopLinuxLauncherGuard stops the launcher guard's transient unit; a unit
// that is not loaded is already stopped.
func stopLinuxLauncherGuard() error {
	out, err := exec.Command("systemctl", "stop", linuxLauncherGuardUnit).CombinedOutput()
	if err := guardStopResult(out, err); err != nil {
		return err
	}
	// systemctl stop returns once the unit is stopped; the guard's lock is
	// released with its process, so wait for it before the change is cancelled.
	ctx, cancel := context.WithTimeout(context.Background(), linuxGuardStopWait)
	defer cancel()
	return launcherupdate.WaitGuardStopped(ctx, linuxLauncherChangePaths())
}

// linuxGuardStopWait bounds the wait for the guard to release its lock.
const linuxGuardStopWait = 30 * time.Second

func guardStopResult(out []byte, err error) error {
	if err == nil || strings.Contains(string(out), "not loaded") {
		return nil
	}
	return fmt.Errorf("systemctl stop %s: %w: %s", linuxLauncherGuardUnit, err, strings.TrimSpace(string(out)))
}

// Uninstall stops and removes the systemd service. If purge is true the
// installed binary is also removed.
func (m *linuxManager) Uninstall(purge bool) error {
	if !m.IsElevated() {
		return fmt.Errorf("uninstall requires root privileges: re-run with sudo")
	}

	if err := cancelLauncherChange(linuxLauncherChangePaths(), stopLinuxLauncherGuard); err != nil {
		return err
	}

	fmt.Println("Stopping service...")
	// Ignore stop error — service may already be stopped.
	_ = exec.Command("systemctl", "stop", linuxServiceName).Run()

	fmt.Println("Disabling service...")
	// Ignore disable error — service may not be enabled.
	_ = exec.Command("systemctl", "disable", linuxServiceName).Run()

	if err := removeSystemdUnitFile(linuxSystemdUnit); err != nil {
		return err
	}

	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w\n%s", err, out)
	}

	if err := purgeRegistrationToken(purge); err != nil {
		return err
	}

	if purge {
		if err := m.purgeInstalledBinaries(); err != nil {
			return err
		}
	}

	fmt.Println("CFGMS Steward uninstalled.")
	return nil
}

// removeSystemdUnitFile removes the unit file at path when it exists.
func removeSystemdUnitFile(path string) error {
	if _, err := os.Stat(path); err == nil {
		fmt.Printf("Removing %s...\n", path)
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("failed to remove systemd unit: %w", err)
		}
	}
	return nil
}

// purgeInstalledBinaries removes the launcher binary, its versioned staging
// layout and the legacy bare-steward binary. Uninstall calls it on purge.
func (m *linuxManager) purgeInstalledBinaries() error {
	return purgeLauncherInstall(linuxLauncherPath, linuxLauncherRoot, linuxInstallPath)
}

// Stop stops the systemd service without disabling it. systemctl stop is
// synchronous, and a unit stopped through systemd is not restarted by its
// Restart=always policy.
func (m *linuxManager) Stop() error {
	if !m.IsElevated() {
		return fmt.Errorf("stop requires root privileges: re-run with sudo")
	}
	return stopSystemdUnit(linuxSystemdUnit)
}

// stopSystemdUnit stops the linuxServiceName unit when the unit file at
// unitPath exists. unitPath is a parameter so tests can point it at a temp
// file; the unit name passed to systemctl is always the constant.
func stopSystemdUnit(unitPath string) error {
	if _, err := os.Stat(unitPath); err != nil {
		return fmt.Errorf("service %s is not installed: %w", linuxServiceName, err)
	}
	if out, err := exec.Command("systemctl", "stop", linuxServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl stop %s failed: %w\n%s", linuxServiceName, err, out)
	}
	return nil
}

// RegistrationTokenConfigured reports whether the systemd unit has a non-empty registration token file.
func (m *linuxManager) RegistrationTokenConfigured() (bool, error) {
	return tokenFileConfigured(platformTokenFilePath())
}

// Status returns the current state of the systemd service without requiring
// elevated privileges.
func (m *linuxManager) Status() (*ServiceStatus, error) {
	status := &ServiceStatus{
		ServiceName: linuxServiceName,
		InstallPath: linuxLauncherPath,
	}

	// Service is installed if the unit file exists.
	if _, err := os.Stat(linuxSystemdUnit); err == nil {
		status.Installed = true
	}

	// Check if active via systemctl is-active (exit 0 = active).
	out, err := exec.Command("systemctl", "is-active", linuxServiceName).Output()
	if err == nil && strings.TrimSpace(string(out)) == "active" {
		status.Running = true
	}

	return status, nil
}

// writeSystemdUnit writes a systemd unit file to path.
// 0600: owner rw (root only); systemd reads unit files as root, group read is unnecessary.
func writeSystemdUnit(path string, content []byte) error {
	return os.WriteFile(path, content, 0600)
}

// installRegistrationToken writes the registration token to the root-only token
// file (mode 0600), overwriting any token from a previous install, and returns
// the file path. Install calls it before the unit is written and the service is
// started.
func installRegistrationToken(token string) (string, error) {
	path := platformTokenFilePath()
	fmt.Printf("Writing registration token to %s...\n", path)
	if err := writeTokenFile(path, token); err != nil {
		return "", fmt.Errorf("failed to write registration token file: %w", err)
	}
	return path, nil
}

// generateSystemdUnit returns a systemd unit that runs cfgms-steward with
// --regtoken-file pointing at tokenPath. When controllerURL is non-empty,
// --controller-url is appended to ExecStart so the steward connects to the
// specified controller. Restart=always and RestartSec=10 ensure the steward
// recovers from transient failures.
//
// Security note: the registration token is reusable until it expires or is
// revoked, so it must not appear in the unit or in process arguments. It is
// kept in a root-only file (see installRegistrationToken) and only the file
// path is passed on the command line.
func generateSystemdUnit(tokenPath, controllerURL string) string {
	// The launcher supervises the steward and forwards --child-args to it. Args
	// are space-separated (the launcher splits on whitespace), so the token file
	// path must not contain whitespace or quotes.
	childArgs := fmt.Sprintf(`--regtoken-file %s`, tokenPath)
	if controllerURL != "" {
		childArgs += fmt.Sprintf(` --controller-url %s`, controllerURL)
	}
	execStart := fmt.Sprintf(`%s run --root %s --child-args "%s"`, linuxLauncherPath, linuxLauncherRoot, childArgs)
	return fmt.Sprintf(`[Unit]
Description=CFGMS Steward
Documentation=https://docs.cfg.is/steward
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=CFGMS_LOG_DIR=/var/log/cfgms
Environment=CFGMS_SECURITY_PROFILE=public-beta
ExecStart=%s
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=cfgms-steward

[Install]
WantedBy=multi-user.target
`, execStart)
}
