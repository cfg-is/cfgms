// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/features/steward/removal"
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
	linuxCACertPath  = "/etc/cfgms/controller-ca.crt"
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

// systemctlPath is a variable so tests can put their own program in its place.
var systemctlPath = launcherupdate.SystemctlPath()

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

	launcherSrc, change, err := m.prepareInstall()
	if err != nil {
		return err
	}

	ver := version.Short()

	if err := installLauncherAndStage(change, launcherSrc, ver, m.binaryPath); err != nil {
		return err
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

	if out, err := exec.Command(systemctlPath, "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w\n%s", err, out)
	}

	fmt.Println("Enabling and starting service...")
	if out, err := exec.Command(systemctlPath, "enable", "--now", linuxServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now %s failed: %w\n%s", linuxServiceName, err, out)
	}

	fmt.Printf("\nDone. CFGMS Steward installed and running.\n")
	fmt.Printf("  Service name: %s\n", linuxServiceName)
	fmt.Printf("  Status:  cfgms-steward status\n")
	fmt.Printf("  Remove:  cfgms-steward uninstall\n")
	return nil
}

// prepareInstall finds the launcher in the install bundle, stops the running
// service and cancels an in-flight launcher change (in that order, see
// launcherInstall.prepare), before the installer writes anything.
//
// A launcher-managed install (steward supervised by cfgms-launcher, staged
// under /opt/cfgms/versions/) is what makes the steward upgradeable via the
// control plane: the push-upgrade handler execs "cfgms-launcher swap" and
// requires the launcher at linuxLauncherPath. A bare direct-service steward
// cannot be push-upgraded. The launcher binary ships alongside the steward
// binary in the install bundle.
func (m *linuxManager) prepareInstall() (string, *launcherInstall, error) {
	launcherSrc := filepath.Join(filepath.Dir(m.binaryPath), linuxLauncherBinaryName)
	if _, err := os.Stat(launcherSrc); err != nil {
		return "", nil, fmt.Errorf("launcher binary %q not found next to the steward binary: %w\n"+
			"  a launcher-managed install requires %s in the install bundle",
			launcherSrc, err, linuxLauncherBinaryName)
	}
	p := linuxLauncherChangePaths()
	change := &launcherInstall{
		Paths:        p,
		WasRunning:   linuxServiceRunning(),
		StopService:  stopLinuxService,
		StartService: startLinuxService,
		StopGuard:    launcherupdate.StopGuard,
		EnsureGuard:  func() error { return ensureLauncherGuard(p) },
	}
	if err := change.prepare(); err != nil {
		return "", nil, err
	}
	return launcherSrc, change, nil
}

// stopLinuxService stops the steward service; a failure (a service that is not
// running or not installed) is ignored.
func stopLinuxService() {
	_ = exec.Command(systemctlPath, "stop", linuxServiceName).Run()
}

// startLinuxService starts the steward service.
func startLinuxService() error {
	if out, err := exec.Command(systemctlPath, "start", linuxServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl start %s failed: %w\n%s", linuxServiceName, err, out)
	}
	return nil
}

// linuxServiceActive reports whether the steward service is active
// (`systemctl is-active` prints "active"). For any other state systemctl exits
// with an error and prints the state; when it prints none, for example because
// systemd does not answer, the state is unknown and that is the error.
func linuxServiceActive() (bool, error) {
	out, err := exec.Command(systemctlPath, "is-active", linuxServiceName).Output()
	state := strings.TrimSpace(string(out))
	if err != nil && state == "" {
		return false, fmt.Errorf("systemctl is-active %s: %w", linuxServiceName, err)
	}
	return state == "active", nil
}

// linuxServiceRunning reports whether the steward service runs or is being
// (re)started (`systemctl is-active`, linuxServiceStateRunning).
func linuxServiceRunning() bool {
	out, _ := exec.Command(systemctlPath, "is-active", linuxServiceName).Output()
	return linuxServiceStateRunning(string(out))
}

// linuxServiceStateRunning reports whether a `systemctl is-active` state is
// active, activating or reloading. A steward that crash-loops (systemd
// restarting it) reports activating and counts as running.
func linuxServiceStateRunning(state string) bool {
	switch strings.TrimSpace(state) {
	case "active", "activating", "reloading":
		return true
	}
	return false
}

// linuxLauncherChangePaths are the launcher change files of this install
// (features/steward/launcherupdate, rooted at linuxLauncherRoot).
func linuxLauncherChangePaths() launcherupdate.Paths {
	return launcherupdate.Paths{Root: linuxLauncherRoot, LauncherPath: linuxLauncherPath, LauncherName: linuxLauncherBinaryName}
}

// Uninstall stops and removes the systemd service. If purge is true the
// installed binary is also removed.
func (m *linuxManager) Uninstall(purge bool) error {
	if !m.IsElevated() {
		return fmt.Errorf("uninstall requires root privileges: re-run with sudo")
	}

	fmt.Println("Stopping service...")
	// Stop errors are ignored — the service may already be stopped.
	// Uninstall may leave the service stopped when the cancel fails.
	if err := uninstallLauncherChange(stopLinuxService, linuxLauncherChangePaths(), launcherupdate.StopGuard); err != nil {
		return err
	}

	fmt.Println("Disabling service...")
	if err := disableAndRemoveUnit(linuxSystemdUnit); err != nil {
		return err
	}

	if out, err := exec.Command(systemctlPath, "daemon-reload").CombinedOutput(); err != nil {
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

// disableAndRemoveUnit disables the service and removes its unit file at
// unitPath. When the file cannot be removed, a unit that was enabled is enabled
// again: the service is still installed, so it must start at the next boot.
func disableAndRemoveUnit(unitPath string) error {
	state, _ := exec.Command(systemctlPath, "is-enabled", linuxServiceName).Output()
	wasEnabled := strings.TrimSpace(string(state)) == "enabled"
	// Ignore disable error — service may not be enabled.
	_ = exec.Command(systemctlPath, "disable", linuxServiceName).Run()
	err := removeSystemdUnitFile(unitPath)
	if err == nil || !wasEnabled {
		return err
	}
	if out, enableErr := exec.Command(systemctlPath, "enable", linuxServiceName).CombinedOutput(); enableErr != nil {
		return errors.Join(err, fmt.Errorf("systemctl enable %s failed: %w\n%s", linuxServiceName, enableErr, out))
	}
	return err
}

// removeSystemdUnitFile removes the unit file at path when it exists.
func removeSystemdUnitFile(path string) error {
	if _, err := os.Stat(path); err == nil {
		fmt.Printf("Removing %s...\n", path)
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("failed to remove systemd unit: %w", err)
		}
		// After a loss of power the definition must not be back.
		syncDir(filepath.Dir(path))
	}
	return nil
}

// purgeInstalledBinaries removes the launcher binary, its versioned staging
// layout and the legacy bare-steward binary. Uninstall calls it on purge.
func (m *linuxManager) purgeInstalledBinaries() error {
	return purgeLauncherInstall(linuxLauncherPath, linuxLauncherRoot, linuxInstallPath,
		removal.ControllerInstalled(removal.DefaultInput()))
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

// Start starts the systemd service.
func (m *linuxManager) Start() error {
	return startLinuxServiceAs(m.IsElevated())
}

// startLinuxServiceAs is Start for a caller that is root or not.
func startLinuxServiceAs(root bool) error {
	if !root {
		return fmt.Errorf("start requires root privileges: re-run with sudo")
	}
	return startLinuxService()
}

// stopSystemdUnit stops the linuxServiceName unit when the unit file at
// unitPath exists. unitPath is a parameter so tests can point it at a temp
// file; the unit name passed to systemctl is always the constant.
func stopSystemdUnit(unitPath string) error {
	if _, err := os.Stat(unitPath); err != nil {
		return fmt.Errorf("service %s is not installed: %w", linuxServiceName, err)
	}
	if out, err := exec.Command(systemctlPath, "stop", linuxServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl stop %s failed: %w\n%s", linuxServiceName, err, out)
	}
	return nil
}

// RegistrationTokenConfigured reports whether the systemd unit has a non-empty registration token file.
func (m *linuxManager) RegistrationTokenConfigured() (bool, error) {
	return tokenFileConfigured(platformTokenFilePath())
}

// Status returns the current state of the systemd service. The controller address
// needs root: the unit file is mode 0600.
func (m *linuxManager) Status() (*ServiceStatus, error) {
	return linuxServiceStatus(linuxSystemdUnit), nil
}

// linuxServiceStatus is Status for the unit file at unitPath.
func linuxServiceStatus(unitPath string) *ServiceStatus {
	status := &ServiceStatus{
		ServiceName: linuxServiceName,
		InstallPath: linuxLauncherPath,
	}
	status.Running, status.RunningErr = linuxServiceActive()
	status.readDefinitionFile(unitPath, systemdChildArgsSpan)
	return status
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
