// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package service

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/features/steward/removal"
	"github.com/cfgis/cfgms/pkg/version"
)

const (
	// darwinLauncherPath is where the launcher binary is installed. The steward's
	// push-upgrade handler execs "cfgms-launcher swap" at this exact path
	// (features/steward/client launcherPath()), so a launcher-managed install is
	// what makes a macOS steward upgradeable via the control plane. It must not change.
	darwinLauncherPath = "/usr/local/bin/cfgms-launcher"
	// darwinLauncherRoot is the launcher install root holding versions/ and
	// state.json. Matches the launcher's defaultRoot() on macOS (non-Windows default).
	darwinLauncherRoot = "/opt/cfgms"
	// darwinLauncherBinaryName is the launcher binary as shipped in the install
	// bundle, expected alongside the cfgms-steward binary being installed.
	darwinLauncherBinaryName = "cfgms-steward-launcher"
	// darwinInstallPath is the legacy bare-steward binary path. Retained only so
	// Uninstall(purge) also cleans up pre-launcher (direct-service) installs.
	darwinInstallPath = "/usr/local/bin/cfgms-steward"
	darwinPlistPath   = "/Library/LaunchDaemons/com.cfgms.steward.plist"
	darwinServiceName = "com.cfgms.steward"
	darwinCACertPath  = "/etc/cfgms/controller-ca.crt"
)

// platformCACertPath returns the path where the CA cert is written, respecting
// CFGMS_INSTALL_PREFIX for test isolation.
func platformCACertPath() string {
	if prefix := os.Getenv("CFGMS_INSTALL_PREFIX"); prefix != "" {
		return filepath.Join(prefix, darwinCACertPath)
	}
	return darwinCACertPath
}

func newManager(binaryPath string) Manager {
	return &darwinManager{binaryPath: binaryPath}
}

type darwinManager struct {
	binaryPath string
}

func (m *darwinManager) IsElevated() bool {
	return os.Getuid() == 0
}

// Install copies the launcher and steward to their installed locations, stages
// the steward under the launcher's versioned layout, writes the launchd plist,
// and loads it via launchctl. If already installed, the existing daemon is
// unloaded first, the binaries are replaced, then the daemon is reloaded.
//
// When controllerURL is non-empty, it is embedded in ProgramArguments as
// --controller-url. If caCertPEM is non-empty, the CA cert is written to the
// platform-standard path before the daemon is loaded. When expectedFingerprint is
// also non-empty, fingerprint verification runs first — a mismatch returns an
// error without any disk writes or service changes.
func (m *darwinManager) Install(token, controllerURL, caCertPEM, expectedFingerprint string) error {
	if err := validateToken(token); err != nil {
		return err
	}
	// Verify fingerprint before any privileged operations so the caller gets a
	// clear error without needing to undo partial changes.
	if err := verifyPinnedCACert(caCertPEM, expectedFingerprint); err != nil {
		return err
	}

	// A launcher-managed install (steward supervised by cfgms-launcher, staged
	// under /opt/cfgms/versions/) is what makes the steward upgradeable via the
	// control plane: the push-upgrade handler execs "cfgms-launcher swap" and
	// requires the launcher at darwinLauncherPath. A bare direct-service steward
	// cannot be push-upgraded. The launcher binary ships alongside the steward
	// binary in the install bundle.
	launcherSrc := filepath.Join(filepath.Dir(m.binaryPath), darwinLauncherBinaryName)
	if _, err := os.Stat(launcherSrc); err != nil {
		return fmt.Errorf("launcher binary %q not found next to the steward binary: %w\n"+
			"  a launcher-managed install requires %s in the install bundle",
			launcherSrc, err, darwinLauncherBinaryName)
	}

	if !m.IsElevated() {
		return fmt.Errorf("install requires root privileges: re-run with sudo")
	}

	change, err := prepareDarwinReinstall()
	if err != nil {
		return err
	}

	ver := version.Short()

	if err := installLauncherAndStage(change, launcherSrc, ver, m.binaryPath); err != nil {
		return err
	}

	// Write CA cert before loading the daemon so the service finds it on first start.
	if err := writeCACertIfSet(caCertPEM, platformCACertPath()); err != nil {
		return err
	}

	if err := writeAndLoadDaemon(token, controllerURL); err != nil {
		return err
	}

	fmt.Printf("\nDone. CFGMS Steward installed and running.\n")
	fmt.Printf("  Service name: %s\n", darwinServiceName)
	fmt.Printf("  Status:  cfgms-steward status\n")
	fmt.Printf("  Remove:  cfgms-steward uninstall\n")
	return nil
}

// prepareDarwinReinstall unloads an existing daemon (idempotent — an unload
// failure is ignored) and then cancels an in-flight launcher change, before
// the installer writes anything (launcherInstall.prepare). The launcher
// guard's registration is removed (its plist in /Library/LaunchDaemons and its
// job, which ends a running guard), and removing pending.json makes any guard
// still running leave the fixed path alone.
//
// When the cancel fails, the daemon is loaded again if its plist was there or
// a change was pending, so a failed install leaves the old steward running.
func prepareDarwinReinstall() (*launcherInstall, error) {
	_, statErr := os.Stat(darwinPlistPath)
	p := darwinLauncherChangePaths()
	change := &launcherInstall{
		Paths:        p,
		WasRunning:   statErr == nil,
		StopService:  func() { unloadDaemon(darwinPlistPath) },
		StartService: loadDaemon,
		StopGuard:    launcherupdate.StopGuard,
		EnsureGuard:  func() error { return ensureLauncherGuard(p) },
	}
	if err := change.prepare(); err != nil {
		return nil, err
	}
	return change, nil
}

// writeAndLoadDaemon writes the registration token and the daemon plist
// (writeDaemonFiles) and loads the daemon.
func writeAndLoadDaemon(token, controllerURL string) error {
	fmt.Println("Writing registration token and launchd plist...")
	if err := writeDaemonFiles(token, controllerURL, darwinPlistPath); err != nil {
		return err
	}
	fmt.Println("Loading launchd daemon...")
	return loadDaemon()
}

// loadDaemon loads the steward daemon from its plist.
func loadDaemon() error {
	if out, err := exec.Command(launcherupdate.LaunchctlPath(), "load", darwinPlistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl load failed: %w\n%s", err, out)
	}
	return nil
}

// unloadDaemon unloads the steward daemon when its plist exists; an unload
// failure (a daemon that is not loaded) is ignored.
func unloadDaemon(path string) {
	if _, err := os.Stat(path); err == nil {
		fmt.Println("Unloading daemon...")
		// #nosec G204 -- fixed launchctl verb; path is the fixed LaunchDaemon plist path.
		_ = exec.Command(launcherupdate.LaunchctlPath(), "unload", path).Run()
	}
}

// darwinLauncherChangePaths are the launcher change files of this install
// (features/steward/launcherupdate, rooted at darwinLauncherRoot).
func darwinLauncherChangePaths() launcherupdate.Paths {
	return launcherupdate.Paths{Root: darwinLauncherRoot, LauncherPath: darwinLauncherPath, LauncherName: darwinLauncherBinaryName}
}

// writeDaemonFiles writes the root-only registration token file and then the
// launchd plist (mode 0600) that references it. The token is written first so
// the plist never points at a missing file, and never appears in the plist.
func writeDaemonFiles(token, controllerURL, plistPath string) error {
	tokenPath := platformTokenFilePath()
	if err := writeTokenFile(tokenPath, token); err != nil {
		return fmt.Errorf("failed to write registration token file %s: %w", tokenPath, err)
	}
	plist := generateLaunchdPlist(tokenPath, controllerURL)
	if err := os.WriteFile(plistPath, []byte(plist), 0600); err != nil {
		return fmt.Errorf("failed to write plist %s: %w", plistPath, err)
	}
	// os.WriteFile keeps the mode of a pre-existing file, so enforce it.
	if err := os.Chmod(plistPath, 0600); err != nil {
		return fmt.Errorf("failed to restrict plist %s: %w", plistPath, err)
	}
	return nil
}

// Uninstall unloads and removes the launchd daemon. If purge is true the
// installed launcher binary and its versioned staging layout are also removed,
// along with the legacy bare-steward binary for pre-launcher installs.
func (m *darwinManager) Uninstall(purge bool) error {
	if !m.IsElevated() {
		return fmt.Errorf("uninstall requires root privileges: re-run with sudo")
	}

	// Uninstall may leave the daemon unloaded when the cancel fails.
	if err := uninstallLauncherChange(func() { unloadDaemon(darwinPlistPath) },
		darwinLauncherChangePaths(), launcherupdate.StopGuard); err != nil {
		return err
	}

	if err := unloadAndRemovePlist(darwinPlistPath); err != nil {
		return err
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

// unloadAndRemovePlist unloads the daemon and removes its plist at path, when
// the plist exists.
func unloadAndRemovePlist(path string) error {
	if _, err := os.Stat(path); err != nil {
		fmt.Println("Daemon plist not found — nothing to remove.")
		return nil
	}
	unloadDaemon(path)
	fmt.Printf("Removing %s...\n", path)
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("failed to remove plist: %w", err)
	}
	// After a loss of power the definition must not be back.
	syncDir(filepath.Dir(path))
	return nil
}

// purgeInstalledBinaries removes the launcher binary, its versioned staging
// layout and the legacy bare-steward binary. Uninstall calls it on purge.
func (m *darwinManager) purgeInstalledBinaries() error {
	return purgeLauncherInstall(darwinLauncherPath, darwinLauncherRoot, darwinInstallPath,
		removal.ControllerInstalled(removal.DefaultInput()))
}

// Stop unloads the launchd daemon so launchd does not restart it. The plist
// stays on disk, so the daemon loads again at the next boot.
func (m *darwinManager) Stop() error {
	if !m.IsElevated() {
		return fmt.Errorf("stop requires root privileges: re-run with sudo")
	}
	if _, err := os.Stat(darwinPlistPath); err != nil {
		return fmt.Errorf("service %s is not installed: %w", darwinServiceName, err)
	}
	// launchctl unload fails when the daemon is not loaded; that is already
	// the state Stop wants.
	if out, err := exec.Command(launcherupdate.LaunchctlPath(), "unload", darwinPlistPath).CombinedOutput(); err != nil {
		listOut, listErr := exec.Command(launcherupdate.LaunchctlPath(), "list", darwinServiceName).Output()
		if listErr == nil && !strings.Contains(string(listOut), "Could not find service") {
			return fmt.Errorf("launchctl unload %s failed: %w\n%s", darwinPlistPath, err, out)
		}
	}
	return nil
}

// Start loads the launchd daemon, which starts it (RunAtLoad).
func (m *darwinManager) Start() error {
	if !m.IsElevated() {
		return fmt.Errorf("start requires root privileges: re-run with sudo")
	}
	return loadDaemon()
}

// RegistrationTokenConfigured reports whether the registration token file exists and is non-empty.
func (m *darwinManager) RegistrationTokenConfigured() (bool, error) {
	return tokenFileConfigured(platformTokenFilePath())
}

// Status returns the current state of the launchd daemon. Without root only
// Installed is known: the plist is mode 0600, and launchctl list shows the jobs of
// the calling user, not the system daemons.
func (m *darwinManager) Status() (*ServiceStatus, error) {
	return darwinServiceStatus(darwinPlistPath, m.IsElevated()), nil
}

// darwinServiceStatus is Status for the plist at plistPath.
func darwinServiceStatus(plistPath string, elevated bool) *ServiceStatus {
	status := &ServiceStatus{
		ServiceName: darwinServiceName,
		InstallPath: darwinLauncherPath,
	}

	out, err := exec.Command(launcherupdate.LaunchctlPath(), "list", darwinServiceName).Output()
	if err == nil && !strings.Contains(string(out), "Could not find service") {
		status.Running = true
	} else if !elevated {
		status.RunningErr = fmt.Errorf("query the system daemon %s: %w", darwinServiceName, fs.ErrPermission)
	}
	status.readDefinitionFile(plistPath, plistChildArgsSpan)
	return status
}

// generateLaunchdPlist returns a macOS launchd plist for the steward daemon.
// When controllerURL is non-empty, --controller-url is appended to childArgs.
// The launcher supervises the steward and forwards --child-args to it.
// KeepAlive ensures the daemon restarts on exit; RunAtLoad starts it immediately.
//
// Security note: the plist never contains the registration token. It passes
// --regtoken-file with the path of a root-only (0600) token file instead, and
// the plist itself is written 0600. The token is a registration credential
// that stays valid until it expires or is revoked, so it must not be readable
// by other local users. After first registration the steward authenticates via
// mTLS certificates.
func generateLaunchdPlist(tokenFilePath, controllerURL string) string {
	// The launcher supervises the steward and forwards --child-args to it. Args
	// are space-separated (the launcher splits on whitespace); the token file
	// path is a fixed platform path without whitespace, so no per-arg quoting is
	// needed inside the child-args string.
	childArgs := fmt.Sprintf(`--regtoken-file %s`, tokenFilePath)
	if controllerURL != "" {
		childArgs += fmt.Sprintf(` --controller-url %s`, controllerURL)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>run</string>
    <string>--root</string>
    <string>%s</string>
    <string>--child-args</string>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>EnvironmentVariables</key>
  <dict>
    <key>CFGMS_LOG_DIR</key>
    <string>/usr/local/var/log/cfgms</string>
    <key>CFGMS_SECURITY_PROFILE</key>
    <string>public-beta</string>
  </dict>
  <key>StandardOutPath</key>
  <string>/var/log/cfgms-steward.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/cfgms-steward.log</string>
</dict>
</plist>
`, darwinServiceName, darwinLauncherPath, darwinLauncherRoot, childArgs)
}
