// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/version"
)

// Windows SCM, service, and registry handles are released throughout this file
// with an explicit `_ =` (or a deferred closure). Every such release runs after
// the operation's outcome is already decided, and the Windows API offers no
// remedy for a failed release beyond leaking the handle until process exit — so
// the error is deliberately dropped rather than handled or logged. This mirrors
// the `_ = exec.Command(...).Run()` cleanup convention in the Linux and darwin
// siblings of this package.

const (
	// windowsInstallDir is the install root. It equals the launcher's own
	// defaultRoot() on Windows (cmd/cfgms-steward-launcher/main.go), so the
	// launcher's versioned layout (versions/, state.json) nests under it.
	windowsInstallDir = `C:\Program Files\CFGMS`
	// windowsInstallPath is the legacy bare-steward binary path. The MSI
	// payload still places cfgms-steward.exe here (it hosts the install/
	// uninstall custom actions); the service itself execs the launcher.
	windowsInstallPath = `C:\Program Files\CFGMS\cfgms-steward.exe`
	// windowsLauncherPath is where the launcher binary is installed. The
	// steward's push-upgrade handler execs "cfgms-steward-launcher.exe swap"
	// at this exact compile-time path (features/steward/client
	// launcherPath()), so a launcher-managed install is what makes a Windows
	// steward upgradeable via the control plane. It must not change.
	windowsLauncherPath = `C:\Program Files\CFGMS\cfgms-steward-launcher.exe`
	// windowsLauncherBinaryName is the launcher binary as shipped in the
	// install bundle (MSI payload), expected alongside the cfgms-steward
	// binary being installed.
	windowsLauncherBinaryName = "cfgms-steward-launcher.exe"
	// stewardBinaryName is the steward's file name in
	// <root>\versions\<version>\ (cmd/cfgms-steward-launcher,
	// defaultStewardBinaryName).
	stewardBinaryName  = "cfgms-steward.exe"
	windowsServiceName = "CFGMSSteward"
	windowsDisplayName = "CFGMS Steward"
	windowsDescription = "CFGMS endpoint configuration management agent"
)

// platformCACertPath returns the path where the CA cert is written, respecting
// CFGMS_INSTALL_PREFIX for test isolation.
func platformCACertPath() string {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	dest := filepath.Join(programData, "cfgms", "controller-ca.crt")
	if prefix := os.Getenv("CFGMS_INSTALL_PREFIX"); prefix != "" {
		// Strip the volume name (e.g. "C:") so the path nests under the prefix.
		vol := filepath.VolumeName(dest)
		return filepath.Join(prefix, dest[len(vol):])
	}
	return dest
}

// prepareDataDir ensures the steward data directory (the parent of the pinned
// CA cert, %ProgramData%\cfgms, respecting CFGMS_INSTALL_PREFIX) exists and is
// restricted to SYSTEM and Administrators. Entries owned by a member of
// Administrators, such as the installing administrator's own account, are
// handed to Administrators (security.AdoptStewardDataDir), the same takeover
// and check the SYSTEM steward performs at start, including its user-readable
// script staging subtree. It refuses a directory owned by any other principal,
// so the CA cert is never written into a tree a local user controls.
func prepareDataDir() error {
	dir := filepath.Dir(platformCACertPath())
	if _, err := security.AdoptStewardDataDir(dir); err != nil {
		return fmt.Errorf("cannot secure steward data directory %s: %w", dir, err)
	}
	return nil
}

// platformLogDir returns the platform-conventional steward log directory
// (docs/architecture/steward-operating-model.md), mirroring
// platformCACertPath's ProgramData-with-fallback resolution including the
// CFGMS_INSTALL_PREFIX test isolation.
func platformLogDir() string {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	dest := filepath.Join(programData, "CFGMS", "logs")
	if prefix := os.Getenv("CFGMS_INSTALL_PREFIX"); prefix != "" {
		vol := filepath.VolumeName(dest)
		return filepath.Join(prefix, dest[len(vol):])
	}
	return dest
}

// setServiceEnvironment writes the log directory and fail-closed connected
// security profile to the service's REG_MULTI_SZ Environment value — the native
// SCM mechanism for per-service environment variables (Windows has no
// systemd-style inline Environment= line; the SCM reads this value at service
// start). In-process registry access, never a reg.exe/sc.exe shell-out. root and
// keyPath are parameters so the round-trip unit test can target a scratch HKCU
// key (writing the real HKLM service key requires Administrator, which unit
// tests do not have). The access mask must include SET_VALUE — the read-only
// QUERY_VALUE mask used by read paths yields access-denied on SetStringsValue.
func setServiceEnvironment(root registry.Key, keyPath, logDir string) error {
	key, err := registry.OpenKey(root, keyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open service key %s: %w", keyPath, err)
	}
	defer func() { _ = key.Close() }()
	if err := key.SetStringsValue("Environment", []string{
		"CFGMS_LOG_DIR=" + logDir,
		"CFGMS_SECURITY_PROFILE=public-beta",
	}); err != nil {
		return fmt.Errorf("set Environment value on %s: %w", keyPath, err)
	}
	return nil
}

func newManager(binaryPath string) Manager {
	return &windowsManager{binaryPath: binaryPath}
}

type windowsManager struct {
	binaryPath string
}

// IsElevated returns true if the current process has Administrator privileges.
// It checks by attempting to open the service control manager, which requires
// Administrator — the canonical check without additional packages.
func (m *windowsManager) IsElevated() bool {
	scm, err := mgr.Connect()
	if err != nil {
		return false
	}
	_ = scm.Disconnect()
	return true
}

// Install installs the launcher to C:\Program Files\CFGMS\, stages the
// steward binary under the launcher's versioned layout, and creates a Windows
// service that runs the launcher (which supervises the steward) — mirroring
// the Linux launcher-managed model. This is what makes a Windows steward
// upgradeable via the control plane: the push-upgrade handler execs
// "cfgms-steward-launcher.exe swap" at windowsLauncherPath. If the service
// already exists it is stopped and re-registered; its definition is deleted
// only after staging succeeds, and a failed stage restarts it.
//
// Uses the native Windows Service API via golang.org/x/sys/windows/svc/mgr.
// Does NOT shell out to sc.exe.
//
// When controllerURL is non-empty, --controller-url is forwarded to the
// supervised steward via the launcher's --child-args.
// If caCertPEM is non-empty, the CA cert is written to the platform-standard
// path before the service is started. When expectedFingerprint is also non-empty,
// fingerprint verification runs first — a mismatch returns an error without any
// disk writes or service changes.
func (m *windowsManager) Install(token, controllerURL, caCertPEM, expectedFingerprint string) error {
	if err := validateToken(token); err != nil {
		return err
	}
	if tokenPath := platformTokenFilePath(); strings.ContainsAny(tokenPath, " \t\n\r\"") {
		return fmt.Errorf("registration token file path %q must not contain whitespace or quotes", tokenPath)
	}
	// Verify fingerprint before any privileged operations so the caller gets a
	// clear error without needing to undo partial changes.
	if caCertPEM != "" && expectedFingerprint != "" {
		if err := verifyCACertFingerprint(caCertPEM, expectedFingerprint); err != nil {
			return err
		}
	}

	// A launcher-managed install (steward supervised by
	// cfgms-steward-launcher.exe, staged under versions\) is what makes the
	// steward upgradeable via the control plane: the push-upgrade handler
	// execs "cfgms-steward-launcher.exe swap" and requires the launcher at
	// windowsLauncherPath. A bare direct-service steward cannot be
	// push-upgraded. The launcher binary ships alongside the steward binary
	// in the install bundle (MSI payload). Checked before the elevation gate
	// (read-only stat) so the caller gets the actionable bundle error even
	// without Administrator rights.
	launcherSrc := filepath.Join(filepath.Dir(m.binaryPath), windowsLauncherBinaryName)
	if _, err := os.Stat(launcherSrc); err != nil {
		return fmt.Errorf("launcher binary %q not found next to the steward binary: %w\n"+
			"  a launcher-managed install requires %s in the install bundle",
			launcherSrc, err, windowsLauncherBinaryName)
	}

	if !m.IsElevated() {
		return fmt.Errorf("install requires Administrator privileges: right-click the binary and select 'Run as administrator'")
	}

	scm, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("failed to connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = scm.Disconnect() }()

	// The existing service (if any) is held open across staging: it must be
	// stopped before the launcher executable is replaced (a running executable
	// cannot be overwritten on Windows), but its definition is only deleted
	// once staging succeeds, so a failed stage can restart it (#4538).
	var existing *mgr.Service
	defer func() {
		if existing != nil {
			_ = existing.Close()
		}
	}()
	// A failed install starts the existing service again once: the launcher
	// change side starts it when its own step fails (before it re-arms a
	// guard, launcherInstall.abort), and runInstallSequence's restart is then
	// a no-op (startOnce).
	startAgain := startOnce(func() error { return restartExistingService(existing) })
	change := windowsLauncherInstall(startAgain)

	return runInstallSequence(installSteps{
		stopExisting: func() bool {
			var ran bool
			existing, ran = stopExistingService(scm)
			change.WasRunning = ran
			return ran
		},
		restartExisting: startAgain,
		stage: func() error {
			return m.stageInstall(change, launcherSrc, caCertPEM, token)
		},
		changeCancelled: func() bool { return change.hadChange },
		replaceDefinition: func() error {
			return replaceServiceDefinition(newReplaceDefinitionSteps(scm, &existing, controllerURL))
		},
	})
}

// startOnce returns start wrapped so that only its first call runs it; every
// later call returns nil. The Windows install starts the existing service
// again from two places, the launcher change side (launcherInstall, which
// must start it before it re-arms a guard) and runInstallSequence (for the
// steps after it), and a second start would fail on a running service or
// race the re-armed guard's restart.
func startOnce(start func() error) func() error {
	started := false
	return func() error {
		if started {
			return nil
		}
		started = true
		return start()
	}
}

// restartExistingService starts the service a failed install stopped; no
// registered service is nothing to start.
func restartExistingService(existing *mgr.Service) error {
	if existing == nil {
		return nil
	}
	fmt.Println("Install failed — restarting existing service...")
	return existing.Start()
}

// stopExistingService opens the steward service, when it is registered, and
// stops it (waiting up to 30 seconds; a stop that does not finish in time is
// printed and install goes on). It returns the open handle, nil when the
// service is not registered, and whether the service was running before.
func stopExistingService(scm *mgr.Mgr) (*mgr.Service, bool) {
	s, err := scm.OpenService(windowsServiceName)
	if err != nil {
		return nil, false
	}
	ran := serviceRunning(s)
	fmt.Println("Stopping existing service...")
	stopAndWait(s)
	return s, ran
}

// stopAndWait sends Stop and waits up to 30 seconds for the service to stop;
// a stop that does not finish in time is printed and the caller goes on.
func stopAndWait(s *mgr.Service) {
	_, _ = s.Control(svc.Stop)
	if err := waitForStop(s, 30*time.Second); err != nil {
		fmt.Printf("Warning: %v — proceeding anyway\n", err)
	}
}

// newReplaceDefinitionSteps wires replaceServiceDefinition to the live SCM.
// existing points at the handle Install holds across staging; it is cleared
// once the definition is deleted so Install's deferred Close does not
// double-close it.
func newReplaceDefinitionSteps(scm *mgr.Mgr, existing **mgr.Service, controllerURL string) replaceDefinitionSteps {
	steps := replaceDefinitionSteps{
		serviceGone: func() bool {
			s, err := scm.OpenService(windowsServiceName)
			if err != nil {
				// ERROR_SERVICE_DOES_NOT_EXIST means gone; any other
				// open error ends the wait and CreateService decides.
				return true
			}
			_ = s.Close()
			return false
		},
		create: func() error {
			return registerAndStartService(scm, platformTokenFilePath(), controllerURL)
		},
		now:      time.Now,
		sleep:    time.Sleep,
		bound:    30 * time.Second,
		interval: 250 * time.Millisecond,
	}
	if *existing != nil {
		steps.deleteExisting = func() error {
			fmt.Println("Removing existing service definition...")
			err := deleteService(*existing)
			// Close before CreateService: an open handle keeps a
			// deleted service in the marked-for-delete state.
			_ = (*existing).Close()
			*existing = nil
			if err != nil {
				return fmt.Errorf("failed to delete existing service: %w", err)
			}
			return nil
		}
	}
	return steps
}

// replaceDefinitionSteps are the parameters of replaceServiceDefinition, so
// the delete / wait / create retry loop is testable without the SCM.
type replaceDefinitionSteps struct {
	// deleteExisting deletes and closes the existing service definition; nil
	// when there is no existing service.
	deleteExisting func() error
	// serviceGone reports whether the old service has left the SCM database.
	serviceGone func() bool
	// create registers and starts the new service.
	create func() error
	// now and sleep are the clock seam.
	now   func() time.Time
	sleep func(time.Duration)
	// bound caps the wait for the old service plus all create retries;
	// interval is the poll and retry spacing.
	bound, interval time.Duration
}

// replaceServiceDefinition deletes the existing service definition (if any),
// waits up to the bound for the SCM to remove it, then creates the new one.
// Delete only marks a service for deletion; it is removed once every handle
// to it is closed, and another process (the SCM after a stop, an admin tool,
// a monitoring agent) may still hold one. CreateService fails with
// ERROR_SERVICE_MARKED_FOR_DELETE meanwhile, so that error is retried within
// the same bound. Any other create error is returned at once. On exhaustion
// the staged files and token are left in place so re-running the install
// succeeds (#6248).
func replaceServiceDefinition(s replaceDefinitionSteps) error {
	deadline := s.now().Add(s.bound)
	if s.deleteExisting != nil {
		if err := s.deleteExisting(); err != nil {
			return err
		}
		for !s.serviceGone() && s.now().Before(deadline) {
			s.sleep(s.interval)
		}
	}
	for {
		err := s.create()
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return err
		}
		if !s.now().Before(deadline) {
			return fmt.Errorf("the previous steward service is still marked for deletion by Windows "+
				"(another process holds a handle to it); re-run the same install command once it has cleared: %w", err)
		}
		s.sleep(s.interval)
	}
}

// installSteps are the phases of an install that touch an existing service.
// They are parameters so the failure-path ordering in runInstallSequence is
// testable without the SCM or elevation.
type installSteps struct {
	// stopExisting stops the existing service and reports whether it was
	// running (in any state but Stopped) before.
	stopExisting func() bool
	// restartExisting starts the service stopped by stopExisting again; it
	// starts nothing when stage already started it (startOnce).
	restartExisting func() error
	// stage installs the launcher, stages the steward binary, and writes the
	// CA cert (if any) and the registration token into the locked-down data
	// directory. It first cancels a pending launcher change.
	stage func() error
	// changeCancelled reports, after stage, whether stage found a launcher
	// change pending and cancelled it (or tried to).
	changeCancelled func() bool
	// replaceDefinition deletes the existing service definition (if any) and
	// registers and starts the new one.
	replaceDefinition func() error
}

// runInstallSequence runs stop, stage, replace-definition in that order. If
// stage fails after a running existing service was stopped, the existing
// service is restarted so a failed install does not leave the host unmanaged,
// and the stage error is returned (joined with the restart error if that fails
// too). It is restarted too when stage cancelled a launcher change: a service
// seen stopped may have been stopped by that change's guard in the middle of
// its restart, and the cancel ended the guard that would have started it. A
// change stage left pending and handed to its guard again is no exception:
// the guard cannot be relied on to start the service (launcherInstall.abort,
// which started it already, before the guard). Any other service that was
// not running is left stopped.
func runInstallSequence(s installSteps) error {
	stopped := s.stopExisting()
	if err := s.stage(); err != nil {
		if stopped || s.changeCancelled() {
			if rerr := s.restartExisting(); rerr != nil {
				return errors.Join(err, fmt.Errorf("failed to restart existing service: %w", rerr))
			}
		}
		return err
	}
	return s.replaceDefinition()
}

// stageInstall installs the launcher, stages the steward binary under the
// launcher's versioned layout, then writes the CA cert and registration token
// via stageDataFiles. It runs while the existing service is stopped but still
// defined. change records whether a launcher change was pending when it
// cancelled it (prepareInstallDir), also when it then fails, and starts the
// service again itself when one of its own steps fails (launcherInstall).
//
// The MSI payload already places the launcher at windowsLauncherPath;
// copyBinary (installLauncherBinary) is a same-path-safe atomic copy (temp
// file + rename), so this also covers manual installs from an extracted
// bundle elsewhere on disk. windowsInstallDir, where the launcher's "swap"
// stages the steward, equals the launcher's defaultRoot() on Windows.
func (m *windowsManager) stageInstall(change *launcherInstall, launcherSrc, caCertPEM, token string) error {
	if err := prepareInstallDir(change); err != nil {
		return err
	}
	if err := installLauncherAndStage(change, launcherSrc, version.Short(), m.binaryPath); err != nil {
		return err
	}
	if err := secureStagedSteward(windowsInstallDir); err != nil {
		return err
	}
	return stageDataFiles(caCertPEM, token)
}

// secureStagedSteward hands what the install created under root as the
// installing account to BUILTIN\Administrators: root\versions\ with the
// version directory and steward binary the launcher's swap just staged
// (security.AdoptProgramDir), then root itself (security.AdoptProgramDirEntry).
// An account whose token makes itself the owner of what it creates (the
// built-in Administrator, an administrator with UAC off, a CI runner) leaves
// them owned by itself and, through the inherited Program Files CREATOR OWNER
// entry, writable by itself; the launcher guard, which runs the staged steward
// as SYSTEM, refuses every later launcher change on such a root
// (launcherupdate ErrUntrustedDir). The taken-over entries get a protected
// DACL with full control for SYSTEM and Administrators and read and execute
// for Users. Entries SYSTEM or Administrators own already (an MSI install,
// which runs as SYSTEM) keep their owner; one owned by any other principal
// fails the install.
func secureStagedSteward(root string) error {
	versions := filepath.Join(root, "versions")
	if _, err := security.AdoptProgramDir(versions); err != nil {
		return fmt.Errorf("cannot secure staged steward directory %s: %w", versions, err)
	}
	if _, err := security.AdoptProgramDirEntry(root); err != nil {
		return fmt.Errorf("cannot secure install directory %s: %w", root, err)
	}
	return nil
}

// prepareInstallDir creates the install directory and cancels an in-flight
// launcher change before the installer writes the launcher
// (launcherInstall.prepare, in the order of
// stopServiceThenCancelLauncherChange): the steward service (already stopped
// by Install's stopExisting) is stopped, StopGuard ends the guard task and
// removes its registration, the service is stopped again, as a guard may have
// restarted it in between, and the previous launcher is put back and
// pending.json removed. A failed cancel fails the stage and starts the
// service again if it ran before or a change was pending (launcherInstall,
// whose start runInstallSequence then does not repeat). A previous launcher that cannot be put back (missing, or not
// the recorded SHA-256) does not fail it: the install writes its own launcher
// and ends the change only then (launcherInstall).
func prepareInstallDir(change *launcherInstall) error {
	// #nosec G301 -- the mode is ignored on Windows; the install root takes the
	// Program Files ACL, which the launcher trust check requires.
	if err := os.MkdirAll(windowsInstallDir, 0755); err != nil {
		return fmt.Errorf("failed to create install directory %s: %w", windowsInstallDir, err)
	}
	return change.prepare()
}

// windowsLauncherInstall is the launcher change side of a Windows install
// (launcherInstall). startService starts the existing service again after a
// failed step, as on Linux and macOS: an aborted install starts it before it
// hands a still-pending change to its guard again (EnsureGuard, run from the
// installed steward under windowsInstallDir\versions\). Install passes the
// start it shares with runInstallSequence (startOnce); WasRunning is set once
// Install has stopped the service.
func windowsLauncherInstall(startService func() error) *launcherInstall {
	p := windowsLauncherChangePaths()
	return &launcherInstall{
		Paths:        p,
		StopService:  stopWindowsService,
		StartService: startService,
		StopGuard:    launcherupdate.StopGuard,
		EnsureGuard:  func() error { return ensureLauncherGuard(p) },
	}
}

// stopWindowsService stops the steward service and waits (bounded) until it
// is stopped (stopAndWait). A service that is not registered or not running
// is left alone.
func stopWindowsService() {
	scm, err := mgr.Connect()
	if err != nil {
		return
	}
	defer func() { _ = scm.Disconnect() }()
	s, err := scm.OpenService(windowsServiceName)
	if err != nil {
		return
	}
	defer func() { _ = s.Close() }()
	if serviceRunning(s) {
		stopAndWait(s)
	}
}

// serviceRunning reports whether the service is in any state but Stopped; a
// state that cannot be read counts as running, so it is stopped (and started
// again) rather than left alone.
func serviceRunning(s *mgr.Service) bool {
	q, err := s.Query()
	return err != nil || q.State != svc.Stopped
}

// windowsLauncherChangePaths are the launcher change files of this install
// (features/steward/launcherupdate, rooted at windowsInstallDir).
func windowsLauncherChangePaths() launcherupdate.Paths {
	return launcherupdate.Paths{Root: windowsInstallDir, LauncherPath: windowsLauncherPath, LauncherName: windowsLauncherBinaryName}
}

// stageDataFiles writes the pinned CA cert (when caCertPEM is non-empty) and
// the registration token into the steward data directory, locking the
// directory down to SYSTEM and Administrators around each write. The token is
// always staged through stageRegistrationToken, so the lockdown happens with
// or without a CA cert. Both are written before the service is registered so
// the service finds them on first start.
func stageDataFiles(caCertPEM, token string) error {
	if caCertPEM != "" {
		if err := stageDataDir(caCertPEM); err != nil {
			return err
		}
	}
	return stageRegistrationToken(token)
}

// stageDataDir secures the steward data directory, writes the pinned CA cert
// into it, then secures it again: the cert file is created owned by the
// installing administrator's own account, which the SYSTEM steward's start-up
// check would refuse.
func stageDataDir(caCertPEM string) error {
	if err := prepareDataDir(); err != nil {
		return err
	}
	fmt.Printf("Writing CA cert to %s...\n", platformCACertPath())
	if err := writeCACert(caCertPEM, platformCACertPath()); err != nil {
		return fmt.Errorf("failed to write CA cert: %w", err)
	}
	return prepareDataDir()
}

// stageRegistrationToken locks down the steward data directory, writes the
// token file into it, then locks the directory down again so the new file,
// created by the installing administrator's own account, is handed to
// Administrators (ReadTokenFile refuses any other owner). The lockdown runs
// whether or not a CA cert is staged. A token file planted by another principal
// makes the first lockdown fail, so the install aborts before the write. If the
// second lockdown fails the token file is removed rather than left unlocked.
func stageRegistrationToken(token string) error {
	if err := prepareDataDir(); err != nil {
		return err
	}
	path, err := installRegistrationToken(token)
	if err != nil {
		return err
	}
	if err := prepareDataDir(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// configureServiceRecovery sets automatic restart on failure (3 escalating
// delays, 1-day reset) and applies it to non-crash failures too. The launcher
// reports a non-zero service-specific exit code when it gives up, which the
// service manager only treats as a failure when the non-crash flag is set.
func configureServiceRecovery(svc *mgr.Service) error {
	recoveryActions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}
	if err := svc.SetRecoveryActions(recoveryActions, 86400); err != nil {
		return err
	}
	return svc.SetRecoveryActionsOnNonCrashFailures(true)
}

// registerAndStartService creates the launcher-backed service, sets its
// environment and recovery actions, and starts it.
func registerAndStartService(scm *mgr.Mgr, tokenPath, controllerURL string) error {
	fmt.Println("Registering Windows service...")
	newSvc, err := scm.CreateService(
		windowsServiceName,
		windowsLauncherPath,
		mgr.Config{
			StartType:   mgr.StartAutomatic,
			DisplayName: windowsDisplayName,
			Description: windowsDescription,
		},
		// Arguments appended to the binary path; received as os.Args on
		// service start. The launcher supervises the steward and forwards
		// --child-args to it.
		buildLauncherServiceArgs(windowsInstallDir, tokenPath, controllerURL)...,
	)
	if err != nil {
		return fmt.Errorf("failed to create Windows service: %w", err)
	}
	defer func() { _ = newSvc.Close() }()

	// Point CFGMS_LOG_DIR at the platform-conventional log directory so an
	// installed steward never falls back to the undiscoverable /tmp/cfgms
	// (#2378). Written after CreateService (the service key must exist) and
	// before Start so the very first start picks it up.
	if err := setServiceEnvironment(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\`+windowsServiceName, platformLogDir()); err != nil {
		return fmt.Errorf("failed to set service environment: %w", err)
	}

	if err := configureServiceRecovery(newSvc); err != nil {
		// Non-fatal: service still works without recovery options.
		fmt.Printf("Warning: could not set service recovery options: %v\n", err)
	}

	fmt.Println("Starting service...")
	if err := newSvc.Start(); err != nil {
		return fmt.Errorf("failed to start Windows service: %w", err)
	}

	fmt.Printf("\nDone. CFGMS Steward installed and running.\n")
	fmt.Printf("  Service name: %s\n", windowsServiceName)
	fmt.Printf("  Status:  cfgms-steward status\n")
	fmt.Printf("  Remove:  cfgms-steward uninstall\n")
	return nil
}

// buildLauncherServiceArgs returns the service start arguments that make the
// SCM run the launcher's supervision loop: `run --root <root> --child-args
// "<steward args>"`. Args inside child-args are space-separated (the launcher
// splits on whitespace via strings.Fields), so the token file path must not
// contain whitespace or quotes. The registration token itself never appears:
// only the path of the SYSTEM and Administrators only token file is passed.
// Mirrors generateSystemdUnit's childArgs on Linux.
func buildLauncherServiceArgs(root, tokenPath, controllerURL string) []string {
	childArgs := fmt.Sprintf(`--regtoken-file %s`, tokenPath)
	if controllerURL != "" {
		childArgs += fmt.Sprintf(` --controller-url %s`, controllerURL)
	}
	return []string{"run", "--root", root, "--child-args", childArgs}
}

// Uninstall stops and removes the Windows service. If purge is true the
// installed launcher binary, its versioned staging layout, and the legacy
// bare-steward binary at windowsInstallPath are also deleted.
func (m *windowsManager) Uninstall(purge bool) error {
	if !m.IsElevated() {
		return fmt.Errorf("uninstall requires Administrator privileges: right-click the binary and select 'Run as administrator'")
	}

	scm, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("failed to connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = scm.Disconnect() }()

	// The steward goes first, so it cannot start a new guard; then the guard
	// is stopped and the change cancelled (uninstallLauncherChange: a previous
	// launcher that cannot be put back drops the change, an untrusted
	// launcher root fails the uninstall).
	if err := stopAndDeleteService(scm, windowsServiceName); err != nil {
		return err
	}
	if err := uninstallLauncherChange(stopWindowsService, windowsLauncherChangePaths(), launcherupdate.StopGuard); err != nil {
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

// deleteService deletes the definition of s. One that is marked for deletion
// already, as after an MSI removal while another process holds a handle of it, goes
// with the last handle; it is an error only when the service is not stopped.
func deleteService(s *mgr.Service) error {
	return deleteOutcome(s.Delete(), s.Query)
}

// deleteOutcome is the result of deleteService for the error of the delete; query
// reads the state of the service.
func deleteOutcome(err error, query func() (svc.Status, error)) error {
	if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return err
	}
	status, queryErr := query()
	if queryErr != nil {
		return errors.Join(err, queryErr)
	}
	if status.State != svc.Stopped {
		return fmt.Errorf("the service did not stop: %w", err)
	}
	return nil
}

// stopAndDeleteService stops the named service and deletes its definition, when
// it is registered.
func stopAndDeleteService(scm *mgr.Mgr, name string) error {
	existing, err := scm.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		fmt.Println("Service not registered — nothing to remove.")
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to open service %s: %w", name, err)
	}
	defer func() { _ = existing.Close() }()
	fmt.Println("Stopping service...")
	stopAndWait(existing)

	fmt.Println("Removing service definition...")
	if err := deleteService(existing); err != nil {
		return fmt.Errorf("failed to delete service: %w", err)
	}
	return nil
}

// purgeInstalledBinaries removes the launcher binary, its versioned staging
// layout and the legacy bare-steward binary. Uninstall calls it on purge.
func (m *windowsManager) purgeInstalledBinaries() error {
	// Launcher binary + versioned layout for launcher-managed installs. Remove
	// the specific known paths only — windowsInstallDir also holds MSI-owned
	// files (cfgms-steward.exe, modules\), so never RemoveAll the root.
	if err := removeIfPresent(windowsLauncherPath, "launcher"); err != nil {
		return err
	}
	if err := removeLauncherStateFiles(windowsInstallDir); err != nil {
		return err
	}
	// Legacy bare-steward binary (pre-launcher direct-service installs).
	return removeIfPresent(windowsInstallPath, "binary")
}

// removeLauncherStateFiles removes the launcher's files under root
// (removeLauncherRootFiles; the launcher's fixed path is
// root\cfgms-steward-launcher.exe) and leaves every other file there.
func removeLauncherStateFiles(root string) error {
	return removeLauncherRootFiles(launcherupdate.Paths{
		Root:         root,
		LauncherPath: filepath.Join(root, filepath.Base(windowsLauncherPath)),
	})
}

// Stop stops the Windows service and waits for it to reach the Stopped state.
// The service definition and its automatic start type are left untouched.
func (m *windowsManager) Stop() error {
	if !m.IsElevated() {
		return fmt.Errorf("stop requires Administrator privileges: right-click the binary and select 'Run as administrator'")
	}
	scm, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("failed to connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = scm.Disconnect() }()

	existing, err := scm.OpenService(windowsServiceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed: %w", windowsServiceName, err)
	}
	defer func() { _ = existing.Close() }()

	q, err := existing.Query()
	if err != nil {
		return fmt.Errorf("failed to query service state: %w", err)
	}
	if q.State == svc.Stopped {
		return nil
	}
	if _, err := existing.Control(svc.Stop); err != nil {
		return fmt.Errorf("failed to stop service %s: %w", windowsServiceName, err)
	}
	return waitForStop(existing, 30*time.Second)
}

// Start starts the Windows service; a service that already runs is left as it is.
func (m *windowsManager) Start() error {
	if !m.IsElevated() {
		return fmt.Errorf("start requires Administrator privileges: right-click the binary and select 'Run as administrator'")
	}
	return startWindowsService(windowsServiceName)
}

// startWindowsService is Start for the service name.
func startWindowsService(name string) error {
	scm, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("failed to connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = scm.Disconnect() }()

	existing, err := scm.OpenService(name)
	if err != nil {
		return fmt.Errorf("service %s is not installed: %w", name, err)
	}
	defer func() { _ = existing.Close() }()

	if err := existing.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("failed to start service %s: %w", name, err)
	}
	return nil
}

// RegistrationTokenConfigured reports whether the registration token file exists
// and is non-empty. The file content is never returned. The service command
// line is not consulted: it carries only the token file path.
func (m *windowsManager) RegistrationTokenConfigured() (bool, error) {
	return tokenFileConfigured(platformTokenFilePath())
}

// Status returns the current service state without requiring elevated privileges.
func (m *windowsManager) Status() (*ServiceStatus, error) {
	return windowsServiceStatus(windowsServiceName), nil
}

// windowsServiceStatus is Status for the named service, so tests can run it
// against a throwaway service.
func windowsServiceStatus(name string) *ServiceStatus {
	status := &ServiceStatus{
		ServiceName: name,
		// Launcher-managed: the service's exec target is the launcher
		// (mirrors linuxServiceStatus reporting linuxLauncherPath).
		InstallPath: windowsLauncherPath,
	}

	s, err := openServiceForQuery(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return status
	}
	if err != nil {
		status.InstalledErr, status.RunningErr, status.ControllerURLErr = err, err, err
		return status
	}
	defer func() { _ = s.Close() }()

	q, err := s.Query()
	// A deleted service stays listed while a process holds a handle of it.
	// One that still runs counts as installed, so that it is stopped.
	if err == nil && q.State == svc.Stopped && markedForDeletion(name) {
		return status
	}
	status.Installed = true
	if err != nil {
		status.RunningErr = fmt.Errorf("query service %s: %w", name, err)
	} else {
		status.Running = q.State == svc.Running
	}

	if cfg, err := s.Config(); err != nil {
		status.ControllerURLErr = fmt.Errorf("read service %s configuration: %w", name, err)
	} else {
		status.ControllerURL, status.ControllerURLErr = controllerURLFromCommandLine(cfg.BinaryPathName)
	}
	return status
}

// markedForDeletion reports whether the service control manager has the named
// service down for deletion: DeleteService sets DeleteFlag in the service's key,
// which every user can read. A key that cannot be read does not show it.
func markedForDeletion(name string) bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\`+name, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer func() { _ = key.Close() }()
	flag, _, err := key.GetIntegerValue("DeleteFlag")
	return err == nil && flag == 1
}

// openServiceForQuery opens the named service with the rights to connect to the
// service control manager and to query the state and configuration of the service,
// and no others: mgr.Connect and Mgr.OpenService ask for all access, which only an
// elevated process gets.
func openServiceForQuery(name string) (*mgr.Service, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("service name %q: %w", name, err)
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, fmt.Errorf("connect to the service control manager: %w", err)
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()

	handle, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return nil, fmt.Errorf("open service %s: %w", name, err)
	}
	return &mgr.Service{Name: name, Handle: handle}, nil
}

// controllerURLFromCommandLine returns the --controller-url in an SCM binary path:
// the launcher executable followed by the arguments buildLauncherServiceArgs builds.
func controllerURLFromCommandLine(binaryPath string) (string, error) {
	argv, err := windows.DecomposeCommandLine(binaryPath)
	if err != nil {
		return "", errDefinitionForm
	}
	i := slices.Index(argv, childArgsFlag)
	if i < 0 || i+1 >= len(argv) {
		return "", errDefinitionForm
	}
	return controllerURLFromChildArgs(argv[i+1]), nil
}

// waitForStop polls the service state until it reaches Stopped or the timeout
// expires. This replaces an arbitrary time.Sleep so we proceed as soon as the
// service actually stops rather than guessing how long it takes.
func waitForStop(s *mgr.Service, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := s.Query()
		if err != nil {
			return fmt.Errorf("failed to query service state: %w", err)
		}
		if status.State == svc.Stopped {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("service did not stop within %s", timeout)
}
