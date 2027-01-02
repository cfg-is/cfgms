// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/testutil/winacct"
)

func TestWindowsManagerInstallPath(t *testing.T) {
	m := New("cfgms-steward.exe")
	status, err := m.Status()
	require.NoError(t, err)
	// Launcher-managed install: the service's exec target is the launcher,
	// so that is the install path Status reports (mirrors linuxLauncherPath).
	assert.Equal(t, windowsLauncherPath, status.InstallPath)
}

func TestWindowsManagerStatusNotInstalled(t *testing.T) {
	// Status must work without Administrator privileges.
	// When the service is not registered it must be reported as not installed.
	m := New("cfgms-steward.exe")
	status, err := m.Status()
	require.NoError(t, err)
	assert.Equal(t, windowsServiceName, status.ServiceName)
	assert.Equal(t, windowsLauncherPath, status.InstallPath)
}

func TestWindowsManagerInstallRequiresElevation(t *testing.T) {
	// Stage a launcher stub next to the steward path so the pre-elevation
	// bundle check passes and Install reaches the elevation gate.
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, windowsLauncherBinaryName), []byte("stub"), 0o600))
	m := New(filepath.Join(dir, "cfgms-steward.exe"))
	if m.IsElevated() {
		t.Skip("skipping elevation check — running as Administrator")
	}
	err := m.Install("tok_test123", "", "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Administrator")
}

// TestWindowsInstallFingerprintMismatch verifies that a mismatched CA fingerprint causes
// Install to return an error before writing the cert or registering the service.
// Runs without Administrator because fingerprint verification is checked before the elevation gate.
func TestWindowsInstallFingerprintMismatch(t *testing.T) {
	m := New("cfgms-steward.exe")
	if m.IsElevated() {
		t.Skip("skipping — running as Administrator would proceed past fingerprint check to service ops")
	}
	dir := t.TempDir()
	t.Setenv("CFGMS_INSTALL_PREFIX", dir)

	certPEM, _ := generateTestCACert(t)
	err := m.Install("tok_test123", "", certPEM, "deadbeefdeadbeefdeadbeef")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fingerprint mismatch")

	// Cert must NOT be written on fingerprint mismatch.
	certPath := platformCACertPath()
	_, statErr := os.Stat(certPath)
	assert.True(t, os.IsNotExist(statErr), "cert file must not exist after fingerprint mismatch")
}

// TestWindowsInstallCACertWritten verifies that the CA cert is written to the prefixed
// platform path with mode 0444 when a correct fingerprint is provided (ADR-013 §3).
func TestWindowsInstallCACertWritten(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CFGMS_INSTALL_PREFIX", dir)

	certPEM, fingerprint := generateTestCACert(t)

	require.NoError(t, verifyCACertFingerprint(certPEM, fingerprint))

	destPath := platformCACertPath()
	require.NoError(t, writeCACert(certPEM, destPath))

	info, err := os.Stat(destPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0444), info.Mode().Perm(), "CA cert must be written with mode 0444 per ADR-013 §3")
}

func TestWindowsManagerUninstallRequiresElevation(t *testing.T) {
	m := New("cfgms-steward.exe")
	if m.IsElevated() {
		t.Skip("skipping elevation check — running as Administrator")
	}
	err := m.Uninstall(false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Administrator")
}

func TestWindowsManagerNew(t *testing.T) {
	m := New("cfgms-steward.exe")
	require.NotNil(t, m)
	_, ok := m.(*windowsManager)
	assert.True(t, ok, "New() should return a *windowsManager on Windows")
}

// TestSetServiceEnvironmentRoundTrip is the REQUIRED TEST for #2378: the
// registry-write helper round-trips the CFGMS_LOG_DIR Environment value. It
// targets a scratch HKCU key — writing the real HKLM service key requires
// Administrator, which unit tests do not have (the helper's root/keyPath
// parameters exist exactly for this).
func TestSetServiceEnvironmentRoundTrip(t *testing.T) {
	const scratch = `Software\CFGMS-test-svcenv`
	key, _, err := registry.CreateKey(registry.CURRENT_USER, scratch, registry.ALL_ACCESS)
	require.NoError(t, err)
	require.NoError(t, key.Close())
	t.Cleanup(func() { _ = registry.DeleteKey(registry.CURRENT_USER, scratch) })

	logDir := `C:\ProgramData\CFGMS\logs`
	require.NoError(t, setServiceEnvironment(registry.CURRENT_USER, scratch, logDir))

	rk, err := registry.OpenKey(registry.CURRENT_USER, scratch, registry.QUERY_VALUE)
	require.NoError(t, err)
	defer func() { _ = rk.Close() }()
	vals, valType, err := rk.GetStringsValue("Environment")
	require.NoError(t, err)
	assert.Equal(t, uint32(registry.MULTI_SZ), valType, "Environment must be REG_MULTI_SZ — the only type the SCM accepts")
	assert.Equal(t, []string{
		"CFGMS_LOG_DIR=" + logDir,
		"CFGMS_SECURITY_PROFILE=public-beta",
	}, vals)
}

// TestWindowsLauncherPathParity is the REQUIRED path-parity TEST for #2379:
// windowsLauncherPath must equal the literal path returned by
// features/steward/client's launcherPath() on windows
// (client_transport_upgrade.go) — the compile-time contract push-upgrade
// execs. Drift between install-time and the upgrade runtime path silently
// breaks push-upgrade, so the literal is pinned here.
func TestWindowsLauncherPathParity(t *testing.T) {
	assert.Equal(t, `C:\Program Files\CFGMS\cfgms-steward-launcher.exe`, windowsLauncherPath,
		"windowsLauncherPath must match client_transport_upgrade.go launcherPath() exactly")
	assert.Equal(t, "cfgms-steward-launcher.exe", windowsLauncherBinaryName)
}

// TestWindowsInstallLauncherMissing is the REQUIRED fail-closed TEST for
// #2379: Install must return a clear, actionable error — before any service
// registration — when the launcher binary is not bundled next to the steward
// binary. The check runs before the elevation gate (like fingerprint
// verification), so this asserts an early return without touching privileged
// state.
func TestWindowsInstallLauncherMissing(t *testing.T) {
	dir := t.TempDir() // empty: no launcher next to the (hypothetical) steward binary
	m := New(filepath.Join(dir, "cfgms-steward.exe"))
	err := m.Install("tok_test123", "", "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), windowsLauncherBinaryName,
		"error must name the missing launcher binary")
	assert.Contains(t, err.Error(), "not found next to the steward binary",
		"error must explain the bundle expectation")
	assert.NotContains(t, err.Error(), "Administrator",
		"launcher presence is checked before the elevation gate")
}

// TestRegistrationTokenConfigured_ReadsTokenFileOnly (REQUIRED, #5623):
// RegistrationTokenConfigured reports only whether the token file exists and is
// non-empty. It no longer falls back to the service command line.
func TestRegistrationTokenConfigured_ReadsTokenFileOnly(t *testing.T) {
	requireElevatedToken(t, "the token file is created with BUILTIN\\Administrators as owner")
	t.Setenv("CFGMS_INSTALL_PREFIX", t.TempDir())
	path := tokenPathInExistingDir(t)
	m := &windowsManager{}

	ok, err := m.RegistrationTokenConfigured()
	require.NoError(t, err)
	assert.False(t, ok, "a missing token file is not configured")

	require.NoError(t, os.WriteFile(path, nil, 0o600))
	ok, err = m.RegistrationTokenConfigured()
	require.NoError(t, err)
	assert.False(t, ok, "an empty token file is not configured")
	require.NoError(t, os.Remove(path))

	require.NoError(t, writeTokenFile(path, "tok_configured_check"))
	ok, err = m.RegistrationTokenConfigured()
	require.NoError(t, err)
	assert.True(t, ok, "a token file written by writeTokenFile is configured")
}

// TestBuildLauncherServiceArgs is the REQUIRED launcher-target TEST for
// #2379: the Windows service must be registered to invoke the launcher
// (`run --root ... --child-args "..."`), never the bare steward binary —
// mirrors TestGenerateSystemdUnit's assertions for Linux.
func TestBuildLauncherServiceArgs(t *testing.T) {
	tokenPath := `C:\ProgramData\cfgms\registration-token`
	token := "tok_svc_args_abc123"

	args := buildLauncherServiceArgs(windowsInstallDir, tokenPath, "")
	assert.Equal(t, []string{"run", "--root", windowsInstallDir, "--child-args", "--regtoken-file " + tokenPath}, args)

	withURL := buildLauncherServiceArgs(windowsInstallDir, tokenPath, "https://ctrl.example.com:8443")
	assert.Equal(t, []string{"run", "--root", windowsInstallDir, "--child-args",
		"--regtoken-file " + tokenPath + " --controller-url https://ctrl.example.com:8443"}, withURL)

	// The service args must never point execution at the bare steward binary.
	joined := strings.Join(withURL, " ")
	assert.NotContains(t, joined, windowsInstallPath+" --regtoken",
		"service must exec the launcher, not the bare steward binary")

	// Only the file path is passed: neither the token nor the legacy flag.
	assert.NotContains(t, joined, token)
	assert.NotContains(t, joined, "--regtoken ", "the legacy --regtoken flag must not come back")
	assert.Equal(t, 1, strings.Count(joined, "--regtoken-file"))
}

// TestWindowsLauncherUnderProgramFilesACL is the REQUIRED LPE-hardening TEST
// for #2379: the launcher — a binary a SYSTEM service execs — must be
// installed under the install dir whose default Program Files ACL restricts
// writes to Administrators/SYSTEM. No install-dir ACL is loosened by this
// package (copyBinary sets no Windows ACLs; the directory inherits Program
// Files protection, and secureStagedSteward only replaces the ACL of what the
// installing account owns with SYSTEM and Administrators full control and
// Users read and execute), so the load-bearing guarantee is that the path
// never moves out from under it.
func TestWindowsLauncherUnderProgramFilesACL(t *testing.T) {
	assert.True(t, strings.HasPrefix(windowsLauncherPath, windowsInstallDir+`\`),
		"launcher must live inside the install dir")
	assert.True(t, strings.HasPrefix(windowsInstallDir, `C:\Program Files\`),
		"install dir must be under Program Files (Administrator-only-writable default ACL)")
}

// TestPlatformLogDir verifies the ProgramData-with-fallback resolution mirrors
// platformCACertPath, including CFGMS_INSTALL_PREFIX test isolation.
func TestPlatformLogDir(t *testing.T) {
	t.Setenv("ProgramData", `C:\ProgramData`)
	t.Setenv("CFGMS_INSTALL_PREFIX", "")
	assert.Equal(t, filepath.Join(`C:\ProgramData`, "CFGMS", "logs"), platformLogDir())

	t.Setenv("ProgramData", "")
	assert.Equal(t, filepath.Join(`C:\ProgramData`, "CFGMS", "logs"), platformLogDir(),
		`unset ProgramData falls back to C:\ProgramData`)

	t.Setenv("CFGMS_INSTALL_PREFIX", `D:\scratch`)
	assert.Equal(t, filepath.Join(`D:\scratch`, `ProgramData`, "CFGMS", "logs"), platformLogDir(),
		"CFGMS_INSTALL_PREFIX nests the path under the prefix")
}

// recordedInstallSteps returns installSteps whose closures append their name
// to calls, with stopExisting reporting whether the service ran (wasRunning),
// stage returning stageErr, restartExisting returning restartErr and no
// launcher change cancelled.
func recordedInstallSteps(calls *[]string, wasRunning bool, stageErr, restartErr error) installSteps {
	return installSteps{
		changeCancelled: func() bool { return false },
		stopExisting: func() bool {
			*calls = append(*calls, "stop")
			return wasRunning
		},
		restartExisting: func() error {
			*calls = append(*calls, "restart-existing")
			return restartErr
		},
		stage: func() error {
			*calls = append(*calls, "stage")
			return stageErr
		},
		replaceDefinition: func() error {
			*calls = append(*calls, "replace-definition")
			return nil
		},
	}
}

// TestRunInstallSequenceStageFailureRestartsExisting verifies that a failed
// stage restarts the stopped existing service and never deletes its
// definition, so a failed install leaves the host managed (#4538).
func TestRunInstallSequenceStageFailureRestartsExisting(t *testing.T) {
	var calls []string
	stageErr := errors.New("downgrade rejected")
	err := runInstallSequence(recordedInstallSteps(&calls, true, stageErr, nil))
	require.Error(t, err)
	assert.ErrorIs(t, err, stageErr)
	assert.Contains(t, err.Error(), "downgrade rejected")
	assert.Equal(t, []string{"stop", "stage", "restart-existing"}, calls)
	assert.NotContains(t, calls, "replace-definition")
}

// TestRunInstallSequenceSuccessOrder verifies the success path order: stop,
// stage, replace-definition, with no restart of the old service.
func TestRunInstallSequenceSuccessOrder(t *testing.T) {
	var calls []string
	require.NoError(t, runInstallSequence(recordedInstallSteps(&calls, true, nil, nil)))
	assert.Equal(t, []string{"stop", "stage", "replace-definition"}, calls)
}

// TestRunInstallSequenceStageFailureNoExisting verifies that with no existing
// service, or one that was not running, there is nothing to restore: the
// stage error is returned as-is and the service stays stopped.
func TestRunInstallSequenceStageFailureNoExisting(t *testing.T) {
	var calls []string
	stageErr := errors.New("launcher copy failed")
	err := runInstallSequence(recordedInstallSteps(&calls, false, stageErr, nil))
	require.ErrorIs(t, err, stageErr)
	assert.Equal(t, []string{"stop", "stage"}, calls)
}

// TestRunInstallSequenceStageFailureAfterCancelledChangeRestarts: a service
// seen stopped may have been stopped by a guard in the middle of its restart.
// When stage cancelled that launcher change (and with it the guard that would
// have started the service again) and then failed, the existing service is
// started again all the same.
func TestRunInstallSequenceStageFailureAfterCancelledChangeRestarts(t *testing.T) {
	var calls []string
	stageErr := errors.New("launcher copy failed")
	steps := recordedInstallSteps(&calls, false, stageErr, nil)
	steps.changeCancelled = func() bool { return true }
	require.ErrorIs(t, runInstallSequence(steps), stageErr)
	assert.Equal(t, []string{"stop", "stage", "restart-existing"}, calls)

	calls = nil
	steps = recordedInstallSteps(&calls, false, nil, nil)
	steps.changeCancelled = func() bool { return true }
	require.NoError(t, runInstallSequence(steps))
	assert.Equal(t, []string{"stop", "stage", "replace-definition"}, calls, "a successful install restarts nothing")
}

// TestRunInstallSequenceStageStartedServiceStartsItOnce: when stage left a
// launcher change pending (its previous launcher could not be put back) and
// failed before writing the install's launcher, its launcher change side
// started the existing service again before it re-armed that change's guard
// (launcherInstall.abort). The restart runInstallSequence makes after the
// failed stage shares that start (startOnce, as Install wires it) and starts
// nothing more, whether or not the service ran before.
func TestRunInstallSequenceStageStartedServiceStartsItOnce(t *testing.T) {
	for _, wasRunning := range []bool{true, false} {
		var calls []string
		stageErr := errors.New("launcher copy failed")
		steps := recordedInstallSteps(&calls, wasRunning, stageErr, nil)
		steps.changeCancelled = func() bool { return true }
		start := startOnce(steps.restartExisting)
		steps.restartExisting = start
		steps.stage = func() error {
			calls = append(calls, "stage")
			require.NoError(t, start(), "the launcher change side starts the service")
			return stageErr
		}
		require.ErrorIs(t, runInstallSequence(steps), stageErr)
		assert.Equal(t, []string{"stop", "stage", "restart-existing"}, calls, "was running: %v", wasRunning)
	}
}

// TestStartOnce: only the first call starts the service and returns its
// result; every later call starts nothing and returns nil.
func TestStartOnce(t *testing.T) {
	starts := 0
	startErr := errors.New("start refused")
	start := startOnce(func() error { starts++; return startErr })
	require.ErrorIs(t, start(), startErr)
	require.NoError(t, start())
	require.NoError(t, start())
	assert.Equal(t, 1, starts)
}

// TestWindowsLauncherInstall: the Windows install's launcher change side
// works on the production launcher paths and starts the service again
// through the start Install gives it, as on Linux and macOS; a change left
// pending is handed to a guard (EnsureGuard) and the guard stopped through
// the production StopGuard.
func TestWindowsLauncherInstall(t *testing.T) {
	starts := 0
	in := windowsLauncherInstall(func() error { starts++; return nil })
	assert.Equal(t, windowsLauncherChangePaths(), in.Paths)
	require.NotNil(t, in.StartService)
	require.NoError(t, in.StartService())
	assert.Equal(t, 1, starts, "StartService is the start Install passes")
	assert.NotNil(t, in.StopService)
	assert.NotNil(t, in.StopGuard)
	assert.NotNil(t, in.EnsureGuard)
}

// TestRunInstallSequenceRestartFailureReturnsBoth verifies that when the
// restart of the existing service also fails, both errors are returned with
// the stage error first.
func TestRunInstallSequenceRestartFailureReturnsBoth(t *testing.T) {
	var calls []string
	stageErr := errors.New("stage failed")
	restartErr := errors.New("start refused")
	err := runInstallSequence(recordedInstallSteps(&calls, true, stageErr, restartErr))
	require.Error(t, err)
	assert.ErrorIs(t, err, stageErr)
	assert.ErrorIs(t, err, restartErr)
	msg := err.Error()
	assert.Less(t, strings.Index(msg, "stage failed"), strings.Index(msg, "start refused"))
	assert.Equal(t, []string{"stop", "stage", "restart-existing"}, calls)
}

// fakeReplaceClock is an injected clock whose sleep advances now, so the
// replace-definition wait/retry loop runs instantly in tests.
type fakeReplaceClock struct{ t time.Time }

func (c *fakeReplaceClock) now() time.Time        { return c.t }
func (c *fakeReplaceClock) sleep(d time.Duration) { c.t = c.t.Add(d) }
func markedForDeleteErr() error {
	return fmt.Errorf("failed to create Windows service: %w", windows.ERROR_SERVICE_MARKED_FOR_DELETE)
}
func newReplaceSteps(c *fakeReplaceClock, bound time.Duration, create func() error) replaceDefinitionSteps {
	return replaceDefinitionSteps{
		deleteExisting: func() error { return nil },
		serviceGone:    func() bool { return true },
		create:         create,
		now:            c.now,
		sleep:          c.sleep,
		bound:          bound,
		interval:       250 * time.Millisecond,
	}
}

// TestReplaceServiceDefinition_RetriesMarkedForDelete verifies that a
// CreateService failing with ERROR_SERVICE_MARKED_FOR_DELETE is retried until
// it succeeds within the bound (#6248).
func TestReplaceServiceDefinition_RetriesMarkedForDelete(t *testing.T) {
	c := &fakeReplaceClock{t: time.Unix(0, 0)}
	calls := 0
	err := replaceServiceDefinition(newReplaceSteps(c, 30*time.Second, func() error {
		calls++
		if calls <= 2 {
			return markedForDeleteErr()
		}
		return nil
	}))
	require.NoError(t, err)
	assert.Equal(t, 3, calls)
}

// TestReplaceServiceDefinition_PersistentMarkedForDeleteNamesRerun verifies
// that the retry loop stops at the bound and the error names the cause and
// the remedy (re-run the same command).
func TestReplaceServiceDefinition_PersistentMarkedForDeleteNamesRerun(t *testing.T) {
	start := time.Unix(0, 0)
	c := &fakeReplaceClock{t: start}
	bound := 2 * time.Second
	calls := 0
	err := replaceServiceDefinition(newReplaceSteps(c, bound, func() error {
		calls++
		return markedForDeleteErr()
	}))
	require.Error(t, err)
	assert.ErrorIs(t, err, windows.ERROR_SERVICE_MARKED_FOR_DELETE)
	assert.Contains(t, err.Error(), "re-run")
	assert.Contains(t, err.Error(), "marked for deletion")
	// 250 ms interval over a 2 s bound: attempts at 0..2 s inclusive, then stop.
	assert.Equal(t, 9, calls)
	assert.False(t, c.now().After(start.Add(bound)), "loop slept past the bound")
}

// TestReplaceServiceDefinition_NonRetryableErrorNotRetried verifies that any
// other CreateService error is returned at once without retry.
func TestReplaceServiceDefinition_NonRetryableErrorNotRetried(t *testing.T) {
	c := &fakeReplaceClock{t: time.Unix(0, 0)}
	other := errors.New("access denied")
	calls := 0
	err := replaceServiceDefinition(newReplaceSteps(c, 30*time.Second, func() error {
		calls++
		return other
	}))
	require.ErrorIs(t, err, other)
	assert.Equal(t, 1, calls)
}

// TestReplaceServiceDefinition_WaitsForOldServiceToDisappear verifies that
// after Delete the install polls for the old service to go before creating
// the new one, and that a Delete failure is returned without creating.
func TestReplaceServiceDefinition_WaitsForOldServiceToDisappear(t *testing.T) {
	c := &fakeReplaceClock{t: time.Unix(0, 0)}
	polls, created := 0, false
	s := newReplaceSteps(c, 30*time.Second, func() error {
		assert.Equal(t, 3, polls, "create ran before the old service disappeared")
		created = true
		return nil
	})
	s.serviceGone = func() bool { polls++; return polls >= 3 }
	require.NoError(t, replaceServiceDefinition(s))
	assert.True(t, created)

	delErr := errors.New("delete refused")
	s = newReplaceSteps(c, 30*time.Second, func() error { t.Fatal("create after failed delete"); return nil })
	s.deleteExisting = func() error { return delErr }
	require.ErrorIs(t, replaceServiceDefinition(s), delErr)

	// No existing service: no delete, no wait, straight to create.
	s = newReplaceSteps(c, 30*time.Second, func() error { return nil })
	s.deleteExisting = nil
	s.serviceGone = func() bool { t.Fatal("polled with no existing service"); return true }
	require.NoError(t, replaceServiceDefinition(s))
}

func TestPrepareDataDir_ProducesProtectedAdminOnlyDACL(t *testing.T) {
	requireElevatedToken(t, "the protected DACL grants only SYSTEM and BUILTIN\\Administrators, and a non-elevated token holds Administrators as deny-only, so the test cannot reopen the directory")
	t.Setenv("CFGMS_INSTALL_PREFIX", t.TempDir())
	require.NoError(t, prepareDataDir())

	dir := filepath.Dir(platformCACertPath())
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	ctrl, _, err := sd.Control()
	require.NoError(t, err)
	assert.NotZero(t, ctrl&windows.SE_DACL_PROTECTED, "DACL must be protected")

	acl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NotNil(t, acl)
	var sids []string
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		require.NoError(t, windows.GetAce(acl, i, &ace))
		sids = append(sids, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String())
	}
	assert.ElementsMatch(t, []string{"S-1-5-18", "S-1-5-32-544"}, sids)
}

// treeOwners returns the owner SID of root and of every entry below it.
func treeOwners(t *testing.T, root string) map[string]string {
	t.Helper()
	owners := map[string]string{}
	require.NoError(t, filepath.WalkDir(root, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		owner, _, err := sd.Owner()
		if err != nil {
			return err
		}
		owners[p] = owner.String()
		return nil
	}))
	return owners
}

// TestStageDataDir_InstalledTreePassesStewardStartCheck runs the install's
// data-directory staging as the current (elevated) user on a fresh tree, then
// the steward's start-up check. The steward runs as SYSTEM, which accepts only
// SYSTEM or Administrators as owner, so every entry must have one of those
// owners, not the installing user's own account.
func TestStageDataDir_InstalledTreePassesStewardStartCheck(t *testing.T) {
	requireElevatedToken(t, "the protected DACL grants only SYSTEM and BUILTIN\\Administrators, and a non-elevated token holds Administrators as deny-only, so the test cannot reopen the directory")
	t.Setenv("CFGMS_INSTALL_PREFIX", t.TempDir())
	certPEM, _ := generateTestCACert(t)

	require.NoError(t, stageDataDir(certPEM))

	dir := filepath.Dir(platformCACertPath())
	owners := treeOwners(t, dir)
	require.Contains(t, owners, platformCACertPath(), "the CA cert must be written")
	for p, sid := range owners {
		assert.Contains(t, []string{"S-1-5-18", "S-1-5-32-544"}, sid, "%s must be owned by SYSTEM or Administrators", p)
	}
	require.NoError(t, security.EnsureAdminOnlyDir(dir), "steward start-up check must accept the installed tree")
}

// TestStageDataDir_RefusesTreePrecreatedByNonAdmin plants the data directory
// as a standard principal (BUILTIN\Users) before install. Staging must refuse
// it and write no CA cert into it.
func TestStageDataDir_RefusesTreePrecreatedByNonAdmin(t *testing.T) {
	requireElevatedToken(t, "assigning a non-admin owner needs SeRestorePrivilege, which a non-elevated token does not hold")
	t.Setenv("CFGMS_INSTALL_PREFIX", t.TempDir())
	dir := filepath.Dir(platformCACertPath())
	require.NoError(t, os.MkdirAll(dir, 0755))
	setOwnerWithRestorePrivilege(t, dir, "S-1-5-32-545")
	certPEM, _ := generateTestCACert(t)

	assert.ErrorIs(t, stageDataDir(certPEM), security.ErrUntrustedDirOwner)
	_, err := os.Stat(platformCACertPath())
	assert.True(t, os.IsNotExist(err), "no CA cert may be written into a non-admin tree")
	assert.ErrorIs(t, security.EnsureAdminOnlyDir(dir), security.ErrUntrustedDirOwner)
}

// setOwnerWithRestorePrivilege makes the principal sidString the owner of path,
// enabling the elevated test process's SeRestorePrivilege only for this call.
func setOwnerWithRestorePrivilege(t *testing.T, path, sidString string) {
	t.Helper()
	var luid windows.LUID
	require.NoError(t, windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeRestorePrivilege"), &luid))
	var token windows.Token
	require.NoError(t, windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token))
	defer func() { _ = token.Close() }()
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	require.NoError(t, windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil))
	defer func() {
		tp.Privileges[0].Attributes = 0
		_ = windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
	}()
	sid, err := windows.StringToSid(sidString)
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil))
}

// TestConfigureServiceRecovery_AppliesToNonCrashFailures creates a throwaway
// service in the real SCM and verifies the install path's recovery policy,
// including the flag that makes the launcher's non-zero service-specific exit
// code trigger the restart actions.
func TestConfigureServiceRecovery_AppliesToNonCrashFailures(t *testing.T) {
	requireElevatedToken(t, "connecting to the SCM with full access and creating a service need Administrator")
	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()

	name := fmt.Sprintf("CFGMSRecoveryTest_%d", os.Getpid())
	s, err := scm.CreateService(name, `C:\Windows\System32\cmd.exe`, mgr.Config{StartType: mgr.StartManual})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = s.Delete()
		_ = s.Close()
	})

	require.NoError(t, configureServiceRecovery(s))

	recovery, err := s.RecoveryActions()
	require.NoError(t, err)
	require.Len(t, recovery, 3)
	for _, a := range recovery {
		assert.Equal(t, mgr.ServiceRestart, a.Type)
	}

	nonCrash, err := s.RecoveryActionsOnNonCrashFailures()
	require.NoError(t, err)
	assert.True(t, nonCrash, "recovery must apply to non-crash failures")
}

func TestRemoveLauncherStateFiles_RemovesStateAndLockOnly(t *testing.T) {
	root := t.TempDir()
	msiOwned := filepath.Join(root, "cfgms-steward.exe")
	for _, name := range []string{"state.json", "state.lock", "current.txt", "previous.txt",
		".cfgms-steward-launcher.exe.incoming", filepath.Base(msiOwned)} {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), nil, 0o600))
	}
	// A launcher change leaves launchers\ (staged, previous, markers, aside).
	for _, f := range []string{
		filepath.Join(root, "launchers", "1.1.0", "cfgms-steward-launcher.exe"),
		filepath.Join(root, "launchers", "previous", "cfgms-steward-launcher.exe"),
		filepath.Join(root, "launchers", "pending.json"),
		filepath.Join(root, "launchers", "aside", "cfgms-steward-launcher.exe"),
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(f), 0o755))
		require.NoError(t, os.WriteFile(f, nil, 0o600))
	}

	require.NoError(t, removeLauncherStateFiles(root))

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Len(t, entries, 1, "only the file the launcher does not own may remain")
	assert.Equal(t, filepath.Base(msiOwned), entries[0].Name())

	require.NoError(t, removeLauncherStateFiles(root), "a root with no state files is not an error")
}

// TestSecureStagedSteward_HandsInstallerOwnedEntriesToAdministrators: an
// install by an account whose token makes itself the owner (the built-in
// Administrator, UAC off, a CI runner) leaves the install root, versions\, the
// version directory and the staged steward owned by that account, with full
// control for it through the inherited Program Files CREATOR OWNER entry.
// secureStagedSteward hands them to Administrators with full control for
// SYSTEM and Administrators and read and execute for Users only.
func TestSecureStagedSteward_HandsInstallerOwnedEntriesToAdministrators(t *testing.T) {
	requireElevatedToken(t, "BUILTIN\\Administrators can be made the owner only with an elevated token")
	pf := winacct.ProgramFilesDir(t)
	winacct.SetDefaultOwner(t, winacct.CurrentUser(t))
	root := filepath.Join(pf, "CFGMS")
	exe := filepath.Join(root, "versions", "1.0.0", stewardBinaryName)
	require.NoError(t, os.MkdirAll(filepath.Dir(exe), 0755))
	require.NoError(t, os.WriteFile(exe, []byte("steward"), 0600))

	require.NoError(t, secureStagedSteward(root))

	for _, p := range []string{root, filepath.Join(root, "versions"), filepath.Dir(exe), exe} {
		assert.Equal(t, "S-1-5-32-544", winacct.Owner(t, p), "%s must be handed to Administrators", p)
		sids, _ := fileACESIDs(t, p)
		assert.ElementsMatch(t, []string{"S-1-5-18", "S-1-5-32-544", sidUsers}, sids, p)
	}
}

func TestWindowsLauncherChangePaths(t *testing.T) {
	p := windowsLauncherChangePaths()
	assert.Equal(t, `C:\Program Files\CFGMS\launchers\pending.json`, p.PendingPath())
	assert.Equal(t, `C:\Program Files\CFGMS\.cfgms-steward-launcher.exe.incoming`, p.IncomingPath())
	assert.Equal(t, `C:\Program Files\CFGMS\launchers\previous\cfgms-steward-launcher.exe`, p.PreviousPath(),
		"a cancel restores the previous launcher file, not the launchers\\previous directory")
	assert.Equal(t, launcherupdate.DefaultPaths(), p, "install uses the paths the steward places launchers with")
}

// TestControllerURLFromCommandLine reads the address back from the service command
// line that install registers.
func TestControllerURLFromCommandLine(t *testing.T) {
	const url = "https://ctrl.example.com:8443"
	commandLine := func(controllerURL string) string {
		return windows.ComposeCommandLine(append([]string{windowsLauncherPath},
			buildLauncherServiceArgs(windowsInstallDir, `C:\ProgramData\cfgms\registration-token`, controllerURL)...))
	}

	got, err := controllerURLFromCommandLine(commandLine(url))
	require.NoError(t, err)
	assert.Equal(t, url, got)

	got, err = controllerURLFromCommandLine(commandLine(""))
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = controllerURLFromCommandLine(`"` + windowsInstallPath + `" --controller-url ` + url)
	assert.ErrorIs(t, err, errDefinitionForm, "another form is unreadable, not without an address")
}

// TestWindowsServiceStatus_QueryRightsOnly reads the status of a throwaway service
// from the real service control manager, through a handle that can only query.
func TestWindowsServiceStatus_QueryRightsOnly(t *testing.T) {
	requireElevatedToken(t, "creating a service needs Administrator")
	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()

	const url = "https://ctrl.example.com:8443"
	name := fmt.Sprintf("CFGMSStatusTest_%d", os.Getpid())
	created, err := scm.CreateService(name, windowsLauncherPath, mgr.Config{StartType: mgr.StartManual},
		buildLauncherServiceArgs(windowsInstallDir, `C:\ProgramData\cfgms\registration-token`, url)...)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = created.Delete()
		_ = created.Close()
	})

	status := windowsServiceStatus(name)
	assert.True(t, status.Installed)
	assert.False(t, status.Running)
	assert.NoError(t, status.InstalledErr)
	assert.NoError(t, status.RunningErr)
	require.NoError(t, status.ControllerURLErr)
	assert.Equal(t, url, status.ControllerURL)

	s, err := openServiceForQuery(name)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	assert.ErrorIs(t, s.Start(), windows.ERROR_ACCESS_DENIED, "the handle must not carry the start right")
	assert.ErrorIs(t, s.Delete(), windows.ERROR_ACCESS_DENIED, "the handle must not carry the delete right")
}

// TestWindowsServiceStatus_NotRegistered needs no Administrator: a service that is
// not registered is known to be absent.
func TestWindowsServiceStatus_NotRegistered(t *testing.T) {
	status := windowsServiceStatus(fmt.Sprintf("CFGMSStatusMissing_%d", os.Getpid()))
	assert.False(t, status.Installed)
	assert.NoError(t, status.InstalledErr)
	assert.NoError(t, status.ControllerURLErr)
}

// TestWindowsServiceMarkedForDeletion deletes a throwaway service while a
// handle of it is open, as after an MSI removal: the service stays listed, is
// reported as not installed, and removing it again is no failure.
func TestWindowsServiceMarkedForDeletion(t *testing.T) {
	requireElevatedToken(t, "creating a service needs Administrator")
	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()

	name := fmt.Sprintf("CFGMSDeleteTest_%d", os.Getpid())
	held, err := scm.CreateService(name, `C:\Windows\System32\cmd.exe`, mgr.Config{StartType: mgr.StartDisabled})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = held.Delete()
		_ = held.Close()
	})
	assert.True(t, windowsServiceStatus(name).Installed)

	require.NoError(t, held.Delete())

	listed, err := openServiceForQuery(name)
	require.NoError(t, err, "the handle keeps the service listed")
	require.NoError(t, listed.Close())
	require.ErrorIs(t, held.Delete(), windows.ERROR_SERVICE_MARKED_FOR_DELETE)
	status := windowsServiceStatus(name)
	assert.False(t, status.Installed)
	assert.NoError(t, status.InstalledErr)
	assert.NoError(t, stopAndDeleteService(scm, name))

	existing, err := scm.OpenService(name)
	require.NoError(t, err)
	assert.NoError(t, newReplaceDefinitionSteps(scm, &existing, "").deleteExisting())
	assert.Nil(t, existing)
}

// A delete of a service that is marked already is done only when it is stopped.
func TestDeleteOutcome(t *testing.T) {
	in := func(state svc.State) func() (svc.Status, error) {
		return func() (svc.Status, error) { return svc.Status{State: state}, nil }
	}
	marked := windows.ERROR_SERVICE_MARKED_FOR_DELETE
	assert.NoError(t, deleteOutcome(nil, in(svc.Running)))
	assert.NoError(t, deleteOutcome(marked, in(svc.Stopped)))
	assert.ErrorIs(t, deleteOutcome(marked, in(svc.StopPending)), marked)
	assert.ErrorIs(t, deleteOutcome(windows.ERROR_ACCESS_DENIED, in(svc.Stopped)), windows.ERROR_ACCESS_DENIED)
	unreadable := func() (svc.Status, error) { return svc.Status{}, windows.ERROR_INVALID_HANDLE }
	assert.ErrorIs(t, deleteOutcome(marked, unreadable), windows.ERROR_INVALID_HANDLE)
}

// TestStopAndDeleteService tells a service that is not registered from one that
// cannot be opened.
func TestStopAndDeleteService(t *testing.T) {
	requireElevatedToken(t, "connecting to the SCM with full access needs Administrator")
	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()

	assert.NoError(t, stopAndDeleteService(scm, fmt.Sprintf("CFGMSDeleteMissing_%d", os.Getpid())))
	assert.ErrorIs(t, stopAndDeleteService(scm, `not\a\service`), windows.ERROR_INVALID_NAME)
}

// TestStartWindowsService runs against the real service control manager: a service
// that is not there, one that Windows refuses to start, and one that runs.
func TestStartWindowsService(t *testing.T) {
	requireElevatedToken(t, "connecting to the SCM with full access and creating a service need Administrator")
	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()

	name := fmt.Sprintf("CFGMSStartTest_%d", os.Getpid())
	err = startWindowsService(name)
	require.ErrorIs(t, err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
	assert.Contains(t, err.Error(), name+" is not installed")

	s, err := scm.CreateService(name, `C:\Windows\System32\cmd.exe`, mgr.Config{StartType: mgr.StartDisabled})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = s.Delete()
		_ = s.Close()
	})
	err = startWindowsService(name)
	require.ErrorIs(t, err, windows.ERROR_SERVICE_DISABLED)
	assert.Contains(t, err.Error(), "failed to start service "+name)

	// Windows starts the event log service with the system.
	assert.NoError(t, startWindowsService("EventLog"), "a service that runs is left as it is")
}

func TestWindowsManagerStart(t *testing.T) {
	m := &windowsManager{}
	if m.IsElevated() {
		// The check lets this run through to the service control manager.
		if status := windowsServiceStatus(windowsServiceName); status.Installed || status.InstalledErr != nil {
			t.Skipf("the steward service is installed on this host, or its state cannot be read (%v); the test does not start it", status.InstalledErr)
		}
		err := m.Start()
		assert.ErrorIs(t, err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
		assert.ErrorContains(t, err, windowsServiceName)
		return
	}
	assert.ErrorContains(t, m.Start(), "Administrator")
}
