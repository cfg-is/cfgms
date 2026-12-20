// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/cfgis/cfgms/features/steward/legacytoken"
)

// These tests exercise the real Windows Service Control Manager (CLAUDE.md
// forbids mocks). Creating/deleting a service requires Administrator, so they
// skip when the process is not elevated — the same mgr.Connect()-succeeds gate
// cmd/steward/service's windowsManager.IsElevated uses — unless
// CFGMS_REQUIRE_REAL_MECHANISM=1, which makes them fail instead. They ALWAYS
// operate on a unique throwaway service name, never the real CFGMSSteward
// registration, so a run on the live lab host cannot disturb the running
// steward.

// requireRealMechanismEnv, set to 1, makes requireSCM fail where it would
// skip, as it makes requireElevatedToken in cmd/steward/service and the
// launcherupdate real-mechanism tests fail: the native Windows CI leg that runs
// this package sets it, so a runner without an elevated token fails instead of
// passing on skipped tests.
const requireRealMechanismEnv = "CFGMS_REQUIRE_REAL_MECHANISM"

// realMechanismRequired reports whether requireRealMechanismEnv is "1".
func realMechanismRequired() bool { return os.Getenv(requireRealMechanismEnv) == "1" }

// requireSCM skips the test when the SCM is not writable (non-elevated), or
// fails it when realMechanismRequired, and otherwise returns a connected
// manager closed at test end.
func requireSCM(t *testing.T) *mgr.Mgr {
	t.Helper()
	scm, err := mgr.Connect()
	if err != nil {
		msg := fmt.Sprintf("requires Administrator (SCM connect failed: %v)", err)
		if realMechanismRequired() {
			t.Fatalf("%s (%s=1 requires the SCM tests to run)", msg, requireRealMechanismEnv)
		}
		t.Skip("skipping — " + msg)
	}
	t.Cleanup(func() { _ = scm.Disconnect() })
	return scm
}

// TestRealMechanismRequired: CFGMS_REQUIRE_REAL_MECHANISM=1, and only that
// value, makes a missing elevation fail the SCM tests instead of skipping them.
func TestRealMechanismRequired(t *testing.T) {
	for value, want := range map[string]bool{"1": true, "": false, "0": false, "true": false} {
		t.Setenv(requireRealMechanismEnv, value)
		assert.Equal(t, want, realMechanismRequired(), "%s=%q", requireRealMechanismEnv, value)
	}
}

// uniqueTestServiceName returns a throwaway service name distinct from the real
// CFGMSSteward registration and scoped to this test so parallel packages can't
// collide. It also registers cleanup that force-deletes the service if a test
// leaves it behind.
func uniqueTestServiceName(t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf("CFGMSSelfRepairTest_%d_%s", os.Getpid(), t.Name())
	// Sanitize: service names may not contain '/' (t.Name() uses it for subtests).
	safe := make([]rune, 0, len(name))
	for _, r := range name {
		if r == '/' || r == ' ' {
			r = '_'
		}
		safe = append(safe, r)
	}
	name = string(safe)
	t.Cleanup(func() { deleteServiceIfPresent(name) })
	return name
}

// deleteServiceIfPresent removes a service if it exists, ignoring all errors —
// used only for test cleanup.
func deleteServiceIfPresent(name string) {
	scm, err := mgr.Connect()
	if err != nil {
		return
	}
	defer func() { _ = scm.Disconnect() }()
	s, err := scm.OpenService(name)
	if err != nil {
		return
	}
	defer func() { _ = s.Close() }()
	_ = s.Delete()
}

const testRepairExePath = `C:\Program Files\CFGMS\cfgms-steward-launcher.exe`

// TestServiceRegistrationOK_DetectsMissingService (REQUIRED, #2465): the check
// reports true while the service exists and (false, nil) — the definite
// "missing" verdict — after it is deleted.
func TestServiceRegistrationOK_DetectsMissingService(t *testing.T) {
	scm := requireSCM(t)
	name := uniqueTestServiceName(t)

	// Absent to start with → (false, nil).
	ok, err := serviceRegistrationOK(name)
	require.NoError(t, err)
	assert.False(t, ok, "a never-created service must read as missing")

	// Create it → present → (true, nil).
	s, err := scm.CreateService(name, testRepairExePath, mgr.Config{StartType: mgr.StartAutomatic})
	require.NoError(t, err)
	require.NoError(t, s.Close())

	ok, err = serviceRegistrationOK(name)
	require.NoError(t, err)
	assert.True(t, ok, "an existing service must read as present")

	// Delete it → missing again → (false, nil). DeleteService only marks the
	// service for deletion; the SCM purges the registration once every open
	// handle to it has closed, asynchronously relative to CloseServiceHandle
	// returning (Issue #4159, which evicted an unrelated PR on this exact
	// race). Poll for the real, observable deleted state rather than
	// asserting on a state the SCM has not necessarily reached yet.
	existing, err := scm.OpenService(name)
	require.NoError(t, err)
	require.NoError(t, existing.Delete())
	require.NoError(t, existing.Close())

	require.Eventually(t, func() bool {
		ok, err := serviceRegistrationOK(name)
		return err == nil && !ok
	}, 5*time.Second, 10*time.Millisecond, "a deleted service must read as missing (the repair trigger)")
}

// TestRepairServiceRegistration_RecreatesService (REQUIRED, #2465): recreate a
// missing registration with the same start type, binary path, args, and
// recovery actions as the install path.
func TestRepairServiceRegistration_RecreatesService(t *testing.T) {
	requireSCM(t)
	name := uniqueTestServiceName(t)

	// Precondition: absent.
	ok, err := serviceRegistrationOK(name)
	require.NoError(t, err)
	require.False(t, ok)

	args := []string{"run", "--root", `C:\Program Files\CFGMS`, "--child-args", `--regtoken-file C:\token`}
	require.NoError(t, repairServiceRegistration(name, testRepairExePath, args))

	// Now present with the expected config.
	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()
	s, err := scm.OpenService(name)
	require.NoError(t, err, "repaired service must exist")
	defer func() { _ = s.Close() }()

	cfg, err := s.Config()
	require.NoError(t, err)
	assert.Equal(t, uint32(mgr.StartAutomatic), cfg.StartType, "start type must match install")
	assert.Equal(t, launcherServiceDisplayName, cfg.DisplayName)
	assert.Equal(t, launcherServiceDescription, cfg.Description)
	assert.Contains(t, cfg.BinaryPathName, testRepairExePath,
		"repaired service must point at the launcher install path")
	assert.Contains(t, cfg.BinaryPathName, `--regtoken-file C:\token`,
		"repaired service must carry the original launcher args")

	recovery, err := s.RecoveryActions()
	require.NoError(t, err)
	require.Len(t, recovery, 3, "install-parity recovery actions (3 escalating restarts)")
	// Full parity with cmd/steward/service/manager_windows.go:254-256 — same
	// action type and the same escalating 10s/30s/60s delays.
	assert.Equal(t, mgr.ServiceRestart, recovery[0].Type)
	assert.Equal(t, mgr.ServiceRestart, recovery[1].Type)
	assert.Equal(t, mgr.ServiceRestart, recovery[2].Type)
	assert.Equal(t, 10*time.Second, recovery[0].Delay)
	assert.Equal(t, 30*time.Second, recovery[1].Delay)
	assert.Equal(t, 60*time.Second, recovery[2].Delay)

	nonCrash, err := s.RecoveryActionsOnNonCrashFailures()
	require.NoError(t, err)
	assert.True(t, nonCrash, "recovery must apply to non-crash failures")
}

// TestRepairServiceRegistration_ReplacesLegacyRegtokenWithPlaceholder: a
// launcher started by a floor-installed (v0.10.5) definition carries
// `--regtoken VALUE` in its --child-args. The re-created service keeps
// --regtoken with the placeholder value (a fallback to the v0.10.5 steward
// still starts) and the other child arguments, and never the token.
func TestRepairServiceRegistration_ReplacesLegacyRegtokenWithPlaceholder(t *testing.T) {
	requireSCM(t)
	const secret = "tok_legacy_c0ffee"
	for _, tc := range []struct {
		childArgs string
		want      []string
	}{
		{"--regtoken " + secret + " --controller-url https://ctrl.example.com:8443",
			[]string{"--child-args", "--regtoken " + legacytoken.Placeholder + " --controller-url https://ctrl.example.com:8443"}},
		{"--regtoken " + secret, []string{"--child-args", "--regtoken " + legacytoken.Placeholder}},
	} {
		t.Run(tc.want[1], func(t *testing.T) {
			name := uniqueTestServiceName(t)
			args := []string{"run", "--root", `C:\Program Files\CFGMS`, "--child-args", tc.childArgs}
			require.NoError(t, repairServiceRegistration(name, testRepairExePath, args))

			cfg := serviceConfig(t, name)
			assert.NotContains(t, cfg.BinaryPathName, secret, "the token value is never written")
			argv, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
			require.NoError(t, err)
			assert.Equal(t, append([]string{testRepairExePath, "run", "--root", `C:\Program Files\CFGMS`}, tc.want...), argv)
		})
	}
}

// serviceConfig reads the configuration of the named service.
func serviceConfig(t *testing.T, name string) mgr.Config {
	t.Helper()
	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()
	s, err := scm.OpenService(name)
	require.NoError(t, err, "repaired service must exist")
	defer func() { _ = s.Close() }()
	cfg, err := s.Config()
	require.NoError(t, err)
	return cfg
}

// TestRepairServiceIfMissing_CarriesTokenFilePathOnly (REQUIRED, #5623) is a
// regression guard on the launcher's service-repair path: the repair copies its
// own arguments, so a service re-created from arguments carrying
// --regtoken-file <path> must hold that path and no token value.
func TestRepairServiceIfMissing_CarriesTokenFilePathOnly(t *testing.T) {
	requireSCM(t)
	name := uniqueTestServiceName(t)

	tokenPath := `C:\ProgramData\cfgms\registration-token`
	args := []string{"run", "--root", `C:\Program Files\CFGMS`, "--child-args",
		"--regtoken-file " + tokenPath + " --controller-url https://ctrl.example.com:8443"}

	var out bytes.Buffer
	repairServiceIfMissing(&out, name, testRepairExePath, args)
	assert.Contains(t, out.String(), "service_registration_repaired",
		"the repair must run and log success for a missing service")

	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()
	s, err := scm.OpenService(name)
	require.NoError(t, err, "repaired service must exist")
	defer func() { _ = s.Close() }()

	cfg, err := s.Config()
	require.NoError(t, err)
	assert.Contains(t, cfg.BinaryPathName, "--regtoken-file "+tokenPath,
		"repaired service must carry the token file path")
	assert.NotContains(t, cfg.BinaryPathName, "--regtoken ",
		"repaired service must not carry a token value via the legacy flag")
	assert.Equal(t, 1, strings.Count(cfg.BinaryPathName, "--regtoken"),
		"the only token-related argument is --regtoken-file")
}

// TestRepairServiceRegistration_ErrorsOnConflict (#2465): repairServiceRegistration
// surfaces a CreateService failure as an error (rather than swallowing it) — the
// error that drives the event=service_registration_repair_failed WARN log in the
// per-tick repairServiceIfMissing path. Induced with a real name collision, since
// the no-mock rule rules out faulting the SCM directly.
func TestRepairServiceRegistration_ErrorsOnConflict(t *testing.T) {
	scm := requireSCM(t)
	name := uniqueTestServiceName(t)

	// Pre-create the service so a second create collides.
	s, err := scm.CreateService(name, testRepairExePath, mgr.Config{StartType: mgr.StartAutomatic})
	require.NoError(t, err)
	require.NoError(t, s.Close())

	err = repairServiceRegistration(name, testRepairExePath, nil)
	require.Error(t, err, "recreating an already-existing service must return an error, not silently succeed")
	assert.Contains(t, err.Error(), "create service", "the error must identify the failed CreateService step")
}

// TestRunningAsService_GatesRepairOnTheStewardServiceName: the registration
// self-repair acts only in a launcher the SCM started as CFGMSSteward (the
// name ServiceMain receives first, any case). A launcher run under another
// service name, as the real-service rollout tests do, or not as a service at
// all, never touches the CFGMSSteward registration. The test never records
// CFGMSSteward itself, so no repair ticker of another test can act on it.
func TestRunningAsService_GatesRepairOnTheStewardServiceName(t *testing.T) {
	steward, upper, other := "CFGMSSteward", "cfgmssteward", "CFGMSLauncherE2E_42_1"
	assert.True(t, sameServiceName(&steward, launcherServiceName))
	assert.True(t, sameServiceName(&upper, launcherServiceName), "service names ignore case")
	assert.False(t, sameServiceName(&other, launcherServiceName), "a throwaway test service")
	assert.False(t, sameServiceName(nil, launcherServiceName), "not started by the SCM")

	saved := scmServiceName.Load()
	t.Cleanup(func() { scmServiceName.Store(saved) })
	recordSCMServiceName(nil)
	assert.Equal(t, saved, scmServiceName.Load(), "no service name received: nothing recorded")
	recordSCMServiceName([]string{other, "extra"})
	assert.True(t, runningAsService(other))
	assert.False(t, runningAsService(launcherServiceName))
}
