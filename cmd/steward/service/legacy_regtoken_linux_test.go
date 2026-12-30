// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSystemd records the reloads and NeedDaemonReload queries
// RemoveLegacyRegistrationToken makes, in place of the host's systemd.
type fakeSystemd struct {
	reloads   int
	queries   int
	reloadErr error
	// needsReload is what the NeedDaemonReload query reports; a reload that
	// succeeds clears it.
	needsReload bool
	queryErr    error
}

// useFakeSystemd points RemoveLegacyRegistrationToken at a unit file in a temp
// directory and at sd instead of the host's systemd.
func useFakeSystemd(t *testing.T, content string, sd *fakeSystemd) (path string) {
	t.Helper()
	path = writeDefinition(t, "cfgms-steward.service", content, 0o600)
	savedPath, savedReload, savedNeeds := legacyUnitPath, systemdReload, systemdNeedsReload
	legacyUnitPath = path
	systemdReload = func() error {
		sd.reloads++
		if sd.reloadErr == nil {
			sd.needsReload = false
		}
		return sd.reloadErr
	}
	systemdNeedsReload = func() (bool, error) { sd.queries++; return sd.needsReload, sd.queryErr }
	t.Cleanup(func() { legacyUnitPath, systemdReload, systemdNeedsReload = savedPath, savedReload, savedNeeds })
	return path
}

// useLegacyUnit is useFakeSystemd with a systemd whose reload returns
// reloadErr, returning the reload count.
func useLegacyUnit(t *testing.T, content string, reloadErr error) (path string, reloads *int) {
	t.Helper()
	sd := &fakeSystemd{reloadErr: reloadErr}
	return useFakeSystemd(t, content, sd), &sd.reloads
}

func TestRemoveLegacyRegistrationToken_LinuxRewritesFloorUnitAndReloads(t *testing.T) {
	path, reloads := useLegacyUnit(t,
		floorSystemdUnit("--regtoken "+legacyTestToken+" --controller-url https://ctrl.example.com:8443"), nil)

	outcome, err := RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenRemoved, outcome)
	assert.Equal(t, 1, *reloads, "systemd reloads the rewritten unit once")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(data), legacyTestToken)
	assert.Contains(t, string(data), `--child-args "--regtoken `+LegacyTokenPlaceholder+` --controller-url https://ctrl.example.com:8443"`)

	outcome, err = RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenAlreadyRemoved, outcome)
	assert.Equal(t, 1, *reloads, "an unchanged unit is not reloaded")
}

func TestRemoveLegacyRegistrationToken_LinuxCurrentUnitUntouched(t *testing.T) {
	unit := generateSystemdUnit("/etc/cfgms/registration-token", "https://ctrl.example.com:8443")
	path, reloads := useLegacyUnit(t, unit, nil)

	outcome, err := RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenNone, outcome)
	assert.Zero(t, *reloads)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, unit, string(data))
}

func TestRemoveLegacyRegistrationToken_LinuxReloadFailureReported(t *testing.T) {
	_, reloads := useLegacyUnit(t, floorSystemdUnit("--regtoken "+legacyTestToken), errors.New("daemon-reload failed"))

	outcome, err := RemoveLegacyRegistrationToken()
	require.Error(t, err)
	assert.Equal(t, LegacyTokenRemoved, outcome, "the file was rewritten even though the reload failed")
	assert.Contains(t, err.Error(), "daemon-reload failed")
	assert.NotContains(t, err.Error(), legacyTestToken)
	assert.Equal(t, 1, *reloads)
}

// TestRemoveLegacyRegistrationToken_LinuxRetriesFailedReload: a reload that
// failed (or was interrupted) after the rewrite leaves systemd on the old
// ExecStart. The next start finds the placeholder already in the file, sees
// NeedDaemonReload=yes and reloads.
func TestRemoveLegacyRegistrationToken_LinuxRetriesFailedReload(t *testing.T) {
	sd := &fakeSystemd{reloadErr: errors.New("daemon-reload failed")}
	useFakeSystemd(t, floorSystemdUnit("--regtoken "+legacyTestToken), sd)
	_, err := RemoveLegacyRegistrationToken()
	require.Error(t, err)
	sd.needsReload = true // systemd still holds the unit it loaded before the rewrite
	sd.reloadErr = nil

	outcome, err := RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenReloaded, outcome)
	assert.Equal(t, 2, sd.reloads, "the failed reload is retried")

	outcome, err = RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenAlreadyRemoved, outcome)
	assert.Equal(t, 2, sd.reloads, "a unit systemd already loaded is not reloaded again")
}

// TestRemoveLegacyRegistrationToken_LinuxPlaceholderUnitReloadState: a unit
// that already holds the placeholder is reloaded only when systemd reports
// NeedDaemonReload=yes; a failed query or reload is reported.
func TestRemoveLegacyRegistrationToken_LinuxPlaceholderUnitReloadState(t *testing.T) {
	unit := floorSystemdUnit("--regtoken " + LegacyTokenPlaceholder)
	for name, tc := range map[string]struct {
		sd          fakeSystemd
		want        LegacyTokenOutcome
		wantReloads int
		wantErr     string
	}{
		"loaded":       {fakeSystemd{}, LegacyTokenAlreadyRemoved, 0, ""},
		"needs reload": {fakeSystemd{needsReload: true}, LegacyTokenReloaded, 1, ""},
		"query fails":  {fakeSystemd{queryErr: errors.New("show failed")}, LegacyTokenAlreadyRemoved, 0, "show failed"},
		"reload fails": {fakeSystemd{needsReload: true, reloadErr: errors.New("daemon-reload failed")}, LegacyTokenAlreadyRemoved, 1, "daemon-reload failed"},
	} {
		t.Run(name, func(t *testing.T) {
			sd := tc.sd
			path := useFakeSystemd(t, unit, &sd)
			outcome, err := RemoveLegacyRegistrationToken()
			assert.Equal(t, tc.want, outcome)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			}
			assert.Equal(t, 1, sd.queries, "NeedDaemonReload is checked once")
			assert.Equal(t, tc.wantReloads, sd.reloads)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, unit, string(data), "the unit is not written")
		})
	}
}

// TestRemoveLegacyRegistrationToken_LinuxNoQueryWithoutPlaceholder: a unit
// with no legacy pair is none of the removal's business; systemd is not asked.
func TestRemoveLegacyRegistrationToken_LinuxNoQueryWithoutPlaceholder(t *testing.T) {
	sd := &fakeSystemd{needsReload: true}
	useFakeSystemd(t, generateSystemdUnit("/etc/cfgms/registration-token", "https://ctrl.example.com:8443"), sd)
	outcome, err := RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenNone, outcome)
	assert.Zero(t, sd.queries)
	assert.Zero(t, sd.reloads)
}

// TestStewardUnitNeedsReload: the NeedDaemonReload query reads systemctl's
// answer for the steward unit.
func TestStewardUnitNeedsReload(t *testing.T) {
	for answer, want := range map[string]bool{"yes": true, "no": false} {
		useFakeSystemctl(t, `[ "$*" = "show --property=NeedDaemonReload --value `+linuxServiceName+`" ] || exit 2; echo `+answer)
		got, err := stewardUnitNeedsReload()
		require.NoError(t, err)
		assert.Equal(t, want, got, answer)
	}
	useFakeSystemctl(t, "exit 1")
	_, err := stewardUnitNeedsReload()
	require.Error(t, err)
}

func TestRemoveLegacyRegistrationToken_LinuxNoUnit(t *testing.T) {
	path, reloads := useLegacyUnit(t, "", nil)
	require.NoError(t, os.Remove(path))

	outcome, err := RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenNoDefinition, outcome)
	assert.Zero(t, *reloads)
}

func TestLegacyUnitPathIsTheInstalledUnit(t *testing.T) {
	assert.Equal(t, "/etc/systemd/system/cfgms-steward.service", linuxSystemdUnit)
	assert.Equal(t, linuxSystemdUnit, legacyUnitPath)
}

// useFakeSystemctl makes an executable running script the systemctl that this
// package runs, instead of the host's.
func useFakeSystemctl(t *testing.T, script string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "systemctl")
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700)) //#nosec G306 -- test executable in a temp dir
	previous := systemctlPath
	systemctlPath = path
	t.Cleanup(func() { systemctlPath = previous })
}

// TestRunSystemctl_TimesOut: a systemctl that never returns is stopped at
// systemctlTimeout and reported, so the removal never hangs.
func TestRunSystemctl_TimesOut(t *testing.T) {
	useFakeSystemctl(t, "exec sleep 60")
	saved := systemctlTimeout
	systemctlTimeout = 200 * time.Millisecond
	t.Cleanup(func() { systemctlTimeout = saved })

	start := time.Now()
	_, err := runSystemctl("daemon-reload")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "timed out")
	assert.Less(t, time.Since(start), 10*time.Second)
}

// TestRunSystemctl_OutputAndFailure: stdout is returned; a failure carries the
// trimmed stderr.
func TestRunSystemctl_OutputAndFailure(t *testing.T) {
	useFakeSystemctl(t, `if [ "$1" = show ]; then echo yes; exit 0; fi; echo "access denied" >&2; exit 1`)

	out, err := runSystemctl("show", "--property=NeedDaemonReload", "--value", linuxServiceName)
	require.NoError(t, err)
	assert.Equal(t, "yes\n", string(out))

	_, err = runSystemctl("daemon-reload")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "systemctl daemon-reload")
	assert.Contains(t, err.Error(), "access denied")
}
