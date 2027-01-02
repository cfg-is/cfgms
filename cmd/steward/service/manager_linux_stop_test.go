// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// installFakeSystemctl uses a real executable of its own as systemctl.
// It appends its arguments to a log file and exits with exitCode, so the stop
// path runs the real exec.Command code against a real process.
func installFakeSystemctl(t *testing.T, exitCode int) (logPath string) {
	t.Helper()
	logPath = filepath.Join(t.TempDir(), "calls.log")
	useFakeSystemctl(t, "echo \"$@\" >> "+logPath+"\nexit "+string(rune('0'+exitCode)))
	return logPath
}

func TestStop_RequiresElevation(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("covered by TestStop_NotInstalled when running as root")
	}
	err := New("/usr/bin/cfgms-steward").Stop()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "root privileges")
}

func TestStop_NotInstalled(t *testing.T) {
	logPath := installFakeSystemctl(t, 0)
	err := stopSystemdUnit(filepath.Join(t.TempDir(), "absent.service"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not installed")
	_, statErr := os.Stat(logPath)
	assert.True(t, os.IsNotExist(statErr), "systemctl must not be invoked for a missing unit")
}

func TestStop_StopsInstalledUnit(t *testing.T) {
	logPath := installFakeSystemctl(t, 0)
	unit := filepath.Join(t.TempDir(), "cfgms-steward.service")
	require.NoError(t, os.WriteFile(unit, []byte("[Unit]\n"), 0600))

	require.NoError(t, stopSystemdUnit(unit))

	data, err := os.ReadFile(logPath) //#nosec G304 -- test-owned temp path
	require.NoError(t, err)
	assert.Equal(t, "stop cfgms-steward", strings.TrimSpace(string(data)))
	assert.NotContains(t, string(data), "disable", "Stop must leave the service enabled")
}

func TestStop_SystemctlFailureIsReported(t *testing.T) {
	installFakeSystemctl(t, 1)
	unit := filepath.Join(t.TempDir(), "cfgms-steward.service")
	require.NoError(t, os.WriteFile(unit, []byte("[Unit]\n"), 0600))

	err := stopSystemdUnit(unit)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "systemctl stop")
}

func TestLinuxRegistrationTokenConfiguredFalseWithoutUnit(t *testing.T) {
	if _, err := os.Stat(linuxSystemdUnit); err == nil {
		t.Skip("a real cfgms-steward unit is installed on this host")
	}
	ok, err := New("/usr/bin/cfgms-steward").RegistrationTokenConfigured()
	require.NoError(t, err)
	assert.False(t, ok)
}

// useSystemctlOfAUnit makes systemctl answer is-enabled with state and log every
// other call to the file it returns.
func useSystemctlOfAUnit(t *testing.T, state string) (logPath string) {
	t.Helper()
	logPath = filepath.Join(t.TempDir(), "calls.log")
	useFakeSystemctl(t, `if [ "$1" = is-enabled ]; then echo `+state+`; exit 0; fi
echo "$@" >> "`+logPath+`"`)
	return logPath
}

// When the unit file cannot be deleted, the unit starts at the next boot as it did
// before.
func TestDisableAndRemoveUnit_KeepsTheStartOfAUnitThatStays(t *testing.T) {
	for state, want := range map[string]string{
		"enabled":  "disable cfgms-steward\nenable cfgms-steward",
		"disabled": "disable cfgms-steward",
	} {
		t.Run(state, func(t *testing.T) {
			logPath := useSystemctlOfAUnit(t, state)
			// A folder that is not empty stands for a file that cannot be deleted.
			unit := filepath.Join(t.TempDir(), "cfgms-steward.service")
			require.NoError(t, os.MkdirAll(filepath.Join(unit, "kept"), 0700))

			require.Error(t, disableAndRemoveUnit(unit))

			data, err := os.ReadFile(logPath) //#nosec G304 -- test-owned temp path
			require.NoError(t, err)
			assert.Equal(t, want, strings.TrimSpace(string(data)))
		})
	}
}

// A unit that can be neither deleted nor enabled again: the error says both.
func TestDisableAndRemoveUnit_ReportsAFailedEnable(t *testing.T) {
	useFakeSystemctl(t, `case "$1" in
is-enabled) echo enabled ;;
enable) echo unit is masked; exit 1 ;;
esac`)
	unit := filepath.Join(t.TempDir(), "cfgms-steward.service")
	require.NoError(t, os.MkdirAll(filepath.Join(unit, "kept"), 0700))

	err := disableAndRemoveUnit(unit)

	require.ErrorContains(t, err, "failed to remove systemd unit")
	assert.ErrorContains(t, err, "systemctl enable "+linuxServiceName+" failed")
	assert.ErrorContains(t, err, "unit is masked")
}

func TestDisableAndRemoveUnit_RemovesTheUnit(t *testing.T) {
	logPath := useSystemctlOfAUnit(t, "enabled")
	unit := filepath.Join(t.TempDir(), "cfgms-steward.service")
	require.NoError(t, os.WriteFile(unit, []byte("[Unit]\n"), 0600))

	require.NoError(t, disableAndRemoveUnit(unit))

	assert.NoFileExists(t, unit)
	data, err := os.ReadFile(logPath) //#nosec G304 -- test-owned temp path
	require.NoError(t, err)
	assert.Equal(t, "disable cfgms-steward", strings.TrimSpace(string(data)))
}
