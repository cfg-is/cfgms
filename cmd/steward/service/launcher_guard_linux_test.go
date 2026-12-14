// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGuardStopResult: a guard unit that is not loaded is already stopped;
// any other systemctl failure is reported.
func TestGuardStopResult(t *testing.T) {
	exit5 := errors.New("exit status 5")
	assert.NoError(t, guardStopResult(nil, nil))
	assert.NoError(t, guardStopResult([]byte("Failed to stop cfgms-launcher-guard.service: Unit cfgms-launcher-guard.service not loaded.\n"), exit5))
	err := guardStopResult([]byte("Failed to connect to bus: No such file or directory"), errors.New("exit status 1"))
	assert.ErrorContains(t, err, "Failed to connect to bus")
}

func TestLinuxLauncherChangePaths(t *testing.T) {
	p := linuxLauncherChangePaths()
	assert.Equal(t, "/opt/cfgms/launchers/pending.json", p.PendingPath())
	assert.Equal(t, "/usr/local/bin/.cfgms-launcher.incoming", p.IncomingPath())
	assert.Equal(t, "cfgms-launcher-guard.service", linuxLauncherGuardUnit)
}

func TestRemoveSystemdUnitFile(t *testing.T) {
	unit := filepath.Join(t.TempDir(), "cfgms-steward.service")
	require.NoError(t, os.WriteFile(unit, []byte("[Unit]\n"), 0o600))
	require.NoError(t, removeSystemdUnitFile(unit))
	assert.NoFileExists(t, unit)
	require.NoError(t, removeSystemdUnitFile(unit), "a missing unit file is not an error")
}
