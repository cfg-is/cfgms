// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

func TestLinuxLauncherChangePaths(t *testing.T) {
	p := linuxLauncherChangePaths()
	assert.Equal(t, "/opt/cfgms/launchers/pending.json", p.PendingPath())
	assert.Equal(t, "/usr/local/bin/.cfgms-launcher.incoming", p.IncomingPath())
	assert.Equal(t, "/opt/cfgms/launchers/previous/cfgms-steward-launcher", p.PreviousPath(),
		"a cancel restores the previous launcher file, not the launchers/previous directory")
	assert.Equal(t, launcherupdate.DefaultPaths(), p, "install uses the paths the steward places launchers with")
}

func TestRemoveSystemdUnitFile(t *testing.T) {
	unit := filepath.Join(t.TempDir(), "cfgms-steward.service")
	require.NoError(t, os.WriteFile(unit, []byte("[Unit]\n"), 0o600))
	require.NoError(t, removeSystemdUnitFile(unit))
	assert.NoFileExists(t, unit)
	require.NoError(t, removeSystemdUnitFile(unit), "a missing unit file is not an error")
}

// TestLinuxServiceRunning: a steward that crash-loops (systemd restarting it)
// reports "activating", which counts as running for the restart decision of
// a failed install.
func TestLinuxServiceRunning(t *testing.T) {
	for state, want := range map[string]bool{
		"active\n": true, "activating\n": true, "reloading\n": true,
		"inactive\n": false, "failed\n": false, "deactivating\n": false, "": false,
	} {
		assert.Equal(t, want, linuxServiceStateRunning(state), "state %q", state)
	}
}
