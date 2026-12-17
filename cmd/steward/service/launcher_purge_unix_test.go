// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build linux || darwin

package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// TestPurgeLauncherInstall removes the launcher, the whole root, the incoming
// temp file next to the launcher and the legacy binary, and nothing else in
// the launcher's directory.
func TestPurgeLauncherInstall(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cfgms")
	binDir := t.TempDir()
	launcher := filepath.Join(binDir, "cfgms-launcher")
	legacy := filepath.Join(binDir, "cfgms-steward")
	other := filepath.Join(binDir, "unrelated-tool")
	p := launcherupdate.Paths{Root: root, LauncherPath: launcher, LauncherName: "cfgms-steward-launcher"}
	for _, f := range []string{launcher, legacy, other, p.IncomingPath(), p.PendingPath(),
		filepath.Join(root, "versions", "v1", "cfgms-steward"), filepath.Join(root, "state.json")} {
		require.NoError(t, os.MkdirAll(filepath.Dir(f), 0o755))
		require.NoError(t, os.WriteFile(f, nil, 0o600))
	}

	require.NoError(t, purgeLauncherInstall(launcher, root, legacy))

	assert.NoFileExists(t, launcher)
	assert.NoDirExists(t, root)
	assert.NoFileExists(t, p.IncomingPath())
	assert.NoFileExists(t, legacy)
	assert.FileExists(t, other)

	require.NoError(t, purgeLauncherInstall(launcher, root, legacy), "a second purge finds nothing and is not an error")
}
