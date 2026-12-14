// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package client

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// trustedLauncherRoot creates root and root/versions the way an install leaves
// them, so they pass the launcher guard's trusted-directory check: owned by
// this process and mode 0755 whatever the umask.
func trustedLauncherRoot(t *testing.T, root string) {
	t.Helper()
	trustedLauncherDirs(t, root, filepath.Join(root, "versions"))
}

// trustedLauncherDirs creates each dir the way the steward leaves the
// directories the guard checks: owned by this process and mode 0755.
func trustedLauncherDirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.Chmod(dir, 0o755)) //nolint:gosec // test: the guard requires 0755 directories
	}
}
