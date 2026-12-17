// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Cancelling a pending launcher change restores the previous launcher only on
// a trusted launcher root (launcherupdate.CancelPending checks it). These are
// the POSIX helpers the all-OS tests (launcher_purge_test.go,
// launcher_install_test.go) build such a root with; the Windows ones are in
// launcher_purge_windows_test.go.

//go:build !windows

package service

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// trustLauncherDirs creates the launcher root, versions/, launchers/ and
// launchers/previous/ of p and makes them pass the trust check: mode 0755
// whatever the umask (they are owned by the test's uid already).
func trustLauncherDirs(t *testing.T, p launcherupdate.Paths) {
	t.Helper()
	for _, dir := range launcherTrustedDirs(p) {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.Chmod(dir, 0o755)) //nolint:gosec // test: the trusted-dir check requires 0755 directories
	}
}

// untrustLauncherDir makes dir, one of launcherTrustedDirs, fail the trust
// check: group-writable.
func untrustLauncherDir(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.Chmod(dir, 0o775)) //nolint:gosec // test: a group-writable launcher directory
}
