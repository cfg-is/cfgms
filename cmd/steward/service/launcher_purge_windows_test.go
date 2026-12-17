// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Cancelling a pending launcher change restores the previous launcher only on
// a trusted launcher root (launcherupdate.CancelPending checks it). These are
// the Windows helpers the all-OS tests (launcher_purge_test.go,
// launcher_install_test.go) build such a root with; the POSIX ones are in
// launcher_purge_posix_test.go.

//go:build windows

package service

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// trustedLauncherDirSDDL is the ACL the steward gives launchers\ and
// launchers\previous\: full control for SYSTEM and Administrators only, which
// everything below inherits. The launcher root and versions\ pass with it too.
const trustedLauncherDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// trustLauncherDirs creates the launcher root, versions\, launchers\ and
// launchers\previous\ of p and makes them pass the trust check: owner
// BUILTIN\Administrators and a protected SYSTEM and Administrators DACL. A
// directory the test creates is owned by the test account (on a CI runner the
// runner account), so the owner is set explicitly; that needs an elevated
// token, and the test is skipped without one.
func trustLauncherDirs(t *testing.T, p launcherupdate.Paths) {
	t.Helper()
	requireElevatedToken(t, "a trusted launcher root is owned by BUILTIN\\Administrators, which needs SeRestorePrivilege to set")
	for _, dir := range launcherTrustedDirs(p) {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		setOwnerWithRestorePrivilege(t, dir, sidAdministrators)
		setDACLFromSDDL(t, dir, trustedLauncherDirSDDL, true)
	}
}

// untrustLauncherDir makes dir, one of launcherTrustedDirs, fail the trust
// check: a read grant for BUILTIN\Users, which launchers\ and
// launchers\previous\ (private to SYSTEM and Administrators) may not have.
func untrustLauncherDir(t *testing.T, dir string) {
	t.Helper()
	setDACLFromSDDL(t, dir, trustedLauncherDirSDDL+"(A;OICI;FR;;;BU)", true)
}
