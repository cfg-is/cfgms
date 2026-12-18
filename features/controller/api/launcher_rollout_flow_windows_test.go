// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// trustedFlowLauncherRoot creates root and root\versions the way an install under
// Program Files leaves them, so they pass the launcher guard's trusted-directory
// check: owner Administrators and a protected DACL for SYSTEM and Administrators.
// Setting Administrators as owner needs an elevated token; the Windows CI legs run
// elevated.
//
//duplication:justified features/steward/client/launcher_trust_windows_test.go -- trustedLauncherDirs is a _test.go helper of another package, which cannot be imported
func trustedFlowLauncherRoot(t *testing.T, root string) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("skipping: the launcher guard trusts only an Administrators-owned launcher root, which needs an elevated test process")
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	for _, dir := range []string{root, filepath.Join(root, "versions")} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner, nil, dacl, nil))
	}
}
