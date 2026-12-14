// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// trustedLauncherRoot creates root and root\versions the way an install under
// Program Files leaves them, so they pass the launcher guard's
// trusted-directory check: owner Administrators and a protected DACL for
// SYSTEM and Administrators. Setting Administrators as owner needs an
// elevated token; the Windows CI legs run elevated.
// The SDDL matches trustedDirSDDL in
// features/steward/launcherupdate/trust_windows_test.go (test files cannot be
// shared across packages).
func trustedLauncherRoot(t *testing.T, root string) {
	t.Helper()
	// On GitHub Actions a failure is also printed as a workflow error
	// command, so the check's annotations name it (same as ciReportOnFailure in
	// features/steward/launcherupdate/ci_annotate_windows_test.go).
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Cleanup(func() {
			if t.Failed() {
				fmt.Printf("::error title=%s::%s failed\n", strings.NewReplacer(":", "%3A", ",", "%2C", "%", "%25").Replace(t.Name()), strings.ReplaceAll(t.Name(), "%", "%25"))
			}
		})
	}
	trustedLauncherDirs(t, root, filepath.Join(root, "versions"))
}

// trustedLauncherDirs creates each dir with the owner and protected DACL the
// guard's trusted-directory check accepts (SYSTEM and Administrators). A
// directory takes its owner from the creating token, so one the test creates
// is owned by the runner account until this sets it.
func trustedLauncherDirs(t *testing.T, dirs ...string) {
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
	for _, dir := range dirs {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner, nil, dacl, nil))
	}
}
