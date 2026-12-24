// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package testutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// MakeDirLink links link to the directory target. On Windows it creates a
// junction, which needs no privilege, unlike a symbolic link.
func MakeDirLink(t *testing.T, target, link string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput() // #nosec G204 -- test helper; both paths come from the calling test
		require.NoError(t, err, string(out))
		return
	}
	require.NoError(t, os.Symlink(target, link))
}

// MakeDanglingLink links link to a directory that is then removed.
func MakeDanglingLink(t *testing.T, link string) {
	t.Helper()
	target := filepath.Join(t.TempDir(), "not-mounted")
	require.NoError(t, os.Mkdir(target, 0o750))
	MakeDirLink(t, target, link)
	require.NoError(t, os.Remove(target))
}
