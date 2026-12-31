// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsSchtasksPath(t *testing.T) {
	sysDir, err := windows.GetSystemDirectory()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(sysDir, "schtasks.exe"), schtasksPath())
	require.NoError(t, requireRegularFile(schtasksPath()))
	require.NoError(t, Job{}.Available())
}

// TestWindowsCheckTrustedFile_DirectoryOrMissingIsRefused: a directory, or a
// path with nothing behind it, is no trusted executable.
func TestWindowsCheckTrustedFile_DirectoryOrMissingIsRefused(t *testing.T) {
	require.ErrorIs(t, CheckTrustedFile(t.TempDir()), ErrUntrustedDir)
	require.ErrorIs(t, CheckTrustedFile(filepath.Join(t.TempDir(), "missing.exe")), ErrUntrustedDir)
}

func TestWindowsCheckTrustedDir_FileIsNotADirectory(t *testing.T) {
	f := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(f, nil, 0o600))
	require.ErrorIs(t, CheckTrustedDir(f), ErrUntrustedDir)
	require.ErrorIs(t, CheckTrustedDir(filepath.Join(t.TempDir(), "missing")), ErrUntrustedDir)
}

// TestSplitTaskName: a task path splits into its Task Scheduler folder and
// its name; a task at the root is in folder \.
func TestSplitTaskName(t *testing.T) {
	for in, want := range map[string][2]string{
		`\CFGMS\LauncherGuard`:        {`\CFGMS`, "LauncherGuard"},
		`\CFGMSLauncherGuardTest_1_2`: {`\`, "CFGMSLauncherGuardTest_1_2"},
		`\A\B\C`:                      {`\A\B`, "C"},
		`NoFolder`:                    {`\`, "NoFolder"},
	} {
		folder, name := splitTaskName(in)
		assert.Equal(t, want, [2]string{folder, name}, in)
	}
}
