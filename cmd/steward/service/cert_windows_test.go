// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWriteCACertKeepsTheFileWhenItCannotBeReplaced(t *testing.T) {
	destPath := filepath.Join(t.TempDir(), "controller-ca.crt")
	present, _ := generateTestCACert(t)
	next, _ := generateTestCACert(t)
	require.NoError(t, writeCACert(present, destPath))

	release := holdOpen(t, destPath)
	writeErr := writeCACert(next, destPath)
	release()
	require.Error(t, writeErr)

	requireOnlyCACert(t, destPath, present)
	require.NoError(t, writeCACert(next, destPath))
	requireOnlyCACert(t, destPath, next)
}

func TestWriteCACertKeepsAWritableFileWritableWhenItCannotBeReplaced(t *testing.T) {
	destPath := filepath.Join(t.TempDir(), "controller-ca.crt")
	next, _ := generateTestCACert(t)
	require.NoError(t, os.WriteFile(destPath, []byte("present"), 0o600))

	release := holdOpen(t, destPath)
	writeErr := writeCACert(next, destPath)
	release()
	require.Error(t, writeErr)

	info, err := os.Stat(destPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o666), info.Mode().Perm())
	require.NoError(t, writeCACert(next, destPath))
	requireOnlyCACert(t, destPath, next)
}

// holdOpen opens path with a share mode that lets no other handle rename over it.
func holdOpen(t *testing.T, path string) (release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	require.NoError(t, err)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	require.NoError(t, err)
	return func() { require.NoError(t, windows.CloseHandle(h)) }
}
