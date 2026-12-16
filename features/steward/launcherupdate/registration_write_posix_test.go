// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteRegistrationFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "launchers")
	path := filepath.Join(dir, "guard.plist")
	require.NoError(t, writeRegistrationFile(path, []byte("one")))
	// A second write replaces an existing file, even one with a loose mode.
	require.NoError(t, os.Chmod(path, 0o666))
	require.NoError(t, writeRegistrationFile(path, []byte("two")))

	b, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "two", string(b))
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), fi.Mode().Perm())
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, left, 1, "no temp file left behind")
}

func TestWriteRegistrationFileReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))
	path := filepath.Join(dir, "guard.plist")
	require.NoError(t, os.Symlink(target, path))
	require.NoError(t, writeRegistrationFile(path, []byte("x")))
	b, _ := os.ReadFile(target)
	assert.Equal(t, "keep", string(b), "the symlink target is not written through")
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	assert.True(t, fi.Mode().IsRegular())
}

// TestWriteRegistrationFile_TempPrefix: the temp file is named with the fixed
// prefix removeRegistrationTemps looks for.
func TestWriteRegistrationFile_TempPrefix(t *testing.T) {
	assert.Equal(t, ".cfgms-launcher-guard-", registrationTempPrefix)
}

// TestRemoveRegistrationTemps: temp files an interrupted write left in the
// registration directory are removed; nothing else is, and a missing
// directory is not an error.
func TestRemoveRegistrationTemps(t *testing.T) {
	dir := t.TempDir()
	leftover := filepath.Join(dir, registrationTempPrefix+"123")
	require.NoError(t, os.WriteFile(leftover, []byte("partial"), 0o600))
	keep := []string{filepath.Join(dir, "cfgms-launcher-guard.service"), filepath.Join(dir, "other.service"), filepath.Join(dir, ".cfgms-other")}
	for _, k := range keep {
		require.NoError(t, os.WriteFile(k, nil, 0o600))
	}
	subdir := filepath.Join(dir, registrationTempPrefix+"dir")
	require.NoError(t, os.Mkdir(subdir, 0o755))

	require.NoError(t, removeRegistrationTemps(dir))
	assert.NoFileExists(t, leftover)
	for _, k := range keep {
		assert.FileExists(t, k)
	}
	assert.DirExists(t, subdir, "only regular files and links are removed")
	require.NoError(t, removeRegistrationTemps(filepath.Join(dir, "missing")))
}

// TestSyncDir: the registration directory is synced after the rename.
func TestSyncDir(t *testing.T) {
	require.NoError(t, syncDir(t.TempDir()))
	require.Error(t, syncDir(filepath.Join(t.TempDir(), "missing")))
}
