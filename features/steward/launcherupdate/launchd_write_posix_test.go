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

func TestWriteGuardPlist(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "launchers")
	path := filepath.Join(dir, "guard.plist")
	require.NoError(t, writeGuardPlist(path, []byte("one")))
	// A second write replaces an existing file, even one with a loose mode.
	require.NoError(t, os.Chmod(path, 0o666))
	require.NoError(t, writeGuardPlist(path, []byte("two")))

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

func TestWriteGuardPlistReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))
	path := filepath.Join(dir, "guard.plist")
	require.NoError(t, os.Symlink(target, path))
	require.NoError(t, writeGuardPlist(path, []byte("x")))
	b, _ := os.ReadFile(target)
	assert.Equal(t, "keep", string(b), "the symlink target is not written through")
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	assert.True(t, fi.Mode().IsRegular())
}
