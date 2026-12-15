// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewStagingDir_CreatesPopulatesAndRemoves proves the directory is a new,
// private entry of the staging base named from the pattern, that populate runs
// on it before it is returned, and that remove deletes it with its contents.
func TestNewStagingDir_CreatesPopulatesAndRemoves(t *testing.T) {
	base := newTestStagingBase(t)

	var populated string
	dir, remove, err := newStagingDir(base, "cfgms-test-*", nil, func(d string) error {
		populated = d
		return os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o600)
	})
	require.NoError(t, err)
	require.NotNil(t, remove)
	assert.Equal(t, dir, populated, "populate must run on the returned directory")
	assert.True(t, strings.EqualFold(filepath.Dir(dir), filepath.Clean(base)), "%q must be directly in the staging base %q", dir, base)
	assert.True(t, strings.HasPrefix(filepath.Base(dir), "cfgms-test-"), dir)

	info, err := os.Lstat(dir)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the staging directory must be private to the steward user")
	}
	require.FileExists(t, filepath.Join(dir, "f"))

	remove()
	_, err = os.Lstat(dir)
	assert.True(t, os.IsNotExist(err), "remove must delete %q and its contents", dir)
	remove() // a second call is harmless
}

// TestNewStagingDir_PopulateErrorRemovesDir proves a failing populate leaves
// nothing behind and returns the error.
func TestNewStagingDir_PopulateErrorRemovesDir(t *testing.T) {
	base := newTestStagingBase(t)
	boom := errors.New("boom")

	dir, remove, err := newStagingDir(base, "cfgms-test-*", nil, func(d string) error {
		require.NoError(t, os.WriteFile(filepath.Join(d, "partial"), []byte("x"), 0o600))
		return boom
	})
	require.ErrorIs(t, err, boom)
	assert.Empty(t, dir)
	require.NotNil(t, remove, "a no-op remove is returned even on error")
	remove()
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries, "a failed populate must leave nothing in the staging base")
}

// TestNewStagingDir_MissingBase proves a base that cannot hold the directory is
// an error, not a directory somewhere else.
func TestNewStagingDir_MissingBase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("on Windows EnsureAdminOnlyDir creates a missing base; covered by the staging tests that use the real base")
	}
	base := filepath.Join(t.TempDir(), "missing")
	called := false
	dir, remove, err := newStagingDir(base, "cfgms-test-*", nil, func(string) error { called = true; return nil })
	require.Error(t, err)
	assert.Empty(t, dir)
	assert.False(t, called, "populate must not run when no directory was created")
	remove()
}

// TestNewStagingDir_SharedContract proves, on every platform, the contract of
// a staging directory shared with a logged_in_user account: it is a new
// directory inside the base (directly in it on Unix, in this process's
// subdirectory on Windows), populate runs on it before it is returned, the account can read
// everything in it and change nothing (assertUserReadOnly), and remove deletes
// it.
func TestNewStagingDir_SharedContract(t *testing.T) {
	base, runAs := sharedStagingFixture(t)

	dir, remove, err := newStagingDir(base, "cfgms-test-*", runAs, func(d string) error {
		if err := os.Mkdir(filepath.Join(d, "Module"), 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(d, "Module", "m.psm1"), []byte("x"), 0o600)
	})
	require.NoError(t, err)
	rel, err := filepath.Rel(filepath.Clean(base), dir)
	require.NoError(t, err)
	assert.False(t, rel == "." || strings.HasPrefix(rel, ".."), "%q must be a new directory inside the staging base %q", dir, base)
	for _, p := range []string{dir, filepath.Join(dir, "Module"), filepath.Join(dir, "Module", "m.psm1")} {
		assertUserReadOnly(t, p, runAs)
	}

	remove()
	_, err = os.Lstat(dir)
	assert.True(t, os.IsNotExist(err), "remove must delete %q and its contents", dir)
	remove() // a second call is harmless
}
