// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package script

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewStagingDir_SharedWithUser proves a staging directory for a
// logged_in_user script is shared once populate has written it: directories
// stay the steward's with mode 0755, files become the user's and read-only
// (0500 with an owner execute bit, else 0400).
func TestNewStagingDir_SharedWithUser(t *testing.T) {
	base := reachableBase(t)
	runAs := shareTestUser(t)

	dir, remove, err := newStagingDir(base, "cfgms-test-*", runAs, func(d string) error {
		require.NoError(t, os.WriteFile(filepath.Join(d, "tool"), []byte("#!/bin/sh\n"), 0o700))
		require.NoError(t, os.Mkdir(filepath.Join(d, "Module"), 0o700))
		return os.WriteFile(filepath.Join(d, "Module", "m.psm1"), []byte("x"), 0o600)
	})
	require.NoError(t, err)
	defer remove()

	steward, user := uint32(os.Geteuid()), uint32(runAs.UID)
	for path, want := range map[string]struct {
		owner uint32
		mode  os.FileMode
	}{
		dir:                                    {steward, 0o755},
		filepath.Join(dir, "Module"):           {steward, 0o755},
		filepath.Join(dir, "tool"):             {user, 0o500},
		filepath.Join(dir, "Module", "m.psm1"): {user, 0o400},
	} {
		owner, mode := statOwner(t, path)
		assert.Equal(t, want.mode, mode, "mode of %s", path)
		assert.Equal(t, want.owner, owner, "owner of %s", path)
	}
}

// TestNewStagingDir_SharedWithUser_RefusesLinks proves populate output other
// than plain directories and regular files is refused, and nothing is left.
func TestNewStagingDir_SharedWithUser_RefusesLinks(t *testing.T) {
	base := reachableBase(t)
	runAs := shareTestUser(t)
	dir, remove, err := newStagingDir(base, "cfgms-test-*", runAs, func(d string) error {
		return os.Symlink("/etc/passwd", filepath.Join(d, "link"))
	})
	require.Error(t, err)
	assert.Empty(t, dir)
	remove()
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestNewStagingDir_SharedWithUser_ForeignUserFails proves an account the
// steward process may not give files to, or that cannot reach the base, fails
// the call and leaves nothing behind.
func TestNewStagingDir_SharedWithUser_ForeignUserFails(t *testing.T) {
	stranger := &ExecutionUser{Name: "stranger", UID: 65533, GID: 65533}
	bases := map[string]string{"unreachable": t.TempDir()}
	if os.Geteuid() != 0 {
		bases["not ours to give"] = reachableBase(t)
	}
	for name, base := range bases {
		t.Run(name, func(t *testing.T) {
			dir, remove, err := newStagingDir(base, "cfgms-test-*", stranger, func(d string) error {
				return os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o600)
			})
			require.Error(t, err)
			assert.Empty(t, dir)
			remove()
			entries, err := os.ReadDir(base)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
}

// sharedStagingFixture returns a staging base and a logged_in_user account
// for the cross-platform shared-directory contract test.
func sharedStagingFixture(t *testing.T) (string, *ExecutionUser) {
	t.Helper()
	return reachableBase(t), shareTestUser(t)
}

// assertUserReadOnly asserts that runAs can read path but not change it: a
// directory stays the steward's with mode 0755, a file (written without an
// execute bit) is runAs's with mode 0400.
func assertUserReadOnly(t *testing.T, path string, runAs *ExecutionUser) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	owner, mode := statOwner(t, path)
	if info.IsDir() {
		assert.Equal(t, uint32(os.Geteuid()), owner, "owner of %s", path)
		assert.Equal(t, os.FileMode(0o755), mode, "mode of %s", path)
		return
	}
	assert.Equal(t, uint32(runAs.UID), owner, "owner of %s", path)
	assert.Equal(t, os.FileMode(0o400), mode, "mode of %s", path)
}
