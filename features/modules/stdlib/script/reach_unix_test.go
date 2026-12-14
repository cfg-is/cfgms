// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package script

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCheckUserCanReach checks search permission along a real directory chain
// for the owner, a group member and another account.
func TestCheckUserCanReach(t *testing.T) {
	// Directly in /tmp, which everyone may search. os.TempDir() is not used: a CI
	// or container TMPDIR is often private (for example under a 0700 home), and
	// then no directory below it is reachable by another account.
	if info, statErr := os.Stat("/tmp"); statErr != nil || info.Mode().Perm()&0o001 == 0 {
		t.Skip("/tmp is not searchable by other accounts on this host")
	}
	top, err := os.MkdirTemp("/tmp", "cfgms-reach-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(top) })
	inner := filepath.Join(top, "inner")
	require.NoError(t, os.Mkdir(inner, 0o700))

	// The member is in top's actual group. That is not always the test
	// process's group: on macOS and the BSDs a new directory takes the group of
	// its parent (wheel for /private/tmp), not the creator's primary group.
	info, err := os.Stat(top)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.NotEqual(t, uint32(65533), st.Gid, "the stranger accounts below must not be in top's group")

	self := &ExecutionUser{UID: os.Geteuid(), GID: os.Getegid()}
	other := &ExecutionUser{UID: 65533, GID: 65533}
	member := &ExecutionUser{UID: 65533, GID: 65533, Groups: []uint32{st.Gid}}

	require.NoError(t, os.Chmod(top, 0o700))
	assert.NoError(t, CheckUserCanReach(inner, self), "the owner may search its own 0700 directories")
	assert.Error(t, CheckUserCanReach(inner, other))

	require.NoError(t, os.Chmod(top, 0o710)) // #nosec G302 -- test chain
	assert.NoError(t, CheckUserCanReach(top, member), "a member of the group may search a 0710 directory")
	assert.Error(t, CheckUserCanReach(top, other))

	require.NoError(t, os.Chmod(top, 0o711)) // #nosec G302 -- test chain
	assert.NoError(t, CheckUserCanReach(top, other), "anyone may search a 0711 directory")
	assert.Error(t, CheckUserCanReach(inner, other), "but not a 0700 directory below it")

	assert.Error(t, CheckUserCanReach(top, nil))
}
