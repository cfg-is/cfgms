// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package config

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A folder without the read right takes the new file, but cannot be opened to
// sync it.
func TestFenceRatchet_SaveWritesAgainAfterAFailedDirectorySync(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a folder without the read right, so its sync does not fail")
	}
	dir := t.TempDir()
	r := NewFenceRatchet(dir)
	require.NoError(t, os.Chmod(dir, 0o300))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	require.ErrorContains(t, r.Save(true, 9), "sync fence ratchet dir")
	require.NoError(t, os.Chmod(dir, 0o700))

	past := time.Now().Add(-time.Hour)
	writtenAgain := func() bool {
		require.NoError(t, os.Chtimes(r.filePath(), past, past))
		require.NoError(t, r.Save(true, 9))
		info, err := os.Stat(r.filePath())
		require.NoError(t, err)
		return time.Since(info.ModTime()) < 30*time.Minute
	}
	assert.True(t, writtenAgain(), "the term is not durable yet")
	assert.False(t, writtenAgain(), "the term is durable now")
}
