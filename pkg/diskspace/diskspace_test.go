// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package diskspace

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOf_ReportsTheFileSystemOfTheDirectory(t *testing.T) {
	u, err := Of(t.TempDir())
	require.NoError(t, err)
	assert.NotZero(t, u.Total)
	assert.NotZero(t, u.Available, "the test could not have made its directory")
	assert.LessOrEqual(t, u.Available, u.Total)
	assert.LessOrEqual(t, u.Used, u.Total)
	assert.Greater(t, u.UsedPercent(), 0.0)
	assert.LessOrEqual(t, u.UsedPercent(), 100.0)
}

func TestOf_MissingDirectoryIsAnError(t *testing.T) {
	_, err := Of(filepath.Join(t.TempDir(), "missing", "dir"))
	assert.Error(t, err)
}

func TestUsedPercent(t *testing.T) {
	assert.InDelta(t, 25.0, Usage{Total: 400, Used: 100}.UsedPercent(), 0.001)
	assert.Zero(t, Usage{}.UsedPercent(), "a file system without a size")
}

func TestSameVolume(t *testing.T) {
	dir := t.TempDir()
	same, err := SameVolume(dir, filepath.Dir(dir))
	require.NoError(t, err)
	assert.True(t, same)
}
