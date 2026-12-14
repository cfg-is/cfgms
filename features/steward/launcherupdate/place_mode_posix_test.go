// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A permissive umask must not leave launchers/ or launchers/previous/ group
// writable: the guard refuses to act on such a directory (ErrUntrustedDir), so
// the change could never be finished.
func TestPlace_LauncherDirsEndAt0755(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	require.NoError(t, os.MkdirAll(filepath.Dir(f.p.PreviousPath()), 0o755))
	require.NoError(t, os.Chmod(f.p.Dir(), 0o775))
	require.NoError(t, os.Chmod(filepath.Dir(f.p.PreviousPath()), 0o777))

	require.NoError(t, Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow))

	for _, dir := range []string{f.p.Dir(), filepath.Dir(f.p.PreviousPath())} {
		info, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), dir)
	}
	require.NoError(t, checkTrustedDirs(f.p))
}

// A launcher root that another account could change is refused before anything
// is staged: the fixed path keeps the running launcher and no change is pending.
func TestPlace_RefusesGroupWritableRoot(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	require.NoError(t, os.Chmod(f.p.Root, 0o775))

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrUntrustedDir)

	fixed, readErr := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, readErr)
	assert.Equal(t, f.oldBytes, fixed)
	assert.NoFileExists(t, f.p.PendingPath())
	staged, pathErr := f.p.StagedPath("v1.1.0")
	require.NoError(t, pathErr)
	assert.NoFileExists(t, staged)
	assert.NoFileExists(t, f.p.PreviousPath())
	assert.Empty(t, sp.spawned())
}

// launchers/<version>/ ends at 0755 whatever mode it had or the umask gives it.
func TestPlace_VersionDirEndsAt0755(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	versionDir, err := f.p.VersionDir("v1.1.0")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(versionDir, 0o755))
	require.NoError(t, os.Chmod(versionDir, 0o777))

	require.NoError(t, Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow))

	info, err := os.Stat(versionDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
}
