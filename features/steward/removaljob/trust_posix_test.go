// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package removaljob

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

func TestStartRefusesAParentOthersCanChange(t *testing.T) {
	f := newStarter(t, smallProgram(t))
	require.NoError(t, os.Chmod(filepath.Dir(f.folder), 0o777)) //nolint:gosec // test: an untrusted parent

	_, _, err := f.s.Start(context.Background(), executionID)

	require.ErrorIs(t, err, detachedjob.ErrUntrustedDir)
	assert.NoDirExists(t, f.folder)
	assert.NoFileExists(t, f.job.registration())
}

func TestStartCreatesAMissingParentAndAPrivateFolder(t *testing.T) {
	f := newStarter(t, smallProgram(t))
	f.folder = filepath.Join(privateDir(t), "opt", "removal")
	f.s.Folder, f.job.folder = f.folder, f.folder
	f.holdsLock(t)

	_, _, err := f.s.Start(context.Background(), executionID)
	require.NoError(t, err)

	for path, mode := range map[string]os.FileMode{
		f.folder: 0o700, CopyPath(f.folder): 0o700, filepath.Join(f.folder, markerName): 0o600,
	} {
		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.Equal(t, mode, info.Mode().Perm(), path)
	}
}

func TestRunRefusesAFolderOthersCanChange(t *testing.T) {
	r := newRun(t)
	require.NoError(t, os.Chmod(r.folder, 0o777)) //nolint:gosec // test: an untrusted folder

	err := r.runner.Run(context.Background())

	require.ErrorIs(t, err, ErrNoRestart)
	require.ErrorIs(t, err, detachedjob.ErrUntrustedDir)
	assert.FileExists(t, filepath.Join(r.state, "program"))
	assert.FileExists(t, filepath.Join(r.state, "identity"))
}
