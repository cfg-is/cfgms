// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// TestRemoveLauncherChangeFiles removes launchers/ and the incoming temp file
// and leaves the launcher at the fixed path and every other file alone.
func TestRemoveLauncherChangeFiles(t *testing.T) {
	root := t.TempDir()
	binDir := t.TempDir()
	p := launcherupdate.Paths{
		Root:         root,
		LauncherPath: filepath.Join(binDir, "cfgms-launcher"),
		LauncherName: "cfgms-steward-launcher",
	}
	staged, err := p.StagedPath("1.1.0")
	require.NoError(t, err)
	leftoverTemp := filepath.Join(binDir, p.IncomingTempPrefix()+"123456")
	unrelated := filepath.Join(binDir, ".cfgms-launcher.other-123")
	for _, f := range []string{staged, p.PreviousPath(), p.PendingPath(), p.CommitPath(), p.ResultPath(), p.GuardLockPath(),
		p.IncomingPath(), leftoverTemp, unrelated, p.LauncherPath, filepath.Join(root, "state.json")} {
		require.NoError(t, os.MkdirAll(filepath.Dir(f), 0o755))
		require.NoError(t, os.WriteFile(f, nil, 0o600))
	}

	require.NoError(t, removeLauncherChangeFiles(p))

	assert.NoDirExists(t, p.Dir())
	assert.NoFileExists(t, p.IncomingPath())
	assert.NoFileExists(t, leftoverTemp, "a temp file of an interrupted copy is removed")
	assert.FileExists(t, unrelated, "only names with the fixed temp prefix are removed")
	assert.FileExists(t, p.LauncherPath, "the launcher itself is removed by the caller")
	assert.FileExists(t, filepath.Join(root, "state.json"))

	require.NoError(t, removeLauncherChangeFiles(p), "nothing left to remove is not an error")
}

// TestCancelLauncherChange stops the guard first, then removes pending.json and
// nothing else; a guard that cannot be stopped leaves the change in place.
func TestCancelLauncherChange(t *testing.T) {
	p := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher")}
	pending := launcherupdate.Pending{Version: "1.1.0", SHA256: "a", PreviousSHA256: "b"}
	require.NoError(t, launcherupdate.WritePending(p, pending))
	require.NoError(t, launcherupdate.WriteResult(p, launcherupdate.Result{Version: "1.0.0", State: launcherupdate.StateCommitted}))

	stopErr := errors.New("guard unit refused to stop")
	err := cancelLauncherChange(p, func() error { return stopErr })
	require.ErrorIs(t, err, stopErr)
	got, err := launcherupdate.ReadPending(p)
	require.NoError(t, err)
	require.NotNil(t, got, "a change whose guard still runs stays pending")

	stopped := false
	require.NoError(t, cancelLauncherChange(p, func() error {
		got, err := launcherupdate.ReadPending(p)
		require.NoError(t, err)
		assert.NotNil(t, got, "the guard is stopped before pending.json goes")
		stopped = true
		return nil
	}))
	assert.True(t, stopped)
	got, err = launcherupdate.ReadPending(p)
	require.NoError(t, err)
	assert.Nil(t, got)
	result, err := launcherupdate.ReadResult(p)
	require.NoError(t, err)
	assert.NotNil(t, result, "the last result is kept")

	require.NoError(t, cancelLauncherChange(p, nil), "nothing pending and no guard is not an error")
}
