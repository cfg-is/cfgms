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

// TestCancelLauncherChange_GuardNotStopped_KeepsChange: a guard that cannot
// be stopped still owns the change; nothing is touched and the error is
// returned. (The restore itself, which needs a trusted launcher root, is
// tested in launcher_purge_posix_test.go.)
func TestCancelLauncherChange_GuardNotStopped_KeepsChange(t *testing.T) {
	p := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
	require.NoError(t, os.WriteFile(p.LauncherPath, []byte("new launcher"), 0o755)) //nolint:gosec // test executable fixture
	require.NoError(t, launcherupdate.WritePending(p, launcherupdate.Pending{Version: "1.1.0", SHA256: "a", PreviousSHA256: "b"}))

	stopErr := errors.New("guard unit refused to stop")
	require.ErrorIs(t, cancelLauncherChange(p, func() error { return stopErr }), stopErr)
	got, err := launcherupdate.ReadPending(p)
	require.NoError(t, err)
	require.NotNil(t, got, "a change whose guard still runs stays pending")
	data, err := os.ReadFile(p.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, []byte("new launcher"), data, "a change whose guard still runs keeps its launcher")

	empty := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher")}
	require.NoError(t, cancelLauncherChange(empty, nil), "nothing pending and no guard is not an error")
}

// TestStopServiceThenCancelLauncherChange_InstallFailureStartsServiceAgain:
// an install whose cancel fails starts the steward service it stopped, so the
// old steward keeps running; a failed start is reported with the cancel
// error. An uninstall (no start function) leaves the service stopped.
func TestStopServiceThenCancelLauncherChange_InstallFailureStartsServiceAgain(t *testing.T) {
	p := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher")}
	var steps []string
	stopService := func() { steps = append(steps, "stop service") }
	stopErr := errors.New("guard unit refused to stop")
	stopGuard := func() error { steps = append(steps, "stop guard"); return stopErr }

	err := stopServiceThenCancelLauncherChange(stopService, func() error { steps = append(steps, "start service"); return nil }, p, stopGuard)
	require.ErrorIs(t, err, stopErr)
	assert.Equal(t, []string{"stop service", "stop guard", "start service"}, steps)

	steps = nil
	startErr := errors.New("unit failed to start")
	err = stopServiceThenCancelLauncherChange(stopService, func() error { steps = append(steps, "start service"); return startErr }, p, stopGuard)
	require.ErrorIs(t, err, stopErr)
	require.ErrorIs(t, err, startErr)
	assert.Equal(t, []string{"stop service", "stop guard", "start service"}, steps)

	steps = nil
	err = stopServiceThenCancelLauncherChange(stopService, nil, p, stopGuard)
	require.ErrorIs(t, err, stopErr)
	assert.Equal(t, []string{"stop service", "stop guard"}, steps, "uninstall leaves the service stopped")
}
