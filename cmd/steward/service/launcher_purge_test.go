// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// launcherTrustedDirs are the directories launcherupdate.CancelPending
// requires trusted: the launcher root, versions/, launchers/ and
// launchers/previous/.
func launcherTrustedDirs(p launcherupdate.Paths) []string {
	return []string{p.Root, filepath.Join(p.Root, "versions"), p.Dir(), filepath.Dir(p.PreviousPath())}
}

// placedLauncherChange leaves real files as a launcher change leaves them
// after the move, on a trusted launcher root (trustLauncherDirs: mode 0755 on
// POSIX, owner Administrators and a SYSTEM and Administrators ACL on Windows,
// which needs an elevated test): the new launcher at the fixed path, the old
// one under launchers/previous/ and pending.json with both SHA-256s.
func placedLauncherChange(t *testing.T) (p launcherupdate.Paths, newBytes, oldBytes []byte) {
	t.Helper()
	p = launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
	newBytes, oldBytes = []byte("new launcher"), []byte("old launcher")
	require.NoError(t, os.WriteFile(p.LauncherPath, newBytes, 0o755)) //nolint:gosec // test executable fixture
	trustLauncherDirs(t, p)
	require.NoError(t, os.WriteFile(p.PreviousPath(), oldBytes, 0o755)) //nolint:gosec // test executable fixture
	require.NoError(t, launcherupdate.WritePending(p, launcherupdate.Pending{
		Version: "1.1.0", SHA256: sha256Hex(newBytes), PreviousVersion: "1.0.0", PreviousSHA256: sha256Hex(oldBytes), PlacedAt: time.Now(),
	}))
	return p, newBytes, oldBytes
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func readFixed(t *testing.T, p launcherupdate.Paths) []byte {
	t.Helper()
	data, err := os.ReadFile(p.LauncherPath)
	require.NoError(t, err)
	return data
}

// cancelOnly is stopServiceThenCancelLauncherChange without a service: it
// stops the guard (stopGuard) and cancels the change.
func cancelOnly(p launcherupdate.Paths, stopGuard func() error) error {
	return stopServiceThenCancelLauncherChange(func() {}, nil, p, stopGuard)
}

// TestRemoveLauncherChangeFiles removes launchers/, the launcher's log and the incoming temp file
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
		filepath.Join(p.LogDir(), "0000000000000001.log"), p.IncomingPath(), leftoverTemp, unrelated, p.LauncherPath, filepath.Join(root, "state.json")} {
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
// returned. This needs no trusted launcher root, so it runs unelevated on
// Windows too; the restore itself is TestCancelLauncherChange.
func TestCancelLauncherChange_GuardNotStopped_KeepsChange(t *testing.T) {
	p := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
	require.NoError(t, os.WriteFile(p.LauncherPath, []byte("new launcher"), 0o755)) //nolint:gosec // test executable fixture
	require.NoError(t, launcherupdate.WritePending(p, launcherupdate.Pending{Version: "1.1.0", SHA256: "a", PreviousSHA256: "b"}))

	stopErr := errors.New("guard unit refused to stop")
	require.ErrorIs(t, cancelOnly(p, func() error { return stopErr }), stopErr)
	got, err := launcherupdate.ReadPending(p)
	require.NoError(t, err)
	require.NotNil(t, got, "a change whose guard still runs stays pending")
	data, err := os.ReadFile(p.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, []byte("new launcher"), data, "a change whose guard still runs keeps its launcher")

	empty := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher")}
	require.NoError(t, cancelOnly(empty, nil), "nothing pending and no guard is not an error")
}

// TestCancelLauncherChange stops the guard first, then puts the previous
// launcher back at the fixed path and removes pending.json, and nothing else;
// a guard that cannot be stopped leaves the change in place.
func TestCancelLauncherChange(t *testing.T) {
	p, newBytes, oldBytes := placedLauncherChange(t)
	require.NoError(t, launcherupdate.WriteResult(p, launcherupdate.Result{Version: "1.0.0", State: launcherupdate.StateCommitted}))

	stopErr := errors.New("guard unit refused to stop")
	err := cancelOnly(p, func() error { return stopErr })
	require.ErrorIs(t, err, stopErr)
	got, err := launcherupdate.ReadPending(p)
	require.NoError(t, err)
	require.NotNil(t, got, "a change whose guard still runs stays pending")
	assert.Equal(t, newBytes, readFixed(t, p), "a change whose guard still runs keeps its launcher")

	stopped := false
	require.NoError(t, cancelOnly(p, func() error {
		got, err := launcherupdate.ReadPending(p)
		require.NoError(t, err)
		assert.NotNil(t, got, "the guard is stopped before pending.json goes")
		assert.Equal(t, newBytes, readFixed(t, p), "the guard is stopped before the previous launcher is put back")
		stopped = true
		return nil
	}))
	assert.True(t, stopped)
	assert.Equal(t, oldBytes, readFixed(t, p), "the previous launcher is back at the fixed path")
	got, err = launcherupdate.ReadPending(p)
	require.NoError(t, err)
	assert.Nil(t, got)
	result, err := launcherupdate.ReadResult(p)
	require.NoError(t, err)
	assert.NotNil(t, result, "the last result is kept")

	require.NoError(t, cancelOnly(p, nil), "nothing pending and no guard is not an error")
	assert.Equal(t, oldBytes, readFixed(t, p))
}

// TestCancelLauncherChange_RestoreFails_KeepsPending: when the previous
// launcher cannot be put back, the change stays pending (so a later install,
// or a guard at the next steward start, finishes it), the fixed path is left
// as it is and the error, which wraps launcherupdate.ErrPreviousNotRestored,
// is returned.
func TestCancelLauncherChange_RestoreFails_KeepsPending(t *testing.T) {
	p, newBytes, _ := placedLauncherChange(t)
	require.NoError(t, os.Remove(p.PreviousPath()))

	err := cancelOnly(p, func() error { return nil })
	require.ErrorIs(t, err, os.ErrNotExist)
	require.ErrorIs(t, err, launcherupdate.ErrPreviousNotRestored)
	got, readErr := launcherupdate.ReadPending(p)
	require.NoError(t, readErr)
	assert.NotNil(t, got, "pending.json stays when the restore fails")
	assert.Equal(t, newBytes, readFixed(t, p))
}

// TestStopServiceThenCancelLauncherChange pins the order install and uninstall
// use: stop the steward service, stop the guard, stop the service again (a
// guard may have restarted it in between), and only then cancel the change.
// pending.json stays until the service is down for good, so a running
// steward cannot place a new launcher in between.
func TestStopServiceThenCancelLauncherChange(t *testing.T) {
	p, _, oldBytes := placedLauncherChange(t)
	var steps []string
	pendingNow := func() string {
		got, err := launcherupdate.ReadPending(p)
		require.NoError(t, err)
		if got == nil {
			return "no pending"
		}
		return "pending"
	}
	stopService := func() { steps = append(steps, "stop service ("+pendingNow()+")") }
	startService := func() error { steps = append(steps, "start service"); return nil }
	stopGuard := func() error { steps = append(steps, "stop guard ("+pendingNow()+")"); return nil }
	require.NoError(t, stopServiceThenCancelLauncherChange(stopService, startService, p, stopGuard))
	assert.Equal(t, []string{"stop service (pending)", "stop guard (pending)", "stop service (pending)"}, steps,
		"the change is cancelled after the second stop, and a successful cancel starts nothing")
	assert.Equal(t, oldBytes, readFixed(t, p), "the previous launcher is back before the install goes on")
	assert.Equal(t, "no pending", pendingNow())
}

// TestCancelLauncherChange_UntrustedRoot_FailsAndKeepsPending: on a launcher
// root another account could write, pending.json and previous could both be
// forged, so the cancel restores nothing, keeps pending.json and fails, and
// the install fails with it.
func TestCancelLauncherChange_UntrustedRoot_FailsAndKeepsPending(t *testing.T) {
	p, newBytes, _ := placedLauncherChange(t)
	untrustLauncherDir(t, filepath.Dir(p.PreviousPath()))

	err := cancelOnly(p, func() error { return nil })
	require.ErrorIs(t, err, launcherupdate.ErrUntrustedDir)
	got, readErr := launcherupdate.ReadPending(p)
	require.NoError(t, readErr)
	assert.NotNil(t, got, "pending.json stays on an untrusted root")
	assert.Equal(t, newBytes, readFixed(t, p), "nothing is restored from an untrusted root")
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
