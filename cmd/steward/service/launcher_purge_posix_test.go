// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Cancelling a pending launcher change restores the previous launcher only on
// a trusted launcher root (launcherupdate.CancelPending checks it). On POSIX a
// test makes its root trusted with mode 0755; on Windows that takes a SYSTEM
// and Administrators ACL, whose helpers live in the launcherupdate test files
// (where the all-OS CancelPending tests run, elevated), so these tests are
// POSIX only.

//go:build !windows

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

// placedLauncherChange leaves real files as a launcher change leaves them
// after the move, on a trusted launcher root (the root, versions/, launchers/
// and launchers/previous/ mode 0755 and owned by the test's uid): the new
// launcher at the fixed path, the old one under launchers/previous/ and
// pending.json with both SHA-256s.
func placedLauncherChange(t *testing.T) (p launcherupdate.Paths, newBytes, oldBytes []byte) {
	t.Helper()
	p = launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
	newBytes, oldBytes = []byte("new launcher"), []byte("old launcher")
	require.NoError(t, os.WriteFile(p.LauncherPath, newBytes, 0o755)) //nolint:gosec // test executable fixture
	for _, dir := range []string{p.Root, filepath.Join(p.Root, "versions"), p.Dir(), filepath.Dir(p.PreviousPath())} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.Chmod(dir, 0o755)) //nolint:gosec // test: the trusted-dir check requires 0755 directories
	}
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

// TestCancelLauncherChange stops the guard first, then puts the previous
// launcher back at the fixed path and removes pending.json, and nothing else;
// a guard that cannot be stopped leaves the change in place.
func TestCancelLauncherChange(t *testing.T) {
	p, newBytes, oldBytes := placedLauncherChange(t)
	require.NoError(t, launcherupdate.WriteResult(p, launcherupdate.Result{Version: "1.0.0", State: launcherupdate.StateCommitted}))

	stopErr := errors.New("guard unit refused to stop")
	err := cancelLauncherChange(p, func() error { return stopErr })
	require.ErrorIs(t, err, stopErr)
	got, err := launcherupdate.ReadPending(p)
	require.NoError(t, err)
	require.NotNil(t, got, "a change whose guard still runs stays pending")
	assert.Equal(t, newBytes, readFixed(t, p), "a change whose guard still runs keeps its launcher")

	stopped := false
	require.NoError(t, cancelLauncherChange(p, func() error {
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

	require.NoError(t, cancelLauncherChange(p, nil), "nothing pending and no guard is not an error")
	assert.Equal(t, oldBytes, readFixed(t, p))
}

// TestCancelLauncherChange_RestoreFails_KeepsPending: when the previous
// launcher cannot be put back, the change stays pending (so a later install,
// or a guard at the next steward start, finishes it), the fixed path is left
// as it is and the error is returned.
func TestCancelLauncherChange_RestoreFails_KeepsPending(t *testing.T) {
	p, newBytes, _ := placedLauncherChange(t)
	require.NoError(t, os.Remove(p.PreviousPath()))

	err := cancelLauncherChange(p, func() error { return nil })
	require.ErrorIs(t, err, os.ErrNotExist)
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
	require.NoError(t, os.Chmod(filepath.Dir(p.PreviousPath()), 0o775)) //nolint:gosec // test: a group-writable launcher directory

	err := cancelLauncherChange(p, func() error { return nil })
	require.ErrorIs(t, err, launcherupdate.ErrUntrustedDir)
	got, readErr := launcherupdate.ReadPending(p)
	require.NoError(t, readErr)
	assert.NotNil(t, got, "pending.json stays on an untrusted root")
	assert.Equal(t, newBytes, readFixed(t, p), "nothing is restored from an untrusted root")
}
