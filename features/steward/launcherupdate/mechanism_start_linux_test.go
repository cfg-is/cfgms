// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// holdGuardLock holds guard.lock through its own handle, as a running guard
// in another process would, until the test ends.
func holdGuardLock(t *testing.T, p Paths) {
	t.Helper()
	unlock, err := atomicfile.LockFile(context.Background(), p.GuardLockPath())
	require.NoError(t, err)
	t.Cleanup(unlock)
}

// stubTool writes a tiny executable that stands in for a fixed OS tool whose
// only job here is to report "forked, nothing else happened".
func stubTool(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	// #nosec G306 -- test tool must be executable.
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	return path
}

// recordingSystemctl stands in for systemctl (an OS tool, not CFGMS code): it
// appends each argv to a calls file and answers is-active with activeState
// and stop and reset-failed with stopBody. It returns the tool and the calls
// file.
func recordingSystemctl(t *testing.T, activeState, stopBody string) (tool, calls string) {
	t.Helper()
	calls = filepath.Join(t.TempDir(), "calls")
	tool = stubTool(t, "systemctl", `echo "$*" >> '`+calls+`'
case "$1" in
is-active) echo `+activeState+`; [ `+activeState+` = active ] || exit 3 ;;
stop|reset-failed) `+stopBody+` ;;
esac
exit 0`)
	return tool, calls
}

func systemctlCalls(t *testing.T, calls string) []string {
	t.Helper()
	data, err := os.ReadFile(calls) // #nosec G304 -- test temp path
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// stubSpawner is a systemdSpawner on a trusted temp root whose unit file goes
// into a temp dir, and the steward exe under its versions/.
func stubSpawner(t *testing.T, systemctl string) (systemdSpawner, string) {
	t.Helper()
	root := t.TempDir()
	trustDirs(t, guardPaths(root))
	s := systemdSpawner{root: root, systemctl: systemctl, unitPath: filepath.Join(t.TempDir(), guardServiceUnit), startWait: 300 * time.Millisecond}
	return s, trustedGuardExe(t, root, filepath.Join("v2", "cfgms-steward"))
}

// TestSystemdSpawn_UntrustedGuardExe_WritesNothing: a guard executable
// another account could replace (here group-writable) is refused with
// ErrUntrustedDir before the unit file is written or systemctl runs.
func TestSystemdSpawn_UntrustedGuardExe_WritesNothing(t *testing.T) {
	tool, calls := recordingSystemctl(t, "inactive", "")
	s, exe := stubSpawner(t, tool)
	require.NoError(t, os.Chmod(filepath.Dir(exe), 0o775)) //nolint:gosec // test: a group-writable version directory
	require.ErrorIs(t, s.Spawn(context.Background(), exe), ErrUntrustedDir)
	require.NoFileExists(t, s.unitPath)
	require.Empty(t, systemctlCalls(t, calls))
}

// systemctl start returns after the fork. A guard that never starts (no lock, no
// RestartedAt while pending.json exists) must make Spawn fail.
func TestSystemdSpawn_GuardThatNeverStartsIsAnError(t *testing.T) {
	tool, _ := recordingSystemctl(t, "inactive", "")
	s, exe := stubSpawner(t, tool)
	p := Paths{Root: s.root}
	require.NoError(t, WritePending(p, Pending{Version: "v2", SHA256: "x", PreviousSHA256: "y", PlacedAt: time.Now()}))
	err := s.Spawn(context.Background(), exe)
	require.ErrorContains(t, err, "did not start")

	// RestartedAt recorded during the wait is the sign of a started guard.
	s.startWait = 5 * time.Second
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = WritePending(p, Pending{Version: "v2", SHA256: "x", PreviousSHA256: "y", PlacedAt: time.Now(), RestartedAt: time.Now()})
	}()
	require.NoError(t, s.Spawn(context.Background(), exe),
		"RestartedAt set by the new guard is the sign of a started guard")

	// A re-spawn finds RestartedAt set already: that alone is no sign.
	s.startWait = 300 * time.Millisecond
	err = s.Spawn(context.Background(), exe)
	require.ErrorContains(t, err, "did not start")
}

// TestSystemdSpawn_RegistersEnablesThenStarts: Spawn writes the fixed unit
// file (0644), reloads systemd, enables the unit for boot and starts it, in
// that order and with the fixed argv lists only.
func TestSystemdSpawn_RegistersEnablesThenStarts(t *testing.T) {
	tool, calls := recordingSystemctl(t, "inactive", "")
	s, exe := stubSpawner(t, tool)
	// No pending change: a guard that started and found nothing counts.
	require.NoError(t, s.Spawn(context.Background(), exe))
	require.Equal(t, []string{
		"is-active cfgms-launcher-guard.service",
		"daemon-reload",
		"enable cfgms-launcher-guard.service",
		"reset-failed cfgms-launcher-guard.service",
		"start cfgms-launcher-guard.service",
	}, systemctlCalls(t, calls))
	want, err := guardUnitFile(s.root, exe)
	require.NoError(t, err)
	require.Equal(t, string(want), string(readFile(t, s.unitPath)))
	info, err := os.Lstat(s.unitPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

// TestSystemdSpawn_ResetFailedNotLoadedIsIgnored: reset-failed clears an
// earlier start limit so a new change is not blocked by it; a unit systemd
// reports as not loaded has nothing to reset, and the start goes on. Any
// other reset-failed failure stops the spawn.
func TestSystemdSpawn_ResetFailedNotLoadedIsIgnored(t *testing.T) {
	tool, calls := recordingSystemctl(t, "inactive",
		`echo "Failed to reset failed state of unit cfgms-launcher-guard.service: Unit cfgms-launcher-guard.service not loaded." >&2; exit 5`)
	s, exe := stubSpawner(t, tool)
	require.NoError(t, s.Spawn(context.Background(), exe))
	require.Contains(t, systemctlCalls(t, calls), "start cfgms-launcher-guard.service")

	tool, calls = recordingSystemctl(t, "inactive", `echo "Failed to connect to bus" >&2; exit 1`)
	s, exe = stubSpawner(t, tool)
	require.ErrorContains(t, s.Spawn(context.Background(), exe), "Failed to connect to bus")
	require.NotContains(t, systemctlCalls(t, calls), "start cfgms-launcher-guard.service")
}

// TestSystemdSpawn_ActiveUnitIsErrGuardRunning: an active unit (or a failed
// guard waiting for its restart, also "activating") is neither started again
// nor registered again: Spawn asks before it writes, so a guard that is
// removing its own registration cannot remove a unit file written meanwhile,
// and the running guard's unit stays as it is. Spawn reports ErrGuardRunning
// after asking only.
func TestSystemdSpawn_ActiveUnitIsErrGuardRunning(t *testing.T) {
	for _, state := range []string{"active", "activating", "deactivating"} {
		t.Run(state, func(t *testing.T) {
			tool, calls := recordingSystemctl(t, state, "")
			s, exe := stubSpawner(t, tool)
			require.ErrorIs(t, s.Spawn(context.Background(), exe), ErrGuardRunning)
			require.Equal(t, []string{"is-active cfgms-launcher-guard.service"}, systemctlCalls(t, calls))
			require.True(t, fileGone(s.unitPath), "the unit file is not written while a guard unit is active")
		})
	}
}

// TestSystemdSpawn_UntrustedPreviousDir_WritesNothing: Spawn checks
// launchers/previous/ itself, not only launchers/: a group-writable
// launchers/previous/ is refused with ErrUntrustedDir before the unit file is
// written or systemctl runs.
func TestSystemdSpawn_UntrustedPreviousDir_WritesNothing(t *testing.T) {
	tool, calls := recordingSystemctl(t, "inactive", "")
	s, exe := stubSpawner(t, tool)
	previous := filepath.Dir(guardPaths(s.root).PreviousPath())
	require.Equal(t, filepath.Join(s.root, "launchers", "previous"), previous)
	require.NoError(t, os.Chmod(previous, 0o775)) //nolint:gosec // test: a group-writable previous directory
	require.ErrorIs(t, s.Spawn(context.Background(), exe), ErrUntrustedDir)
	require.Empty(t, systemctlCalls(t, calls))
	require.True(t, fileGone(s.unitPath))
}

// TestSystemdSpawn_LockHeldChangesNothing: while a guard holds guard.lock,
// Spawn reports ErrGuardRunning and neither writes the unit file nor runs
// systemctl.
func TestSystemdSpawn_LockHeldChangesNothing(t *testing.T) {
	tool, calls := recordingSystemctl(t, "inactive", "")
	s, exe := stubSpawner(t, tool)
	holdGuardLock(t, Paths{Root: s.root})
	require.ErrorIs(t, s.Spawn(context.Background(), exe), ErrGuardRunning)
	require.Empty(t, systemctlCalls(t, calls))
	require.True(t, fileGone(s.unitPath))
}

// TestSystemdRegistration_Remove: removal disables the unit, removes the unit
// file and reloads systemd.
func TestSystemdRegistration_Remove(t *testing.T) {
	tool, calls := recordingSystemctl(t, "inactive", "")
	unitPath := filepath.Join(t.TempDir(), guardServiceUnit)
	writeFile(t, unitPath, []byte("[Unit]\n"))
	r := systemdRegistration{systemctl: tool, unitPath: unitPath}
	require.NoError(t, r.Remove(context.Background()))
	require.True(t, fileGone(unitPath))
	require.Equal(t, []string{"disable cfgms-launcher-guard.service", "daemon-reload"}, systemctlCalls(t, calls))
}

// TestSystemdRegistration_RemoveWithoutUnitFile: with the unit file already
// gone (for example removed before a crash), removal still disables and
// reloads. A disable that fails because there is no unit file is not an
// error, and a boot symlink left without its unit file is removed.
func TestSystemdRegistration_RemoveWithoutUnitFile(t *testing.T) {
	calls := filepath.Join(t.TempDir(), "calls")
	tool := stubTool(t, "systemctl", `echo "$*" >> '`+calls+`'
case "$1" in
disable) echo "Failed to disable unit: Unit file cfgms-launcher-guard.service does not exist." >&2; exit 1 ;;
esac
exit 0`)
	dir := t.TempDir()
	unitPath := filepath.Join(dir, guardServiceUnit)
	wants := filepath.Join(dir, "multi-user.target.wants", guardServiceUnit)
	require.NoError(t, os.MkdirAll(filepath.Dir(wants), 0o755))
	require.NoError(t, os.Symlink(unitPath, wants))
	r := systemdRegistration{systemctl: tool, unitPath: unitPath}
	require.NoError(t, r.Remove(context.Background()))
	require.Equal(t, []string{"disable cfgms-launcher-guard.service", "daemon-reload"}, systemctlCalls(t, calls))
	require.True(t, fileGone(wants), "the dangling boot symlink is removed")

	// A regular file at the symlink's place is not ours; it stays.
	writeFile(t, wants, []byte("not a link"))
	require.NoError(t, r.Remove(context.Background()))
	require.FileExists(t, wants)
}

// TestSystemdRegistration_ReloadFailureIsReported: daemon-reload is not
// optional; its failure is returned.
func TestSystemdRegistration_ReloadFailureIsReported(t *testing.T) {
	tool := stubTool(t, "systemctl", `[ "$1" = daemon-reload ] && { echo "Failed to reload daemon" >&2; exit 1; }; exit 0`)
	r := systemdRegistration{systemctl: tool, unitPath: filepath.Join(t.TempDir(), guardServiceUnit)}
	require.ErrorContains(t, r.Remove(context.Background()), "Failed to reload daemon")
}

// TestSystemdRegistration_DisableFailureKeepsTheUnitFile: when disable fails
// the unit file stays, so a later removal can retry it.
func TestSystemdRegistration_DisableFailureKeepsTheUnitFile(t *testing.T) {
	tool := stubTool(t, "systemctl", `echo "Failed to connect to bus" >&2; exit 1`)
	unitPath := filepath.Join(t.TempDir(), guardServiceUnit)
	writeFile(t, unitPath, []byte("[Unit]\n"))
	err := systemdRegistration{systemctl: tool, unitPath: unitPath}.Remove(context.Background())
	require.ErrorContains(t, err, "Failed to connect to bus")
	require.FileExists(t, unitPath)
}

// TestSystemdStop: StopGuard's path stops the unit (one that is not loaded is
// already stopped), waits for guard.lock, removes the registration and resets
// a failed state, so systemd keeps no stale failed entry of the guard. A
// reset-failed that finds the unit not loaded is not an error.
func TestSystemdStop(t *testing.T) {
	for name, stopBody := range map[string]string{
		"stopped":    "exit 0",
		"not loaded": `echo "Failed to stop cfgms-launcher-guard.service: Unit cfgms-launcher-guard.service not loaded." >&2; exit 5`,
	} {
		t.Run(name, func(t *testing.T) {
			tool, calls := recordingSystemctl(t, "inactive", stopBody)
			s, _ := stubSpawner(t, tool)
			writeFile(t, s.unitPath, []byte("[Unit]\n"))
			require.NoError(t, s.stop(context.Background()))
			require.True(t, fileGone(s.unitPath))
			require.Equal(t, []string{"stop cfgms-launcher-guard.service", "disable cfgms-launcher-guard.service", "daemon-reload",
				"reset-failed cfgms-launcher-guard.service"}, systemctlCalls(t, calls))
		})
	}
	tool, _ := recordingSystemctl(t, "inactive", `echo "Failed to connect to bus" >&2; exit 1`)
	s, _ := stubSpawner(t, tool)
	writeFile(t, s.unitPath, []byte("[Unit]\n"))
	require.ErrorContains(t, s.stop(context.Background()), "Failed to connect to bus")
	require.FileExists(t, s.unitPath, "a failed stop removes nothing")
}

// TestSystemdWithdraw: the Linux spawner withdraws a failed Spawn's
// registration the way StopGuard does: stop, then disable and delete the unit
// file, then reload.
func TestSystemdWithdraw(t *testing.T) {
	var _ GuardWithdrawer = systemdSpawner{}
	tool, calls := recordingSystemctl(t, "inactive", "exit 0")
	s, exe := stubSpawner(t, tool)
	p := Paths{Root: s.root}
	require.NoError(t, WritePending(p, Pending{Version: "v2", SHA256: "x", PreviousSHA256: "y", PlacedAt: time.Now()}))
	require.ErrorIs(t, s.Spawn(context.Background(), exe), ErrGuardNotStarted)
	require.FileExists(t, s.unitPath)
	before := len(systemctlCalls(t, calls))
	require.NoError(t, s.Withdraw(context.Background()))
	require.True(t, fileGone(s.unitPath))
	require.Equal(t, []string{"stop cfgms-launcher-guard.service", "disable cfgms-launcher-guard.service", "daemon-reload",
		"reset-failed cfgms-launcher-guard.service"}, systemctlCalls(t, calls)[before:])
}

// TestSystemdRegistration_RemovesLeftoverTemps: removal also deletes temp
// files an interrupted unit file write left in the unit directory.
func TestSystemdRegistration_RemovesLeftoverTemps(t *testing.T) {
	tool, _ := recordingSystemctl(t, "inactive", "")
	unitPath := filepath.Join(t.TempDir(), guardServiceUnit)
	leftover := filepath.Join(filepath.Dir(unitPath), registrationTempPrefix+"42")
	writeFile(t, leftover, []byte("partial"))
	require.NoError(t, systemdRegistration{systemctl: tool, unitPath: unitPath}.Remove(context.Background()))
	require.True(t, fileGone(leftover))
}
