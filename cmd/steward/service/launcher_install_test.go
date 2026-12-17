// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package service

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// The launcher change side of install and uninstall (launcherInstall,
// uninstallLauncherChange) is the same on Linux, macOS and Windows. The tests
// that need a trusted launcher root (placedLauncherChange) build it per OS
// (trustLauncherDirs); on Windows that needs an elevated test.

// launcherInstallSteps records what a launcherInstall does to the service and
// the guard, and whether pending.json was there at each step.
type launcherInstallSteps struct {
	t       *testing.T
	p       launcherupdate.Paths
	steps   []string
	guardFn func() error
}

func (s *launcherInstallSteps) pendingNow() string {
	got, err := launcherupdate.ReadPending(s.p)
	require.NoError(s.t, err)
	if got == nil {
		return "no pending"
	}
	return "pending"
}

func (s *launcherInstallSteps) install(wasRunning bool) *launcherInstall {
	return &launcherInstall{
		Paths:        s.p,
		WasRunning:   wasRunning,
		StopService:  func() { s.steps = append(s.steps, "stop service") },
		StartService: func() error { s.steps = append(s.steps, "start service"); return nil },
		StopGuard:    func() error { s.steps = append(s.steps, "stop guard"); return nil },
		EnsureGuard: func() error {
			s.steps = append(s.steps, "ensure guard ("+s.pendingNow()+")")
			if s.guardFn != nil {
				return s.guardFn()
			}
			return nil
		},
	}
}

// TestLauncherInstall_PreviousNotRestored_InstallGoesOn: a broken
// launchers/previous/ (missing or not the recorded SHA-256) must not block a
// reinstall, which is the repair path. The install goes on without starting
// the service again, pending.json stays until the install has written its own
// launcher to the fixed path, and goes right after.
func TestLauncherInstall_PreviousNotRestored_InstallGoesOn(t *testing.T) {
	for name, breakPrevious := range map[string]func(p launcherupdate.Paths){
		"missing": func(p launcherupdate.Paths) { require.NoError(t, os.Remove(p.PreviousPath())) },
		"changed": func(p launcherupdate.Paths) {
			require.NoError(t, os.WriteFile(p.PreviousPath(), []byte("changed launcher"), 0o755)) //nolint:gosec // test executable fixture
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, newBytes, _ := placedLauncherChange(t)
			breakPrevious(p)
			s := &launcherInstallSteps{t: t, p: p}
			in := s.install(true)

			require.NoError(t, in.prepare())
			assert.Equal(t, []string{"stop service", "stop guard", "stop service"}, s.steps, "the service is not started again")
			assert.Equal(t, "pending", s.pendingNow(), "pending.json stays until the install has written its launcher")
			assert.Equal(t, newBytes, readFixed(t, p))
			assert.True(t, in.hadChange)

			require.NoError(t, os.WriteFile(p.LauncherPath, []byte("installed launcher"), 0o755)) //nolint:gosec // test executable fixture
			require.NoError(t, in.launcherWritten())
			assert.Equal(t, "no pending", s.pendingNow(), "the change ends once the install's launcher is at the fixed path")
			assert.Equal(t, []string{"stop service", "stop guard", "stop service"}, s.steps)
		})
	}
}

// markRestarted records in pending.json that a guard already restarted the
// service for the change: a guard started for it now is a re-spawn that
// restarts nothing.
func markRestarted(t *testing.T, p launcherupdate.Paths) {
	t.Helper()
	pending, err := launcherupdate.ReadPending(p)
	require.NoError(t, err)
	require.NotNil(t, pending)
	pending.RestartedAt = time.Now()
	require.NoError(t, launcherupdate.WritePending(p, *pending))
}

// TestLauncherInstall_AbortBeforeLauncherWritten_StartsServiceThenGuard: when
// the install fails before its launcher is at the fixed path, the change it
// left pending already records RestartedAt, so the guard started for it again
// is a re-spawn that restarts nothing (and on macOS could not start the
// unloaded steward job anyway). The install starts the service itself first
// and only then the guard, which watches that service; the install's error is
// returned. A guard that cannot be started does not undo the start, and both
// errors are returned; a failed start does not keep the guard from starting.
func TestLauncherInstall_AbortBeforeLauncherWritten_StartsServiceThenGuard(t *testing.T) {
	p, _, _ := placedLauncherChange(t)
	markRestarted(t, p)
	require.NoError(t, os.Remove(p.PreviousPath()))
	s := &launcherInstallSteps{t: t, p: p}
	in := s.install(true)
	require.NoError(t, in.prepare())
	s.steps = nil

	copyErr := errors.New("copy launcher failed")
	err := in.abort(copyErr)
	require.ErrorIs(t, err, copyErr)
	assert.Equal(t, []string{"start service", "ensure guard (pending)"}, s.steps,
		"the service runs before the re-armed guard watches it")

	s.steps = nil
	guardErr := errors.New("guard unit refused to start")
	s.guardFn = func() error { return guardErr }
	err = in.abort(copyErr)
	require.ErrorIs(t, err, copyErr)
	require.ErrorIs(t, err, guardErr)
	assert.Equal(t, []string{"start service", "ensure guard (pending)"}, s.steps)
	assert.Equal(t, "pending", s.pendingNow())

	s.steps = nil
	s.guardFn = nil
	startErr := errors.New("service refused to start")
	in.StartService = func() error { s.steps = append(s.steps, "start service"); return startErr }
	err = in.abort(copyErr)
	require.ErrorIs(t, err, copyErr)
	require.ErrorIs(t, err, startErr)
	assert.Equal(t, []string{"start service", "ensure guard (pending)"}, s.steps)
}

// TestLauncherInstall_AbortWithServiceNotRunning_StillStartsService: a change
// is pending, so the service starts again even when it was not running before
// the install (a steward crash-looping on an uncommitted launcher).
func TestLauncherInstall_AbortWithServiceNotRunning_StillStartsService(t *testing.T) {
	p, _, _ := placedLauncherChange(t)
	require.NoError(t, os.Remove(p.PreviousPath()))
	s := &launcherInstallSteps{t: t, p: p}
	in := s.install(false)
	require.NoError(t, in.prepare())
	s.steps = nil

	copyErr := errors.New("copy launcher failed")
	require.ErrorIs(t, in.abort(copyErr), copyErr)
	assert.Equal(t, []string{"start service", "ensure guard (pending)"}, s.steps)
}

// writeUnrunnableLauncher writes a bundle "launcher" whose swap cannot run on
// any OS (no program: no ELF or Mach-O header, no interpreter line, no .exe
// name), so staging the steward through it fails.
func writeUnrunnableLauncher(t *testing.T) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "cfgms-steward-launcher")
	require.NoError(t, os.WriteFile(src, []byte("not a program"), 0o755)) //nolint:gosec // test executable fixture
	return src
}

// TestLauncherInstall_FailureAfterLauncherWritten_StartsService: once the
// install's launcher is at the fixed path, a failure to end the pending
// change or to stage the steward does not return with the service stopped: it
// is started again as after a failure before the write.
func TestLauncherInstall_FailureAfterLauncherWritten_StartsService(t *testing.T) {
	t.Run("pending change not ended", func(t *testing.T) {
		p, _, _ := placedLauncherChange(t)
		require.NoError(t, os.Remove(p.PreviousPath()))
		s := &launcherInstallSteps{t: t, p: p}
		in := s.install(true)
		require.NoError(t, in.prepare())
		s.steps = nil
		// pending.json that cannot be removed: a directory with an entry.
		require.NoError(t, os.Remove(p.PendingPath()))
		require.NoError(t, os.MkdirAll(filepath.Join(p.PendingPath(), "entry"), 0o755))

		src := filepath.Join(t.TempDir(), "cfgms-steward-launcher")
		require.NoError(t, os.WriteFile(src, []byte("bundle launcher"), 0o755)) //nolint:gosec // test executable fixture
		err := installLauncherBinary(in, src, p.LauncherPath)
		require.ErrorContains(t, err, "failed to end the pending launcher change")
		assert.Equal(t, []string{"start service"}, s.steps)
	})
	t.Run("staging fails", func(t *testing.T) {
		p, _, _ := placedLauncherChange(t)
		s := &launcherInstallSteps{t: t, p: p}
		in := s.install(true)
		require.NoError(t, in.prepare())
		s.steps = nil

		err := installLauncherAndStage(in, writeUnrunnableLauncher(t), "1.2.0", filepath.Join(t.TempDir(), "cfgms-steward"))
		require.ErrorContains(t, err, "failed to stage steward binary via launcher")
		assert.Equal(t, []string{"start service"}, s.steps)
	})
	t.Run("staging fails, service was not running", func(t *testing.T) {
		q := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
		s := &launcherInstallSteps{t: t, p: q}
		in := s.install(false)
		require.NoError(t, in.prepare())
		s.steps = nil

		err := installLauncherAndStage(in, writeUnrunnableLauncher(t), "1.2.0", filepath.Join(t.TempDir(), "cfgms-steward"))
		require.ErrorContains(t, err, "failed to stage steward binary via launcher")
		assert.Empty(t, s.steps, "a service that did not run, with nothing pending, stays stopped")
	})
}

// TestLauncherInstall_AbortAfterCancel_LeavesServiceAsBefore: after a
// cancel that put the previous launcher back there is no change to guard; an
// abort returns the install's error and does nothing else.
func TestLauncherInstall_AbortAfterCancel_LeavesServiceAsBefore(t *testing.T) {
	p, _, oldBytes := placedLauncherChange(t)
	s := &launcherInstallSteps{t: t, p: p}
	in := s.install(true)
	require.NoError(t, in.prepare())
	assert.Equal(t, oldBytes, readFixed(t, p))
	assert.True(t, in.hadChange, "the cancelled change was pending")
	s.steps = nil

	copyErr := errors.New("copy launcher failed")
	require.ErrorIs(t, in.abort(copyErr), copyErr)
	assert.Empty(t, s.steps)
	require.NoError(t, in.launcherWritten(), "nothing pending is not an error")
}

// TestLauncherInstall_FailedCancelStartsServiceWhenChangeWasPending: a steward
// that crash-loops on an uncommitted launcher is not "active", so whether a
// failed cancel starts the service again does not depend on that alone: it
// starts when the service was running or a change was pending.
func TestLauncherInstall_FailedCancelStartsServiceWhenChangeWasPending(t *testing.T) {
	p, _, _ := placedLauncherChange(t)
	untrustLauncherDir(t, filepath.Dir(p.PreviousPath()))
	s := &launcherInstallSteps{t: t, p: p}
	err := s.install(false).prepare()
	require.ErrorIs(t, err, launcherupdate.ErrUntrustedDir)
	assert.Equal(t, []string{"stop service", "stop guard", "stop service", "start service"}, s.steps)
	assert.Equal(t, "pending", s.pendingNow())

	// Nothing pending and a service that was not running: a failed guard
	// stop starts nothing.
	q := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
	s = &launcherInstallSteps{t: t, p: q}
	in := s.install(false)
	stopErr := errors.New("guard unit refused to stop")
	in.StopGuard = func() error { s.steps = append(s.steps, "stop guard"); return stopErr }
	require.ErrorIs(t, in.prepare(), stopErr)
	assert.Equal(t, []string{"stop service", "stop guard"}, s.steps)

	// The same with a service that was running starts it again.
	s.steps = nil
	in.WasRunning = true
	require.ErrorIs(t, in.prepare(), stopErr)
	assert.Equal(t, []string{"stop service", "stop guard", "start service"}, s.steps)
}

// TestLauncherInstall_HadChange: prepare records whether a launcher change was
// pending before it tried to cancel it, also when the cancel fails (the guard
// does not stop, the launcher root is not trusted, pending.json cannot be
// read); a failed cancel starts the service again from that, also when the
// service was not running, and the Windows install's runInstallSequence
// restarts the service after a later failed step from it as well. No trusted
// root is needed, so this runs unelevated on Windows too.
func TestLauncherInstall_HadChange(t *testing.T) {
	p := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
	s := &launcherInstallSteps{t: t, p: p}
	in := s.install(false)

	require.NoError(t, in.prepare())
	assert.False(t, in.hadChange, "no change was pending")
	assert.Equal(t, []string{"stop service", "stop guard", "stop service"}, s.steps, "nothing to start again")

	s.steps = nil
	require.NoError(t, launcherupdate.WritePending(p, launcherupdate.Pending{Version: "1.1.0", SHA256: "a", PreviousSHA256: "b"}))
	require.ErrorIs(t, in.prepare(), launcherupdate.ErrUntrustedDir, "a bare temp dir is no trusted launcher root")
	assert.True(t, in.hadChange, "the change was pending although its cancel failed")
	assert.Equal(t, []string{"stop service", "stop guard", "stop service", "start service"}, s.steps)
	assert.Equal(t, "pending", s.pendingNow(), "a change that was not cancelled stays pending")

	stopErr := errors.New("guard task refused to stop")
	in.StopGuard = func() error { return stopErr }
	require.ErrorIs(t, in.prepare(), stopErr)
	assert.True(t, in.hadChange, "the change was pending although its guard did not stop")

	require.NoError(t, os.WriteFile(p.PendingPath(), []byte("{not json"), 0o600))
	in.StopGuard = func() error { return nil }
	require.Error(t, in.prepare())
	assert.True(t, in.hadChange, "an unreadable pending.json counts as a change")
}

// TestUninstallLauncherChange_PreviousNotRestored_DropsChange: an uninstall
// is a repair path too. When the previous launcher cannot be put back it
// drops the change (pending.json) and goes on; on an untrusted root it still
// refuses.
func TestUninstallLauncherChange_PreviousNotRestored_DropsChange(t *testing.T) {
	p, newBytes, _ := placedLauncherChange(t)
	require.NoError(t, os.Remove(p.PreviousPath()))
	stops := 0
	require.NoError(t, uninstallLauncherChange(func() { stops++ }, p, func() error { return nil }))
	assert.Equal(t, 2, stops)
	got, err := launcherupdate.ReadPending(p)
	require.NoError(t, err)
	assert.Nil(t, got, "the change is dropped")
	assert.Equal(t, newBytes, readFixed(t, p), "nothing is put at the fixed path")

	p, _, _ = placedLauncherChange(t)
	untrustLauncherDir(t, filepath.Dir(p.PreviousPath()))
	require.ErrorIs(t, uninstallLauncherChange(func() {}, p, func() error { return nil }), launcherupdate.ErrUntrustedDir)
	got, err = launcherupdate.ReadPending(p)
	require.NoError(t, err)
	assert.NotNil(t, got, "an untrusted root keeps its change")
}

// TestLauncherChange_RestoreIOError_KeepsChangePending: a restore that fails
// for another reason than a broken previous launcher (an I/O failure next to
// the fixed path) is not the repair case: the uninstall fails and keeps the
// change instead of dropping it, and the install fails and starts the service
// again, both with the new launcher still at the fixed path.
func TestLauncherChange_RestoreIOError_KeepsChangePending(t *testing.T) {
	occupyIncoming := func(p launcherupdate.Paths) {
		require.NoError(t, os.MkdirAll(filepath.Join(p.IncomingPath(), "entry"), 0o755))
	}

	p, newBytes, _ := placedLauncherChange(t)
	occupyIncoming(p)
	err := uninstallLauncherChange(func() {}, p, func() error { return nil })
	require.Error(t, err)
	assert.NotErrorIs(t, err, launcherupdate.ErrPreviousNotRestored)
	got, readErr := launcherupdate.ReadPending(p)
	require.NoError(t, readErr)
	assert.NotNil(t, got, "the change is kept")
	assert.Equal(t, newBytes, readFixed(t, p))

	p, newBytes, _ = placedLauncherChange(t)
	occupyIncoming(p)
	s := &launcherInstallSteps{t: t, p: p}
	in := s.install(true)
	err = in.prepare()
	require.Error(t, err)
	assert.NotErrorIs(t, err, launcherupdate.ErrPreviousNotRestored)
	assert.Equal(t, []string{"stop service", "stop guard", "stop service", "start service"}, s.steps)
	assert.Equal(t, "pending", s.pendingNow())
	assert.Equal(t, newBytes, readFixed(t, p))
}

// TestInstalledStewardExe: the guard started after an aborted install runs
// the steward the launcher runs, named by state.json's "current", never a
// path outside versions/.
func TestInstalledStewardExe(t *testing.T) {
	root := t.TempDir()
	_, err := installedStewardExe(root)
	require.Error(t, err, "no state.json")

	state := filepath.Join(root, "state.json")
	require.NoError(t, os.WriteFile(state, []byte(`{"current":"1.4.0","previous":"1.3.0"}`), 0o600))
	exe, err := installedStewardExe(root)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(root, "versions", "1.4.0", stewardBinaryName), exe)

	for _, current := range []string{"", "..", "../../usr/bin", "a/b", `a\b`} {
		raw, err := json.Marshal(map[string]string{"current": current})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(state, raw, 0o600))
		_, err = installedStewardExe(root)
		require.Error(t, err, "current %q", current)
	}
	require.NoError(t, os.WriteFile(state, []byte("not json"), 0o600))
	_, err = installedStewardExe(root)
	require.Error(t, err)
}

// TestInstallLauncherBinary: the change the cancel left pending ends only
// after the install's launcher is at the fixed path; a failed write leaves it
// pending, starts the service again and then its guard.
func TestInstallLauncherBinary(t *testing.T) {
	p, newBytes, _ := placedLauncherChange(t)
	require.NoError(t, os.Remove(p.PreviousPath()))
	s := &launcherInstallSteps{t: t, p: p}
	in := s.install(true)
	require.NoError(t, in.prepare())
	s.steps = nil

	err := installLauncherBinary(in, filepath.Join(t.TempDir(), "missing-launcher"), p.LauncherPath)
	require.Error(t, err)
	assert.Equal(t, []string{"start service", "ensure guard (pending)"}, s.steps)
	assert.Equal(t, newBytes, readFixed(t, p))

	src := filepath.Join(t.TempDir(), "cfgms-steward-launcher")
	require.NoError(t, os.WriteFile(src, []byte("bundle launcher"), 0o755)) //nolint:gosec // test executable fixture
	require.NoError(t, installLauncherBinary(in, src, p.LauncherPath))
	assert.Equal(t, []byte("bundle launcher"), readFixed(t, p))
	assert.Equal(t, "no pending", s.pendingNow())
}
