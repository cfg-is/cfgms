// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build windows

package launcherupdate

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// testTask is the guard job under the task name name, for the operations that
// need the name only.
func testTask(name string) detachedjob.Job {
	return windowsGuardSpawner{taskName: name}.job("")
}

// These tests drive the real Service Control Manager and Task Scheduler. They
// always use throwaway names, never CFGMSSteward or \CFGMS\LauncherGuard, so a
// run on a host with a live steward cannot disturb it.

func TestWindowsProductionMechanismNames(t *testing.T) {
	ciReportOnFailure(t)
	c, ok := NewServiceController().(windowsServiceController)
	require.True(t, ok)
	assert.Equal(t, "CFGMSSteward", c.name)

	s, ok := NewGuardSpawner().(windowsGuardSpawner)
	require.True(t, ok)
	assert.Equal(t, `\CFGMS\LauncherGuard`, s.taskName)
	assert.Equal(t, DefaultPaths().Root, s.root)

	reg, ok := defaultGuardRegistration().(jobRegistration)
	require.True(t, ok, "the production guard removes its task registration")
	assert.Equal(t, `\CFGMS\LauncherGuard`, reg.job.WindowsTask)
	assert.Equal(t, `C:\Program Files\CFGMS\launchers\guard-task.xml`, reg.job.TaskDefinitionPath)
}

// longTempDir is t.TempDir with 8.3 short names (RUNNER~1) expanded, so the
// guard path allowlist accepts paths under it.
func longTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	short, err := windows.UTF16FromString(dir)
	mustNoError(t, err)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(&short[0], &buf[0], uint32(len(buf)))
	mustNoError(t, err)
	return windows.UTF16ToString(buf[:n])
}

// TestRealWindowsStopGuard_UnregisteredTaskIsNotAnError: stopping the guard
// of a task that was never registered succeeds.
func TestRealWindowsStopGuard_UnregisteredTaskIsNotAnError(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	name := fmt.Sprintf(`\CFGMSLauncherGuardTest_none_%d_%d`, os.Getpid(), time.Now().UnixNano())
	assert.False(t, testTask(name).Registered())
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	mustNoError(t, windowsGuardSpawner{taskName: name, root: t.TempDir()}.stop(ctx))
}

func TestWindowsValidateGuardExe_IgnoresCase(t *testing.T) {
	ciReportOnFailure(t)
	root := `C:\Program Files\CFGMS`
	mustNoError(t, validateWindowsGuardExe(root, `c:\program files\cfgms\VERSIONS\1.2.3\cfgms-steward.exe`))
	require.Error(t, validateWindowsGuardExe(root, `C:\Program Files\CFGMS\cfgms-steward.exe`))
	require.Error(t, validateWindowsGuardExe(root, `\\host\share\CFGMS\versions\1\cfgms-steward.exe`))
}

// throwawayServiceName creates a stopped, manual-start service whose binary
// is this test binary in service-helper mode, and stops and deletes it at
// cleanup.
func throwawayService(t *testing.T) (string, *mgr.Service) {
	t.Helper()
	return throwawayServiceIgnoringStop(t, "-")
}

// throwawayServiceIgnoringStop is throwawayService whose helper ignores Stop
// while the file ignoreStop exists ("-" for never). Cleanup removes the file
// before it stops the service.
func throwawayServiceIgnoringStop(t *testing.T, ignoreStop string) (string, *mgr.Service) {
	t.Helper()
	scm, err := mgr.Connect()
	mustNoError(t, err)
	t.Cleanup(func() { _ = scm.Disconnect() })

	name := fmt.Sprintf("CFGMSLauncherUpdateTest_%d_%d", os.Getpid(), time.Now().UnixNano())
	exe, err := os.Executable()
	mustNoError(t, err)
	s, err := scm.CreateService(name, exe, mgr.Config{
		StartType:   mgr.StartManual,
		DisplayName: name,
	}, helperSentinel, "service", ignoreStop)
	mustNoError(t, err)
	t.Cleanup(func() {
		if ignoreStop != "-" {
			_ = os.Remove(ignoreStop)
		}
		if st, err := s.Query(); err == nil && st.State != svc.Stopped {
			_, _ = s.Control(svc.Stop)
			deadline := time.Now().Add(30 * time.Second)
			for time.Now().Before(deadline) {
				if st, err := s.Query(); err != nil || st.State == svc.Stopped {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		_ = s.Delete()
		_ = s.Close()
	})
	return name, s
}

// runningPID waits until s is Running and returns its process id.
func runningPID(t *testing.T, s *mgr.Service) uint32 {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		st, err := s.Query()
		mustNoError(t, err)
		if st.State == svc.Running && st.ProcessId != 0 {
			return st.ProcessId
		}
		if time.Now().After(deadline) {
			t.Fatalf("service did not reach Running within 30s (state %d)", st.State)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func testServiceController(name string) windowsServiceController {
	return windowsServiceController{name: name, stopTimeout: 60 * time.Second, poll: 100 * time.Millisecond}
}

// TestRealWindowsServiceController_RestartRunsNewProcess: Restart on a running
// service stops it through the SCM and starts it again; the service then runs
// in a new process.
func TestRealWindowsServiceController_RestartRunsNewProcess(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	name, s := throwawayService(t)
	mustNoError(t, s.Start())
	before := runningPID(t, s)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	mustNoError(t, testServiceController(name).Restart(ctx))

	after := runningPID(t, s)
	assert.NotEqual(t, before, after, "the restarted service runs in a new process")
}

// TestRealWindowsServiceController_TerminatesServiceThatIgnoresStop: a service
// that does not stop within stopTimeout has its process terminated and is
// started again in a new process.
func TestRealWindowsServiceController_TerminatesServiceThatIgnoresStop(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	ignore := filepath.Join(t.TempDir(), "ignore-stop")
	mustNoError(t, os.WriteFile(ignore, []byte("1"), 0o600))
	name, s := throwawayServiceIgnoringStop(t, ignore)
	mustNoError(t, s.Start())
	before := runningPID(t, s)

	c := windowsServiceController{name: name, stopTimeout: 2 * time.Second, poll: 100 * time.Millisecond, killWait: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	mustNoError(t, c.Restart(ctx))

	after := runningPID(t, s)
	assert.NotEqual(t, before, after, "the hung service was terminated and runs in a new process")
}

// TestRealWindowsServiceController_StartsStoppedService: a service that is
// already stopped is just started.
func TestRealWindowsServiceController_StartsStoppedService(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	name, s := throwawayService(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	mustNoError(t, testServiceController(name).Restart(ctx))
	assert.NotZero(t, runningPID(t, s))
}

// TestRealWindowsServiceController_MissingServiceFails: a service that does
// not exist is an error, not a silent success.
func TestRealWindowsServiceController_MissingServiceFails(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	name := fmt.Sprintf("CFGMSLauncherUpdateMissing_%d_%d", os.Getpid(), time.Now().UnixNano())
	err := testServiceController(name).Restart(context.Background())
	require.Error(t, err)
}

// throwawayTask returns a unique root-level task name and ends and deletes the
// task at cleanup. release is the file whose presence lets the guard helper
// exit; helperExe, when not empty, is the helper's executable, which cleanup
// deletes once no process runs it any more (bounded), before t.TempDir
// removes its directory.
func throwawayTask(t *testing.T, release, helperExe string) string {
	t.Helper()
	name := fmt.Sprintf(`\CFGMSLauncherGuardTest_%d_%d`, os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() {
		_ = os.WriteFile(release, []byte("release"), 0o600)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		// /End fails for a task that is not running; the delete decides.
		testTask(name).Stop(ctx)
		if err := testTask(name).Delete(ctx); err != nil {
			t.Errorf("delete throwaway task: %v", err)
		}
		assert.False(t, testTask(name).Registered(), "the task is gone after cleanup")
		if helperExe != "" {
			removeWhenNotRunning(t, helperExe, 30*time.Second)
		}
	})
	return name
}

// removeWhenNotRunning deletes exe, retrying while a process still runs it
// (Windows refuses to delete a running image), for at most timeout.
func removeWhenNotRunning(t *testing.T, exe string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := os.Remove(exe)
		if err == nil || os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("guard helper %s still in use after %s: %v", exe, timeout, err)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestRealWindowsGuardSpawner_RunsGuardAsSystem: Spawn registers the task with
// its boot trigger through schtasks.exe and runs it; the guard runs as SYSTEM
// with the fixed launcher-guard argument; a second Spawn while it runs returns
// ErrGuardRunning; once it finished, a task left registered (this stand-in
// guard does not remove it) is run again by the next Spawn.
func TestRealWindowsGuardSpawner_RunsGuardAsSystem(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	root := filepath.Join(longTempDir(t), "CFGMS")
	exe := filepath.Join(root, "versions", "1.0.0", guardHelperExeName)
	copySelf(t, exe)
	trustDirs(t, guardPaths(root))
	trustGuardExe(t, root, exe)
	dir := filepath.Dir(exe)
	ran := filepath.Join(dir, guardRanFile)
	release := filepath.Join(dir, guardReleaseFile)
	sp := windowsGuardSpawner{taskName: throwawayTask(t, release, exe), root: root}

	// A change is pending, so Spawn waits until the guard holds guard.lock.
	mustNoError(t, WritePending(Paths{Root: root}, Pending{Version: "2"}))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	mustNoError(t, sp.Spawn(ctx, exe))
	assert.Equal(t, "S-1-5-18", waitForFile(t, ran, 60*time.Second), "the guard runs as LocalSystem")
	assert.True(t, testTask(sp.taskName).Registered())
	def, err := sp.job(exe).RegisteredTaskXML(ctx)
	mustNoError(t, err)
	mustNoError(t, sp.job(exe).VerifyTaskXML(def), "the registered task runs the guard as SYSTEM")
	for _, want := range []string{"IgnoreNew", "PT30M"} {
		assert.Contains(t, string(detachedjob.DecodeTaskText(def)), want)
	}
	// Windows exports the boot trigger as an empty element (<BootTrigger />),
	// so the test decodes the export instead of matching its text.
	var exported struct {
		Triggers *struct {
			Boot []struct{} `xml:"BootTrigger"`
		} `xml:"Triggers"`
	}
	d := xml.NewDecoder(bytes.NewReader(detachedjob.DecodeTaskText(def)))
	// The text is UTF-8 by now, whatever its declaration names.
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	mustNoError(t, d.Decode(&exported))
	require.NotNil(t, exported.Triggers, "the registered task has triggers")
	assert.Len(t, exported.Triggers.Boot, 1, "the registered task starts at boot")

	require.ErrorIs(t, sp.Spawn(ctx, exe), ErrGuardRunning, "a running guard is never started twice")

	mustNoError(t, os.WriteFile(release, []byte("release"), 0o600))
	require.Eventually(t, func() bool {
		held, err := guardLockHeld(ctx, Paths{Root: root})
		return err == nil && !held
	}, 60*time.Second, 200*time.Millisecond, "the guard task finishes once released")

	mustNoError(t, os.Remove(ran))
	mustNoError(t, os.Remove(release))
	mustNoError(t, sp.Spawn(ctx, exe), "a finished task is run again by the next Spawn")
	assert.Equal(t, "S-1-5-18", waitForFile(t, ran, 60*time.Second))

	// Stopping ends the running guard (which holds guard.lock), deletes the
	// task and its definition file and returns only once guard.lock is free.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Minute)
	defer stopCancel()
	mustNoError(t, sp.stop(stopCtx))
	held, err := guardLockHeld(ctx, Paths{Root: root})
	mustNoError(t, err)
	assert.False(t, held, "no guard holds guard.lock after stopGuardTask")
	assert.False(t, testTask(sp.taskName).Registered())
	assert.True(t, fileGone(guardTaskDefinitionPath(Paths{Root: root})), "the task definition file is removed")
}

// TestRealWindowsGuardSpawner_ExePathWithSpace: a steward path with a space,
// as under C:\Program Files, is registered and run unchanged.
func TestRealWindowsGuardSpawner_ExePathWithSpace(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	root := filepath.Join(longTempDir(t), "Program Files Test", "CFGMS")
	exe := filepath.Join(root, "versions", "1.0.0", guardHelperExeName)
	copySelf(t, exe)
	trustDirs(t, guardPaths(root))
	trustGuardExe(t, root, exe)
	release := filepath.Join(filepath.Dir(exe), guardReleaseFile)
	sp := windowsGuardSpawner{taskName: throwawayTask(t, release, exe), root: root}
	mustNoError(t, WritePending(Paths{Root: root}, Pending{Version: "2"}))

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	mustNoError(t, sp.Spawn(ctx, exe))
	assert.Equal(t, "S-1-5-18", waitForFile(t, filepath.Join(filepath.Dir(exe), guardRanFile), 60*time.Second))
	def, err := sp.job(exe).RegisteredTaskXML(ctx)
	mustNoError(t, err)
	mustNoError(t, sp.job(exe).VerifyTaskXML(def), "the registered command is the path with its space")
}

// TestRealWindowsGuardSpawner_GuardThatNeverStartsFails: when the task runs
// but no guard takes guard.lock or records RestartedAt, Spawn returns an
// error, and Withdraw (which Place calls before it restores the previous
// launcher) deletes the task, so its boot trigger does not stay for a change
// that ends there. The task's command is a trusted steward path (Spawn
// refuses one another account could replace) whose file is no program, so the
// task starts nothing.
func TestRealWindowsGuardSpawner_GuardThatNeverStartsFails(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	root := filepath.Join(longTempDir(t), "CFGMS")
	trustDirs(t, guardPaths(root))
	exe := trustedGuardExe(t, root, filepath.Join("1.0.0", guardHelperExeName))
	sp := windowsGuardSpawner{
		taskName:  throwawayTask(t, filepath.Join(t.TempDir(), guardReleaseFile), ""),
		root:      root,
		startWait: 3 * time.Second,
	}
	mustNoError(t, WritePending(Paths{Root: root}, Pending{Version: "2"}))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := sp.Spawn(ctx, exe)
	require.ErrorIs(t, err, ErrGuardNotStarted)
	assert.True(t, testTask(sp.taskName).Registered(), "the failed Spawn left its task registered")

	mustNoError(t, sp.Withdraw(ctx))
	assert.False(t, testTask(sp.taskName).Registered(), "Withdraw deletes the task")
	assert.True(t, fileGone(guardTaskDefinitionPath(Paths{Root: root})), "and its definition file")
	var _ GuardWithdrawer = sp
}

// TestRealWindowsGuardSpawner_UntrustedGuardExe_RegistersNothing: Task
// Scheduler starts the guard executable as SYSTEM, also at boot, so Spawn
// refuses one another account could replace (a write grant for Users on the
// executable or a directory from versions\ down to it, or a non-admin owner)
// with ErrUntrustedDir before it writes the task definition or registers the
// task.
func TestRealWindowsGuardSpawner_UntrustedGuardExe_RegistersNothing(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	root := filepath.Join(longTempDir(t), "CFGMS")
	p := guardPaths(root)
	trustDirs(t, p)
	exe := trustedGuardExe(t, root, filepath.Join("2.0.0", guardHelperExeName))
	mustNoError(t, checkGuardRegistrationTrusted(p, exe), "the trusted guard executable passes")
	sp := windowsGuardSpawner{taskName: throwawayTask(t, filepath.Join(t.TempDir(), guardReleaseFile), ""), root: root}
	versionDir := filepath.Dir(exe)
	versions := filepath.Join(root, "versions")

	for _, c := range []struct {
		name, path, sddl, trusted string
	}{
		{"exe grants Users write", exe, trustedFileSDDL + "(A;;FA;;;BU)", trustedFileSDDL},
		{"exe owned by Users", exe, "O:BUD:P(A;;FA;;;SY)(A;;FA;;;BA)", trustedFileSDDL},
		{"version dir grants Users write", versionDir, trustedDirSDDL + "(A;;FA;;;BU)", trustedDirSDDL},
		{"versions grants Users write", versions, trustedDirSDDL + "(A;;FA;;;BU)", trustedDirSDDL},
	} {
		setDirSDDL(t, c.path, c.sddl)
		require.ErrorIs(t, sp.Spawn(context.Background(), exe), ErrUntrustedDir, c.name)
		assert.False(t, testTask(sp.taskName).Registered(), "%s: no task is registered", c.name)
		assert.True(t, fileGone(guardTaskDefinitionPath(p)), "%s: no task definition is written", c.name)
		setDirSDDL(t, c.path, c.trusted)
		mustNoError(t, checkGuardRegistrationTrusted(p, exe), "after %s was undone", c.name)
	}
}

// TestRealWindowsGuardSpawner_UntrustedPreviousDir_RegistersNothing: the guard
// copies launchers\previous to the fixed path as SYSTEM, so Spawn refuses a
// launchers\previous that grants anyone but SYSTEM and Administrators access
// (checkTrustedDirs) with ErrUntrustedDir before it writes the task
// definition or registers the task.
func TestRealWindowsGuardSpawner_UntrustedPreviousDir_RegistersNothing(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	root := filepath.Join(longTempDir(t), "CFGMS")
	p := realGuardPaths(root)
	trustDirs(t, p)
	exe := trustedGuardExe(t, root, filepath.Join("2.0.0", guardHelperExeName))
	sp := windowsGuardSpawner{taskName: throwawayTask(t, filepath.Join(t.TempDir(), guardReleaseFile), ""), root: root}
	previous := filepath.Dir(p.PreviousPath())

	setDirSDDL(t, previous, trustedDirSDDL+"(A;OICI;0x1200a9;;;BU)")
	require.ErrorIs(t, sp.Spawn(context.Background(), exe), ErrUntrustedDir, "launchers\\previous grants Users read")
	assert.False(t, testTask(sp.taskName).Registered(), "no task is registered")
	assert.True(t, fileGone(guardTaskDefinitionPath(p)), "no task definition is written")
	setDirSDDL(t, previous, trustedDirSDDL)
	mustNoError(t, checkGuardRegistrationTrusted(p, exe), "after launchers\\previous was trusted again")
}

// TestWindowsGuardSpawner_RejectsExeOutsideVersions: the spawner refuses a
// path outside <root>\versions\ before it calls schtasks.
func TestWindowsGuardSpawner_RejectsExeOutsideVersions(t *testing.T) {
	ciReportOnFailure(t)
	root := `C:\Program Files\CFGMS`
	sp := windowsGuardSpawner{taskName: `\CFGMSLauncherGuardTest_never_created`, root: root}
	err := sp.Spawn(context.Background(), filepath.Join(root, "cfgms-steward.exe"))
	require.ErrorContains(t, err, "is not under")
	assert.NotErrorIs(t, err, ErrGuardRunning)
}

// Preflight refuses a path outside <root>\versions\ or with a character the
// guard path rules refuse, and a guard executable that does not exist
// (checkGuardExeTrusted), and changes nothing.
func TestWindowsGuardSpawner_Preflight(t *testing.T) {
	ciReportOnFailure(t)
	root := filepath.Join(longTempDir(t), "CFGMS")
	sp := windowsGuardSpawner{taskName: `\CFGMSLauncherGuardTest_preflight_never_created`, root: root}
	require.Error(t, sp.Preflight(`C:\Windows\System32\cmd.exe`))
	require.Error(t, sp.Preflight(root+`\versions\1.2.3\"cfgms-steward.exe`))
	require.ErrorIs(t, sp.Preflight(root+`\versions\1.2.3\cfgms-steward.exe`), ErrUntrustedDir, "a missing guard executable")
	assert.True(t, fileGone(root), "Preflight creates nothing")
}

// TestRealWindowsGuardSpawner_PreflightRefusesUntrustedGuardExe: Preflight
// makes the guard executable check Spawn makes (checkGuardExeTrusted), so
// Place refuses a guard executable Users can write with ErrUntrustedDir before
// it stages the candidate, writes pending.json or moves it to the fixed path.
func TestRealWindowsGuardSpawner_PreflightRefusesUntrustedGuardExe(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	root := filepath.Join(longTempDir(t), "CFGMS")
	p := realGuardPaths(root)
	trustDirs(t, p)
	exe := trustedGuardExe(t, root, filepath.Join("2.0.0", guardHelperExeName))
	sp := windowsGuardSpawner{taskName: `\CFGMSLauncherGuardTest_preflight_never_created`, root: root}
	mustNoError(t, sp.Preflight(exe), "a trusted guard executable passes")

	setDirSDDL(t, exe, trustedFileSDDL+"(A;;FA;;;BU)")
	require.ErrorIs(t, sp.Preflight(exe), ErrUntrustedDir, "an executable Users can write")

	oldLauncher, newLauncher := []byte("running launcher"), []byte("candidate launcher")
	writeFile(t, p.LauncherPath, oldLauncher)
	src := filepath.Join(t.TempDir(), "launcher.bin")
	writeFile(t, src, newLauncher)
	req := PlaceRequest{Version: "1.1.0", SHA256: sha256Hex(newLauncher), SourcePath: src, StewardExe: exe}
	require.ErrorIs(t, Place(context.Background(), p, req, sp, time.Now), ErrUntrustedDir)
	assert.Equal(t, oldLauncher, readFile(t, p.LauncherPath), "the fixed path keeps the running launcher")
	assert.True(t, fileGone(p.PendingPath()), "no pending.json is written")
	staged, err := p.VersionDir("1.1.0")
	mustNoError(t, err)
	assert.True(t, fileGone(staged), "no candidate is staged")
	assert.False(t, testTask(sp.taskName).Registered(), "no task is registered")
}

// TestWindowsStillServiceProcess: the service process is terminated only
// while the SCM still reports the service, not Stopped, in the same process.
func TestWindowsStillServiceProcess(t *testing.T) {
	ciReportOnFailure(t)
	assert.True(t, stillServiceProcess(svc.Status{State: svc.StopPending, ProcessId: 42}, 42))
	assert.True(t, stillServiceProcess(svc.Status{State: svc.Running, ProcessId: 42}, 42))
	assert.False(t, stillServiceProcess(svc.Status{State: svc.Stopped, ProcessId: 42}, 42), "stopped meanwhile")
	assert.False(t, stillServiceProcess(svc.Status{State: svc.Running, ProcessId: 43}, 42), "restarted in another process")
	assert.False(t, stillServiceProcess(svc.Status{State: svc.Running}, 0), "no process")
}
