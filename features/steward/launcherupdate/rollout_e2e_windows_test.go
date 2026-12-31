// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The Windows part of the end-to-end launcher rollout tests
// (rollout_e2e_test.go). The service is a throwaway service of the real
// Service Control Manager, defined like the production CFGMSSteward service
// (cmd/steward/service/manager_windows.go): its binary path is the launcher's
// fixed path with `run --root ...` and it has the same restart recovery
// actions; it starts on demand, so a service a failed cleanup left never
// starts at boot. The launcher runs under it as a real Windows service
// (svc.Run) and supervises the stand-in in its kill-on-close job object. The
// guard runs from a throwaway SYSTEM scheduled task registered by the
// production spawner, and removes that task as its last step.

// TestRealWindowsE2E_NewLauncherReplacesFixedPathAndServiceRunsIt: criterion
// 3 under the real Service Control Manager and Task Scheduler.
func TestRealWindowsE2E_NewLauncherReplacesFixedPathAndServiceRunsIt(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	runRolloutCommits(t, newWindowsTestService(t), currentBaseline(t))
}

// TestRealWindowsE2E_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController:
// criterion 4 under the real Service Control Manager and Task Scheduler.
func TestRealWindowsE2E_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	runRolloutRollsBack(t, newWindowsTestService(t), currentBaseline(t))
}

// TestRealWindowsE2E_FromFloorLauncher_NewLauncherReplacesFixedPathAndServiceRunsIt:
// criterion 3 under the real Service Control Manager and Task Scheduler for a
// steward installed with the floor release's launcher, which predates the
// launcher rollout.
func TestRealWindowsE2E_FromFloorLauncher_NewLauncherReplacesFixedPathAndServiceRunsIt(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	base := floorBaseline(t)
	keepStewardServiceRegistered(t)
	runRolloutCommits(t, newWindowsTestService(t), base)
}

// TestRealWindowsE2E_FromFloorLauncher_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController:
// criterion 4 under the real Service Control Manager and Task Scheduler for a
// steward installed with the floor release's launcher: the guard puts the
// floor launcher back.
func TestRealWindowsE2E_FromFloorLauncher_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	base := floorBaseline(t)
	keepStewardServiceRegistered(t)
	runRolloutRollsBack(t, newWindowsTestService(t), base)
}

// keepStewardServiceRegistered makes sure a CFGMSSteward service is registered
// while the floor launcher runs, and removes one it registered at cleanup.
// The floor launcher, running as any SCM service, re-creates a missing
// CFGMSSteward registration every 10 seconds (its service self-repair, which
// later launchers do only when they run as that service). In production it
// is that service, so the registration exists; without one the floor launcher
// under the throwaway service would register the real steward service on the
// runner. The stand-in registration is disabled, so it never starts. It must
// be in place before newWindowsTestService, which then knows the service
// existed and leaves it be; cleanups run last-registered first, so it is
// deleted after the throwaway service stopped.
func keepStewardServiceRegistered(t *testing.T) {
	t.Helper()
	if serviceExists(t, stewardServiceName) {
		return
	}
	exe, err := os.Executable()
	mustNoError(t, err)
	scm, err := mgr.Connect()
	mustNoError(t, err)
	t.Cleanup(func() { _ = scm.Disconnect() })
	h, err := scm.CreateService(stewardServiceName, exe, mgr.Config{
		StartType:   mgr.StartDisabled,
		DisplayName: "CFGMS launcher rollout test stand-in registration",
	})
	mustNoError(t, err, "register the stand-in CFGMSSteward service")
	t.Cleanup(func() {
		stopAndDeleteTestService(t, h)
		// A deleted service stays registered until the SCM drops it. Wait for
		// that, so the next floor test sees no CFGMSSteward and registers its
		// own stand-in instead of trusting one that is about to disappear.
		deadline := time.Now().Add(30 * time.Second)
		for serviceExists(t, stewardServiceName) {
			if time.Now().After(deadline) {
				ciAnnotate(t, "the stand-in CFGMSSteward registration was not removed within 30s")
				t.Errorf("the stand-in %s registration was not removed within 30s", stewardServiceName)
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	})
}

// windowsTestService is the throwaway steward service. task is the throwaway
// guard task, named once guardSpawner ran.
type windowsTestService struct {
	service string
	task    string
	root    string
}

// newWindowsTestService names the throwaway service and checks, at cleanup,
// that the run did not create the production CFGMSSteward service: the
// launcher's registration self-repair must act only under that name.
func newWindowsTestService(t *testing.T) *windowsTestService {
	t.Helper()
	existed := serviceExists(t, stewardServiceName)
	t.Cleanup(func() {
		if !existed && serviceExists(t, stewardServiceName) {
			deleteService(t, stewardServiceName)
			ciAnnotate(t, "the launcher under the test service created the CFGMSSteward service")
			t.Errorf("the launcher under the test service created the %s service", stewardServiceName)
		}
	})
	return &windowsTestService{service: fmt.Sprintf("CFGMSLauncherE2E_%d_%d", os.Getpid(), rolloutSeq.Add(1))}
}

func (s *windowsTestService) name() string { return s.service }

// start creates the service running argv, with the production recovery
// actions, and starts it. Cleanup stops it, waits until it is stopped and
// deletes it.
func (s *windowsTestService) start(t *testing.T, argv []string) {
	t.Helper()
	scm, err := mgr.Connect()
	mustNoError(t, err)
	t.Cleanup(func() { _ = scm.Disconnect() })
	svcH, err := scm.CreateService(s.service, argv[0], mgr.Config{
		StartType:   mgr.StartManual,
		DisplayName: s.service,
	}, argv[1:]...)
	mustNoError(t, err, "create the test service")
	t.Cleanup(func() { stopAndDeleteTestService(t, svcH) })
	mustNoError(t, svcH.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 86400))
	mustNoError(t, svcH.SetRecoveryActionsOnNonCrashFailures(true))
	mustNoError(t, svcH.Start(), "start the test service")
}

// stopAndDeleteTestService deletes the service, stops it (bounded) and closes
// its handle; the SCM removes it once it is stopped and no handle is open.
// Deleting first keeps a pending recovery restart from starting it again. The
// launcher's job object ends the stand-in with it.
func stopAndDeleteTestService(t *testing.T, s *mgr.Service) {
	t.Helper()
	if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		t.Errorf("cleanup: delete the test service: %v", err)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			break
		}
		if st.State == svc.Running {
			_, _ = s.Control(svc.Stop)
		}
		if time.Now().After(deadline) {
			t.Errorf("cleanup: the test service did not stop (state %d)", st.State)
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	_ = s.Close()
}

// mainPID is the process ID of the running service, or 0.
func (s *windowsTestService) mainPID(t *testing.T) int {
	st, ok := s.query()
	if !ok || st.State != svc.Running {
		return 0
	}
	return int(st.ProcessId)
}

// query reports the service's status; ok is false when it cannot be read.
func (s *windowsTestService) query() (svc.Status, bool) {
	scm, err := mgr.Connect()
	if err != nil {
		return svc.Status{}, false
	}
	defer func() { _ = scm.Disconnect() }()
	h, err := scm.OpenService(s.service)
	if err != nil {
		return svc.Status{}, false
	}
	defer func() { _ = h.Close() }()
	st, err := h.Query()
	return st, err == nil
}

// requireExecutes checks that the fixed path holds want, that process pid was
// started from the fixed path (its image name) and that it was created after
// notBefore, when the fixed path already held want. Windows renames a running
// launcher aside rather than replacing its file, so a process started before
// the change keeps the old bytes; one started from the fixed path after it runs
// the bytes now there. The creation time is compared with creationSlack of
// room, as the kernel may stamp it at a coarser clock tick than time.Now.
func (s *windowsTestService) requireExecutes(t *testing.T, pid int, fixedPath, want string, notBefore time.Time) {
	t.Helper()
	if got, err := FileSHA256(fixedPath); err != nil || got != want {
		failf(t, "fixed path SHA-256 = %s, %v; want %s", got, err, want)
	}
	image, created, err := processImage(uint32(pid))
	if err != nil {
		failf(t, "read process %d: %v", pid, err)
	}
	if !strings.EqualFold(longPath(image), longPath(fixedPath)) {
		failf(t, "the service's main process %d runs %s, not the fixed path %s", pid, image, fixedPath)
	}
	if created.Before(notBefore.Add(-creationSlack)) {
		failf(t, "the service's main process %d was created at %s, before the fixed path held the launcher (%s)",
			pid, created.Format(time.RFC3339Nano), notBefore.Format(time.RFC3339Nano))
	}
}

// creationSlack is the room requireExecutes gives a process creation time.
const creationSlack = time.Second

// longPath is path with 8.3 short names expanded, or path when that fails.
func longPath(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return path
	}
	return windows.UTF16ToString(buf[:n])
}

// processImage returns the image file name process pid was started from and
// its creation time.
func processImage(pid uint32) (string, time.Time, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", time.Time{}, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", time.Time{}, err
	}
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return "", time.Time{}, err
	}
	return windows.UTF16ToString(buf[:n]), time.Unix(0, creation.Nanoseconds()), nil
}

// guardSpawner is the production task spawner for root with a throwaway task
// name, which it writes next to the guard executable for the guard's own
// registration. Cleanup ends the guard and removes the task.
func (s *windowsTestService) guardSpawner(t *testing.T, root, guardExe string) GuardSpawner {
	t.Helper()
	sp := throwawayTaskSpawner(t, root, guardExe)
	s.task, s.root = sp.taskName, root
	return sp
}

// requireGuardEnded waits until the guard deleted its task and released
// guard.lock, then checks exit.txt when the guard wrote it (Task Scheduler may
// end the running instance of a task that is deleted, and the guard deletes
// its task as its last step; the caller checks result.json either way), and
// that the task definition file is gone.
func (s *windowsTestService) requireGuardEnded(t *testing.T, guardExe string, want State) {
	t.Helper()
	waitTaskGone(t, windowsGuardSpawner{taskName: s.task, root: s.root}, guardExe, time.Minute)
	requireGuardExitIfWritten(t, guardExe, fmt.Sprintf("state=%s err=<nil>", want))
	if !fileGone(guardTaskDefinitionPath(Paths{Root: s.root})) {
		failf(t, "the guard task definition file is still there")
	}
}

// log is the service's status, the guard task's status and the last Service
// Control Manager events: the launcher under the SCM has no console, so its
// own output is not kept.
func (s *windowsTestService) log(*testing.T) string {
	var b strings.Builder
	if st, ok := s.query(); ok {
		fmt.Fprintf(&b, "state=%d pid=%d win32_exit=%d service_exit=%d\n",
			st.State, st.ProcessId, st.Win32ExitCode, st.ServiceSpecificExitCode)
	} else {
		b.WriteString("service status not readable\n")
	}
	if s.task != "" {
		fmt.Fprintf(&b, "--- task %s ---\n%s\n", s.task,
			commandOutput(systemTool("schtasks.exe"), "/Query", "/TN", s.task, "/V", "/FO", "LIST"))
	}
	fmt.Fprintf(&b, "--- Service Control Manager events ---\n%s\n", commandOutput(
		systemTool("wevtutil.exe"), "qe", "System",
		"/q:*[System[Provider[@Name='Service Control Manager']]]", "/c:8", "/rd:true", "/f:text"))
	return b.String()
}

// systemTool is name in the Windows system directory.
func systemTool(name string) string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		dir = `C:\Windows\System32`
	}
	return filepath.Join(dir, name)
}

// commandOutput runs a fixed system tool for the diagnostics, bounded to 20
// seconds, and returns its output with any error.
func commandOutput(exe string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// #nosec G204 -- test diagnostics: fixed system tool paths and arguments.
	out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("%s(%v)", out, err)
	}
	return string(out)
}

// serviceExists reports whether the SCM has a service called name.
func serviceExists(t *testing.T, name string) bool {
	t.Helper()
	scm, err := mgr.Connect()
	mustNoError(t, err)
	defer func() { _ = scm.Disconnect() }()
	h, err := scm.OpenService(name)
	if err != nil {
		return false
	}
	_ = h.Close()
	return true
}

// deleteService deletes the service called name, for a cleanup.
func deleteService(t *testing.T, name string) {
	t.Helper()
	scm, err := mgr.Connect()
	if err != nil {
		return
	}
	defer func() { _ = scm.Disconnect() }()
	h, err := scm.OpenService(name)
	if err != nil {
		return
	}
	stopAndDeleteTestService(t, h)
}

// failf fails the test with the message, also as a CI annotation.
func failf(t *testing.T, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	ciAnnotate(t, msg)
	t.Fatal(msg)
}
