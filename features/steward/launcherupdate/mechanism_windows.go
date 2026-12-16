// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Windows mechanism (ADR-013 Amendment 1, point 6): the guard runs as a
// one-time scheduled task as SYSTEM. Task Scheduler starts the task's process
// itself, so the guard is not in the steward service's job object (the
// launcher's kill-on-close job) and lives through the service stop it causes.
// The service's binary path in the SCM never changes: installAtFixedPath
// renames files under it.

const (
	// stewardServiceName is the steward's Windows service
	// (cmd/steward/service windowsServiceName).
	stewardServiceName = "CFGMSSteward"
	// guardTaskName is the Task Scheduler path of the guard task.
	guardTaskName = `\CFGMS\LauncherGuard`
	// serviceStopTimeout bounds the wait for the service to stop. The
	// launcher reports Stopped once its steward child has exited.
	serviceStopTimeout = 60 * time.Second
	servicePollEvery   = 250 * time.Millisecond
	// serviceKillWait bounds the wait for Stopped after the service process
	// was terminated.
	serviceKillWait = 30 * time.Second
	// maxSchtasksOutput bounds the schtasks output quoted in an error.
	maxSchtasksOutput = 512
	// guardStartTimeout bounds the wait, after /Run, for the guard to take
	// guard.lock or record RestartedAt.
	guardStartTimeout = 30 * time.Second
	guardStartPoll    = 250 * time.Millisecond
)

// windowsServiceController restarts a Windows service through the SCM. name
// is a field so tests restart a throwaway service through the same code.
type windowsServiceController struct {
	name        string
	stopTimeout time.Duration
	poll        time.Duration
	// killWait bounds the wait for Stopped after the service process was
	// terminated; zero means serviceKillWait.
	killWait time.Duration
}

// errServiceWaitTimeout is returned by waitWhile when its deadline passes.
var errServiceWaitTimeout = errors.New("launcherupdate: service did not reach the expected state in time")

// NewServiceController returns the controller of the CFGMSSteward service.
func NewServiceController() ServiceController {
	return windowsServiceController{name: stewardServiceName, stopTimeout: serviceStopTimeout, poll: servicePollEvery}
}

// Restart stops the service, waits (bounded by stopTimeout and ctx) until the
// SCM reports it Stopped, and starts it again. A service that does not stop
// in time has its process terminated. A stopped service is just started. It
// returns once the SCM accepted the start.
func (c windowsServiceController) Restart(ctx context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("launcherupdate: connect to the service control manager: %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(c.name)
	if err != nil {
		return fmt.Errorf("launcherupdate: open service %s: %w", c.name, err)
	}
	defer func() { _ = s.Close() }()

	if err := c.stop(ctx, s); err != nil {
		return err
	}
	// ERROR_SERVICE_ALREADY_RUNNING means something started the service after
	// it stopped; that start also ran the binary now at the fixed path.
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("launcherupdate: start service %s: %w", c.name, err)
	}
	return nil
}

// stop brings the service to Stopped. A service still starting is first
// waited out, because it cannot accept Stop yet.
func (c windowsServiceController) stop(ctx context.Context, s *mgr.Service) error {
	err := c.stopGracefully(ctx, s)
	if errors.Is(err, errServiceWaitTimeout) {
		return c.terminate(ctx, s)
	}
	return err
}

// stopGracefully sends Stop and waits until Stopped, at most stopTimeout. A
// service still starting is first waited out, because it cannot accept Stop
// yet.
func (c windowsServiceController) stopGracefully(ctx context.Context, s *mgr.Service) error {
	deadline := time.Now().Add(c.stopTimeout)
	st, err := c.waitWhile(ctx, s, deadline, func(st svc.State) bool { return st == svc.StartPending })
	if err != nil {
		return err
	}
	if st == svc.Stopped {
		return nil
	}
	if st != svc.StopPending {
		_, err := s.Control(svc.Stop)
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("launcherupdate: stop service %s: %w", c.name, err)
		}
	}
	_, err = c.waitWhile(ctx, s, deadline, func(st svc.State) bool { return st != svc.Stopped })
	return err
}

// terminate ends the service's process when it did not stop in time (a hung
// launcher must not block the guard), then waits up to killWait for the SCM to
// report Stopped. The launcher's kill-on-close job object then ends the
// steward under it.
func (c windowsServiceController) terminate(ctx context.Context, s *mgr.Service) error {
	q, err := s.Query()
	if err != nil {
		return fmt.Errorf("launcherupdate: query service %s: %w", c.name, err)
	}
	if stillServiceProcess(q, q.ProcessId) {
		if err := terminateServiceProcess(s, q.ProcessId); err != nil {
			return fmt.Errorf("launcherupdate: terminate service %s process %d: %w", c.name, q.ProcessId, err)
		}
	}
	_, err = c.waitWhile(ctx, s, time.Now().Add(c.terminateWait()), func(st svc.State) bool { return st != svc.Stopped })
	return err
}

func (c windowsServiceController) terminateWait() time.Duration {
	if c.killWait > 0 {
		return c.killWait
	}
	return serviceKillWait
}

// terminateServiceProcess opens pid, then asks the SCM again and terminates
// the process only while the service still runs in that same process. The
// open handle pins the process object, so a pid the SCM still reports after
// the open cannot have been reused by another program.
func terminateServiceProcess(s *mgr.Service, pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	q, err := s.Query()
	if err != nil {
		return err
	}
	if !stillServiceProcess(q, pid) {
		return nil
	}
	return windows.TerminateProcess(h, 1)
}

// stillServiceProcess reports whether status shows the service running (in
// any state but Stopped) in process pid.
func stillServiceProcess(status svc.Status, pid uint32) bool {
	return pid != 0 && status.State != svc.Stopped && status.ProcessId == pid
}

// waitWhile polls the service state while busy(state) holds and returns the
// first state for which it does not. It fails when ctx ends or deadline
// passes first.
func (c windowsServiceController) waitWhile(ctx context.Context, s *mgr.Service, deadline time.Time, busy func(svc.State) bool) (svc.State, error) {
	for {
		q, err := s.Query()
		if err != nil {
			return 0, fmt.Errorf("launcherupdate: query service %s: %w", c.name, err)
		}
		if !busy(q.State) {
			return q.State, nil
		}
		if time.Now().After(deadline) {
			return q.State, fmt.Errorf("%w: service %s, last state %d", errServiceWaitTimeout, c.name, q.State)
		}
		select {
		case <-ctx.Done():
			return q.State, ctx.Err()
		case <-time.After(c.poll):
		}
	}
}

// windowsGuardSpawner registers and runs the guard as a one-time SYSTEM
// scheduled task through schtasks.exe with fixed arguments (no shell, no
// PowerShell). taskName and root are fields so tests use a throwaway task and
// a temporary root through the same code.
//
// A finished task stays registered: the next Spawn replaces it.
type windowsGuardSpawner struct {
	taskName string
	root     string
	// startWait bounds the wait for the started guard; zero means
	// guardStartTimeout.
	startWait time.Duration
}

// NewGuardSpawner returns the spawner of the \CFGMS\LauncherGuard task.
func NewGuardSpawner() GuardSpawner {
	return windowsGuardSpawner{taskName: guardTaskName, root: DefaultPaths().Root}
}

// Spawn starts `"<stewardExe>" launcher-guard` as SYSTEM. stewardExe must be
// a steward binary under <root>\versions\. It returns ErrGuardRunning when the
// guard task is running already.
func (g windowsGuardSpawner) Spawn(ctx context.Context, stewardExe string) error {
	if err := validateWindowsGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	p := Paths{Root: g.root}
	if err := checkTrustedDirs(p); err != nil {
		return err
	}
	// A running guard holds guard.lock for its whole run. The lock, not the
	// task's Last Result, decides: a result left at "running" by a reboot
	// would otherwise block every later change.
	held, err := guardLockHeld(ctx, p)
	if err != nil {
		return err
	}
	if held {
		return ErrGuardRunning
	}
	// RestartedAt already set (a re-spawn) is no sign of the new guard.
	restarted, err := pendingRestarted(p)
	if err != nil {
		return err
	}
	exe := schtasksPath()
	if err := registerGuardTask(ctx, exe, g.taskName, p, stewardExe); err != nil {
		return err
	}
	if err := runSchtasks(ctx, exe, schtasksRunArgs(g.taskName)); err != nil {
		return fmt.Errorf("launcherupdate: run guard task: %w", err)
	}
	// /Run only queues the start. Confirm the guard runs, so that Place
	// restores the previous launcher when it never does.
	return waitGuardStarted(ctx, p, restarted, g.startTimeout(), guardStartPoll)
}

func (g windowsGuardSpawner) startTimeout() time.Duration {
	if g.startWait > 0 {
		return g.startWait
	}
	return guardStartTimeout
}

// registerGuardTask replaces any earlier registration of the guard task with
// the definition from guardTaskXML, written to <Root>\launchers\guard-task.xml,
// and reads the registration back: it must run as SYSTEM and execute exactly
// `<stewardExe> launcher-guard`.
func registerGuardTask(ctx context.Context, exe, taskName string, p Paths, stewardExe string) error {
	if err := deleteGuardTask(ctx, exe, taskName); err != nil {
		return err
	}
	def, err := guardTaskXML(stewardExe)
	if err != nil {
		return err
	}
	xmlPath := filepath.Join(p.Dir(), "guard-task.xml")
	// #nosec G306 -- the definition holds no secret; 0600 keeps it to SYSTEM and Administrators.
	if err := os.WriteFile(xmlPath, def, 0o600); err != nil {
		return fmt.Errorf("launcherupdate: write guard task definition: %w", err)
	}
	if err := runSchtasks(ctx, exe, schtasksCreateArgs(taskName, xmlPath)); err != nil {
		return fmt.Errorf("launcherupdate: register guard task: %w", err)
	}
	if err := readBackGuardTask(ctx, exe, taskName, stewardExe); err != nil {
		// Never leave a registration behind that did not verify.
		if delErr := deleteGuardTask(ctx, exe, taskName); delErr != nil {
			return errors.Join(err, delErr)
		}
		return err
	}
	return nil
}

// readBackGuardTask reads the registered task and verifies it
// (verifyGuardTask).
func readBackGuardTask(ctx context.Context, exe, taskName, stewardExe string) error {
	// #nosec G204 -- absolute schtasks.exe path and fixed arguments.
	out, err := exec.CommandContext(ctx, exe, schtasksQueryXMLArgs(taskName)...).Output()
	if err != nil {
		return fmt.Errorf("launcherupdate: read back guard task: %w", err)
	}
	return verifyGuardTask(out, stewardExe)
}

// guardTaskRegistered reports whether the task is registered, from its file in
// the Task Scheduler store (%SystemRoot%\System32\Tasks\<task path>). That
// check reads no localized schtasks message. A store that cannot be read
// counts as registered, so the schtasks call that follows reports the error.
func guardTaskRegistered(taskName string) bool {
	_, err := os.Lstat(filepath.Join(systemDirectory(), "Tasks", strings.TrimPrefix(taskName, `\`)))
	return !errors.Is(err, fs.ErrNotExist)
}

// deleteGuardTask ends and deletes the task. A task that is not registered is
// already gone. /End fails for a task that is not running, so its error is
// not used; the /Delete error is.
func deleteGuardTask(ctx context.Context, exe, taskName string) error {
	if !guardTaskRegistered(taskName) {
		return nil
	}
	_ = runSchtasks(ctx, exe, schtasksEndArgs(taskName))
	if err := runSchtasks(ctx, exe, schtasksDeleteArgs(taskName)); err != nil {
		return fmt.Errorf("launcherupdate: delete guard task: %w", err)
	}
	return nil
}

// runSchtasks runs schtasks.exe with args and returns an error that quotes its
// (bounded) output when it fails.
func runSchtasks(ctx context.Context, exe string, args []string) error {
	// #nosec G204 -- absolute schtasks.exe path and fixed arguments built by
	// the schtasks*Args functions from a validated steward path.
	out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(string(out))
	if len(msg) > maxSchtasksOutput {
		msg = msg[:maxSchtasksOutput]
	}
	return fmt.Errorf("%s %s: %w: %s", filepath.Base(exe), args[0], err, msg)
}

// systemDirectory is the Windows system directory from GetSystemDirectory,
// with C:\Windows\System32 when that call fails or is not absolute. It does
// not read the environment.
func systemDirectory() string {
	dir, err := windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(dir) {
		return `C:\Windows\System32`
	}
	return dir
}

// schtasksPath is <system directory>\schtasks.exe.
func schtasksPath() string { return filepath.Join(systemDirectory(), "schtasks.exe") }

// defaultGuardRegistration is nil on Windows: the guard leaves its
// \CFGMS\LauncherGuard task registered when it ends, as before, and the next
// Spawn replaces it (deleting it from inside the task would end the guard
// itself through /End). StopGuard still ends and deletes it for install and
// uninstall.
func defaultGuardRegistration() GuardRegistration { return nil }

// stopGuardTimeout bounds StopGuard's schtasks calls.
const stopGuardTimeout = 30 * time.Second

// StopGuard ends a running \CFGMS\LauncherGuard task, deletes its
// registration and waits until no guard holds guard.lock. Install and
// uninstall call it before they cancel a launcher change. A task that is not
// registered is not an error; any other schtasks failure, and a guard still
// running when stopGuardTimeout ends, is returned.
func StopGuard() error {
	ctx, cancel := context.WithTimeout(context.Background(), stopGuardTimeout)
	defer cancel()
	return stopGuardTask(ctx, schtasksPath(), guardTaskName, DefaultPaths())
}

// stopGuardTask is StopGuard for any task name and launcher root.
func stopGuardTask(ctx context.Context, exe, taskName string, p Paths) error {
	if err := deleteGuardTask(ctx, exe, taskName); err != nil {
		return err
	}
	return WaitGuardStopped(ctx, p)
}

// Preflight reports whether a guard can be started for stewardExe without
// changing anything: the path must pass the guard path rules and schtasks.exe
// must be a regular file at its fixed path.
func (g windowsGuardSpawner) Preflight(stewardExe string) error {
	if err := validateWindowsGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	if err := requireRegularFile(schtasksPath()); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return nil
}
