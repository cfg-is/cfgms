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
	"runtime"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Windows mechanism (ADR-013 Amendment 1, point 6): the guard runs as the
// scheduled task \CFGMS\LauncherGuard as SYSTEM, with a boot trigger. Task
// Scheduler starts the task's process itself, so the guard is not in the
// steward service's job object (the launcher's kill-on-close job) and lives
// through the service stop it causes. The task stays registered while the
// change is pending, so Task Scheduler starts the guard again at boot; the
// guard deletes it once no change is pending (windowsTaskRegistration). The
// service's binary path in the SCM never changes: installAtFixedPath renames
// files under it.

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
	// guardBusyTimeout bounds Spawn's wait for a guard that Task Scheduler
	// runs from a registration Spawn must replace to take guard.lock.
	guardBusyTimeout = 15 * time.Second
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

// windowsGuardSpawner registers and runs the guard as a SYSTEM scheduled task
// with a boot trigger through schtasks.exe with fixed arguments (no shell, no
// PowerShell). taskName and root are fields so tests use a throwaway task and
// a temporary root through the same code.
//
// The guard deletes the task once no change is pending. A task an earlier
// guard left (one that could not finish) is run again by the next Spawn when
// it verifies for that Spawn's steward executable, and replaced otherwise.
// Spawn never ends a running guard (no /End): Task Scheduler may have started
// one at boot that has not taken guard.lock yet.
type windowsGuardSpawner struct {
	taskName string
	root     string
	// startWait bounds the wait for the started guard; zero means
	// guardStartTimeout.
	startWait time.Duration
	// busyWait bounds the wait for a running guard of a registration Spawn
	// must replace to take guard.lock; zero means guardBusyTimeout.
	busyWait time.Duration
}

// GuardFacility names the OS facility the guard runs through on this OS.
// Preflight returns ErrUnsupported when it is not available on the host
// (schtasks.exe in the system directory missing).
const GuardFacility = "Task Scheduler"

// NewGuardSpawner returns the spawner of the \CFGMS\LauncherGuard task.
func NewGuardSpawner() GuardSpawner { return productionTaskSpawner() }

func productionTaskSpawner() windowsGuardSpawner {
	return windowsGuardSpawner{taskName: guardTaskName, root: DefaultPaths().Root}
}

// Spawn starts `"<stewardExe>" launcher-guard` as SYSTEM. stewardExe must be
// a steward binary under <root>\versions\ that no other account could replace
// (checkGuardRegistrationTrusted: the launcher directories, every directory
// from <root>\versions\ down to it and the executable itself); otherwise it
// returns ErrUntrustedDir before it writes or registers anything. It returns
// ErrGuardRunning when a guard holds guard.lock, and when Task Scheduler runs
// a registration Spawn would have to replace (ensureRegistered).
func (g windowsGuardSpawner) Spawn(ctx context.Context, stewardExe string) error {
	if err := validateWindowsGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	// guardPaths names launchers\previous\<name>, so checkTrustedDirs
	// checks launchers\previous, which the guard copies to the fixed path.
	p := guardPaths(g.root)
	if err := checkGuardRegistrationTrusted(p, stewardExe); err != nil {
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
	if err := g.ensureRegistered(ctx, exe, p, stewardExe); err != nil {
		return err
	}
	if err := g.runTask(ctx, exe); err != nil {
		return err
	}
	// /Run only queues the start. Confirm the guard runs, so that Place
	// restores the previous launcher when it never does.
	return waitGuardStarted(ctx, p, restarted, g.startTimeout(), guardStartPoll)
}

// runTask runs the task (/Run) unless Task Scheduler runs it already (one it
// started at boot, say); that guard then takes guard.lock, which Spawn waits
// for. The task's IgnoreNew policy also makes a /Run that races such a start
// a no-op, and a /Run that fails while the task runs is not an error either.
func (g windowsGuardSpawner) runTask(ctx context.Context, exe string) error {
	if running, stateErr := guardTaskRunning(ctx, g.taskName); stateErr == nil && running {
		return nil
	}
	err := runSchtasks(ctx, exe, schtasksRunArgs(g.taskName))
	if err == nil {
		return nil
	}
	if running, stateErr := guardTaskRunning(ctx, g.taskName); stateErr == nil && running {
		return nil
	}
	return fmt.Errorf("launcherupdate: run guard task: %w", err)
}

func (g windowsGuardSpawner) startTimeout() time.Duration {
	if g.startWait > 0 {
		return g.startWait
	}
	return guardStartTimeout
}

// guardTaskDefinitionPath is <Root>\launchers\guard-task.xml, the task
// definition Spawn hands to schtasks /Create.
func guardTaskDefinitionPath(p Paths) string { return filepath.Join(p.Dir(), "guard-task.xml") }

func (g windowsGuardSpawner) busyTimeout() time.Duration {
	if g.busyWait > 0 {
		return g.busyWait
	}
	return guardBusyTimeout
}

// ensureRegistered leaves the guard task registered for stewardExe. A
// registration that verifies for stewardExe (verifyGuardTask) is kept as it
// is, also while Task Scheduler runs it. Any other registration is replaced,
// but never while Task Scheduler runs it (waitTaskIdle): Spawn ends no guard.
func (g windowsGuardSpawner) ensureRegistered(ctx context.Context, exe string, p Paths, stewardExe string) error {
	if guardTaskRegistered(g.taskName) {
		if readBackGuardTask(ctx, exe, g.taskName, stewardExe) == nil {
			return nil
		}
		if err := g.waitTaskIdle(ctx, p); err != nil {
			return err
		}
		if err := unregisterGuardTask(ctx, exe, g.taskName); err != nil {
			return err
		}
	}
	return createGuardTask(ctx, exe, g.taskName, p, stewardExe)
}

// waitTaskIdle returns nil once Task Scheduler does not run the task. While it
// does, it waits at most busyTimeout for that guard to take guard.lock and
// then returns ErrGuardRunning; a guard that has not taken the lock by then
// is left running too, and ErrGuardRunning is returned all the same. A task
// state that cannot be read is an error.
func (g windowsGuardSpawner) waitTaskIdle(ctx context.Context, p Paths) error {
	deadline := time.Now().Add(g.busyTimeout())
	for {
		running, err := guardTaskRunning(ctx, g.taskName)
		if err != nil || !running {
			return err
		}
		held, err := guardLockHeld(ctx, p)
		if err != nil {
			return err
		}
		if held {
			return ErrGuardRunning
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: task %s runs a guard that has not taken guard.lock within %s", ErrGuardRunning, g.taskName, g.busyTimeout())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(guardStartPoll):
		}
	}
}

// createGuardTask registers the guard task, which must not be registered,
// from the definition from guardTaskXML, written to guardTaskDefinitionPath,
// and reads the registration back: it must run as SYSTEM and execute exactly
// `<stewardExe> launcher-guard` (verifyGuardTask). A registration that does
// not verify is deleted again.
func createGuardTask(ctx context.Context, exe, taskName string, p Paths, stewardExe string) error {
	def, err := guardTaskXML(stewardExe)
	if err != nil {
		return err
	}
	xmlPath := guardTaskDefinitionPath(p)
	// #nosec G306 -- the definition holds no secret; 0600 keeps it to SYSTEM and Administrators.
	if err := os.WriteFile(xmlPath, def, 0o600); err != nil {
		return fmt.Errorf("launcherupdate: write guard task definition: %w", err)
	}
	if err := runSchtasks(ctx, exe, schtasksCreateArgs(taskName, xmlPath)); err != nil {
		return fmt.Errorf("launcherupdate: register guard task: %w", err)
	}
	if err := readBackGuardTask(ctx, exe, taskName, stewardExe); err != nil {
		// Never leave a registration behind that did not verify. Nothing ran
		// it yet, so there is no instance to end.
		if delErr := unregisterGuardTask(ctx, exe, taskName); delErr != nil {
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

// Task states (TASK_STATE) of IRegisteredTask.State in which Task Scheduler
// runs the task or is about to.
const (
	taskStateQueued  = 2
	taskStateRunning = 4
)

// guardTaskRunning reports whether Task Scheduler runs the task (or has queued
// a run of it), from the task's State through the Task Scheduler COM API, which
// reads no localized schtasks text and, unlike the last run result, is never
// left over from before a reboot. A task that is not registered does not run.
func guardTaskRunning(ctx context.Context, taskName string) (bool, error) {
	if !guardTaskRegistered(taskName) {
		return false, nil
	}
	type result struct {
		state int32
		err   error
	}
	done := make(chan result, 1)
	go func() {
		state, err := queryTaskState(taskName)
		done <- result{state, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			if !guardTaskRegistered(taskName) {
				return false, nil
			}
			return false, fmt.Errorf("launcherupdate: read the state of task %s: %w", taskName, r.err)
		}
		return r.state == taskStateQueued || r.state == taskStateRunning, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// queryTaskState reads IRegisteredTask.State of the task through the
// Schedule.Service COM object, on a locked OS thread with its own COM
// initialization.
func queryTaskState(taskName string) (int32, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		// S_FALSE: COM was initialized on this thread already; it still
		// needs its CoUninitialize.
		var oleErr *ole.OleError
		if !errors.As(err, &oleErr) || oleErr.Code() != 1 {
			return 0, fmt.Errorf("initialize COM: %w", err)
		}
	}
	defer ole.CoUninitialize()

	unknown, err := oleutil.CreateObject("Schedule.Service")
	if err != nil {
		return 0, fmt.Errorf("create Schedule.Service: %w", err)
	}
	defer unknown.Release()
	service, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return 0, fmt.Errorf("query Schedule.Service: %w", err)
	}
	defer service.Release()
	return registeredTaskState(service, taskName)
}

// registeredTaskState connects the Schedule.Service object and reads the
// State of the task.
func registeredTaskState(service *ole.IDispatch, taskName string) (int32, error) {
	if _, err := oleutil.CallMethod(service, "Connect"); err != nil {
		return 0, fmt.Errorf("connect to Task Scheduler: %w", err)
	}
	folderPath, leaf := splitTaskName(taskName)
	folder, err := callDispatch(service, "GetFolder", folderPath)
	if err != nil {
		return 0, err
	}
	defer folder.Release()
	task, err := callDispatch(folder, "GetTask", leaf)
	if err != nil {
		return 0, err
	}
	defer task.Release()
	state, err := oleutil.GetProperty(task, "State")
	if err != nil {
		return 0, fmt.Errorf("read State: %w", err)
	}
	defer func() { _ = state.Clear() }()
	v, ok := state.Value().(int32)
	if !ok {
		return 0, fmt.Errorf("State is %T, not a 32-bit integer", state.Value())
	}
	return v, nil
}

// callDispatch calls method on obj with arg and returns the IDispatch it
// returns, which the caller releases.
func callDispatch(obj *ole.IDispatch, method, arg string) (*ole.IDispatch, error) {
	v, err := oleutil.CallMethod(obj, method, arg)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", method, arg, err)
	}
	d := v.ToIDispatch()
	if d == nil {
		_ = v.Clear()
		return nil, fmt.Errorf("%s(%q) returned no object", method, arg)
	}
	return d, nil
}

// splitTaskName splits a task path such as \CFGMS\LauncherGuard into its
// folder (\CFGMS; \ for a task at the root) and its name.
func splitTaskName(taskName string) (folder, name string) {
	i := strings.LastIndex(taskName, `\`)
	if i < 0 {
		return `\`, taskName
	}
	folder = taskName[:i]
	if folder == "" {
		folder = `\`
	}
	return folder, taskName[i+1:]
}

// unregisterGuardTask deletes the task (/Delete /F) without ending a running
// instance. A task that is not registered, also one that went away while
// /Delete ran, is not an error.
func unregisterGuardTask(ctx context.Context, exe, taskName string) error {
	if !guardTaskRegistered(taskName) {
		return nil
	}
	if err := runSchtasks(ctx, exe, schtasksDeleteArgs(taskName)); err != nil && guardTaskRegistered(taskName) {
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

// defaultGuardRegistration is the \CFGMS\LauncherGuard task under the
// production launcher root.
func defaultGuardRegistration() GuardRegistration { return productionTaskSpawner().registration() }

// windowsTaskRegistration is the guard task's registration: the task in Task
// Scheduler and the definition file Spawn wrote for it.
type windowsTaskRegistration struct {
	taskName       string
	definitionPath string
}

func (g windowsGuardSpawner) registration() windowsTaskRegistration {
	return windowsTaskRegistration{taskName: g.taskName, definitionPath: guardTaskDefinitionPath(Paths{Root: g.root})}
}

// Remove deletes the task definition file and then the task (schtasks
// /Delete /F). It never ends a running instance (/End): the guard calls Remove
// from inside the task. Whether Task Scheduler ends the running instance of a
// task that is deleted is not relied on, so the guard calls Remove as its last
// step, after the change's result and pending.json are final. A task or file
// that is already gone is not an error.
func (r windowsTaskRegistration) Remove(ctx context.Context) error {
	var errs []error
	if err := os.Remove(r.definitionPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, fmt.Errorf("launcherupdate: remove guard task definition: %w", err))
	}
	return errors.Join(append(errs, unregisterGuardTask(ctx, schtasksPath(), r.taskName))...)
}

// stopGuardTimeout bounds StopGuard's and Withdraw's schtasks calls and their
// wait for the guard.
const stopGuardTimeout = 30 * time.Second

// StopGuard ends a running \CFGMS\LauncherGuard task, removes its
// registration and waits until no guard holds guard.lock. Install and
// uninstall call it before they cancel a launcher change. A task that is not
// registered is not an error; any other schtasks failure, and a guard still
// running when stopGuardTimeout ends, is returned.
func StopGuard() error {
	ctx, cancel := context.WithTimeout(context.Background(), stopGuardTimeout)
	defer cancel()
	return productionTaskSpawner().stop(ctx)
}

// Withdraw ends a guard a failed Spawn may still have started and removes the
// task registration (GuardWithdrawer), bounded by stopGuardTimeout, so no boot
// trigger stays for a change Place ends.
func (g windowsGuardSpawner) Withdraw(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, stopGuardTimeout)
	defer cancel()
	return g.stop(ctx)
}

// stop ends a running instance of the task (/End), removes the registration
// and waits until no guard holds guard.lock.
func (g windowsGuardSpawner) stop(ctx context.Context) error {
	if guardTaskRegistered(g.taskName) {
		// /End fails for a task that is not running; Remove decides.
		_ = runSchtasks(ctx, schtasksPath(), schtasksEndArgs(g.taskName))
	}
	if err := g.registration().Remove(ctx); err != nil {
		return err
	}
	return WaitGuardStopped(ctx, Paths{Root: g.root})
}

// Preflight reports whether a guard can be started for stewardExe without
// changing anything: the path must pass the guard path rules, the executable
// and every directory from <root>\versions\ down to it must pass the trust
// check Spawn makes (checkGuardExeTrusted, ErrUntrustedDir), and schtasks.exe
// must be a regular file at its fixed path. Place calls it before it writes
// pending.json or moves the new launcher to the fixed path, so a guard
// executable another account could replace is refused before anything
// changes.
func (g windowsGuardSpawner) Preflight(stewardExe string) error {
	if err := validateWindowsGuardExe(g.root, stewardExe); err != nil {
		return err
	}
	if err := checkGuardExeTrusted(g.root, stewardExe); err != nil {
		return err
	}
	if err := requireRegularFile(schtasksPath()); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return nil
}
