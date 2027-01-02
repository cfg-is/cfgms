// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// Windows mechanism (ADR-013 Amendment 1, point 6): the guard runs as the
// scheduled task \CFGMS\LauncherGuard as SYSTEM, with a boot trigger
// (detachedjob.Job). Task Scheduler starts the task's process itself, so the
// guard is not in the steward service's job object (the launcher's
// kill-on-close job) and lives through the service stop it causes. The task
// stays registered while the change is pending, so Task Scheduler starts the
// guard again at boot; the guard deletes it once no change is pending
// (jobRegistration). The service's binary path in the SCM never changes:
// installAtFixedPath renames files under it.

const (
	// stewardServiceName is the steward's Windows service
	// (cmd/steward/service windowsServiceName).
	stewardServiceName = "CFGMSSteward"
	// serviceStopTimeout bounds the wait for the service to stop. The
	// launcher reports Stopped once its steward child has exited.
	serviceStopTimeout = 60 * time.Second
	servicePollEvery   = 250 * time.Millisecond
	// serviceKillWait bounds the wait for Stopped after the service process
	// was terminated.
	serviceKillWait = 30 * time.Second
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
// with a boot trigger (detachedjob.Job). taskName and root are fields so tests
// use a throwaway task and a temporary root through the same code.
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
	job := g.job(stewardExe)
	if err := g.ensureRegistered(ctx, job, p); err != nil {
		return err
	}
	if err := job.Start(ctx); err != nil {
		return err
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

// guardTaskDefinitionPath is <Root>\launchers\guard-task.xml, the task
// definition Spawn hands to schtasks /Create.
func guardTaskDefinitionPath(p Paths) string { return filepath.Join(p.Dir(), "guard-task.xml") }

// job is the guard task of stewardExe with the spawner's task name and the
// definition file under its launcher root.
func (g windowsGuardSpawner) job(stewardExe string) detachedjob.Job {
	j := guardJob(stewardExe)
	j.WindowsTask = g.taskName
	j.TaskDefinitionPath = guardTaskDefinitionPath(Paths{Root: g.root})
	return j
}

func (g windowsGuardSpawner) busyTimeout() time.Duration {
	if g.busyWait > 0 {
		return g.busyWait
	}
	return guardBusyTimeout
}

// ensureRegistered leaves job registered. A registration that verifies for it
// (Job.VerifyRegistration) is kept as it is, also while Task Scheduler runs
// it. Any other registration is replaced, but never while Task Scheduler runs
// it (waitTaskIdle): Spawn ends no guard.
func (g windowsGuardSpawner) ensureRegistered(ctx context.Context, job detachedjob.Job, p Paths) error {
	if job.Registered() {
		if job.VerifyRegistration(ctx) == nil {
			return nil
		}
		if err := g.waitTaskIdle(ctx, job, p); err != nil {
			return err
		}
		if err := job.Delete(ctx); err != nil {
			return err
		}
	}
	return job.Register(ctx)
}

// waitTaskIdle returns nil once Task Scheduler does not run the task. While it
// does, it waits at most busyTimeout for that guard to take guard.lock and
// then returns ErrGuardRunning; a guard that has not taken the lock by then
// is left running too, and ErrGuardRunning is returned all the same. A task
// state that cannot be read is an error.
func (g windowsGuardSpawner) waitTaskIdle(ctx context.Context, job detachedjob.Job, p Paths) error {
	err := job.WaitIdle(ctx, g.busyTimeout(), guardStartPoll, func(ctx context.Context) (bool, error) {
		return guardLockHeld(ctx, p)
	})
	if errors.Is(err, detachedjob.ErrStillRunning) {
		return fmt.Errorf("%w: task %s runs a guard that has not taken guard.lock within %s", ErrGuardRunning, job.WindowsTask, g.busyTimeout())
	}
	return asGuardRunning(err)
}

// defaultGuardRegistration is the \CFGMS\LauncherGuard task under the
// production launcher root.
func defaultGuardRegistration() GuardRegistration { return productionTaskSpawner().registration() }

// registration is the guard task's registration: the task in Task Scheduler
// and the definition file Spawn wrote for it. It does not depend on the
// steward executable.
func (g windowsGuardSpawner) registration() jobRegistration { return jobRegistration{g.job("")} }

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
	g.job("").Stop(ctx)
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
	if err := g.job(stewardExe).Available(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return nil
}
