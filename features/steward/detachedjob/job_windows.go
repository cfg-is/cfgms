// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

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
)

// On Windows a job is a SYSTEM scheduled task with a boot trigger, handled
// through schtasks.exe with fixed arguments (no shell, no PowerShell). Task
// Scheduler starts the task's process itself, so the program is not in the
// steward service's job object (the launcher's kill-on-close job) and lives
// through a stop of the service. The task stays registered until Unregister or
// Delete, so Task Scheduler runs it again at boot.

// maxSchtasksOutput bounds the schtasks output quoted in an error.
const maxSchtasksOutput = 512

// Available reports, without running anything, whether this host can register
// and start the job: schtasks.exe is at its fixed path.
func (j Job) Available() error { return requireRegularFile(schtasksPath()) }

// Registered reports whether the task is registered, from its file in the Task
// Scheduler store (%SystemRoot%\System32\Tasks\<task path>). That check reads
// no localized schtasks message. A store that cannot be read counts as
// registered, so the schtasks call that follows reports the error.
func (j Job) Registered() bool {
	_, err := os.Lstat(filepath.Join(systemDirectory(), "Tasks", strings.TrimPrefix(j.WindowsTask, `\`)))
	return !errors.Is(err, fs.ErrNotExist)
}

// Register registers the task, which must not be registered, from the
// definition of TaskXML, written to TaskDefinitionPath, and reads the
// registration back: it must run as SYSTEM and execute exactly
// `<Exe> <Subcommand>` (VerifyTaskXML). A registration that does not verify is
// deleted again.
func (j Job) Register(ctx context.Context) error {
	def, err := j.TaskXML()
	if err != nil {
		return err
	}
	// #nosec G306 -- the definition holds no secret; 0600 keeps it to SYSTEM and Administrators.
	if err := os.WriteFile(j.TaskDefinitionPath, def, 0o600); err != nil {
		return fmt.Errorf("detachedjob: write task definition: %w", err)
	}
	if err := runSchtasks(ctx, schtasksCreateArgs(j.WindowsTask, j.TaskDefinitionPath)); err != nil {
		return fmt.Errorf("detachedjob: register task: %w", err)
	}
	if err := j.VerifyRegistration(ctx); err != nil {
		// Never leave a registration behind that did not verify. Nothing ran
		// it yet, so there is no instance to end.
		if delErr := j.Delete(ctx); delErr != nil {
			return errors.Join(err, delErr)
		}
		return err
	}
	return nil
}

// RegisteredTaskXML is the registered task as `schtasks /Query /XML` prints
// it.
func (j Job) RegisteredTaskXML(ctx context.Context) ([]byte, error) {
	// #nosec G204 -- absolute schtasks.exe path and fixed arguments.
	out, err := exec.CommandContext(ctx, schtasksPath(), schtasksQueryXMLArgs(j.WindowsTask)...).Output()
	if err != nil {
		return nil, fmt.Errorf("detachedjob: read back task: %w", err)
	}
	return out, nil
}

// VerifyRegistration reads the registered task and verifies it
// (VerifyTaskXML).
func (j Job) VerifyRegistration(ctx context.Context) error {
	out, err := j.RegisteredTaskXML(ctx)
	if err != nil {
		return err
	}
	return j.VerifyTaskXML(out)
}

// Start runs the task (/Run) unless Task Scheduler runs it already (one it
// started at boot, say). The task's IgnoreNew policy also makes a /Run that
// races such a start a no-op, and a /Run that fails while the task runs is not
// an error either. /Run only queues the start.
func (j Job) Start(ctx context.Context) error {
	if running, stateErr := j.Running(ctx); stateErr == nil && running {
		return nil
	}
	err := runSchtasks(ctx, schtasksRunArgs(j.WindowsTask))
	if err == nil {
		return nil
	}
	if running, stateErr := j.Running(ctx); stateErr == nil && running {
		return nil
	}
	return fmt.Errorf("detachedjob: run task: %w", err)
}

// Stop ends a running instance of a registered task (/End). /End fails for a
// task that is not running, so its result is not reported.
func (j Job) Stop(ctx context.Context) {
	if j.Registered() {
		_ = runSchtasks(ctx, schtasksEndArgs(j.WindowsTask))
	}
}

// Delete deletes the task (/Delete /F) without ending a running instance. A
// task that is not registered, also one that went away while /Delete ran, is
// not an error.
func (j Job) Delete(ctx context.Context) error {
	if !j.Registered() {
		return nil
	}
	if err := runSchtasks(ctx, schtasksDeleteArgs(j.WindowsTask)); err != nil && j.Registered() {
		return fmt.Errorf("detachedjob: delete task: %w", err)
	}
	return nil
}

// Unregister deletes the task definition file and then the task (Delete). It
// never ends a running instance (/End), so a job may call it from inside the
// task. Whether Task Scheduler ends the running instance of a task that is
// deleted is not relied on, so such a job calls Unregister as its last step. A
// task or file that is already gone is not an error.
func (j Job) Unregister(ctx context.Context) error {
	var errs []error
	if err := os.Remove(j.TaskDefinitionPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, fmt.Errorf("detachedjob: remove task definition: %w", err))
	}
	return errors.Join(append(errs, j.Delete(ctx))...)
}

// WaitIdle returns nil once Task Scheduler does not run the task; it ends
// nothing. While the task runs it asks claimed, every poll, whether the
// running instance has made itself known (by taking a lock, say) and then
// returns ErrJobRunning. When the task still runs unclaimed after timeout it
// returns ErrStillRunning. A task state that cannot be read, and an error of
// claimed, are returned.
func (j Job) WaitIdle(ctx context.Context, timeout, poll time.Duration, claimed func(context.Context) (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		running, err := j.Running(ctx)
		if err != nil || !running {
			return err
		}
		held, err := claimed(ctx)
		if err != nil {
			return err
		}
		if held {
			return ErrJobRunning
		}
		if time.Now().After(deadline) {
			return ErrStillRunning
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// Task states (TASK_STATE) of IRegisteredTask.State in which Task Scheduler
// runs the task or is about to.
const (
	taskStateQueued  = 2
	taskStateRunning = 4
)

// Running reports whether Task Scheduler runs the task (or has queued a run of
// it), from the task's State through the Task Scheduler COM API, which reads
// no localized schtasks text and, unlike the last run result, is never left
// over from before a reboot. A task that is not registered does not run.
func (j Job) Running(ctx context.Context) (bool, error) {
	if !j.Registered() {
		return false, nil
	}
	type result struct {
		state int32
		err   error
	}
	done := make(chan result, 1)
	go func() {
		state, err := queryTaskState(j.WindowsTask)
		done <- result{state, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			if !j.Registered() {
				return false, nil
			}
			return false, fmt.Errorf("detachedjob: read the state of task %s: %w", j.WindowsTask, r.err)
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
		return 0, fmt.Errorf("read State: the value is %T, not a 32-bit integer", state.Value())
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

// runSchtasks runs schtasks.exe with args and returns an error that quotes its
// (bounded) output when it fails.
func runSchtasks(ctx context.Context, args []string) error {
	exe := schtasksPath()
	// #nosec G204 -- absolute schtasks.exe path and fixed arguments built by
	// the schtasks*Args functions.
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
