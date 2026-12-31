// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

import "errors"

// Job is one program that the OS runs detached from the steward service, as
// root or SYSTEM, now and at every boot while it is registered. It is started
// as `<Exe> <Subcommand>` with no other argument. The fields of the other OSes
// are not read.
//
// Exe, Subcommand and the names go into the registration as they are (the
// plist and the task definition escape them). The caller validates Exe
// (ValidatePOSIXExe, ValidateWindowsExe, CheckExeTrusted) and passes constants
// for everything else.
type Job struct {
	// SystemdUnit is the unit name without ".service".
	SystemdUnit string
	// LaunchdLabel is the LaunchDaemon's label.
	LaunchdLabel string
	// WindowsTask is the task path, `\Folder\Name`.
	WindowsTask string
	// Description is the unit's description.
	Description string
	// TaskDescription is the task's description; empty means Description.
	TaskDescription string
	// Exe is the absolute path of the program.
	Exe string
	// Subcommand is the one fixed argument.
	Subcommand string
	// After is the systemd unit the job is ordered behind; empty means none.
	After string
	// NoRestartExit is the exit status on which systemd does not restart the
	// job; zero means none.
	NoRestartExit int
	// TimeLimit is the task's ExecutionTimeLimit, such as "PT30M".
	TimeLimit string
	// TaskDefinitionPath is where Register writes the task definition that it
	// hands to Task Scheduler.
	TaskDefinitionPath string
	// TempPrefix starts the name of the temp file a unit file or plist is
	// written through; Unregister removes leftovers that carry it. It starts
	// with a dot and belongs to this job alone.
	TempPrefix string
	// UnitPath is the unit file; empty means
	// /etc/systemd/system/<SystemdUnit>.service.
	UnitPath string
	// Systemctl is the systemctl to run; empty means SystemctlPath().
	Systemctl string
	// PlistPath is the plist; empty means
	// /Library/LaunchDaemons/<LaunchdLabel>.plist.
	PlistPath string
	// AlsoRemove are further files Unregister deletes with the plist.
	AlsoRemove []string
}

func (j Job) taskDescription() string {
	if j.TaskDescription != "" {
		return j.TaskDescription
	}
	return j.Description
}

// LaunchdThrottleSeconds is the LaunchDaemon's ThrottleInterval: launchd
// starts a job that exited unsuccessfully again no sooner than this. While it
// waits, the job is not "not running". It is defined for every OS so that a
// caller's wait can be computed and tested everywhere.
const LaunchdThrottleSeconds = 60

var (
	// ErrJobRunning is returned when the OS may still run the job.
	ErrJobRunning = errors.New("detachedjob: the job is running or may be")
	// ErrStillRunning is returned by the Windows WaitIdle when Task Scheduler
	// still runs the task at the end of the wait and nothing claimed it.
	ErrStillRunning = errors.New("detachedjob: the job still runs")
	// ErrUntrustedDir is returned when a directory or file could be changed by
	// an account other than the one the job runs as.
	ErrUntrustedDir = errors.New("detachedjob: directory is not trusted")
)
