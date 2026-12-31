// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// The guard's names as a detached job (ADR-013 Amendment 1, point 6).
const (
	stewardServiceUnit = "cfgms-steward.service"
	guardUnitName      = "cfgms-launcher-guard"
	guardLaunchdLabel  = "com.cfgms.launcher-guard"
	// guardTaskName is the Task Scheduler path of the guard task.
	guardTaskName    = `\CFGMS\LauncherGuard`
	guardDescription = "CFGMS launcher guard"
	// guardTaskDescription is the guard task's description.
	guardTaskDescription = "CFGMS launcher guard (ADR-013 Amendment 1)"
	// guardTaskTimeLimit is the guard task's ExecutionTimeLimit (30 minutes).
	guardTaskTimeLimit = "PT30M"
	// registrationTempPrefix starts the name of the temp file the guard's unit
	// file or plist is written through.
	registrationTempPrefix = ".cfgms-launcher-guard-"
)

// guardJob is the guard of stewardExe as a detached job. The per-OS spawners
// add their paths and tools to it and check stewardExe (validateGuardExe,
// validateWindowsGuardExe) before they register it.
//
// After orders a boot-time guard behind the steward service on Linux, so its
// restart of the service does not race the service's own start. A guard that
// ends the change exits 0 and is not restarted. NoRestartExit keeps systemd
// from restarting a guard that cannot do better; launchd has no such list, so
// on macOS the guard command exits 0 for an error that carries
// ErrGuardCannotRetry (cmd/steward), and the plist brings the guard back at
// the next boot.
func guardJob(stewardExe string) detachedjob.Job {
	return detachedjob.Job{
		SystemdUnit:     guardUnitName,
		LaunchdLabel:    guardLaunchdLabel,
		WindowsTask:     guardTaskName,
		Description:     guardDescription,
		TaskDescription: guardTaskDescription,
		Exe:             stewardExe,
		Subcommand:      GuardSubcommand,
		After:           stewardServiceUnit,
		NoRestartExit:   GuardExitCannotRetry,
		TimeLimit:       guardTaskTimeLimit,
		TempPrefix:      registrationTempPrefix,
	}
}

// asGuardRunning turns detachedjob's report that the OS may still run the job
// into ErrGuardRunning. Any other error stays as it is.
func asGuardRunning(err error) error {
	if errors.Is(err, detachedjob.ErrJobRunning) {
		return ErrGuardRunning
	}
	return err
}

// jobRegistration is the guard's GuardRegistration: its registration as a
// detached job, removed by Job.Unregister.
type jobRegistration struct{ job detachedjob.Job }

// Remove unregisters the guard job. The guard calls it from inside the job, as
// its last step.
func (r jobRegistration) Remove(ctx context.Context) error { return r.job.Unregister(ctx) }
