// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"path/filepath"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// Job registers, starts and removes the detached job of the OS. NewJob is the
// production one.
type Job interface {
	// Available reports, without changing anything, whether this host can run
	// the job.
	Available() error
	Register(ctx context.Context) error
	Start(ctx context.Context) error
	// Stop ends a running instance and a pending restart.
	Stop(ctx context.Context) error
	// Unregister removes the registration, also one that is partly gone.
	Unregister(ctx context.Context) error
}

// splitUnregister is a Job whose Unregister ends a job that calls it from
// inside (macOS), so the job deletes its folder between the two parts.
type splitUnregister interface {
	RemoveRegistrationFiles() error
	Bootout(ctx context.Context) error
}

// NewJob is the job of the folder, DefaultFolder in production.
func NewJob(folder string) Job { return osJob{definition(folder)} }

// DefaultFolder is the folder of the job on this OS.
func DefaultFolder() string { return defaultFolder }

// definition is the job as detachedjob registers it.
func definition(folder string) detachedjob.Job {
	return detachedjob.Job{
		SystemdUnit:        systemdUnit,
		LaunchdLabel:       launchdLabel,
		WindowsTask:        windowsTask,
		Description:        description,
		Exe:                CopyPath(folder),
		Subcommand:         Subcommand,
		After:              stewardUnit,
		NoRestartExit:      exitNoRestart,
		TimeLimit:          taskTimeLimit,
		TaskDefinitionPath: filepath.Join(folder, taskFileName),
		TempPrefix:         tempPrefix,
	}
}
