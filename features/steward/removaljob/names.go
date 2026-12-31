// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"path/filepath"
	"time"
)

// The fixed names of the job. The package documentation lists all of them.
const (
	// Subcommand is the steward subcommand the job runs.
	Subcommand = "agent-removal"

	systemdUnit  = "cfgms-agent-removal"
	launchdLabel = "com.cfgms.agent-removal"
	windowsTask  = `\CFGMS-AgentRemoval`
	tempPrefix   = ".cfgms-agent-removal-"
	description  = "CFGMS agent removal"
	// taskTimeLimit is the task's ExecutionTimeLimit: room for the removal and
	// an hour of report retries.
	taskTimeLimit = "PT2H"
	// unregisterTries bounds the removal of the task, which the job does last.
	unregisterTries = 3
	// stewardUnit orders a job that starts at boot behind the steward service,
	// so the service does not start after the job stopped it.
	stewardUnit = "cfgms-steward.service"

	markerName   = "removal.json"
	goName       = "go"
	lockName     = "job.lock"
	taskFileName = "task.xml"
)

const (
	// lockProbe bounds one look at whether job.lock is held.
	lockProbe = 100 * time.Millisecond
	pollEvery = 100 * time.Millisecond
)

// CopyPath is the path of the copy of the steward in folder, the program the
// job is registered with.
func CopyPath(folder string) string { return filepath.Join(folder, copyName) }
