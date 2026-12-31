// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// osJob is the LaunchDaemon of the job. It is a splitUnregister.
type osJob struct{ detachedjob.Job }

// Start boots out a finished instance and bootstraps the job.
func (j osJob) Start(ctx context.Context) error {
	if err := j.ClearFinished(ctx); err != nil {
		return err
	}
	return j.Job.Start(ctx)
}

// Stop does nothing: launchd ends a job when Unregister boots it out.
func (j osJob) Stop(context.Context) error { return nil }
