// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// osJob is the scheduled task of the job.
type osJob struct{ detachedjob.Job }

// Stop ends a running instance. Task Scheduler's answer is not reported: it is
// an error also when nothing ran.
func (j osJob) Stop(ctx context.Context) error {
	j.Job.Stop(ctx)
	return nil
}
