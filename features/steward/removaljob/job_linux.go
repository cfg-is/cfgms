// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"errors"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// osJob is the systemd unit of the job.
type osJob struct{ detachedjob.Job }

// Start clears a failed state, the start limit included, and starts the unit.
func (j osJob) Start(ctx context.Context) error {
	if err := j.ResetFailed(ctx); err != nil {
		return err
	}
	return j.Job.Start(ctx)
}

// Unregister removes the unit and then the failed state systemd may keep.
func (j osJob) Unregister(ctx context.Context) error {
	return errors.Join(j.Job.Unregister(ctx), j.ResetFailed(ctx))
}
