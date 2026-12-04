// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package batchjob

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// maxTransitionAttempts bounds the read-decide-write loop of applyTransition.
const maxTransitionAttempts = 3

// ErrActionNotAllowed is returned when the job's state does not allow the requested control action.
var ErrActionNotAllowed = errors.New("batch job state does not allow the action")

// ErrActionConflict is returned when the job changed state while the action was applied; the caller may try again.
var ErrActionConflict = errors.New("batch job changed state while the action was applied; try again")

var errActorRequired = errors.New("batchjob: actor is required")

// controlRule returns the transition an action applies to job, or nil when the job's state does not allow it.
type controlRule func(job *business.BatchJob) *business.BatchJobTransition

// Pause stops a pending or running job from starting further waves.
func Pause(ctx context.Context, store business.BatchJobStore, jobID, actor string) (*business.BatchJob, error) {
	return control(ctx, store, jobID, actor, business.BatchJobActionPause, pauseRule)
}

// Cancel ends a pending, running or paused job.
func Cancel(ctx context.Context, store business.BatchJobStore, jobID, actor string) (*business.BatchJob, error) {
	return control(ctx, store, jobID, actor, business.BatchJobActionCancel, cancelRule)
}

func pauseRule(job *business.BatchJob) *business.BatchJobTransition {
	if job.Status != business.BatchJobStatusPending && job.Status != business.BatchJobStatusRunning {
		return nil
	}
	return &business.BatchJobTransition{
		From: job.Status, FromPauseReason: job.PauseReason,
		To: business.BatchJobStatusPaused, PauseReason: business.BatchJobPauseReasonOperator,
	}
}

func cancelRule(job *business.BatchJob) *business.BatchJobTransition {
	if job.Status.Terminal() {
		return nil
	}
	return &business.BatchJobTransition{From: job.Status, FromPauseReason: job.PauseReason, To: business.BatchJobStatusCancelled}
}

// resumeRule also refuses while a step is failed: the wave in flight may have failed
// before the executor re-labelled the pause as step_failed.
func resumeRule(job *business.BatchJob) *business.BatchJobTransition {
	if job.Status != business.BatchJobStatusPaused || job.PauseReason != business.BatchJobPauseReasonOperator {
		return nil
	}
	if hasStepWithStatus(job, business.BatchStepStatusRunning) || hasStepWithStatus(job, business.BatchStepStatusFailed) {
		return nil
	}
	return &business.BatchJobTransition{
		From: business.BatchJobStatusPaused, FromPauseReason: business.BatchJobPauseReasonOperator,
		To: business.BatchJobStatusRunning,
	}
}

func hasStepWithStatus(job *business.BatchJob, status business.BatchStepStatus) bool {
	for _, s := range job.Steps {
		if s.Status == status {
			return true
		}
	}
	return false
}

// control applies rule as one transition that records action by actor.
func control(ctx context.Context, store business.BatchJobStore, jobID, actor string, action business.BatchJobAction, rule controlRule) (*business.BatchJob, error) {
	job, _, err := recordControl(ctx, store, jobID, actor, action, rule)
	return job, err
}

// recordControl applies rule as one transition that records action by actor, and
// returns the job as re-read after the write and the control action it wrote.
func recordControl(
	ctx context.Context,
	store business.BatchJobStore,
	jobID, actor string,
	action business.BatchJobAction,
	rule controlRule,
) (*business.BatchJob, business.BatchJobControlAction, error) {
	if actor == "" {
		return nil, business.BatchJobControlAction{}, errActorRequired
	}
	var written business.BatchJobControlAction
	job, err := applyTransition(ctx, store, jobID, func(job *business.BatchJob) (*business.BatchJobTransition, error) {
		t := rule(job)
		if t == nil {
			return nil, ErrActionNotAllowed
		}
		written = business.BatchJobControlAction{Action: action, Actor: actor, At: time.Now().UTC()}
		t.Action = &written
		return t, nil
	})
	if errors.Is(err, business.ErrBatchJobStatusConflict) {
		return nil, written, ErrActionConflict
	}
	if err != nil {
		return nil, written, err
	}
	return job, written, nil
}

// controlGeneration returns the position after action in job.ControlActions,
// searching from the end.
func controlGeneration(job *business.BatchJob, action business.BatchJobControlAction) (int, bool) {
	for i := len(job.ControlActions) - 1; i >= 0; i-- {
		a := job.ControlActions[i]
		if a.Action == action.Action && a.Actor == action.Actor && a.At.Equal(action.At) {
			return i + 1, true
		}
	}
	return 0, false
}

// applyTransition reads the job, lets decide choose a transition and applies it.
// When the stored status or pause reason moved between read and write it re-reads and re-decides,
// at most maxTransitionAttempts times, then returns the last conflict error.
// It returns the job as read after the write, or as last read when decide chose
// no transition.
func applyTransition(
	ctx context.Context,
	store business.BatchJobStore,
	jobID string,
	decide func(job *business.BatchJob) (*business.BatchJobTransition, error),
) (*business.BatchJob, error) {
	var lastErr error
	for attempt := 0; attempt < maxTransitionAttempts; attempt++ {
		job, err := store.GetBatchJob(ctx, jobID)
		if err != nil {
			return nil, fmt.Errorf("batchjob: read job: %w", err)
		}
		t, err := decide(job)
		if err != nil || t == nil {
			return job, err
		}
		lastErr = store.TransitionBatchJobStatus(ctx, jobID, *t)
		if lastErr == nil {
			return rereadJob(ctx, store, jobID)
		}
		if !errors.Is(lastErr, business.ErrBatchJobStatusConflict) {
			return nil, fmt.Errorf("batchjob: transition job: %w", lastErr)
		}
	}
	return nil, lastErr
}

func rereadJob(ctx context.Context, store business.BatchJobStore, jobID string) (*business.BatchJob, error) {
	job, err := store.GetBatchJob(ctx, jobID)
	if err != nil {
		return nil, fmt.Errorf("batchjob: read job after transition: %w", err)
	}
	return job, nil
}
