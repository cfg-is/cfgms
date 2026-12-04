// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package batchjob

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const rollbackTimeout = 5 * time.Minute

// rollbackAppliedSteps dispatches CommandSyncConfig with PreviousConfigRef to every
// steward in a completed step, waits for callbacks, then transitions the job status.
//
// Result states:
//   - All compensating dispatches succeed → steps marked rolled_back; job → rolled_back.
//   - Any compensating dispatch fails     → job → failed.
//   - No completed steps (first batch failed) → job → paused (nothing to undo).
func (e *RollingBatchExecutor) rollbackAppliedSteps(ctx context.Context, job *business.BatchJob) {
	current, err := e.store.GetBatchJob(ctx, job.ID)
	if err != nil {
		e.logger.Error("Rollback: failed to fetch job state",
			"job_id", logging.SanitizeLogValue(job.ID), "error", logging.SanitizeLogValue(err.Error()))
		e.setRollbackJobStatus(ctx, job, business.BatchJobStatusFailed)
		return
	}

	completedSteps := completedStepsOf(current.Steps)
	if len(completedSteps) == 0 {
		// First batch failed — no forward progress to undo; pause for operator action.
		e.setRollbackJobStatus(ctx, job, business.BatchJobStatusPaused)
		e.logger.Info("Batch step failed with no prior completed steps; job paused",
			"job_id", logging.SanitizeLogValue(job.ID))
		return
	}

	e.logger.Info("Rolling back completed steps",
		"job_id", logging.SanitizeLogValue(job.ID),
		"completed_step_count", len(completedSteps))

	if e.rollbackSteps(ctx, job, completedSteps) {
		e.setRollbackJobStatus(ctx, job, business.BatchJobStatusRolledBack)
		e.logger.Info("Rollback completed",
			"job_id", logging.SanitizeLogValue(job.ID))
		return
	}
	e.setRollbackJobStatus(ctx, job, business.BatchJobStatusFailed)
	e.logger.Warn("Rollback failed; job marked failed",
		"job_id", logging.SanitizeLogValue(job.ID))
}

// completedStepsOf returns the steps whose status is completed, in order.
func completedStepsOf(steps []business.BatchStep) []business.BatchStep {
	var completed []business.BatchStep
	for _, step := range steps {
		if step.Status == business.BatchStepStatusCompleted {
			completed = append(completed, step)
		}
	}
	return completed
}

// rollbackSteps sends the compensating dispatch for each completed step and marks
// fully acknowledged steps rolled_back. It reports whether every step rolled back.
// A dispatch error stops further steps; partial steward failures continue.
// Each step gets one rollback job ID, saved before its dispatch and carried by its commands.
func (e *RollingBatchExecutor) rollbackSteps(ctx context.Context, job *business.BatchJob, completedSteps []business.BatchStep) bool {
	allSucceeded := true
	for i := range completedSteps {
		step := completedSteps[i]
		params := e.assignRollbackJobID(ctx, job, &step)
		failedIDs, dispatchErr := e.dispatchRollbackBatch(ctx, step.StewardIDs, params)
		if dispatchErr != nil {
			e.logger.Error("Rollback dispatch error",
				"job_id", logging.SanitizeLogValue(job.ID),
				"step", step.Index, "error", logging.SanitizeLogValue(dispatchErr.Error()))
			return false
		}
		if len(failedIDs) > 0 {
			allSucceeded = false
			e.logger.Warn("Rollback dispatch failed for some stewards",
				"job_id", logging.SanitizeLogValue(job.ID),
				"step", step.Index, "failed_count", len(failedIDs))
			continue
		}
		// All stewards in this step acknowledged rollback.
		step.Status = business.BatchStepStatusRolledBack
		if persistErr := e.store.UpdateBatchStep(ctx, job.ID, step); persistErr != nil {
			e.logger.Error("Rollback: failed to persist rolled_back step",
				"job_id", logging.SanitizeLogValue(job.ID),
				"step", step.Index, "error", logging.SanitizeLogValue(persistErr.Error()))
		}
	}
	return allSucceeded
}

// assignRollbackJobID gives step a new rollback job ID, saves it, and returns the step's
// compensating command params. A failed save is logged and does not stop the rollback.
func (e *RollingBatchExecutor) assignRollbackJobID(ctx context.Context, job *business.BatchJob, step *business.BatchStep) map[string]interface{} {
	step.RollbackJobID = uuid.New().String()
	if saveErr := e.store.UpdateBatchStep(ctx, job.ID, *step); saveErr != nil {
		e.logger.Error("Rollback: failed to save rollback job ID before dispatch",
			"job_id", logging.SanitizeLogValue(job.ID),
			"step", step.Index, "error", logging.SanitizeLogValue(saveErr.Error()))
	}
	return map[string]interface{}{
		"config_ref":      job.Config.PreviousConfigRef,
		"rollback_job_id": step.RollbackJobID,
	}
}

// setRollbackJobStatus persists the job's terminal rollback status and mirrors it
// onto job. A persistence failure is logged; the in-memory status is still set.
func (e *RollingBatchExecutor) setRollbackJobStatus(ctx context.Context, job *business.BatchJob, status business.BatchJobStatus) {
	if statusErr := e.store.UpdateBatchJobStatus(ctx, job.ID, status); statusErr != nil {
		e.logger.Error("Rollback: failed to set job status",
			"job_id", logging.SanitizeLogValue(job.ID),
			"status", string(status), "error", logging.SanitizeLogValue(statusErr.Error()))
	}
	job.Status = status
}

// dispatchRollbackBatch sends CommandSyncConfig with rollback params to all stewards
// in a previously-completed step and waits for callbacks.
// Returns the IDs of stewards that failed or timed out.
func (e *RollingBatchExecutor) dispatchRollbackBatch(ctx context.Context, stewardIDs []string, params map[string]interface{}) ([]string, error) {
	return e.dispatchSyncConfig(ctx, stewardIDs, syncDispatch{
		params:     params,
		timeout:    rollbackTimeout,
		timedOut:   "Rollback dispatch timed out for steward",
		sendFailed: "Failed to dispatch rollback to steward",
	})
}
