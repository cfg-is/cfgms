// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package batchjob

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const batchStepTimeout = 10 * time.Minute

var errRunAlreadyStarted = errors.New("executor: resumed run already started")

// FleetQuery is the steward metadata lookup interface the executor depends on.
// Defined here (not in the fleet package) to avoid the import cycle:
//
//	batchjob → fleet → business → batchjob
//
// The real wiring uses a thin adapter around fleet.FleetQuery; tests use a
// static fleet query that returns a fixed list of StewardMeta.
type FleetQuery interface {
	// Lookup returns metadata for the given steward IDs. IDs the fleet source
	// does not know are omitted; the result is never wider than ids.
	Lookup(ctx context.Context, ids []string) ([]StewardMeta, error)
}

// QuorumChecker partitions a steward list so no batch violates cluster-quorum rules.
// A nil QuorumChecker performs naive round-robin partitioning only.
type QuorumChecker interface {
	Partition(stewards []StewardMeta, batchSize int) [][]string
}

// CommandPublisher is the slice of the controller command publisher the batch
// executor needs. It is an interface so this package does not import
// features/controller/commands, which would close an import cycle through
// pkg/cache and the storage business interfaces.
type CommandPublisher interface {
	PublishCommandWithCallback(
		ctx context.Context,
		stewardID string,
		cmdType controlplaneTypes.CommandType,
		params map[string]interface{},
		timeout time.Duration,
		onComplete func(event *controlplaneTypes.Event),
		onTimeout func(),
	) (string, error)
}

// RollingBatchExecutor dispatches CommandSyncConfig to stewards in sequential batches,
// advancing to the next batch only when all members of the current batch succeed and
// the stored job is still running. Pause, Resume and Cancel act on the stored job only;
// the executor reads that state before every wave and starts a wave only through
// StartBatchStep, which stores the step as running in the same atomic write that
// checks the job is still running with no newer control action. On a batch failure the job becomes
// rolled_back or failed (when PreviousConfigRef is set, compensating dispatches are sent
// to already-completed batches) or paused with reason step_failed (no baseline); a
// cancelled job is left as it is.
type RollingBatchExecutor struct {
	store       business.BatchJobStore
	fleetQuery  FleetQuery
	publisher   CommandPublisher
	quorumCheck QuorumChecker
	logger      logging.Logger
}

// NewRollingBatchExecutor creates an executor with the provided dependencies.
// quorumCheck may be nil; in that case naive round-robin partitioning is used.
func NewRollingBatchExecutor(
	store business.BatchJobStore,
	fleetQuery FleetQuery,
	publisher CommandPublisher,
	quorumCheck QuorumChecker,
	logger logging.Logger,
) *RollingBatchExecutor {
	return &RollingBatchExecutor{
		store:       store,
		fleetQuery:  fleetQuery,
		publisher:   publisher,
		quorumCheck: quorumCheck,
		logger:      logger,
	}
}

// Execute starts a pending job and runs its waves until they are done, a wave
// fails, or the stored job stops being running.
//
//  1. Read the stored job. Its Targets (deduplicated) are the authorized recipient
//     set; they are never re-resolved from Selector or TenantID.
//  2. Partition the targets into waves (quorum-aware or naive round-robin). IDs
//     without metadata are still dispatched.
//  3. Transition pending -> running. A job paused or cancelled before its first
//     wave is left as it is and nothing is sent.
//  4. Before each wave, re-read the job and stop when it is no longer running or
//     an operator control action was recorded since the run started; then claim
//     the wave with StartBatchStep, which refuses it on the same condition
//     atomically, and send nothing for a refused wave.
//  5. All waves done and the run still owns the job → transition running -> completed.
//
// job receives the stored status as it changes. No control action can be recorded
// while the job stays pending, so the action count read before the start
// transition is the run's generation.
func (e *RollingBatchExecutor) Execute(ctx context.Context, job *business.BatchJob) error {
	p, err := e.planRun(ctx, job.ID)
	if err != nil {
		return err
	}
	start := business.BatchJobTransition{From: business.BatchJobStatusPending, To: business.BatchJobStatusRunning}
	if err := e.store.TransitionBatchJobStatus(ctx, job.ID, start); err != nil {
		if errors.Is(err, business.ErrBatchJobStatusConflict) {
			e.mirrorStatus(ctx, job)
			return nil
		}
		return fmt.Errorf("executor: set running: %w", err)
	}
	job.Status = business.BatchJobStatusRunning
	return e.runWaves(ctx, job, p)
}

// Resume moves an operator-paused job back to running and returns the job as read
// after the write and the run that continues it, for the caller to start. The run
// works on its own copy of the job and sends to the targets that are in no started
// step, with step indexes after the highest stored one; with nothing left it
// completes the job. The run is single use: a second call returns an error and
// sends nothing. A caller that never starts the run leaves the job running with no
// run; an operator recovers by pausing and resuming it again. A state that does not
// allow the resume returns ErrActionNotAllowed; a job that kept changing state while
// the resume was applied returns ErrActionConflict.
func (e *RollingBatchExecutor) Resume(ctx context.Context, jobID, actor string) (*business.BatchJob, func(context.Context) error, error) {
	job, written, err := recordControl(ctx, e.store, jobID, actor, business.BatchJobActionResume, resumeRule)
	if err != nil {
		return nil, nil, err
	}
	// The run's generation is the position of its own resume action: taking the
	// count from a later read would let a run whose resume was already superseded
	// by a pause and another resume share a generation with the newer run.
	generation, found := controlGeneration(job, written)
	if !found {
		return nil, nil, errors.New("executor: resume action not found after write")
	}
	runJob := *job
	var started atomic.Bool
	run := func(runCtx context.Context) error {
		if !started.CompareAndSwap(false, true) {
			return errRunAlreadyStarted
		}
		p, planErr := e.planRun(runCtx, runJob.ID)
		if planErr != nil {
			return planErr
		}
		p.generation = generation
		return e.runWaves(runCtx, &runJob, p)
	}
	return job, run, nil
}

// runPlan is the work one run owns: its waves and the control generation it started at.
type runPlan struct {
	batches    [][]string
	firstIndex int
	generation int
}

// planRun computes the remaining waves from the stored job; its generation is the
// stored control action count.
func (e *RollingBatchExecutor) planRun(ctx context.Context, jobID string) (runPlan, error) {
	current, err := e.store.GetBatchJob(ctx, jobID)
	if err != nil {
		return runPlan{}, fmt.Errorf("executor: read job: %w", err)
	}
	started, firstIndex := startedTargets(current.Steps)
	var remaining []string
	for _, id := range dedupeIDs(current.Targets) {
		if _, ok := started[id]; !ok {
			remaining = append(remaining, id)
		}
	}
	batches, err := e.partitionTargets(ctx, remaining, current.Config.BatchSize)
	if err != nil {
		return runPlan{}, err
	}
	return runPlan{batches: batches, firstIndex: firstIndex, generation: len(current.ControlActions)}, nil
}

// startedTargets returns the steward IDs of every started (non-pending) step and
// the index after the highest step index.
func startedTargets(steps []business.BatchStep) (map[string]struct{}, int) {
	started := make(map[string]struct{})
	next := 0
	for _, s := range steps {
		if s.Index >= next {
			next = s.Index + 1
		}
		if s.Status == business.BatchStepStatusPending {
			continue
		}
		for _, id := range s.StewardIDs {
			started[id] = struct{}{}
		}
	}
	return started, next
}

// runWaves also checks ownership before completing: a superseded run that finds no
// wave left must not complete a job whose owning run still has its last wave in flight.
func (e *RollingBatchExecutor) runWaves(ctx context.Context, job *business.BatchJob, p runPlan) error {
	for i := 0; ; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		owned, err := e.ownsJob(ctx, job, p.generation)
		if err != nil || !owned {
			return err
		}
		if i == len(p.batches) {
			return e.completeJob(ctx, job)
		}
		stopped, err := e.runBatchStep(ctx, job, p.generation, p.firstIndex+i, p.batches[i])
		if err != nil || stopped {
			return err
		}
	}
}

// ownsJob reports whether the run that started at generation may go on. A pause and
// resume between two waves leave the job running but start a new run, so the control
// action count, not the status alone, tells an old run to stop. The read alone does
// not make a wave start safe; StartBatchStep repeats the check atomically.
func (e *RollingBatchExecutor) ownsJob(ctx context.Context, job *business.BatchJob, generation int) (bool, error) {
	current, err := e.store.GetBatchJob(ctx, job.ID)
	if err != nil {
		return false, fmt.Errorf("executor: read job control state: %w", err)
	}
	job.Status = current.Status
	return current.Status == business.BatchJobStatusRunning && len(current.ControlActions) == generation, nil
}

// completeJob transitions running -> completed; a job the operator paused or
// cancelled meanwhile is left as it is.
func (e *RollingBatchExecutor) completeJob(ctx context.Context, job *business.BatchJob) error {
	done := business.BatchJobTransition{From: business.BatchJobStatusRunning, To: business.BatchJobStatusCompleted}
	if err := e.store.TransitionBatchJobStatus(ctx, job.ID, done); err != nil {
		if errors.Is(err, business.ErrBatchJobStatusConflict) {
			e.mirrorStatus(ctx, job)
			return nil
		}
		return fmt.Errorf("executor: set job completed: %w", err)
	}
	job.Status = business.BatchJobStatusCompleted
	e.logger.Info("Batch job completed", "job_id", logging.SanitizeLogValue(job.ID))
	return nil
}

// mirrorStatus copies the stored status onto job; a failed read is logged.
func (e *RollingBatchExecutor) mirrorStatus(ctx context.Context, job *business.BatchJob) {
	current, err := e.store.GetBatchJob(ctx, job.ID)
	if err != nil {
		e.logger.Error("Failed to read job status",
			"job_id", logging.SanitizeLogValue(job.ID), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	job.Status = current.Status
}

// settleJob moves the job to status from whatever non-terminal status it has and
// leaves a terminal job, or one that already has status and reason, alone. job receives the stored status; a failure is logged.
func (e *RollingBatchExecutor) settleJob(ctx context.Context, job *business.BatchJob, status business.BatchJobStatus, reason business.BatchJobPauseReason) {
	current, err := applyTransition(ctx, e.store, job.ID, func(cur *business.BatchJob) (*business.BatchJobTransition, error) {
		if cur.Status.Terminal() || (cur.Status == status && cur.PauseReason == reason) {
			return nil, nil
		}
		return &business.BatchJobTransition{From: cur.Status, FromPauseReason: cur.PauseReason, To: status, PauseReason: reason}, nil
	})
	if err != nil {
		e.logger.Error("Failed to set job status",
			"job_id", logging.SanitizeLogValue(job.ID),
			"status", string(status), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	job.Status = current.Status
}

// partitionTargets splits ids into batches, quorum-aware when a QuorumChecker is
// configured, else naive round-robin.
func (e *RollingBatchExecutor) partitionTargets(ctx context.Context, ids []string, batchSize int) ([][]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if e.quorumCheck == nil {
		return naivePartition(ids, batchSize), nil
	}
	found, err := e.fleetQuery.Lookup(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("executor: fleet lookup: %w", err)
	}
	return e.quorumCheck.Partition(orderedMeta(ids, found), batchSize), nil
}

// runBatchStep executes one batch: claims the step as running, dispatches to every
// steward in the batch and waits for results. It returns stopped=true when the
// claim was refused or the batch failed and the job has been rolled back or paused.
func (e *RollingBatchExecutor) runBatchStep(ctx context.Context, job *business.BatchJob, generation, i int, batch []string) (bool, error) {
	now := time.Now().UTC()
	step := business.BatchStep{
		Index:      i,
		StewardIDs: batch,
		Status:     business.BatchStepStatusRunning,
		StartedAt:  &now,
	}
	claimed, err := e.claimStep(ctx, job, generation, step)
	if err != nil || !claimed {
		return true, err
	}

	e.logger.Info("Executing batch step",
		"job_id", logging.SanitizeLogValue(job.ID),
		"step", i,
		"size", len(batch))

	// Dispatch and wait for all results.
	failedIDs, err := e.dispatchBatch(ctx, batch)
	if err != nil {
		return false, err
	}

	completedAt := time.Now().UTC()
	step.CompletedAt = &completedAt

	if len(failedIDs) > 0 {
		// At least one steward failed.
		e.handleFailedStep(ctx, job, step, failedIDs)
		return true, nil
	}

	// All succeeded → advance.
	step.Status = business.BatchStepStatusCompleted
	if err := e.store.UpdateBatchStep(ctx, job.ID, step); err != nil {
		return false, fmt.Errorf("executor: set step %d completed: %w", i, err)
	}

	e.logger.Info("Batch step completed",
		"job_id", logging.SanitizeLogValue(job.ID), "step", i)
	return false, nil
}

// claimStep stores step as running when the run still owns the job. A refused claim
// sends nothing: the job receives the stored status and the run stops.
func (e *RollingBatchExecutor) claimStep(ctx context.Context, job *business.BatchJob, generation int, step business.BatchStep) (bool, error) {
	err := e.store.StartBatchStep(ctx, job.ID, step, generation)
	if errors.Is(err, business.ErrBatchJobStatusConflict) {
		e.mirrorStatus(ctx, job)
		e.logger.Info("Batch step not started: job state changed",
			"job_id", logging.SanitizeLogValue(job.ID), "step", step.Index)
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("executor: start step %d: %w", step.Index, err)
	}
	return true, nil
}

// handleFailedStep persists a failed step, then rolls back applied steps when a
// baseline (PreviousConfigRef) exists, or pauses the job with reason step_failed.
// A cancelled job gets neither.
func (e *RollingBatchExecutor) handleFailedStep(ctx context.Context, job *business.BatchJob, step business.BatchStep, failedIDs []string) {
	step.Status = business.BatchStepStatusFailed
	step.FailedIDs = failedIDs
	if persistErr := e.store.UpdateBatchStep(ctx, job.ID, step); persistErr != nil {
		e.logger.Error("Failed to persist failed step",
			"job_id", logging.SanitizeLogValue(job.ID),
			"step", step.Index, "error", logging.SanitizeLogValue(persistErr.Error()))
	}
	e.logger.Info("Batch step failed",
		"job_id", logging.SanitizeLogValue(job.ID),
		"step", step.Index, "failed_count", len(failedIDs))

	if job.Config.PreviousConfigRef != "" {
		e.rollbackAppliedSteps(ctx, job)
		return
	}
	e.settleJob(ctx, job, business.BatchJobStatusPaused, business.BatchJobPauseReasonStepFailed)
	e.logger.Info("Job paused after failed step (no PreviousConfigRef; rollback skipped)",
		"job_id", logging.SanitizeLogValue(job.ID), "status", string(job.Status))
}

type stewardDispatchResult struct {
	stewardID string
	success   bool
	// refused marks a steward the lockdown gate refused (Issue #5665). It is
	// skipped: success is true so it never counts as a failed steward.
	refused bool
}

// syncDispatch holds what differs between a forward and a rollback dispatch.
type syncDispatch struct {
	params     map[string]interface{}
	timeout    time.Duration
	timedOut   string
	sendFailed string
}

// dispatchBatch sends CommandSyncConfig to each steward in batch and waits for all
// callbacks (success, failure, or timeout). Returns the IDs of failed stewards.
func (e *RollingBatchExecutor) dispatchBatch(ctx context.Context, batch []string) ([]string, error) {
	return e.dispatchSyncConfig(ctx, batch, syncDispatch{
		timeout:    batchStepTimeout,
		timedOut:   "Batch dispatch timed out for steward",
		sendFailed: "Failed to dispatch to steward",
	})
}

// dispatchSyncConfig sends CommandSyncConfig to each steward and waits for every
// callback (success, failure or timeout). It returns the IDs of the stewards that
// failed. A steward the lockdown gate refused as locked down is skipped; every
// other send error, an unavailable lockdown status included, fails the steward.
func (e *RollingBatchExecutor) dispatchSyncConfig(ctx context.Context, stewardIDs []string, d syncDispatch) ([]string, error) {
	ch := make(chan stewardDispatchResult, len(stewardIDs))

	for _, id := range stewardIDs {
		id := id
		_, publishErr := e.publisher.PublishCommandWithCallback(
			ctx, id,
			controlplaneTypes.CommandSyncConfig, d.params,
			d.timeout,
			func(event *controlplaneTypes.Event) {
				success := event.Type == controlplaneTypes.EventCommandCompleted
				ch <- stewardDispatchResult{stewardID: id, success: success}
			},
			func() {
				e.logger.Warn(d.timedOut,
					"steward_id", logging.SanitizeLogValue(id))
				ch <- stewardDispatchResult{stewardID: id, success: false}
			},
		)
		if errors.Is(publishErr, controlplaneInterfaces.ErrStewardLockedDown) {
			// A refusal, not a failure: nothing was sent, so the step neither
			// fails nor triggers a rollback for this steward (Issue #5665).
			e.logger.Warn("refused: locked down; steward skipped",
				"steward_id", logging.SanitizeLogValue(id))
			ch <- stewardDispatchResult{stewardID: id, success: true, refused: true}
			continue
		}
		if publishErr != nil {
			e.logger.Error(d.sendFailed,
				"steward_id", logging.SanitizeLogValue(id),
				"error", logging.SanitizeLogValue(publishErr.Error()))
			ch <- stewardDispatchResult{stewardID: id, success: false}
		}
	}

	return collectFailed(ctx, ch, len(stewardIDs))
}

// collectFailed waits for n dispatch results and returns the IDs of the stewards
// that failed.
func collectFailed(ctx context.Context, ch <-chan stewardDispatchResult, n int) ([]string, error) {
	var failedIDs []string
	for i := 0; i < n; i++ {
		select {
		case r := <-ch:
			if !r.success {
				failedIDs = append(failedIDs, r.stewardID)
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return failedIDs, nil
}

// naivePartition splits ids into consecutive slices of at most batchSize each.
func naivePartition(ids []string, batchSize int) [][]string {
	if len(ids) == 0 {
		return nil
	}
	if batchSize <= 0 {
		batchSize = len(ids)
	}
	var batches [][]string
	for len(ids) > 0 {
		size := batchSize
		if size > len(ids) {
			size = len(ids)
		}
		batches = append(batches, ids[:size])
		ids = ids[size:]
	}
	return batches
}

// dedupeIDs returns ids without duplicates or empty entries, preserving order.
func dedupeIDs(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// orderedMeta returns one StewardMeta per id, in ids order. Metadata the lookup
// did not return (or returned for an ID outside ids) is ignored; a missing ID
// gets a bare StewardMeta so it is still partitioned and dispatched.
func orderedMeta(ids []string, found []StewardMeta) []StewardMeta {
	byID := make(map[string]StewardMeta, len(found))
	for _, m := range found {
		byID[m.ID] = m
	}
	out := make([]StewardMeta, 0, len(ids))
	for _, id := range ids {
		if m, ok := byID[id]; ok {
			out = append(out, m)
		} else {
			out = append(out, StewardMeta{ID: id})
		}
	}
	return out
}
