// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package business defines storage interfaces for the controller business tier.
package business

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// BatchJobStatus is the lifecycle state of a batch job.
type BatchJobStatus string

const (
	// BatchJobStatusPending — job is created but execution has not started.
	BatchJobStatusPending BatchJobStatus = "pending"

	// BatchJobStatusRunning — at least one step is actively deploying.
	BatchJobStatusRunning BatchJobStatus = "running"

	// BatchJobStatusPaused — no further wave starts; PauseReason says who paused the job.
	BatchJobStatusPaused BatchJobStatus = "paused"

	// BatchJobStatusCompleted — all steps finished successfully.
	BatchJobStatusCompleted BatchJobStatus = "completed"

	// BatchJobStatusFailed — terminal; rollback not attempted or itself failed.
	BatchJobStatusFailed BatchJobStatus = "failed"

	// BatchJobStatusRolledBack — compensating dispatch completed.
	BatchJobStatusRolledBack BatchJobStatus = "rolled_back"

	// BatchJobStatusCancelled — terminal; an operator cancelled the job.
	BatchJobStatusCancelled BatchJobStatus = "cancelled"
)

// Terminal reports whether s is a final state. No transition leaves a terminal state.
func (s BatchJobStatus) Terminal() bool {
	switch s {
	case BatchJobStatusCompleted, BatchJobStatusFailed, BatchJobStatusRolledBack, BatchJobStatusCancelled:
		return true
	}
	return false
}

// BatchJobPauseReason says why a job is paused.
type BatchJobPauseReason string

const (
	// BatchJobPauseReasonOperator — an operator paused the job; it can be resumed.
	BatchJobPauseReasonOperator BatchJobPauseReason = "operator"

	// BatchJobPauseReasonStepFailed — the executor paused the job after a failed wave; it can only be cancelled.
	BatchJobPauseReasonStepFailed BatchJobPauseReason = "step_failed"
)

// BatchJobAction names an operator control action on a batch job.
type BatchJobAction string

const (
	// BatchJobActionPause — the operator paused the job.
	BatchJobActionPause BatchJobAction = "pause"

	// BatchJobActionResume — the operator resumed a job they had paused.
	BatchJobActionResume BatchJobAction = "resume"

	// BatchJobActionCancel — the operator cancelled the job.
	BatchJobActionCancel BatchJobAction = "cancel"
)

// BatchJobControlAction records one operator control action on a batch job.
type BatchJobControlAction struct {
	// Action is what the operator did.
	Action BatchJobAction

	// Actor is the principal ID of the operator.
	Actor string

	// At is the wall-clock time of the action.
	At time.Time
}

// BatchJobTransition is one conditional status change of a batch job.
type BatchJobTransition struct {
	// From is the status the stored job must have for the change to apply.
	From BatchJobStatus

	// FromPauseReason is the pause reason the stored job must have: the reason
	// of the pause when From is paused, empty otherwise.
	FromPauseReason BatchJobPauseReason

	// To is the status the job gets.
	To BatchJobStatus

	// PauseReason is required when To is paused and must be empty otherwise.
	PauseReason BatchJobPauseReason

	// Action is the operator control action recorded in the same write. It is
	// required for an operator pause, a resume and a cancel, and refused on
	// every other transition.
	Action *BatchJobControlAction
}

// maxBatchJobActorLen bounds the actor of a control action, which is read with every job.
const maxBatchJobActorLen = 256

// batchJobStatusChanges lists the statuses each non-terminal status may change to.
var batchJobStatusChanges = map[BatchJobStatus][]BatchJobStatus{
	BatchJobStatusPending: {BatchJobStatusRunning, BatchJobStatusPaused, BatchJobStatusCancelled},
	BatchJobStatusRunning: {BatchJobStatusCompleted, BatchJobStatusFailed, BatchJobStatusRolledBack,
		BatchJobStatusPaused, BatchJobStatusCancelled},
	BatchJobStatusPaused: {BatchJobStatusRunning, BatchJobStatusPaused, BatchJobStatusFailed,
		BatchJobStatusRolledBack, BatchJobStatusCancelled},
}

// Validate reports whether t is a transition a store may apply. It holds the
// job state machine: a terminal status is never left, a job never returns to
// pending, a failure pause can only be cancelled, and an operator's pause,
// resume or cancel always carries its control action.
func (t BatchJobTransition) Validate() error {
	if !slices.Contains(batchJobStatusChanges[t.From], t.To) {
		return fmt.Errorf("%w: %q to %q", ErrInvalidBatchJobTransition, t.From, t.To)
	}
	if !t.FromPauseReason.fits(t.From) || !t.PauseReason.fits(t.To) {
		return fmt.Errorf("%w: pause reason does not match status", ErrInvalidBatchJobTransition)
	}
	if !t.pauseChangeAllowed() {
		return fmt.Errorf("%w: pause reason change", ErrInvalidBatchJobTransition)
	}
	return t.validateAction()
}

// pauseChangeAllowed reports whether t respects the pause rules: a failure
// pause can only be cancelled, an operator pause is re-labelled only as a
// failure pause, and a pending job is paused only by an operator.
func (t BatchJobTransition) pauseChangeAllowed() bool {
	switch {
	case t.From == BatchJobStatusPaused && t.FromPauseReason == BatchJobPauseReasonStepFailed:
		return t.To == BatchJobStatusCancelled
	case t.From == BatchJobStatusPaused && t.To == BatchJobStatusPaused:
		return t.PauseReason == BatchJobPauseReasonStepFailed
	case t.From == BatchJobStatusPending && t.To == BatchJobStatusPaused:
		return t.PauseReason == BatchJobPauseReasonOperator
	}
	return true
}

// operatorAction returns the control action t must carry, or "" when t is an executor write.
func (t BatchJobTransition) operatorAction() BatchJobAction {
	switch {
	case t.To == BatchJobStatusCancelled:
		return BatchJobActionCancel
	case t.To == BatchJobStatusPaused && t.PauseReason == BatchJobPauseReasonOperator:
		return BatchJobActionPause
	case t.From == BatchJobStatusPaused && t.To == BatchJobStatusRunning:
		return BatchJobActionResume
	}
	return ""
}

func (t BatchJobTransition) validateAction() error {
	want := t.operatorAction()
	if t.Action == nil {
		if want != "" {
			return fmt.Errorf("%w: %s needs its control action", ErrInvalidBatchJobTransition, want)
		}
		return nil
	}
	if t.Action.Action != want {
		return fmt.Errorf("%w: control action %q does not match the status change", ErrInvalidBatchJobTransition, t.Action.Action)
	}
	if !validBatchJobActor(t.Action.Actor) || t.Action.At.IsZero() {
		return fmt.Errorf("%w: incomplete control action", ErrInvalidBatchJobTransition)
	}
	return nil
}

func (r BatchJobPauseReason) fits(status BatchJobStatus) bool {
	if status != BatchJobStatusPaused {
		return r == ""
	}
	return r == BatchJobPauseReasonOperator || r == BatchJobPauseReasonStepFailed
}

// validBatchJobActor refuses an actor a store could not keep unchanged or
// that would bloat every read of the job: blank, over-long, not UTF-8, or
// holding a control character.
func validBatchJobActor(actor string) bool {
	if strings.TrimSpace(actor) == "" || len(actor) > maxBatchJobActorLen || !utf8.ValidString(actor) {
		return false
	}
	return !strings.ContainsFunc(actor, unicode.IsControl)
}

// BatchStepStatus is the lifecycle state of a single step within a batch job.
type BatchStepStatus string

const (
	// BatchStepStatusPending — step has not yet started.
	BatchStepStatusPending BatchStepStatus = "pending"

	// BatchStepStatusRunning — step is actively deploying to its stewards.
	BatchStepStatusRunning BatchStepStatus = "running"

	// BatchStepStatusCompleted — all stewards in the step converged successfully.
	BatchStepStatusCompleted BatchStepStatus = "completed"

	// BatchStepStatusFailed — one or more stewards failed; step is terminal.
	BatchStepStatusFailed BatchStepStatus = "failed"

	// BatchStepStatusRolledBack — compensating dispatch for this step completed.
	BatchStepStatusRolledBack BatchStepStatus = "rolled_back"
)

// BatchStep is one wave of stewards within a rolling batch job.
type BatchStep struct {
	// Index is the zero-based position of this step in the job's step sequence.
	Index int

	// StewardIDs is the set of stewards targeted by this step.
	StewardIDs []string

	// Status is the current lifecycle state of the step.
	Status BatchStepStatus

	// StartedAt is set when the step transitions to running.
	StartedAt *time.Time

	// CompletedAt is set when the step reaches a terminal state.
	CompletedAt *time.Time

	// FailedIDs lists stewards that reported a failure during this step.
	FailedIDs []string

	// RollbackJobID is set when a compensating dispatch is queued for this step.
	RollbackJobID string
}

// BatchJobConfig holds the parameters that control batch execution.
type BatchJobConfig struct {
	// BatchSize is the number of stewards per batch wave; must be > 0.
	BatchSize int

	// PreviousConfigRef is the config version to restore on rollback.
	// Captured at job creation time so rollback is always available.
	PreviousConfigRef string
}

// BatchJob is a fleet-wide rolling update operation managed by the controller.
type BatchJob struct {
	// ID is the unique job identifier.
	ID string

	// TenantID scopes the job to a single tenant.
	TenantID string

	// Selector is the fleet.Filter expression used to resolve Targets.
	// Stored verbatim for audit only; it is never re-evaluated.
	Selector string

	// Config holds the static parameters for this job.
	Config BatchJobConfig

	// Targets is the authorized set of steward IDs captured at job creation time.
	// The executor dispatches to exactly these IDs and never re-resolves
	// Selector or TenantID to choose recipients.
	Targets []string

	// Status is the current lifecycle state of the job.
	Status BatchJobStatus

	// PauseReason is set while Status is paused and empty otherwise.
	PauseReason BatchJobPauseReason

	// ControlActions lists the operator control actions on the job, oldest first.
	ControlActions []BatchJobControlAction

	// Steps is the ordered sequence of batch waves.
	Steps []BatchStep

	// CreatedAt is the wall-clock time when the job was created.
	CreatedAt time.Time

	// UpdatedAt is the wall-clock time of the last state change.
	UpdatedAt time.Time

	// InitiatedBy identifies the operator who created the job.
	InitiatedBy string
}

// ErrBatchJobNotFound is returned when a batch job record does not exist.
var ErrBatchJobNotFound = errors.New("batch job not found")

// ErrBatchJobStatusConflict is returned when a job's stored state is not the one a conditional write expects.
var ErrBatchJobStatusConflict = errors.New("batch job status conflict")

// ErrInvalidBatchJobTransition is returned for a transition no store may apply.
var ErrInvalidBatchJobTransition = errors.New("invalid batch job transition")

// BatchJobStore defines the storage interface for fleet rolling-batch job persistence.
//
// All implementations must be safe for concurrent use.
type BatchJobStore interface {
	// CreateBatchJob inserts a new batch job record.
	// Returns an error if a record with the same ID already exists.
	CreateBatchJob(ctx context.Context, job *BatchJob) error

	// TransitionBatchJobStatus applies t to the job in one atomic write: status,
	// pause reason and UpdatedAt are set and t.Action is appended, only when the
	// stored status equals t.From and the stored pause reason equals
	// t.FromPauseReason. It is the only way to change a job's status.
	// Returns ErrInvalidBatchJobTransition when t.Validate fails,
	// ErrBatchJobNotFound when the job does not exist, and
	// ErrBatchJobStatusConflict, with the job unchanged, when the stored status
	// or pause reason is not the expected one.
	TransitionBatchJobStatus(ctx context.Context, id string, t BatchJobTransition) error

	// StartBatchStep stores step as a started wave of the job, in the same atomic
	// write that checks the job is running and holds exactly controlActions
	// control actions. A pause, resume or cancel is therefore either recorded
	// before the wave, which then does not start, or after a wave that is
	// already stored as running. step.Status must be running; a step with the
	// same Index is replaced. Returns ErrInvalidBatchJobTransition for a step
	// that is not running, ErrBatchJobNotFound when the job does not exist, and
	// ErrBatchJobStatusConflict, with nothing stored, when the job is not
	// running or its control action count differs.
	StartBatchStep(ctx context.Context, jobID string, step BatchStep, controlActions int) error

	// UpdateBatchTargets replaces the resolved target steward IDs for the job.
	// Called by the executor after fleet selector resolution at job start.
	// Returns ErrBatchJobNotFound if the job does not exist.
	UpdateBatchTargets(ctx context.Context, id string, targets []string) error

	// UpdateBatchStep upserts a step within the batch job identified by jobID.
	// If a step with the same Index already exists it is replaced; otherwise the
	// step is appended. Returns ErrBatchJobNotFound if the job does not exist.
	UpdateBatchStep(ctx context.Context, jobID string, step BatchStep) error

	// GetBatchJob retrieves the batch job with the given id.
	// Returns ErrBatchJobNotFound if no record exists.
	GetBatchJob(ctx context.Context, id string) (*BatchJob, error)

	// ListBatchJobsByTenant returns all batch jobs belonging to tenantID.
	// Returns an empty slice (not an error) when no records exist.
	ListBatchJobsByTenant(ctx context.Context, tenantID string) ([]*BatchJob, error)

	// ListBatchJobs returns batch jobs ordered by created_at DESC with pagination.
	// When tenantID is non-empty only jobs belonging to that tenant are returned.
	// An empty tenantID returns all jobs across tenants (global-scope admin callers).
	// Returns an empty slice (not an error) when no records exist.
	ListBatchJobs(ctx context.Context, tenantID string, limit, offset int) ([]*BatchJob, error)

	// HealthCheck verifies the store is reachable and operational.
	HealthCheck(ctx context.Context) error

	// Initialize prepares the store (creates directories, tables, schemas, etc.).
	Initialize(ctx context.Context) error

	// Close releases resources held by the store.
	Close() error
}
