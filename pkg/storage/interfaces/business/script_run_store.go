// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package business

import (
	"context"
	"errors"
	"time"
)

// ErrScriptRunNotFound is returned by ScriptRunStore.GetRun when no run exists.
var ErrScriptRunNotFound = errors.New("script run not found")

// ErrExecutionGrantNotFound is returned by ScriptRunStore.LookupGrant when no
// unexpired grant exists for the (device, execution) pair.
var ErrExecutionGrantNotFound = errors.New("execution grant not found or expired")

// ErrExecutionGrantConsumed is returned by ScriptRunStore.LookupGrant when the
// grant exists but has already been consumed.
var ErrExecutionGrantConsumed = errors.New("execution grant already consumed")

// Run kinds. An empty Kind is stored and read back as ScriptRunKindScript.
const (
	ScriptRunKindScript        = "script"
	ScriptRunKindStewardAction = "steward_action"
)

// ScriptRun is the durable record for one multi-steward script, command or
// steward-action run. Status values and the filter encoding are owned by the
// run feature; the store persists them verbatim.
type ScriptRun struct {
	RunID         string
	TenantID      string
	CreatedBy     string
	CreatedAt     time.Time
	Status        string
	FilterJSON    []byte
	ScriptRef     string
	InlineContent string
	Shell         string
	JobCount      int
	CompletedJobs int
	FailedJobs    int
	// Kind is ScriptRunKindScript or ScriptRunKindStewardAction. Empty is stored
	// as ScriptRunKindScript, so runs created before this field read back as script.
	Kind string
	// ActionJSON is {verb, target_kind, target_name, parameters} for a
	// steward-action run; empty for a script run.
	ActionJSON []byte

	ScriptVersion string
	ScriptHash    string
	// ScriptVersionRequested is the version the caller named; empty means the caller asked for the latest.
	ScriptVersionRequested string
	// WorkflowExecutionID and WorkflowName name the workflow execution whose script
	// step started the run; both are empty for any other run.
	WorkflowExecutionID string
	WorkflowName        string
}

// ScriptRunJob tracks one steward's share of a ScriptRun.
type ScriptRunJob struct {
	JobID       string
	RunID       string
	DeviceID    string
	ExecutionID string
	Status      string
	CreatedAt   time.Time
	CompletedAt *time.Time
	Output      string
	Stderr      string
	ExitCode    int
	// ResultCode is the steward-action outcome (ok, self_protect, process_changed,
	// unsupported, failed, expired, no_result); empty for script jobs.
	ResultCode string
	// DispatchedAt is when a steward-action job was handed to its steward.
	DispatchedAt *time.Time

	ScriptVersion string
	ScriptHash    string
}

// NarrowGrantScope returns the entries of held that decided also holds, in held's
// order and never nil: the scope of a live grant whose execution is dispatched
// again with the scope decided then. A live grant is narrowed, never widened.
func NarrowGrantScope(held, decided []string) []string {
	in := make(map[string]bool, len(decided))
	for _, p := range decided {
		in[p] = true
	}
	out := make([]string, 0, len(held))
	for _, p := range held {
		if in[p] {
			out = append(out, p)
		}
	}
	return out
}

// ExecutionGrant is a per-execution API access grant created at dispatch time.
type ExecutionGrant struct {
	DeviceID    string
	TenantID    string
	ExecutionID string
	Scope       []string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Consumed    bool
	// MaxLifetime bounds a grant revived after a failed send (see
	// ScriptRunStore.CreateExecutionGrant): its expiry never passes the first
	// CreatedAt + MaxLifetime. Zero bounds it by its own lifetime,
	// ExpiresAt - CreatedAt. Only read by CreateExecutionGrant; not stored.
	MaxLifetime time.Duration
}

// ScriptRunStore persists script runs, their per-steward jobs, and execution
// grants. In cluster mode it is backed by the shared database so that a run
// created on one controller node is visible to, and completable by, every
// node (Issue #4528): a steward reports results only to the node holding its
// session, which need not be the node that accepted the run.
type ScriptRunStore interface {
	CreateRun(ctx context.Context, run *ScriptRun) error
	CreateJob(ctx context.Context, job *ScriptRunJob) error
	// GetRun returns ErrScriptRunNotFound when runID does not exist.
	GetRun(ctx context.Context, runID string) (*ScriptRun, error)
	// ListRuns returns runs newest first. An empty tenantID lists every tenant.
	ListRuns(ctx context.Context, tenantID string, limit, offset int) ([]*ScriptRun, error)
	// ListRunJobs returns a run's jobs oldest first.
	ListRunJobs(ctx context.Context, runID string) ([]*ScriptRunJob, error)
	// UpdateJobStatus sets status, sets executionID when non-empty, and sets
	// completed_at when completedAt is non-nil.
	UpdateJobStatus(ctx context.Context, jobID, status, executionID string, completedAt *time.Time) error
	// UpdateJobResult is UpdateJobStatus plus the captured execution result. It
	// is a compare-and-set on a non-terminal job (anything but completed, failed,
	// cancelled, expired or no_result) and reports whether the row changed; a
	// result arriving for a job already closed is left untouched.
	UpdateJobResult(ctx context.Context, jobID, status, executionID, output, stderr string, exitCode int, completedAt *time.Time) (changed bool, err error)
	// UpdateJobResultCode records a steward-action result code on a job without
	// touching the job's status or captured output. Like UpdateJobResult it only
	// changes a non-terminal job and reports whether the row changed.
	UpdateJobResultCode(ctx context.Context, jobID, code string) (changed bool, err error)
	// MarkJobDispatched is a compare-and-set from "pending" to "dispatched" that
	// stamps dispatched_at. It reports whether the row changed; a job that is no
	// longer pending (e.g. already expired by a sweep) is left untouched.
	MarkJobDispatched(ctx context.Context, jobID string, at time.Time) (changed bool, err error)
	// ListStaleActionJobs returns steward-action jobs, across all runs and
	// tenants, with no result that are still "pending" and were created before
	// pendingBefore, or "dispatched" before dispatchedBefore.
	ListStaleActionJobs(ctx context.Context, pendingBefore, dispatchedBefore time.Time) ([]*ScriptRunJob, error)
	// ExpireJobIfStatus is a compare-and-set: it moves the job to the terminal
	// status resultCode (with that result code and completed_at = at) only when
	// the job's current status equals fromStatus, and reports whether the row
	// changed. Exactly one of several concurrent callers sees changed == true.
	ExpireJobIfStatus(ctx context.Context, jobID, fromStatus, resultCode string, at time.Time) (changed bool, err error)
	UpdateRunStatus(ctx context.Context, runID, status string) error
	UpdateRunCounts(ctx context.Context, runID string, completedJobs, failedJobs int) error
	// CreateExecutionGrant records the grant of one execution. A grant lives for
	// one run and is never stretched: when a grant for the execution id already
	// exists the call never changes its created_at, its expiry, its tenant or its
	// device, never widens its scope, and never clears an end set by EndGrant or by expiry. The one
	// exception is a grant of the same device ended by EndGrantAfterFailedSend:
	// it is made valid again with expires_at = min(grant.ExpiresAt, first
	// created_at + grant.MaxLifetime), keeping the first created_at, so repeated
	// failed sends never extend access past MaxLifetime from the first creation.
	// The revival takes grant.Scope and grant.TenantID: the re-send's scope is
	// decided again at its dispatch, so a narrowed permission list reaches it.
	// A live grant of the same device (a re-send while the first send's grant
	// still holds) keeps everything but its scope, which is narrowed to
	// NarrowGrantScope(its scope, grant.Scope): never widened.
	CreateExecutionGrant(ctx context.Context, grant *ExecutionGrant) error
	// LookupGrant returns ErrExecutionGrantNotFound when no grant exists or it
	// has expired, and ErrExecutionGrantConsumed when it has been ended.
	LookupGrant(ctx context.Context, deviceID, executionID string) (*ExecutionGrant, error)
	// EndGrant ends the grant of executionID held by deviceID for good (the run
	// completed, was cancelled, or its device lock lapsed): CreateExecutionGrant
	// never revives it. It never ends another device's grant.
	EndGrant(ctx context.Context, deviceID, executionID string) error
	// EndGrantAfterFailedSend ends a valid grant of executionID held by deviceID
	// because the command of the execution could not be sent; a later
	// CreateExecutionGrant for the re-sent execution may revive it. A grant
	// already ended is left as it is, so this never turns an EndGrant end into a
	// revivable one.
	EndGrantAfterFailedSend(ctx context.Context, deviceID, executionID string) error
}
