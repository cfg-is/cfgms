// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a run or job record does not exist.
var ErrNotFound = errors.New("run not found")

// ErrAlreadyTerminal is returned when an operation targets a run that has already reached a terminal state.
var ErrAlreadyTerminal = errors.New("run is already in a terminal state")

// ErrGrantNotFound is returned when no active grant exists for (deviceID, executionID).
var ErrGrantNotFound = errors.New("execution grant not found or expired")

// ErrGrantConsumed is returned when the grant has already been consumed.
var ErrGrantConsumed = errors.New("execution grant already consumed")

// RunStatus represents the lifecycle state of a run.
type RunStatus string

const (
	RunStatusPending   RunStatus = "pending"
	RunStatusRunning   RunStatus = "running"
	RunStatusCompleted RunStatus = "completed"
	RunStatusFailed    RunStatus = "failed"
	RunStatusCancelled RunStatus = "cancelled"
)

// IsTerminal reports whether the status is a terminal (non-progressing) state.
func (s RunStatus) IsTerminal() bool {
	return s == RunStatusCompleted || s == RunStatusFailed || s == RunStatusCancelled
}

// JobStatus represents the lifecycle state of a single job within a run.
type JobStatus string

const (
	JobStatusPending   JobStatus = "pending"
	JobStatusRunning   JobStatus = "running"
	JobStatusCompleted JobStatus = "completed"
	JobStatusFailed    JobStatus = "failed"
	JobStatusCancelled JobStatus = "cancelled"

	// Steward-action job statuses (Issue #4625). Dispatched means the action was
	// sent to the steward and no result has come back. Expired means it was never
	// delivered before its TTL ("expired, not run"). NoResult means it was sent
	// but never reported ("sent, no result reported": the action may have run).
	JobStatusDispatched JobStatus = "dispatched"
	JobStatusExpired    JobStatus = "expired"
	JobStatusNoResult   JobStatus = "no_result"
)

// IsTerminal reports whether the job status is a terminal state.
func (s JobStatus) IsTerminal() bool {
	switch s {
	case JobStatusCompleted, JobStatusFailed, JobStatusCancelled, JobStatusExpired, JobStatusNoResult:
		return true
	}
	return false
}

// Run kinds. An empty Kind is a script run.
const (
	RunKindScript        = "script"
	RunKindStewardAction = "steward_action"
)

// Result codes recorded on JobRecord.ResultCode. The steward-action codes from
// "ok" to "failed" are reported by the steward; the others are recorded by the
// controller. "refused", "not_delivered", "rejected", "locked_run_unsupported",
// "locked_run_unsigned", "locked_run_dna_parameter" and "run_unsupported" can also
// end a script job, and "expired" a library script job whose person's run
// signature expired before it was sent (RecordJobRunSignatureExpired);
// "deduplicated" ends only a library script or inline command job; "expired" and
// "no_result" can also end a script job whose queue entry expired.
const (
	ResultCodeOK             = "ok"
	ResultCodeSelfProtect    = "self_protect"
	ResultCodeProcessChanged = "process_changed"
	// ResultCodeUnsupported is reported by a steward that does not handle the verb,
	// and recorded by the controller (RecordJobUnsupported) when the target's
	// connection does not handle steward actions at all and nothing was sent.
	ResultCodeUnsupported = "unsupported"
	ResultCodeFailed      = "failed"
	ResultCodeExpired     = "expired"
	ResultCodeNoResult    = "no_result"
	// ResultCodeRefused is recorded by the controller when the lockdown gate
	// refused the command: nothing ran, and it is not a steward failure.
	ResultCodeRefused = "refused"
	// ResultCodeNotDelivered is recorded by the controller when a pinned library
	// script can never be prepared for delivery and no attempt had run: nothing
	// was sent, no script ran. Like "refused" it is never accepted from a steward.
	ResultCodeNotDelivered = "not_delivered"
	// ResultCodeRejected is recorded by the controller when the steward refused
	// a dispatched execute_script on its receive path: nothing ran. Like
	// "refused" it is never accepted from a steward as a result.
	ResultCodeRejected = "rejected"
	// ResultCodeLockedRunUnsupported is recorded by the controller when a locked
	// steward's version does not declare the locked library run feature, so the
	// library script was not sent to it: nothing ran. Like "refused" it is never
	// accepted from a steward as a result.
	ResultCodeLockedRunUnsupported = "locked_run_unsupported"
	// ResultCodeLockedRunUnsigned is recorded by the controller when a library
	// script for a locked steward carries no person's signature over that run
	// for that steward, so it was not sent: nothing ran. Never accepted from a
	// steward as a result.
	ResultCodeLockedRunUnsigned = "locked_run_unsigned"
	// ResultCodeLockedRunDNAParameter is recorded by the controller when a
	// library script for a locked steward declares a DNA-bound parameter, whose
	// per-device value a person cannot sign, so it was not sent: nothing ran.
	// Never accepted from a steward as a result.
	ResultCodeLockedRunDNAParameter = "locked_run_dna_parameter"
	// ResultCodeRunUnsupported is recorded by the controller when a steward that
	// is not locked runs a version that does not declare it verifies a person's
	// run of a library script (person_run_verified_v1), so a person's run now was
	// not sent to it: nothing ran. Never accepted from a steward as a result.
	ResultCodeRunUnsupported = "run_unsupported"
	// ResultCodeDeduplicated is recorded by the controller when a library script
	// or inline command run found the same execution already queued and not yet
	// sent for the device: nothing was queued for the job, which ends cancelled,
	// not failed.
	// Like "refused" it is never accepted from a steward as a result.
	ResultCodeDeduplicated = "deduplicated"
)

// ScriptExpiredDetail is the stored text of a script job (inline command or
// library script) closed "expired": it states only what the controller knows. It
// never says the script did not run, because an older node in a rolling upgrade
// can send a job without recording the send.
const ScriptExpiredDetail = "expired in the queue, no record that it was sent"

// rejectedDetailPrefix starts the controller text of a "rejected" job; the
// steward's reason code follows it.
const rejectedDetailPrefix = "rejected by steward"

// RunRecord is the durable tracking record for a multi-steward script dispatch.
// One RunRecord fans out to one JobRecord per matched steward.
type RunRecord struct {
	RunID         string                 `json:"run_id"`
	TenantID      string                 `json:"tenant_id"`
	CreatedBy     string                 `json:"created_by,omitempty"`
	CreatedAt     time.Time              `json:"created_at"`
	Status        RunStatus              `json:"status"`
	Filter        fleet.Filter           `json:"filter,omitempty"`
	ScriptRef     string                 `json:"script_ref,omitempty"`
	InlineContent string                 `json:"inline_content,omitempty"`
	Shell         scriptmodule.ShellType `json:"shell,omitempty"`
	JobCount      int                    `json:"job_count"`
	CompletedJobs int                    `json:"completed_jobs"`
	FailedJobs    int                    `json:"failed_jobs"`

	// Kind is RunKindScript (or empty) for script runs and RunKindStewardAction
	// for a structured steward action (Issue #4625). ActionJSON holds
	// {verb, target_kind, target_name, parameters} for an action run.
	Kind       string `json:"kind,omitempty"`
	ActionJSON []byte `json:"-"`

	ScriptVersion string `json:"script_version,omitempty"`
	ScriptHash    string `json:"script_hash,omitempty"`
	// ScriptVersionRequested is the script version the workflow step names; it is empty on a run
	// created before the field existed, or by a route since removed whose caller named none.
	ScriptVersionRequested string `json:"script_version_requested,omitempty"`

	// WorkflowExecutionID and WorkflowName name the workflow execution whose script
	// step started the run (a run now or a trigger of a published one-step
	// workflow, the only way a library script runs, Epic #6900); both are empty on an
	// inline command run, a steward action run and a run started by a removed route.
	WorkflowExecutionID string `json:"workflow_execution_id,omitempty"`
	WorkflowName        string `json:"workflow_name,omitempty"`

	// SignatureKind is the kind of the person's signature over a run now of a
	// library script, as the controller verified it when the run started:
	// business.RunSignatureKindPasskey (a WebAuthn proof) or
	// business.RunSignatureKindCertificate (an X.509 proof). The signer is the
	// run's CreatedBy: the controller accepts only the starter's own credential
	// (SignedBy). It is empty for every other run and for a run stored before the
	// field existed. Only the kind is stored, never the signature.
	SignatureKind string `json:"signature_kind,omitempty"`
}

// SignedBy is the account that signed the run: CreatedBy for a run that records a
// SignatureKind, and empty for every other run.
func (r *RunRecord) SignedBy() string {
	if r == nil || r.SignatureKind == "" {
		return ""
	}
	return r.CreatedBy
}

// JobRecord tracks the dispatch state for one steward within a run.
type JobRecord struct {
	JobID       string     `json:"job_id"`
	RunID       string     `json:"run_id"`
	DeviceID    string     `json:"device_id"`
	ExecutionID string     `json:"execution_id,omitempty"`
	Status      JobStatus  `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`

	// Captured execution result, persisted when the dispatcher records a terminal
	// completion (Issue #1995, root cause D). Output is stdout; the CLI surfaces
	// Output and ExitCode for `cfg steward exec`.
	Output   string `json:"output,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`

	// ResultCode is the steward-action outcome (Issue #4625). A script job carries
	// one only when the controller ended it: "rejected" when the steward refused
	// the command, "refused", "not_delivered", "locked_run_unsupported",
	// "locked_run_unsigned", "locked_run_dna_parameter", "run_unsupported" or
	// "expired" (a person's run signature that expired before it was sent),
	// "deduplicated" on a cancelled library script or inline command job whose
	// execution was already queued, or "expired" or "no_result" on a script job
	// whose queue entry expired;
	// otherwise it is empty for scripts.
	// DispatchedAt is when an action job was handed to its steward, or when a
	// script job's command was first handed to its steward.
	ResultCode   string     `json:"result_code,omitempty"`
	DispatchedAt *time.Time `json:"dispatched_at,omitempty"`

	ScriptVersion string `json:"script_version,omitempty"`
	ScriptHash    string `json:"script_hash,omitempty"`

	// APIAccessWithheld records that the result the device reported came from a
	// command that left out the cfg API scope its script version declares,
	// because the steward was locked (Epic #6900). It is decided as the result
	// arrives (Manager.SettleJobAPIAccess): a send records the ID of a command it
	// sends without that scope (Manager.RecordJobAPIAccess), and the result is
	// matched to the command whose script reported it. A job keeps only the IDs
	// of the commands of its last two sends without that scope, so a third such
	// send drops the first. An attempt without it that was not sent has its
	// record undone (Manager.RestoreJobAPIAccess), but the undo does not restore
	// the older of two commands the job kept before that attempt. A send with
	// access records nothing, since its command ID is never among them. A
	// command the steward reports it could not run (command_failed without
	// script_started) matches none. JobNote words it for the device's result.
	APIAccessWithheld bool `json:"api_access_withheld,omitempty"`
}

// APIAccessWithheldNote is what the result of a script that ran on a locked
// steward without its declared cfg API access says.
const APIAccessWithheldNote = "ran without cfg API access (steward locked)"

// JobNote is APIAccessWithheldNote for a job whose device reported the result of
// a script it ran from a command sent without the script's declared cfg API
// access (APIAccessWithheld), and empty for every other job: one not finished
// yet, one the controller ended with a result code, and one whose command the
// steward could not run never claims the script ran.
func JobNote(job *JobRecord) string {
	if job == nil || !job.APIAccessWithheld || job.ResultCode != "" ||
		(job.Status != JobStatusCompleted && job.Status != JobStatusFailed) {
		return ""
	}
	return APIAccessWithheldNote
}

// ExecutionGrant records a per-execution API access grant created at dispatch time.
// Grants are consumed when the execution completes and expire after their TTL.
type ExecutionGrant struct {
	DeviceID    string
	TenantID    string
	ExecutionID string
	Scope       []string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Consumed    bool
	// Origin is the origin of the run the execution belongs to (Epic #6900), stored
	// when the grant is first created. A grant stored before origins were recorded
	// reads the zero origin, which the relay refuses.
	Origin business.RunOrigin
}

// RunStore is the durable storage interface for run and job records.
type RunStore interface {
	CreateRun(*RunRecord) error
	CreateJob(*JobRecord) error
	GetRun(runID string) (*RunRecord, error)
	// ListRuns returns runs ordered by created_at DESC with pagination. When tenantID is
	// non-empty only runs belonging to that tenant are returned. An empty tenantID returns
	// all runs across tenants (for use by global-scope admin callers).
	ListRuns(tenantID string, limit, offset int) ([]*RunRecord, error)
	ListRunJobs(runID string) ([]*JobRecord, error)
	// UpdateJobStatus sets the status and, when non-empty, the executionID of a
	// job. A job already terminal keeps its outcome, which is not an error: a
	// cancel never overwrites a result, or a job a sweep closed meanwhile.
	UpdateJobStatus(jobID string, status JobStatus, executionID string) error
	// UpdateJobResult sets the terminal status, executionID, and captured execution
	// result (stdout/stderr/exit code) for a job (Issue #1995, root cause D).
	// It is a compare-and-set on a non-terminal job and reports whether the row
	// changed; a job already terminal (cancelled, expired, ...) is left untouched.
	UpdateJobResult(jobID string, status JobStatus, executionID, output, stderr string, exitCode int) (changed bool, err error)
	// ListUnfinishedRuns returns the ids of the runs, of every kind and tenant, with
	// no open job that are still running and have jobs, or are still pending and
	// were created before pendingBefore, with or without jobs.
	ListUnfinishedRuns(pendingBefore time.Time) ([]string, error)
	UpdateRunStatus(runID string, status RunStatus) error
	// FinishRun is a compare-and-set that moves a run that is not terminal to
	// status. A terminal run (e.g. cancelled) is left untouched, which is not an
	// error.
	FinishRun(runID string, status RunStatus) error
	UpdateRunCounts(runID string, completedJobs, failedJobs int) error

	// Steward-action jobs (Issue #4625).

	// UpdateJobResultCode records a steward-action result code on a job.
	// Like UpdateJobResult it only changes a non-terminal job.
	UpdateJobResultCode(jobID, code string) (changed bool, err error)
	// MarkJobDispatched is a compare-and-set from pending to dispatched that
	// stamps DispatchedAt; it reports whether the job changed.
	MarkJobDispatched(jobID string, at time.Time) (changed bool, err error)
	// ListStaleActionJobs returns steward-action jobs with no result that are
	// still pending and were created before pendingBefore, or dispatched before
	// dispatchedBefore, across all runs and tenants.
	ListStaleActionJobs(pendingBefore, dispatchedBefore time.Time) ([]*JobRecord, error)
	// ExpireJobIfStatus is a compare-and-set: it moves the job to the terminal
	// status resultCode (recording resultCode as its result code) only when its
	// current status equals fromStatus, and reports whether the job changed. A
	// detail that is not empty is stored as the job's stderr.
	ExpireJobIfStatus(jobID string, fromStatus JobStatus, resultCode, detail string, at time.Time) (changed bool, err error)

	// Script jobs (inline command and library script).

	// StampJobSent is a compare-and-set that records at as the DispatchedAt of a
	// pending job that has none, which stays pending: only the first send is
	// recorded. It reports whether this call set it.
	StampJobSent(jobID string, at time.Time) (changed bool, err error)
	// ClearJobSent is a compare-and-set that removes the DispatchedAt of a pending
	// job when it equals at; it reports whether the job changed.
	ClearJobSent(jobID string, at time.Time) (changed bool, err error)
	// ExpireUnsentJob is a compare-and-set that closes a pending job with no
	// DispatchedAt as "expired", with detail as its stderr, completed at at; it
	// reports whether the job changed.
	ExpireUnsentJob(jobID, detail string, at time.Time) (changed bool, err error)
	// SetJobExecution is a compare-and-set that records executionID as the
	// execution of a pending job; it reports whether the job changed.
	SetJobExecution(jobID, executionID string) (changed bool, err error)
	// ListOpenScriptJobs returns the pending jobs of script runs (not steward
	// actions) that have no completion time, have an execution id and were created
	// before createdBefore, across all runs and tenants. It only narrows what the
	// expiry sweep reads: the queue entry's script.MetaJobSendTracked marker
	// decides which job the sweep closes.
	ListOpenScriptJobs(createdBefore time.Time) ([]*JobRecord, error)

	// RecordJobWithheldCommand, RestoreJobWithheldCommand and SettleJobAPIAccess
	// are business.ScriptRunStore's methods of the same names (Epic #6900).
	RecordJobWithheldCommand(jobID, commandID string) (changed bool, err error)
	RestoreJobWithheldCommand(jobID, commandID string) (changed bool, err error)
	SettleJobAPIAccess(jobID, reportingCommandID string) (pending bool, err error)

	// Grant management for zero-trust script API access (Issue #1675).

	// CreateExecutionGrant records a JIT grant keyed on (deviceID, executionID).
	// tenantID is stored with the grant so the relay handler can construct a scoped Principal.
	// The grant expires after ttl elapses and is also ended by EndGrant.
	// A grant already recorded for the execution id is never stretched, moved or
	// revived, except one of the same device ended by EndGrantAfterFailedSend: it
	// is made valid again with the given scope and tenant, expiring no later than
	// its first creation + script.MaxScriptTimeout. origin is stored when the grant
	// is first created; a re-create never changes it.
	CreateExecutionGrant(deviceID, tenantID, executionID string, scope []string, ttl time.Duration, origin business.RunOrigin) error

	// LookupGrant returns the grant for (deviceID, executionID).
	// Returns ErrGrantNotFound when no grant exists or it is expired.
	// Returns ErrGrantConsumed when the grant has been consumed.
	LookupGrant(deviceID, executionID string) (*ExecutionGrant, error)

	// EndGrant ends the grant of executionID held by deviceID for good, so further
	// relay requests return ErrGrantConsumed and CreateExecutionGrant never revives
	// it. It never ends another device's grant.
	EndGrant(deviceID, executionID string) error

	// EndGrantAfterFailedSend ends a valid grant of executionID held by deviceID
	// because its command was not sent; the re-send's CreateExecutionGrant may
	// revive it. An ended grant keeps its end.
	EndGrantAfterFailedSend(deviceID, executionID string) error
}

// RunStoreSQL is the SQLite-backed implementation of RunStore.
// Call Init before any other method — it creates tables and indexes idempotently.
type RunStoreSQL struct {
	db        *sql.DB
	compactor compactor // eraseReplaced only
}

// NewRunStoreSQL creates a RunStoreSQL that uses db for persistence.
// The caller must call Init before any other method.
func NewRunStoreSQL(db *sql.DB) *RunStoreSQL {
	return &RunStoreSQL{db: db, compactor: newCompactor()}
}

// NewRunStoreSQLFromDSN opens a SQLite database at dsn through sqlitefile.Open and
// returns a RunStoreSQL backed by it: every pooled connection waits for a write
// lock, and an in-memory dsn is a single connection. The caller must call Init
// before any other method, and Close when done.
func NewRunStoreSQLFromDSN(dsn string) (*RunStoreSQL, error) {
	db, err := sqlitefile.Open(dsn)
	if err != nil {
		return nil, fmt.Errorf("run store: open sqlite %s: %w", dsn, err)
	}
	return NewRunStoreSQL(db), nil
}

// Init creates the script_runs, script_run_jobs, execution_grants, script_run_text_erase
// and script_run_text_replaced tables and their indexes if they do not already exist. Safe
// to call multiple times (idempotent).
func (s *RunStoreSQL) Init(_ context.Context) error {
	const createRuns = `
CREATE TABLE IF NOT EXISTS script_runs (
    run_id         TEXT NOT NULL PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    created_by     TEXT,
    created_at     DATETIME NOT NULL,
    status         TEXT NOT NULL,
    filter_json    TEXT,
    script_ref     TEXT,
    inline_content TEXT,
    shell          TEXT,
    job_count      INTEGER DEFAULT 0,
    completed_jobs INTEGER DEFAULT 0,
    failed_jobs    INTEGER DEFAULT 0,
    kind           TEXT NOT NULL DEFAULT 'script',
    action_json    TEXT,
    script_version TEXT,
    script_hash    TEXT,
    script_version_requested TEXT,
    workflow_execution_id TEXT,
    workflow_name TEXT,
    signature_kind TEXT NOT NULL DEFAULT ''
);`
	const createJobs = `
CREATE TABLE IF NOT EXISTS script_run_jobs (
    job_id        TEXT NOT NULL PRIMARY KEY,
    run_id        TEXT NOT NULL,
    device_id     TEXT NOT NULL,
    execution_id  TEXT,
    status        TEXT NOT NULL,
    created_at    DATETIME NOT NULL,
    completed_at  DATETIME,
    output        TEXT,
    stderr        TEXT,
    exit_code     INTEGER,
    result_code   TEXT,
    dispatched_at DATETIME,
    script_version TEXT,
    script_hash    TEXT,
    api_access_withheld INTEGER NOT NULL DEFAULT 0,
    api_access_command TEXT NOT NULL DEFAULT '',
    api_access_prev_command TEXT NOT NULL DEFAULT ''
);`
	const createJobsIndex = `
CREATE INDEX IF NOT EXISTS idx_srj_run_id ON script_run_jobs(run_id);`

	const createGrants = `
CREATE TABLE IF NOT EXISTS execution_grants (
    execution_id TEXT NOT NULL PRIMARY KEY,
    device_id    TEXT NOT NULL,
    tenant_id    TEXT NOT NULL,
    scope_json   TEXT NOT NULL,
    created_at   DATETIME NOT NULL,
    expires_at   DATETIME NOT NULL,
    consumed     INTEGER NOT NULL DEFAULT 0,
    origin       TEXT NOT NULL DEFAULT ''
);`
	const createGrantsIndex = `
CREATE INDEX IF NOT EXISTS idx_eg_device ON execution_grants(device_id, execution_id);`
	statements := append([]string{createRuns, createJobs, createJobsIndex, createGrants, createGrantsIndex, sqlitefile.EraseTablesDDL},
		sqlitefile.EraseTriggersDDL("script_runs", "run_id", "inline_content", business.SealedScriptRunTextPrefix)...)
	for _, stmt := range statements {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("run store init: %w", err)
		}
	}

	// Idempotent column migration for databases created before the output-capture
	// columns existed (Issue #1995, root cause D). CREATE TABLE IF NOT EXISTS does
	// not add columns to a pre-existing table. Detect which columns are already
	// present via PRAGMA table_info and ADD only the missing ones — no reliance on
	// driver-specific error-string matching, and no spurious error on fresh DBs.
	if err := s.migrateJobColumns(); err != nil {
		return fmt.Errorf("run store init: migrate jobs columns: %w", err)
	}
	if err := s.migrateRunColumns(); err != nil {
		return fmt.Errorf("run store init: migrate runs columns: %w", err)
	}
	if err := s.migrateGrantColumns(); err != nil {
		return fmt.Errorf("run store init: migrate grants columns: %w", err)
	}
	return nil
}

// migrateJobColumns adds the columns script_run_jobs gained after its first
// release when they are missing: output/stderr/exit_code (Issue #1995) and the
// steward-action result_code/dispatched_at (Issue #4625), the pinned
// script_version/script_hash, and api_access_withheld with the withheld
// commands api_access_command/api_access_prev_command (Epic #6900).
func (s *RunStoreSQL) migrateJobColumns() error {
	return s.addMissingColumns("script_run_jobs", []columnDDL{
		{"output", "ALTER TABLE script_run_jobs ADD COLUMN output TEXT"},
		{"stderr", "ALTER TABLE script_run_jobs ADD COLUMN stderr TEXT"},
		{"exit_code", "ALTER TABLE script_run_jobs ADD COLUMN exit_code INTEGER"},
		{"result_code", "ALTER TABLE script_run_jobs ADD COLUMN result_code TEXT"},
		{"dispatched_at", "ALTER TABLE script_run_jobs ADD COLUMN dispatched_at DATETIME"},
		{"script_version", "ALTER TABLE script_run_jobs ADD COLUMN script_version TEXT"},
		{"script_hash", "ALTER TABLE script_run_jobs ADD COLUMN script_hash TEXT"},
		{"api_access_withheld", "ALTER TABLE script_run_jobs ADD COLUMN api_access_withheld INTEGER NOT NULL DEFAULT 0"},
		{"api_access_command", "ALTER TABLE script_run_jobs ADD COLUMN api_access_command TEXT NOT NULL DEFAULT ''"},
		{"api_access_prev_command", "ALTER TABLE script_run_jobs ADD COLUMN api_access_prev_command TEXT NOT NULL DEFAULT ''"},
	})
}

// migrateRunColumns adds the steward-action kind/action_json columns (Issue
// #4625), the script_version/script_hash/script_version_requested columns, the
// workflow_execution_id/workflow_name columns and the signature_kind column
// (Epic #6900) to script_runs when they are missing. Existing rows take the
// 'script' default for kind, so runs created before steward actions read back as
// script, and the empty default for signature_kind, so they record no signature.
func (s *RunStoreSQL) migrateRunColumns() error {
	return s.addMissingColumns("script_runs", []columnDDL{
		{"kind", "ALTER TABLE script_runs ADD COLUMN kind TEXT NOT NULL DEFAULT 'script'"},
		{"action_json", "ALTER TABLE script_runs ADD COLUMN action_json TEXT"},
		{"script_version", "ALTER TABLE script_runs ADD COLUMN script_version TEXT"},
		{"script_hash", "ALTER TABLE script_runs ADD COLUMN script_hash TEXT"},
		{"script_version_requested", "ALTER TABLE script_runs ADD COLUMN script_version_requested TEXT"},
		{"workflow_execution_id", "ALTER TABLE script_runs ADD COLUMN workflow_execution_id TEXT"},
		{"workflow_name", "ALTER TABLE script_runs ADD COLUMN workflow_name TEXT"},
		{"signature_kind", "ALTER TABLE script_runs ADD COLUMN signature_kind TEXT NOT NULL DEFAULT ''"},
	})
}

// migrateGrantColumns adds the origin column (Epic #6900) to execution_grants when it
// is missing. A grant stored before it reads an empty origin (not known), which the relay
// refuses; N-1 code never selects the column, so it reads grants written here as before.
func (s *RunStoreSQL) migrateGrantColumns() error {
	return s.addMissingColumns("execution_grants", []columnDDL{
		{"origin", "ALTER TABLE execution_grants ADD COLUMN origin TEXT NOT NULL DEFAULT ''"},
	})
}

type columnDDL struct {
	name string
	ddl  string
}

// addMissingColumns inspects the live schema via PRAGMA table_info so it is
// idempotent across repeated calls and across sqlite driver versions.
func (s *RunStoreSQL) addMissingColumns(table string, wanted []columnDDL) error {
	existing, err := s.tableColumns(table)
	if err != nil {
		return err
	}
	for _, c := range wanted {
		if existing[c.name] {
			continue
		}
		if _, err := s.db.Exec(c.ddl); err != nil {
			return fmt.Errorf("add column %s.%s: %w", table, c.name, err)
		}
	}
	return nil
}

// jobColumns returns the set of column names currently defined on script_run_jobs.
func (s *RunStoreSQL) jobColumns() (map[string]bool, error) {
	return s.tableColumns("script_run_jobs")
}

// tableColumns returns the set of column names currently defined on table. The
// table name is a package constant, never caller input.
func (s *RunStoreSQL) tableColumns(table string) (map[string]bool, error) {
	if table != "script_runs" && table != "script_run_jobs" && table != "execution_grants" {
		return nil, fmt.Errorf("inspect schema: unexpected table %q", table)
	}
	rows, err := s.db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, fmt.Errorf("inspect schema: %w", err)
	}
	defer func() { _ = rows.Close() }()

	cols := make(map[string]bool)
	for rows.Next() {
		// PRAGMA table_info columns: cid, name, type, notnull, dflt_value, pk.
		var (
			cid       int
			name      string
			ctype     string
			notnull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &pk); err != nil {
			return nil, fmt.Errorf("scan schema row: %w", err)
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read schema rows: %w", err)
	}
	return cols, nil
}

// CreateRun persists a new run record. RunID must be unique.
func (s *RunStoreSQL) CreateRun(r *RunRecord) error {
	filterJSON, err := json.Marshal(r.Filter)
	if err != nil {
		return fmt.Errorf("run store create run: marshal filter: %w", err)
	}
	const q = `
INSERT INTO script_runs
    (run_id, tenant_id, created_by, created_at, status, filter_json,
     script_ref, inline_content, shell, job_count, completed_jobs, failed_jobs, kind, action_json,
     script_version, script_hash, script_version_requested, workflow_execution_id, workflow_name,
     signature_kind)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	kind := r.Kind
	if kind == "" {
		kind = RunKindScript
	}
	_, err = s.db.Exec(q,
		r.RunID, r.TenantID,
		nullableStr(r.CreatedBy),
		r.CreatedAt, string(r.Status), string(filterJSON),
		nullableStr(r.ScriptRef),
		nullableStr(r.InlineContent),
		nullableStr(string(r.Shell)),
		r.JobCount, r.CompletedJobs, r.FailedJobs,
		kind, nullableStr(string(r.ActionJSON)),
		nullableStr(r.ScriptVersion), nullableStr(r.ScriptHash), nullableStr(r.ScriptVersionRequested),
		nullableStr(r.WorkflowExecutionID), nullableStr(r.WorkflowName),
		r.SignatureKind,
	)
	return err
}

// CreateJob persists a new job record.
func (s *RunStoreSQL) CreateJob(j *JobRecord) error {
	const q = `
INSERT INTO script_run_jobs
    (job_id, run_id, device_id, execution_id, status, created_at, completed_at, output, stderr, exit_code,
     result_code, dispatched_at, script_version, script_hash, api_access_withheld)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	var completedAt, dispatchedAt interface{}
	if j.CompletedAt != nil {
		completedAt = *j.CompletedAt
	}
	if j.DispatchedAt != nil {
		dispatchedAt = *j.DispatchedAt
	}
	_, err := s.db.Exec(q,
		j.JobID, j.RunID, j.DeviceID,
		nullableStr(j.ExecutionID),
		string(j.Status), j.CreatedAt, completedAt,
		nullableStr(j.Output), nullableStr(j.Stderr), j.ExitCode,
		nullableStr(j.ResultCode), dispatchedAt,
		nullableStr(j.ScriptVersion), nullableStr(j.ScriptHash), j.APIAccessWithheld,
	)
	return err
}

const runSelectCols = `
SELECT run_id, tenant_id, created_by, created_at, status, filter_json,
       script_ref, inline_content, shell, job_count, completed_jobs, failed_jobs,
       kind, action_json, script_version, script_hash, script_version_requested,
       workflow_execution_id, workflow_name, signature_kind
FROM script_runs`

// rowScanner is satisfied by *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanRun(row rowScanner) (*RunRecord, error) {
	r := &RunRecord{}
	var (
		createdBy     sql.NullString
		filterJSON    sql.NullString
		scriptRef     sql.NullString
		inlineContent sql.NullString
		shell         sql.NullString
		kind          sql.NullString
		actionJSON    sql.NullString
		scriptVersion sql.NullString
		scriptHash    sql.NullString
		versionReq    sql.NullString
		wfExecution   sql.NullString
		wfName        sql.NullString
	)
	if err := row.Scan(
		&r.RunID, &r.TenantID, &createdBy, &r.CreatedAt,
		(*string)(&r.Status), &filterJSON,
		&scriptRef, &inlineContent, &shell,
		&r.JobCount, &r.CompletedJobs, &r.FailedJobs,
		&kind, &actionJSON, &scriptVersion, &scriptHash, &versionReq,
		&wfExecution, &wfName, &r.SignatureKind,
	); err != nil {
		return nil, err
	}
	r.CreatedBy = createdBy.String
	r.ScriptRef = scriptRef.String
	r.InlineContent = inlineContent.String
	r.Shell = scriptmodule.ShellType(shell.String)
	r.Kind = kind.String
	r.ScriptVersion = scriptVersion.String
	r.ScriptHash = scriptHash.String
	r.ScriptVersionRequested = versionReq.String
	r.WorkflowExecutionID = wfExecution.String
	r.WorkflowName = wfName.String
	if r.Kind == "" {
		r.Kind = RunKindScript
	}
	if actionJSON.Valid && actionJSON.String != "" {
		r.ActionJSON = []byte(actionJSON.String)
	}
	if filterJSON.Valid && filterJSON.String != "" {
		_ = json.Unmarshal([]byte(filterJSON.String), &r.Filter)
	}
	return r, nil
}

// GetRun returns the run record for runID, or ErrNotFound if not found.
func (s *RunStoreSQL) GetRun(runID string) (*RunRecord, error) {
	r, err := scanRun(s.db.QueryRow(runSelectCols+`
WHERE run_id = ?`, runID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("run store get run: %w", err)
	}
	return r, nil
}

// ListRuns returns run records ordered by created_at DESC, then run_id DESC, with
// pagination: runs created at the same time keep one order from page to page.
// When tenantID is non-empty only runs belonging to that tenant are returned.
// An empty tenantID returns all runs (for global-scope admin callers).
func (s *RunStoreSQL) ListRuns(tenantID string, limit, offset int) ([]*RunRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if tenantID != "" {
		rows, err = s.db.Query(runSelectCols+`
WHERE tenant_id = ?
ORDER BY created_at DESC, run_id DESC
LIMIT ? OFFSET ?`, tenantID, limit, offset)
	} else {
		rows, err = s.db.Query(runSelectCols+`
ORDER BY created_at DESC, run_id DESC
LIMIT ? OFFSET ?`, limit, offset)
	}
	if err != nil {
		return nil, fmt.Errorf("run store list runs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var runs []*RunRecord
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, fmt.Errorf("run store list runs scan: %w", err)
		}
		runs = append(runs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("run store list runs rows: %w", err)
	}
	return runs, nil
}

const jobSelectCols = `job_id, run_id, device_id, execution_id, status, created_at, completed_at, output, stderr, exit_code,
       result_code, dispatched_at, script_version, script_hash, api_access_withheld`

// jobSelectColsQualified is jobSelectCols prefixed with the "j" alias for the
// jobs/runs joins in ListStaleActionJobs and ListOpenScriptJobs. It is a literal so the query text is
// never built at runtime; a test keeps it in step with jobSelectCols.
const jobSelectColsQualified = `j.job_id, j.run_id, j.device_id, j.execution_id, j.status, j.created_at, j.completed_at, j.output, j.stderr, j.exit_code,
       j.result_code, j.dispatched_at, j.script_version, j.script_hash, j.api_access_withheld`

func scanJob(row rowScanner) (*JobRecord, error) {
	j := &JobRecord{}
	var (
		executionID  sql.NullString
		completedAt  sql.NullTime
		output       sql.NullString
		stderr       sql.NullString
		exitCode     sql.NullInt64
		resultCode   sql.NullString
		dispatchedAt sql.NullTime
		scriptVer    sql.NullString
		scriptHash   sql.NullString
	)
	if err := row.Scan(
		&j.JobID, &j.RunID, &j.DeviceID, &executionID,
		(*string)(&j.Status), &j.CreatedAt, &completedAt,
		&output, &stderr, &exitCode, &resultCode, &dispatchedAt,
		&scriptVer, &scriptHash, &j.APIAccessWithheld,
	); err != nil {
		return nil, err
	}
	j.ExecutionID = executionID.String
	if completedAt.Valid {
		t := completedAt.Time
		j.CompletedAt = &t
	}
	if dispatchedAt.Valid {
		t := dispatchedAt.Time
		j.DispatchedAt = &t
	}
	j.Output = output.String
	j.Stderr = stderr.String
	j.ExitCode = int(exitCode.Int64)
	j.ResultCode = resultCode.String
	j.ScriptVersion = scriptVer.String
	j.ScriptHash = scriptHash.String
	return j, nil
}

// ListRunJobs returns all job records for runID ordered by created_at ASC.
func (s *RunStoreSQL) ListRunJobs(runID string) ([]*JobRecord, error) {
	rows, err := s.db.Query(`SELECT `+jobSelectCols+`
FROM script_run_jobs
WHERE run_id = ?
ORDER BY created_at ASC`, runID)
	if err != nil {
		return nil, fmt.Errorf("run store list jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var jobs []*JobRecord
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("run store scan job: %w", err)
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("run store list jobs rows: %w", err)
	}
	return jobs, nil
}

// UpdateJobResultCode records a steward-action result code on a job.
func (s *RunStoreSQL) UpdateJobResultCode(jobID, code string) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs SET result_code = ?
WHERE job_id = ? AND status NOT IN `+terminalJobStatusesSQL, nullableStr(code), jobID)
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// terminalJobStatusesSQL lists the statuses JobStatus.IsTerminal reports as
// terminal; a result write never changes a job in one of them.
const terminalJobStatusesSQL = `('completed', 'failed', 'cancelled', 'expired', 'no_result')`

// MarkJobDispatched moves a pending job to dispatched and stamps dispatched_at.
// The WHERE clause makes it a compare-and-set: a job that is no longer pending
// (for instance already expired by a sweep) is left untouched.
func (s *RunStoreSQL) MarkJobDispatched(jobID string, at time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs SET status = ?, dispatched_at = ?
WHERE job_id = ? AND status = ?`, string(JobStatusDispatched), at.UTC(), jobID, string(JobStatusPending))
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// ListStaleActionJobs returns steward-action jobs with no result that are still
// pending and created before pendingBefore, or dispatched before dispatchedBefore.
// The time comparison runs in Go: sqlite stores times as text, and only the
// small set of open action jobs is read.
func (s *RunStoreSQL) ListStaleActionJobs(pendingBefore, dispatchedBefore time.Time) ([]*JobRecord, error) {
	rows, err := s.db.Query(`SELECT `+jobSelectColsQualified+`
FROM script_run_jobs j JOIN script_runs r ON r.run_id = j.run_id
WHERE r.kind = ? AND j.completed_at IS NULL AND (j.result_code IS NULL OR j.result_code = '')
  AND j.status IN (?, ?)
ORDER BY j.created_at ASC`, RunKindStewardAction, string(JobStatusPending), string(JobStatusDispatched))
	if err != nil {
		return nil, fmt.Errorf("run store list stale action jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var stale []*JobRecord
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("run store scan stale action job: %w", err)
		}
		switch {
		case j.Status == JobStatusPending && j.CreatedAt.Before(pendingBefore):
			stale = append(stale, j)
		case j.Status == JobStatusDispatched && j.DispatchedAt != nil && j.DispatchedAt.Before(dispatchedBefore):
			stale = append(stale, j)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("run store list stale action jobs rows: %w", err)
	}
	return stale, nil
}

// StampJobSent records at as the dispatched_at of a pending job that has none,
// leaving its status. Any other job is left untouched.
func (s *RunStoreSQL) StampJobSent(jobID string, at time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs SET dispatched_at = ?
WHERE job_id = ? AND status = ? AND dispatched_at IS NULL`, at.UTC(), jobID, string(JobStatusPending))
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// ClearJobSent removes the dispatched_at of a pending job when it equals at.
func (s *RunStoreSQL) ClearJobSent(jobID string, at time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs SET dispatched_at = NULL
WHERE job_id = ? AND status = ? AND dispatched_at = ?`, jobID, string(JobStatusPending), at.UTC())
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// RecordJobWithheldCommand records commandID as the latest withheld command of
// a pending job, keeping the one it replaces as the previous one. Every SET
// expression reads the row as it was before the update.
func (s *RunStoreSQL) RecordJobWithheldCommand(jobID, commandID string) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs
SET api_access_prev_command = api_access_command, api_access_command = ?
WHERE job_id = ? AND status = ? AND api_access_command <> ?`, commandID, jobID, string(JobStatusPending), commandID)
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// RestoreJobWithheldCommand makes the previous withheld command of a pending
// job the latest again while commandID is still the latest.
func (s *RunStoreSQL) RestoreJobWithheldCommand(jobID, commandID string) (bool, error) {
	if commandID == "" {
		return false, nil
	}
	res, err := s.db.Exec(`UPDATE script_run_jobs
SET api_access_command = api_access_prev_command, api_access_prev_command = ''
WHERE job_id = ? AND status = ? AND api_access_command = ?`, jobID, string(JobStatusPending), commandID)
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// SettleJobAPIAccess sets api_access_withheld of a pending job to whether
// reportingCommandID is one of its withheld commands; an empty one matches none.
func (s *RunStoreSQL) SettleJobAPIAccess(jobID, reportingCommandID string) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs
SET api_access_withheld = (? <> '' AND (api_access_command = ? OR api_access_prev_command = ?))
WHERE job_id = ? AND status = ?`, reportingCommandID, reportingCommandID, reportingCommandID, jobID, string(JobStatusPending))
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// ExpireUnsentJob closes a pending job with no dispatched_at as expired, with
// detail as its stderr.
func (s *RunStoreSQL) ExpireUnsentJob(jobID, detail string, at time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs
SET status = ?, result_code = ?, completed_at = ?, stderr = ?
WHERE job_id = ? AND status = ? AND dispatched_at IS NULL`,
		string(JobStatusExpired), ResultCodeExpired, at.UTC(), detail, jobID, string(JobStatusPending))
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// SetJobExecution records executionID as the execution of a pending job.
func (s *RunStoreSQL) SetJobExecution(jobID, executionID string) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs SET execution_id = ?
WHERE job_id = ? AND status = ?`, executionID, jobID, string(JobStatusPending))
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// ListOpenScriptJobs returns the open jobs of script runs created
// before createdBefore. The time comparison runs in Go: sqlite stores times as text.
func (s *RunStoreSQL) ListOpenScriptJobs(createdBefore time.Time) ([]*JobRecord, error) {
	rows, err := s.db.Query(`SELECT `+jobSelectColsQualified+`
FROM script_run_jobs j JOIN script_runs r ON r.run_id = j.run_id
WHERE r.kind IN ('', ?)
  AND j.status = ? AND j.completed_at IS NULL AND j.execution_id <> ''
ORDER BY j.created_at ASC`, RunKindScript, string(JobStatusPending))
	if err != nil {
		return nil, fmt.Errorf("run store list open script jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var open []*JobRecord
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("run store scan open script job: %w", err)
		}
		if j.CreatedAt.Before(createdBefore) {
			open = append(open, j)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("run store list open script jobs rows: %w", err)
	}
	return open, nil
}

// ExpireJobIfStatus is a compare-and-set from fromStatus to the terminal status
// resultCode. The single conditional UPDATE is atomic: of several concurrent
// callers exactly one matches the status predicate and reports changed.
func (s *RunStoreSQL) ExpireJobIfStatus(jobID string, fromStatus JobStatus, resultCode, detail string, at time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE script_run_jobs
SET status = ?, result_code = ?, completed_at = ?, stderr = COALESCE(?, stderr)
WHERE job_id = ? AND status = ?`, resultCode, resultCode, at.UTC(), nullableStr(detail), jobID, string(fromStatus))
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

func rowsChanged(res sql.Result) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected: %w", err)
	}
	return n > 0, nil
}

// UpdateJobStatus sets the status and optionally the executionID for a job.
// When status is terminal, completed_at is set to the current UTC time. A job
// already terminal is left as it is.
func (s *RunStoreSQL) UpdateJobStatus(jobID string, status JobStatus, executionID string) error {
	var completedAt interface{}
	if status.IsTerminal() {
		completedAt = time.Now().UTC()
	}
	// Update execution_id only when a non-empty value is supplied.
	const q = `
UPDATE script_run_jobs
SET status       = ?,
    execution_id = CASE WHEN ? != '' THEN ? ELSE execution_id END,
    completed_at = COALESCE(?, completed_at)
WHERE job_id = ? AND status NOT IN ` + terminalJobStatusesSQL
	_, err := s.db.Exec(q, string(status), executionID, executionID, completedAt, jobID)
	return err
}

// UpdateJobResult sets the terminal status, executionID, and captured execution
// result (stdout/stderr/exit code) for a job (Issue #1995, root cause D).
// When status is terminal, completed_at is set to the current UTC time.
func (s *RunStoreSQL) UpdateJobResult(jobID string, status JobStatus, executionID, output, stderr string, exitCode int) (bool, error) {
	var completedAt interface{}
	if status.IsTerminal() {
		completedAt = time.Now().UTC()
	}
	const q = `
UPDATE script_run_jobs
SET status       = ?,
    execution_id = CASE WHEN ? != '' THEN ? ELSE execution_id END,
    completed_at = COALESCE(?, completed_at),
    output       = ?,
    stderr       = ?,
    exit_code    = ?
WHERE job_id = ? AND status NOT IN ` + terminalJobStatusesSQL
	res, err := s.db.Exec(q, string(status), executionID, executionID, completedAt,
		nullableStr(output), nullableStr(stderr), exitCode, jobID)
	if err != nil {
		return false, err
	}
	return rowsChanged(res)
}

// ListUnfinishedRuns returns the unfinished runs that have no open job. The time
// comparison runs in Go: sqlite stores times as text.
func (s *RunStoreSQL) ListUnfinishedRuns(pendingBefore time.Time) ([]string, error) {
	rows, err := s.db.Query(`SELECT r.run_id, r.status, r.created_at FROM script_runs r
WHERE (r.status = ? OR (r.status = ? AND EXISTS (SELECT 1 FROM script_run_jobs j WHERE j.run_id = r.run_id)))
  AND NOT EXISTS (SELECT 1 FROM script_run_jobs j
    WHERE j.run_id = r.run_id AND j.status NOT IN `+terminalJobStatusesSQL+`)
ORDER BY r.created_at ASC`, string(RunStatusPending), string(RunStatusRunning))
	if err != nil {
		return nil, fmt.Errorf("run store list unfinished runs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var runIDs []string
	for rows.Next() {
		var (
			runID, status string
			createdAt     time.Time
		)
		if err := rows.Scan(&runID, &status, &createdAt); err != nil {
			return nil, fmt.Errorf("run store scan unfinished run: %w", err)
		}
		if RunStatus(status) == RunStatusRunning || createdAt.Before(pendingBefore) {
			runIDs = append(runIDs, runID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("run store list unfinished runs rows: %w", err)
	}
	return runIDs, nil
}

// UpdateRunStatus updates the top-level status for a run.
func (s *RunStoreSQL) UpdateRunStatus(runID string, status RunStatus) error {
	const q = `UPDATE script_runs SET status = ? WHERE run_id = ?`
	_, err := s.db.Exec(q, string(status), runID)
	return err
}

// FinishRun moves a run that is not terminal to status.
func (s *RunStoreSQL) FinishRun(runID string, status RunStatus) error {
	_, err := s.db.Exec(`UPDATE script_runs SET status = ? WHERE run_id = ? AND status NOT IN (?, ?, ?)`,
		string(status), runID, string(RunStatusCompleted), string(RunStatusFailed), string(RunStatusCancelled))
	return err
}

// UpdateRunCounts updates the completed and failed job counts for a run.
func (s *RunStoreSQL) UpdateRunCounts(runID string, completedJobs, failedJobs int) error {
	const q = `UPDATE script_runs SET completed_jobs = ?, failed_jobs = ? WHERE run_id = ?`
	_, err := s.db.Exec(q, completedJobs, failedJobs, runID)
	return err
}

// Values of execution_grants.consumed. N-1 code reads any non-zero value as
// ended, so a grant ended by a failed send is refused by every version.
const (
	grantLive            = 0 // valid until expires_at
	grantEnded           = 1 // ended for good: completion, cancel, lock sweep
	grantEndedSendFailed = 2 // ended because the command was not sent; a re-send may revive it
)

// CreateExecutionGrant stores a JIT relay grant for executionID that lives ttl.
// An existing grant for the execution id is never stretched or moved: see
// createExecutionGrantAt.
func (s *RunStoreSQL) CreateExecutionGrant(deviceID, tenantID, executionID string, scope []string, ttl time.Duration, origin business.RunOrigin) error {
	return s.createExecutionGrantAt(time.Now().UTC(), deviceID, tenantID, executionID, scope, ttl, scriptmodule.MaxScriptTimeout, origin)
}

// createExecutionGrantAt stores a grant created at now that expires at now+ttl.
// When the execution id already has a grant the row is left as it is (its
// created_at, expiry, tenant, device and end mark; a live grant's scope is only
// narrowed, narrowLiveGrant), except that a grant of the
// same device ended by EndGrantAfterFailedSend is made valid again with
// expires_at = min(now+ttl, first created_at + maxLifetime) and the given scope
// and tenant: the re-send's scope is decided again at its dispatch. The revival is a
// compare-and-set on the failed-send mark, so an EndGrant that lands between
// the read and the update keeps the grant ended.
func (s *RunStoreSQL) createExecutionGrantAt(now time.Time, deviceID, tenantID, executionID string, scope []string, ttl, maxLifetime time.Duration, origin business.RunOrigin) error {
	scopeJSON, err := json.Marshal(scope)
	if err != nil {
		return fmt.Errorf("run store create grant: marshal scope: %w", err)
	}
	const insert = `
INSERT INTO execution_grants (execution_id, device_id, tenant_id, scope_json, created_at, expires_at, consumed, origin)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(execution_id) DO NOTHING`
	res, err := s.db.Exec(insert, executionID, deviceID, tenantID, string(scopeJSON), now, now.Add(ttl), grantLive,
		business.EncodeRunOrigin(origin))
	if err != nil {
		return fmt.Errorf("run store create grant: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("run store create grant: %w", err)
	} else if n == 1 {
		return nil
	}

	var firstCreated time.Time
	var consumed int
	var heldJSON string
	err = s.db.QueryRow(`SELECT created_at, consumed, scope_json FROM execution_grants WHERE execution_id = ? AND device_id = ?`,
		executionID, deviceID).Scan(&firstCreated, &consumed, &heldJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // another device's grant: never moved
	}
	if err != nil {
		return fmt.Errorf("run store create grant: read existing: %w", err)
	}
	if consumed == grantLive {
		return s.narrowLiveGrant(deviceID, executionID, heldJSON, scope)
	}
	if consumed != grantEndedSendFailed {
		return nil
	}
	const revive = `UPDATE execution_grants SET consumed = ?, expires_at = ?, scope_json = ?, tenant_id = ?
WHERE execution_id = ? AND device_id = ? AND consumed = ?`
	if _, err := s.db.Exec(revive, grantLive, revivedGrantExpiry(now.Add(ttl), firstCreated, maxLifetime),
		string(scopeJSON), tenantID, executionID, deviceID, grantEndedSendFailed); err != nil {
		return fmt.Errorf("run store create grant: revive: %w", err)
	}
	return nil
}

// narrowLiveGrant narrows the scope of a live grant whose execution was dispatched
// again to the entries the new scope also holds (business.NarrowGrantScope); it
// never widens it. It is a compare-and-set on the live mark and the scope read, so
// a concurrent end or narrowing is never overwritten.
func (s *RunStoreSQL) narrowLiveGrant(deviceID, executionID, heldJSON string, scope []string) error {
	var held []string
	if err := json.Unmarshal([]byte(heldJSON), &held); err != nil {
		return fmt.Errorf("run store create grant: unmarshal scope: %w", err)
	}
	narrowed := business.NarrowGrantScope(held, scope)
	if len(narrowed) == len(held) {
		return nil
	}
	narrowedJSON, err := json.Marshal(narrowed)
	if err != nil {
		return fmt.Errorf("run store create grant: marshal scope: %w", err)
	}
	const narrow = `UPDATE execution_grants SET scope_json = ?
WHERE execution_id = ? AND device_id = ? AND consumed = ? AND scope_json = ?`
	if _, err := s.db.Exec(narrow, string(narrowedJSON), executionID, deviceID, grantLive, heldJSON); err != nil {
		return fmt.Errorf("run store create grant: narrow: %w", err)
	}
	return nil
}

// revivedGrantExpiry is the expiry of a grant revived after a failed send: the
// requested expiry, never past the first creation + maxLifetime.
func revivedGrantExpiry(requested, firstCreated time.Time, maxLifetime time.Duration) time.Time {
	if limit := firstCreated.Add(maxLifetime); requested.After(limit) {
		return limit
	}
	return requested
}

// LookupGrant returns the grant for (deviceID, executionID).
// Returns ErrGrantNotFound when no matching unexpired grant exists.
// Returns ErrGrantConsumed when the grant has been consumed.
func (s *RunStoreSQL) LookupGrant(deviceID, executionID string) (*ExecutionGrant, error) {
	const q = `
SELECT device_id, tenant_id, execution_id, scope_json, created_at, expires_at, consumed, origin
FROM execution_grants
WHERE execution_id = ? AND device_id = ?`

	row := s.db.QueryRow(q, executionID, deviceID)
	g := &ExecutionGrant{}
	var scopeJSON, origin string
	var consumed int
	err := row.Scan(&g.DeviceID, &g.TenantID, &g.ExecutionID, &scopeJSON, &g.CreatedAt, &g.ExpiresAt, &consumed, &origin)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrGrantNotFound
		}
		return nil, fmt.Errorf("run store lookup grant: %w", err)
	}
	if consumed != 0 {
		return nil, ErrGrantConsumed
	}
	if time.Now().After(g.ExpiresAt) {
		return nil, ErrGrantNotFound
	}
	if err := json.Unmarshal([]byte(scopeJSON), &g.Scope); err != nil {
		return nil, fmt.Errorf("run store lookup grant: unmarshal scope: %w", err)
	}
	g.Consumed = consumed != 0
	g.Origin = business.DecodeRunOrigin(origin)
	return g, nil
}

// EndGrant ends the grant of executionID held by deviceID for good; it
// overrides a failed-send end so the grant is never revived. A grant of another
// device, or none, is left untouched.
func (s *RunStoreSQL) EndGrant(deviceID, executionID string) error {
	const q = `UPDATE execution_grants SET consumed = ? WHERE execution_id = ? AND device_id = ?`
	_, err := s.db.Exec(q, grantEnded, executionID, deviceID)
	return err
}

// EndGrantAfterFailedSend ends a valid grant of executionID held by deviceID as
// not sent, which a later CreateExecutionGrant may revive. A grant already
// ended keeps its end.
func (s *RunStoreSQL) EndGrantAfterFailedSend(deviceID, executionID string) error {
	const q = `UPDATE execution_grants SET consumed = ? WHERE execution_id = ? AND device_id = ? AND consumed = ?`
	_, err := s.db.Exec(q, grantEndedSendFailed, executionID, deviceID, grantLive)
	return err
}

// Close releases the underlying database connection. After Close, the store
// must not be used. Safe to call on a store backed by a shared *sql.DB only
// when that connection is dedicated to the run store.
func (s *RunStoreSQL) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func nullableStr(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

// DeviceLockReleaser releases a per-device dispatcher lock for a cancelled
// execution. It is implemented by *dispatcher.Dispatcher. The Manager depends on
// this narrow interface rather than importing the dispatcher package directly.
type DeviceLockReleaser interface {
	// ReleaseDeviceForCancelledExecution releases the device lock only if the
	// currently-held execution matches executionID, preventing a late cancel from
	// freeing a lock now held by a newer execution for the same device.
	// Returns true if the lock was released.
	ReleaseDeviceForCancelledExecution(deviceID, executionID string) bool
}

// Manager coordinates the lifecycle of run records: retrieval and cancellation.
// Run creation is performed by the synthesis functions in synthesis.go.
type Manager struct {
	store          RunStore
	executionQueue *scriptmodule.ExecutionQueue
	lockReleaser   DeviceLockReleaser
	endedEntries   endedEntries
}

// NewManager creates a Manager backed by store and executionQueue.
// executionQueue may be nil; CancelRun will then skip queue-level cancellation.
func NewManager(store RunStore, executionQueue *scriptmodule.ExecutionQueue) *Manager {
	return &Manager{store: store, executionQueue: executionQueue}
}

// SetDeviceLockReleaser wires the dispatcher's cancel-release path so CancelRun
// immediately frees the per-device dispatcher lock for cancelled jobs. Must be
// called before any CancelRun call. Nil removes the wiring.
func (m *Manager) SetDeviceLockReleaser(r DeviceLockReleaser) {
	m.lockReleaser = r
}

// GetRun returns the run record for runID.
// Returns ErrNotFound when no run exists with that ID.
func (m *Manager) GetRun(_ context.Context, runID string) (*RunRecord, error) {
	return m.store.GetRun(runID)
}

// ListRuns returns runs with pagination, optionally scoped to tenantID.
// An empty tenantID returns runs across all tenants (global-scope admin callers).
func (m *Manager) ListRuns(_ context.Context, tenantID string, limit, offset int) ([]*RunRecord, error) {
	return m.store.ListRuns(tenantID, limit, offset)
}

// ListRunJobs returns all job records for the given run.
// Returns ErrNotFound when the run does not exist.
func (m *Manager) ListRunJobs(_ context.Context, runID string) ([]*JobRecord, error) {
	if _, err := m.store.GetRun(runID); err != nil {
		return nil, err
	}
	return m.store.ListRunJobs(runID)
}

// CancelRun transitions a non-terminal run and all its non-terminal jobs to
// cancelled. It also calls CancelExecution on the queue for each job that has
// a non-empty ExecutionID.
//
// Returns ErrNotFound if the run does not exist.
// Returns ErrAlreadyTerminal if the run is already completed, failed, or cancelled.
// Returns a wrapped error, leaving the failed job and the run non-terminal, when
// the queue cancel fails for any reason other than the entry being absent; a retry
// skips jobs already cancelled and retries the rest.
//
// A grant that cannot be ended does not stop the cancel: the queue entry is
// already cancelled, so the job's lock is still released and the job and run are
// still marked cancelled, and the grant-end errors are returned joined once the
// run is cancelled. Stopping midway instead would leave the device locked and
// the run running for a failure the cancel cannot repair; the grant still ends
// at its expiry (at most script.MaxScriptTimeout) or when the steward reports.
func (m *Manager) CancelRun(_ context.Context, runID string) error {
	run, err := m.store.GetRun(runID)
	if err != nil {
		return err
	}
	if run.Status.IsTerminal() {
		return ErrAlreadyTerminal
	}

	jobs, err := m.store.ListRunJobs(runID)
	if err != nil {
		return fmt.Errorf("cancel run: list jobs: %w", err)
	}

	var grantErrs []error
	for _, job := range jobs {
		if job.Status.IsTerminal() {
			continue
		}
		if grantErrs, err = m.cancelRunJob(job, grantErrs); err != nil {
			return err
		}
	}

	if err := m.store.UpdateRunStatus(runID, RunStatusCancelled); err != nil {
		return errors.Join(append(grantErrs, err)...)
	}
	return errors.Join(grantErrs...)
}

// cancelRunJob cancels one non-terminal job of CancelRun: its queue entry, its
// relay grant, its device lock and its status. A grant-end error is appended to
// grantErrs and does not stop the cancel. The returned error stops CancelRun: a
// queue cancel failure on its own, a job update failure joined with grantErrs.
func (m *Manager) cancelRunJob(job *JobRecord, grantErrs []error) ([]error, error) {
	if m.executionQueue != nil && job.ExecutionID != "" {
		// A missing entry is already gone; any other failure leaves the
		// execution dispatchable, so the job must not be marked cancelled.
		if cancelErr := m.executionQueue.CancelExecution(job.DeviceID, job.ExecutionID); cancelErr != nil &&
			!errors.Is(cancelErr, business.ErrExecutionQueueEntryNotFound) {
			return grantErrs, fmt.Errorf("cancel run: cancel queued execution for job %s: %w", job.JobID, cancelErr)
		}
	}
	if job.ExecutionID != "" {
		// The cancelled execution has no further use of a relay grant.
		if endErr := m.store.EndGrant(job.DeviceID, job.ExecutionID); endErr != nil {
			grantErrs = append(grantErrs, fmt.Errorf("cancel run: end grant for job %s: %w", job.JobID, endErr))
		}
	}
	if m.lockReleaser != nil && job.ExecutionID != "" {
		m.lockReleaser.ReleaseDeviceForCancelledExecution(job.DeviceID, job.ExecutionID)
	}
	if updateErr := m.store.UpdateJobStatus(job.JobID, JobStatusCancelled, ""); updateErr != nil {
		return grantErrs, errors.Join(append(grantErrs, fmt.Errorf("cancel run: update job %s: %w", job.JobID, updateErr))...)
	}
	return grantErrs, nil
}

// RecordJobCompletion records a terminal state for one job and advances the
// run's status when every job has finished. It is invoked by the dispatcher
// when a steward reports an execution complete (Issue #1673, AC3).
//
// The job is moved to completed or failed. Job states are then aggregated: once
// every job in the run is terminal the run transitions to completed, or to
// failed if any job failed. A run that is already terminal (e.g. cancelled) is
// left untouched so a late completion callback cannot resurrect it.
func (m *Manager) RecordJobCompletion(ctx context.Context, runID, jobID, executionID string, failed bool) error {
	return m.RecordJobResult(ctx, runID, jobID, executionID, failed, "", "", 0)
}

// RecordJobResult is RecordJobCompletion with the captured execution result
// (stdout/stderr/exit code) persisted onto the job record (Issue #1995, root
// cause D). The dispatcher calls this so `cfg steward exec` can surface output.
func (m *Manager) RecordJobResult(_ context.Context, runID, jobID, executionID string, failed bool, output, stderr string, exitCode int) error {
	jobStatus := JobStatusCompleted
	if failed {
		jobStatus = JobStatusFailed
	}
	changed, err := m.store.UpdateJobResult(jobID, jobStatus, executionID, output, stderr, exitCode)
	if err != nil {
		return fmt.Errorf("record job completion: update job %s: %w", jobID, err)
	}
	if !changed {
		return m.alreadyTerminal(runID, jobID)
	}
	return m.refreshRun(runID)
}

// ErrJobAlreadyTerminal is returned by RecordJobResult and RecordActionResult
// when the job was already terminal, so the late result was ignored.
var ErrJobAlreadyTerminal = scriptmodule.ErrJobAlreadyTerminal

// alreadyTerminal builds the late-result error, reading the status the job row
// holds so the caller can audit what the result was ignored against. The run
// counts are not touched.
func (m *Manager) alreadyTerminal(runID, jobID string) error {
	status := ""
	if jobs, err := m.store.ListRunJobs(runID); err == nil {
		for _, j := range jobs {
			if j.JobID == jobID {
				status = string(j.Status)
				break
			}
		}
	}
	return fmt.Errorf("record job result: %w", &scriptmodule.JobAlreadyTerminalError{JobID: jobID, Status: status})
}

// refreshRun recomputes a run's job counts from its jobs and, once every job is
// terminal, moves the run to completed (or failed when any job failed, expired
// or produced no result). A run whose jobs are all cancelled (for instance every
// one de-duplicated) moves to cancelled. A run that is already terminal (e.g.
// cancelled) is left untouched so a late callback cannot resurrect it. A run that
// has fewer jobs than devices is still being started and stays open.
func (m *Manager) refreshRun(runID string) error {
	return m.recomputeRun(runID, false)
}

// recomputeRun is refreshRun; startOver says that no more jobs will be created. A
// run with fewer jobs than devices then ends failed: its start stopped midway and
// left devices without a job.
func (m *Manager) recomputeRun(runID string, startOver bool) error {
	jobs, err := m.store.ListRunJobs(runID)
	if err != nil {
		return fmt.Errorf("record job completion: list jobs for run %s: %w", runID, err)
	}

	completed, failedCount, allTerminal := countRunJobs(jobs)
	if err := m.store.UpdateRunCounts(runID, completed, failedCount); err != nil {
		return fmt.Errorf("record job completion: update counts for run %s: %w", runID, err)
	}

	if !allTerminal {
		return nil
	}

	run, err := m.store.GetRun(runID)
	if err != nil {
		return fmt.Errorf("record job completion: get run %s: %w", runID, err)
	}
	status := finalRunStatus(completed, failedCount, len(jobs))
	if len(jobs) < run.JobCount {
		if !startOver {
			return nil
		}
		status = RunStatusFailed
	}

	if err := m.store.FinishRun(runID, status); err != nil {
		return fmt.Errorf("record job completion: update run status for run %s: %w", runID, err)
	}
	return nil
}

// countRunJobs counts the completed jobs and the failed ones (failed, expired or
// no result) and reports whether every job is terminal. A cancelled job is
// terminal but counts toward neither.
func countRunJobs(jobs []*JobRecord) (completed, failedCount int, allTerminal bool) {
	allTerminal = true
	for _, j := range jobs {
		switch j.Status {
		case JobStatusCompleted:
			completed++
		case JobStatusFailed, JobStatusExpired, JobStatusNoResult:
			failedCount++
		case JobStatusCancelled:
		default:
			allTerminal = false
		}
	}
	return completed, failedCount, allTerminal
}

// finalRunStatus is the status of a run whose jobs are all terminal: failed when
// any job failed, cancelled when it has jobs and every one was cancelled,
// otherwise completed.
func finalRunStatus(completed, failedCount, jobCount int) RunStatus {
	switch {
	case failedCount > 0:
		return RunStatusFailed
	case completed == 0 && jobCount > 0:
		return RunStatusCancelled
	}
	return RunStatusCompleted
}

// ClaimActionDispatch is the compare-and-set that must succeed before a
// steward-action command is sent: it moves the job from pending to dispatched.
// It reports claimed == false when the job is no longer pending — already
// dispatched (status "dispatched": the action was sent, never send it twice) or
// closed by the expiry sweep or a cancel — and returns the job's current status.
func (m *Manager) ClaimActionDispatch(_ context.Context, runID, jobID string, at time.Time) (claimed bool, status string, err error) {
	changed, err := m.store.MarkJobDispatched(jobID, at)
	if err != nil {
		return false, "", fmt.Errorf("claim action dispatch: job %s: %w", jobID, err)
	}
	if changed {
		return true, string(JobStatusDispatched), nil
	}
	jobs, err := m.store.ListRunJobs(runID)
	if err != nil {
		return false, "", fmt.Errorf("claim action dispatch: list jobs for run %s: %w", runID, err)
	}
	for _, j := range jobs {
		if j.JobID == jobID {
			return false, string(j.Status), nil
		}
	}
	return false, "", fmt.Errorf("claim action dispatch: job %s: %w", jobID, ErrNotFound)
}

// RecordActionResult records a steward-action outcome: the result code is
// persisted on the job and the job moves to completed (ok) or failed (any other
// code). A code outside the known set is recorded as failed so a steward cannot
// write arbitrary text into the run record. The run advances as for scripts.
func (m *Manager) RecordActionResult(ctx context.Context, runID, jobID, executionID, resultCode string) error {
	code := NormalizeResultCode(resultCode)
	changed, err := m.store.UpdateJobResultCode(jobID, code)
	if err != nil {
		return fmt.Errorf("record action result: update job %s: %w", jobID, err)
	}
	if !changed {
		return m.alreadyTerminal(runID, jobID)
	}
	exitCode := 0
	if code != ResultCodeOK {
		exitCode = 1
	}
	return m.RecordJobResult(ctx, runID, jobID, executionID, code != ResultCodeOK, "", "", exitCode)
}

// RecordJobRefused ends a job the lockdown gate refused. The job records result
// code "refused" and the run advances as for a failed job; no steward ran
// anything. The code is assigned here only: NormalizeResultCode still maps a
// steward-reported "refused" to failed.
func (m *Manager) RecordJobRefused(ctx context.Context, runID, jobID, executionID string) error {
	return m.recordControllerFailure(ctx, runID, jobID, executionID, ResultCodeRefused, ResultCodeDetail(ResultCodeRefused))
}

// recordControllerFailure ends a job with a result code the controller assigns
// itself: the code first, then the job failed with exit code 1 and text as its
// stderr. A job that is already terminal is left as it is and reported with
// ErrJobAlreadyTerminal.
func (m *Manager) recordControllerFailure(ctx context.Context, runID, jobID, executionID, code, text string) error {
	changed, err := m.store.UpdateJobResultCode(jobID, code)
	if err != nil {
		return fmt.Errorf("record %s job: update job %s: %w", code, jobID, err)
	}
	if !changed {
		return m.alreadyTerminal(runID, jobID)
	}
	return m.RecordJobResult(ctx, runID, jobID, executionID, true, "", text, 1)
}

// markJobDeduplicated ends the pending job of a library script or inline command
// run whose execution the device's queue already held: result code
// "deduplicated" first (UpdateJobResultCode changes only a non-terminal job),
// then status cancelled. It does not advance the run; synthesisProgress.start
// does once every device is queued.
// The code is assigned here only: NormalizeResultCode maps a steward-reported
// "deduplicated" to failed.
func (m *Manager) markJobDeduplicated(jobID string) error {
	changed, err := m.store.UpdateJobResultCode(jobID, ResultCodeDeduplicated)
	if err != nil {
		return fmt.Errorf("record deduplicated job: update job %s: %w", jobID, err)
	}
	if !changed {
		return fmt.Errorf("record deduplicated job: job %s is not pending", jobID)
	}
	if err := m.store.UpdateJobStatus(jobID, JobStatusCancelled, ""); err != nil {
		return fmt.Errorf("record deduplicated job: cancel job %s: %w", jobID, err)
	}
	return nil
}

// RecordJobNotDelivered ends a job whose pinned library script the controller can
// never prepare for delivery, on the first attempt: nothing was sent and no
// script ran. The job records result code "not_delivered" and reason (a fixed
// text from script.PrepareFailure) as its stderr, and the run advances as for a
// failed job. The code is assigned here only: NormalizeResultCode maps a
// steward-reported "not_delivered" to failed. The retry of an idempotent run
// follows an attempt that ran and is not recorded here.
func (m *Manager) RecordJobNotDelivered(ctx context.Context, runID, jobID, executionID, reason string) error {
	return m.recordControllerFailure(ctx, runID, jobID, executionID, ResultCodeNotDelivered, reason)
}

// RecordJobUnsupported ends a job whose command type the target steward's
// connection does not handle. The job records result code "unsupported" with the
// controller-assigned detail text and the run advances as for a failed job; the
// command was never sent, so no steward ran or rejected anything. It is separate
// from RecordActionResult, whose "unsupported" is what a steward reported.
func (m *Manager) RecordJobUnsupported(ctx context.Context, runID, jobID, executionID string) error {
	return m.recordControllerFailure(ctx, runID, jobID, executionID, ResultCodeUnsupported, ResultCodeDetail(ResultCodeUnsupported))
}

// RecordJobLockedRunUnsupported ends a library script job whose target is locked
// down and runs a steward version that cannot run a library script while locked.
// The job records result code "locked_run_unsupported" with the
// controller-assigned detail text and the run advances as for a failed job; the
// command was never sent. The code is assigned here only: NormalizeResultCode
// maps a steward-reported "locked_run_unsupported" to failed.
func (m *Manager) RecordJobLockedRunUnsupported(ctx context.Context, runID, jobID, executionID string) error {
	return m.recordControllerFailure(ctx, runID, jobID, executionID, ResultCodeLockedRunUnsupported,
		ResultCodeDetail(ResultCodeLockedRunUnsupported))
}

// RecordJobRunUnsupported ends a person's run now of a library script whose target
// is not locked and runs a steward version that cannot verify the person's run
// signature. The job records result code "run_unsupported" with the
// controller-assigned detail text and the run advances as for a failed job; the
// command was never sent.
func (m *Manager) RecordJobRunUnsupported(ctx context.Context, runID, jobID, executionID string) error {
	return m.recordControllerFailure(ctx, runID, jobID, executionID, ResultCodeRunUnsupported,
		ResultCodeDetail(ResultCodeRunUnsupported))
}

// RecordJobLockedRunRefused ends a library script job the controller did not send
// to its locked target because the run cannot reach a locked steward: code is
// ResultCodeLockedRunUnsigned or ResultCodeLockedRunDNAParameter. The job records
// the code with the controller-assigned detail text and the run advances as for a
// failed job. Any other code is refused.
func (m *Manager) RecordJobLockedRunRefused(ctx context.Context, runID, jobID, executionID, code string) error {
	switch code {
	case ResultCodeLockedRunUnsigned, ResultCodeLockedRunDNAParameter:
	default:
		return fmt.Errorf("record locked run refusal: %q is not a locked run refusal code", code)
	}
	return m.recordControllerFailure(ctx, runID, jobID, executionID, code, ResultCodeDetail(code))
}

// RunSignatureExpiredDetail is the controller text of an "expired" library script
// job whose person's run signature expired before the run reached its steward,
// locked or not: nothing was sent and the person starts the run again.
const RunSignatureExpiredDetail = "the person's signature for this run expired before it reached the steward; start the run again"

// RecordJobRunSignatureExpired ends a library script job the controller did not
// send to its target, locked or not, because the person's signature over the run
// expired first. The job records ResultCodeExpired with RunSignatureExpiredDetail
// as its text, which JobResultDetail reads back, and the run advances as for a
// failed job. It is not a locked-steward refusal: the expiry decides it whatever
// the steward's state.
func (m *Manager) RecordJobRunSignatureExpired(ctx context.Context, runID, jobID, executionID string) error {
	return m.recordControllerFailure(ctx, runID, jobID, executionID, ResultCodeExpired, RunSignatureExpiredDetail)
}

// RecordJobRejected ends a job whose execute_script the steward refused on its
// receive path, so nothing ran. The job records result code "rejected", exit
// code 1 and RejectedDetail(reason) as its stderr, and the run advances as for a
// failed job. The code is assigned here only: NormalizeResultCode maps a
// steward-reported "rejected" to failed.
func (m *Manager) RecordJobRejected(ctx context.Context, runID, jobID, executionID, reason string) error {
	return m.recordControllerFailure(ctx, runID, jobID, executionID, ResultCodeRejected, RejectedDetail(reason))
}

// RejectedDetail is the controller text of a "rejected" job: "rejected by
// steward: <reason>". The reason comes from a steward that may be compromised,
// so only a code of the closed rejection set is named; anything else is named
// invalid_command.
func RejectedDetail(reason string) string {
	if !controlplaneTypes.IsRejectionReason(reason) {
		reason = controlplaneTypes.RejectionInvalidCommand
	}
	return rejectedDetailPrefix + ": " + reason
}

// storedJobDetails are, per result code, the texts the controller stores with a
// job that JobResultDetail returns as they are.
var storedJobDetails = map[string][]string{
	ResultCodeExpired:  {ScriptExpiredDetail, RunSignatureExpiredDetail},
	ResultCodeNoResult: {ScriptOutcomeLostDetail, ScriptStartInterruptedDetail},
}

// JobResultDetail is the operator-facing text for the outcome of job that the
// controller assigned itself. For a "rejected" job it names the steward's reason
// code, read back from the text RecordJobRejected stored, and only when that
// text names a code of the closed set; a job whose stored text is one of its
// code's storedJobDetails reads that text; every other code reads
// ResultCodeDetail.
func JobResultDetail(job *JobRecord) string {
	if job == nil {
		return ""
	}
	if slices.Contains(storedJobDetails[job.ResultCode], job.Stderr) {
		return job.Stderr
	}
	if job.ResultCode == ResultCodeRejected {
		reason, ok := strings.CutPrefix(job.Stderr, rejectedDetailPrefix+": ")
		if ok && controlplaneTypes.IsRejectionReason(reason) {
			return RejectedDetail(reason)
		}
	}
	return ResultCodeDetail(job.ResultCode)
}

// NormalizeResultCode maps a steward-reported result code to the recorded set.
// The codes a steward reports are kept; anything else (including empty) is failed.
func NormalizeResultCode(code string) string {
	return scriptmodule.NormalizeActionResultCode(code)
}

// ResultCodeDetail is the operator-facing text for a result code the controller
// itself assigns when no steward result arrives; empty for every other code.
// The "unsupported" text is shown for either source of that code: a steward that
// reports it does not handle the verb, and the controller assigns it when it
// refused to send an action to a steward that predates the command.
func ResultCodeDetail(code string) string {
	return resultCodeDetails[code]
}

// resultCodeDetails is the text ResultCodeDetail answers per controller-assigned code.
var resultCodeDetails = map[string]string{
	ResultCodeExpired:               "expired, not run",
	ResultCodeNoResult:              "sent, no result reported",
	ResultCodeRefused:               "refused: locked down",
	ResultCodeUnsupported:           "steward too old: it does not support this action",
	ResultCodeRejected:              rejectedDetailPrefix,
	ResultCodeLockedRunUnsupported:  "this steward's version cannot run a library script while it is locked down; update the steward",
	ResultCodeLockedRunUnsigned:     "a locked steward runs a library script only when the person who runs it signs that run",
	ResultCodeLockedRunDNAParameter: "a DNA-bound parameter cannot be signed for a locked steward",
	ResultCodeRunUnsupported:        "this steward's version cannot verify a person's run of a library script; update the steward",
	ResultCodeDeduplicated:          "not run: the same script run was already queued for this device",
}

// unfinishedPendingAge is how old a pending run is before FinishRuns takes it as
// left by a start that stopped midway: a start creates and queues its jobs while
// the run is pending, and ends the duplicates at once.
const unfinishedPendingAge = time.Hour

// FinishRuns recomputes every unfinished run that has no open job. A run whose start
// stopped before it created a job for every device ends failed. Ending a job and
// advancing its run are two writes, so a store failure or a controller stop between
// them leaves such a run, and no later job event would advance it.
// Every node may call it: the recompute gives the same result each time.
func (m *Manager) FinishRuns(ctx context.Context, now time.Time) error {
	runIDs, err := m.store.ListUnfinishedRuns(now.Add(-unfinishedPendingAge))
	if err != nil {
		return fmt.Errorf("finish runs: %w", err)
	}
	var errs []error
	for _, runID := range runIDs {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if err := m.recomputeRun(runID, true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ExpireActionJobs closes steward-action jobs that will never report. A job
// still pending past scriptmodule.StewardActionTTL ends "expired" ("expired, not
// run"); one dispatched but unreported past scriptmodule.StewardActionTimeout
// ends "no_result" ("sent, no result reported": the action may have run).
//
// Every node's dispatcher runs this sweep, so each transition is a
// compare-and-set in the store. Only the caller whose update changed the row
// tears down the queue entry, advances the run and returns the job — a node that
// loses the race does nothing and audits nothing. The jobs this call closed are
// returned (alongside any error for the ones it could not process) so the
// dispatcher can audit each exactly once.
func (m *Manager) ExpireActionJobs(ctx context.Context, now time.Time) ([]scriptmodule.ExpiredActionJob, error) {
	stale, err := m.store.ListStaleActionJobs(now.Add(-scriptmodule.StewardActionTTL), now.Add(-scriptmodule.StewardActionTimeout))
	if err != nil {
		return nil, fmt.Errorf("expire action jobs: list stale jobs: %w", err)
	}

	var (
		closed []scriptmodule.ExpiredActionJob
		errs   []error
	)
	for _, job := range stale {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		expired, jobErrs := m.expireActionJob(job, now)
		errs = append(errs, jobErrs...)
		if expired != nil {
			closed = append(closed, *expired)
		}
	}
	return closed, errors.Join(errs...)
}

// expireActionJob closes one stale steward-action job for ExpireActionJobs.
func (m *Manager) expireActionJob(job *JobRecord, now time.Time) (*scriptmodule.ExpiredActionJob, []error) {
	code := ResultCodeExpired
	if job.Status == JobStatusDispatched {
		code = ResultCodeNoResult
	}
	return m.closeExpiredJob(job, now, func() (string, error) {
		return m.expireFromStatus(job, code, now)
	})
}

// expireFromStatus is the compare-and-set that moves job from the status it was
// listed in to code. It returns code, or "" when the row did not change.
func (m *Manager) expireFromStatus(job *JobRecord, code string, now time.Time) (string, error) {
	changed, err := m.store.ExpireJobIfStatus(job.JobID, job.Status, code, "", now)
	if err != nil || !changed {
		return "", err
	}
	return code, nil
}

// closeExpiredJob closes job with cas, which returns the result code it applied
// or "" when it changed nothing. It returns the closed job's record, or nil when
// this caller did not change the row, and the errors met on the way. Only the
// caller that changed the row releases the execution and advances the run; when
// advancing it fails, FinishRuns does it later.
func (m *Manager) closeExpiredJob(job *JobRecord, now time.Time, cas func() (string, error)) (*scriptmodule.ExpiredActionJob, []error) {
	code, err := cas()
	if err != nil {
		return nil, []error{fmt.Errorf("expire job %s: %w", job.JobID, err)}
	}
	if code == "" {
		return nil, nil
	}

	var errs []error
	if err := m.releaseExpiredJob(job); err != nil {
		errs = append(errs, err)
	}
	if err := m.refreshRun(job.RunID); err != nil {
		errs = append(errs, err)
	}
	return m.expiredActionRecord(job, code, now), errs
}

// releaseExpiredJob tears down an expired job's execution: the entry must not be
// re-dispatched, its relay grant ends and the device slot is freed. It returns
// the grant-end error, if any.
func (m *Manager) releaseExpiredJob(job *JobRecord) error {
	if job.ExecutionID == "" {
		return nil
	}
	if m.executionQueue != nil {
		_ = m.executionQueue.CancelExecution(job.DeviceID, job.ExecutionID) //nolint:errcheck // entry may already be gone from the active queue
	}
	var grantErr error
	if err := m.store.EndGrant(job.DeviceID, job.ExecutionID); err != nil {
		grantErr = fmt.Errorf("expire job %s: end grant: %w", job.JobID, err)
	}
	if m.lockReleaser != nil {
		m.lockReleaser.ReleaseDeviceForCancelledExecution(job.DeviceID, job.ExecutionID)
	}
	return grantErr
}

// RecordJobRetry records executionID, the execution a retry of the job was
// queued under, on the pending job, so that the expiry sweep and a cancel follow
// the retry. A job that is no longer pending is left as it is, which is not an
// error.
func (m *Manager) RecordJobRetry(_ context.Context, runID, jobID, executionID string) error {
	if _, err := m.store.SetJobExecution(jobID, executionID); err != nil {
		return fmt.Errorf("record job retry: job %s of run %s: %w", jobID, runID, err)
	}
	return nil
}

// MarkScriptJobSent records that the command of a pending script job is
// being handed to its steward for the first time, at at. The job stays pending.
// stamped reports whether this call set the record; a job that already has one,
// or is no longer pending, is left as it is, which is not an error.
func (m *Manager) MarkScriptJobSent(_ context.Context, runID, jobID string, at time.Time) (bool, error) {
	stamped, err := m.store.StampJobSent(jobID, at)
	if err != nil {
		return false, fmt.Errorf("mark script job sent: job %s of run %s: %w", jobID, runID, err)
	}
	return stamped, nil
}

// ClearScriptJobSent removes the record MarkScriptJobSent set at at, for a
// command that never left the controller. A job that is no longer pending, or
// holds another time, is left as it is, which is not an error.
func (m *Manager) ClearScriptJobSent(_ context.Context, runID, jobID string, at time.Time) error {
	if _, err := m.store.ClearJobSent(jobID, at); err != nil {
		return fmt.Errorf("clear script job sent: job %s of run %s: %w", jobID, runID, err)
	}
	return nil
}

// RecordJobAPIAccess records on a pending job that commandID, the command about
// to be sent, leaves out the cfg API scope its script declares (Epic #6900). It
// returns an error, and the command must not be sent, unless the job exists,
// is pending and now records commandID.
func (m *Manager) RecordJobAPIAccess(_ context.Context, runID, jobID, commandID string) error {
	if commandID == "" {
		return fmt.Errorf("record job API access: job %s of run %s: no command ID", jobID, runID)
	}
	changed, err := m.store.RecordJobWithheldCommand(jobID, commandID)
	if err != nil {
		return fmt.Errorf("record job API access: job %s of run %s: %w", jobID, runID, err)
	}
	if !changed {
		return fmt.Errorf("record job API access: job %s of run %s is not pending", jobID, runID)
	}
	return nil
}

// RestoreJobAPIAccess undoes RecordJobAPIAccess for commandID, a command that
// was never sent, so that the record names the commands that may have reached
// the steward. A job whose latest withheld command is another one, or that is no
// longer pending, is left as it is, which is not an error.
func (m *Manager) RestoreJobAPIAccess(_ context.Context, runID, jobID, commandID string) error {
	if _, err := m.store.RestoreJobWithheldCommand(jobID, commandID); err != nil {
		return fmt.Errorf("restore job API access: job %s of run %s: %w", jobID, runID, err)
	}
	return nil
}

// SettleJobAPIAccess decides, before the device's result is recorded on the
// pending job, whether that result came from a command sent without the
// script's declared cfg API access: reportingCommandID is the command whose
// script reported it, empty when the steward reports the command did not run. A
// job that is no longer pending is left as it is, which is not an error.
func (m *Manager) SettleJobAPIAccess(_ context.Context, runID, jobID, reportingCommandID string) error {
	if _, err := m.store.SettleJobAPIAccess(jobID, reportingCommandID); err != nil {
		return fmt.Errorf("settle job API access: job %s of run %s: %w", jobID, runID, err)
	}
	return nil
}

// ExpireScriptJobs closes script jobs, inline command and library script, whose
// queue entry expired, so no result will come. A job stamped as sent ends
// "no_result" ("sent, no result reported"). One with no stamp ends "expired"
// with ScriptExpiredDetail: the controller has no record that it was sent, which
// does not prove it was not.
//
// It also closes a job whose queue entry ended in another way while the job's
// outcome was never recorded, for instance because the run store failed at that
// moment ("no_result" with ScriptOutcomeLostDetail). A job that already carries a
// result code ends with that code, however its entry ended (closeLostOutcome).
//
// Only a job whose own queue entry (same device and job id) has ended and carries
// script.MetaJobSendTracked is closed, and one that has no queue entry while its
// run is still pending: the start of that run stopped midway (closeInterruptedStart).
// Any other job stays as it is, also when its entry or its run cannot be read.
// Without an execution queue it does nothing.
//
// Like ExpireActionJobs it runs on every node, each transition is a
// compare-and-set, and only the jobs this call closed are returned.
func (m *Manager) ExpireScriptJobs(ctx context.Context, now time.Time) ([]scriptmodule.ExpiredActionJob, error) {
	if m.executionQueue == nil {
		return nil, nil
	}
	open, err := m.store.ListOpenScriptJobs(now.Add(-m.executionQueue.MaxAge()))
	if err != nil {
		return nil, fmt.Errorf("expire script jobs: list open jobs: %w", err)
	}

	var (
		closed []scriptmodule.ExpiredActionJob
		errs   []error
	)
	pass := m.endedEntries.begin()
	defer pass.finish()
	for _, job := range open {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		expired, jobErrs := m.expireScriptJob(job, now, pass)
		errs = append(errs, jobErrs...)
		if expired != nil {
			closed = append(closed, *expired)
		}
	}
	return closed, errors.Join(errs...)
}

// expireScriptJob closes one open script job for ExpireScriptJobs when its queue
// entry is a tracked one that ended, or when the start of its run stopped midway.
func (m *Manager) expireScriptJob(job *JobRecord, now time.Time, pass *endedPass) (*scriptmodule.ExpiredActionJob, []error) {
	entry, err := m.executionQueue.LookupEntry(job.ExecutionID)
	if errors.Is(err, scriptmodule.ErrQueueEntryNotFound) {
		return m.closeInterruptedStart(job, now)
	}
	if err != nil {
		return nil, []error{fmt.Errorf("expire script job %s: %w", job.JobID, err)}
	}
	if !endedTrackedEntryOf(entry, job) {
		return nil, nil
	}
	if entry.State != scriptmodule.QueueStateExpired || job.ResultCode != "" {
		return m.closeLostOutcome(job, now, pass)
	}
	expired, errs := m.closeExpiredJob(job, now, func() (string, error) {
		return m.expireTrackedJob(job, now)
	})
	if expired != nil && expired.ResultCode == ResultCodeExpired {
		expired.Detail = ScriptExpiredDetail
	}
	return expired, errs
}

// endedTrackedEntryOf reports whether entry is job's own queue entry, is a
// send-tracked one and has ended.
func endedTrackedEntryOf(entry *scriptmodule.QueueEntry, job *JobRecord) bool {
	jobID, _ := entry.Metadata["job_id"].(string)
	return entry.State.IsTerminal() &&
		scriptmodule.JobSendTracked(entry.Metadata) &&
		entry.DeviceID == job.DeviceID && jobID == job.JobID
}

// expireTrackedJob is the compare-and-set of expireScriptJob. A job listed
// without a send record ends "expired" only if it still has none when the row is
// written; one stamped since it was listed ends "no_result".
func (m *Manager) expireTrackedJob(job *JobRecord, now time.Time) (string, error) {
	if job.DispatchedAt == nil {
		changed, err := m.store.ExpireUnsentJob(job.JobID, ScriptExpiredDetail, now)
		if err != nil {
			return "", err
		}
		if changed {
			return ResultCodeExpired, nil
		}
	}
	return m.expireFromStatus(job, ResultCodeNoResult, now)
}

// expiredActionRecord builds the record of an expired job, filling the tenant,
// creator and, for an action job, the action from its run when the run reads.
func (m *Manager) expiredActionRecord(job *JobRecord, code string, now time.Time) *scriptmodule.ExpiredActionJob {
	expired := &scriptmodule.ExpiredActionJob{
		RunID: job.RunID, JobID: job.JobID, DeviceID: job.DeviceID, ExecutionID: job.ExecutionID,
		ResultCode: code, Detail: ResultCodeDetail(code), At: now,
	}
	if run, err := m.store.GetRun(job.RunID); err == nil {
		expired.TenantID = run.TenantID
		expired.CreatedBy = run.CreatedBy
		if len(run.ActionJSON) > 0 {
			_ = json.Unmarshal(run.ActionJSON, &expired.Action) //nolint:errcheck // a malformed action leaves the audit fields empty
		}
	}
	return expired
}

// CreateGrant creates a JIT relay grant. Called by the dispatcher at dispatch time.
func (m *Manager) CreateGrant(deviceID, tenantID, executionID string, scope []string, ttl time.Duration, origin business.RunOrigin) error {
	return m.store.CreateExecutionGrant(deviceID, tenantID, executionID, scope, ttl, origin)
}

// LookupGrant validates and returns the grant for (deviceID, executionID).
// Used by the relay handler to construct the scoped Principal.
func (m *Manager) LookupGrant(deviceID, executionID string) (*ExecutionGrant, error) {
	return m.store.LookupGrant(deviceID, executionID)
}

// EndGrant ends the grant of executionID held by deviceID for good. Called by
// the dispatcher when the run's use of it is over.
func (m *Manager) EndGrant(deviceID, executionID string) error {
	return m.store.EndGrant(deviceID, executionID)
}

// EndGrantAfterFailedSend ends the grant of executionID held by deviceID because
// the dispatcher could not send its command; the re-send may revive it.
func (m *Manager) EndGrantAfterFailedSend(deviceID, executionID string) error {
	return m.store.EndGrantAfterFailedSend(deviceID, executionID)
}

// StopConversion ends the background work of the store and waits for it: a running
// compaction of the database file holds up every other write to it. The store stays
// usable. It may be called more than once.
func (m *Manager) StopConversion() {
	if s, ok := m.store.(*sealedRunStore); ok {
		s.conversion.stop()
	}
}

// Close releases resources held by the Manager's store. If the store does not
// own a closable resource, Close is a no-op.
func (m *Manager) Close() error {
	if closer, ok := m.store.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}
