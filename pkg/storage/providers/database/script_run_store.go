// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database implements business.ScriptRunStore using PostgreSQL — the
// shared script run, job and execution-grant tables (Issue #4528).
package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "github.com/lib/pq" // PostgreSQL driver

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Compile-time assertion.
var (
	_ business.ScriptRunStore            = (*DatabaseScriptRunStore)(nil)
	_ business.ScriptRunTextUpgradeStore = (*DatabaseScriptRunStore)(nil)
)

// DatabaseScriptRunStore implements business.ScriptRunStore using PostgreSQL.
type DatabaseScriptRunStore struct {
	db *sql.DB
}

// NewDatabaseScriptRunStore creates the store on the shared connection pool db
// (owned by DatabaseProvider; ADR-031 Decision 6) and ensures its tables exist.
func NewDatabaseScriptRunStore(db *sql.DB, _ map[string]interface{}) (*DatabaseScriptRunStore, error) {
	if err := NewDatabaseSchemas().CreateScriptRunTables(context.Background(), db); err != nil {
		return nil, err
	}
	return &DatabaseScriptRunStore{db: db}, nil
}

// nullJSON stores an empty filter as SQL NULL rather than invalid JSONB.
func nullJSON(b []byte) interface{} {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

const scriptRunColumns = `run_id, tenant_id, created_by, created_at, status, filter_json,
	script_ref, inline_content, shell, job_count, completed_jobs, failed_jobs, kind, action_json,
	script_version, script_hash, script_version_requested, workflow_execution_id, workflow_name, signature_kind`

const scriptRunJobColumns = `job_id, run_id, device_id, execution_id, status,
	created_at, completed_at, output, stderr, exit_code, result_code, dispatched_at,
	script_version, script_hash, api_access_withheld`

// runKindOrScript normalises the empty kind to the script default.
func runKindOrScript(kind string) string {
	if kind == "" {
		return business.ScriptRunKindScript
	}
	return kind
}

// CreateRun implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) CreateRun(ctx context.Context, r *business.ScriptRun) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO cfgms_script_runs (`+scriptRunColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
		r.RunID, r.TenantID, r.CreatedBy, r.CreatedAt.UTC(), r.Status, nullJSON(r.FilterJSON),
		r.ScriptRef, r.InlineContent, r.Shell, r.JobCount, r.CompletedJobs, r.FailedJobs,
		runKindOrScript(r.Kind), nullJSON(r.ActionJSON),
		r.ScriptVersion, r.ScriptHash, r.ScriptVersionRequested, r.WorkflowExecutionID, r.WorkflowName,
		r.SignatureKind)
	if err != nil {
		return fmt.Errorf("database: create script run: %w", err)
	}
	return nil
}

// CreateJob implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) CreateJob(ctx context.Context, j *business.ScriptRunJob) error {
	var completedAt interface{}
	if j.CompletedAt != nil {
		completedAt = j.CompletedAt.UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cfgms_script_run_jobs
		(job_id, run_id, device_id, execution_id, status, created_at, completed_at, output, stderr, exit_code,
		 result_code, dispatched_at, script_version, script_hash, api_access_withheld)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		j.JobID, j.RunID, j.DeviceID, j.ExecutionID, j.Status, j.CreatedAt.UTC(), completedAt,
		j.Output, j.Stderr, j.ExitCode, j.ResultCode, nullTime(j.DispatchedAt),
		j.ScriptVersion, j.ScriptHash, j.APIAccessWithheld)
	if err != nil {
		return fmt.Errorf("database: create script run job: %w", err)
	}
	return nil
}

func scanScriptRun(row rowScanner) (*business.ScriptRun, error) {
	r := &business.ScriptRun{}
	var filter, action sql.NullString
	if err := row.Scan(&r.RunID, &r.TenantID, &r.CreatedBy, &r.CreatedAt, &r.Status, &filter,
		&r.ScriptRef, &r.InlineContent, &r.Shell, &r.JobCount, &r.CompletedJobs, &r.FailedJobs,
		&r.Kind, &action, &r.ScriptVersion, &r.ScriptHash, &r.ScriptVersionRequested,
		&r.WorkflowExecutionID, &r.WorkflowName, &r.SignatureKind); err != nil {
		return nil, err
	}
	if filter.Valid {
		r.FilterJSON = []byte(filter.String)
	}
	if action.Valid {
		r.ActionJSON = []byte(action.String)
	}
	return r, nil
}

// GetRun implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) GetRun(ctx context.Context, runID string) (*business.ScriptRun, error) {
	r, err := scanScriptRun(s.db.QueryRowContext(ctx,
		`SELECT `+scriptRunColumns+` FROM cfgms_script_runs WHERE run_id = $1`, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, business.ErrScriptRunNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("database: get script run: %w", err)
	}
	return r, nil
}

// ListRuns implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) ListRuns(ctx context.Context, tenantID string, limit, offset int) ([]*business.ScriptRun, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if tenantID != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+scriptRunColumns+` FROM cfgms_script_runs
			WHERE tenant_id = $1 ORDER BY created_at DESC, run_id DESC LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+scriptRunColumns+` FROM cfgms_script_runs
			ORDER BY created_at DESC, run_id DESC LIMIT $1 OFFSET $2`, limit, offset)
	}
	if err != nil {
		return nil, fmt.Errorf("database: list script runs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var runs []*business.ScriptRun
	for rows.Next() {
		r, err := scanScriptRun(rows)
		if err != nil {
			return nil, fmt.Errorf("database: scan script run: %w", err)
		}
		runs = append(runs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: list script runs: %w", err)
	}
	return runs, nil
}

func scanScriptRunJob(row rowScanner) (*business.ScriptRunJob, error) {
	j := &business.ScriptRunJob{}
	var completedAt, dispatchedAt sql.NullTime
	if err := row.Scan(&j.JobID, &j.RunID, &j.DeviceID, &j.ExecutionID, &j.Status,
		&j.CreatedAt, &completedAt, &j.Output, &j.Stderr, &j.ExitCode, &j.ResultCode, &dispatchedAt,
		&j.ScriptVersion, &j.ScriptHash, &j.APIAccessWithheld); err != nil {
		return nil, err
	}
	if completedAt.Valid {
		t := completedAt.Time
		j.CompletedAt = &t
	}
	if dispatchedAt.Valid {
		t := dispatchedAt.Time
		j.DispatchedAt = &t
	}
	return j, nil
}

func collectScriptRunJobs(rows *sql.Rows) ([]*business.ScriptRunJob, error) {
	var jobs []*business.ScriptRunJob
	for rows.Next() {
		j, err := scanScriptRunJob(rows)
		if err != nil {
			return nil, fmt.Errorf("database: scan script run job: %w", err)
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: list script run jobs: %w", err)
	}
	return jobs, nil
}

// ListRunJobs implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) ListRunJobs(ctx context.Context, runID string) ([]*business.ScriptRunJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+scriptRunJobColumns+`
		FROM cfgms_script_run_jobs WHERE run_id = $1 ORDER BY created_at ASC`, runID)
	if err != nil {
		return nil, fmt.Errorf("database: list script run jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return collectScriptRunJobs(rows)
}

// jobColumnsQualified is scriptRunJobColumns prefixed for the jobs/runs join.
const jobColumnsQualified = `j.job_id, j.run_id, j.device_id, j.execution_id, j.status,
	j.created_at, j.completed_at, j.output, j.stderr, j.exit_code, j.result_code, j.dispatched_at,
	j.script_version, j.script_hash, j.api_access_withheld`

func nullTime(t *time.Time) interface{} {
	if t == nil {
		return nil
	}
	return t.UTC()
}

// UpdateJobStatus implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) UpdateJobStatus(ctx context.Context, jobID, status, executionID string, completedAt *time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs
		SET status = $1,
		    execution_id = CASE WHEN $2::text <> '' THEN $2::text ELSE execution_id END,
		    completed_at = COALESCE($3::timestamptz, completed_at)
		WHERE job_id = $4 AND status NOT IN `+terminalJobStatusesSQL, status, executionID, nullTime(completedAt), jobID)
	if err != nil {
		return fmt.Errorf("database: update script run job status: %w", err)
	}
	return nil
}

// terminalJobStatusesSQL lists the job statuses run.JobStatus.IsTerminal
// reports as terminal; a result write never changes a job in one of them.
const terminalJobStatusesSQL = `('completed', 'failed', 'cancelled', 'expired', 'no_result')`

// UpdateJobResult implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) UpdateJobResult(ctx context.Context, jobID, status, executionID, output, stderr string, exitCode int, completedAt *time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs
		SET status = $1,
		    execution_id = CASE WHEN $2::text <> '' THEN $2::text ELSE execution_id END,
		    completed_at = COALESCE($3::timestamptz, completed_at),
		    output = $4, stderr = $5, exit_code = $6
		WHERE job_id = $7 AND status NOT IN `+terminalJobStatusesSQL, status, executionID, nullTime(completedAt), output, stderr, exitCode, jobID)
	if err != nil {
		return false, fmt.Errorf("database: update script run job result: %w", err)
	}
	return rowsChanged(res)
}

// UpdateJobResultCode implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) UpdateJobResultCode(ctx context.Context, jobID, code string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs SET result_code = $1
		WHERE job_id = $2 AND status NOT IN `+terminalJobStatusesSQL, code, jobID)
	if err != nil {
		return false, fmt.Errorf("database: update script run job result code: %w", err)
	}
	return rowsChanged(res)
}

// MarkJobDispatched implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) MarkJobDispatched(ctx context.Context, jobID string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs SET status = 'dispatched', dispatched_at = $1
		WHERE job_id = $2 AND status = 'pending'`, at.UTC(), jobID)
	if err != nil {
		return false, fmt.Errorf("database: mark script run job dispatched: %w", err)
	}
	return rowsChanged(res)
}

// ListStaleActionJobs implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) ListStaleActionJobs(ctx context.Context, pendingBefore, dispatchedBefore time.Time) ([]*business.ScriptRunJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jobColumnsQualified+`
		FROM cfgms_script_run_jobs j JOIN cfgms_script_runs r ON r.run_id = j.run_id
		WHERE r.kind = $1 AND j.completed_at IS NULL AND j.result_code = ''
		  AND ((j.status = 'pending' AND j.created_at < $2)
		    OR (j.status = 'dispatched' AND j.dispatched_at < $3))
		ORDER BY j.created_at ASC`,
		business.ScriptRunKindStewardAction, pendingBefore.UTC(), dispatchedBefore.UTC())
	if err != nil {
		return nil, fmt.Errorf("database: list stale action jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return collectScriptRunJobs(rows)
}

// StampJobSent implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) StampJobSent(ctx context.Context, jobID string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs SET dispatched_at = $1
		WHERE job_id = $2 AND status = 'pending' AND dispatched_at IS NULL`, at.UTC(), jobID)
	if err != nil {
		return false, fmt.Errorf("database: stamp script run job sent: %w", err)
	}
	return rowsChanged(res)
}

// ClearJobSent implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) ClearJobSent(ctx context.Context, jobID string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs SET dispatched_at = NULL
		WHERE job_id = $1 AND status = 'pending' AND dispatched_at = $2`, jobID, at.UTC())
	if err != nil {
		return false, fmt.Errorf("database: clear script run job sent: %w", err)
	}
	return rowsChanged(res)
}

// RecordJobWithheldCommand implements business.ScriptRunStore. Every SET
// expression reads the row as it was before the update, so the replaced command
// becomes the previous one.
func (s *DatabaseScriptRunStore) RecordJobWithheldCommand(ctx context.Context, jobID, commandID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs
		SET api_access_prev_command = api_access_command, api_access_command = $1
		WHERE job_id = $2 AND status = 'pending' AND api_access_command <> $1`, commandID, jobID)
	if err != nil {
		return false, fmt.Errorf("database: record script run job withheld command: %w", err)
	}
	return rowsChanged(res)
}

// RestoreJobWithheldCommand implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) RestoreJobWithheldCommand(ctx context.Context, jobID, commandID string) (bool, error) {
	if commandID == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs
		SET api_access_command = api_access_prev_command, api_access_prev_command = ''
		WHERE job_id = $1 AND status = 'pending' AND api_access_command = $2`, jobID, commandID)
	if err != nil {
		return false, fmt.Errorf("database: restore script run job withheld command: %w", err)
	}
	return rowsChanged(res)
}

// SettleJobAPIAccess implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) SettleJobAPIAccess(ctx context.Context, jobID, reportingCommandID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs
		SET api_access_withheld = ($1::text <> '' AND (api_access_command = $1::text OR api_access_prev_command = $1::text))
		WHERE job_id = $2 AND status = 'pending'`, reportingCommandID, jobID)
	if err != nil {
		return false, fmt.Errorf("database: settle script run job API access: %w", err)
	}
	return rowsChanged(res)
}

// ExpireUnsentJob implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) ExpireUnsentJob(ctx context.Context, jobID, detail string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs
		SET status = 'expired', result_code = 'expired', completed_at = $1, stderr = $2
		WHERE job_id = $3 AND status = 'pending' AND dispatched_at IS NULL`, at.UTC(), detail, jobID)
	if err != nil {
		return false, fmt.Errorf("database: expire unsent script run job: %w", err)
	}
	return rowsChanged(res)
}

// SetJobExecution implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) SetJobExecution(ctx context.Context, jobID, executionID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs SET execution_id = $1
		WHERE job_id = $2 AND status = 'pending'`, executionID, jobID)
	if err != nil {
		return false, fmt.Errorf("database: set script run job execution: %w", err)
	}
	return rowsChanged(res)
}

// ListOpenScriptJobs implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) ListOpenScriptJobs(ctx context.Context, createdBefore time.Time) ([]*business.ScriptRunJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jobColumnsQualified+`
		FROM cfgms_script_run_jobs j JOIN cfgms_script_runs r ON r.run_id = j.run_id
		WHERE r.kind IN ('', $1) AND j.status = 'pending' AND j.completed_at IS NULL
		  AND j.execution_id <> '' AND j.created_at < $2
		ORDER BY j.created_at ASC`,
		business.ScriptRunKindScript, createdBefore.UTC())
	if err != nil {
		return nil, fmt.Errorf("database: list open script jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return collectScriptRunJobs(rows)
}

// ExpireJobIfStatus implements business.ScriptRunStore. The single conditional
// UPDATE is atomic: of several concurrent callers exactly one matches the
// status predicate and reports changed.
func (s *DatabaseScriptRunStore) ExpireJobIfStatus(ctx context.Context, jobID, fromStatus, resultCode, detail string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_run_jobs
		SET status = $1, result_code = $1, completed_at = $2,
		    stderr = CASE WHEN $5::text <> '' THEN $5::text ELSE stderr END
		WHERE job_id = $3 AND status = $4`, resultCode, at.UTC(), jobID, fromStatus, detail)
	if err != nil {
		return false, fmt.Errorf("database: expire script run job: %w", err)
	}
	return rowsChanged(res)
}

func rowsChanged(res sql.Result) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("database: rows affected: %w", err)
	}
	return n > 0, nil
}

// ListUnfinishedRuns implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) ListUnfinishedRuns(ctx context.Context, pendingBefore time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.run_id FROM cfgms_script_runs r
		WHERE ((r.status = 'pending' AND r.created_at < $1)
		    OR (r.status = 'running' AND EXISTS (SELECT 1 FROM cfgms_script_run_jobs j WHERE j.run_id = r.run_id)))
		  AND NOT EXISTS (SELECT 1 FROM cfgms_script_run_jobs j
			WHERE j.run_id = r.run_id AND j.status NOT IN `+terminalJobStatusesSQL+`)
		ORDER BY r.created_at ASC`, pendingBefore.UTC())
	if err != nil {
		return nil, fmt.Errorf("database: list unfinished script runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var runIDs []string
	for rows.Next() {
		var runID string
		if err := rows.Scan(&runID); err != nil {
			return nil, fmt.Errorf("database: scan unfinished script run: %w", err)
		}
		runIDs = append(runIDs, runID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: list unfinished script runs: %w", err)
	}
	return runIDs, nil
}

// UpdateRunStatus implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) UpdateRunStatus(ctx context.Context, runID, status string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_runs SET status = $1 WHERE run_id = $2`, status, runID); err != nil {
		return fmt.Errorf("database: update script run status: %w", err)
	}
	return nil
}

// FinishRun implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) FinishRun(ctx context.Context, runID, status string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_runs SET status = $1
		WHERE run_id = $2 AND status NOT IN ('completed', 'failed', 'cancelled')`, status, runID); err != nil {
		return fmt.Errorf("database: finish script run: %w", err)
	}
	return nil
}

// UpdateRunCounts implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) UpdateRunCounts(ctx context.Context, runID string, completedJobs, failedJobs int) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_runs SET completed_jobs = $1, failed_jobs = $2 WHERE run_id = $3`,
		completedJobs, failedJobs, runID); err != nil {
		return fmt.Errorf("database: update script run counts: %w", err)
	}
	return nil
}

// grantEndSendFailed is the end_reason of a grant ended because its command was
// not sent; it is the only end CreateExecutionGrant revives.
const grantEndSendFailed = "send_failed"

// grantEndFinal is the end_reason EndGrant writes. Any end_reason other than
// grantEndSendFailed is final.
const grantEndFinal = "ended"

// CreateExecutionGrant implements business.ScriptRunStore. An existing grant for
// the execution id is left untouched unless it belongs to the same device and
// was ended by EndGrantAfterFailedSend; that one is revived by a compare-and-set
// on the failed-send mark, so a concurrent EndGrant keeps it ended.
func (s *DatabaseScriptRunStore) CreateExecutionGrant(ctx context.Context, g *business.ExecutionGrant) error {
	inserted, err := s.insertExecutionGrant(ctx, g)
	if err != nil || inserted {
		return err
	}
	return s.reviveExecutionGrant(ctx, g)
}

// insertExecutionGrant inserts g unless a grant for its execution id exists,
// and reports whether it inserted the row.
func (s *DatabaseScriptRunStore) insertExecutionGrant(ctx context.Context, g *business.ExecutionGrant) (bool, error) {
	scope, err := json.Marshal(g.Scope)
	if err != nil {
		return false, fmt.Errorf("database: marshal grant scope: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO cfgms_execution_grants
		(execution_id, device_id, tenant_id, scope_json, created_at, expires_at, consumed, origin)
		VALUES ($1, $2, $3, $4, $5, $6, false, $7)
		ON CONFLICT (execution_id) DO NOTHING`,
		g.ExecutionID, g.DeviceID, g.TenantID, string(scope), g.CreatedAt.UTC(), g.ExpiresAt.UTC(),
		business.EncodeRunOrigin(g.Origin))
	if err != nil {
		return false, fmt.Errorf("database: create execution grant: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("database: create execution grant: %w", err)
	}
	return n == 1, nil
}

// reviveExecutionGrant revives the existing grant of g's execution id when it
// belongs to g's device and was ended by EndGrantAfterFailedSend, with g's scope
// and tenant (decided again at the re-send's dispatch), and narrows a live one of
// g's device (narrowLiveGrant); any other existing grant is left untouched.
func (s *DatabaseScriptRunStore) reviveExecutionGrant(ctx context.Context, g *business.ExecutionGrant) error {
	var firstCreated time.Time
	var consumed bool
	var endReason, heldJSON string
	err := s.db.QueryRowContext(ctx, `SELECT created_at, consumed, end_reason, scope_json FROM cfgms_execution_grants
		WHERE execution_id = $1 AND device_id = $2`, g.ExecutionID, g.DeviceID).Scan(&firstCreated, &consumed, &endReason, &heldJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // another device's grant: never moved
	}
	if err != nil {
		return fmt.Errorf("database: create execution grant: read existing: %w", err)
	}
	if !consumed {
		return s.narrowLiveGrant(ctx, g, heldJSON)
	}
	if endReason != grantEndSendFailed {
		return nil
	}
	scope, err := json.Marshal(g.Scope)
	if err != nil {
		return fmt.Errorf("database: marshal grant scope: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_grants SET consumed = false, end_reason = '', expires_at = $1,
		scope_json = $2, tenant_id = $3
		WHERE execution_id = $4 AND device_id = $5 AND consumed AND end_reason = $6`,
		revivedGrantExpiry(g, firstCreated), string(scope), g.TenantID, g.ExecutionID, g.DeviceID, grantEndSendFailed); err != nil {
		return fmt.Errorf("database: revive execution grant: %w", err)
	}
	return nil
}

// narrowLiveGrant narrows the scope of g's live grant, dispatched again, to the
// entries g's scope also holds (business.NarrowGrantScope); it never widens it. It
// is a compare-and-set on the live mark and the scope read, so a concurrent end or
// narrowing is never overwritten.
func (s *DatabaseScriptRunStore) narrowLiveGrant(ctx context.Context, g *business.ExecutionGrant, heldJSON string) error {
	var held []string
	if err := json.Unmarshal([]byte(heldJSON), &held); err != nil {
		return fmt.Errorf("database: unmarshal grant scope: %w", err)
	}
	narrowed := business.NarrowGrantScope(held, g.Scope)
	if len(narrowed) == len(held) {
		return nil
	}
	scope, err := json.Marshal(narrowed)
	if err != nil {
		return fmt.Errorf("database: marshal grant scope: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_grants SET scope_json = $1
		WHERE execution_id = $2 AND device_id = $3 AND NOT consumed AND scope_json = $4`,
		string(scope), g.ExecutionID, g.DeviceID, heldJSON); err != nil {
		return fmt.Errorf("database: narrow execution grant: %w", err)
	}
	return nil
}

// revivedGrantExpiry is the expiry of a revived grant: g's expiry, capped at the
// grant's maximum lifetime counted from when it was first created.
func revivedGrantExpiry(g *business.ExecutionGrant, firstCreated time.Time) time.Time {
	maxLifetime := g.MaxLifetime
	if maxLifetime <= 0 {
		maxLifetime = g.ExpiresAt.Sub(g.CreatedAt)
	}
	expires := g.ExpiresAt.UTC()
	if limit := firstCreated.Add(maxLifetime).UTC(); expires.After(limit) {
		expires = limit
	}
	return expires
}

// LookupGrant implements business.ScriptRunStore.
func (s *DatabaseScriptRunStore) LookupGrant(ctx context.Context, deviceID, executionID string) (*business.ExecutionGrant, error) {
	g := &business.ExecutionGrant{}
	var scope, origin string
	err := s.db.QueryRowContext(ctx, `SELECT device_id, tenant_id, execution_id, scope_json,
		created_at, expires_at, consumed, origin FROM cfgms_execution_grants
		WHERE execution_id = $1 AND device_id = $2`, executionID, deviceID).
		Scan(&g.DeviceID, &g.TenantID, &g.ExecutionID, &scope, &g.CreatedAt, &g.ExpiresAt, &g.Consumed, &origin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, business.ErrExecutionGrantNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("database: lookup execution grant: %w", err)
	}
	if g.Consumed {
		return nil, business.ErrExecutionGrantConsumed
	}
	if time.Now().After(g.ExpiresAt) {
		return nil, business.ErrExecutionGrantNotFound
	}
	if err := json.Unmarshal([]byte(scope), &g.Scope); err != nil {
		return nil, fmt.Errorf("database: unmarshal grant scope: %w", err)
	}
	g.Origin = business.DecodeRunOrigin(origin)
	return g, nil
}

// EndGrant implements business.ScriptRunStore. It overrides a failed-send end,
// so the grant is never revived.
func (s *DatabaseScriptRunStore) EndGrant(ctx context.Context, deviceID, executionID string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_grants SET consumed = true, end_reason = $1
		WHERE execution_id = $2 AND device_id = $3`, grantEndFinal, executionID, deviceID); err != nil {
		return fmt.Errorf("database: end execution grant: %w", err)
	}
	return nil
}

// EndGrantAfterFailedSend implements business.ScriptRunStore. Only a valid grant
// is marked; an ended one keeps its end.
func (s *DatabaseScriptRunStore) EndGrantAfterFailedSend(ctx context.Context, deviceID, executionID string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_grants SET consumed = true, end_reason = $1
		WHERE execution_id = $2 AND device_id = $3 AND NOT consumed`, grantEndSendFailed, executionID, deviceID); err != nil {
		return fmt.Errorf("database: end execution grant after failed send: %w", err)
	}
	return nil
}

// SealedTextAllowed implements business.ScriptRunTextUpgradeStore.
func (s *DatabaseScriptRunStore) SealedTextAllowed(ctx context.Context) (bool, error) {
	return sealedFormatsAllowed(ctx, s.db, sealedReaderVersion)
}

// AllowSealedText implements business.ScriptRunTextUpgradeStore.
func (s *DatabaseScriptRunStore) AllowSealedText(ctx context.Context) (bool, error) {
	return allowSealedFormats(ctx, s.db, sealedReaderVersion)
}

// ListUnsealedText implements business.ScriptRunTextUpgradeStore.
func (s *DatabaseScriptRunStore) ListUnsealedText(ctx context.Context, afterRunID string, limit int) ([]business.ScriptRunText, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT run_id, tenant_id, inline_content FROM cfgms_script_runs
		WHERE run_id > $1 AND inline_content <> '' AND NOT starts_with(inline_content, $3)
		ORDER BY run_id LIMIT $2`, afterRunID, limit, business.SealedScriptRunTextPrefix)
	if err != nil {
		return nil, fmt.Errorf("database: list command texts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var texts []business.ScriptRunText
	for rows.Next() {
		var t business.ScriptRunText
		if err := rows.Scan(&t.RunID, &t.TenantID, &t.Text); err != nil {
			return nil, fmt.Errorf("database: scan command text: %w", err)
		}
		texts = append(texts, t)
	}
	return texts, rows.Err()
}

// ReplaceText implements business.ScriptRunTextUpgradeStore.
func (s *DatabaseScriptRunStore) ReplaceText(ctx context.Context, runID, old, sealed string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_script_runs SET inline_content = $3
		WHERE run_id = $1 AND inline_content = $2`, runID, old, sealed); err != nil {
		return fmt.Errorf("database: replace command text: %w", err)
	}
	return nil
}
