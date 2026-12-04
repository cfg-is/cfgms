// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// SQLiteBatchJobStore is the SQLite-backed implementation of business.BatchJobStore.
// Call Initialize before any other method — it creates tables idempotently.
type SQLiteBatchJobStore struct {
	db *sql.DB
}

// NewBatchJobStoreSQLFromDSN opens a SQLite database at dsn and returns a
// SQLiteBatchJobStore backed by it. It opens through openDB, so every pooled
// connection gets the DSN pragmas (lock wait and foreign keys, and WAL for a
// file) and an in-memory DSN is pinned to one connection. On an in-memory DSN
// the pool has one connection, so no method may run a statement while it holds
// open rows (see pinToOneConnection). The caller must call Initialize before any
// other method, and Close when done to release the underlying connection.
func NewBatchJobStoreSQLFromDSN(dsn string) (*SQLiteBatchJobStore, error) {
	db, err := openDB(dsn)
	if err != nil {
		return nil, fmt.Errorf("batch job store: open sqlite %s: %w", dsn, err)
	}
	return &SQLiteBatchJobStore{db: db}, nil
}

// Initialize creates the batch_jobs and batch_steps tables if they do not already
// exist and adds the pause_reason and control_actions_json columns to a batch_jobs
// table the previous release created without them. Safe to call multiple times.
func (s *SQLiteBatchJobStore) Initialize(ctx context.Context) error {
	const createJobs = `
CREATE TABLE IF NOT EXISTS batch_jobs (
    id              TEXT NOT NULL PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    selector        TEXT NOT NULL,
    config_json     TEXT NOT NULL,
    targets_json    TEXT NOT NULL DEFAULT '[]',
    status          TEXT NOT NULL,
    pause_reason    TEXT NOT NULL DEFAULT '',
    control_actions_json TEXT NOT NULL DEFAULT '[]',
    created_at      DATETIME NOT NULL,
    updated_at      DATETIME NOT NULL,
    initiated_by    TEXT
);`

	const createSteps = `
CREATE TABLE IF NOT EXISTS batch_steps (
    job_id           TEXT NOT NULL,
    step_index       INTEGER NOT NULL,
    status           TEXT NOT NULL,
    steward_ids_json TEXT NOT NULL DEFAULT '[]',
    started_at       DATETIME,
    completed_at     DATETIME,
    failed_ids_json  TEXT NOT NULL DEFAULT '[]',
    rollback_job_id  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (job_id, step_index)
);`

	const createStepsIndex = `
CREATE INDEX IF NOT EXISTS idx_batch_steps_job_id ON batch_steps(job_id);`

	for _, stmt := range []string{createJobs, createSteps, createStepsIndex} {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("batch job store init: %w", err)
		}
	}
	return addMissingColumns(ctx, s.db, "batch_jobs", []columnDDL{
		{"pause_reason", `ALTER TABLE batch_jobs ADD COLUMN pause_reason TEXT NOT NULL DEFAULT ''`},
		{"control_actions_json", `ALTER TABLE batch_jobs ADD COLUMN control_actions_json TEXT NOT NULL DEFAULT '[]'`},
	})
}

// CreateBatchJob inserts a new batch job. Returns an error if the ID already exists.
func (s *SQLiteBatchJobStore) CreateBatchJob(_ context.Context, job *business.BatchJob) error {
	if job == nil {
		return errors.New("batch job store create: batch job cannot be nil")
	}
	configJSON, err := json.Marshal(job.Config)
	if err != nil {
		return fmt.Errorf("batch job store create: marshal config: %w", err)
	}
	targetsJSON, err := json.Marshal(job.Targets)
	if err != nil {
		return fmt.Errorf("batch job store create: marshal targets: %w", err)
	}
	actionsJSON, err := encodeControlActions(job.ControlActions)
	if err != nil {
		return fmt.Errorf("batch job store create: marshal control actions: %w", err)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("batch job store create: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	const q = `
INSERT INTO batch_jobs
    (id, tenant_id, selector, config_json, targets_json, status, pause_reason, control_actions_json,
     created_at, updated_at, initiated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = tx.Exec(q,
		job.ID, job.TenantID, job.Selector,
		string(configJSON), string(targetsJSON),
		string(job.Status), string(job.PauseReason), actionsJSON,
		job.CreatedAt.UTC(), job.UpdatedAt.UTC(),
		nullableStr(job.InitiatedBy),
	)
	if err != nil {
		return fmt.Errorf("batch job store create: insert job: %w", err)
	}

	for _, step := range job.Steps {
		if err := insertStep(tx, job.ID, step); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("batch job store create: commit: %w", err)
	}
	return nil
}

// encodeControlActions returns actions as a JSON array; nil is stored as [].
func encodeControlActions(actions []business.BatchJobControlAction) (string, error) {
	if actions == nil {
		actions = []business.BatchJobControlAction{}
	}
	b, err := json.Marshal(actions)
	return string(b), err
}

// TransitionBatchJobStatus applies t in one UPDATE guarded by the stored status,
// so concurrent transitions of one job cannot both succeed. A zero-row result
// is told apart by a follow-up existence read.
func (s *SQLiteBatchJobStore) TransitionBatchJobStatus(ctx context.Context, id string, t business.BatchJobTransition) error {
	if err := t.Validate(); err != nil {
		return err
	}
	q := `UPDATE batch_jobs SET status = ?, pause_reason = ?, updated_at = ? WHERE id = ? AND status = ? AND pause_reason = ?`
	args := []any{string(t.To), string(t.PauseReason), time.Now().UTC(), id, string(t.From), string(t.FromPauseReason)}
	if t.Action != nil {
		actionJSON, err := json.Marshal(t.Action)
		if err != nil {
			return fmt.Errorf("batch job store transition: marshal control action: %w", err)
		}
		q = `UPDATE batch_jobs SET status = ?, pause_reason = ?, updated_at = ?,
    control_actions_json = json_insert(control_actions_json, '$[#]', json(?))
WHERE id = ? AND status = ? AND pause_reason = ?`
		args = []any{string(t.To), string(t.PauseReason), time.Now().UTC(), string(actionJSON), id, string(t.From), string(t.FromPauseReason)}
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("batch job store transition: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("batch job store transition %q: rows affected: %w", id, err)
	}
	if n > 0 {
		return nil
	}
	return s.missingOrConflict(ctx, s.db, id)
}

// rowQuerier is the QueryRowContext of sql.DB and sql.Tx.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// missingOrConflict explains a guarded write that changed no row: the job does
// not exist, or its state was not the expected one. q is the transaction the
// write ran in, if any; on an in-memory database it is the only connection.
func (s *SQLiteBatchJobStore) missingOrConflict(ctx context.Context, q rowQuerier, id string) error {
	var exists int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM batch_jobs WHERE id = ?`, id).Scan(&exists); err != nil {
		return fmt.Errorf("batch job store: check job: %w", err)
	}
	if exists == 0 {
		return business.ErrBatchJobNotFound
	}
	return business.ErrBatchJobStatusConflict
}

// StartBatchStep stores step as a started wave in one transaction whose first
// statement is the guarded write, so it takes the write lock before it reads
// anything and serialises with TransitionBatchJobStatus on the same job.
func (s *SQLiteBatchJobStore) StartBatchStep(ctx context.Context, jobID string, step business.BatchStep, controlActions int) error {
	if step.Status != business.BatchStepStatusRunning {
		return fmt.Errorf("%w: a started step must be running", business.ErrInvalidBatchJobTransition)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("batch job store start step: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE batch_jobs SET updated_at = ?
WHERE id = ? AND status = 'running' AND json_array_length(control_actions_json) = ?`,
		time.Now().UTC(), jobID, controlActions)
	if err != nil {
		return fmt.Errorf("batch job store start step: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("batch job store start step %q: rows affected: %w", jobID, err)
	}
	if n == 0 {
		return s.missingOrConflict(ctx, tx, jobID)
	}
	if err := replaceStep(tx, jobID, step); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("batch job store start step: commit: %w", err)
	}
	return nil
}

// UpdateBatchTargets replaces the resolved target steward IDs for the job.
func (s *SQLiteBatchJobStore) UpdateBatchTargets(_ context.Context, id string, targets []string) error {
	if targets == nil {
		targets = []string{}
	}
	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		return fmt.Errorf("batch job store update targets: marshal: %w", err)
	}
	const q = `UPDATE batch_jobs SET targets_json = ?, updated_at = ? WHERE id = ?`
	res, err := s.db.Exec(q, string(targetsJSON), time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("batch job store update targets: %w", err)
	}
	return requireOneRow(res, "update targets", id)
}

// UpdateBatchStep upserts a step within the batch job identified by jobID.
func (s *SQLiteBatchJobStore) UpdateBatchStep(_ context.Context, jobID string, step business.BatchStep) error {
	var exists int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM batch_jobs WHERE id = ?`, jobID,
	).Scan(&exists); err != nil {
		return fmt.Errorf("batch job store update step: check job: %w", err)
	}
	if exists == 0 {
		return business.ErrBatchJobNotFound
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("batch job store update step: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := replaceStep(tx, jobID, step); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE batch_jobs SET updated_at = ? WHERE id = ?`,
		time.Now().UTC(), jobID,
	); err != nil {
		return fmt.Errorf("batch job store update step: update job timestamp: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("batch job store update step: commit: %w", err)
	}
	return nil
}

// GetBatchJob retrieves the batch job with the given id, including all its steps.
func (s *SQLiteBatchJobStore) GetBatchJob(_ context.Context, id string) (*business.BatchJob, error) {
	const q = `
SELECT id, tenant_id, selector, config_json, targets_json, status,
       pause_reason, control_actions_json, created_at, updated_at, initiated_by
FROM batch_jobs WHERE id = ?`

	row := s.db.QueryRow(q, id)
	job, err := scanJob(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, business.ErrBatchJobNotFound
		}
		return nil, fmt.Errorf("batch job store get: %w", err)
	}

	steps, err := s.loadSteps(id)
	if err != nil {
		return nil, err
	}
	job.Steps = steps
	return job, nil
}

// ListBatchJobsByTenant returns all batch jobs belonging to tenantID including steps.
func (s *SQLiteBatchJobStore) ListBatchJobsByTenant(_ context.Context, tenantID string) ([]*business.BatchJob, error) {
	const q = `
SELECT id, tenant_id, selector, config_json, targets_json, status,
       pause_reason, control_actions_json, created_at, updated_at, initiated_by
FROM batch_jobs WHERE tenant_id = ?
ORDER BY created_at ASC`

	rows, err := s.db.Query(q, tenantID)
	if err != nil {
		return nil, fmt.Errorf("batch job store list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return s.scanJobRows(rows)
}

// ListBatchJobs returns batch jobs ordered by created_at DESC, id DESC with
// pagination; the id tie-break makes the order total so offset paging is stable.
// When tenantID is non-empty only jobs belonging to that tenant are returned.
// An empty tenantID returns all jobs across tenants (global-scope admin callers).
// A limit <= 0 means no limit and a negative offset is treated as 0, as in the
// memory and PostgreSQL stores.
func (s *SQLiteBatchJobStore) ListBatchJobs(_ context.Context, tenantID string, limit, offset int) ([]*business.BatchJob, error) {
	limit, offset = batchJobPageBounds(limit, offset)
	const selectCols = `
SELECT id, tenant_id, selector, config_json, targets_json, status,
       pause_reason, control_actions_json, created_at, updated_at, initiated_by
FROM batch_jobs`

	var (
		rows *sql.Rows
		err  error
	)
	if tenantID != "" {
		rows, err = s.db.Query(selectCols+`
WHERE tenant_id = ?
ORDER BY created_at DESC, id DESC
LIMIT ? OFFSET ?`, tenantID, limit, offset)
	} else {
		rows, err = s.db.Query(selectCols+`
ORDER BY created_at DESC, id DESC
LIMIT ? OFFSET ?`, limit, offset)
	}
	if err != nil {
		return nil, fmt.Errorf("batch job store list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return s.scanJobRows(rows)
}

// batchJobPageBounds maps ListBatchJobs' limit and offset onto SQLite's LIMIT
// and OFFSET: limit <= 0 becomes -1 (no limit) and a negative offset becomes 0.
func batchJobPageBounds(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = -1
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// scanJobRows reads every job row produced by a batch_jobs SELECT, then loads
// each job's steps. No rows yields an empty, non-nil slice.
//
// rows is read to the end and closed before the first step query: open rows hold
// a pooled connection, and the pool of an in-memory database has only one
// (pinToOneConnection), so a step query under open rows would never return.
func (s *SQLiteBatchJobStore) scanJobRows(rows *sql.Rows) ([]*business.BatchJob, error) {
	jobs := []*business.BatchJob{}
	for rows.Next() {
		job, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("batch job store list scan: %w", err)
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("batch job store list rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("batch job store list close rows: %w", err)
	}
	for _, job := range jobs {
		steps, err := s.loadSteps(job.ID)
		if err != nil {
			return nil, err
		}
		job.Steps = steps
	}
	return jobs, nil
}

// HealthCheck verifies the store is reachable.
func (s *SQLiteBatchJobStore) HealthCheck(_ context.Context) error {
	if err := s.db.Ping(); err != nil {
		return fmt.Errorf("batch job store health check: %w", err)
	}
	return nil
}

// Close releases the underlying database connection.
func (s *SQLiteBatchJobStore) Close() error {
	return s.db.Close()
}

var _ business.BatchJobStore = (*SQLiteBatchJobStore)(nil)

// --- helpers ---

// scanner is the common interface for sql.Row and sql.Rows.
type scanner interface {
	Scan(dest ...any) error
}

func scanJob(s scanner) (*business.BatchJob, error) {
	var (
		configJSON  string
		targetsJSON string
		actionsJSON string
		initiatedBy sql.NullString
		createdAt   time.Time
		updatedAt   time.Time
	)
	job := &business.BatchJob{}
	err := s.Scan(
		&job.ID, &job.TenantID, &job.Selector,
		&configJSON, &targetsJSON,
		(*string)(&job.Status),
		(*string)(&job.PauseReason), &actionsJSON,
		&createdAt, &updatedAt,
		&initiatedBy,
	)
	if err != nil {
		return nil, err
	}
	job.CreatedAt = createdAt.UTC()
	job.UpdatedAt = updatedAt.UTC()
	job.InitiatedBy = initiatedBy.String

	if err := json.Unmarshal([]byte(configJSON), &job.Config); err != nil {
		return nil, fmt.Errorf("scan job: unmarshal config: %w", err)
	}
	if targetsJSON != "" {
		if err := json.Unmarshal([]byte(targetsJSON), &job.Targets); err != nil {
			return nil, fmt.Errorf("scan job: unmarshal targets: %w", err)
		}
	}
	if job.Targets == nil {
		job.Targets = []string{}
	}
	job.ControlActions = []business.BatchJobControlAction{}
	if actionsJSON != "" {
		if err := json.Unmarshal([]byte(actionsJSON), &job.ControlActions); err != nil {
			return nil, fmt.Errorf("scan job: unmarshal control actions: %w", err)
		}
	}
	return job, nil
}

func (s *SQLiteBatchJobStore) loadSteps(jobID string) ([]business.BatchStep, error) {
	const q = `
SELECT step_index, status, steward_ids_json, started_at, completed_at, failed_ids_json, rollback_job_id
FROM batch_steps WHERE job_id = ?
ORDER BY step_index ASC`

	rows, err := s.db.Query(q, jobID)
	if err != nil {
		return nil, fmt.Errorf("batch job store load steps: %w", err)
	}
	defer func() { _ = rows.Close() }()

	// A job without steps yields an empty, non-nil slice so the job serialises
	// Steps as [] rather than null.
	steps := []business.BatchStep{}
	for rows.Next() {
		step, err := scanStep(rows)
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("batch job store steps rows: %w", err)
	}
	return steps, nil
}

// scanStep reads one batch_steps row produced by loadSteps' query.
func scanStep(rows *sql.Rows) (business.BatchStep, error) {
	var (
		stewardIDsJSON string
		failedIDsJSON  string
		rollbackJobID  string
		startedAt      sql.NullTime
		completedAt    sql.NullTime
	)
	step := business.BatchStep{}
	if err := rows.Scan(
		&step.Index,
		(*string)(&step.Status),
		&stewardIDsJSON,
		&startedAt, &completedAt,
		&failedIDsJSON, &rollbackJobID,
	); err != nil {
		return business.BatchStep{}, fmt.Errorf("batch job store scan step: %w", err)
	}
	ids, err := decodeIDList(stewardIDsJSON)
	if err != nil {
		return business.BatchStep{}, fmt.Errorf("batch job store scan step steward_ids: %w", err)
	}
	step.StewardIDs = ids
	if ids, err = decodeIDList(failedIDsJSON); err != nil {
		return business.BatchStep{}, fmt.Errorf("batch job store scan step failed_ids: %w", err)
	}
	step.FailedIDs = ids
	step.RollbackJobID = rollbackJobID
	step.StartedAt = utcTimePtr(startedAt)
	step.CompletedAt = utcTimePtr(completedAt)
	return step, nil
}

// decodeIDList decodes a JSON string array column. An empty column or a JSON
// null yields an empty, non-nil slice.
func decodeIDList(raw string) ([]string, error) {
	var ids []string
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &ids); err != nil {
			return nil, err
		}
	}
	if ids == nil {
		ids = []string{}
	}
	return ids, nil
}

// utcTimePtr converts a nullable timestamp column to a UTC *time.Time (nil when NULL).
func utcTimePtr(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time.UTC()
	return &t
}

// txer is the common interface for sql.DB and sql.Tx for Exec.
type txer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// replaceStep deletes the step with step.Index of the job and inserts step.
func replaceStep(tx txer, jobID string, step business.BatchStep) error {
	if _, err := tx.Exec(
		`DELETE FROM batch_steps WHERE job_id = ? AND step_index = ?`,
		jobID, step.Index,
	); err != nil {
		return fmt.Errorf("batch job store update step: delete old: %w", err)
	}
	return insertStep(tx, jobID, step)
}

func insertStep(tx txer, jobID string, step business.BatchStep) error {
	stewardIDs := step.StewardIDs
	if stewardIDs == nil {
		stewardIDs = []string{}
	}
	failedIDs := step.FailedIDs
	if failedIDs == nil {
		failedIDs = []string{}
	}
	stewardIDsJSON, err := json.Marshal(stewardIDs)
	if err != nil {
		return fmt.Errorf("batch job store insert step: marshal steward_ids: %w", err)
	}
	failedIDsJSON, err := json.Marshal(failedIDs)
	if err != nil {
		return fmt.Errorf("batch job store insert step: marshal failed_ids: %w", err)
	}

	var startedAt, completedAt interface{}
	if step.StartedAt != nil {
		startedAt = step.StartedAt.UTC()
	}
	if step.CompletedAt != nil {
		completedAt = step.CompletedAt.UTC()
	}

	const q = `
INSERT INTO batch_steps
    (job_id, step_index, status, steward_ids_json, started_at, completed_at, failed_ids_json, rollback_job_id)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = tx.Exec(q,
		jobID, step.Index, string(step.Status),
		string(stewardIDsJSON),
		startedAt, completedAt,
		string(failedIDsJSON),
		step.RollbackJobID,
	)
	if err != nil {
		return fmt.Errorf("batch job store insert step: %w", err)
	}
	return nil
}

func requireOneRow(res sql.Result, op, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("batch job store %s %q: rows affected: %w", op, id, err)
	}
	if n == 0 {
		return business.ErrBatchJobNotFound
	}
	return nil
}
