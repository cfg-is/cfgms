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
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// SQLiteBatchJobStore is the SQLite-backed implementation of business.BatchJobStore.
// Call Initialize before any other method — it creates tables idempotently.
type SQLiteBatchJobStore struct {
	db *sql.DB
}

// NewBatchJobStoreSQLFromDSN opens a SQLite database at dsn and returns a
// SQLiteBatchJobStore backed by it. The caller must call Initialize before any
// other method, and Close when done to release the underlying connection.
func NewBatchJobStoreSQLFromDSN(dsn string) (*SQLiteBatchJobStore, error) {
	if err := sqlitefile.Prepare(dsn); err != nil {
		return nil, fmt.Errorf("batch job store: open sqlite %s: %w", dsn, err)
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("batch job store: open sqlite %s: %w", dsn, err)
	}
	// An in-memory database (tests only) lives in one connection; see pinToOneConnection.
	if isMemoryDSN(dsn) {
		pinToOneConnection(db)
	}
	// busy_timeout prevents SQLITE_BUSY errors when the main connection is writing.
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("batch job store: set busy_timeout: %w", err)
	}
	return &SQLiteBatchJobStore{db: db}, nil
}

// Initialize creates the batch_jobs and batch_steps tables if they do not already exist.
// Safe to call multiple times (idempotent).
func (s *SQLiteBatchJobStore) Initialize(_ context.Context) error {
	const createJobs = `
CREATE TABLE IF NOT EXISTS batch_jobs (
    id              TEXT NOT NULL PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    selector        TEXT NOT NULL,
    config_json     TEXT NOT NULL,
    targets_json    TEXT NOT NULL DEFAULT '[]',
    status          TEXT NOT NULL,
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
	return nil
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

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("batch job store create: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	const q = `
INSERT INTO batch_jobs
    (id, tenant_id, selector, config_json, targets_json, status, created_at, updated_at, initiated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = tx.Exec(q,
		job.ID, job.TenantID, job.Selector,
		string(configJSON), string(targetsJSON),
		string(job.Status),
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

// UpdateBatchJobStatus sets the top-level status and updated_at for the job.
func (s *SQLiteBatchJobStore) UpdateBatchJobStatus(_ context.Context, id string, status business.BatchJobStatus) error {
	const q = `UPDATE batch_jobs SET status = ?, updated_at = ? WHERE id = ?`
	res, err := s.db.Exec(q, string(status), time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("batch job store update status: %w", err)
	}
	return requireOneRow(res, "update status", id)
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

	if _, err := tx.Exec(
		`DELETE FROM batch_steps WHERE job_id = ? AND step_index = ?`,
		jobID, step.Index,
	); err != nil {
		return fmt.Errorf("batch job store update step: delete old: %w", err)
	}
	if err := insertStep(tx, jobID, step); err != nil {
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
       created_at, updated_at, initiated_by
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
       created_at, updated_at, initiated_by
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
       created_at, updated_at, initiated_by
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
		initiatedBy sql.NullString
		createdAt   time.Time
		updatedAt   time.Time
	)
	job := &business.BatchJob{}
	err := s.Scan(
		&job.ID, &job.TenantID, &job.Selector,
		&configJSON, &targetsJSON,
		(*string)(&job.Status),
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
