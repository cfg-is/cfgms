// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database implements business.BatchJobStore using PostgreSQL — the
// durable fleet rolling-batch jobs shared by every controller node (Epic #6568).
package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Compile-time assertion.
var _ business.BatchJobStore = (*DatabaseBatchJobStore)(nil)

// batchJobSchemaLockID is the advisory lock ID unique to the batch job schema;
// it serialises concurrent node startups creating the tables and their policies.
const batchJobSchemaLockID = 71934867

// DatabaseBatchJobStore implements business.BatchJobStore using PostgreSQL with
// row-level tenant isolation on both the job and the step table. Writes run in a
// transaction that sets app.current_tenant to the job's tenant; reads run
// without a tenant context, which the read policy permits (the HTTP handlers
// enforce tenant access on the returned jobs).
type DatabaseBatchJobStore struct {
	db *sql.DB
}

// NewDatabaseBatchJobStore creates the store on the shared connection pool db
// (owned by DatabaseProvider; ADR-031 Decision 6) and ensures its tables exist.
func NewDatabaseBatchJobStore(db *sql.DB, _ map[string]interface{}) (*DatabaseBatchJobStore, error) {
	if err := createSchemaUnderAdvisoryLock(context.Background(), db, batchJobSchemaLockID, "batch job",
		NewDatabaseSchemas().CreateBatchJobTables); err != nil {
		return nil, err
	}
	return &DatabaseBatchJobStore{db: db}, nil
}

const batchJobColumns = `id, tenant_id, selector, config, targets, status, pause_reason, control_actions, created_at, updated_at, initiated_by`

// batchStepColumns is qualified with the alias s of cfgms_batch_job_steps in the
// step read (attachSteps).
const batchStepColumns = `s.job_id, s.step_index, s.status, s.steward_ids, s.started_at, s.completed_at,
	s.failed_ids, s.rollback_job_id`

// insertBatchStepSQL inserts one step row; a second row with the same
// (job_id, step_index) is a primary-key violation.
const insertBatchStepSQL = `
	INSERT INTO cfgms_batch_job_steps (job_id, tenant_id, step_index, status, steward_ids,
		started_at, completed_at, failed_ids, rollback_job_id)
	VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8::jsonb, $9)`

// upsertBatchStepSQL inserts a step row or replaces the step with the same
// (job_id, step_index). The tenant of an existing row is never changed.
const upsertBatchStepSQL = insertBatchStepSQL + `
	ON CONFLICT (job_id, step_index) DO UPDATE SET
		status = EXCLUDED.status,
		steward_ids = EXCLUDED.steward_ids,
		started_at = EXCLUDED.started_at,
		completed_at = EXCLUDED.completed_at,
		failed_ids = EXCLUDED.failed_ids,
		rollback_job_id = EXCLUDED.rollback_job_id`

// CreateBatchJob implements business.BatchJobStore. The job row and every step
// row are written in one transaction, so a refused create leaves nothing behind;
// steps that repeat an index are refused.
func (s *DatabaseBatchJobStore) CreateBatchJob(ctx context.Context, job *business.BatchJob) error {
	if job == nil {
		return errors.New("database: batch job cannot be nil")
	}
	config, err := json.Marshal(job.Config)
	if err != nil {
		return fmt.Errorf("database: failed to encode batch job config: %w", err)
	}
	targets, err := encodeIDList(job.Targets)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin create batch job tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setTenantLocal(ctx, tx, job.TenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}
	if err := insertBatchJobRow(ctx, tx, job, string(config), targets); err != nil {
		return err
	}
	for _, step := range job.Steps {
		if err := writeBatchStep(ctx, tx, insertBatchStepSQL, job.ID, job.TenantID, step); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: failed to commit batch job %s: %w", job.ID, err)
	}
	return nil
}

// insertBatchJobRow inserts the job row; a duplicate ID is reported without the
// driver's text.
func insertBatchJobRow(ctx context.Context, tx *sql.Tx, job *business.BatchJob, config, targets string) error {
	actions := job.ControlActions
	if actions == nil {
		actions = []business.BatchJobControlAction{}
	}
	encodedActions, err := json.Marshal(actions)
	if err != nil {
		return fmt.Errorf("database: failed to encode batch job control actions: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO cfgms_batch_jobs (`+batchJobColumns+`)
		VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6, $7, $8::jsonb, $9, $10, $11)`,
		job.ID, job.TenantID, job.Selector, config, targets, string(job.Status),
		string(job.PauseReason), string(encodedActions), job.CreatedAt.UTC(), job.UpdatedAt.UTC(), job.InitiatedBy,
	)
	var pqErr *pq.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &pqErr) && pqErr.Code == pgUniqueViolation:
		return fmt.Errorf("database: batch job %s already exists", job.ID)
	default:
		return fmt.Errorf("database: failed to insert batch job %s: %w", job.ID, err)
	}
}

// TransitionBatchJobStatus implements business.BatchJobStore: one UPDATE guarded
// by the stored status and pause reason. Row-level locking makes a concurrent transition of the
// same job re-check the status after the first commits, so only one applies.
func (s *DatabaseBatchJobStore) TransitionBatchJobStatus(ctx context.Context, id string, t business.BatchJobTransition) error {
	if err := t.Validate(); err != nil {
		return err
	}
	actions := []business.BatchJobControlAction{}
	if t.Action != nil {
		actions = append(actions, *t.Action)
	}
	encoded, err := json.Marshal(actions)
	if err != nil {
		return fmt.Errorf("database: failed to encode batch job control action: %w", err)
	}
	return s.inJobTenantTx(ctx, id, func(tx *sql.Tx, _ string) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE cfgms_batch_jobs
			SET status = $2, pause_reason = $3, control_actions = control_actions || $4::jsonb, updated_at = $5
			WHERE id = $1 AND status = $6 AND pause_reason = $7`,
			id, string(t.To), string(t.PauseReason), string(encoded), time.Now().UTC(), string(t.From), string(t.FromPauseReason))
		if err != nil {
			return fmt.Errorf("database: failed to transition batch job %s: %w", id, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("database: failed to transition batch job %s: %w", id, err)
		}
		if n == 0 {
			return business.ErrBatchJobStatusConflict
		}
		return nil
	})
}

// StartBatchStep implements business.BatchJobStore: a guarded UPDATE of the job
// row, whose row lock serialises it with TransitionBatchJobStatus, then the step
// upsert, in one transaction.
func (s *DatabaseBatchJobStore) StartBatchStep(ctx context.Context, jobID string, step business.BatchStep, controlActions int) error {
	if step.Status != business.BatchStepStatusRunning {
		return fmt.Errorf("%w: a started step must be running", business.ErrInvalidBatchJobTransition)
	}
	return s.inJobTenantTx(ctx, jobID, func(tx *sql.Tx, tenantID string) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE cfgms_batch_jobs SET updated_at = $2
			WHERE id = $1 AND status = 'running' AND jsonb_array_length(control_actions) = $3`,
			jobID, time.Now().UTC(), controlActions)
		if err != nil {
			return fmt.Errorf("database: failed to start step of batch job %s: %w", jobID, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("database: failed to start step of batch job %s: %w", jobID, err)
		}
		if n == 0 {
			return business.ErrBatchJobStatusConflict
		}
		return writeBatchStep(ctx, tx, upsertBatchStepSQL, jobID, tenantID, step)
	})
}

// UpdateBatchTargets implements business.BatchJobStore. Nil targets are stored
// as an empty list.
func (s *DatabaseBatchJobStore) UpdateBatchTargets(ctx context.Context, id string, targets []string) error {
	encoded, err := encodeIDList(targets)
	if err != nil {
		return err
	}
	return s.inJobTenantTx(ctx, id, func(tx *sql.Tx, _ string) error {
		return updateBatchJobRow(ctx, tx, id,
			`UPDATE cfgms_batch_jobs SET targets = $2::jsonb, updated_at = $3 WHERE id = $1`,
			id, encoded, time.Now().UTC())
	})
}

// UpdateBatchStep implements business.BatchJobStore: the step with the same
// index is replaced, otherwise the step is added, and the job's updated_at is
// touched in the same transaction.
func (s *DatabaseBatchJobStore) UpdateBatchStep(ctx context.Context, jobID string, step business.BatchStep) error {
	return s.inJobTenantTx(ctx, jobID, func(tx *sql.Tx, tenantID string) error {
		if err := writeBatchStep(ctx, tx, upsertBatchStepSQL, jobID, tenantID, step); err != nil {
			return err
		}
		return updateBatchJobRow(ctx, tx, jobID,
			`UPDATE cfgms_batch_jobs SET updated_at = $2 WHERE id = $1`,
			jobID, time.Now().UTC())
	})
}

// GetBatchJob implements business.BatchJobStore. It reads by ID alone, so any
// controller node returns a job written by any other.
func (s *DatabaseBatchJobStore) GetBatchJob(ctx context.Context, id string) (*business.BatchJob, error) {
	job, err := scanBatchJob(s.db.QueryRowContext(ctx,
		`SELECT `+batchJobColumns+` FROM cfgms_batch_jobs WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, business.ErrBatchJobNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("database: failed to get batch job %s: %w", id, err)
	}
	if err := s.attachSteps(ctx, []*business.BatchJob{job}); err != nil {
		return nil, err
	}
	return job, nil
}

// ListBatchJobsByTenant implements business.BatchJobStore, oldest first.
func (s *DatabaseBatchJobStore) ListBatchJobsByTenant(ctx context.Context, tenantID string) ([]*business.BatchJob, error) {
	return s.queryBatchJobs(ctx,
		`SELECT `+batchJobColumns+` FROM cfgms_batch_jobs WHERE tenant_id = $1 ORDER BY created_at ASC, id ASC`,
		tenantID)
}

// ListBatchJobs implements business.BatchJobStore, newest first. An empty
// tenantID lists every tenant's jobs; limit <= 0 means no limit and a negative
// offset is treated as 0.
func (s *DatabaseBatchJobStore) ListBatchJobs(ctx context.Context, tenantID string, limit, offset int) ([]*business.BatchJob, error) {
	if offset < 0 {
		offset = 0
	}
	var lim interface{} // NULL: LIMIT NULL is no limit
	if limit > 0 {
		lim = limit
	}
	const page = ` ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2`
	if tenantID == "" {
		return s.queryBatchJobs(ctx, `SELECT `+batchJobColumns+` FROM cfgms_batch_jobs`+page, lim, offset)
	}
	return s.queryBatchJobs(ctx,
		`SELECT `+batchJobColumns+` FROM cfgms_batch_jobs WHERE tenant_id = $3`+page, lim, offset, tenantID)
}

// HealthCheck implements business.BatchJobStore.
func (s *DatabaseBatchJobStore) HealthCheck(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// Initialize implements business.BatchJobStore. The schema is created by
// NewDatabaseBatchJobStore, so there is nothing left to prepare.
func (s *DatabaseBatchJobStore) Initialize(_ context.Context) error { return nil }

// Close is a no-op: the connection pool is owned and closed by DatabaseProvider
// (ADR-031 Decision 6).
func (s *DatabaseBatchJobStore) Close() error { return nil }

// inJobTenantTx reads the tenant of job id, then runs fn in a transaction with
// app.current_tenant set to it and commits. The row-level write policies need
// the tenant, and the update methods receive only the job ID; the tenant read
// runs without a tenant context, which the read policy permits. A job that
// does not exist is business.ErrBatchJobNotFound.
func (s *DatabaseBatchJobStore) inJobTenantTx(ctx context.Context, id string, fn func(tx *sql.Tx, tenantID string) error) error {
	var tenantID string
	err := s.db.QueryRowContext(ctx, `SELECT tenant_id FROM cfgms_batch_jobs WHERE id = $1`, id).Scan(&tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return business.ErrBatchJobNotFound
	}
	if err != nil {
		return fmt.Errorf("database: failed to fetch batch job tenant: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin batch job update tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}
	if err := fn(tx, tenantID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: failed to commit batch job %s update: %w", id, err)
	}
	return nil
}

// updateBatchJobRow runs an UPDATE of one cfgms_batch_jobs row; no row affected
// (the job was deleted after its tenant was read) is ErrBatchJobNotFound.
func updateBatchJobRow(ctx context.Context, tx *sql.Tx, id, query string, args ...interface{}) error {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("database: failed to update batch job %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("database: failed to update batch job %s: %w", id, err)
	}
	if n == 0 {
		return business.ErrBatchJobNotFound
	}
	return nil
}

// writeBatchStep runs query (insertBatchStepSQL or upsertBatchStepSQL) for one
// step row of job jobID with the job's tenant.
func writeBatchStep(ctx context.Context, tx *sql.Tx, query, jobID, tenantID string, step business.BatchStep) error {
	stewardIDs, err := encodeIDList(step.StewardIDs)
	if err != nil {
		return err
	}
	failedIDs, err := encodeIDList(step.FailedIDs)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, query,
		jobID, tenantID, step.Index, string(step.Status), stewardIDs,
		utcTimePtr(step.StartedAt), utcTimePtr(step.CompletedAt), failedIDs, step.RollbackJobID,
	); err != nil {
		return fmt.Errorf("database: failed to write step %d of batch job %s: %w", step.Index, jobID, err)
	}
	return nil
}

// queryBatchJobs runs a job list query, then attaches every listed job's steps
// with one further query. No rows is an empty slice, not an error.
func (s *DatabaseBatchJobStore) queryBatchJobs(ctx context.Context, query string, args ...interface{}) ([]*business.BatchJob, error) {
	jobs, err := s.scanBatchJobs(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	if err := s.attachSteps(ctx, jobs); err != nil {
		return nil, err
	}
	return jobs, nil
}

// scanBatchJobs runs a job list query and returns its rows without steps.
func (s *DatabaseBatchJobStore) scanBatchJobs(ctx context.Context, query string, args ...interface{}) ([]*business.BatchJob, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("database: failed to list batch jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	jobs := []*business.BatchJob{}
	for rows.Next() {
		job, err := scanBatchJob(rows)
		if err != nil {
			return nil, fmt.Errorf("database: failed to scan batch job: %w", err)
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: failed to list batch jobs: %w", err)
	}
	return jobs, nil
}

// attachSteps loads the steps of every job in jobs with a single query and
// sets each job's Steps, ordered by index; a job without steps gets an empty,
// non-nil slice.
func (s *DatabaseBatchJobStore) attachSteps(ctx context.Context, jobs []*business.BatchJob) error {
	if len(jobs) == 0 {
		return nil
	}
	byID := make(map[string]*business.BatchJob, len(jobs))
	ids := make([]string, 0, len(jobs))
	for _, job := range jobs {
		job.Steps = []business.BatchStep{}
		byID[job.ID] = job
		ids = append(ids, job.ID)
	}
	// The join attaches a step only when it carries its job's tenant, so a step
	// row naming another tenant's job is never returned with that job.
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+batchStepColumns+`
		FROM cfgms_batch_job_steps s
		JOIN cfgms_batch_jobs j ON j.id = s.job_id AND j.tenant_id = s.tenant_id
		WHERE s.job_id = ANY($1)
		ORDER BY s.job_id, s.step_index`,
		pq.Array(ids))
	if err != nil {
		return fmt.Errorf("database: failed to load batch job steps: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		jobID, step, err := scanBatchStep(rows)
		if err != nil {
			return fmt.Errorf("database: failed to scan batch job step: %w", err)
		}
		if job, ok := byID[jobID]; ok {
			job.Steps = append(job.Steps, step)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("database: failed to load batch job steps: %w", err)
	}
	return nil
}

func scanBatchJob(row rowScanner) (*business.BatchJob, error) {
	job := &business.BatchJob{}
	var config, targets, actions []byte
	var status, pauseReason string
	if err := row.Scan(&job.ID, &job.TenantID, &job.Selector, &config, &targets, &status,
		&pauseReason, &actions, &job.CreatedAt, &job.UpdatedAt, &job.InitiatedBy); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(config, &job.Config); err != nil {
		return nil, fmt.Errorf("decode config of batch job %s: %w", job.ID, err)
	}
	ids, err := decodeIDList(targets)
	if err != nil {
		return nil, fmt.Errorf("decode targets of batch job %s: %w", job.ID, err)
	}
	job.Targets = ids
	job.Status = business.BatchJobStatus(status)
	job.PauseReason = business.BatchJobPauseReason(pauseReason)
	job.ControlActions = []business.BatchJobControlAction{}
	if err := json.Unmarshal(actions, &job.ControlActions); err != nil {
		return nil, fmt.Errorf("decode control actions of batch job %s: %w", job.ID, err)
	}
	job.CreatedAt = job.CreatedAt.UTC()
	job.UpdatedAt = job.UpdatedAt.UTC()
	return job, nil
}

func scanBatchStep(row rowScanner) (string, business.BatchStep, error) {
	var jobID, status string
	var stewardIDs, failedIDs []byte
	var started, completed sql.NullTime
	step := business.BatchStep{}
	if err := row.Scan(&jobID, &step.Index, &status, &stewardIDs, &started, &completed,
		&failedIDs, &step.RollbackJobID); err != nil {
		return "", step, err
	}
	step.Status = business.BatchStepStatus(status)
	var err error
	if step.StewardIDs, err = decodeIDList(stewardIDs); err != nil {
		return "", step, fmt.Errorf("decode steward IDs of batch job %s step %d: %w", jobID, step.Index, err)
	}
	if step.FailedIDs, err = decodeIDList(failedIDs); err != nil {
		return "", step, fmt.Errorf("decode failed IDs of batch job %s step %d: %w", jobID, step.Index, err)
	}
	step.StartedAt = nullTimeUTC(started)
	step.CompletedAt = nullTimeUTC(completed)
	return jobID, step, nil
}

// encodeIDList returns ids as a JSON array; nil is stored as [].
func encodeIDList(ids []string) (string, error) {
	if ids == nil {
		ids = []string{}
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return "", fmt.Errorf("database: failed to encode ID list: %w", err)
	}
	return string(b), nil
}

// decodeIDList parses a JSON array of IDs; the result is never nil.
func decodeIDList(raw []byte) ([]string, error) {
	ids := []string{}
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []string{}
	}
	return ids, nil
}

// utcTimePtr returns t in UTC, or nil for a nil t (stored as NULL).
func utcTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// nullTimeUTC returns the time of a nullable column in UTC, or nil for NULL.
func nullTimeUTC(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	t := nt.Time.UTC()
	return &t
}
