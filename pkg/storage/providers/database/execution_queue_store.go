// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database implements business.ExecutionQueueStore using PostgreSQL —
// the shared execution queue every controller node dispatches from (Issue #4528).
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Compile-time assertion.
var (
	_ business.ExecutionQueueStore        = (*DatabaseExecutionQueueStore)(nil)
	_ business.ExecutionQueueUpgradeStore = (*DatabaseExecutionQueueStore)(nil)
)

// DatabaseExecutionQueueStore implements business.ExecutionQueueStore using
// PostgreSQL. Every transition is a single statement or a row-locked
// transaction, so concurrent callers on different controller nodes never claim
// the same queued entry.
type DatabaseExecutionQueueStore struct {
	db *sql.DB
}

// NewDatabaseExecutionQueueStore creates the store on the shared connection
// pool db (owned by DatabaseProvider; ADR-031 Decision 6) and ensures its
// table exists.
func NewDatabaseExecutionQueueStore(db *sql.DB, _ map[string]interface{}) (*DatabaseExecutionQueueStore, error) {
	if err := NewDatabaseSchemas().CreateExecutionQueueTable(context.Background(), db); err != nil {
		return nil, err
	}
	return &DatabaseExecutionQueueStore{db: db}, nil
}

const executionQueueColumns = `execution_id, device_id, param_hash, state, queued_at, expires_at,
	dispatched_at, completed_at, payload`

func scanExecutionQueueEntry(row rowScanner) (*business.ExecutionQueueEntry, error) {
	e := &business.ExecutionQueueEntry{}
	var dispatchedAt, completedAt sql.NullTime
	var payload []byte
	if err := row.Scan(&e.ExecutionID, &e.DeviceID, &e.ParamHash, &e.State, &e.QueuedAt, &e.ExpiresAt,
		&dispatchedAt, &completedAt, &payload); err != nil {
		return nil, err
	}
	if dispatchedAt.Valid {
		t := dispatchedAt.Time
		e.DispatchedAt = &t
	}
	if completedAt.Valid {
		t := completedAt.Time
		e.CompletedAt = &t
	}
	e.Payload = payload
	return e, nil
}

func collectExecutionQueueEntries(rows *sql.Rows) ([]*business.ExecutionQueueEntry, error) {
	defer func() { _ = rows.Close() }()
	entries := make([]*business.ExecutionQueueEntry, 0)
	for rows.Next() {
		e, err := scanExecutionQueueEntry(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// Enqueue implements business.ExecutionQueueStore. Inserts for one device run one
// at a time, under an advisory lock taken before the statement that looks for a
// duplicate, so that statement sees every entry an earlier insert committed. The
// unique index alone cannot refuse a duplicate stored with AlternateParamHash.
func (s *DatabaseExecutionQueueStore) Enqueue(ctx context.Context, e *business.ExecutionQueueEntry) error {
	return s.withDeviceLock(ctx, e.DeviceID, func(tx *sql.Tx) error { return insertQueueEntry(ctx, tx, e) })
}

// withDeviceLock commits what fn does while it holds the device's enqueue lock.
func (s *DatabaseExecutionQueueStore) withDeviceLock(ctx context.Context, deviceID string, fn func(tx *sql.Tx) error) error {
	// READ COMMITTED gives each statement of fn a snapshot taken after the lock.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("database: enqueue begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := lockDeviceEnqueue(ctx, tx, deviceID); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: enqueue commit: %w", err)
	}
	return nil
}

// lockDeviceEnqueue holds the device's enqueue lock until tx ends.
func lockDeviceEnqueue(ctx context.Context, tx *sql.Tx, deviceID string) error {
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '10s'`); err != nil {
		return fmt.Errorf("database: enqueue lock timeout: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"cfgms_execution_queue/"+deviceID); err != nil {
		return fmt.Errorf("database: enqueue lock: %w", err)
	}
	return nil
}

// insertQueueEntry inserts e unless a queued entry of the device has its
// AlternateParamHash; the unique index refuses one that has its ParamHash.
func insertQueueEntry(ctx context.Context, tx *sql.Tx, e *business.ExecutionQueueEntry) error {
	res, err := tx.ExecContext(ctx, `INSERT INTO cfgms_execution_queue (`+executionQueueColumns+`)
		SELECT $1::text, $2::text, $3::text, $4::text, $5::timestamptz, $6::timestamptz,
			$7::timestamptz, $8::timestamptz, $9::jsonb
		WHERE NOT EXISTS (SELECT 1 FROM cfgms_execution_queue
			WHERE device_id = $2::text AND state = 'queued' AND param_hash = NULLIF($10::text, ''))`,
		e.ExecutionID, e.DeviceID, e.ParamHash, e.State, e.QueuedAt.UTC(), e.ExpiresAt.UTC(),
		nullTime(e.DispatchedAt), nullTime(e.CompletedAt), string(e.Payload), e.AlternateParamHash)
	if isQueuedDuplicate(err) {
		return business.ErrDuplicateQueuedExecution
	}
	if err != nil {
		return fmt.Errorf("database: enqueue execution: %w", err)
	}
	stored, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("database: rows affected: %w", err)
	}
	if stored == 0 {
		return business.ErrDuplicateQueuedExecution
	}
	return nil
}

// Dequeue implements business.ExecutionQueueStore. One transaction expires
// overdue queued entries, locks the device's remaining queued and dispatched
// rows (skipping rows another node holds locked), moves the queued ones to
// dispatched, and returns everything it locked.
func (s *DatabaseExecutionQueueStore) Dequeue(ctx context.Context, deviceID string, now time.Time) ([]*business.ExecutionQueueEntry, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("database: dequeue begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `UPDATE cfgms_execution_queue SET state = 'expired'
		WHERE device_id = $1 AND state = 'queued' AND expires_at < $2`, deviceID, now); err != nil {
		return nil, fmt.Errorf("database: dequeue expire: %w", err)
	}

	rows, err := tx.QueryContext(ctx, `SELECT `+executionQueueColumns+` FROM cfgms_execution_queue
		WHERE device_id = $1 AND state IN ('queued', 'dispatched')
		ORDER BY queued_at
		FOR UPDATE SKIP LOCKED`, deviceID)
	if err != nil {
		return nil, fmt.Errorf("database: dequeue select: %w", err)
	}
	entries, err := collectExecutionQueueEntries(rows)
	if err != nil {
		return nil, fmt.Errorf("database: dequeue scan: %w", err)
	}

	var claim []string
	for _, e := range entries {
		if e.State == business.ExecutionQueueStateQueued {
			claim = append(claim, e.ExecutionID)
			e.State = business.ExecutionQueueStateDispatched
			t := now
			e.DispatchedAt = &t
		}
	}
	if len(claim) > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE cfgms_execution_queue
			SET state = 'dispatched', dispatched_at = $1
			WHERE execution_id = ANY($2)`, now, pq.Array(claim)); err != nil {
			return nil, fmt.Errorf("database: dequeue claim: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("database: dequeue commit: %w", err)
	}
	return entries, nil
}

// AcknowledgeCompletion implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) AcknowledgeCompletion(ctx context.Context, executionID, deviceID, state string, now time.Time) error {
	if state != business.ExecutionQueueStateCompleted && state != business.ExecutionQueueStateFailed {
		return fmt.Errorf("invalid completion state %q: must be completed or failed", state)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_queue SET state = $1, completed_at = $2
		WHERE execution_id = $3 AND device_id = $4 AND state = 'dispatched'`,
		state, now.UTC(), executionID, deviceID)
	if err != nil {
		return fmt.Errorf("database: acknowledge execution: %w", err)
	}
	return requireOneRow(res, executionID, deviceID)
}

// Cancel implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) Cancel(ctx context.Context, deviceID, executionID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_queue SET state = 'cancelled'
		WHERE execution_id = $1 AND device_id = $2 AND state IN ('queued', 'dispatched')`,
		executionID, deviceID)
	if err != nil {
		return fmt.Errorf("database: cancel execution: %w", err)
	}
	return requireOneRow(res, executionID, deviceID)
}

func requireOneRow(res sql.Result, executionID, deviceID string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("database: rows affected: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("execution %s for device %s: %w", executionID, deviceID, business.ErrExecutionQueueEntryNotFound)
	}
	return nil
}

// RequeueStale implements business.ExecutionQueueStore. Each entry goes back in
// its own statement: idx_execution_queue_queued_dedup refuses a second queued
// entry with one key, and in a fleet-wide statement one refusal would hold back
// the stale entries of every device.
func (s *DatabaseExecutionQueueStore) RequeueStale(ctx context.Context, dispatchedBefore, now time.Time) (int, error) {
	dispatchedBefore = dispatchedBefore.UTC()
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_queue SET state = 'expired'
		WHERE state = 'dispatched' AND dispatched_at < $1 AND expires_at < $2`, dispatchedBefore, now.UTC()); err != nil {
		return 0, fmt.Errorf("database: expire stale executions: %w", err)
	}

	stale, err := s.staleExecutionIDs(ctx, dispatchedBefore)
	if err != nil {
		return 0, err
	}
	requeued := 0
	for _, executionID := range stale {
		ok, err := s.requeueStaleEntry(ctx, executionID, dispatchedBefore)
		if err != nil {
			return requeued, err
		}
		if ok {
			requeued++
		}
	}
	return requeued, nil
}

// staleExecutionIDs lists the entries dispatched before dispatchedBefore, oldest
// queued first.
func (s *DatabaseExecutionQueueStore) staleExecutionIDs(ctx context.Context, dispatchedBefore time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT execution_id FROM cfgms_execution_queue
		WHERE state = 'dispatched' AND dispatched_at < $1 ORDER BY queued_at`, dispatchedBefore)
	if err != nil {
		return nil, fmt.Errorf("database: list stale executions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("database: scan stale execution: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: list stale executions: %w", err)
	}
	return ids, nil
}

// requeueStaleEntry puts one stale entry back to queued and reports whether it
// did. It leaves the entry dispatched when an identical one is queued for the
// device; the index refuses one that another node queues at the same moment.
func (s *DatabaseExecutionQueueStore) requeueStaleEntry(ctx context.Context, executionID string, dispatchedBefore time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_queue AS e SET state = 'queued', dispatched_at = NULL
		WHERE e.execution_id = $1 AND e.state = 'dispatched' AND e.dispatched_at < $2
		  AND NOT EXISTS (SELECT 1 FROM cfgms_execution_queue AS q
			WHERE q.device_id = e.device_id AND q.param_hash = e.param_hash AND q.state = 'queued')`,
		executionID, dispatchedBefore)
	if isQueuedDuplicate(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("database: requeue stale execution: %w", err)
	}
	return rowsChanged(res)
}

// isQueuedDuplicate reports whether err is the refusal of a second queued entry
// with one de-duplication key for a device.
func isQueuedDuplicate(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505" && pqErr.Constraint == "idx_execution_queue_queued_dedup"
}

// CleanupExpired implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) CleanupExpired(ctx context.Context, now time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE cfgms_execution_queue SET state = 'expired'
		WHERE state = 'queued' AND expires_at < $1`, now.UTC())
	if err != nil {
		return 0, fmt.Errorf("database: cleanup expired executions: %w", err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// List implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) List(ctx context.Context, deviceID string) ([]*business.ExecutionQueueEntry, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if deviceID != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+executionQueueColumns+` FROM cfgms_execution_queue
			WHERE device_id = $1 AND state IN ('queued', 'dispatched') ORDER BY queued_at`, deviceID)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+executionQueueColumns+` FROM cfgms_execution_queue
			WHERE state IN ('queued', 'dispatched') ORDER BY queued_at`)
	}
	if err != nil {
		return nil, fmt.Errorf("database: list executions: %w", err)
	}
	entries, err := collectExecutionQueueEntries(rows)
	if err != nil {
		return nil, fmt.Errorf("database: list executions scan: %w", err)
	}
	return entries, nil
}

// Get implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) Get(ctx context.Context, executionID string) (*business.ExecutionQueueEntry, error) {
	e, err := scanExecutionQueueEntry(s.db.QueryRowContext(ctx,
		`SELECT `+executionQueueColumns+` FROM cfgms_execution_queue WHERE execution_id = $1`, executionID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("execution %s: %w", executionID, business.ErrExecutionQueueEntryNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("database: get execution: %w", err)
	}
	return e, nil
}

// GetStats implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) GetStats(ctx context.Context) (business.ExecutionQueueStats, error) {
	stats := business.ExecutionQueueStats{
		CountsByState:     make(map[string]int),
		DeviceQueueDepths: make(map[string]int),
	}
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, state, count(*) FROM cfgms_execution_queue
		GROUP BY device_id, state`)
	if err != nil {
		return stats, fmt.Errorf("database: execution queue stats: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var device, state string
		var n int
		if err := rows.Scan(&device, &state, &n); err != nil {
			return stats, fmt.Errorf("database: execution queue stats scan: %w", err)
		}
		stats.TotalEntries += n
		stats.CountsByState[state] += n
		if state == business.ExecutionQueueStateQueued || state == business.ExecutionQueueStateDispatched {
			stats.DeviceQueueDepths[device] += n
		}
	}
	return stats, rows.Err()
}

// SealedEntriesAllowed implements business.ExecutionQueueUpgradeStore.
func (s *DatabaseExecutionQueueStore) SealedEntriesAllowed(ctx context.Context) (bool, error) {
	return sealedFormatsAllowed(ctx, s.db, sealedReaderVersion)
}

// AllowSealedEntries implements business.ExecutionQueueUpgradeStore.
func (s *DatabaseExecutionQueueStore) AllowSealedEntries(ctx context.Context) (bool, error) {
	return allowSealedFormats(ctx, s.db, sealedReaderVersion)
}

// ListOlderFormat implements business.ExecutionQueueUpgradeStore.
func (s *DatabaseExecutionQueueStore) ListOlderFormat(ctx context.Context, afterExecutionID string, limit int) ([]*business.ExecutionQueueEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+executionQueueColumns+` FROM cfgms_execution_queue
		WHERE NOT (payload ? $3) AND execution_id > $1 ORDER BY execution_id LIMIT $2`,
		afterExecutionID, limit, business.SealedExecutionQueueField)
	if err != nil {
		return nil, fmt.Errorf("database: list older-format executions: %w", err)
	}
	entries, err := collectExecutionQueueEntries(rows)
	if err != nil {
		return nil, fmt.Errorf("database: list older-format executions scan: %w", err)
	}
	return entries, nil
}

// ReplaceOlderFormat implements business.ExecutionQueueUpgradeStore. It changes the
// row in one statement, so a node that acknowledges or cancels the entry at the
// same time finds it before or after; a Dequeue that meets the row while it is
// locked skips it and the next one sends it. It holds the device's
// enqueue lock: an insert that looked for a duplicate before the change and stores
// after it would match neither the old nor the new ParamHash.
func (s *DatabaseExecutionQueueStore) ReplaceOlderFormat(ctx context.Context, e *business.ExecutionQueueEntry) (replaced bool, err error) {
	err = s.withDeviceLock(ctx, e.DeviceID, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE cfgms_execution_queue SET param_hash = $2, payload = $3::jsonb
			WHERE execution_id = $1 AND NOT (payload ? $4)`,
			e.ExecutionID, e.ParamHash, string(e.Payload), business.SealedExecutionQueueField)
		if isQueuedDuplicate(err) {
			return business.ErrDuplicateQueuedExecution
		}
		if err != nil {
			return fmt.Errorf("database: replace older-format execution: %w", err)
		}
		n, err := res.RowsAffected()
		replaced = n > 0
		return err
	})
	return replaced && err == nil, err
}
