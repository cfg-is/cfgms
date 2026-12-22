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
	"slices"
	"time"

	"github.com/lib/pq"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Compile-time assertions.
var (
	_ business.ExecutionQueueStore            = (*DatabaseExecutionQueueStore)(nil)
	_ business.ExecutionQueueOlderFormatStore = (*DatabaseExecutionQueueStore)(nil)
)

// DatabaseExecutionQueueStore implements business.ExecutionQueueStore using
// PostgreSQL. Every transition is a single statement or a row-locked
// transaction, so concurrent callers on different controller nodes never claim
// the same queued entry.
//
// Entries live in two tables. New entries are written to
// cfgms_execution_queue_v2. cfgms_execution_queue holds entries in the older
// format, written by a previous build's nodes, which keep running their own SQL
// against it during a rolling upgrade and never see the current table. Every
// method covers both.
//
// A statement that changes entries runs on the older table first and then on the
// current one, as two separate statements under READ COMMITTED.
// ReplaceOlderFormat moves a row from older to current in one transaction, so
// with this order a concurrent move is either seen in the older table (an update
// waits for its row lock, then sees the row gone) or committed before the
// current-table statement's snapshot. Dequeue does not wait: it selects FOR
// UPDATE SKIP LOCKED, so a row that a concurrent conversion holds is skipped by
// that Dequeue and taken by the next one. Reads that need no locks use one
// statement over both tables, and so one snapshot.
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

const (
	olderQueueTable   = "cfgms_execution_queue"
	currentQueueTable = "cfgms_execution_queue_v2"
)

// queueStatements is one statement written for each table, older first.
type queueStatements [2]string

func onBothTables(head, tail string) queueStatements {
	return queueStatements{head + olderQueueTable + tail, head + currentQueueTable + tail}
}

var (
	expireDeviceStatements = onBothTables(`UPDATE `, ` SET state = 'expired'
		WHERE device_id = $1 AND state = 'queued' AND expires_at < $2`)
	lockDeviceStatements = onBothTables(`SELECT `+executionQueueColumns+` FROM `, `
		WHERE device_id = $1 AND state IN ('queued', 'dispatched')
		ORDER BY queued_at
		FOR UPDATE SKIP LOCKED`)
	claimStatements = onBothTables(`UPDATE `, ` SET state = 'dispatched', dispatched_at = $1
		WHERE execution_id = ANY($2)`)
	acknowledgeStatements = onBothTables(`UPDATE `, ` SET state = $1, completed_at = $2
		WHERE execution_id = $3 AND device_id = $4 AND state = 'dispatched'`)
	cancelStatements = onBothTables(`UPDATE `, ` SET state = 'cancelled'
		WHERE execution_id = $1 AND device_id = $2 AND state IN ('queued', 'dispatched')`)
	requeueStatements = onBothTables(`UPDATE `, ` SET state = 'queued', dispatched_at = NULL
		WHERE state = 'dispatched' AND dispatched_at < $1`)
	cleanupStatements = onBothTables(`UPDATE `, ` SET state = 'expired'
		WHERE state = 'queued' AND expires_at < $1`)
)

// bothQueueTables selects the rows of both tables in one statement. The older
// payload is JSONB and is returned as the bytes of its text form.
const bothQueueTables = `(
	SELECT execution_id, device_id, param_hash, state, queued_at, expires_at,
		dispatched_at, completed_at, convert_to(payload::text, 'UTF8') AS payload
	FROM ` + olderQueueTable + `
	UNION ALL
	SELECT ` + executionQueueColumns + ` FROM ` + currentQueueTable + `
) AS queue`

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

// lockQueuedKey opens a statement by taking a transaction-scoped advisory lock
// on the device ($2) and parameter hash ($3). Every insert into the current
// table takes it, because PostgreSQL can resolve concurrent inserts that
// conflict on an exclusion constraint as a deadlock instead of a violation;
// serialized, the later insert meets the committed row and is refused.
const lockQueuedKey = `WITH queued_key AS MATERIALIZED (
	SELECT pg_advisory_xact_lock(hashtextextended(
		jsonb_build_array('cfgms_execution_queue_v2', $2::text, $3::text)::text, 0)))
	INSERT INTO ` + currentQueueTable + ` (` + executionQueueColumns + `)
	SELECT $1::text, $2::text, $3::text, $4::text, $5::timestamptz, $6::timestamptz,
		$7::timestamptz, $8::timestamptz, $9::bytea
	FROM queued_key`

// Enqueue implements business.ExecutionQueueStore. The entry is inserted into
// the current table unless a queued older-format entry of the device carries
// OlderFormatParamHash; both are decided by one statement.
func (s *DatabaseExecutionQueueStore) Enqueue(ctx context.Context, e *business.ExecutionQueueEntry) error {
	res, err := s.db.ExecContext(ctx, lockQueuedKey+`
		WHERE $10::text = '' OR NOT EXISTS (SELECT 1 FROM `+olderQueueTable+`
			WHERE device_id = $2::text AND param_hash = $10::text AND state = 'queued')`,
		e.ExecutionID, e.DeviceID, e.ParamHash, e.State, e.QueuedAt.UTC(), e.ExpiresAt.UTC(),
		nullTime(e.DispatchedAt), nullTime(e.CompletedAt), e.Payload, e.OlderFormatParamHash)
	if isDuplicateQueued(err) {
		return business.ErrDuplicateQueuedExecution
	}
	if err != nil {
		return fmt.Errorf("database: enqueue execution %s: %w", e.ExecutionID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("database: rows affected: %w", err)
	}
	if n == 0 {
		return business.ErrDuplicateQueuedExecution
	}
	return nil
}

// isDuplicateQueued reports whether err is the refusal of a second queued entry
// with the same device and parameter hash.
func isDuplicateQueued(err error) bool {
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) {
		return false
	}
	switch pqErr.Code {
	case "23P01":
		return pqErr.Constraint == "cfgms_execution_queue_v2_queued_dedup"
	case "23505":
		return pqErr.Constraint == "idx_execution_queue_queued_dedup"
	}
	return false
}

// Dequeue implements business.ExecutionQueueStore. One transaction expires
// overdue queued entries, locks the device's remaining queued and dispatched
// rows (skipping rows another node holds locked), moves the queued ones to
// dispatched, and returns everything it locked, oldest first.
func (s *DatabaseExecutionQueueStore) Dequeue(ctx context.Context, deviceID string, now time.Time) ([]*business.ExecutionQueueEntry, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("database: dequeue begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, stmt := range expireDeviceStatements {
		if _, err := tx.ExecContext(ctx, stmt, deviceID, now); err != nil {
			return nil, fmt.Errorf("database: dequeue expire: %w", err)
		}
	}

	entries := make([]*business.ExecutionQueueEntry, 0)
	for i := range lockDeviceStatements {
		claimed, err := lockAndClaim(ctx, tx, lockDeviceStatements[i], claimStatements[i], deviceID, now)
		if err != nil {
			return nil, err
		}
		entries = append(entries, claimed...)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("database: dequeue commit: %w", err)
	}
	slices.SortStableFunc(entries, func(a, b *business.ExecutionQueueEntry) int { return a.QueuedAt.Compare(b.QueuedAt) })
	return entries, nil
}

// lockAndClaim locks one table's queued and dispatched rows for the device and
// moves the queued ones to dispatched.
func lockAndClaim(ctx context.Context, tx *sql.Tx, lockStmt, claimStmt, deviceID string, now time.Time) ([]*business.ExecutionQueueEntry, error) {
	rows, err := tx.QueryContext(ctx, lockStmt, deviceID)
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
		if _, err := tx.ExecContext(ctx, claimStmt, now, pq.Array(claim)); err != nil {
			return nil, fmt.Errorf("database: dequeue claim: %w", err)
		}
	}
	return entries, nil
}

// updateOne runs the statements, older table first, until one changes a row. It
// returns ErrExecutionQueueEntryNotFound when neither does.
func (s *DatabaseExecutionQueueStore) updateOne(ctx context.Context, stmts queueStatements,
	executionID, deviceID string, args ...interface{}) error {
	for _, stmt := range stmts {
		res, err := s.db.ExecContext(ctx, stmt, args...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("rows affected: %w", err)
		}
		if n > 0 {
			return nil
		}
	}
	return fmt.Errorf("execution %s for device %s: %w", executionID, deviceID, business.ErrExecutionQueueEntryNotFound)
}

// updateAll runs the statements, older table first, and returns the number of
// rows changed in both. A failure on one table does not stop the other; the
// errors are joined.
func (s *DatabaseExecutionQueueStore) updateAll(ctx context.Context, stmts queueStatements, args ...interface{}) (int, error) {
	total := 0
	var failures []error
	for _, stmt := range stmts {
		n, err := s.execCount(ctx, stmt, args...)
		total += n
		failures = append(failures, err)
	}
	return total, errors.Join(failures...)
}

// execCount runs stmt and returns the number of rows it changed.
func (s *DatabaseExecutionQueueStore) execCount(ctx context.Context, stmt string, args ...interface{}) (int, error) {
	res, err := s.db.ExecContext(ctx, stmt, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected: %w", err)
	}
	return int(n), nil
}

// AcknowledgeCompletion implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) AcknowledgeCompletion(ctx context.Context, executionID, deviceID, state string, now time.Time) error {
	if state != business.ExecutionQueueStateCompleted && state != business.ExecutionQueueStateFailed {
		return fmt.Errorf("invalid completion state %q: must be completed or failed", state)
	}
	err := s.updateOne(ctx, acknowledgeStatements, executionID, deviceID, state, now.UTC(), executionID, deviceID)
	if err != nil {
		return fmt.Errorf("database: acknowledge execution: %w", err)
	}
	return nil
}

// Cancel implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) Cancel(ctx context.Context, deviceID, executionID string) error {
	if err := s.updateOne(ctx, cancelStatements, executionID, deviceID, executionID, deviceID); err != nil {
		return fmt.Errorf("database: cancel execution: %w", err)
	}
	return nil
}

// RequeueStale implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) RequeueStale(ctx context.Context, dispatchedBefore time.Time) (int, error) {
	n, err := s.updateAll(ctx, requeueStatements, dispatchedBefore.UTC())
	if err != nil {
		return n, fmt.Errorf("database: requeue stale executions: %w", err)
	}
	return n, nil
}

// CleanupExpired implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) CleanupExpired(ctx context.Context, now time.Time) (int, error) {
	n, err := s.updateAll(ctx, cleanupStatements, now.UTC())
	if err != nil {
		return n, fmt.Errorf("database: cleanup expired executions: %w", err)
	}
	return n, nil
}

// List implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) List(ctx context.Context, deviceID string) ([]*business.ExecutionQueueEntry, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if deviceID != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+executionQueueColumns+` FROM `+bothQueueTables+`
			WHERE device_id = $1 AND state IN ('queued', 'dispatched') ORDER BY queued_at`, deviceID)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+executionQueueColumns+` FROM `+bothQueueTables+`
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

// GetStats implements business.ExecutionQueueStore.
func (s *DatabaseExecutionQueueStore) GetStats(ctx context.Context) (business.ExecutionQueueStats, error) {
	stats := business.ExecutionQueueStats{
		CountsByState:     make(map[string]int),
		DeviceQueueDepths: make(map[string]int),
	}
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, state, count(*) FROM `+bothQueueTables+`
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

// ListOlderFormat implements business.ExecutionQueueOlderFormatStore.
func (s *DatabaseExecutionQueueStore) ListOlderFormat(ctx context.Context, afterExecutionID string, limit int) ([]*business.ExecutionQueueEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+executionQueueColumns+` FROM `+olderQueueTable+`
		WHERE state <> 'dispatched' AND execution_id > $1 ORDER BY execution_id LIMIT $2`, afterExecutionID, limit)
	if err != nil {
		return nil, fmt.Errorf("database: list older-format executions: %w", err)
	}
	entries, err := collectExecutionQueueEntries(rows)
	if err != nil {
		return nil, fmt.Errorf("database: list older-format executions scan: %w", err)
	}
	return entries, nil
}

// ReplaceOlderFormat implements business.ExecutionQueueOlderFormatStore. One
// transaction deletes the older-format row and inserts the current one.
func (s *DatabaseExecutionQueueStore) ReplaceOlderFormat(ctx context.Context, e *business.ExecutionQueueEntry) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("database: replace older-format execution begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		deviceID, state         string
		queuedAt, expiresAt     time.Time
		dispatchedAt, completed sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `DELETE FROM `+olderQueueTable+`
		WHERE execution_id = $1 AND state = $2 AND state <> 'dispatched'
		RETURNING device_id, state, queued_at, expires_at, dispatched_at, completed_at`, e.ExecutionID, e.State).
		Scan(&deviceID, &state, &queuedAt, &expiresAt, &dispatchedAt, &completed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("database: remove older-format execution %s: %w", e.ExecutionID, err)
	}

	if _, err := tx.ExecContext(ctx, lockQueuedKey,
		e.ExecutionID, deviceID, e.ParamHash, state, queuedAt, expiresAt, dispatchedAt, completed, e.Payload); err != nil {
		if isDuplicateQueued(err) {
			return false, business.ErrDuplicateQueuedExecution
		}
		return false, fmt.Errorf("database: store replaced execution %s: %w", e.ExecutionID, err)
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("database: replace older-format execution commit: %w", err)
	}
	return true, nil
}
