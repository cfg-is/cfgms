// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package sqlite implements TriggerStore using SQLite for durable workflow trigger persistence.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/sqlstore"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// SQLiteTriggerStore implements business.TriggerStore using a SQLite database.
// Trigger records are stored in the `triggers` table created by initializeSchema.
type SQLiteTriggerStore struct {
	db *sql.DB
}

// Compile-time assertion that SQLiteTriggerStore satisfies TriggerStore.
var _ business.TriggerStore = (*SQLiteTriggerStore)(nil)

// Compile-time assertion that SQLiteTriggerStore offers the conditional state update.
var _ business.TriggerStateUpdater = (*SQLiteTriggerStore)(nil)

// Compile-time assertion that SQLiteTriggerStore offers the conditional full-record write.
var _ business.TriggerConditionalStorer = (*SQLiteTriggerStore)(nil)

// UpdateTriggerState changes the status and payload of an existing trigger while its
// updated_at still equals expectedUpdatedAt (business.TriggerStateUpdater).
func (s *SQLiteTriggerStore) UpdateTriggerState(ctx context.Context, id string, expectedUpdatedAt time.Time, status string, payload []byte, newUpdatedAt time.Time) (bool, error) {
	if id == "" {
		return false, fmt.Errorf("sqlite: trigger ID is required")
	}
	next := expectedUpdatedAt
	if !newUpdatedAt.IsZero() {
		next = newUpdatedAt
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE triggers SET status = ?, payload = ?, updated_at = ? WHERE id = ? AND updated_at = ?`,
		status, payload, formatTime(next), id, formatTime(expectedUpdatedAt))
	if err != nil {
		return false, fmt.Errorf("sqlite: failed to update trigger %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: failed to update trigger %s: %w", id, err)
	}
	return n == 1, nil
}

// Compile-time assertion that SQLiteTriggerStore offers schedule claims.
var _ business.TriggerScheduleClaimer = (*SQLiteTriggerStore)(nil)

const (
	// createTriggerScheduleClaims holds the time through which a schedule's due times are
	// claimed by a node that fires them, in Unix microseconds.
	createTriggerScheduleClaims = `CREATE TABLE IF NOT EXISTS trigger_schedule_claims (
		trigger_id         TEXT PRIMARY KEY,
		claimed_through_us INTEGER NOT NULL
	)`
	claimScheduleDue = `
		INSERT INTO trigger_schedule_claims (trigger_id, claimed_through_us) VALUES (?, ?)
		ON CONFLICT (trigger_id) DO UPDATE SET claimed_through_us = excluded.claimed_through_us
		WHERE trigger_schedule_claims.claimed_through_us < ?`
	readScheduleClaim = `SELECT claimed_through_us FROM trigger_schedule_claims WHERE trigger_id = ?`
)

// ClaimScheduleDue implements business.TriggerScheduleClaimer: one upsert that applies
// only while the stored claim is before due.
func (s *SQLiteTriggerStore) ClaimScheduleDue(ctx context.Context, triggerID string, due, through time.Time) (bool, time.Time, error) {
	claimed, claimedThrough, err := sqlstore.ClaimThrough(ctx, s.db, claimScheduleDue, readScheduleClaim, triggerID, due, through)
	if err != nil {
		return false, time.Time{}, fmt.Errorf("sqlite: %w", err)
	}
	return claimed, claimedThrough, nil
}

// Close closes the underlying database connection.
func (s *SQLiteTriggerStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// StoreTrigger creates or updates a trigger record using an upsert.
// The record must have non-empty ID and TenantID. The stored updated_at is read and the
// record written in one BEGIN IMMEDIATE transaction, so the new updated_at is later than
// the one it replaces (business.NextTriggerUpdatedAt). The value is computed in Go, not
// in SQL: updated_at is RFC3339Nano text, which does not compare in time order.
func (s *SQLiteTriggerStore) StoreTrigger(ctx context.Context, record *business.TriggerRecord) error {
	methodJSON, err := writableTrigger(record)
	if err != nil {
		return err
	}

	// A BEGIN IMMEDIATE that meets another writer's lock rolls back whole, so a retry
	// reads the stored updated_at again.
	var updatedAt time.Time
	err = retryOnBusy(ctx, func() error {
		return sqlitefile.InImmediateTx(ctx, s.db, func(conn *sql.Conn) error {
			var err error
			updatedAt, err = storeTriggerOnConn(ctx, conn, record, methodJSON)
			return err
		})
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to store trigger %s: %w", record.ID, err)
	}
	record.UpdatedAt = updatedAt
	return nil
}

// storeTriggerOnConn reads the stored updated_at and writes record on conn, inside the
// caller's transaction. It returns the updated_at it wrote; record.UpdatedAt is left for
// the caller to set once the transaction has committed.
func storeTriggerOnConn(ctx context.Context, conn *sql.Conn, record *business.TriggerRecord, methodJSON string) (time.Time, error) {
	var stored time.Time
	var storedStr string
	switch err := conn.QueryRowContext(ctx, `SELECT updated_at FROM triggers WHERE id = ?`, record.ID).Scan(&storedStr); {
	case err == nil:
		// Every write stores formatTime text. A value that does not parse reads as the
		// zero time here and in every reader (scanTriggerRow), so now still differs from
		// what other nodes hold, and the write repairs the row.
		stored = parseTime(storedStr)
	case errors.Is(err, sql.ErrNoRows):
		// No record yet: a first write stores now.
	default:
		return time.Time{}, err
	}

	now := nowUTC()
	if record.CreatedAt.IsZero() {
		record.CreatedAt = now
	}
	updatedAt := business.NextTriggerUpdatedAt(stored, now)

	// Use INSERT OR REPLACE for upsert semantics.
	args := append([]interface{}{record.ID, formatTime(record.CreatedAt), formatTime(updatedAt)},
		triggerWriteArgs(record, methodJSON)...)
	_, err := conn.ExecContext(ctx, `INSERT OR REPLACE INTO triggers `+triggerInsertColumns, args...)
	return updatedAt, err
}

// writableTrigger checks that record may be written (non-nil, non-empty ID and TenantID)
// and returns its webhook methods as JSON text.
func writableTrigger(record *business.TriggerRecord) (string, error) {
	if record == nil {
		return "", fmt.Errorf("sqlite: trigger record cannot be nil")
	}
	if record.ID == "" {
		return "", fmt.Errorf("sqlite: trigger ID is required")
	}
	if record.TenantID == "" {
		return "", fmt.Errorf("sqlite: trigger TenantID is required")
	}
	methodJSON, err := marshalJSONSlice(record.WebhookMethod)
	if err != nil {
		return "", fmt.Errorf("sqlite: failed to marshal webhook_method: %w", err)
	}
	return methodJSON, nil
}

// triggerInsertColumns is the column list and placeholders of a whole-record insert:
// id, created_at, updated_at, then triggerWriteArgs.
const triggerInsertColumns = `
			(id, created_at, updated_at,
			 tenant_id, name, type, status, workflow_name,
			 webhook_path, webhook_method,
			 bearer_ref, hmac_ref, apikey_ref, basic_user_ref, basic_pass_ref,
			 payload)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

// Compile-time assertion that SQLiteTriggerStore offers the insert-only create.
var _ business.TriggerInserter = (*SQLiteTriggerStore)(nil)

// InsertTrigger creates record only when no trigger with its ID exists, in any tenant
// (business.TriggerInserter). An existing ID returns false with a nil error and leaves
// the stored record untouched. created_at is the record's, or now when zero; updated_at
// is a first write's (business.NextTriggerUpdatedAt of no stored value). On success
// record.CreatedAt and record.UpdatedAt carry the stored values.
func (s *SQLiteTriggerStore) InsertTrigger(ctx context.Context, record *business.TriggerRecord) (bool, error) {
	methodJSON, err := writableTrigger(record)
	if err != nil {
		return false, err
	}
	now := nowUTC()
	createdAt := record.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := business.NextTriggerUpdatedAt(time.Time{}, now)
	args := append([]interface{}{record.ID, formatTime(createdAt), formatTime(updatedAt)},
		triggerWriteArgs(record, methodJSON)...)
	var inserted bool
	err = retryOnBusy(ctx, func() error {
		res, err := s.db.ExecContext(ctx, `INSERT INTO triggers `+triggerInsertColumns+` ON CONFLICT(id) DO NOTHING`, args...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		inserted = n == 1
		return err
	})
	if err != nil {
		return false, fmt.Errorf("sqlite: failed to insert trigger %s: %w", record.ID, err)
	}
	if inserted {
		record.CreatedAt, record.UpdatedAt = createdAt, updatedAt
	}
	return inserted, nil
}

// triggerWriteArgs is the values of the columns a write of record sets, other than its
// identity and timestamps, in the order both StoreTrigger and StoreTriggerIfUnchanged
// name them.
func triggerWriteArgs(record *business.TriggerRecord, methodJSON string) []interface{} {
	return []interface{}{
		record.TenantID,
		record.Name,
		record.Type,
		record.Status,
		record.WorkflowName,
		record.WebhookPath,
		methodJSON,
		record.BearerTokenRef,
		record.HMACSecretRef,
		record.APICredentialRef,
		record.BasicUsernameRef,
		record.BasicCredentialRef,
		record.ConfigPayload,
	}
}

// StoreTriggerIfUnchanged writes the whole of an existing trigger record while its stored
// updated_at still equals expectedUpdatedAt (business.TriggerConditionalStorer). The read
// and the write run in one BEGIN IMMEDIATE transaction; the record is never created and
// its stored created_at is kept. On success record.UpdatedAt and record.CreatedAt carry
// the stored values.
func (s *SQLiteTriggerStore) StoreTriggerIfUnchanged(ctx context.Context, record *business.TriggerRecord, expectedUpdatedAt time.Time) (bool, error) {
	methodJSON, err := writableTrigger(record)
	if err != nil {
		return false, err
	}
	var applied bool
	var updatedAt, createdAt time.Time
	err = retryOnBusy(ctx, func() error {
		return sqlitefile.InImmediateTx(ctx, s.db, func(conn *sql.Conn) error {
			var err error
			applied, updatedAt, createdAt, err = storeTriggerIfUnchangedOnConn(ctx, conn, record, methodJSON, expectedUpdatedAt)
			return err
		})
	})
	if err != nil {
		return false, fmt.Errorf("sqlite: failed to store trigger %s: %w", record.ID, err)
	}
	if applied {
		record.UpdatedAt, record.CreatedAt = updatedAt, createdAt
	}
	return applied, nil
}

// storeTriggerIfUnchangedOnConn writes record on conn, inside the caller's transaction,
// only when the stored updated_at is expectedUpdatedAt. It returns whether it wrote and
// the updated_at and created_at the row then holds.
func storeTriggerIfUnchangedOnConn(ctx context.Context, conn *sql.Conn, record *business.TriggerRecord, methodJSON string, expectedUpdatedAt time.Time) (bool, time.Time, time.Time, error) {
	var storedStr, createdStr string
	switch err := conn.QueryRowContext(ctx, `SELECT updated_at, created_at FROM triggers WHERE id = ?`, record.ID).Scan(&storedStr, &createdStr); {
	case errors.Is(err, sql.ErrNoRows):
		return false, time.Time{}, time.Time{}, nil
	case err != nil:
		return false, time.Time{}, time.Time{}, err
	}
	// Readers see the stored text through parseTime (a value that does not parse reads
	// as the zero time), so the comparison is on what the caller was able to read.
	stored := parseTime(storedStr)
	if formatTime(stored) != formatTime(expectedUpdatedAt) {
		return false, time.Time{}, time.Time{}, nil
	}
	updatedAt := business.NextTriggerUpdatedAt(stored, nowUTC())
	args := append(triggerWriteArgs(record, methodJSON), formatTime(updatedAt), record.ID, storedStr)
	res, err := conn.ExecContext(ctx, `
		UPDATE triggers SET
			tenant_id = ?, name = ?, type = ?, status = ?, workflow_name = ?,
			webhook_path = ?, webhook_method = ?,
			bearer_ref = ?, hmac_ref = ?, apikey_ref = ?, basic_user_ref = ?, basic_pass_ref = ?,
			payload = ?, updated_at = ?
		WHERE id = ? AND updated_at = ?`, args...)
	if err != nil {
		return false, time.Time{}, time.Time{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, time.Time{}, time.Time{}, err
	}
	return n == 1, updatedAt, parseTime(createdStr), nil
}

// GetTrigger retrieves a trigger by ID. Returns ErrTriggerNotFound when absent.
func (s *SQLiteTriggerStore) GetTrigger(ctx context.Context, id string) (*business.TriggerRecord, error) {
	if id == "" {
		return nil, fmt.Errorf("sqlite: trigger ID is required")
	}

	row := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, name, type, status, workflow_name,
		       created_at, updated_at,
		       webhook_path, webhook_method,
		       bearer_ref, hmac_ref, apikey_ref, basic_user_ref, basic_pass_ref,
		       payload
		FROM triggers WHERE id = ?`, id)

	return scanTriggerRow(row.Scan)
}

// DeleteTrigger removes a trigger by ID. Returns ErrTriggerNotFound when absent.
func (s *SQLiteTriggerStore) DeleteTrigger(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("sqlite: trigger ID is required")
	}

	// The claim goes first: a claim without a trigger is harmless, but nothing removes it.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM trigger_schedule_claims WHERE trigger_id = ?`, id); err != nil {
		return fmt.Errorf("sqlite: failed to delete the schedule claim of trigger %s: %w", id, err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM triggers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("sqlite: failed to delete trigger %s: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrTriggerNotFound
	}
	return nil
}

// ListTriggers returns triggers matching the filter, ordered by created_at descending.
func (s *SQLiteTriggerStore) ListTriggers(ctx context.Context, filter business.TriggerStoreFilter) ([]*business.TriggerRecord, error) {
	query := `
		SELECT id, tenant_id, name, type, status, workflow_name,
		       created_at, updated_at,
		       webhook_path, webhook_method,
		       bearer_ref, hmac_ref, apikey_ref, basic_user_ref, basic_pass_ref,
		       payload
		FROM triggers WHERE 1=1`
	var args []interface{}

	if filter.TenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, filter.TenantID)
	}
	if filter.Type != "" {
		query += ` AND type = ?`
		args = append(args, filter.Type)
	}
	if filter.Status != "" {
		query += ` AND status = ?`
		args = append(args, filter.Status)
	}

	query += ` ORDER BY created_at DESC`

	if filter.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, filter.Limit)
		if filter.Offset > 0 {
			query += ` OFFSET ?`
			args = append(args, filter.Offset)
		}
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: failed to list triggers: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var records []*business.TriggerRecord
	for rows.Next() {
		rec, err := scanTriggerRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, rows.Err()
}

// scanTriggerRow scans a single trigger row using the provided scan function.
// This works for both *sql.Row (via row.Scan) and *sql.Rows (via rows.Scan).
func scanTriggerRow(scan func(...interface{}) error) (*business.TriggerRecord, error) {
	var rec business.TriggerRecord
	var createdAtStr, updatedAtStr, methodJSON string
	var payload []byte

	err := scan(
		&rec.ID,
		&rec.TenantID,
		&rec.Name,
		&rec.Type,
		&rec.Status,
		&rec.WorkflowName,
		&createdAtStr,
		&updatedAtStr,
		&rec.WebhookPath,
		&methodJSON,
		&rec.BearerTokenRef,
		&rec.HMACSecretRef,
		&rec.APICredentialRef,
		&rec.BasicUsernameRef,
		&rec.BasicCredentialRef,
		&payload,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, business.ErrTriggerNotFound
		}
		return nil, fmt.Errorf("sqlite: failed to scan trigger row: %w", err)
	}

	rec.CreatedAt = parseTime(createdAtStr)
	rec.UpdatedAt = parseTime(updatedAtStr)
	rec.ConfigPayload = payload

	methods, err := unmarshalJSONSlice(methodJSON)
	if err != nil {
		return nil, fmt.Errorf("sqlite: failed to unmarshal webhook_method: %w", err)
	}
	rec.WebhookMethod = methods

	return &rec, nil
}

// Compile-time assertion that SQLiteTriggerStore can move to encrypted configurations.
var _ business.TriggerConfigUpgradeStore = (*SQLiteTriggerStore)(nil)

// SealedConfigAllowed implements business.TriggerConfigUpgradeStore: one controller owns
// the database.
func (s *SQLiteTriggerStore) SealedConfigAllowed(context.Context) (bool, error) { return true, nil }

// AllowSealedConfig implements business.TriggerConfigUpgradeStore.
func (s *SQLiteTriggerStore) AllowSealedConfig(context.Context) (bool, error) { return true, nil }

// ListUnsealedConfigs implements business.TriggerConfigUpgradeStore. The casts make a
// payload stored as text compare like one stored as a blob.
func (s *SQLiteTriggerStore) ListUnsealedConfigs(ctx context.Context, afterTriggerID string, limit int) ([]business.TriggerConfig, error) {
	prefix := []byte(business.SealedTriggerConfigPrefix)
	rows, err := s.db.QueryContext(ctx, `SELECT id, CAST(payload AS BLOB) FROM triggers
		WHERE id > ? AND length(payload) > 0 AND substr(CAST(payload AS BLOB), 1, ?) <> ?
		ORDER BY id LIMIT ?`, afterTriggerID, len(prefix), prefix, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list trigger configurations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var configs []business.TriggerConfig
	for rows.Next() {
		var c business.TriggerConfig
		if err := rows.Scan(&c.TriggerID, &c.Payload); err != nil {
			return nil, fmt.Errorf("sqlite: scan trigger configuration: %w", err)
		}
		configs = append(configs, c)
	}
	return configs, rows.Err()
}

// ReplaceConfig implements business.TriggerConfigUpgradeStore. Like every write that
// replaces a configuration that is not encrypted, it leaves the database file to be
// compacted (sqlitefile.EraseTriggersDDL); the run store of the same file does that
// (RunStoreSQL.eraseReplaced in features/controller/run).
func (s *SQLiteTriggerStore) ReplaceConfig(ctx context.Context, triggerID string, old, sealed []byte) error {
	err := retryOnBusy(ctx, func() error {
		_, err := s.db.ExecContext(ctx, `UPDATE triggers SET payload = ?
			WHERE id = ? AND CAST(payload AS BLOB) = ?`, sealed, triggerID, old)
		return err
	})
	if err != nil {
		return fmt.Errorf("sqlite: replace trigger configuration: %w", err)
	}
	return nil
}
