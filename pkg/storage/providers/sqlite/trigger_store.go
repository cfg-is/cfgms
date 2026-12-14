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
	if record == nil {
		return fmt.Errorf("sqlite: trigger record cannot be nil")
	}
	if record.ID == "" {
		return fmt.Errorf("sqlite: trigger ID is required")
	}
	if record.TenantID == "" {
		return fmt.Errorf("sqlite: trigger TenantID is required")
	}

	methodJSON, err := marshalJSONSlice(record.WebhookMethod)
	if err != nil {
		return fmt.Errorf("sqlite: failed to marshal webhook_method: %w", err)
	}

	// A BEGIN IMMEDIATE that meets another writer's lock rolls back whole, so a retry
	// reads the stored updated_at again.
	var updatedAt time.Time
	err = retryOnBusy(ctx, func() error {
		return inImmediateTx(ctx, s.db, func(conn *sql.Conn) error {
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
	_, err := conn.ExecContext(ctx, `
		INSERT OR REPLACE INTO triggers
			(id, tenant_id, name, type, status, workflow_name,
			 created_at, updated_at,
			 webhook_path, webhook_method,
			 bearer_ref, hmac_ref, apikey_ref, basic_user_ref, basic_pass_ref,
			 payload)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.ID,
		record.TenantID,
		record.Name,
		record.Type,
		record.Status,
		record.WorkflowName,
		formatTime(record.CreatedAt),
		formatTime(updatedAt),
		record.WebhookPath,
		methodJSON,
		record.BearerTokenRef,
		record.HMACSecretRef,
		record.APICredentialRef,
		record.BasicUsernameRef,
		record.BasicCredentialRef,
		record.ConfigPayload,
	)
	return updatedAt, err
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
