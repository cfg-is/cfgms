// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database implements TriggerStore using PostgreSQL (Issue #3402).
package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "github.com/lib/pq"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/sqlstore"
)

// Compile-time assertion.
var _ business.TriggerStore = (*DatabaseTriggerStore)(nil)

// Compile-time assertion that DatabaseTriggerStore offers the conditional state update.
var _ business.TriggerStateUpdater = (*DatabaseTriggerStore)(nil)

// Compile-time assertion that DatabaseTriggerStore offers the conditional full-record write.
var _ business.TriggerConditionalStorer = (*DatabaseTriggerStore)(nil)

// UpdateTriggerState changes the status and payload of an existing trigger while it is still
// the expected version (business.TriggerStateUpdater).
func (s *DatabaseTriggerStore) UpdateTriggerState(ctx context.Context, id string, expected business.TriggerVersion, status string, payload []byte, newUpdatedAt time.Time) (bool, error) {
	if id == "" {
		return false, fmt.Errorf("database: trigger ID is required")
	}
	next := expected.UpdatedAt
	if !newUpdatedAt.IsZero() {
		next = newUpdatedAt.UTC()
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE cfgms_triggers SET status = $1, config_payload = $2, updated_at = $3
		WHERE id = $4 AND updated_at = $5 AND ($6::bytea IS NULL OR config_payload = $6::bytea)`,
		status, nullableBytes(payload), next, id, expected.UpdatedAt, nullableBytes(expected.ConfigPayload))
	if err != nil {
		return false, fmt.Errorf("database: failed to update trigger %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("database: failed to update trigger %s: %w", id, err)
	}
	return n == 1, nil
}

// Compile-time assertion that DatabaseTriggerStore offers schedule claims.
var _ business.TriggerScheduleClaimer = (*DatabaseTriggerStore)(nil)

const (
	// FOR KEY SHARE makes a claim and a delete of the trigger wait for each other: the
	// claim then finds no trigger, or the delete finds the claim.
	claimScheduleDue = `
		INSERT INTO cfgms_trigger_schedule_claims (trigger_id, claimed_through_us)
		SELECT id, $2::bigint FROM cfgms_triggers WHERE id = $1 FOR KEY SHARE
		ON CONFLICT (trigger_id) DO UPDATE SET claimed_through_us = excluded.claimed_through_us
		WHERE cfgms_trigger_schedule_claims.claimed_through_us < $3`
	readScheduleClaim = `SELECT claimed_through_us FROM cfgms_trigger_schedule_claims WHERE trigger_id = $1`
)

// ClaimScheduleDue implements business.TriggerScheduleClaimer: one upsert that applies
// only while the trigger exists and the stored claim is before due.
func (s *DatabaseTriggerStore) ClaimScheduleDue(ctx context.Context, triggerID string, due, through time.Time) (bool, time.Time, error) {
	claimed, claimedThrough, err := sqlstore.ClaimThrough(ctx, s.db, claimScheduleDue, readScheduleClaim, triggerID, due, through)
	if err != nil {
		return false, time.Time{}, fmt.Errorf("database: %w", err)
	}
	return claimed, claimedThrough, nil
}

// triggerWriteArgs is the values of the columns a write of record sets, other than its
// identity and timestamps, in the order both StoreTrigger and StoreTriggerIfUnchanged
// name them.
func triggerWriteArgs(record *business.TriggerRecord, methodJSON []byte) []interface{} {
	return []interface{}{
		record.TenantID,
		record.Name,
		record.Type,
		record.Status,
		record.WorkflowName,
		record.WebhookPath,
		methodJSON,
		nullableString(record.BearerTokenRef),
		nullableString(record.HMACSecretRef),
		nullableString(record.APICredentialRef),
		nullableString(record.BasicUsernameRef),
		nullableString(record.BasicCredentialRef),
		nullableBytes(record.ConfigPayload),
	}
}

// StoreTriggerIfUnchanged writes the whole of an existing trigger record while its stored
// updated_at still equals expectedUpdatedAt (business.TriggerConditionalStorer). It is
// one UPDATE, so the compare and the write are atomic; the record is never created and
// its stored created_at is kept. The new updated_at is the later of now and the stored
// value plus one microsecond (business.NextTriggerUpdatedAt, applied in SQL as in
// StoreTrigger). On success record.UpdatedAt and record.CreatedAt carry the stored values.
func (s *DatabaseTriggerStore) StoreTriggerIfUnchanged(ctx context.Context, record *business.TriggerRecord, expectedUpdatedAt time.Time) (bool, error) {
	if record == nil {
		return false, fmt.Errorf("database: trigger record cannot be nil")
	}
	methodJSON, err := writableTrigger(record)
	if err != nil {
		return false, err
	}
	args := append(triggerWriteArgs(record, methodJSON), time.Now().UTC(), record.ID, expectedUpdatedAt)
	var updatedAt, createdAt time.Time
	// The GREATEST step matches business.TriggerUpdatedAtStep.
	err = s.db.QueryRowContext(ctx, `
		UPDATE cfgms_triggers SET
			tenant_id = $1, name = $2, type = $3, status = $4, workflow_name = $5,
			webhook_path = $6, webhook_method = $7,
			bearer_token_ref = $8, hmac_secret_ref = $9, apikey_ref = $10,
			basic_username_ref = $11, basic_password_ref = $12,
			config_payload = $13,
			updated_at = GREATEST($14::timestamptz, updated_at + interval '1 microsecond')
		WHERE id = $15 AND updated_at = $16
		RETURNING updated_at, created_at`, args...,
	).Scan(&updatedAt, &createdAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("database: failed to store trigger %s: %w", record.ID, err)
	}
	record.UpdatedAt, record.CreatedAt = updatedAt.UTC(), createdAt.UTC()
	return true, nil
}

// DatabaseTriggerStore implements business.TriggerStore using PostgreSQL.
type DatabaseTriggerStore struct {
	db *sql.DB
}

// NewDatabaseTriggerStore opens a pooled Postgres connection, initialises
// the schema, and returns a ready-to-use TriggerStore.
func NewDatabaseTriggerStore(db *sql.DB, config map[string]interface{}) (*DatabaseTriggerStore, error) {
	store := &DatabaseTriggerStore{db: db}
	if err := store.initSchema(); err != nil {
		return nil, fmt.Errorf("database: failed to initialise trigger schema: %w", err)
	}
	return store, nil

}

func (s *DatabaseTriggerStore) initSchema() error {
	ctx := context.Background()
	const lockID = 16925001 // advisory lock ID unique to cfgms_triggers schema
	if _, err := s.db.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return fmt.Errorf("database: failed to acquire trigger schema lock: %w", err)
	}
	defer func() { _, _ = s.db.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockID) }()
	if err := NewDatabaseSchemas().CreateTriggersTable(ctx, s.db); err != nil {
		return err
	}
	return NewDatabaseSchemas().CreateTriggerScheduleClaimsTable(ctx, s.db)
}

// Close releases the database connection.
// Close is a no-op: the underlying connection pool is owned and closed by
// DatabaseProvider, not by individual stores (ADR-031 Decision 6).
func (s *DatabaseTriggerStore) Close() error {
	return nil
}

// StoreTrigger creates or updates a trigger record using upsert semantics.
// The record must have non-empty ID and TenantID. The upsert stores an updated_at later
// than the one it replaces (business.NextTriggerUpdatedAt, applied atomically in SQL) and
// record.UpdatedAt is set to the stored value.
func (s *DatabaseTriggerStore) StoreTrigger(ctx context.Context, record *business.TriggerRecord) error {
	if record == nil {
		return fmt.Errorf("database: trigger record cannot be nil")
	}
	methodJSON, err := writableTrigger(record)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	if record.CreatedAt.IsZero() {
		record.CreatedAt = now
	}

	// The GREATEST step matches business.TriggerUpdatedAtStep.
	var stored time.Time
	args := append([]interface{}{record.ID, record.CreatedAt, now}, triggerWriteArgs(record, methodJSON)...)
	err = s.db.QueryRowContext(ctx, dbTriggerInsert+`
		ON CONFLICT (id) DO UPDATE SET
			tenant_id          = EXCLUDED.tenant_id,
			name               = EXCLUDED.name,
			type               = EXCLUDED.type,
			status             = EXCLUDED.status,
			workflow_name      = EXCLUDED.workflow_name,
			updated_at         = GREATEST(EXCLUDED.updated_at, cfgms_triggers.updated_at + interval '1 microsecond'),
			webhook_path       = EXCLUDED.webhook_path,
			webhook_method     = EXCLUDED.webhook_method,
			bearer_token_ref   = EXCLUDED.bearer_token_ref,
			hmac_secret_ref    = EXCLUDED.hmac_secret_ref,
			apikey_ref         = EXCLUDED.apikey_ref,
			basic_username_ref = EXCLUDED.basic_username_ref,
			basic_password_ref = EXCLUDED.basic_password_ref,
			config_payload     = EXCLUDED.config_payload
		RETURNING updated_at`, args...,
	).Scan(&stored)
	if err != nil {
		return fmt.Errorf("database: failed to store trigger %s: %w", record.ID, err)
	}
	record.UpdatedAt = stored.UTC()
	return nil
}

// dbTriggerInsert is the insert of a whole record: id, created_at, updated_at, then
// triggerWriteArgs.
const dbTriggerInsert = `
		INSERT INTO cfgms_triggers
			(id, created_at, updated_at,
			 tenant_id, name, type, status, workflow_name,
			 webhook_path, webhook_method,
			 bearer_token_ref, hmac_secret_ref, apikey_ref, basic_username_ref, basic_password_ref,
			 config_payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`

// writableTrigger checks that a non-nil record may be written (non-empty ID and
// TenantID) and returns its webhook methods as JSON.
func writableTrigger(record *business.TriggerRecord) ([]byte, error) {
	if record.ID == "" {
		return nil, fmt.Errorf("database: trigger ID is required")
	}
	if record.TenantID == "" {
		return nil, fmt.Errorf("database: trigger TenantID is required")
	}
	methodJSON, err := json.Marshal(record.WebhookMethod)
	if err != nil {
		return nil, fmt.Errorf("database: failed to marshal webhook_method for trigger %s: %w", record.ID, err)
	}
	return methodJSON, nil
}

// Compile-time assertion that DatabaseTriggerStore offers the insert-only create.
var _ business.TriggerInserter = (*DatabaseTriggerStore)(nil)

// InsertTrigger creates record only when no trigger with its ID exists, in any tenant
// (business.TriggerInserter): one INSERT ... ON CONFLICT (id) DO NOTHING, so an existing
// record is never replaced and an existing ID returns false with a nil error. created_at
// is the record's, or now when zero; updated_at is now. On success record.CreatedAt and
// record.UpdatedAt carry the stored values.
func (s *DatabaseTriggerStore) InsertTrigger(ctx context.Context, record *business.TriggerRecord) (bool, error) {
	if record == nil {
		return false, fmt.Errorf("database: trigger record cannot be nil")
	}
	methodJSON, err := writableTrigger(record)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC()
	createdAt := record.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	args := append([]interface{}{record.ID, createdAt, now}, triggerWriteArgs(record, methodJSON)...)
	var updatedAt, storedCreated time.Time
	err = s.db.QueryRowContext(ctx, dbTriggerInsert+`
		ON CONFLICT (id) DO NOTHING
		RETURNING updated_at, created_at`, args...).Scan(&updatedAt, &storedCreated)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("database: failed to insert trigger %s: %w", record.ID, err)
	}
	record.UpdatedAt, record.CreatedAt = updatedAt.UTC(), storedCreated.UTC()
	return true, nil
}

// GetTrigger retrieves a trigger by ID. Returns ErrTriggerNotFound when absent.
func (s *DatabaseTriggerStore) GetTrigger(ctx context.Context, id string) (*business.TriggerRecord, error) {
	if id == "" {
		return nil, fmt.Errorf("database: trigger ID is required")
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, name, type, status, workflow_name,
		       created_at, updated_at,
		       webhook_path, webhook_method,
		       bearer_token_ref, hmac_secret_ref, apikey_ref, basic_username_ref, basic_password_ref,
		       config_payload
		FROM cfgms_triggers WHERE id = $1`, id)
	return scanDBTriggerRow(row)
}

// DeleteTrigger removes a trigger by ID. Returns ErrTriggerNotFound when absent.
func (s *DatabaseTriggerStore) DeleteTrigger(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("database: trigger ID is required")
	}
	found, err := sqlstore.DeleteWithClaim(ctx, s.db,
		`DELETE FROM cfgms_triggers WHERE id = $1`, `DELETE FROM cfgms_trigger_schedule_claims WHERE trigger_id = $1`, id)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if !found {
		return business.ErrTriggerNotFound
	}
	return nil
}

// ListTriggers returns triggers matching the filter, ordered by created_at descending.
// An empty filter returns all triggers.
func (s *DatabaseTriggerStore) ListTriggers(ctx context.Context, filter business.TriggerStoreFilter) ([]*business.TriggerRecord, error) {
	query := `
		SELECT id, tenant_id, name, type, status, workflow_name,
		       created_at, updated_at,
		       webhook_path, webhook_method,
		       bearer_token_ref, hmac_secret_ref, apikey_ref, basic_username_ref, basic_password_ref,
		       config_payload
		FROM cfgms_triggers WHERE 1=1`

	var args []interface{}
	argN := 0

	if filter.TenantID != "" {
		argN++
		query += fmt.Sprintf(" AND tenant_id = $%d", argN)
		args = append(args, filter.TenantID)
	}
	if filter.Type != "" {
		argN++
		query += fmt.Sprintf(" AND type = $%d", argN)
		args = append(args, filter.Type)
	}
	if filter.Status != "" {
		argN++
		query += fmt.Sprintf(" AND status = $%d", argN)
		args = append(args, filter.Status)
	}

	query += " ORDER BY created_at DESC"

	if filter.Limit > 0 {
		argN++
		// #nosec G202 -- only the generated placeholder index is formatted; values are bound parameters
		query += fmt.Sprintf(" LIMIT $%d", argN)
		args = append(args, filter.Limit)
		if filter.Offset > 0 {
			argN++
			// #nosec G202 -- only the generated placeholder index is formatted; values are bound parameters
			query += fmt.Sprintf(" OFFSET $%d", argN)
			args = append(args, filter.Offset)
		}
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("database: failed to list triggers: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var records []*business.TriggerRecord
	for rows.Next() {
		rec, err := scanDBTriggerRowsNext(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, rows.Err()
}

// scanDBTriggerRow scans a *sql.Row into a TriggerRecord.
func scanDBTriggerRow(row *sql.Row) (*business.TriggerRecord, error) {
	var rec business.TriggerRecord
	var methodJSON []byte
	var payload []byte
	var bearerRef, hmacRef, apikeyRef, basicUser, basicPass sql.NullString

	err := row.Scan(
		&rec.ID,
		&rec.TenantID,
		&rec.Name,
		&rec.Type,
		&rec.Status,
		&rec.WorkflowName,
		&rec.CreatedAt,
		&rec.UpdatedAt,
		&rec.WebhookPath,
		&methodJSON,
		&bearerRef,
		&hmacRef,
		&apikeyRef,
		&basicUser,
		&basicPass,
		&payload,
	)
	if err == sql.ErrNoRows {
		return nil, business.ErrTriggerNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("database: failed to scan trigger: %w", err)
	}
	return populateDBTrigger(&rec, methodJSON, payload, bearerRef, hmacRef, apikeyRef, basicUser, basicPass)
}

// scanDBTriggerRowsNext scans the current row from *sql.Rows into a TriggerRecord.
func scanDBTriggerRowsNext(rows *sql.Rows) (*business.TriggerRecord, error) {
	var rec business.TriggerRecord
	var methodJSON []byte
	var payload []byte
	var bearerRef, hmacRef, apikeyRef, basicUser, basicPass sql.NullString

	if err := rows.Scan(
		&rec.ID,
		&rec.TenantID,
		&rec.Name,
		&rec.Type,
		&rec.Status,
		&rec.WorkflowName,
		&rec.CreatedAt,
		&rec.UpdatedAt,
		&rec.WebhookPath,
		&methodJSON,
		&bearerRef,
		&hmacRef,
		&apikeyRef,
		&basicUser,
		&basicPass,
		&payload,
	); err != nil {
		return nil, fmt.Errorf("database: failed to scan trigger row: %w", err)
	}
	return populateDBTrigger(&rec, methodJSON, payload, bearerRef, hmacRef, apikeyRef, basicUser, basicPass)
}

// populateDBTrigger fills webhook_method, times, and nullable ref fields from
// their raw DB representations.
func populateDBTrigger(
	rec *business.TriggerRecord,
	methodJSON, payload []byte,
	bearerRef, hmacRef, apikeyRef, basicUser, basicPass sql.NullString,
) (*business.TriggerRecord, error) {
	rec.CreatedAt = rec.CreatedAt.UTC()
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	rec.ConfigPayload = payload

	rec.BearerTokenRef = bearerRef.String
	rec.HMACSecretRef = hmacRef.String
	rec.APICredentialRef = apikeyRef.String
	rec.BasicUsernameRef = basicUser.String
	rec.BasicCredentialRef = basicPass.String

	if len(methodJSON) > 0 {
		if err := json.Unmarshal(methodJSON, &rec.WebhookMethod); err != nil {
			return nil, fmt.Errorf("database: failed to unmarshal webhook_method for trigger %s: %w", rec.ID, err)
		}
	}
	return rec, nil
}

// nullableString converts an empty string to nil so that credential reference
// fields are stored as SQL NULL rather than an empty string — avoids the
// empty-string-vs-NULL defect class identified in the database provider (#3127).
func nullableString(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// nullableBytes converts a nil or empty byte slice to nil for SQL NULL storage.
func nullableBytes(b []byte) interface{} {
	if len(b) == 0 {
		return nil
	}
	return b
}

// Compile-time assertion that DatabaseTriggerStore can move to encrypted configurations.
var _ business.TriggerConfigUpgradeStore = (*DatabaseTriggerStore)(nil)

// SealedConfigAllowed implements business.TriggerConfigUpgradeStore.
func (s *DatabaseTriggerStore) SealedConfigAllowed(ctx context.Context) (bool, error) {
	return sealedFormatsAllowed(ctx, s.db, sealedTriggerReaderVersion)
}

// AllowSealedConfig implements business.TriggerConfigUpgradeStore.
func (s *DatabaseTriggerStore) AllowSealedConfig(ctx context.Context) (bool, error) {
	return allowSealedFormats(ctx, s.db, sealedTriggerReaderVersion)
}

// ListUnsealedConfigs implements business.TriggerConfigUpgradeStore.
func (s *DatabaseTriggerStore) ListUnsealedConfigs(ctx context.Context, afterTriggerID string, limit int) ([]business.TriggerConfig, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, config_payload FROM cfgms_triggers
		WHERE id > $1 AND length(config_payload) > 0
		  AND substring(config_payload FROM 1 FOR length($3::bytea)) <> $3::bytea
		ORDER BY id LIMIT $2`, afterTriggerID, limit, []byte(business.SealedTriggerConfigPrefix))
	if err != nil {
		return nil, fmt.Errorf("database: list trigger configurations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var configs []business.TriggerConfig
	for rows.Next() {
		var c business.TriggerConfig
		if err := rows.Scan(&c.TriggerID, &c.Payload); err != nil {
			return nil, fmt.Errorf("database: scan trigger configuration: %w", err)
		}
		configs = append(configs, c)
	}
	return configs, rows.Err()
}

// ReplaceConfig implements business.TriggerConfigUpgradeStore.
func (s *DatabaseTriggerStore) ReplaceConfig(ctx context.Context, triggerID string, old, sealed []byte) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE cfgms_triggers SET config_payload = $3
		WHERE id = $1 AND config_payload = $2`, triggerID, old, sealed); err != nil {
		return fmt.Errorf("database: replace trigger configuration: %w", err)
	}
	return nil
}
