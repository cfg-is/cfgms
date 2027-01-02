// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package sqlite provides schema management for the SQLite storage provider
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// currentSchemaVersion is the version recordSchemaVersion writes. Version 7 records that
// a database that an earlier version wrote was marked for compaction once. An earlier
// version has fewer or no triggers on workflow_executions (executionEraseTriggersDDL), so
// a payload that was changed or deleted may have left bytes in the file without a mark.
const currentSchemaVersion = 7

// tableExists reports whether the named table is present in the SQLite catalog.
func tableExists(ctx context.Context, db *sql.DB, name string) (bool, error) {
	var count int
	err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name,
	).Scan(&count)
	return count > 0, err
}

// columnExists reports whether the named column is present in the named table.
// SQLite PRAGMA statements do not support parameter binding, so the caller
// must pass only hard-coded, trusted table/column names — never user input.
func columnExists(ctx context.Context, db *sql.DB, table, column string) (found bool, retErr error) {
	// #nosec G202 -- PRAGMA does not support ? binding; caller passes only literals.
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return false, err
	}
	defer func() {
		if err := rows.Close(); err != nil && retErr == nil {
			retErr = err
		}
	}()
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dfltValue sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dfltValue, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// backfillAuditEntries adds sequence_number and previous_checksum to a
// pre-existing audit_entries table that was created without those columns.
// Fresh databases (table absent) are skipped. Column-existence is checked
// via PRAGMA before each ALTER TABLE so the pass is fully idempotent without
// relying on driver-specific error message text.
func backfillAuditEntries(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "audit_entries")
	if err != nil {
		return fmt.Errorf("sqlite: back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	type col struct {
		name string
		ddl  string
	}
	for _, c := range []col{
		{"sequence_number", `ALTER TABLE audit_entries ADD COLUMN sequence_number   INTEGER NOT NULL DEFAULT 0`},
		{"previous_checksum", `ALTER TABLE audit_entries ADD COLUMN previous_checksum TEXT    NOT NULL DEFAULT ''`},
	} {
		present, err := columnExists(ctx, db, "audit_entries", c.name)
		if err != nil {
			return fmt.Errorf("sqlite: back-fill column probe failed (%s): %w", c.name, err)
		}
		if present {
			continue
		}
		if _, err := db.ExecContext(ctx, c.ddl); err != nil {
			return fmt.Errorf("sqlite: audit_entries back-fill failed: %w\nSQL: %s", err, c.ddl)
		}
	}
	return nil
}

// backfillPushRecords adds the authorized-target and crossing-boundary columns to a
// pre-existing push_records table. A row written before the first column existed reads
// back with no targets, so a pending push is failed on resume. A row written before the
// second reads back with an unknown crossing boundary, so it is not delivered below root
// after the request. Idempotent.
func backfillPushRecords(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "push_records")
	if err != nil {
		return fmt.Errorf("sqlite: push record back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	for _, c := range [][2]string{
		{"target_steward_ids", `ALTER TABLE push_records ADD COLUMN target_steward_ids TEXT NOT NULL DEFAULT ''`},
		{"crossing_boundary", `ALTER TABLE push_records ADD COLUMN crossing_boundary TEXT NOT NULL DEFAULT ''`},
	} {
		column, ddl := c[0], c[1]
		present, err := columnExists(ctx, db, "push_records", column)
		if err != nil {
			return fmt.Errorf("sqlite: push record back-fill column probe failed (%s): %w", column, err)
		}
		if present {
			continue
		}
		if _, err := db.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("sqlite: push_records back-fill failed: %w\nSQL: %s", err, ddl)
		}
	}
	return nil
}

// backfillTenantCrossings adds the reason-category and approval columns to a
// pre-existing tenant_crossings table (existing rows read back as approved with an
// empty category) and clears the principal on grant rows, which name none. Idempotent.
func backfillTenantCrossings(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "tenant_crossings")
	if err != nil {
		return fmt.Errorf("sqlite: tenant crossing back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	type col struct {
		name string
		ddl  string
	}
	for _, c := range []col{
		{"reason_category", `ALTER TABLE tenant_crossings ADD COLUMN reason_category TEXT NOT NULL DEFAULT ''`},
		{"approval_state", `ALTER TABLE tenant_crossings ADD COLUMN approval_state TEXT NOT NULL DEFAULT 'approved'`},
		{"approved_by", `ALTER TABLE tenant_crossings ADD COLUMN approved_by TEXT NOT NULL DEFAULT ''`},
		{"approved_at", `ALTER TABLE tenant_crossings ADD COLUMN approved_at TEXT`},
		{"expiry_recorded_at", `ALTER TABLE tenant_crossings ADD COLUMN expiry_recorded_at TEXT`},
	} {
		present, err := columnExists(ctx, db, "tenant_crossings", c.name)
		if err != nil {
			return fmt.Errorf("sqlite: tenant crossing back-fill column probe failed (%s): %w", c.name, err)
		}
		if present {
			continue
		}
		if _, err := db.ExecContext(ctx, c.ddl); err != nil {
			return fmt.Errorf("sqlite: tenant_crossings back-fill failed: %w\nSQL: %s", err, c.ddl)
		}
		if c.name == "expiry_recorded_at" {
			// Clean break: crossings already expired when the column is added are marked
			// recorded so the first expiry sweep does not flood the audit log with history.
			if _, err := db.ExecContext(ctx, `UPDATE tenant_crossings SET expiry_recorded_at = expires_at WHERE revoked_at IS NULL AND expires_at <= ?`, formatTime(nowUTC())); err != nil {
				return fmt.Errorf("sqlite: tenant_crossings expiry mark failed: %w", err)
			}
		}
	}
	// Probe first: an UPDATE needs the write lock even when it changes no rows, which
	// made a second process opening an already-migrated database fail with SQLITE_BUSY.
	var needsClear int
	err = db.QueryRowContext(ctx, `SELECT 1 FROM tenant_crossings WHERE kind = 'grant' AND principal_id <> '' LIMIT 1`).Scan(&needsClear)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("sqlite: tenant_crossings grant principal probe failed: %w", err)
	}
	if err := retryOnBusy(ctx, func() error {
		return execImmediate(ctx, db, `UPDATE tenant_crossings SET principal_id = '' WHERE kind = 'grant' AND principal_id <> ''`)
	}); err != nil {
		return fmt.Errorf("sqlite: tenant_crossings grant principal clear failed: %w", err)
	}
	return nil
}

// execImmediate runs one statement inside a BEGIN IMMEDIATE transaction on a dedicated
// connection, so the write lock is taken up front (modernc.org/sqlite does not always
// honour busy_timeout for a lock upgrade inside a deferred transaction).
func execImmediate(ctx context.Context, db *sql.DB, query string, args ...any) error {
	return sqlitefile.InImmediateTx(ctx, db, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, query, args...)
		return err
	})
}

// backfillStewardColumns adds the four registration-refresh identity columns and
// the tenant_id column to a pre-existing stewards table created without them
// (Issue #2093 ADR-010; Issue #2341 tenant-move). Fresh databases (table absent)
// are skipped. Column-existence is checked via PRAGMA before each ALTER TABLE
// so the pass is fully idempotent.
func backfillStewardColumns(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "stewards")
	if err != nil {
		return fmt.Errorf("sqlite: steward back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	return addMissingColumns(ctx, db, "stewards", []columnDDL{
		{"device_id", `ALTER TABLE stewards ADD COLUMN device_id TEXT NOT NULL DEFAULT ''`},
		{"identity_key_pub", `ALTER TABLE stewards ADD COLUMN identity_key_pub BLOB NOT NULL DEFAULT ''`},
		{"key_protection_level", `ALTER TABLE stewards ADD COLUMN key_protection_level TEXT NOT NULL DEFAULT ''`},
		{"key_algorithm", `ALTER TABLE stewards ADD COLUMN key_algorithm TEXT NOT NULL DEFAULT ''`},
		{"last_provenance_json", `ALTER TABLE stewards ADD COLUMN last_provenance_json TEXT NOT NULL DEFAULT ''`},
		{"tenant_id", `ALTER TABLE stewards ADD COLUMN tenant_id TEXT NOT NULL DEFAULT ''`},
		{"hidden", `ALTER TABLE stewards ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0`},
		{"health_reasons", `ALTER TABLE stewards ADD COLUMN health_reasons TEXT NOT NULL DEFAULT ''`},
		{"capabilities", `ALTER TABLE stewards ADD COLUMN capabilities TEXT NOT NULL DEFAULT ''`},
		{"launcher_version", `ALTER TABLE stewards ADD COLUMN launcher_version TEXT NOT NULL DEFAULT ''`},
		{"launcher_sha256", `ALTER TABLE stewards ADD COLUMN launcher_sha256 TEXT NOT NULL DEFAULT ''`},
		{"launcher_change_state", `ALTER TABLE stewards ADD COLUMN launcher_change_state TEXT NOT NULL DEFAULT ''`},
		{"launcher_change_version", `ALTER TABLE stewards ADD COLUMN launcher_change_version TEXT NOT NULL DEFAULT ''`},
		{"launcher_declared_version", `ALTER TABLE stewards ADD COLUMN launcher_declared_version TEXT NOT NULL DEFAULT ''`},
		{"launcher_placement_state", `ALTER TABLE stewards ADD COLUMN launcher_placement_state TEXT NOT NULL DEFAULT ''`},
		{"launcher_placement_error", `ALTER TABLE stewards ADD COLUMN launcher_placement_error TEXT NOT NULL DEFAULT ''`},
		{"last_run", `ALTER TABLE stewards ADD COLUMN last_run TEXT NOT NULL DEFAULT ''`},
		{"removal", `ALTER TABLE stewards ADD COLUMN removal TEXT NOT NULL DEFAULT ''`},
	})
}

// backfillRoleQueryColumns adds rbac_roles.query_set_id and query_limit to a
// database created without them. Existing rows get the defaults, and an earlier
// version, which does not name the columns, still opens and writes the table.
func backfillRoleQueryColumns(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "rbac_roles")
	if err != nil {
		return fmt.Errorf("sqlite: role back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	return addMissingColumns(ctx, db, "rbac_roles", []columnDDL{
		{"query_set_id", `ALTER TABLE rbac_roles ADD COLUMN query_set_id TEXT NOT NULL DEFAULT 'minimal-technician'`},
		{"query_limit", `ALTER TABLE rbac_roles ADD COLUMN query_limit INTEGER NOT NULL DEFAULT 60`},
	})
}

// backfillSubjectQuerySetColumn adds rbac_subjects.query_set_id to a database
// created without it. Existing rows get no own set.
func backfillSubjectQuerySetColumn(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "rbac_subjects")
	if err != nil {
		return fmt.Errorf("sqlite: subject back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	return addMissingColumns(ctx, db, "rbac_subjects", []columnDDL{
		{"query_set_id", `ALTER TABLE rbac_subjects ADD COLUMN query_set_id TEXT NOT NULL DEFAULT ''`},
	})
}

// backfillQuerySetOpenings adds rbac_query_sets.openings to a database created
// without it. Existing rows get no opening, and an earlier version, which does not
// name the column, still opens and writes the table.
func backfillQuerySetOpenings(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "rbac_query_sets")
	if err != nil {
		return fmt.Errorf("sqlite: query set back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	return addMissingColumns(ctx, db, "rbac_query_sets", []columnDDL{
		{"openings", `ALTER TABLE rbac_query_sets ADD COLUMN openings TEXT NOT NULL DEFAULT '[]'`},
	})
}

// columnDDL names a column and the ALTER TABLE statement that adds it.
type columnDDL struct {
	name string
	ddl  string
}

// addMissingColumns runs each ALTER TABLE whose column is absent from table.
// Column existence is checked via PRAGMA first, so the pass is idempotent.
func addMissingColumns(ctx context.Context, db *sql.DB, table string, cols []columnDDL) error {
	for _, c := range cols {
		present, err := columnExists(ctx, db, table, c.name)
		if err != nil {
			return fmt.Errorf("sqlite: %s back-fill column probe failed (%s): %w", table, c.name, err)
		}
		if present {
			continue
		}
		if _, err := db.ExecContext(ctx, c.ddl); err != nil {
			return fmt.Errorf("sqlite: %s back-fill failed: %w\nSQL: %s", table, err, c.ddl)
		}
	}
	return nil
}

// backfillNodeRegistryColumns adds the version and started_at columns to a
// pre-existing cfgms_node_registry table created without them. Fresh databases
// (table absent) are skipped. Rows written by an older build keep an empty
// value until the node's next registration refresh.
func backfillNodeRegistryColumns(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "cfgms_node_registry")
	if err != nil {
		return fmt.Errorf("sqlite: node registry back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	type col struct {
		name string
		ddl  string
	}
	for _, c := range []col{
		{"version", `ALTER TABLE cfgms_node_registry ADD COLUMN version TEXT NOT NULL DEFAULT ''`},
		{"started_at", `ALTER TABLE cfgms_node_registry ADD COLUMN started_at TEXT NOT NULL DEFAULT ''`},
	} {
		present, err := columnExists(ctx, db, "cfgms_node_registry", c.name)
		if err != nil {
			return fmt.Errorf("sqlite: node registry back-fill column probe failed (%s): %w", c.name, err)
		}
		if present {
			continue
		}
		if _, err := db.ExecContext(ctx, c.ddl); err != nil {
			return fmt.Errorf("sqlite: node registry back-fill failed: %w\nSQL: %s", err, c.ddl)
		}
	}
	return nil
}

// backfillSessionTokenRecords adds the device-continuity columns to a pre-existing
// session_token_records table (Issue #2788). Fresh databases (table absent) are skipped.
// Column-existence is checked via PRAGMA before each ALTER TABLE so the pass is idempotent.
//
// The assurance column defaults to 1 (AssuranceBasic) because every pre-existing row
// in session_token_records belongs to a human session (mTLS admin or web session) —
// API-key principals never write to this table.
func backfillSessionTokenRecords(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "session_token_records")
	if err != nil {
		return fmt.Errorf("sqlite: session_token_records back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	return addMissingColumns(ctx, db, "session_token_records", []columnDDL{
		{"assurance", `ALTER TABLE session_token_records ADD COLUMN assurance      INTEGER NOT NULL DEFAULT 1`},
		{"bound_ip", `ALTER TABLE session_token_records ADD COLUMN bound_ip       TEXT    NOT NULL DEFAULT ''`},
		{"last_proven_at", `ALTER TABLE session_token_records ADD COLUMN last_proven_at TEXT`},
		{"credential_id", `ALTER TABLE session_token_records ADD COLUMN credential_id  BLOB`},
		{"login_credential_id", `ALTER TABLE session_token_records ADD COLUMN login_credential_id BLOB`},
		{"root_scoped", `ALTER TABLE session_token_records ADD COLUMN root_scoped    INTEGER NOT NULL DEFAULT 0`},
		{"channel", `ALTER TABLE session_token_records ADD COLUMN channel         TEXT    NOT NULL DEFAULT ''`},
		// Issue #6321: hex SHA-256 of the web session's CSRF token; '' when none is bound.
		{"csrf_token_hash", `ALTER TABLE session_token_records ADD COLUMN csrf_token_hash TEXT    NOT NULL DEFAULT ''`},
		// Issue #6648: device key binding, set once at issuance; '' when the session is not bound.
		{"key_thumbprint", `ALTER TABLE session_token_records ADD COLUMN key_thumbprint TEXT    NOT NULL DEFAULT ''`},
		{"key_algorithm", `ALTER TABLE session_token_records ADD COLUMN key_algorithm  TEXT    NOT NULL DEFAULT ''`},
	})
}

// backfillRegistrationTokenID adds the `id` UUID column to a pre-existing
// registration_tokens table and assigns a UUID to every row that lacks one
// (Issue #2970 — stable non-secret identifier for web UI). Fresh databases
// (table absent) are skipped. Without the row back-fill, legacy tokens would
// report an empty token_id forever and could never be revoked or deleted from
// the web UI — exactly the tokens most likely to need revoking.
func backfillRegistrationTokenID(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "registration_tokens")
	if err != nil {
		return fmt.Errorf("sqlite: registration_tokens back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	present, err := columnExists(ctx, db, "registration_tokens", "id")
	if err != nil {
		return fmt.Errorf("sqlite: registration_tokens id-column probe failed: %w", err)
	}
	if !present {
		if _, err := db.ExecContext(ctx, `ALTER TABLE registration_tokens ADD COLUMN id TEXT`); err != nil {
			return fmt.Errorf("sqlite: registration_tokens back-fill (id) failed: %w", err)
		}
	}
	if err := assignMissingRegistrationTokenIDs(ctx, db); err != nil {
		return err
	}
	labelPresent, err := columnExists(ctx, db, "registration_tokens", "label")
	if err != nil {
		return fmt.Errorf("sqlite: registration_tokens label-column probe failed: %w", err)
	}
	if !labelPresent {
		// Operator-written label (Issue #4599); existing rows get an empty label.
		if _, err := db.ExecContext(ctx, `ALTER TABLE registration_tokens ADD COLUMN label TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("sqlite: registration_tokens back-fill (label) failed: %w", err)
		}
	}
	return nil
}

// assignMissingRegistrationTokenIDs gives every registration_tokens row without an id
// a freshly generated UUID. Idempotent: matches no rows once every row has an id.
func assignMissingRegistrationTokenIDs(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx,
		`SELECT token FROM registration_tokens WHERE id IS NULL OR id = ''`)
	if err != nil {
		return fmt.Errorf("sqlite: registration_tokens id back-fill query failed: %w", err)
	}
	var tokensMissingID []string
	for rows.Next() {
		var tokenStr string
		if err := rows.Scan(&tokenStr); err != nil {
			_ = rows.Close()
			return fmt.Errorf("sqlite: registration_tokens id back-fill scan failed: %w", err)
		}
		tokensMissingID = append(tokensMissingID, tokenStr)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("sqlite: registration_tokens id back-fill iteration failed: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("sqlite: registration_tokens id back-fill close failed: %w", err)
	}

	for _, tokenStr := range tokensMissingID {
		id, err := generateTokenID()
		if err != nil {
			return fmt.Errorf("sqlite: registration_tokens id generation failed: %w", err)
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE registration_tokens SET id = ? WHERE token = ?`, id, tokenStr); err != nil {
			return fmt.Errorf("sqlite: registration_tokens id back-fill update failed: %w", err)
		}
	}
	return nil
}

// migrateRegistrationTokenClaimKey rebuilds a registration_token_claims table
// that still carries the original `token TEXT PRIMARY KEY`. That key admitted
// one device per token for the lifetime of the token, which silently reverted
// the perennial token model (Issue #1690) — a fleet token could enrol exactly
// one endpoint. The corrected key is (token, claim_id).
//
// Claims are short-lived in-flight admission guards, so the rows are dropped
// rather than copied: any registration still mid-flight retries, and keeping
// them would preserve the very rows that block re-enrolment.
func migrateRegistrationTokenClaimKey(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "registration_token_claims")
	if err != nil {
		return fmt.Errorf("sqlite: registration_token_claims probe failed: %w", err)
	}
	if !exists {
		return nil
	}

	var ddl string
	if err := db.QueryRowContext(ctx,
		`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'registration_token_claims'`,
	).Scan(&ddl); err != nil {
		return fmt.Errorf("sqlite: registration_token_claims DDL probe failed: %w", err)
	}
	if strings.Contains(ddl, "PRIMARY KEY (token, claim_id)") {
		return nil
	}

	if _, err := db.ExecContext(ctx, `DROP TABLE registration_token_claims`); err != nil {
		return fmt.Errorf("sqlite: registration_token_claims migration failed: %w", err)
	}
	return nil
}

// backfillCfgmsPendingRegistrationColumns adds the device-identity columns
// introduced by Issue #3403, plus csr_pem (Issue #3780), key_fingerprint (Issue #4598) and clone_of (Issue #4950), to a pre-existing
// cfgms_pending_registrations table that was created before those columns
// existed. Fresh databases (table absent or already carrying all columns) are
// skipped. Column-existence is checked via PRAGMA before each ALTER TABLE so
// the pass is fully idempotent.
func backfillCfgmsPendingRegistrationColumns(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "cfgms_pending_registrations")
	if err != nil {
		return fmt.Errorf("sqlite: cfgms_pending_registrations back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	type col struct {
		name string
		ddl  string
	}
	for _, c := range []col{
		{"device_id", `ALTER TABLE cfgms_pending_registrations ADD COLUMN device_id            TEXT NOT NULL DEFAULT ''`},
		{"identity_key_pub", `ALTER TABLE cfgms_pending_registrations ADD COLUMN identity_key_pub     BLOB NOT NULL DEFAULT ''`},
		{"key_protection_level", `ALTER TABLE cfgms_pending_registrations ADD COLUMN key_protection_level TEXT NOT NULL DEFAULT ''`},
		{"key_algorithm", `ALTER TABLE cfgms_pending_registrations ADD COLUMN key_algorithm TEXT NOT NULL DEFAULT ''`},
		{"csr_pem", `ALTER TABLE cfgms_pending_registrations ADD COLUMN csr_pem              TEXT NOT NULL DEFAULT ''`},
		{"hostname", `ALTER TABLE cfgms_pending_registrations ADD COLUMN hostname             TEXT NOT NULL DEFAULT ''`},
		{"platform", `ALTER TABLE cfgms_pending_registrations ADD COLUMN platform             TEXT NOT NULL DEFAULT ''`},
		{"key_fingerprint", `ALTER TABLE cfgms_pending_registrations ADD COLUMN key_fingerprint      TEXT NOT NULL DEFAULT ''`},
		{"clone_of", `ALTER TABLE cfgms_pending_registrations ADD COLUMN clone_of             TEXT NOT NULL DEFAULT ''`},
	} {
		present, err := columnExists(ctx, db, "cfgms_pending_registrations", c.name)
		if err != nil {
			return fmt.Errorf("sqlite: cfgms_pending_registrations back-fill column probe failed (%s): %w", c.name, err)
		}
		if present {
			continue
		}
		if _, err := db.ExecContext(ctx, c.ddl); err != nil {
			return fmt.Errorf("sqlite: cfgms_pending_registrations back-fill failed: %w\nSQL: %s", err, c.ddl)
		}
	}
	return nil
}

// backfillPendingRefreshCSR adds the csr_pem column (Issue #3781) to a
// pre-existing pending_refresh_requests table that was created before the
// registration-refresh flow submitted a steward-generated CSR. Fresh databases
// (table absent) are skipped. Column-existence is checked via PRAGMA before the
// ALTER TABLE so the pass is fully idempotent.
func backfillPendingRefreshCSR(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "pending_refresh_requests")
	if err != nil {
		return fmt.Errorf("sqlite: pending_refresh_requests back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	present, err := columnExists(ctx, db, "pending_refresh_requests", "csr_pem")
	if err != nil {
		return fmt.Errorf("sqlite: pending_refresh_requests back-fill column probe failed (csr_pem): %w", err)
	}
	if present {
		return nil
	}
	if _, err := db.ExecContext(ctx,
		`ALTER TABLE pending_refresh_requests ADD COLUMN csr_pem TEXT NOT NULL DEFAULT ''`,
	); err != nil {
		return fmt.Errorf("sqlite: pending_refresh_requests back-fill failed: %w", err)
	}
	return nil
}

// backfillTenantLifecycle adds the ADR-027 Decision 2 suspension provenance
// columns to a pre-existing tenants table that was created without them (migration
// 008). Fresh databases (table absent) are skipped. Column-existence is checked
// via PRAGMA before each ALTER TABLE so the pass is fully idempotent.
func backfillTenantLifecycle(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "tenants")
	if err != nil {
		return fmt.Errorf("sqlite: tenant lifecycle back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	type col struct {
		name string
		ddl  string
	}
	for _, c := range []col{
		{"directly_suspended", `ALTER TABLE tenants ADD COLUMN directly_suspended INTEGER NOT NULL DEFAULT 0`},
		{"cascade_suspended_from", `ALTER TABLE tenants ADD COLUMN cascade_suspended_from TEXT`},
	} {
		present, err := columnExists(ctx, db, "tenants", c.name)
		if err != nil {
			return fmt.Errorf("sqlite: tenant lifecycle back-fill column probe failed (%s): %w", c.name, err)
		}
		if present {
			continue
		}
		if _, err := db.ExecContext(ctx, c.ddl); err != nil {
			return fmt.Errorf("sqlite: tenant lifecycle back-fill failed: %w\nSQL: %s", err, c.ddl)
		}
	}
	return nil
}

// backfillTenantBillingLabel adds the opaque billing_label column to a
// pre-existing tenants table (Issue #4645, ADR-025 Amendment 6 A6.2), fills every
// row that has none with a random label (never derived from any tenant field),
// and adds the unique index. Fresh databases (table absent) are skipped. Idempotent:
// labels that already exist are never changed.
func backfillTenantBillingLabel(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "tenants")
	if err != nil {
		return fmt.Errorf("sqlite: tenant billing label back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	present, err := columnExists(ctx, db, "tenants", "billing_label")
	if err != nil {
		return fmt.Errorf("sqlite: tenant billing label column probe failed: %w", err)
	}
	if !present {
		if _, err := db.ExecContext(ctx, `ALTER TABLE tenants ADD COLUMN billing_label TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("sqlite: tenant billing label back-fill failed: %w", err)
		}
	}

	rows, err := db.QueryContext(ctx, `SELECT id FROM tenants WHERE billing_label = ''`)
	if err != nil {
		return fmt.Errorf("sqlite: tenant billing label back-fill scan failed: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("sqlite: tenant billing label back-fill scan failed: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("sqlite: tenant billing label back-fill scan failed: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("sqlite: tenant billing label back-fill scan failed: %w", err)
	}
	for _, id := range ids {
		label, err := business.NewBillingLabel()
		if err != nil {
			return fmt.Errorf("sqlite: tenant billing label generation failed: %w", err)
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE tenants SET billing_label = ? WHERE id = ? AND billing_label = ''`, label, id,
		); err != nil {
			return fmt.Errorf("sqlite: tenant billing label back-fill failed: %w", err)
		}
	}

	if _, err := db.ExecContext(ctx,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_billing_label ON tenants(billing_label)`,
	); err != nil {
		return fmt.Errorf("sqlite: tenant billing label index failed: %w", err)
	}
	return nil
}

// backfillCommandDeliveryColumns adds the outbox delivery-lifecycle columns to a
// pre-existing commands table (Issue #3757, ADR-031 Decision 2). Fresh databases
// (table absent) are skipped. Column-existence is checked via PRAGMA before each
// ALTER TABLE so the pass is fully idempotent. Pre-existing rows default to
// 'pending': their actual delivery outcome under the retired fire-and-forget
// goroutine is unknown, so pending is the conservative choice — a drain will
// re-attempt rather than silently treat them as delivered.
func backfillCommandDeliveryColumns(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "commands")
	if err != nil {
		return fmt.Errorf("sqlite: command back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	type col struct {
		name string
		ddl  string
	}
	for _, c := range []col{
		{"delivery_status", `ALTER TABLE commands ADD COLUMN delivery_status TEXT NOT NULL DEFAULT 'pending'`},
		{"delivery_detail", `ALTER TABLE commands ADD COLUMN delivery_detail TEXT NOT NULL DEFAULT ''`},
	} {
		present, err := columnExists(ctx, db, "commands", c.name)
		if err != nil {
			return fmt.Errorf("sqlite: command back-fill column probe failed (%s): %w", c.name, err)
		}
		if present {
			continue
		}
		if _, err := db.ExecContext(ctx, c.ddl); err != nil {
			return fmt.Errorf("sqlite: commands back-fill failed: %w\nSQL: %s", err, c.ddl)
		}
	}
	if _, err := db.ExecContext(ctx,
		`CREATE INDEX IF NOT EXISTS idx_commands_steward_delivery ON commands(steward_id, delivery_status)`,
	); err != nil {
		return fmt.Errorf("sqlite: commands delivery index back-fill failed: %w", err)
	}
	return nil
}

// backfillCaseColumns adds the version column (Issue #3895, UpdateCaseCAS) to a
// pre-existing cases table created without it. Fresh databases (table absent)
// are skipped. Column-existence is checked via PRAGMA before the ALTER TABLE so
// the pass is fully idempotent.
func backfillCaseColumns(ctx context.Context, db *sql.DB) error {
	exists, err := tableExists(ctx, db, "cases")
	if err != nil {
		return fmt.Errorf("sqlite: cases back-fill probe failed: %w", err)
	}
	if !exists {
		return nil
	}
	present, err := columnExists(ctx, db, "cases", "version")
	if err != nil {
		return fmt.Errorf("sqlite: cases back-fill column probe failed (version): %w", err)
	}
	if present {
		return nil
	}
	const ddl = `ALTER TABLE cases ADD COLUMN version INTEGER NOT NULL DEFAULT 1`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("sqlite: cases back-fill failed: %w\nSQL: %s", err, ddl)
	}
	return nil
}

// sessionProofIDsDDL creates the one-time proof ID table for device key binding
// (Issue #6648): proof_id is a digest and expires_at the unix-nanosecond time until which
// it counts as used, an integer so that expiry compares numerically. It is not a tenant
// table. There is no index: the primary key serves the reservation and the purge scans
// only the live window.
const sessionProofIDsDDL = `CREATE TABLE IF NOT EXISTS session_proof_ids (
	proof_id   TEXT PRIMARY KEY,
	expires_at INTEGER NOT NULL
)`

// runSchemaBackfills brings the columns of tables created by an earlier version up to
// date. It runs before the CREATE statements of initializeSchema, in this order.
func runSchemaBackfills(ctx context.Context, db *sql.DB) error {
	backfills := []func(context.Context, *sql.DB) error{
		backfillAuditEntries,
		backfillStewardColumns,
		backfillTenantCrossings,
		backfillPushRecords,
		backfillNodeRegistryColumns,
		backfillSessionTokenRecords,
		migrateRegistrationTokenClaimKey,
		backfillRegistrationTokenID,
		backfillTenantLifecycle,
		backfillTenantBillingLabel,
		backfillCfgmsPendingRegistrationColumns,
		backfillCaseColumns,
		backfillCommandDeliveryColumns,
		backfillPendingRefreshCSR,
		backfillRoleQueryColumns,
		backfillSubjectQuerySetColumn,
		backfillQuerySetOpenings,
	}
	for _, backfill := range backfills {
		if err := backfill(ctx, db); err != nil {
			return err
		}
	}
	return nil
}

// initializeSchema creates all tables and tracks schema version.
// It is safe to call multiple times (all statements use IF NOT EXISTS).
// All DDL statements and the version record run in a single transaction to reduce WAL
// write cycles — particularly important on Windows where each individual
// transaction requires a full file-lock round-trip via the WAL SHM mechanism.
func initializeSchema(ctx context.Context, db *sql.DB) error {
	if err := runSchemaBackfills(ctx, db); err != nil {
		return err
	}

	statements := []string{
		// Schema version tracking
		`CREATE TABLE IF NOT EXISTS schema_version (
			id       INTEGER PRIMARY KEY,
			version  INTEGER NOT NULL,
			applied_at TEXT NOT NULL
		)`,

		// Tenants — directly_suspended and cascade_suspended_from added in migration 008
		// (ADR-027 Decision 2). Pre-existing deployments receive these columns via
		// backfillTenantLifecycle() above; fresh deployments get them from CREATE TABLE.
		`CREATE TABLE IF NOT EXISTS tenants (
			id                    TEXT PRIMARY KEY,
			name                  TEXT NOT NULL,
			description           TEXT NOT NULL DEFAULT '',
			parent_id             TEXT,
			metadata              TEXT NOT NULL DEFAULT '{}',
			status                TEXT NOT NULL DEFAULT 'active',
			directly_suspended    INTEGER NOT NULL DEFAULT 0,
			cascade_suspended_from TEXT,
			billing_label         TEXT NOT NULL DEFAULT '',
			created_at            TEXT NOT NULL,
			updated_at            TEXT NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_billing_label ON tenants(billing_label)`,
		`CREATE INDEX IF NOT EXISTS idx_tenants_parent_id  ON tenants(parent_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tenants_status      ON tenants(status)`,
		`CREATE INDEX IF NOT EXISTS idx_tenants_name        ON tenants(name)`,

		// Pending-deletion pipeline (ADR-027 Decisions 3-4, Issue #3182).
		`CREATE TABLE IF NOT EXISTS tenant_pending_deletions (
			subtree_root_id   TEXT PRIMARY KEY,
			requested_by      TEXT NOT NULL,
			requested_at      TEXT NOT NULL,
			eligible_at       TEXT NOT NULL,
			state             TEXT NOT NULL DEFAULT 'hold',
			pinned_member_ids TEXT NOT NULL DEFAULT '[]'
		)`,

		// Tenant crossings (ADR-025 Decision 2: client-granted support access and
		// tenant-crossing break-glass elevation, both time-boxed and revocable).
		`CREATE TABLE IF NOT EXISTS tenant_crossings (
			id             TEXT PRIMARY KEY,
			tenant_id      TEXT NOT NULL,
			principal_id   TEXT NOT NULL,
			kind           TEXT NOT NULL,
			granted_by     TEXT NOT NULL,
			justification  TEXT NOT NULL DEFAULT '',
			created_at     TEXT NOT NULL,
			expires_at     TEXT NOT NULL,
			revoked_at     TEXT,
			reason_category TEXT NOT NULL DEFAULT '',
			approval_state  TEXT NOT NULL DEFAULT 'approved',
			approved_by     TEXT NOT NULL DEFAULT '',
			approved_at     TEXT,
			expiry_recorded_at TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_crossings_tenant_id    ON tenant_crossings(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_crossings_principal_id ON tenant_crossings(principal_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_crossings_active_lookup ON tenant_crossings(principal_id, tenant_id, expires_at, revoked_at)`,

		// Audit entries (append-only, no UPDATE/DELETE)
		`CREATE TABLE IF NOT EXISTS audit_entries (
			id               TEXT PRIMARY KEY,
			tenant_id        TEXT NOT NULL,
			timestamp        TEXT NOT NULL,
			event_type       TEXT NOT NULL,
			action           TEXT NOT NULL,
			user_id          TEXT NOT NULL,
			user_type        TEXT NOT NULL,
			session_id       TEXT NOT NULL DEFAULT '',
			resource_type    TEXT NOT NULL,
			resource_id      TEXT NOT NULL,
			resource_name    TEXT NOT NULL DEFAULT '',
			result           TEXT NOT NULL,
			error_code       TEXT NOT NULL DEFAULT '',
			error_message    TEXT NOT NULL DEFAULT '',
			request_id       TEXT NOT NULL DEFAULT '',
			ip_address       TEXT NOT NULL DEFAULT '',
			user_agent       TEXT NOT NULL DEFAULT '',
			method           TEXT NOT NULL DEFAULT '',
			path             TEXT NOT NULL DEFAULT '',
			details          TEXT NOT NULL DEFAULT '{}',
			changes          TEXT NOT NULL DEFAULT '{}',
			tags             TEXT NOT NULL DEFAULT '[]',
			severity         TEXT NOT NULL,
			source           TEXT NOT NULL,
			version          TEXT NOT NULL DEFAULT '',
			checksum         TEXT NOT NULL,
			sequence_number  INTEGER NOT NULL DEFAULT 0,
			previous_checksum TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_entries_tenant_id        ON audit_entries(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_entries_timestamp        ON audit_entries(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_entries_user_id          ON audit_entries(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_entries_event_type       ON audit_entries(event_type)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_entries_result           ON audit_entries(result)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_entries_severity         ON audit_entries(severity)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_entries_resource_id      ON audit_entries(resource_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_entries_tenant_seq       ON audit_entries(tenant_id, sequence_number)`,

		// RBAC permissions
		`CREATE TABLE IF NOT EXISTS rbac_permissions (
			id            TEXT PRIMARY KEY,
			name          TEXT NOT NULL,
			description   TEXT NOT NULL DEFAULT '',
			resource_type TEXT NOT NULL,
			actions       TEXT NOT NULL DEFAULT '[]',
			created_at    TEXT NOT NULL,
			updated_at    TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rbac_permissions_resource_type ON rbac_permissions(resource_type)`,

		// RBAC roles
		`CREATE TABLE IF NOT EXISTS rbac_roles (
			id               TEXT PRIMARY KEY,
			name             TEXT NOT NULL,
			description      TEXT NOT NULL DEFAULT '',
			permission_ids   TEXT NOT NULL DEFAULT '[]',
			is_system_role   INTEGER NOT NULL DEFAULT 0,
			tenant_id        TEXT NOT NULL DEFAULT '',
			parent_role_id   TEXT NOT NULL DEFAULT '',
			child_role_ids   TEXT NOT NULL DEFAULT '[]',
			inheritance_type INTEGER NOT NULL DEFAULT 0,
			created_at       INTEGER NOT NULL DEFAULT 0,
			updated_at       INTEGER NOT NULL DEFAULT 0,
			query_set_id     TEXT NOT NULL DEFAULT 'minimal-technician',
			query_limit      INTEGER NOT NULL DEFAULT 60
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rbac_roles_tenant_id      ON rbac_roles(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_rbac_roles_is_system_role  ON rbac_roles(is_system_role)`,

		// Custom query sets; the shipped sets are defined in code.
		`CREATE TABLE IF NOT EXISTS rbac_query_sets (
			id          TEXT PRIMARY KEY,
			tenant_id   TEXT NOT NULL,
			name        TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			fact_kinds  TEXT NOT NULL DEFAULT '[]',
			table_names TEXT NOT NULL DEFAULT '[]',
			allow_raw   INTEGER NOT NULL DEFAULT 0,
			version     INTEGER NOT NULL,
			created_at  INTEGER NOT NULL,
			updated_at  INTEGER NOT NULL,
			openings    TEXT NOT NULL DEFAULT '[]'
		)`,
		// A name is unique in its tenant, ignoring letter case; the index also serves
		// the listing by tenant.
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_rbac_query_sets_tenant_name ON rbac_query_sets(tenant_id, name COLLATE NOCASE)`,

		// RBAC subjects
		`CREATE TABLE IF NOT EXISTS rbac_subjects (
			id           TEXT PRIMARY KEY,
			type         INTEGER NOT NULL DEFAULT 0,
			display_name TEXT NOT NULL,
			tenant_id    TEXT NOT NULL,
			role_ids     TEXT NOT NULL DEFAULT '[]',
			attributes   TEXT NOT NULL DEFAULT '{}',
			is_active    INTEGER NOT NULL DEFAULT 1,
			created_at   INTEGER NOT NULL DEFAULT 0,
			updated_at   INTEGER NOT NULL DEFAULT 0,
			query_set_id TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rbac_subjects_tenant_id ON rbac_subjects(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_rbac_subjects_type      ON rbac_subjects(type)`,

		// RBAC role assignments
		`CREATE TABLE IF NOT EXISTS rbac_role_assignments (
			id          TEXT PRIMARY KEY,
			subject_id  TEXT NOT NULL,
			role_id     TEXT NOT NULL,
			tenant_id   TEXT NOT NULL,
			conditions  TEXT NOT NULL DEFAULT '[]',
			expires_at  INTEGER,
			assigned_at INTEGER NOT NULL DEFAULT 0,
			assigned_by TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rbac_role_assignments_subject_id ON rbac_role_assignments(subject_id)`,
		`CREATE INDEX IF NOT EXISTS idx_rbac_role_assignments_role_id    ON rbac_role_assignments(role_id)`,
		`CREATE INDEX IF NOT EXISTS idx_rbac_role_assignments_tenant_id  ON rbac_role_assignments(tenant_id)`,

		// Registration tokens. New tokens are short-lived and their bearer values
		// are persisted only as deterministic SHA-256 lookup keys. Legacy rows
		// without expiry remain readable so operators can rotate them.
		`CREATE TABLE IF NOT EXISTS registration_tokens (
			token          TEXT PRIMARY KEY,
			id             TEXT,
			tenant_id      TEXT NOT NULL,
			controller_url TEXT NOT NULL,
			group_name     TEXT NOT NULL DEFAULT '',
			label          TEXT NOT NULL DEFAULT '',
			created_at     TEXT NOT NULL,
			expires_at     TEXT,
			revoked        INTEGER NOT NULL DEFAULT 0,
			revoked_at     TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_registration_tokens_tenant_id  ON registration_tokens(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_registration_tokens_group_name ON registration_tokens(group_name)`,
		`CREATE INDEX IF NOT EXISTS idx_registration_tokens_id         ON registration_tokens(id)`,

		// A REST registration claim gates certificate/pending-record creation for
		// one device identity. Registration tokens are perennial (Issue #1690), so
		// the key is (token, claim_id) — many devices enroll on one fleet token,
		// but a given device can be issued a key only once per token.
		`CREATE TABLE IF NOT EXISTS registration_token_claims (
				token      TEXT NOT NULL,
				claim_id   TEXT NOT NULL,
				claimed_at TEXT NOT NULL,
				PRIMARY KEY (token, claim_id)
			)`,

		// Stewards — durable fleet registry (ADR-003 §2, Issue #663)
		// Records are never deleted; deregistered stewards are retained for audit.
		// Columns device_id, identity_key_pub, key_protection_level, last_provenance_json
		// were added in Issue #2093 (ADR-010 registration-refresh). tenant_id was added
		// in Issue #2341 (admin move-steward). Pre-existing rows receive empty defaults
		// via backfillStewardColumns() before this transaction.
		`CREATE TABLE IF NOT EXISTS stewards (
			id                   TEXT PRIMARY KEY,
			hostname             TEXT NOT NULL DEFAULT '',
			platform             TEXT NOT NULL DEFAULT '',
			arch                 TEXT NOT NULL DEFAULT '',
			version              TEXT NOT NULL DEFAULT '',
			ip_address           TEXT NOT NULL DEFAULT '',
			status               TEXT NOT NULL DEFAULT 'registered',
			registered_at        TEXT NOT NULL,
			last_seen            TEXT NOT NULL,
			last_heartbeat_at    TEXT NOT NULL DEFAULT '',
			device_id            TEXT NOT NULL DEFAULT '',
			identity_key_pub     BLOB NOT NULL DEFAULT '',
			key_protection_level TEXT NOT NULL DEFAULT '',
			key_algorithm        TEXT NOT NULL DEFAULT '',
			last_provenance_json TEXT NOT NULL DEFAULT '',
			tenant_id            TEXT NOT NULL DEFAULT '',
			hidden               INTEGER NOT NULL DEFAULT 0,
			health_reasons       TEXT NOT NULL DEFAULT '',
			capabilities         TEXT NOT NULL DEFAULT '',
			launcher_version     TEXT NOT NULL DEFAULT '',
			launcher_sha256      TEXT NOT NULL DEFAULT '',
			launcher_change_state   TEXT NOT NULL DEFAULT '',
			launcher_change_version TEXT NOT NULL DEFAULT '',
			launcher_declared_version TEXT NOT NULL DEFAULT '',
			launcher_placement_state  TEXT NOT NULL DEFAULT '',
			launcher_placement_error  TEXT NOT NULL DEFAULT '',
			last_run             TEXT NOT NULL DEFAULT '',
			removal              TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_stewards_status    ON stewards(status)`,
		`CREATE INDEX IF NOT EXISTS idx_stewards_last_seen ON stewards(last_seen)`,
		`CREATE INDEX IF NOT EXISTS idx_stewards_device_id ON stewards(device_id)`,
		// Issue #3403: backstop for the tenant-scoped duplicate-device_id guard. The
		// plain index above cannot serialize two concurrent claims asserting one
		// device_id; this partial unique index can. Empty device_id means "not
		// asserted" and is excluded so those rows do not collide with each other.
		// Issue #4534: deregistered records release their device_id (revoked ones do
		// not); renamed so existing databases replace the old predicate.
		`DROP INDEX IF EXISTS uq_stewards_tenant_device`,
		`CREATE UNIQUE INDEX IF NOT EXISTS uq_stewards_tenant_device_active ON stewards(tenant_id, device_id) WHERE device_id <> '' AND status <> 'deregistered'`,

		// Commands — durable command dispatch state (ADR-003 §1 Deficiency #5, Issue #665)
		// Records are append-only for audit purposes; PurgeExpiredRecords removes
		// completed/failed records older than the configured threshold.
		`CREATE TABLE IF NOT EXISTS commands (
			id            TEXT PRIMARY KEY,
			type          TEXT NOT NULL,
			steward_id    TEXT NOT NULL,
			tenant_id     TEXT NOT NULL DEFAULT '',
			payload       TEXT NOT NULL DEFAULT '{}',
			status        TEXT NOT NULL DEFAULT 'pending',
			issued_at     TEXT NOT NULL,
			started_at    TEXT,
			completed_at  TEXT,
			result        TEXT NOT NULL DEFAULT '{}',
			error_message TEXT NOT NULL DEFAULT '',
			issued_by     TEXT NOT NULL DEFAULT '',
			delivery_status TEXT NOT NULL DEFAULT 'pending',
			delivery_detail TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_commands_steward_id  ON commands(steward_id)`,
		`CREATE INDEX IF NOT EXISTS idx_commands_status      ON commands(status)`,
		`CREATE INDEX IF NOT EXISTS idx_commands_issued_at   ON commands(issued_at)`,
		`CREATE INDEX IF NOT EXISTS idx_commands_tenant_id   ON commands(tenant_id)`,
		// Issue #3757: reconnect-drain lookup (ListPendingDeliveries) filters by
		// steward_id + delivery_status together, then narrows the result to the
		// steward's tenant chain (idx_commands_tenant_id above covers that column).
		`CREATE INDEX IF NOT EXISTS idx_commands_steward_delivery ON commands(steward_id, delivery_status)`,

		// Command audit trail — immutable log of each state transition
		`CREATE TABLE IF NOT EXISTS command_transitions (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			command_id    TEXT NOT NULL,
			status        TEXT NOT NULL,
			timestamp     TEXT NOT NULL,
			error_message TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_command_transitions_command_id ON command_transitions(command_id)`,
		`CREATE INDEX IF NOT EXISTS idx_command_transitions_timestamp  ON command_transitions(timestamp)`,

		// Triggers — durable workflow trigger persistence (Issue #1088)
		// Secret material is never stored here; *_ref columns hold pkg/secrets keys.
		`CREATE TABLE IF NOT EXISTS triggers (
			id               TEXT PRIMARY KEY,
			tenant_id        TEXT NOT NULL,
			name             TEXT NOT NULL DEFAULT '',
			type             TEXT NOT NULL DEFAULT '',
			status           TEXT NOT NULL DEFAULT '',
			workflow_name    TEXT NOT NULL DEFAULT '',
			created_at       TEXT NOT NULL,
			updated_at       TEXT NOT NULL,
			webhook_path     TEXT NOT NULL DEFAULT '',
			webhook_method   TEXT NOT NULL DEFAULT '[]',
			bearer_ref       TEXT NOT NULL DEFAULT '',
			hmac_ref         TEXT NOT NULL DEFAULT '',
			apikey_ref       TEXT NOT NULL DEFAULT '',
			basic_user_ref   TEXT NOT NULL DEFAULT '',
			basic_pass_ref   TEXT NOT NULL DEFAULT '',
			payload          BLOB NOT NULL DEFAULT ''
		)`,
		createTriggerScheduleClaims,
		`CREATE INDEX IF NOT EXISTS idx_triggers_tenant_id ON triggers(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_triggers_type      ON triggers(type)`,
		`CREATE INDEX IF NOT EXISTS idx_triggers_status    ON triggers(status)`,

		// Push records — durable configuration push state (Issue #1317)
		// Stores pending and in-progress push operations so a new leader can resume
		// after failover. The data column holds the full StewardConfiguration JSON blob.
		`CREATE TABLE IF NOT EXISTS push_records (
			id           TEXT PRIMARY KEY,
			config_id    TEXT NOT NULL,
			tenant_id    TEXT NOT NULL,
			version      TEXT NOT NULL,
			status       TEXT NOT NULL,
			initiated_by TEXT NOT NULL,
			data         BLOB NOT NULL,
			target_steward_ids TEXT NOT NULL DEFAULT '',
			crossing_boundary  TEXT NOT NULL DEFAULT '',
			created_at   TEXT NOT NULL,
			updated_at   TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_push_records_status    ON push_records(status)`,
		`CREATE INDEX IF NOT EXISTS idx_push_records_tenant_id ON push_records(tenant_id)`,

		// Pending registrations — durable queue for manual-review approval mode (Issue #1599)
		// Records are created by ManualReviewApprovalHook and acted upon by the CLI approve/deny commands.
		`CREATE TABLE IF NOT EXISTS pending_registrations (
			id           TEXT PRIMARY KEY,
			steward_id   TEXT NOT NULL,
			tenant_id    TEXT NOT NULL,
			source_ip    TEXT NOT NULL DEFAULT '',
			token_prefix TEXT NOT NULL DEFAULT '',
			status       TEXT NOT NULL DEFAULT 'pending',
			deny_reason  TEXT NOT NULL DEFAULT '',
			created_at   TEXT NOT NULL,
			expires_at   TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_pending_registrations_tenant_id  ON pending_registrations(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_pending_registrations_status     ON pending_registrations(status)`,
		`CREATE INDEX IF NOT EXISTS idx_pending_registrations_expires_at ON pending_registrations(expires_at)`,

		// Generate-on-claim pending registrations (Issue #1696)
		// Replaces the in-memory sync.Map registrationQueue with a durable store.
		// No cert bundle is ever stored here — cert generation happens in memory on first approved poll.
		// Device identity columns added by Issue #3403 so the claim step can write a
		// complete StewardRecord without re-contacting the steward.
		`CREATE TABLE IF NOT EXISTS cfgms_pending_registrations (
			pending_id           TEXT PRIMARY KEY,
			steward_id           TEXT NOT NULL DEFAULT '',
			tenant_id            TEXT NOT NULL,
			token_str            TEXT NOT NULL,
			source_ip            TEXT NOT NULL DEFAULT '',
			registered_at        TEXT NOT NULL,
			expires_at           TEXT NOT NULL,
			claimed_at           TEXT,
			status               TEXT NOT NULL DEFAULT 'pending',
			device_id            TEXT NOT NULL DEFAULT '',
			identity_key_pub     BLOB NOT NULL DEFAULT '',
			key_protection_level TEXT NOT NULL DEFAULT '',
			key_algorithm        TEXT NOT NULL DEFAULT '',
			csr_pem              TEXT NOT NULL DEFAULT '',
			hostname             TEXT NOT NULL DEFAULT '',
			platform             TEXT NOT NULL DEFAULT '',
			key_fingerprint      TEXT NOT NULL DEFAULT '',
			clone_of             TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cfgms_pending_registrations_tenant_id    ON cfgms_pending_registrations(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cfgms_pending_registrations_status       ON cfgms_pending_registrations(status)`,
		`CREATE INDEX IF NOT EXISTS idx_cfgms_pending_registrations_expires_at   ON cfgms_pending_registrations(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_cfgms_pending_registrations_token_str    ON cfgms_pending_registrations(token_str)`,

		// Pending registration-refresh requests (ADR-010, Issue #2093)
		// Records are created by the /refresh/challenge handler and acted upon by
		// the approval flow or auto-accept policy. ClaimBundle is populated by
		// StoreClaimBundle once the steward completes the PoP exchange.
		`CREATE TABLE IF NOT EXISTS pending_refresh_requests (
			pending_id               TEXT PRIMARY KEY,
			device_id                TEXT NOT NULL,
			tenant_id                TEXT NOT NULL,
			source_ip                TEXT NOT NULL DEFAULT '',
			provenance_matched_fields INTEGER NOT NULL DEFAULT 0,
			provenance_total_fields   INTEGER NOT NULL DEFAULT 0,
			claim_bundle             BLOB NOT NULL DEFAULT '',
			csr_pem                  TEXT NOT NULL DEFAULT '',
			status                   TEXT NOT NULL DEFAULT 'pending',
			created_at               TEXT NOT NULL,
			expires_at               TEXT NOT NULL,
			resolved_at              TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_pending_refresh_device_id  ON pending_refresh_requests(device_id)`,
		`CREATE INDEX IF NOT EXISTS idx_pending_refresh_tenant_id  ON pending_refresh_requests(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_pending_refresh_status     ON pending_refresh_requests(status)`,
		`CREATE INDEX IF NOT EXISTS idx_pending_refresh_expires_at ON pending_refresh_requests(expires_at)`,

		// Per-tenant registration-refresh policies (ADR-010 §4, Issue #2093)
		// Absent rows return the default policy: mode=require_approval, max_dormancy_days=NULL.
		`CREATE TABLE IF NOT EXISTS refresh_policies (
			tenant_id         TEXT PRIMARY KEY,
			mode              TEXT NOT NULL DEFAULT 'require_approval',
			max_dormancy_days INTEGER
		)`,

		// Fenced, quorum-equivalent singleton-claim leases (ADR-031 Decision 5,
		// Issue #3756). Release force-expires rather than deletes a row, so
		// token remains a monotonic per-name high-water mark.
		`CREATE TABLE IF NOT EXISTS cfgms_leases (
			name       TEXT PRIMARY KEY,
			holder_id  TEXT NOT NULL,
			token      INTEGER NOT NULL,
			expires_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_leases_expires_at ON cfgms_leases(expires_at)`,

		// Shared steward-routing table (ADR-031 Decision 3, Issue #3764): which
		// controller node currently holds a steward's control-plane connection.
		// updated_at is the liveness timestamp business.RoutingStore.LookupNode
		// evaluates against business.RoutingStaleAfter.
		`CREATE TABLE IF NOT EXISTS cfgms_routing (
			steward_id TEXT PRIMARY KEY,
			node_id    TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_routing_node_id ON cfgms_routing(node_id)`,

		// Shared controller-node registry (Issue #3763, ADR-031 Decision 5's
		// post-Raft membership mechanism): each ClusterMode node's advertised
		// identity. updated_at is the liveness timestamp
		// business.NodeRegistryStore.ListNodes evaluates against
		// business.NodeRegistryStaleAfter.
		`CREATE TABLE IF NOT EXISTS cfgms_node_registry (
			node_id    TEXT PRIMARY KEY,
			address    TEXT NOT NULL,
			version    TEXT NOT NULL DEFAULT '',
			started_at TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL
		)`,

		// Per-tenant assurance-policy overrides (ADR-021, Issue #2845).
		// Each row holds one per-permission override. Absent rows mean global defaults apply.
		`CREATE TABLE IF NOT EXISTS assurance_policy_overrides (
			tenant_id             TEXT NOT NULL,
			permission_id         TEXT NOT NULL,
			min_override          INTEGER,
			require_user_presence INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (tenant_id, permission_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_assurance_policy_overrides_tenant_id ON assurance_policy_overrides(tenant_id)`,

		// Per-tenant blast-radius overrides (Issue #3698). One row per tenant;
		// SetPolicy upserts. Absent rows mean no override at that tenant.
		`CREATE TABLE IF NOT EXISTS blast_radius_policy_overrides (
			tenant_id   TEXT PRIMARY KEY,
			max_targets INTEGER
		)`,

		// Registration-refresh challenge nonces (Issue #3755, ADR-031 amendment to
		// ADR-011). GetAndConsumeNonce deletes the row it reads via DELETE ... RETURNING.
		`CREATE TABLE IF NOT EXISTS refresh_nonces (
			key        TEXT NOT NULL PRIMARY KEY,
			entry      BLOB NOT NULL,
			expires_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_refresh_nonces_expires_at ON refresh_nonces(expires_at)`,

		// Durable workflow approvals (Issue #4607). Timestamps are UNIX nanoseconds
		// (0 = unset) so expiry and lease comparisons order numerically. Only the
		// checkpoint reference is stored, never checkpoint contents.
		`CREATE TABLE IF NOT EXISTS workflow_approvals (
			approval_id         TEXT NOT NULL,
			tenant_id           TEXT NOT NULL,
			workflow_name       TEXT NOT NULL DEFAULT '',
			execution_id        TEXT NOT NULL DEFAULT '',
			step_id             TEXT NOT NULL DEFAULT '',
			step_name           TEXT NOT NULL DEFAULT '',
			message             TEXT NOT NULL DEFAULT '',
			approver_permission TEXT NOT NULL DEFAULT '',
			requested_by        TEXT NOT NULL DEFAULT '',
			status              TEXT NOT NULL DEFAULT 'pending',
			requested_at        INTEGER NOT NULL DEFAULT 0,
			expires_at          INTEGER NOT NULL DEFAULT 0,
			decided_by          TEXT NOT NULL DEFAULT '',
			decided_at          INTEGER NOT NULL DEFAULT 0,
			justification       TEXT NOT NULL DEFAULT '',
			checkpoint_ref      TEXT NOT NULL DEFAULT '',
			resume_claimed_by   TEXT NOT NULL DEFAULT '',
			resume_claimed_at   INTEGER NOT NULL DEFAULT 0,
			resumed_at          INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (tenant_id, approval_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_workflow_approvals_pending ON workflow_approvals(tenant_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_workflow_approvals_expiry ON workflow_approvals(status, expires_at)`,

		// Durable custom report templates (Issue #5527). id is globally unique so a share
		// recipient can resolve a template another tenant owns; reads are always scoped by
		// tenant_id or by a share naming the caller. Timestamps are UNIX nanoseconds
		// (0 = unset). definition is the opaque JSON query and parameters document;
		// shared_with and tags are JSON arrays.
		`CREATE TABLE IF NOT EXISTS report_templates (
			id          TEXT PRIMARY KEY,
			tenant_id   TEXT NOT NULL,
			name        TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			definition  TEXT NOT NULL DEFAULT '',
			created_by  TEXT NOT NULL DEFAULT '',
			created_at  INTEGER NOT NULL DEFAULT 0,
			updated_at  INTEGER NOT NULL DEFAULT 0,
			is_shared   INTEGER NOT NULL DEFAULT 0,
			shared_with TEXT NOT NULL DEFAULT '[]',
			tags        TEXT NOT NULL DEFAULT '[]',
			category    TEXT NOT NULL DEFAULT '',
			version     TEXT NOT NULL DEFAULT '',
			usage_count INTEGER NOT NULL DEFAULT 0,
			last_used   INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_report_templates_tenant ON report_templates(tenant_id)`,

		// Durable workflow execution history (Issue #4675). Timestamps are UNIX
		// nanoseconds (0 = unset). tenant_id '' is the root tenant. payload is opaque
		// engine-owned JSON (step results, error, trace); run variables are never stored.
		`CREATE TABLE IF NOT EXISTS workflow_executions (
			tenant_id     TEXT NOT NULL,
			execution_id  TEXT NOT NULL,
			workflow_name TEXT NOT NULL DEFAULT '',
			status        TEXT NOT NULL DEFAULT '',
			start_time    INTEGER NOT NULL DEFAULT 0,
			end_time      INTEGER NOT NULL DEFAULT 0,
			payload       BLOB NOT NULL,
			PRIMARY KEY (tenant_id, execution_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_workflow_executions_tenant_start ON workflow_executions(tenant_id, start_time)`,
		`CREATE INDEX IF NOT EXISTS idx_workflow_executions_workflow ON workflow_executions(tenant_id, workflow_name, start_time)`,

		// Durable sessions (Persistent=true only)
		`CREATE TABLE IF NOT EXISTS sessions (
			session_id       TEXT PRIMARY KEY,
			user_id          TEXT NOT NULL,
			tenant_id        TEXT NOT NULL,
			session_type     TEXT NOT NULL,
			created_at       TEXT NOT NULL,
			last_activity    TEXT NOT NULL,
			expires_at       TEXT NOT NULL,
			status           TEXT NOT NULL DEFAULT 'active',
			persistent       INTEGER NOT NULL DEFAULT 1,
			client_info      TEXT NOT NULL DEFAULT '{}',
			metadata         TEXT NOT NULL DEFAULT '{}',
			session_data     TEXT NOT NULL DEFAULT '{}',
			security_context TEXT NOT NULL DEFAULT '{}',
			compliance_flags TEXT NOT NULL DEFAULT '[]',
			created_by       TEXT NOT NULL DEFAULT '',
			modified_at      TEXT,
			modified_by      TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_user_id      ON sessions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_tenant_id    ON sessions(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_session_type ON sessions(session_type)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_status       ON sessions(status)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires_at   ON sessions(expires_at)`,

		// Session token records for pkg/session.Store (Issue #2736 / epic #2735).
		// Key is SHA-256(token) hex — the raw token is NEVER stored here or in any log.
		// Multiple rows can share a session_id: one for the current token and one for
		// the prior-token grace slot produced by Manager.Renew. Both rows hold identical
		// session data; the distinction is maintained only in the Manager's in-memory state.
		//
		// hash_expires_at (nullable): set by StampGraceExpiry after Renew so that prior-token
		// grace slots expire on cluster peers and after controller restarts, bounding the
		// window in which a rotated-away token hash remains a valid credential.
		`CREATE TABLE IF NOT EXISTS session_token_records (
			token_hash            TEXT PRIMARY KEY,
			session_id            TEXT NOT NULL,
			principal_id          TEXT NOT NULL,
			connection_name       TEXT NOT NULL,
			tenant_id             TEXT NOT NULL,
			issued_at             TEXT NOT NULL,
			last_activity         TEXT NOT NULL,
			absolute_expires_at   TEXT NOT NULL,
			hash_expires_at       TEXT,
			assurance             INTEGER NOT NULL DEFAULT 1,
			bound_ip              TEXT    NOT NULL DEFAULT '',
			last_proven_at        TEXT,
			credential_id         BLOB,
			login_credential_id   BLOB,
			root_scoped           INTEGER NOT NULL DEFAULT 0,
			channel               TEXT    NOT NULL DEFAULT '',
			csrf_token_hash       TEXT    NOT NULL DEFAULT '',
			key_thumbprint        TEXT    NOT NULL DEFAULT '',
			key_algorithm         TEXT    NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_session_token_records_session_id ON session_token_records(session_id)`,

		// Cases — cockpit investigation workspaces (ADR-022 §8, Issue #3602).
		// ticket_json holds the per-field-provenanced Ticket as a JSON object.
		`CREATE TABLE IF NOT EXISTS cases (
			id           TEXT PRIMARY KEY,
			tenant_id    TEXT NOT NULL,
			status       TEXT NOT NULL DEFAULT 'open',
			ticket_json  TEXT NOT NULL DEFAULT '{}',
			version      INTEGER NOT NULL DEFAULT 1,
			created_at   TEXT NOT NULL,
			updated_at   TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cases_tenant_id  ON cases(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cases_status     ON cases(status)`,

		// Case pins — discriminated graph references attached to cases.
		// ref_kind identifies which ref_* fields are populated (ADR-022 §8).
		`CREATE TABLE IF NOT EXISTS case_pins (
			id                   TEXT PRIMARY KEY,
			case_id              TEXT NOT NULL,
			ref_kind             TEXT NOT NULL,
			ref_eid              TEXT NOT NULL DEFAULT '',
			ref_edge_identity    TEXT NOT NULL DEFAULT '',
			ref_obs_version      TEXT NOT NULL DEFAULT '',
			ref_drift_record     TEXT NOT NULL DEFAULT '',
			ref_subject          TEXT NOT NULL DEFAULT '',
			ref_range_start      TEXT,
			ref_range_end        TEXT,
			annotation           TEXT NOT NULL DEFAULT '',
			author               TEXT NOT NULL DEFAULT '',
			pinned_at            TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_case_pins_case_id ON case_pins(case_id)`,

		// Case content — typed entries: finding, transcript-entry, note (ADR-022 §8).
		`CREATE TABLE IF NOT EXISTS case_content (
			id         TEXT PRIMARY KEY,
			case_id    TEXT NOT NULL,
			kind       TEXT NOT NULL,
			body       TEXT NOT NULL DEFAULT '',
			author     TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_case_content_case_id ON case_content(case_id)`,
	}

	statements = append(statements, sessionProofIDsDDL, sqlitefile.EraseTablesDDL)
	statements = append(statements, sqlitefile.EraseTriggersDDL("triggers", "id", "payload", business.SealedTriggerConfigPrefix)...)
	statements = append(statements, executionEraseTriggersDDL()...)
	create := func(conn sqlConn) error { return createSchema(ctx, conn, statements) }

	// A database that has the schema is only read, so it opens while another connection
	// holds the write lock. A deferred transaction that has read cannot wait for that
	// lock when it has something to write after all, so it starts over with the lock.
	err := inDeferredTx(ctx, db, create)
	if isBusyErr(err) {
		err = retryOnBusy(ctx, func() error {
			return sqlitefile.InImmediateTx(ctx, db, func(conn *sql.Conn) error { return create(conn) })
		})
	}
	return err
}

// executionEraseTriggersDDL returns the SQL triggers for what the background cleanup
// changes in a stored execution: a run signature in the run origin, and texts with one of
// business.StoredErrorValueMarkers in the errors of the run and of its steps.
func executionEraseTriggersDDL() []string {
	const table = "workflow_executions"
	key := []string{"tenant_id", "execution_id"}
	errorsOf := func(json string) string {
		return sqlitefile.JSONFields(json, "error", "error_details", "retry_attempts")
	}
	withErrors := func(json string) string {
		return errorsOf(json) + " || coalesce((SELECT group_concat(" + errorsOf("step.value") +
			") FROM json_each(" + json + ", '$.step_results') AS step WHERE step.type = 'object'), '')"
	}
	statements := sqlitefile.EraseMarkedTriggersDDL(table, table, key, "payload", business.StoredRunSignatureMarker,
		func(json string) string { return sqlitefile.JSONFields(json, "run_origin") })
	for i, marker := range business.StoredErrorValueMarkers {
		name := fmt.Sprintf("%s_error_text%d", table, i)
		statements = append(statements, sqlitefile.EraseMarkedTriggersDDL(name, table, key, "payload", marker, withErrors)...)
	}
	return statements
}

// sqlConn is what createSchema uses of a transaction and of a connection in one.
type sqlConn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func inDeferredTx(ctx context.Context, db *sql.DB, fn func(conn sqlConn) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("schema: failed to begin initialization transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("schema: failed to commit initialization: %w", err)
	}
	return nil
}

// createSchema runs the statements and records the schema version in the transaction
// of conn, so that another opener finds either an empty database or a complete one.
func createSchema(ctx context.Context, conn sqlConn, statements []string) error {
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'`).Scan(&tables); err != nil {
		return fmt.Errorf("schema: failed to count tables: %w", err)
	}
	for _, stmt := range statements {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("schema statement failed: %w\nSQL: %s", err, stmt)
		}
	}
	if err := recordSchemaVersion(ctx, conn, tables > 0); err != nil {
		return fmt.Errorf("failed to record schema version: %w", err)
	}
	return nil
}

// recordSchemaVersion records currentSchemaVersion. existed says that the database had
// tables before this build opened it. Such a database is marked for compaction, once,
// whatever is converted in it later: values that were changed or deleted before leave
// older bytes in the file too. The run store of the same file compacts it
// (RunStoreSQL.eraseReplaced in features/controller/run).
func recordSchemaVersion(ctx context.Context, conn sqlConn, existed bool) error {
	var version int
	err := conn.QueryRowContext(ctx, `SELECT version FROM schema_version WHERE id = 1`).Scan(&version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("failed to read the schema version: %w", err)
	}
	if version >= currentSchemaVersion {
		return nil // already recorded
	}
	if existed {
		if _, err := conn.ExecContext(ctx, sqlitefile.MarkForCompaction); err != nil {
			return fmt.Errorf("failed to mark the database for compaction: %w", err)
		}
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO schema_version (id, version, applied_at) VALUES (1, ?, ?)
		ON CONFLICT (id) DO UPDATE SET version = excluded.version, applied_at = excluded.applied_at`,
		currentSchemaVersion, formatTime(nowUTC()))
	return err
}
