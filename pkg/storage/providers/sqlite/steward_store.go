// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package sqlite implements StewardStore using SQLite for durable fleet registry storage.
package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// SQLiteStewardStore implements business.StewardStore using a SQLite database.
// It stores fleet registration data in the `stewards` table, which is append-only
// in practice (deregistered records are retained, never deleted).
type SQLiteStewardStore struct {
	db *sql.DB
}

// Initialize is a no-op; schema is applied in openAndInit.
func (s *SQLiteStewardStore) Initialize(_ context.Context) error { return nil }

// Close closes the database connection.
func (s *SQLiteStewardStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// RegisterSteward creates a new steward record. Returns ErrStewardAlreadyExists if
// a record with the same ID already exists.
func (s *SQLiteStewardStore) RegisterSteward(ctx context.Context, record *business.StewardRecord) error {
	if record == nil {
		return fmt.Errorf("sqlite: record cannot be nil")
	}
	now := nowUTC()
	r := *record
	r.RegisteredAt = now
	r.LastSeen = now
	r.LastHeartbeatAt = time.Time{} // none until the first heartbeat
	return s.createSteward(ctx, &r)
}

// ImportSteward writes a steward record with the status and times of the given record. Of a
// record that exists, only these are replaced, and a stored heartbeat time is never cleared.
func (s *SQLiteStewardStore) ImportSteward(ctx context.Context, record *business.StewardRecord) error {
	if record == nil {
		return fmt.Errorf("sqlite: record cannot be nil")
	}
	err := s.createSteward(ctx, record)
	if !errors.Is(err, business.ErrStewardAlreadyExists) {
		return err
	}
	err = retryOnBusy(ctx, func() error {
		_, e := s.db.ExecContext(ctx, `
			UPDATE stewards SET status = ?, registered_at = ?, last_seen = ?,
				last_heartbeat_at = COALESCE(NULLIF(?, ''), last_heartbeat_at)
			WHERE id = ?`,
			string(record.StatusOrRegistered()), formatTime(record.RegisteredAt), formatTime(record.LastSeen),
			formatHeartbeat(record.LastHeartbeatAt), record.ID)
		return e
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to import steward %s: %w", record.ID, err)
	}
	return nil
}

// formatHeartbeat formats a heartbeat time; the column is empty until the first heartbeat.
func formatHeartbeat(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

// createSteward inserts a new record with the times it holds.
func (s *SQLiteStewardStore) createSteward(ctx context.Context, record *business.StewardRecord) error {
	if record.ID == "" {
		return fmt.Errorf("sqlite: steward ID cannot be empty")
	}

	capabilitiesJSON, err := business.EncodeStewardCapabilities(record.Capabilities)
	if err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}

	lastRunJSON, removalJSON, err := business.EncodeRegisteredSteward(record)
	if err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}

	err = retryOnBusy(ctx, func() error {
		keyPub := record.IdentityKeyPub
		if keyPub == nil {
			keyPub = []byte{}
		}
		hiddenInt := 0
		if record.Hidden {
			hiddenInt = 1
		}
		_, e := s.db.ExecContext(ctx, `
			INSERT INTO stewards
				(id, hostname, platform, arch, version, ip_address, status,
				 registered_at, last_seen, last_heartbeat_at,
				 device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json,
				 tenant_id, hidden, health_reasons, capabilities, launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
				 launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			record.ID,
			record.Hostname,
			record.Platform,
			record.Arch,
			record.Version,
			record.IPAddress,
			string(record.StatusOrRegistered()),
			formatTime(record.RegisteredAt),
			formatTime(record.LastSeen),
			formatHeartbeat(record.LastHeartbeatAt),
			record.DeviceID,
			keyPub,
			record.KeyProtectionLevel,
			record.KeyAlgorithm,
			record.LastProvenanceJSON,
			record.TenantID,
			hiddenInt,
			encodeHealthReasons(record.HealthReasons),
			capabilitiesJSON,
			record.LauncherVersion,
			record.LauncherSHA256,
			record.LauncherChangeState,
			record.LauncherChangeVersion,
			record.LauncherDeclaredVersion,
			record.LauncherPlacementState,
			record.LauncherPlacementError,
			lastRunJSON,
			removalJSON,
		)
		return e
	})
	if err != nil {
		return s.classifyRegisterError(ctx, record.ID, err)
	}
	return nil
}

// classifyRegisterError maps a failed register insert to a store error.
//
// Issue #3403: disambiguate by primary key, not by the columns SQLite names.
// Re-registering the SAME steward violates both stewards.id and
// uq_stewards_tenant_device, and SQLite reports whichever it checks first —
// so keying off "stewards.device_id" alone would turn a benign idempotent
// claim retry into a rejection. Only a violation with no row under this ID is
// a genuine device_id conflict with a DIFFERENT steward.
func (s *SQLiteStewardStore) classifyRegisterError(ctx context.Context, stewardID string, err error) error {
	if !strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("sqlite: failed to register steward %s: %w", stewardID, err)
	}
	var exists int
	probeErr := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM stewards WHERE id = ?`, stewardID).Scan(&exists)
	if probeErr == nil {
		return business.ErrStewardAlreadyExists
	}
	if strings.Contains(err.Error(), "stewards.device_id") {
		return business.ErrStewardDeviceIDConflict
	}
	return business.ErrStewardAlreadyExists
}

// UpdateHeartbeat records a heartbeat, updating last_heartbeat_at and last_seen.
// An empty version leaves the stored version unchanged. A lost record becomes active.
func (s *SQLiteStewardStore) UpdateHeartbeat(ctx context.Context, stewardID, version string) error {
	now := formatTime(nowUTC())
	var res sql.Result
	err := retryOnBusy(ctx, func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
			UPDATE stewards SET last_heartbeat_at = ?, last_seen = ?,
				version = CASE WHEN ? = '' THEN version ELSE ? END,
				status = CASE WHEN status = ? THEN ? ELSE status END
			WHERE id = ?`,
			now, now, version, version,
			string(business.StewardStatusLost), string(business.StewardStatusActive), stewardID,
		)
		return e
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to update heartbeat for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return nil
}

// GetSteward retrieves the record for the given steward ID.
func (s *SQLiteStewardStore) GetSteward(ctx context.Context, stewardID string) (*business.StewardRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json,
		       tenant_id, hidden, health_reasons, capabilities, launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM stewards WHERE id = ?`, stewardID)
	return scanStewardRow(row)
}

// GetStewardByDeviceID retrieves the record whose device_id matches the given
// fingerprint, with NO tenant predicate. Device identifiers are allowed to
// collide across tenants by design, so when more than one row matches, the row
// with the lexicographically smallest id is returned — ORDER BY id ASC makes
// this deterministic instead of leaving the choice to whichever row SQLite
// visits first. See the interface doc comment (business.StewardStore) for who
// may call this unscoped form.
// Returns ErrStewardNotFound when no matching record exists.
func (s *SQLiteStewardStore) GetStewardByDeviceID(ctx context.Context, deviceID string) (*business.StewardRecord, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("sqlite: device ID cannot be empty")
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json,
		       tenant_id, hidden, health_reasons, capabilities, launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM stewards WHERE device_id = ? ORDER BY (status = 'deregistered') ASC, id ASC LIMIT 1`, deviceID)
	return scanStewardRow(row)
}

// GetStewardByDeviceIDForTenant retrieves the record whose device_id matches
// the given fingerprint AND whose tenant_id matches tenantID. Returns
// ErrStewardNotFound when no matching record exists in the given tenant, even
// if deviceID matches a record belonging to a different tenant.
func (s *SQLiteStewardStore) GetStewardByDeviceIDForTenant(ctx context.Context, deviceID, tenantID string) (*business.StewardRecord, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("sqlite: device ID cannot be empty")
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json,
		       tenant_id, hidden, health_reasons, capabilities, launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM stewards WHERE device_id = ? AND tenant_id = ? ORDER BY (status = 'deregistered') ASC, id ASC LIMIT 1`,
		deviceID, tenantID)
	return scanStewardRow(row)
}

// ListStewards returns all steward records regardless of status.
func (s *SQLiteStewardStore) ListStewards(ctx context.Context) ([]*business.StewardRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json,
		       tenant_id, hidden, health_reasons, capabilities, launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM stewards ORDER BY registered_at ASC`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: failed to list stewards: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanStewardRows(rows)
}

// ListStewardsByStatus returns records with the given status. Uses an indexed query.
func (s *SQLiteStewardStore) ListStewardsByStatus(ctx context.Context, status business.StewardStatus) ([]*business.StewardRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json,
		       tenant_id, hidden, health_reasons, capabilities, launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM stewards WHERE status = ? ORDER BY registered_at ASC`,
		string(status),
	)
	if err != nil {
		return nil, fmt.Errorf("sqlite: failed to list stewards by status: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanStewardRows(rows)
}

// UpdateStewardStatus updates the lifecycle status of the given steward and bumps last_seen.
func (s *SQLiteStewardStore) UpdateStewardStatus(ctx context.Context, stewardID string, status business.StewardStatus) error {
	var res sql.Result
	err := retryOnBusy(ctx, func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
			UPDATE stewards SET status = ?, last_seen = ? WHERE id = ?`,
			string(status), formatTime(nowUTC()), stewardID,
		)
		return e
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to update steward status %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return nil
}

// TransitionStewardStatus applies status only if the stored status is in from.
// The check is part of the UPDATE's WHERE clause, so it is atomic with the write.
func (s *SQLiteStewardStore) TransitionStewardStatus(ctx context.Context, stewardID string, status business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	if len(from) == 0 {
		return false, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(from)), ",")
	args := []interface{}{string(status), formatTime(nowUTC()), stewardID}
	for _, f := range from {
		args = append(args, string(f))
	}
	var res sql.Result
	err := retryOnBusy(ctx, func() error {
		var e error
		// #nosec G202 -- placeholders is only "?" markers; all values are bound parameters.
		res, e = s.db.ExecContext(ctx,
			`UPDATE stewards SET status = ?, last_seen = ? WHERE id = ? AND status IN (`+placeholders+`)`, args...)
		return e
	})
	if err != nil {
		return false, fmt.Errorf("sqlite: failed to transition steward status %s: %w", stewardID, err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return true, nil
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM stewards WHERE id = ?`, stewardID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, business.ErrStewardNotFound
		}
		return false, fmt.Errorf("sqlite: failed to probe steward %s: %w", stewardID, err)
	}
	return false, nil
}

// SetStewardHidden sets the operator-controlled visibility flag for the given steward.
func (s *SQLiteStewardStore) SetStewardHidden(ctx context.Context, stewardID string, hidden bool) error {
	hiddenInt := 0
	if hidden {
		hiddenInt = 1
	}
	var res sql.Result
	err := retryOnBusy(ctx, func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
			UPDATE stewards SET hidden = ? WHERE id = ?`,
			hiddenInt, stewardID,
		)
		return e
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to set hidden flag for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return nil
}

// SetHealthReasons replaces the steward's current health reason set.
func (s *SQLiteStewardStore) SetHealthReasons(ctx context.Context, stewardID string, reasons []business.HealthReasonRecord) error {
	encoded := encodeHealthReasons(reasons)
	var res sql.Result
	err := retryOnBusy(ctx, func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
			UPDATE stewards SET health_reasons = ? WHERE id = ?`,
			encoded, stewardID,
		)
		return e
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to set health reasons for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return nil
}

// RecordConnectionFailure replaces the reason set of a steward that never connected.
// The condition is part of the UPDATE, so it cannot go stale.
func (s *SQLiteStewardStore) RecordConnectionFailure(ctx context.Context, stewardID string, reason business.HealthReasonRecord) (bool, error) {
	encoded := encodeHealthReasons([]business.HealthReasonRecord{reason})
	var res sql.Result
	err := retryOnBusy(ctx, func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
			UPDATE stewards SET health_reasons = ? WHERE id = ? AND status = ? AND last_heartbeat_at = ''`,
			encoded, stewardID, string(business.StewardStatusRegistered),
		)
		return e
	})
	if err != nil {
		return false, fmt.Errorf("sqlite: failed to record connection failure for steward %s: %w", stewardID, err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return true, nil
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM stewards WHERE id = ?`, stewardID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, business.ErrStewardNotFound
		}
		return false, fmt.Errorf("sqlite: failed to probe steward %s: %w", stewardID, err)
	}
	return false, nil
}

// SetLauncherIdentity replaces the launcher report (version, hash, change
// status, declared version and placement status) on the record.
func (s *SQLiteStewardStore) SetLauncherIdentity(ctx context.Context, stewardID string, r business.LauncherReport) error {
	var res sql.Result
	err := retryOnBusy(ctx, func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
			UPDATE stewards SET launcher_version = ?, launcher_sha256 = ?,
				launcher_change_state = ?, launcher_change_version = ?,
				launcher_declared_version = ?, launcher_placement_state = ?, launcher_placement_error = ?
			WHERE id = ?`,
			r.LauncherVersion, r.LauncherSHA256, r.LauncherChangeState, r.LauncherChangeVersion,
			r.LauncherDeclaredVersion, r.LauncherPlacementState, r.LauncherPlacementError, stewardID,
		)
		return e
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to set launcher identity for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return nil
}

// ResetCapabilities starts a new connection's capability record (state pending).
func (s *SQLiteStewardStore) ResetCapabilities(ctx context.Context, stewardID, connectionID string) error {
	rec, err := business.NewPendingStewardCapabilities(connectionID, nowUTC())
	if err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}
	encoded, err := business.EncodeStewardCapabilities(rec)
	if err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}
	var res sql.Result
	err = retryOnBusy(ctx, func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `UPDATE stewards SET capabilities = ? WHERE id = ?`, encoded, stewardID)
		return e
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to reset capabilities for steward %s: %w", stewardID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return business.ErrStewardNotFound
	}
	return nil
}

// DeclareCapabilities stores c only while the stored record still belongs to
// connectionID. The compare and the write are one transaction, so a concurrent
// ResetCapabilities cannot interleave between them.
func (s *SQLiteStewardStore) DeclareCapabilities(ctx context.Context, stewardID, connectionID string, c business.StewardCapabilityRecord) (bool, error) {
	return s.swapStewardColumn(ctx, stewardID, stewardColumnSwap{
		selectSQL: `SELECT capabilities, tenant_id FROM stewards WHERE id = ?`,
		updateSQL: `UPDATE stewards SET capabilities = ? WHERE id = ?`,
		noun:      "capabilities",
		verb:      "declare capabilities",
	}, func(existing, _ string) (string, bool, error) {
		return business.ApplyStewardCapabilityDeclaration(existing, connectionID, c, nowUTC())
	})
}

// RecordRun replaces the steward's last run result unless run is older than the
// stored one (business.StewardRunSupersedes).
func (s *SQLiteStewardStore) RecordRun(ctx context.Context, stewardID string, run business.StewardRunResult) (bool, error) {
	return s.swapStewardColumn(ctx, stewardID, stewardColumnSwap{
		selectSQL: `SELECT last_run, tenant_id FROM stewards WHERE id = ?`,
		updateSQL: `UPDATE stewards SET last_run = ? WHERE id = ?`,
		noun:      "last run",
		verb:      "record run",
	}, func(existing, tenantID string) (string, bool, error) {
		return business.ApplyStewardRun(existing, tenantID, run)
	})
}

// CompareAndSetRemoval replaces the steward's removal when the stored revision is
// expectRevision.
//
//duplication:justified pkg/storage/providers/database/steward_store.go -- SQL dialect twin: each passes its own statements to its own locked column swap
func (s *SQLiteStewardStore) CompareAndSetRemoval(ctx context.Context, stewardID string, expectRevision int64, next business.StewardRemoval) (*business.StewardRemoval, bool, error) {
	var stored *business.StewardRemoval
	applied, err := s.swapStewardColumn(ctx, stewardID, stewardColumnSwap{
		selectSQL: `SELECT removal, tenant_id FROM stewards WHERE id = ?`,
		updateSQL: `UPDATE stewards SET removal = ? WHERE id = ?`,
		noun:      "removal",
		verb:      "set removal",
	}, func(existing, tenantID string) (encoded string, applied bool, err error) {
		encoded, stored, applied, err = business.ApplyStewardRemoval(existing, tenantID, expectRevision, next)
		return encoded, applied, err
	})
	if err != nil {
		return nil, false, err
	}
	return stored, applied, nil
}

// stewardColumnSwap holds the statements of a read of one column with the tenant, and a write of the column, and
// the words its errors use. updateSQL binds the new value and the ID.
type stewardColumnSwap struct {
	selectSQL, updateSQL string
	noun, verb           string
}

// swapStewardColumn writes the value apply derives from the stored one. The
// write lock is taken before the read, so concurrent callers queue and each one
// sees what the one before it wrote. A value that apply refuses is refused by a
// first read, without the lock.
func (s *SQLiteStewardStore) swapStewardColumn(ctx context.Context, stewardID string, q stewardColumnSwap, apply func(existing, tenantID string) (string, bool, error)) (bool, error) {
	_, applied, stepErr := readStewardColumnSwap(ctx, s.db, stewardID, q, apply)
	if stepErr != nil || !applied {
		return false, stepErr
	}
	err := retryOnBusy(ctx, func() error {
		applied, stepErr = false, nil
		return sqlitefile.InImmediateTx(ctx, s.db, func(conn *sql.Conn) error {
			applied, stepErr = swapStewardColumnTx(ctx, conn, stewardID, q, apply)
			return stepErr
		})
	})
	if stepErr != nil {
		return false, stepErr
	}
	if err != nil {
		return false, fmt.Errorf("sqlite: failed to %s for steward %s: %w", q.verb, stewardID, err)
	}
	return applied, nil
}

// readStewardColumnSwap reads the stored value and returns what apply makes of it.
func readStewardColumnSwap(ctx context.Context, db interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, stewardID string, q stewardColumnSwap, apply func(existing, tenantID string) (string, bool, error)) (encoded string, applied bool, err error) {
	var existing, tenantID string
	err = db.QueryRowContext(ctx, q.selectSQL, stewardID).Scan(&existing, &tenantID)
	if err == sql.ErrNoRows {
		return "", false, business.ErrStewardNotFound
	}
	if err != nil {
		return "", false, fmt.Errorf("sqlite: failed to read %s for steward %s: %w", q.noun, stewardID, err)
	}
	if encoded, applied, err = apply(existing, tenantID); err != nil {
		return "", false, fmt.Errorf("sqlite: %w", err)
	}
	return encoded, applied, nil
}

func swapStewardColumnTx(ctx context.Context, conn *sql.Conn, stewardID string, q stewardColumnSwap, apply func(existing, tenantID string) (string, bool, error)) (bool, error) {
	encoded, applied, err := readStewardColumnSwap(ctx, conn, stewardID, q, apply)
	if err != nil || !applied {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, q.updateSQL, encoded, stewardID); err != nil {
		return false, fmt.Errorf("sqlite: failed to %s for steward %s: %w", q.verb, stewardID, err)
	}
	return true, nil
}

// encodeHealthReasons serialises reasons as JSON; an empty set is stored as ”.
func encodeHealthReasons(reasons []business.HealthReasonRecord) string {
	if len(reasons) == 0 {
		return ""
	}
	b, err := json.Marshal(reasons)
	if err != nil {
		return ""
	}
	return string(b)
}

// decodeHealthReasons parses the stored JSON; ” or malformed data reads as no reasons.
func decodeHealthReasons(s string) []business.HealthReasonRecord {
	if s == "" {
		return nil
	}
	var out []business.HealthReasonRecord
	if err := json.Unmarshal([]byte(s), &out); err != nil || len(out) == 0 {
		return nil
	}
	return out
}

// SetStewardProvenance replaces the steward's provenance baseline.
func (s *SQLiteStewardStore) SetStewardProvenance(ctx context.Context, stewardID, provenanceJSON string) error {
	var res sql.Result
	err := retryOnBusy(ctx, func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
			UPDATE stewards SET last_provenance_json = ? WHERE id = ?`,
			provenanceJSON, stewardID,
		)
		return e
	})
	if err != nil {
		return fmt.Errorf("sqlite: failed to set provenance for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return nil
}

// RebindStewardIdentity replaces the steward's device identity, clears its
// provenance baseline and ends its removal (StewardRemoval.Rebound). A device_id
// held by another live steward in the tenant is reported as
// ErrStewardDeviceIDConflict.
func (s *SQLiteStewardStore) RebindStewardIdentity(ctx context.Context, stewardID, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	return s.rebind(ctx, stewardID, nil, deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm)
}

// RebindStewardIdentityIf is RebindStewardIdentity guarded by a compare-and-swap
// on the stored identity key: the key is read under the write lock that applies
// the change, so concurrent callers holding the same expected key cannot both win.
func (s *SQLiteStewardStore) RebindStewardIdentityIf(ctx context.Context, stewardID string, expectedOldKey []byte, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	if expectedOldKey == nil {
		expectedOldKey = []byte{}
	}
	return s.rebind(ctx, stewardID, &expectedOldKey, deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm)
}

// rebind performs the rebind in one write transaction. A non-nil expectedOldKey
// makes it conditional on the stored identity key.
func (s *SQLiteStewardStore) rebind(ctx context.Context, stewardID string, expectedOldKey *[]byte, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	if identityKeyPub == nil {
		identityKeyPub = []byte{}
	}
	err := retryOnBusy(ctx, func() error {
		return sqlitefile.InImmediateTx(ctx, s.db, func(conn *sql.Conn) error {
			removal, err := readReboundRemovalTx(ctx, conn, stewardID, expectedOldKey)
			if err != nil {
				return err
			}
			_, err = conn.ExecContext(ctx, `
				UPDATE stewards SET device_id = ?, identity_key_pub = ?, key_protection_level = ?, key_algorithm = ?, last_provenance_json = '', removal = ?
				WHERE id = ?`,
				deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm, removal, stewardID)
			return err
		})
	})
	switch {
	case err == nil, errors.Is(err, business.ErrStewardNotFound), errors.Is(err, business.ErrIdentityKeyChanged):
		return err
	case strings.Contains(err.Error(), "UNIQUE constraint failed"):
		return business.ErrStewardDeviceIDConflict
	}
	return fmt.Errorf("sqlite: failed to rebind identity for steward %s: %w", stewardID, err)
}

// readReboundRemovalTx returns the removal to store with a rebind of stewardID,
// after checking the stored identity key against a non-nil expectedOldKey.
func readReboundRemovalTx(ctx context.Context, conn *sql.Conn, stewardID string, expectedOldKey *[]byte) (string, error) {
	var removal, tenantID string
	var key []byte
	err := conn.QueryRowContext(ctx, `SELECT removal, tenant_id, identity_key_pub FROM stewards WHERE id = ?`,
		stewardID).Scan(&removal, &tenantID, &key)
	if err == sql.ErrNoRows {
		return "", business.ErrStewardNotFound
	}
	if err != nil {
		return "", err
	}
	if expectedOldKey != nil && !bytes.Equal(key, *expectedOldKey) {
		return "", business.ErrIdentityKeyChanged
	}
	return business.ReboundStewardRemoval(removal, tenantID, nowUTC())
}

// DeregisterSteward marks the steward as deregistered. Records are retained for audit.
func (s *SQLiteStewardStore) DeregisterSteward(ctx context.Context, stewardID string) error {
	return s.UpdateStewardStatus(ctx, stewardID, business.StewardStatusDeregistered)
}

// GetStewardsSeen returns all stewards whose last_seen time is after the given time.
func (s *SQLiteStewardStore) GetStewardsSeen(ctx context.Context, since time.Time) ([]*business.StewardRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json,
		       tenant_id, hidden, health_reasons, capabilities, launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM stewards WHERE last_seen > ? ORDER BY last_seen DESC`,
		formatTime(since),
	)
	if err != nil {
		return nil, fmt.Errorf("sqlite: failed to get stewards seen since %v: %w", since, err)
	}
	defer func() { _ = rows.Close() }()
	return scanStewardRows(rows)
}

// UpdateStewardTenant moves a steward to a different tenant by updating its
// tenant_id column, guarded by a compare-and-swap on the steward's current
// tenant (Issue #3895).
func (s *SQLiteStewardStore) UpdateStewardTenant(ctx context.Context, stewardID, expectedTenantID, newTenantID string) error {
	err := retryOnBusy(ctx, func() error {
		return sqlitefile.InImmediateTx(ctx, s.db, func(conn *sql.Conn) error {
			return moveStewardTx(ctx, conn, stewardID, expectedTenantID, newTenantID)
		})
	})
	if err != nil && !errors.Is(err, business.ErrStewardNotFound) {
		return fmt.Errorf("sqlite: failed to update tenant for steward %s: %w", stewardID, err)
	}
	return err
}

// moveStewardTx writes the new tenant and strips the last run and the removal of
// what the previous tenant wrote, which the new one must not read.
func moveStewardTx(ctx context.Context, conn *sql.Conn, stewardID, expectedTenantID, newTenantID string) error {
	var lastRun, removal string
	err := conn.QueryRowContext(ctx, `SELECT last_run, removal FROM stewards WHERE id = ? AND tenant_id = ?`,
		stewardID, expectedTenantID).Scan(&lastRun, &removal)
	if err == sql.ErrNoRows {
		return business.ErrStewardNotFound
	}
	if err != nil {
		return err
	}
	if lastRun, err = business.MovedStewardRun(lastRun); err != nil {
		return err
	}
	if removal, err = business.MovedStewardRemoval(removal, newTenantID, nowUTC()); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `UPDATE stewards SET tenant_id = ?, last_run = ?, removal = ? WHERE id = ?`,
		newTenantID, lastRun, removal, stewardID)
	return err
}

// HealthCheck verifies the database is reachable.
func (s *SQLiteStewardStore) HealthCheck(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// ---- helpers ----------------------------------------------------------------

// scanStewardRow scans a *sql.Row into a StewardRecord.
func scanStewardRow(row *sql.Row) (*business.StewardRecord, error) {
	r := &business.StewardRecord{}
	var statusStr, regStr, lastSeenStr, lastHBStr string
	var keyPub []byte
	var hiddenInt int
	var reasonsJSON, capabilitiesJSON, lastRunJSON, removalJSON string
	err := row.Scan(
		&r.ID, &r.Hostname, &r.Platform, &r.Arch, &r.Version, &r.IPAddress,
		&statusStr, &regStr, &lastSeenStr, &lastHBStr,
		&r.DeviceID, &keyPub, &r.KeyProtectionLevel, &r.KeyAlgorithm, &r.LastProvenanceJSON,
		&r.TenantID, &hiddenInt, &reasonsJSON, &capabilitiesJSON, &r.LauncherVersion, &r.LauncherSHA256, &r.LauncherChangeState, &r.LauncherChangeVersion,
		&r.LauncherDeclaredVersion, &r.LauncherPlacementState, &r.LauncherPlacementError, &lastRunJSON, &removalJSON,
	)
	if err == sql.ErrNoRows {
		return nil, business.ErrStewardNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: failed to scan steward: %w", err)
	}
	r.IdentityKeyPub = keyPub
	r.Hidden = hiddenInt != 0
	r.HealthReasons = decodeHealthReasons(reasonsJSON)
	r.Capabilities = business.DecodeStewardCapabilities(capabilitiesJSON)
	r.LastRun = business.DecodeStewardRun(lastRunJSON, r.TenantID)
	r.Removal = business.DecodeStewardRemoval(removalJSON, r.TenantID)
	return populateSteward(r, statusStr, regStr, lastSeenStr, lastHBStr), nil
}

// scanStewardRows scans *sql.Rows into a slice of StewardRecords.
func scanStewardRows(rows *sql.Rows) ([]*business.StewardRecord, error) {
	var records []*business.StewardRecord
	for rows.Next() {
		r := &business.StewardRecord{}
		var statusStr, regStr, lastSeenStr, lastHBStr string
		var keyPub []byte
		var hiddenInt int
		var reasonsJSON, capabilitiesJSON, lastRunJSON, removalJSON string
		if err := rows.Scan(
			&r.ID, &r.Hostname, &r.Platform, &r.Arch, &r.Version, &r.IPAddress,
			&statusStr, &regStr, &lastSeenStr, &lastHBStr,
			&r.DeviceID, &keyPub, &r.KeyProtectionLevel, &r.KeyAlgorithm, &r.LastProvenanceJSON,
			&r.TenantID, &hiddenInt, &reasonsJSON, &capabilitiesJSON, &r.LauncherVersion, &r.LauncherSHA256, &r.LauncherChangeState, &r.LauncherChangeVersion,
			&r.LauncherDeclaredVersion, &r.LauncherPlacementState, &r.LauncherPlacementError, &lastRunJSON, &removalJSON,
		); err != nil {
			return nil, fmt.Errorf("sqlite: failed to scan steward row: %w", err)
		}
		r.IdentityKeyPub = keyPub
		r.Hidden = hiddenInt != 0
		r.HealthReasons = decodeHealthReasons(reasonsJSON)
		r.Capabilities = business.DecodeStewardCapabilities(capabilitiesJSON)
		r.LastRun = business.DecodeStewardRun(lastRunJSON, r.TenantID)
		r.Removal = business.DecodeStewardRemoval(removalJSON, r.TenantID)
		records = append(records, populateSteward(r, statusStr, regStr, lastSeenStr, lastHBStr))
	}
	return records, rows.Err()
}

// populateSteward fills in the time and status fields from their string representations.
func populateSteward(r *business.StewardRecord, statusStr, regStr, lastSeenStr, lastHBStr string) *business.StewardRecord {
	r.Status = business.StewardStatus(statusStr)
	r.RegisteredAt = parseTime(regStr)
	r.LastSeen = parseTime(lastSeenStr)
	if lastHBStr != "" {
		r.LastHeartbeatAt = parseTime(lastHBStr)
	}
	return r
}

// Compile-time assertion
var _ business.StewardStore = (*SQLiteStewardStore)(nil)
