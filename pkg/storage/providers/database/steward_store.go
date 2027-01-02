// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database implements StewardStore using PostgreSQL with RLS tenant isolation.
package database

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// DatabaseStewardStore implements business.StewardStore using PostgreSQL.
// Records are append-only in practice: deregistered stewards are retained for audit.
// Tenant isolation is enforced by setting app.current_tenant via set_config inside
// each transaction that performs a tenant-scoped write or list operation.
type DatabaseStewardStore struct {
	db *sql.DB
}

// Compile-time check.
var _ business.StewardStore = (*DatabaseStewardStore)(nil)

// NewDatabaseStewardStore opens a pooled Postgres connection, initialises the schema, and
// returns a ready-to-use StewardStore.
func NewDatabaseStewardStore(db *sql.DB, config map[string]interface{}) (*DatabaseStewardStore, error) {
	store := &DatabaseStewardStore{db: db}
	if err := store.initializeSchema(); err != nil {
		return nil, fmt.Errorf("database: failed to initialise steward store schema: %w", err)
	}
	return store, nil

}

func (s *DatabaseStewardStore) initializeSchema() error {
	ctx := context.Background()
	const lockID = 98765432
	if _, err := s.db.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return fmt.Errorf("failed to acquire steward schema lock: %w", err)
	}
	defer func() { _, _ = s.db.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockID) }()
	return NewDatabaseSchemas().CreateStewardRecordsTable(ctx, s.db)
}

// Initialize is a no-op; schema is applied in the constructor.
func (s *DatabaseStewardStore) Initialize(_ context.Context) error { return nil }

// Close releases the database connection.
// Close is a no-op: the underlying connection pool is owned and closed by
// DatabaseProvider, not by individual stores (ADR-031 Decision 6).
func (s *DatabaseStewardStore) Close() error {
	return nil
}

// RegisterSteward inserts a new steward record.
// Returns ErrStewardAlreadyExists if a record with the same ID already exists.
func (s *DatabaseStewardStore) RegisterSteward(ctx context.Context, record *business.StewardRecord) error {
	if record == nil {
		return fmt.Errorf("database: steward record cannot be nil")
	}
	now := time.Now().UTC()
	r := *record
	r.RegisteredAt = now
	r.LastSeen = now
	r.LastHeartbeatAt = time.Time{} // none until the first heartbeat
	return s.createSteward(ctx, &r)
}

// ImportSteward writes a steward record with the status and times of the given record. Of a
// record that exists, only these are replaced, and a stored heartbeat time is never cleared.
func (s *DatabaseStewardStore) ImportSteward(ctx context.Context, record *business.StewardRecord) error {
	if record == nil {
		return fmt.Errorf("database: steward record cannot be nil")
	}
	err := s.createSteward(ctx, record)
	if !errors.Is(err, business.ErrStewardAlreadyExists) {
		return err
	}

	tenantID, err := s.fetchStewardTenant(ctx, record.ID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin import steward tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET status = $2, registered_at = $3, last_seen = $4,
			last_heartbeat_at = COALESCE($5, last_heartbeat_at)
		WHERE id = $1`,
		record.ID, string(record.StatusOrRegistered()), record.RegisteredAt.UTC(), record.LastSeen.UTC(),
		heartbeatColumn(record.LastHeartbeatAt)); err != nil {
		return fmt.Errorf("database: failed to import steward %s: %w", record.ID, err)
	}
	return tx.Commit()
}

// heartbeatColumn returns the column value of a heartbeat time: NULL until the first heartbeat.
func heartbeatColumn(t time.Time) sql.NullTime {
	return sql.NullTime{Time: t.UTC(), Valid: !t.IsZero()}
}

// createSteward inserts a new record with the times it holds.
func (s *DatabaseStewardStore) createSteward(ctx context.Context, record *business.StewardRecord) error {
	if record.ID == "" {
		return fmt.Errorf("database: steward ID cannot be empty")
	}

	keyPub := record.IdentityKeyPub
	if keyPub == nil {
		keyPub = []byte{}
	}

	capabilitiesJSON, err := business.EncodeStewardCapabilities(record.Capabilities)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}

	lastRunJSON, removalJSON, err := business.EncodeRegisteredSteward(record)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin register steward tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, record.TenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO steward_records
			(id, tenant_id, hostname, platform, arch, version, ip_address, status,
			 registered_at, last_seen, last_heartbeat_at,
			 device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json, hidden, health_reasons, capabilities,
			 launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
			 launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)`,
		record.ID,
		record.TenantID,
		record.Hostname,
		record.Platform,
		record.Arch,
		record.Version,
		record.IPAddress,
		string(record.StatusOrRegistered()),
		record.RegisteredAt.UTC(),
		record.LastSeen.UTC(),
		heartbeatColumn(record.LastHeartbeatAt),
		record.DeviceID,
		keyPub,
		record.KeyProtectionLevel,
		record.KeyAlgorithm,
		record.LastProvenanceJSON,
		record.Hidden,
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
	if err != nil {
		return s.classifyRegisterError(ctx, record.ID, err)
	}
	return tx.Commit()
}

// classifyRegisterError maps an INSERT failure from RegisterSteward to a store error.
func (s *DatabaseStewardStore) classifyRegisterError(ctx context.Context, stewardID string, err error) error {
	// Issue #3403: disambiguate the two unique violations by primary key rather
	// than by which index Postgres happened to report. Re-registering the SAME
	// steward violates both the primary key and uq_steward_records_tenant_device,
	// and that case must stay ErrStewardAlreadyExists so an idempotent claim retry
	// remains benign. Only a violation with no row under this ID is a genuine
	// device_id conflict with a DIFFERENT steward. The tx is aborted at this point,
	// so the probe runs on the pool.
	if !strings.Contains(err.Error(), "duplicate key") && !strings.Contains(err.Error(), "unique") {
		return fmt.Errorf("database: failed to register steward %s: %w", stewardID, err)
	}
	var exists int
	probeErr := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM steward_records WHERE id = $1`, stewardID).Scan(&exists)
	if probeErr != nil && strings.Contains(err.Error(), "uq_steward_records_tenant_device") {
		return business.ErrStewardDeviceIDConflict
	}
	return business.ErrStewardAlreadyExists
}

// UpdateHeartbeat updates last_heartbeat_at and last_seen to now. An empty
// version leaves the stored version unchanged. A lost record becomes active.
func (s *DatabaseStewardStore) UpdateHeartbeat(ctx context.Context, stewardID, version string) error {
	now := time.Now().UTC()

	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin update heartbeat tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET last_heartbeat_at = $2, last_seen = $2,
			version = CASE WHEN $3::text = '' THEN version ELSE $3::text END,
			status = CASE WHEN status = $4::text THEN $5::text ELSE status END
		WHERE id = $1`,
		stewardID, now, version, string(business.StewardStatusLost), string(business.StewardStatusActive))
	if err != nil {
		return fmt.Errorf("database: failed to update heartbeat for %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// fetchStewardTenant looks up the tenant_id for stewardID. Used ahead of an
// UPDATE/DELETE that needs app.current_tenant set for RLS (Issue #4321): the read
// itself relies on rls_read's permissive-when-unset branch, so it works on a
// connection that has not set a tenant.
func (s *DatabaseStewardStore) fetchStewardTenant(ctx context.Context, stewardID string) (string, error) {
	var tenantID string
	err := s.db.QueryRowContext(ctx, `SELECT tenant_id FROM steward_records WHERE id = $1`, stewardID).Scan(&tenantID)
	if err == sql.ErrNoRows {
		return "", business.ErrStewardNotFound
	}
	if err != nil {
		return "", fmt.Errorf("database: failed to fetch steward tenant for %s: %w", stewardID, err)
	}
	return tenantID, nil
}

// GetSteward retrieves the record for the given steward ID.
func (s *DatabaseStewardStore) GetSteward(ctx context.Context, stewardID string) (*business.StewardRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json, hidden, health_reasons, capabilities,
		       launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM steward_records WHERE id = $1`, stewardID)
	return scanStewardDBRow(row)
}

// GetStewardByDeviceID retrieves the record whose device_id matches the given
// fingerprint, with NO tenant predicate. Device identifiers are allowed to
// collide across tenants by design, so when more than one row matches, the
// row with the lexicographically smallest id is returned — ORDER BY id ASC
// makes this deterministic instead of leaving the choice to whichever row the
// planner visits first. See the interface doc comment (business.StewardStore)
// for who may call this unscoped form.
// Returns ErrStewardNotFound when no matching record exists.
// Callers must inspect the returned record's Status and return ErrStewardRevoked if
// Status == StewardStatusRevoked (revocation-before-PoP ordering invariant, ADR-010 §3).
func (s *DatabaseStewardStore) GetStewardByDeviceID(ctx context.Context, deviceID string) (*business.StewardRecord, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("database: device ID cannot be empty")
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json, hidden, health_reasons, capabilities,
		       launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM steward_records WHERE device_id = $1 ORDER BY (status = 'deregistered') ASC, id ASC LIMIT 1`, deviceID)
	return scanStewardDBRow(row)
}

// GetStewardByDeviceIDForTenant retrieves the record whose device_id matches
// the given fingerprint AND whose tenant_id matches tenantID. Returns
// ErrStewardNotFound when no matching record exists in the given tenant, even
// if deviceID matches a record belonging to a different tenant.
func (s *DatabaseStewardStore) GetStewardByDeviceIDForTenant(ctx context.Context, deviceID, tenantID string) (*business.StewardRecord, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("database: device ID cannot be empty")
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json, hidden, health_reasons, capabilities,
		       launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM steward_records WHERE device_id = $1 AND tenant_id = $2 ORDER BY (status = 'deregistered') ASC, id ASC LIMIT 1`,
		deviceID, tenantID)
	return scanStewardDBRow(row)
}

// ListStewards returns all steward records regardless of status.
func (s *DatabaseStewardStore) ListStewards(ctx context.Context) ([]*business.StewardRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, tenant_id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json, hidden, health_reasons, capabilities,
		       launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM steward_records ORDER BY registered_at ASC`)
	if err != nil {
		return nil, fmt.Errorf("database: failed to list stewards: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanStewardDBRows(rows)
}

// ListStewardsByStatus returns records with the given status, enforcing tenant isolation.
func (s *DatabaseStewardStore) ListStewardsByStatus(ctx context.Context, status business.StewardStatus) ([]*business.StewardRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, tenant_id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json, hidden, health_reasons, capabilities,
		       launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM steward_records WHERE status = $1 ORDER BY registered_at ASC`,
		string(status))
	if err != nil {
		return nil, fmt.Errorf("database: failed to list stewards by status: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanStewardDBRows(rows)
}

// UpdateStewardStatus sets the lifecycle status and bumps last_seen.
func (s *DatabaseStewardStore) UpdateStewardStatus(ctx context.Context, stewardID string, status business.StewardStatus) error {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin update steward status tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET status = $2, last_seen = $3 WHERE id = $1`,
		stewardID, string(status), time.Now().UTC())
	if err != nil {
		return fmt.Errorf("database: failed to update steward status %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// TransitionStewardStatus applies status only if the stored status is in from.
// The check is part of the UPDATE's WHERE clause, so it is atomic with the write.
func (s *DatabaseStewardStore) TransitionStewardStatus(ctx context.Context, stewardID string, status business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return false, err
	}
	fromStrs := make([]string, len(from))
	for i, f := range from {
		fromStrs[i] = string(f)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("database: failed to begin transition steward status tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return false, fmt.Errorf("database: failed to set tenant context: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET status = $2, last_seen = $3
		WHERE id = $1 AND status = ANY($4)`,
		stewardID, string(status), time.Now().UTC(), pq.Array(fromStrs))
	if err != nil {
		return false, fmt.Errorf("database: failed to transition steward status %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("database: failed to commit steward status transition: %w", err)
	}
	return n > 0, nil
}

// SetStewardHidden sets the operator-controlled visibility flag for the given steward.
func (s *DatabaseStewardStore) SetStewardHidden(ctx context.Context, stewardID string, hidden bool) error {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin set hidden tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET hidden = $2 WHERE id = $1`,
		stewardID, hidden)
	if err != nil {
		return fmt.Errorf("database: failed to set hidden flag for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// SetHealthReasons replaces the steward's current health reason set.
func (s *DatabaseStewardStore) SetHealthReasons(ctx context.Context, stewardID string, reasons []business.HealthReasonRecord) error {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin set health reasons tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET health_reasons = $2 WHERE id = $1`,
		stewardID, encodeHealthReasons(reasons))
	if err != nil {
		return fmt.Errorf("database: failed to set health reasons for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// RecordConnectionFailure replaces the reason set of a steward that never connected.
// The condition is part of the UPDATE, so it cannot go stale.
func (s *DatabaseStewardStore) RecordConnectionFailure(ctx context.Context, stewardID string, reason business.HealthReasonRecord) (bool, error) {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return false, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("database: failed to begin record connection failure tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return false, fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET health_reasons = $2
		WHERE id = $1 AND status = $3 AND last_heartbeat_at IS NULL`,
		stewardID, encodeHealthReasons([]business.HealthReasonRecord{reason}), string(business.StewardStatusRegistered))
	if err != nil {
		return false, fmt.Errorf("database: failed to record connection failure for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("database: failed to commit connection failure: %w", err)
	}
	return n > 0, nil
}

// SetLauncherIdentity replaces the launcher report (version, hash, change
// status, declared version and placement status) on the record.
func (s *DatabaseStewardStore) SetLauncherIdentity(ctx context.Context, stewardID string, r business.LauncherReport) error {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin set launcher identity tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET launcher_version = $2, launcher_sha256 = $3,
			launcher_change_state = $4, launcher_change_version = $5,
			launcher_declared_version = $6, launcher_placement_state = $7, launcher_placement_error = $8
		WHERE id = $1`,
		stewardID, r.LauncherVersion, r.LauncherSHA256, r.LauncherChangeState, r.LauncherChangeVersion,
		r.LauncherDeclaredVersion, r.LauncherPlacementState, r.LauncherPlacementError)
	if err != nil {
		return fmt.Errorf("database: failed to set launcher identity for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// ResetCapabilities starts a new connection's capability record (state pending).
func (s *DatabaseStewardStore) ResetCapabilities(ctx context.Context, stewardID, connectionID string) error {
	rec, err := business.NewPendingStewardCapabilities(connectionID, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	encoded, err := business.EncodeStewardCapabilities(rec)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin reset capabilities tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET capabilities = $2 WHERE id = $1`,
		stewardID, encoded)
	if err != nil {
		return fmt.Errorf("database: failed to reset capabilities for steward %s: %w", stewardID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// DeclareCapabilities stores c only while the stored record still belongs to
// connectionID. The row is locked (FOR UPDATE) for the compare and the write, so
// a concurrent ResetCapabilities cannot interleave between them.
func (s *DatabaseStewardStore) DeclareCapabilities(ctx context.Context, stewardID, connectionID string, c business.StewardCapabilityRecord) (bool, error) {
	return s.swapStewardColumn(ctx, stewardID, stewardColumnSwap{
		selectSQL: `SELECT capabilities, tenant_id FROM steward_records WHERE id = $1 FOR UPDATE`,
		updateSQL: `UPDATE steward_records SET capabilities = $2 WHERE id = $1`,
		noun:      "capabilities",
		verb:      "declare capabilities",
	}, func(existing, _ string) (string, bool, error) {
		return business.ApplyStewardCapabilityDeclaration(existing, connectionID, c, time.Now().UTC())
	})
}

// RecordRun replaces the steward's last run result unless run is older than the
// stored one (business.StewardRunSupersedes).
func (s *DatabaseStewardStore) RecordRun(ctx context.Context, stewardID string, run business.StewardRunResult) (bool, error) {
	return s.swapStewardColumn(ctx, stewardID, stewardColumnSwap{
		selectSQL: `SELECT last_run, tenant_id FROM steward_records WHERE id = $1 FOR UPDATE`,
		updateSQL: `UPDATE steward_records SET last_run = $2 WHERE id = $1`,
		noun:      "last run",
		verb:      "record run",
	}, func(existing, tenantID string) (string, bool, error) {
		return business.ApplyStewardRun(existing, tenantID, run)
	})
}

// CompareAndSetRemoval replaces the steward's removal when the stored revision is
// expectRevision, with the row locked for the compare and the write.
//
//duplication:justified pkg/storage/providers/sqlite/steward_store.go -- SQL dialect twin: each passes its own statements to its own locked column swap
func (s *DatabaseStewardStore) CompareAndSetRemoval(ctx context.Context, stewardID string, expectRevision int64, next business.StewardRemoval) (*business.StewardRemoval, bool, error) {
	var stored *business.StewardRemoval
	applied, err := s.swapStewardColumn(ctx, stewardID, stewardColumnSwap{
		selectSQL: `SELECT removal, tenant_id FROM steward_records WHERE id = $1 FOR UPDATE`,
		updateSQL: `UPDATE steward_records SET removal = $2 WHERE id = $1`,
		noun:      "removal",
		verb:      "set removal",
	}, func(existing, tenantID string) (encoded string, applied bool, err error) {
		encoded, stored, applied, err = business.ApplyStewardRemoval(existing, tenantID, expectRevision, next)
		return encoded, applied, err
	})
	if errors.Is(err, business.ErrStewardNotFound) {
		// Row security also hides the row when the steward moved to another tenant
		// since its tenant was read: that is a lost compare, not a missing steward.
		record, readErr := s.GetSteward(ctx, stewardID)
		if readErr != nil {
			return nil, false, readErr
		}
		return record.Removal, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return stored, applied, nil
}

// stewardColumnSwap holds the statements of a locked compare and write on one
// column and the words its errors use. selectSQL must lock the row.
type stewardColumnSwap struct {
	selectSQL, updateSQL string
	noun, verb           string
}

// swapStewardColumn writes the value apply derives from the stored one, with the
// row locked in between, under the steward's tenant.
func (s *DatabaseStewardStore) swapStewardColumn(ctx context.Context, stewardID string, q stewardColumnSwap, apply func(existing, tenantID string) (string, bool, error)) (bool, error) {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return false, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("database: failed to begin %s tx: %w", q.verb, err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return false, fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	var existing string
	err = tx.QueryRowContext(ctx, q.selectSQL, stewardID).Scan(&existing, &tenantID)
	if err == sql.ErrNoRows {
		return false, business.ErrStewardNotFound
	}
	if err != nil {
		return false, fmt.Errorf("database: failed to read %s for steward %s: %w", q.noun, stewardID, err)
	}
	encoded, applied, err := apply(existing, tenantID)
	if err != nil {
		return false, fmt.Errorf("database: %w", err)
	}
	if !applied {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, q.updateSQL, stewardID, encoded); err != nil {
		return false, fmt.Errorf("database: failed to %s for steward %s: %w", q.verb, stewardID, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("database: failed to commit %s for steward %s: %w", q.verb, stewardID, err)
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
func (s *DatabaseStewardStore) SetStewardProvenance(ctx context.Context, stewardID, provenanceJSON string) error {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin set provenance tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records SET last_provenance_json = $2 WHERE id = $1`,
		stewardID, provenanceJSON)
	if err != nil {
		return fmt.Errorf("database: failed to set provenance for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// RebindStewardIdentity replaces the steward's device identity, clears its
// provenance baseline and ends its removal (StewardRemoval.Rebound). A device_id
// held by another live steward in the tenant is reported as
// ErrStewardDeviceIDConflict.
func (s *DatabaseStewardStore) RebindStewardIdentity(ctx context.Context, stewardID, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	return s.rebind(ctx, stewardID, nil, deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm)
}

// RebindStewardIdentityIf is RebindStewardIdentity guarded by a compare-and-swap
// on the stored identity key: the key is read with the row locked, so concurrent
// callers holding the same expected key cannot both match.
func (s *DatabaseStewardStore) RebindStewardIdentityIf(ctx context.Context, stewardID string, expectedOldKey []byte, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	if expectedOldKey == nil {
		expectedOldKey = []byte{}
	}
	return s.rebind(ctx, stewardID, &expectedOldKey, deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm)
}

// rebind performs the rebind in one transaction with the row locked. A non-nil
// expectedOldKey makes it conditional on the stored identity key.
func (s *DatabaseStewardStore) rebind(ctx context.Context, stewardID string, expectedOldKey *[]byte, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	tenantID, err := s.fetchStewardTenant(ctx, stewardID)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin rebind identity tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}

	removal, err := lockReboundRemoval(ctx, tx, stewardID, expectedOldKey)
	if err != nil {
		return err
	}
	if identityKeyPub == nil {
		identityKeyPub = []byte{}
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE steward_records
		SET device_id = $2, identity_key_pub = $3, key_protection_level = $4, key_algorithm = $5, last_provenance_json = '', removal = $6
		WHERE id = $1`,
		stewardID, deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm, removal)
	if err != nil {
		if strings.Contains(err.Error(), "uq_steward_records_tenant_device") {
			return business.ErrStewardDeviceIDConflict
		}
		return fmt.Errorf("database: failed to rebind identity for steward %s: %w", stewardID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// lockReboundRemoval locks the row of stewardID and returns the removal to store
// with a rebind. A non-nil expectedOldKey must equal the stored identity key; a
// NULL key equals none.
func lockReboundRemoval(ctx context.Context, tx *sql.Tx, stewardID string, expectedOldKey *[]byte) (string, error) {
	var removal, tenantID string
	var key []byte
	err := tx.QueryRowContext(ctx,
		`SELECT removal, tenant_id, identity_key_pub FROM steward_records WHERE id = $1 FOR UPDATE`,
		stewardID).Scan(&removal, &tenantID, &key)
	if err == sql.ErrNoRows {
		return "", business.ErrStewardNotFound
	}
	if err != nil {
		return "", fmt.Errorf("database: failed to read removal for steward %s: %w", stewardID, err)
	}
	if expectedOldKey != nil && (key == nil || !bytes.Equal(key, *expectedOldKey)) {
		return "", business.ErrIdentityKeyChanged
	}
	if removal, err = business.ReboundStewardRemoval(removal, tenantID, time.Now().UTC()); err != nil {
		return "", fmt.Errorf("database: %w", err)
	}
	return removal, nil
}

// DeregisterSteward marks the steward as deregistered. Records are retained for audit.
func (s *DatabaseStewardStore) DeregisterSteward(ctx context.Context, stewardID string) error {
	return s.UpdateStewardStatus(ctx, stewardID, business.StewardStatusDeregistered)
}

// UpdateStewardTenant moves a steward to a different tenant by updating its tenant_id
// column, guarded by the expectedTenantID compare-and-swap.
//
// steward_records' rls_update policy (Issue #4321) requires the row targeted by
// UPDATE to belong to app.current_tenant -- set here to expectedTenantID, the
// source tenant -- and its WITH CHECK accepts a row carrying newTenantID only when
// newTenantID is the transaction-local app.tenant_move_target, which only this method
// sets. rls_read admits that same target, because Postgres also applies SELECT
// policies to the new row of an UPDATE whose WHERE reads the table. That narrow
// exception exists specifically for this method: USING and a plain tenant-scoped
// WITH CHECK read the same current_setting() value within one statement, so without
// a named target a tenant-scoped WITH CHECK would make any cross-tenant move
// impossible for every caller, not just an unauthorized one. Authorization for the
// move itself happens above this layer (handlers_stewards.go's handleMoveSteward
// requires a root caller or a scoped admin whose scope covers both tenants); the
// target only ensures a raw SQL session that skips that layer can't move a row
// without naming its destination.
func (s *DatabaseStewardStore) UpdateStewardTenant(ctx context.Context, stewardID, expectedTenantID, newTenantID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: failed to begin update steward tenant tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := setTenantLocal(ctx, tx, expectedTenantID); err != nil {
		return fmt.Errorf("database: failed to set tenant context: %w", err)
	}
	if err := setTenantMoveTarget(ctx, tx, newTenantID); err != nil {
		return fmt.Errorf("database: failed to authorize tenant move: %w", err)
	}

	lastRun, removal, err := readMovedStewardColumns(ctx, tx, stewardID, expectedTenantID, newTenantID)
	if err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE steward_records SET tenant_id = $2, last_run = $4, removal = $5 WHERE id = $1 AND tenant_id = $3`,
		stewardID, newTenantID, expectedTenantID, lastRun, removal)
	if err != nil {
		return fmt.Errorf("database: failed to update tenant for steward %s: %w", stewardID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return business.ErrStewardNotFound
	}
	return tx.Commit()
}

// readMovedStewardColumns locks the row of a steward that moves to newTenantID and
// returns its last run and removal without what the previous tenant wrote, which
// the new one must not read.
func readMovedStewardColumns(ctx context.Context, tx *sql.Tx, stewardID, expectedTenantID, newTenantID string) (lastRun, removal string, err error) {
	err = tx.QueryRowContext(ctx,
		`SELECT last_run, removal FROM steward_records WHERE id = $1 AND tenant_id = $2 FOR UPDATE`,
		stewardID, expectedTenantID).Scan(&lastRun, &removal)
	if err == sql.ErrNoRows {
		return "", "", business.ErrStewardNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("database: failed to read last run and removal for steward %s: %w", stewardID, err)
	}
	if lastRun, err = business.MovedStewardRun(lastRun); err != nil {
		return "", "", fmt.Errorf("database: %w", err)
	}
	if removal, err = business.MovedStewardRemoval(removal, newTenantID, time.Now().UTC()); err != nil {
		return "", "", fmt.Errorf("database: %w", err)
	}
	return lastRun, removal, nil
}

// GetStewardsSeen returns all stewards whose last_seen is after the given time.
func (s *DatabaseStewardStore) GetStewardsSeen(ctx context.Context, since time.Time) ([]*business.StewardRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, tenant_id, hostname, platform, arch, version, ip_address, status,
		       registered_at, last_seen, last_heartbeat_at,
		       device_id, identity_key_pub, key_protection_level, key_algorithm, last_provenance_json, hidden, health_reasons, capabilities,
		       launcher_version, launcher_sha256, launcher_change_state, launcher_change_version,
		       launcher_declared_version, launcher_placement_state, launcher_placement_error, last_run, removal
		FROM steward_records WHERE last_seen > $1 ORDER BY last_seen DESC`,
		since)
	if err != nil {
		return nil, fmt.Errorf("database: failed to get stewards seen since %v: %w", since, err)
	}
	defer func() { _ = rows.Close() }()
	return scanStewardDBRows(rows)
}

// HealthCheck verifies the database is reachable.
func (s *DatabaseStewardStore) HealthCheck(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// ── helpers ───────────────────────────────────────────────────────────────────

func scanStewardDBRow(row *sql.Row) (*business.StewardRecord, error) {
	r := &business.StewardRecord{}
	var statusStr string
	var registeredAt, lastSeen time.Time
	var lastHeartbeat sql.NullTime
	var keyPub []byte
	var reasonsJSON, capabilitiesJSON, lastRunJSON, removalJSON string

	err := row.Scan(
		&r.ID, &r.TenantID, &r.Hostname, &r.Platform, &r.Arch, &r.Version, &r.IPAddress,
		&statusStr, &registeredAt, &lastSeen, &lastHeartbeat,
		&r.DeviceID, &keyPub, &r.KeyProtectionLevel, &r.KeyAlgorithm, &r.LastProvenanceJSON, &r.Hidden, &reasonsJSON, &capabilitiesJSON,
		&r.LauncherVersion, &r.LauncherSHA256, &r.LauncherChangeState, &r.LauncherChangeVersion,
		&r.LauncherDeclaredVersion, &r.LauncherPlacementState, &r.LauncherPlacementError, &lastRunJSON, &removalJSON,
	)
	if err == sql.ErrNoRows {
		return nil, business.ErrStewardNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("database: failed to scan steward: %w", err)
	}
	r.Status = business.StewardStatus(statusStr)
	r.RegisteredAt = registeredAt
	r.LastSeen = lastSeen
	if lastHeartbeat.Valid {
		r.LastHeartbeatAt = lastHeartbeat.Time
	}
	r.IdentityKeyPub = keyPub
	r.HealthReasons = decodeHealthReasons(reasonsJSON)
	r.Capabilities = business.DecodeStewardCapabilities(capabilitiesJSON)
	r.LastRun = business.DecodeStewardRun(lastRunJSON, r.TenantID)
	r.Removal = business.DecodeStewardRemoval(removalJSON, r.TenantID)
	return r, nil
}

func scanStewardDBRows(rows *sql.Rows) ([]*business.StewardRecord, error) {
	var records []*business.StewardRecord
	for rows.Next() {
		r := &business.StewardRecord{}
		var statusStr string
		var registeredAt, lastSeen time.Time
		var lastHeartbeat sql.NullTime
		var keyPub []byte
		var reasonsJSON, capabilitiesJSON, lastRunJSON, removalJSON string

		if err := rows.Scan(
			&r.ID, &r.TenantID, &r.Hostname, &r.Platform, &r.Arch, &r.Version, &r.IPAddress,
			&statusStr, &registeredAt, &lastSeen, &lastHeartbeat,
			&r.DeviceID, &keyPub, &r.KeyProtectionLevel, &r.KeyAlgorithm, &r.LastProvenanceJSON, &r.Hidden, &reasonsJSON, &capabilitiesJSON,
			&r.LauncherVersion, &r.LauncherSHA256, &r.LauncherChangeState, &r.LauncherChangeVersion,
			&r.LauncherDeclaredVersion, &r.LauncherPlacementState, &r.LauncherPlacementError, &lastRunJSON, &removalJSON,
		); err != nil {
			return nil, fmt.Errorf("database: failed to scan steward row: %w", err)
		}
		r.Status = business.StewardStatus(statusStr)
		r.RegisteredAt = registeredAt
		r.LastSeen = lastSeen
		if lastHeartbeat.Valid {
			r.LastHeartbeatAt = lastHeartbeat.Time
		}
		r.IdentityKeyPub = keyPub
		r.HealthReasons = decodeHealthReasons(reasonsJSON)
		r.Capabilities = business.DecodeStewardCapabilities(capabilitiesJSON)
		r.LastRun = business.DecodeStewardRun(lastRunJSON, r.TenantID)
		r.Removal = business.DecodeStewardRemoval(removalJSON, r.TenantID)
		records = append(records, r)
	}
	return records, rows.Err()
}
