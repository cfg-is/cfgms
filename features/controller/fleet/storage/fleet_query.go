// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package storage provides fleet query capabilities for steward DNA records.
//
// FleetQuery enables the controller to search stewards persisted in the DNA
// storage backend. Filter fields map directly to indexed SQL columns so large
// fleets can be searched efficiently without full-table scans.

package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/logging"
)

// FleetFilter defines the filter criteria for querying steward DNA records.
// All non-empty fields are ANDed together in the SQL WHERE clause.
// Each field maps to a dedicated indexed column in dna_history.
type FleetFilter struct {
	// TenantID restricts results to a specific tenant (maps to idx_dna_tenant).
	TenantID string
	// OS restricts results to a specific operating system (maps to idx_dna_os).
	OS string
	// Architecture restricts results by CPU architecture (maps to idx_dna_architecture).
	Architecture string
	// Status restricts results by steward status, e.g. "active" (maps to idx_dna_status).
	Status string
	// DeviceIDs restricts results to specific device IDs.
	DeviceIDs []string
	// Limit caps the number of results returned (0 = no limit).
	Limit int
	// Offset skips the first N results for pagination.
	Offset int
	// WithoutDNA leaves the DNA out of the records: it is neither read nor decoded.
	WithoutDNA bool
}

// FleetRecord is a lightweight steward record returned by fleet queries.
// It contains the indexed fleet fields plus the latest DNA snapshot.
type FleetRecord struct {
	DeviceID     string        `json:"device_id"`
	TenantID     string        `json:"tenant_id"`
	OS           string        `json:"os"`
	Architecture string        `json:"architecture"`
	Hostname     string        `json:"hostname"`
	Status       string        `json:"status"`
	Version      int64         `json:"version"`
	StoredAt     time.Time     `json:"stored_at"`
	ContentHash  string        `json:"content_hash"`
	DNA          *commonpb.DNA `json:"dna,omitempty"`
}

// FleetQueryResult holds the result of a fleet query.
type FleetQueryResult struct {
	Records    []*FleetRecord `json:"records"`
	TotalCount int64          `json:"total_count"`
	Filter     *FleetFilter   `json:"filter"`
}

// QueryFleet queries the storage backend for steward DNA records matching the
// given filter. Each non-empty filter field maps to an indexed column, so the
// query is efficient even for fleets with tens of thousands of devices.
//
// Only the latest DNA record per device is returned.
func (m *Manager) QueryFleet(ctx context.Context, filter *FleetFilter) (*FleetQueryResult, error) {
	if err := m.calls.enter(); err != nil {
		return nil, err
	}
	defer m.calls.leave()
	if filter == nil {
		filter = &FleetFilter{}
	}

	switch backend := m.storage.(type) {
	case *SQLiteBackend:
		return backend.QueryFleet(ctx, filter)
	case *DatabaseBackend:
		return backend.QueryFleet(ctx, filter)
	default:
		return nil, fmt.Errorf("fleet query requires SQLite or database backend, got %T", m.storage)
	}
}

// fleetQuerySQL builds the query of the latest record of each device that matches
// filter, ordered by device ID, and its arguments. placeholder gives the numbered
// parameter n of the backend. When the filter names devices, the search for the latest
// versions reads only their rows. Their IDs are the first parameters and both
// conditions use the same ones, so the query takes one parameter for each ID.
//
// Every value is bound through a placeholder; the query text holds no caller input.
func fleetQuerySQL(filter *FleetFilter, placeholder func(n int) string) (string, []interface{}) {
	var args []interface{}
	bind := func(value string) string {
		args = append(args, value)
		return placeholder(len(args))
	}

	var named string
	if len(filter.DeviceIDs) > 0 {
		params := make([]string, len(filter.DeviceIDs))
		for i, id := range filter.DeviceIDs {
			params[i] = bind(id)
		}
		named = "device_id IN (" + strings.Join(params, ",") + ")"
	}

	var conditions []string
	latestWhere := ""
	if named != "" {
		latestWhere = " WHERE " + named
		conditions = append(conditions, "h."+named)
	}
	for _, field := range []struct{ column, value string }{
		{"h.tenant_id", filter.TenantID},
		{"h.os", filter.OS},
		{"h.architecture", filter.Architecture},
		{"h.status", filter.Status},
	} {
		if field.value != "" {
			conditions = append(conditions, field.column+" = "+bind(field.value))
		}
	}

	dnaColumn := "h.dna_json"
	if filter.WithoutDNA {
		dnaColumn = "''"
	}

	// Subquery: keep only the latest version per device
	query := `
		WITH latest AS (
			SELECT device_id, MAX(version) AS max_version
			FROM dna_history` + latestWhere + `
			GROUP BY device_id
		)
		SELECT h.device_id, h.tenant_id, h.os, h.architecture, h.hostname,
		       h.status, h.version, h.timestamp, h.content_hash, ` + dnaColumn + `
		FROM dna_history h
		INNER JOIN latest l ON h.device_id = l.device_id AND h.version = l.max_version
	` // #nosec G202 -- latestWhere and dnaColumn hold static text and placeholders only
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	return query + " ORDER BY h.device_id", args
}

// paginated reports whether the filter limits the records returned, so that the number
// of matching records must be counted by a query of its own.
func (f *FleetFilter) paginated() bool { return f.Limit > 0 || f.Offset > 0 }

// QueryFleet executes the fleet query against the SQLite backend.
func (b *SQLiteBackend) QueryFleet(ctx context.Context, filter *FleetFilter) (*FleetQueryResult, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	return runFleetQuery(ctx, b.db, b.logger, "?%d", filter)
}

// runFleetQuery is QueryFleet of both backends. numbered is the format of a numbered
// parameter of the backend. The caller holds the lock its backend needs.
func runFleetQuery(ctx context.Context, db *sql.DB, logger logging.Logger, numbered string, filter *FleetFilter) (*FleetQueryResult, error) {
	query, args := fleetQuerySQL(filter, func(n int) string { return fmt.Sprintf(numbered, n) })

	// Count query for pagination metadata. Without pagination the records returned
	// are all that match, and are counted below.
	var totalCount int64
	if filter.paginated() {
		countQuery := `SELECT COUNT(*) FROM (` + query + `) sub`
		if err := db.QueryRowContext(ctx, countQuery, args...).Scan(&totalCount); err != nil {
			return nil, fmt.Errorf("failed to count fleet query results: %w", err)
		}
	}

	// Apply pagination. LIMIT/OFFSET are formatted as integers (%d) which is
	// type-safe — Go's type system prevents string injection through int values.
	if filter.Limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", filter.Limit)
	}
	if filter.Offset > 0 {
		query += fmt.Sprintf(" OFFSET %d", filter.Offset)
	}

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to execute fleet query: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Close() error is non-actionable after row iteration completes

	records, err := scanFleetRecords(rows, filter.WithoutDNA, logger)
	if err != nil {
		return nil, err
	}
	if !filter.paginated() {
		totalCount = int64(len(records))
	}

	return &FleetQueryResult{
		Records:    records,
		TotalCount: totalCount,
		Filter:     filter,
	}, nil
}

// scanFleetRecords reads the rows of a fleet query. A record whose DNA cannot be
// decoded is returned without DNA, and so is every record with withoutDNA.
func scanFleetRecords(rows *sql.Rows, withoutDNA bool, logger logging.Logger) ([]*FleetRecord, error) {
	var records []*FleetRecord
	for rows.Next() {
		var rec FleetRecord
		var storedAt time.Time
		var dnaJSON string

		if err := rows.Scan(
			&rec.DeviceID,
			&rec.TenantID,
			&rec.OS,
			&rec.Architecture,
			&rec.Hostname,
			&rec.Status,
			&rec.Version,
			&storedAt,
			&rec.ContentHash,
			&dnaJSON,
		); err != nil {
			return nil, fmt.Errorf("failed to scan fleet record: %w", err)
		}
		rec.StoredAt = storedAt
		if !withoutDNA {
			rec.DNA = decodeFleetDNA(rec.DeviceID, dnaJSON, logger)
		}

		records = append(records, &rec)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fleet query row iteration error: %w", err)
	}
	return records, nil
}

// decodeFleetDNA decodes the stored DNA of a device. A failure is logged and gives nil.
func decodeFleetDNA(deviceID, dnaJSON string, logger logging.Logger) *commonpb.DNA {
	var dna commonpb.DNA
	if err := json.Unmarshal([]byte(dnaJSON), &dna); err != nil {
		logger.Warn("Failed to unmarshal DNA JSON for fleet record",
			"device_id", logging.SanitizeLogValue(deviceID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	return &dna
}

// ListAllDeviceIDs returns the device IDs of all stewards in storage.
// Used during controller startup to warm the in-memory registry.
func (m *Manager) ListAllDeviceIDs(ctx context.Context) ([]string, error) {
	if err := m.calls.enter(); err != nil {
		return nil, err
	}
	defer m.calls.leave()
	switch backend := m.storage.(type) {
	case *SQLiteBackend:
		return backend.listAllDeviceIDs(ctx)
	case *DatabaseBackend:
		return backend.listAllDeviceIDs(ctx)
	default:
		return nil, fmt.Errorf("ListAllDeviceIDs requires SQLite or database backend, got %T", m.storage)
	}
}

// Ping performs a cheap O(1) round-trip to the durable store to confirm it is
// reachable and queryable. Unlike an object-presence/liveness check, a
// successful Ping proves the controller can actually talk to its backend — the
// real-state signal a readiness probe needs (Issue #2012). Used by
// ControllerService.StorageReady and the blue/green cutover smoketest.
func (m *Manager) Ping(ctx context.Context) error {
	if err := m.calls.enter(); err != nil {
		return err
	}
	defer m.calls.leave()
	switch backend := m.storage.(type) {
	case *SQLiteBackend:
		return backend.ping(ctx)
	case *DatabaseBackend:
		return backend.ping(ctx)
	default:
		return fmt.Errorf("Ping requires SQLite or database backend, got %T", m.storage)
	}
}

// ping issues a trivial SELECT to confirm the SQLite connection is live and the
// driver can execute a query. Cheap enough to run on every readiness probe even
// at fleet scale (no table scan), bounded by the caller's context deadline.
func (b *SQLiteBackend) ping(ctx context.Context) error {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	var one int
	if err := b.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
		return fmt.Errorf("sqlite ping failed: %w", err)
	}
	return nil
}

// GetLatestByDeviceID returns the most recent DNA record for a device, read
// directly from the SQL store. Unlike GetLatest, it does not consult the
// in-memory index, which starts empty after a controller restart — so this is
// the path LoadFromStorage must use to warm the steward registry on startup.
func (m *Manager) GetLatestByDeviceID(ctx context.Context, deviceID string) (*DNARecord, error) {
	if err := m.calls.enter(); err != nil {
		return nil, err
	}
	defer m.calls.leave()
	switch backend := m.storage.(type) {
	case *SQLiteBackend:
		return backend.GetLatestByDeviceID(ctx, deviceID)
	case *DatabaseBackend:
		return backend.GetLatestByDeviceID(ctx, deviceID)
	default:
		return nil, fmt.Errorf("GetLatestByDeviceID requires SQLite or database backend, got %T", m.storage)
	}
}

// GetHistoryByDeviceID returns all DNA records for a device in version-descending
// order, read directly from the SQL store. Unlike GetHistory (which consults the
// in-memory index), this path returns correct results after a controller restart
// when the in-memory index starts empty.
//
// options may be nil; Limit, Offset, and TimeRange are applied when set.
// The second return value is the total count of matching records before pagination.
func (m *Manager) GetHistoryByDeviceID(ctx context.Context, deviceID string, options *QueryOptions) ([]*DNARecord, int64, error) {
	if err := m.calls.enter(); err != nil {
		return nil, 0, err
	}
	defer m.calls.leave()
	switch backend := m.storage.(type) {
	case *SQLiteBackend:
		return backend.GetHistoryByDeviceID(ctx, deviceID, options)
	default:
		return nil, 0, fmt.Errorf("GetHistoryByDeviceID requires SQLite backend, got %T", m.storage)
	}
}

// listAllDeviceIDs queries the distinct device IDs stored in dna_history.
func (b *SQLiteBackend) listAllDeviceIDs(ctx context.Context) ([]string, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	rows, err := b.db.QueryContext(ctx, `SELECT DISTINCT device_id FROM dna_history`)
	if err != nil {
		return nil, fmt.Errorf("failed to list device IDs: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Close() error is non-actionable after row iteration completes

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan device ID: %w", err)
		}
		ids = append(ids, id)
	}

	return ids, rows.Err()
}

// GetHistoryByDeviceID queries dna_history for all records belonging to a device,
// applying optional time-range and pagination from options. Results are ordered
// by version descending (newest first) to match MemoryIndexer.QueryRecords ordering.
func (b *SQLiteBackend) GetHistoryByDeviceID(ctx context.Context, deviceID string, options *QueryOptions) ([]*DNARecord, int64, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	conditions := []string{"device_id = ?"}
	args := []interface{}{deviceID}

	if options != nil && options.TimeRange != nil {
		// Bounds are normalised through the same canonical UTC layout the rows
		// were written with. The column compares as text, so a bound rendered in
		// any other zone would be compared character-by-character against a
		// differently-zoned row and select the wrong day. See sqliteTimestamp.
		conditions = append(conditions, "timestamp >= ?", "timestamp <= ?")
		args = append(args, sqliteTimestamp(options.TimeRange.Start), sqliteTimestamp(options.TimeRange.End))
	}

	where := " WHERE " + strings.Join(conditions, " AND ")

	// Count query for TotalCount (pagination-independent).
	countArgs := make([]interface{}, len(args))
	copy(countArgs, args)
	var totalCount int64
	if err := b.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM dna_history"+where, countArgs...).Scan(&totalCount); err != nil {
		return nil, 0, fmt.Errorf("failed to count history for device %s: %w", deviceID, err)
	}

	// where is built exclusively from static literal strings; all caller-supplied
	// values are bound through ? placeholders in args.
	query := "SELECT device_id, tenant_id, os, architecture, hostname, status," +
		" version, timestamp, dna_json, content_hash," +
		" original_size, compressed_size, compression_ratio, shard_id" +
		" FROM dna_history" + where + " ORDER BY version DESC" // #nosec G202 -- where uses only static string literals; user values bound via ? placeholders

	// LIMIT and OFFSET are formatted as integers (%d) — type-safe, no string injection risk.
	if options != nil && options.Limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", options.Limit)
	}
	if options != nil && options.Offset > 0 {
		query += fmt.Sprintf(" OFFSET %d", options.Offset)
	}

	rows, err := b.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query history for device %s: %w", deviceID, err)
	}
	defer rows.Close() //nolint:errcheck // rows.Close() error is non-actionable after row iteration completes

	var records []*DNARecord
	for rows.Next() {
		var rec DNARecord
		var storedAt time.Time
		var dnaJSON string
		if err := rows.Scan(
			&rec.DeviceID,
			&rec.TenantID,
			new(string), // os — available via DNA fragments
			new(string), // architecture
			new(string), // hostname
			&rec.Status,
			&rec.Version,
			&storedAt,
			&dnaJSON,
			&rec.ContentHash,
			&rec.OriginalSize,
			&rec.CompressedSize,
			&rec.CompressionRatio,
			&rec.ShardID,
		); err != nil {
			return nil, 0, fmt.Errorf("failed to scan history record for device %s: %w", deviceID, err)
		}
		rec.StoredAt = storedAt

		var dna commonpb.DNA
		if err := json.Unmarshal([]byte(dnaJSON), &dna); err != nil {
			return nil, 0, fmt.Errorf("failed to unmarshal DNA JSON for device %s: %w", deviceID, err)
		}
		rec.DNA = &dna

		records = append(records, &rec)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("history query row iteration error for device %s: %w", deviceID, err)
	}

	return records, totalCount, nil
}

// GetLatestByDeviceID retrieves the most recent DNA record for a device using
// SQL rather than the indexer, suitable for startup warm-loading.
func (b *SQLiteBackend) GetLatestByDeviceID(ctx context.Context, deviceID string) (*DNARecord, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	row := b.db.QueryRowContext(ctx, `
		SELECT device_id, tenant_id, os, architecture, hostname, status,
		       version, timestamp, dna_json, content_hash,
		       original_size, compressed_size, compression_ratio, shard_id
		FROM dna_history
		WHERE device_id = ?
		ORDER BY version DESC
		LIMIT 1
	`, deviceID)

	return scanLatestDNARecord(row, deviceID, "")
}

// scanLatestDNARecord reads the row of a latest-DNA query shared by the SQLite
// and PostgreSQL backends; errPrefix names the backend in returned errors. A
// missing row is reported as ErrDNARecordNotFound, any other failure as a read
// fault.
func scanLatestDNARecord(row *sql.Row, deviceID, errPrefix string) (*DNARecord, error) {
	var rec DNARecord
	var storedAt time.Time
	var dnaJSON string
	if err := row.Scan(
		&rec.DeviceID,
		&rec.TenantID,
		new(string), // os — available via DNA fragments
		new(string), // architecture
		new(string), // hostname
		&rec.Status,
		&rec.Version,
		&storedAt,
		&dnaJSON,
		&rec.ContentHash,
		&rec.OriginalSize,
		&rec.CompressedSize,
		&rec.CompressionRatio,
		&rec.ShardID,
	); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("%s%w for device %s", errPrefix, ErrDNARecordNotFound, deviceID)
		}
		return nil, fmt.Errorf("%sfailed to retrieve latest DNA for device %s: %w", errPrefix, deviceID, err)
	}
	rec.StoredAt = storedAt

	var dna commonpb.DNA
	if err := json.Unmarshal([]byte(dnaJSON), &dna); err != nil {
		return nil, fmt.Errorf("%sfailed to unmarshal DNA JSON for device %s: %w", errPrefix, deviceID, err)
	}
	rec.DNA = &dna

	return &rec, nil
}

// SetDeviceTenant upserts the durable (stewardID → tenantID) mapping. Written
// at registration time so tenant resolution is independent of dna_history
// (Issue #3324).
func (m *Manager) SetDeviceTenant(ctx context.Context, deviceID, tenantID string) error {
	if err := m.calls.enter(); err != nil {
		return err
	}
	defer m.calls.leave()
	switch backend := m.storage.(type) {
	case *SQLiteBackend:
		return backend.setDeviceTenant(ctx, deviceID, tenantID)
	case *DatabaseBackend:
		return backend.setDeviceTenant(ctx, deviceID, tenantID)
	default:
		return fmt.Errorf("SetDeviceTenant requires SQLite or database backend, got %T", m.storage)
	}
}

// GetDeviceTenant retrieves the authoritative tenant for a device from the
// durable mapping. Returns found=false when no mapping exists for the device.
func (m *Manager) GetDeviceTenant(ctx context.Context, deviceID string) (tenantID string, found bool, err error) {
	if err := m.calls.enter(); err != nil {
		return "", false, err
	}
	defer m.calls.leave()
	switch backend := m.storage.(type) {
	case *SQLiteBackend:
		return backend.getDeviceTenant(ctx, deviceID)
	case *DatabaseBackend:
		return backend.getDeviceTenant(ctx, deviceID)
	default:
		return "", false, fmt.Errorf("GetDeviceTenant requires SQLite or database backend, got %T", m.storage)
	}
}

// ListDeviceTenants returns all (deviceID → tenantID) pairs from the durable
// mapping. Used by LoadFromStorage to warm the steward registry at startup.
func (m *Manager) ListDeviceTenants(ctx context.Context) (map[string]string, error) {
	if err := m.calls.enter(); err != nil {
		return nil, err
	}
	defer m.calls.leave()
	switch backend := m.storage.(type) {
	case *SQLiteBackend:
		return backend.listDeviceTenants(ctx)
	case *DatabaseBackend:
		return backend.listDeviceTenants(ctx)
	default:
		return nil, fmt.Errorf("ListDeviceTenants requires SQLite or database backend, got %T", m.storage)
	}
}

// setDeviceTenant upserts (device_id, tenant_id) into the device_tenant table.
func (b *SQLiteBackend) setDeviceTenant(ctx context.Context, deviceID, tenantID string) error {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	_, err := b.db.ExecContext(ctx,
		`INSERT INTO device_tenant (device_id, tenant_id) VALUES (?, ?)
		 ON CONFLICT(device_id) DO UPDATE SET tenant_id = excluded.tenant_id`,
		deviceID, tenantID)
	if err != nil {
		return fmt.Errorf("failed to set device tenant for %s: %w", deviceID, err)
	}
	return nil
}

// getDeviceTenant retrieves the tenant for a device from device_tenant.
func (b *SQLiteBackend) getDeviceTenant(ctx context.Context, deviceID string) (tenantID string, found bool, err error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	err = b.db.QueryRowContext(ctx,
		`SELECT tenant_id FROM device_tenant WHERE device_id = ?`, deviceID).Scan(&tenantID)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("failed to get device tenant for %s: %w", deviceID, err)
	}
	return tenantID, true, nil
}

// listDeviceTenants returns all (device_id, tenant_id) pairs from device_tenant.
func (b *SQLiteBackend) listDeviceTenants(ctx context.Context) (map[string]string, error) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	rows, err := b.db.QueryContext(ctx, `SELECT device_id, tenant_id FROM device_tenant`)
	if err != nil {
		return nil, fmt.Errorf("failed to list device tenants: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Close() error is non-actionable after row iteration completes

	result := make(map[string]string)
	for rows.Next() {
		var did, tid string
		if err := rows.Scan(&did, &tid); err != nil {
			return nil, fmt.Errorf("failed to scan device tenant: %w", err)
		}
		result[did] = tid
	}
	return result, rows.Err()
}
