// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package storage provides PostgreSQL-backed fleet query operations for DNA records.

package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"
)

// listAllDeviceIDs returns the distinct device IDs stored in the PostgreSQL dna_history table.
// Used during controller startup to warm the in-memory steward registry.
func (b *DatabaseBackend) listAllDeviceIDs(ctx context.Context) ([]string, error) {
	rows, err := b.db.QueryContext(ctx, `SELECT DISTINCT device_id FROM dna_history`)
	if err != nil {
		return nil, fmt.Errorf("database: failed to list device IDs: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Close() error is non-actionable after row iteration completes

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("database: failed to scan device ID: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// GetLatestByDeviceID retrieves the most recent DNA record for a device, reading
// directly from the PostgreSQL store rather than the in-memory index. This is the
// path LoadFromStorage uses to warm the steward registry on startup.
func (b *DatabaseBackend) GetLatestByDeviceID(ctx context.Context, deviceID string) (*DNARecord, error) {
	row := b.db.QueryRowContext(ctx, `
		SELECT device_id, tenant_id, os, architecture, hostname, status,
		       version, timestamp, dna_json, content_hash,
		       original_size, compressed_size, compression_ratio, shard_id
		FROM dna_history
		WHERE device_id = $1
		ORDER BY version DESC
		LIMIT 1
	`, deviceID)

	return scanLatestDNARecord(row, deviceID, "database: ")
}

// GetNextVersion returns the version for the next record of a device: the highest
// version stored by any controller node plus 1.
func (b *DatabaseBackend) GetNextVersion(ctx context.Context, deviceID string) (int64, error) {
	var nextVersion int64
	if err := b.stmts.getNextVersion.QueryRowContext(ctx, deviceID).Scan(&nextVersion); err != nil {
		return 0, fmt.Errorf("database: failed to get next version for device %s: %w", deviceID, err)
	}
	return nextVersion, nil
}

var databaseRetentionRecords = map[retentionTable]string{
	historyTable:    `SELECT id, version, timestamp, '' FROM dna_history WHERE device_id = $1`,
	referencesTable: `SELECT id, version, timestamp, '' FROM dna_references WHERE device_id = $1`,
}

// When a store holds the lock of a row, the DELETE waits for it and then compares the
// stored time that the store committed, so it leaves a row that now has a new record.
var databaseRetentionRemove = map[retentionTable]string{
	historyTable: `
		DELETE FROM dna_history h
		USING unnest($1::bigint[], $2::timestamptz[]) AS s(id, stored_at)
		WHERE h.id = s.id AND h.timestamp = s.stored_at
		  AND NOT EXISTS (SELECT 1 FROM dna_references r WHERE r.content_hash = h.content_hash)`,
	referencesTable: `
		DELETE FROM dna_references h
		USING unnest($1::bigint[], $2::timestamptz[]) AS s(id, stored_at)
		WHERE h.id = s.id AND h.timestamp = s.stored_at`,
}

// retentionDevices returns the devices that have a row before the cutoff or more rows
// than the limit allows. A device with one row is left out: that row is its current record.
func (b *DatabaseBackend) retentionDevices(ctx context.Context, limits retentionLimits) ([]string, error) {
	cutoff := sql.NullTime{Time: limits.cutoff, Valid: !limits.cutoff.IsZero()}
	return queryRetentionDevices(ctx, b.db, `
		SELECT device_id FROM (
			SELECT device_id, timestamp FROM dna_history
			UNION ALL
			SELECT device_id, timestamp FROM dna_references
		) r
		GROUP BY device_id
		HAVING COUNT(*) > 1
		   AND (MIN(timestamp) < $1::timestamptz OR ($2::bigint > 0 AND COUNT(*) > $2::bigint + 1))
		ORDER BY device_id`, cutoff, limits.maxHistorical)
}

func (b *DatabaseBackend) retentionRecords(ctx context.Context, table retentionTable, deviceID string) ([]retentionRecord, error) {
	return queryRetentionRecords(ctx, b.db, databaseRetentionRecords[table], table, deviceID)
}

// removeRetentionBatch is one statement, which PostgreSQL runs as one transaction.
func (b *DatabaseBackend) removeRetentionBatch(ctx context.Context, table retentionTable, batch []retentionRecord) (int64, error) {
	ids := make([]int64, len(batch))
	storedAt := make([]string, len(batch))
	for i, r := range batch {
		ids[i] = r.id
		storedAt[i] = r.storedAt.UTC().Format(time.RFC3339Nano)
	}
	res, err := b.db.ExecContext(ctx, databaseRetentionRemove[table], pq.Array(ids), pq.Array(storedAt))
	if err != nil {
		return 0, fmt.Errorf("database: failed to delete rows: %w", err)
	}
	return res.RowsAffected()
}

// setDeviceTenant upserts (device_id, tenant_id) into the device_tenant table.
func (b *DatabaseBackend) setDeviceTenant(ctx context.Context, deviceID, tenantID string) error {
	_, err := b.db.ExecContext(ctx,
		`INSERT INTO device_tenant (device_id, tenant_id) VALUES ($1, $2)
		 ON CONFLICT(device_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id`,
		deviceID, tenantID)
	if err != nil {
		return fmt.Errorf("database: failed to set device tenant for %s: %w", deviceID, err)
	}
	return nil
}

// getDeviceTenant retrieves the tenant for a device from device_tenant.
func (b *DatabaseBackend) getDeviceTenant(ctx context.Context, deviceID string) (tenantID string, found bool, err error) {
	err = b.db.QueryRowContext(ctx,
		`SELECT tenant_id FROM device_tenant WHERE device_id = $1`, deviceID).Scan(&tenantID)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("database: failed to get device tenant for %s: %w", deviceID, err)
	}
	return tenantID, true, nil
}

// listDeviceTenants returns all (device_id, tenant_id) pairs from device_tenant.
func (b *DatabaseBackend) listDeviceTenants(ctx context.Context) (map[string]string, error) {
	rows, err := b.db.QueryContext(ctx, `SELECT device_id, tenant_id FROM device_tenant`)
	if err != nil {
		return nil, fmt.Errorf("database: failed to list device tenants: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Close() error is non-actionable after row iteration completes

	result := make(map[string]string)
	for rows.Next() {
		var did, tid string
		if err := rows.Scan(&did, &tid); err != nil {
			return nil, fmt.Errorf("database: failed to scan device tenant: %w", err)
		}
		result[did] = tid
	}
	return result, rows.Err()
}

// ping issues a trivial SELECT to confirm the PostgreSQL connection is live.
func (b *DatabaseBackend) ping(ctx context.Context) error {
	var one int
	if err := b.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
		return fmt.Errorf("database: ping failed: %w", err)
	}
	return nil
}

// QueryFleet executes a fleet query against the PostgreSQL backend.
// Each non-empty filter field maps to an indexed column so the query
// remains efficient at fleet scale.
func (b *DatabaseBackend) QueryFleet(ctx context.Context, filter *FleetFilter) (*FleetQueryResult, error) {
	if filter == nil {
		filter = &FleetFilter{}
	}

	result, err := runFleetQuery(ctx, b.db, b.logger, "$%d", filter)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return result, nil
}
