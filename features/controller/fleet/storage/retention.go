// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package storage

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
)

// The retention rule, the same on SQLite and PostgreSQL. In each table, a device's row
// with the highest version and its row with the newest stored time are its current record
// and are never removed. Usually they are one row. They differ when the versions do not
// follow the stored times: in data written before versions followed the order of the
// stores, or when the clocks of two nodes differ. Every other row is historical, and is
// removed when it is older than Config.RetentionPeriod or when the device has more than
// Config.MaxRecordsPerDevice historical rows, the oldest first.
//
// A dna_history row stays while a dna_references row has its content hash: that row is
// the stored content of the reference.

// defaultRetentionBatchSize is used when Config.BatchSize is not positive.
const defaultRetentionBatchSize = 100

// retentionTable is a table that holds records of devices.
type retentionTable string

const (
	historyTable    retentionTable = "dna_history"
	referencesTable retentionTable = "dna_references"
)

// retentionLimits are the bounds of one sweep. A zero field turns its rule off.
type retentionLimits struct {
	cutoff        time.Time // historical records stored before it are removed
	maxHistorical int       // historical records that a device keeps
}

func newRetentionLimits(config *Config, now time.Time) retentionLimits {
	limits := retentionLimits{maxHistorical: max(config.MaxRecordsPerDevice, 0)}
	if config.RetentionPeriod > 0 {
		limits.cutoff = now.Add(-config.RetentionPeriod)
	}
	return limits
}

// retentionRecord is what the rule needs to know of one row.
type retentionRecord struct {
	table      retentionTable
	id         int64
	version    int64
	storedAt   time.Time
	storedText string // SQLite only: the timestamp column as it is stored
}

func compareAge(a, b retentionRecord) int {
	if c := a.storedAt.Compare(b.storedAt); c != 0 {
		return c
	}
	return compareVersion(a, b)
}

func compareVersion(a, b retentionRecord) int { return cmp.Compare(a.version, b.version) }

// historicalRecords returns the rows of one device in one table without its current ones.
func historicalRecords(rows []retentionRecord) []retentionRecord {
	if len(rows) == 0 {
		return nil
	}
	newest := slices.MaxFunc(rows, compareAge)
	highest := slices.MaxFunc(rows, compareVersion)
	return slices.DeleteFunc(slices.Clone(rows), func(r retentionRecord) bool {
		return r.id == newest.id || r.id == highest.id
	})
}

// overLimits returns the historical records of one device that are over a limit, oldest
// first. history and references are all its rows in the two tables.
func (l retentionLimits) overLimits(history, references []retentionRecord) []retentionRecord {
	records := append(historicalRecords(history), historicalRecords(references)...)
	slices.SortStableFunc(records, compareAge)

	over := 0
	if l.maxHistorical > 0 {
		over = max(len(records)-l.maxHistorical, 0)
	}
	for over < len(records) && records[over].storedAt.Before(l.cutoff) {
		over++
	}
	return records[:over]
}

// retentionBackend is a backend whose history the manager limits.
type retentionBackend interface {
	// retentionDevices returns at least every device that has a record over limits.
	retentionDevices(ctx context.Context, limits retentionLimits) ([]string, error)
	// retentionRecords returns all rows of a device in one table.
	retentionRecords(ctx context.Context, table retentionTable, deviceID string) ([]retentionRecord, error)
	// removeRetentionBatch removes rows of one table in one transaction and returns how
	// many it removed. A row stays when its stored time is no longer the one in batch,
	// because a store then wrote a new record into it. A dna_history row also stays when
	// a dna_references row has its content hash.
	removeRetentionBatch(ctx context.Context, table retentionTable, batch []retentionRecord) (int64, error)
}

// pruneDevice removes the records of one device that are over limits, at most batchSize
// in one transaction. It returns how many it removed, also with an error.
//
// It goes once through the records that were over the limits at its start. A later store
// only adds a newer record, or changes the stored time of a row, which then stays.
func pruneDevice(ctx context.Context, b retentionBackend, deviceID string, limits retentionLimits, batchSize int) (int64, error) {
	history, err := b.retentionRecords(ctx, historyTable, deviceID)
	if err != nil {
		return 0, err
	}
	references, err := b.retentionRecords(ctx, referencesTable, deviceID)
	if err != nil {
		return 0, err
	}
	if batchSize <= 0 {
		batchSize = defaultRetentionBatchSize
	}

	over := limits.overLimits(history, references)
	var removed int64
	// References first: one that goes no longer holds the content of a history row.
	for _, table := range []retentionTable{referencesTable, historyTable} {
		inTable := slices.DeleteFunc(slices.Clone(over), func(r retentionRecord) bool { return r.table != table })
		for batch := range slices.Chunk(inTable, batchSize) {
			if err := ctx.Err(); err != nil {
				return removed, err
			}
			n, err := b.removeRetentionBatch(ctx, table, batch)
			if err != nil {
				return removed, fmt.Errorf("failed to remove records from %s: %w", table, err)
			}
			removed += n
		}
	}
	return removed, nil
}

// queryRetentionRecords reads id, version, stored time and stored text of one device.
func queryRetentionRecords(ctx context.Context, db *sql.DB, query string, table retentionTable, deviceID string) ([]retentionRecord, error) {
	rows, err := db.QueryContext(ctx, query, deviceID)
	if err != nil {
		return nil, fmt.Errorf("failed to read record times from %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()

	var records []retentionRecord
	for rows.Next() {
		r := retentionRecord{table: table}
		if err := rows.Scan(&r.id, &r.version, &r.storedAt, &r.storedText); err != nil {
			return nil, fmt.Errorf("failed to scan a record time from %s: %w", table, err)
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read record times from %s: %w", table, err)
	}
	return records, nil
}

// queryRetentionDevices reads the device IDs that query returns.
func queryRetentionDevices(ctx context.Context, db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list devices for the DNA history sweep: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var devices []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan a device for the DNA history sweep: %w", err)
		}
		devices = append(devices, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to list devices for the DNA history sweep: %w", err)
	}
	return devices, nil
}

// SweepResult is what one sweep removed.
type SweepResult struct {
	Records int64 // removed records
	Devices int   // devices that lost at least one record
}

// RetentionTotals counts the work of the retention rule since the manager was created.
type RetentionTotals struct {
	RemovedRecords int64 // by sweeps and, on SQLite, after a Store
	FailedSweeps   int64 // sweeps with a fault on a device or while listing the devices
}

// RetentionTotals returns the counts so far. It also answers after Close.
func (m *Manager) RetentionTotals() RetentionTotals {
	return RetentionTotals{
		RemovedRecords: m.removedRecords.Load(),
		FailedSweeps:   m.failedSweeps.Load(),
	}
}

// SweepHistory removes the historical records of every device that are over the limits of
// the configuration, and returns what it removed, also with an error. A fault on one
// device is logged and does not stop the sweep for the others; the sweep then returns an
// error and counts as failed. It ends early with the context's error when ctx is done or
// Close begins, which by itself does not count as failed. The next sweep selects again what is over
// the limits. With the file backend it does nothing.
//
// Maintenance calls it under the maintenance lease. It takes no lease itself.
func (m *Manager) SweepHistory(ctx context.Context) (SweepResult, error) {
	if err := m.calls.enter(); err != nil {
		return SweepResult{}, err
	}
	defer m.calls.leave()

	backend, ok := m.storage.(retentionBackend)
	if !ok {
		return SweepResult{}, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(m.lifetime, cancel)()

	result, failed, err := m.sweepDevices(ctx, backend)
	if failed {
		m.failedSweeps.Add(1)
	}
	if result.Records > 0 {
		m.logger.Info("DNA history sweep removed records",
			"records", result.Records, "devices", result.Devices)
	}
	return result, err
}

// sweepDevices prunes each device that can be over a limit. failed tells a fault from an
// end by ctx.
func (m *Manager) sweepDevices(ctx context.Context, backend retentionBackend) (result SweepResult, failed bool, err error) {
	limits := newRetentionLimits(m.config, time.Now())
	devices, err := backend.retentionDevices(ctx, limits)
	if err != nil {
		return result, ctx.Err() == nil, err
	}

	faults := 0
	for _, deviceID := range devices {
		removed, err := m.pruneDevice(ctx, backend, deviceID, limits)
		if removed > 0 {
			result.Records += removed
			result.Devices++
		}
		if ctx.Err() != nil {
			return result, faults > 0, ctx.Err()
		}
		if err != nil {
			faults++
			m.logger.Error("Failed to remove old DNA records of a device",
				"device_id", logging.SanitizeLogValue(deviceID), "error", logging.SanitizeLogValue(err.Error()))
		}
	}
	if faults > 0 {
		return result, true, fmt.Errorf("DNA history sweep failed for %d of %d devices", faults, len(devices))
	}
	return result, false, nil
}

func (m *Manager) pruneDevice(ctx context.Context, backend retentionBackend, deviceID string, limits retentionLimits) (int64, error) {
	removed, err := pruneDevice(ctx, backend, deviceID, limits, m.config.BatchSize)
	m.removedRecords.Add(removed)
	return removed, err
}

// pruneAfterStore removes the records of one device that are over the limits, on SQLite
// only. Every node of a cluster stores in PostgreSQL, and there only the node with the
// maintenance lease removes records.
func (m *Manager) pruneAfterStore(ctx context.Context, deviceID string) {
	backend, ok := m.storage.(*SQLiteBackend)
	if !ok {
		return
	}
	removed, err := m.pruneDevice(ctx, backend, deviceID, newRetentionLimits(m.config, time.Now()))
	if err != nil && ctx.Err() == nil {
		m.logger.Error("Failed to remove old DNA records after a store",
			"device_id", logging.SanitizeLogValue(deviceID), "error", logging.SanitizeLogValue(err.Error()))
	}
	if removed > 0 {
		m.logger.Info("Removed old DNA records after a store",
			"device_id", logging.SanitizeLogValue(deviceID), "records", removed)
	}
}
