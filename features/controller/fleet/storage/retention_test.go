// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package storage

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// TestRetention_MaxRecordsPerDevice verifies that pruneAfterStore keeps the current
// record of a device and its MaxRecordsPerDevice newest historical records, and that
// GetCurrent returns the current one afterwards.
func TestRetention_MaxRecordsPerDevice(t *testing.T) {
	logger := logging.NewLogger("error")
	config := createTestConfig(t, BackendSQLite)
	config.MaxRecordsPerDevice = 3
	config.EnableDeduplication = false

	manager, err := NewManager(config, logger)
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}
	defer func() { _ = manager.Close() }()

	ctx := context.Background()
	const deviceID = "retention-count-device"

	// Insert 5 records directly via SQLiteBackend with distinct version numbers to
	// avoid races with the goroutine that Store fires after every write.
	sqlBackend := manager.storage.(*SQLiteBackend)
	for i := 1; i <= 5; i++ {
		dna := createTestDNA(t, deviceID, map[string]string{
			"os":      "linux",
			"version": fmt.Sprintf("v%d", i),
		})
		rec := &DNARecord{
			DeviceID:         deviceID,
			DNA:              dna,
			StoredAt:         time.Now(),
			ContentHash:      fmt.Sprintf("count-hash-%d", i),
			CompressedSize:   100,
			OriginalSize:     200,
			CompressionRatio: 0.5,
			Version:          int64(i),
			ShardID:          "default",
		}
		if err := sqlBackend.StoreRecord(ctx, rec, []byte("compressed")); err != nil {
			t.Fatalf("StoreRecord v%d failed: %v", i, err)
		}
	}

	// Production Store starts this as a goroutine; a direct call has no timing race.
	manager.pruneAfterStore(ctx, deviceID)

	// Confirm count is now at the cap plus the current record.
	history, err := manager.GetHistory(ctx, deviceID, &QueryOptions{IncludeData: true, Limit: 100})
	if err != nil {
		t.Fatalf("GetHistory after prune failed: %v", err)
	}
	if len(history.Records) != config.MaxRecordsPerDevice+1 {
		t.Errorf("expected %d records after pruning, got %d", config.MaxRecordsPerDevice+1, len(history.Records))
	}

	// Most recent record must still be queryable.
	current, err := manager.GetCurrent(ctx, deviceID)
	if err != nil {
		t.Fatalf("GetCurrent after prune failed: %v", err)
	}
	if got := dnaAttrs(current.DNA)["version"]; got != "v5" {
		t.Errorf("expected newest version v5 after prune, got %q", got)
	}

	// The oldest version (1) must have been pruned; 2, 3, 4 and the current 5 kept.
	for _, rec := range history.Records {
		if rec.Version < 2 {
			t.Errorf("expected only versions >= 2 to be kept, found version %d in results", rec.Version)
		}
	}
}

// TestRetention_AgeBasedPruning verifies that pruneAfterStore prunes
// dna_history rows older than RetentionPeriod while leaving recent records intact.
func TestRetention_AgeBasedPruning(t *testing.T) {
	logger := logging.NewLogger("error")
	config := createTestConfig(t, BackendSQLite)
	// Retention window of 30 minutes. The two "old" records are backdated 1h (well
	// before the cutoff, so prunable); the "recent" record is stored at time.Now()
	// (well after the cutoff, so retained). The 30-minute margin is intentional: the
	// cutoff is computed as time.Now()-RetentionPeriod at prune time, which is a few
	// microseconds-to-milliseconds after the recent record's stored-at timestamp. A
	// tight window (e.g. 50ms) would let ordinary scheduling/DB-query latency between
	// storing the recent record and computing the cutoff push the recent record's
	// timestamp before the cutoff, pruning it too — a wall-clock race. The wide margin
	// makes the old-vs-recent discrimination deterministic without altering behavior.
	config.RetentionPeriod = 30 * time.Minute
	config.MaxRecordsPerDevice = 0 // disable count cap — only age applies
	config.EnableDeduplication = false

	manager, err := NewManager(config, logger)
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}
	defer func() { _ = manager.Close() }()

	ctx := context.Background()
	const deviceID = "retention-age-device"

	// Insert two "old" records directly via SQLiteBackend with backdated timestamps,
	// bypassing Manager.Store (which always uses time.Now()).
	sqlBackend := manager.storage.(*SQLiteBackend)
	oldTime := time.Now().Add(-1 * time.Hour)

	for i := 1; i <= 2; i++ {
		dna := createTestDNA(t, deviceID, map[string]string{
			"os":      "linux",
			"version": fmt.Sprintf("old-v%d", i),
		})
		rec := &DNARecord{
			DeviceID:         deviceID,
			DNA:              dna,
			StoredAt:         oldTime,
			ContentHash:      fmt.Sprintf("old-hash-%d", i),
			CompressedSize:   100,
			OriginalSize:     200,
			CompressionRatio: 0.5,
			Version:          int64(i),
			ShardID:          "default",
		}
		if err := sqlBackend.StoreRecord(ctx, rec, []byte("compressed")); err != nil {
			t.Fatalf("StoreRecord old v%d failed: %v", i, err)
		}
	}

	// Insert recent record directly via SQLiteBackend for the same reason the old records
	// were inserted directly: manager.Store starts a removal after every write, and
	// that goroutine is immediately eligible to prune the two backdated records
	// (stored at -1h, cutoff at -30m) before the pre-prune count assertion runs. Bypassing manager.Store keeps the goroutine out of
	// the picture entirely and makes the pre-prune count deterministic.
	recentDNA := createTestDNA(t, deviceID, map[string]string{
		"os":      "linux",
		"version": "recent-v3",
	})
	recentRec := &DNARecord{
		DeviceID:         deviceID,
		DNA:              recentDNA,
		StoredAt:         time.Now(),
		ContentHash:      "recent-hash-3",
		CompressedSize:   100,
		OriginalSize:     200,
		CompressionRatio: 0.5,
		Version:          3,
		ShardID:          "default",
	}
	if err := sqlBackend.StoreRecord(ctx, recentRec, []byte("compressed")); err != nil {
		t.Fatalf("StoreRecord recent v3 failed: %v", err)
	}

	// Confirm 3 records exist before pruning.
	history, err := manager.GetHistory(ctx, deviceID, &QueryOptions{IncludeData: true, Limit: 100})
	if err != nil {
		t.Fatalf("GetHistory before age prune failed: %v", err)
	}
	if len(history.Records) != 3 {
		t.Fatalf("expected 3 records before age pruning, got %d", len(history.Records))
	}

	// Run pruning. cutoff = now - 30m, so old records (1h ago) are pruned while the
	// recent record (stored at now) is safely retained.
	manager.pruneAfterStore(ctx, deviceID)

	// Old records must be gone; recent record must remain.
	history, err = manager.GetHistory(ctx, deviceID, &QueryOptions{IncludeData: true, Limit: 100})
	if err != nil {
		t.Fatalf("GetHistory after age prune failed: %v", err)
	}
	if len(history.Records) != 1 {
		t.Errorf("expected 1 record after age pruning, got %d", len(history.Records))
	}
	if len(history.Records) > 0 {
		if got := dnaAttrs(history.Records[0].DNA)["version"]; got != "recent-v3" {
			t.Errorf("expected remaining record to be recent-v3, got %q", got)
		}
	}

	// GetCurrent must still return the recent record.
	current, err := manager.GetCurrent(ctx, deviceID)
	if err != nil {
		t.Fatalf("GetCurrent after age prune failed: %v", err)
	}
	if got := dnaAttrs(current.DNA)["version"]; got != "recent-v3" {
		t.Errorf("expected GetCurrent to return recent-v3, got %q", got)
	}
}

// TestRetention_DedupSafeAlgorithm verifies the core dedup-safety invariant:
// a dna_history row must NOT be deleted while any live dna_references row from
// another device still points at its content_hash.
//
// Scenario:
//   - device A's dna_history row owns content_hash H (written via StoreRecord).
//   - device B has only a dna_references row pointing at H (written via StoreReference,
//     which is what Manager.Store takes when EnableDeduplication=true and HasContent=true).
//   - Each device has a newer current record with another hash.
//   - All rows have timestamps old enough to exceed the age cutoff.
//   - pruneDevice(deviceA) must NOT delete device A's dna_history row because
//     device B's reference is still live.
//   - Only after pruneDevice(deviceB) removes B's reference is A's history row
//     eligible for deletion on the next pruneDevice(deviceA) call.
func TestRetention_DedupSafeAlgorithm(t *testing.T) {
	logger := logging.NewLogger("error")
	config := createTestConfig(t, BackendSQLite)

	manager, err := NewManager(config, logger)
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}
	defer func() { _ = manager.Close() }()

	ctx := context.Background()
	const deviceA = "dedup-device-a"
	const deviceB = "dedup-device-b"
	const sharedHash = "shared-content-hash-dedup-test-abc123"

	// All rows are 1 hour old — well beyond any reasonable retention cutoff.
	oldTime := time.Now().Add(-1 * time.Hour)
	// Cutoff: prune anything older than 30 minutes.
	cutoff := time.Now().Add(-30 * time.Minute)

	sqlBackend := manager.storage.(*SQLiteBackend)

	// Device A stores its DNA — creates a dna_history row.
	recA := &DNARecord{
		DeviceID:         deviceA,
		DNA:              createTestDNA(t, deviceA, map[string]string{"version": "shared-v1"}),
		StoredAt:         oldTime,
		ContentHash:      sharedHash,
		CompressedSize:   100,
		OriginalSize:     200,
		CompressionRatio: 0.5,
		Version:          1,
		ShardID:          "default",
	}
	if err := sqlBackend.StoreRecord(ctx, recA, []byte("compressed")); err != nil {
		t.Fatalf("StoreRecord deviceA failed: %v", err)
	}

	// Device B deduplicates onto A's content — creates only a dna_references row.
	refB := &DNARecord{
		DeviceID:    deviceB,
		ContentHash: sharedHash,
		Version:     1,
		StoredAt:    oldTime,
		ShardID:     "default",
	}
	if err := sqlBackend.StoreReference(ctx, refB); err != nil {
		t.Fatalf("StoreReference deviceB failed: %v", err)
	}

	// Newer rows with other hashes are the current records; the current record of a
	// device is never removed, so the version 1 rows must be historical ones.
	putRecord(t, sqlBackend, deviceA, 2, oldTime.Add(time.Minute))
	putReference(t, sqlBackend, deviceB, 2, oldTime.Add(time.Minute), "other-content-of-b")
	limits := retentionLimits{cutoff: cutoff}

	// Prune device A with age cutoff. Device A's version 1 is old, BUT device B's
	// dna_references row still points at its content_hash — must NOT be deleted.
	deleted, err := pruneDevice(ctx, sqlBackend, deviceA, limits, 0)
	if err != nil {
		t.Fatalf("pruneDevice deviceA (first pass) failed: %v", err)
	}
	if deleted != 0 {
		t.Errorf("expected 0 rows deleted (protected by B's live reference), got %d", deleted)
	}

	// Verify device A's dna_history row still exists.
	sqlBackend.mutex.RLock()
	var histCount int
	if err := sqlBackend.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dna_history WHERE device_id = ? AND version = 1`, deviceA,
	).Scan(&histCount); err != nil {
		sqlBackend.mutex.RUnlock()
		t.Fatalf("failed to check dna_history for deviceA version 1: %v", err)
	}
	sqlBackend.mutex.RUnlock()
	if histCount == 0 {
		t.Error("DEDUP-SAFETY VIOLATION: dna_history row for deviceA was deleted " +
			"while deviceB's dna_references row still points at its content_hash")
	}

	// Verify device B's reference row is still intact.
	sqlBackend.mutex.RLock()
	var bRefCount int
	if err := sqlBackend.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dna_references WHERE device_id = ?`, deviceB,
	).Scan(&bRefCount); err != nil {
		sqlBackend.mutex.RUnlock()
		t.Fatalf("failed to count deviceB refs before B prune: %v", err)
	}
	sqlBackend.mutex.RUnlock()
	if bRefCount == 0 {
		t.Fatal("deviceB dna_references row was incorrectly deleted during deviceA prune pass")
	}

	// GetCurrent for device B must still resolve (content is accessible via GetRecord).
	rec, err := sqlBackend.GetRecord(ctx, sharedHash, "default")
	if err != nil {
		t.Fatalf("GetRecord for shared content_hash failed after pruning A: %v", err)
	}
	if rec.DNA == nil {
		t.Error("GetRecord returned nil DNA for shared content after pruning A")
	}

	// Now prune device B — this releases B's reference to A's shared content.
	deleted, err = pruneDevice(ctx, sqlBackend, deviceB, limits, 0)
	if err != nil {
		t.Fatalf("pruneDevice deviceB failed: %v", err)
	}
	if deleted != 1 {
		t.Errorf("expected pruneDevice(deviceB) to delete B's old reference row, got %d deleted", deleted)
	}

	sqlBackend.mutex.RLock()
	var bRefAfter int
	if err := sqlBackend.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dna_references WHERE device_id = ?`, deviceB,
	).Scan(&bRefAfter); err != nil {
		sqlBackend.mutex.RUnlock()
		t.Fatalf("failed to count deviceB refs after B prune: %v", err)
	}
	sqlBackend.mutex.RUnlock()
	if bRefAfter != 1 {
		t.Errorf("expected only deviceB's current reference after pruning B, got %d", bRefAfter)
	}

	// Now prune device A again — with no live references remaining, device A's
	// version 1 dna_history row is now safe to delete.
	deleted, err = pruneDevice(ctx, sqlBackend, deviceA, limits, 0)
	if err != nil {
		t.Fatalf("pruneDevice deviceA (second pass) failed: %v", err)
	}
	if deleted != 1 {
		t.Errorf("expected pruneDevice(deviceA) second pass to delete the now-orphaned dna_history row, got %d", deleted)
	}

	sqlBackend.mutex.RLock()
	var histAfter int
	if err := sqlBackend.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dna_history WHERE device_id = ? AND version = 1`, deviceA,
	).Scan(&histAfter); err != nil {
		sqlBackend.mutex.RUnlock()
		t.Fatalf("failed to count deviceA v1 after second prune: %v", err)
	}
	sqlBackend.mutex.RUnlock()
	if histAfter != 0 {
		t.Errorf("expected deviceA version 1 dna_history row deleted after all references pruned, got count=%d", histAfter)
	}
	requireCurrent(t, manager, deviceA, 2)
	assert.Equal(t, []int64{2}, versionsIn(t, sqlBackend, referencesTable, deviceB),
		"B's current reference stays")
}

// TestRetention_GlobalSweep verifies that SweepHistory sweeps all devices and prunes
// records that exceed the retention bounds.
func TestRetention_GlobalSweep(t *testing.T) {
	logger := logging.NewLogger("error")
	config := createTestConfig(t, BackendSQLite)
	config.MaxRecordsPerDevice = 2
	config.EnableDeduplication = false

	manager, err := NewManager(config, logger)
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}
	defer func() { _ = manager.Close() }()

	ctx := context.Background()

	devices := []string{"global-device-1", "global-device-2", "global-device-3"}
	for _, deviceID := range devices {
		for i := 1; i <= 4; i++ {
			dna := createTestDNA(t, deviceID, map[string]string{
				"device":  deviceID,
				"version": fmt.Sprintf("v%d", i),
			})
			if err := manager.Store(ctx, deviceID, dna, nil); err != nil {
				t.Fatalf("Store %s v%d failed: %v", deviceID, i, err)
			}
		}
	}

	if _, err := manager.SweepHistory(ctx); err != nil {
		t.Fatalf("SweepHistory failed: %v", err)
	}

	// Each device keeps MaxRecordsPerDevice historical records and the current one.
	for _, deviceID := range devices {
		history, err := manager.GetHistory(ctx, deviceID, &QueryOptions{IncludeData: true, Limit: 100})
		if err != nil {
			t.Fatalf("GetHistory for %s after global sweep failed: %v", deviceID, err)
		}
		if len(history.Records) != config.MaxRecordsPerDevice+1 {
			t.Errorf("device %s: expected %d records after global sweep, got %d",
				deviceID, config.MaxRecordsPerDevice+1, len(history.Records))
		}
		// Newest record must still be accessible.
		current, err := manager.GetCurrent(ctx, deviceID)
		if err != nil {
			t.Fatalf("GetCurrent for %s after global sweep failed: %v", deviceID, err)
		}
		if got := dnaAttrs(current.DNA)["version"]; got != "v4" {
			t.Errorf("device %s: expected newest version v4, got %q", deviceID, got)
		}
		requireCurrent(t, manager, deviceID, 4)
	}
}

// putRecord writes a dna_history row with an explicit version and stored time.
func putRecord(t *testing.T, backend *SQLiteBackend, deviceID string, version int64, storedAt time.Time) {
	t.Helper()
	putContent(t, backend, deviceID, version, storedAt, fmt.Sprintf("hash-%s-%d", deviceID, version))
}

func putContent(t *testing.T, backend *SQLiteBackend, deviceID string, version int64, storedAt time.Time, hash string) {
	t.Helper()
	require.NoError(t, backend.StoreRecord(context.Background(), &DNARecord{
		DeviceID:    deviceID,
		DNA:         createTestDNA(t, deviceID, map[string]string{"version": fmt.Sprint(version)}),
		StoredAt:    storedAt,
		ContentHash: hash,
		Version:     version,
		ShardID:     "default",
	}, []byte("compressed")))
}

// putReference writes a dna_references row with an explicit version and stored time.
func putReference(t *testing.T, backend *SQLiteBackend, deviceID string, version int64, storedAt time.Time, hash string) {
	t.Helper()
	require.NoError(t, backend.StoreReference(context.Background(), &DNARecord{
		DeviceID:    deviceID,
		ContentHash: hash,
		Version:     version,
		StoredAt:    storedAt,
		ShardID:     "default",
	}))
}

// versionsIn returns the versions of a device's rows in a table, ascending.
func versionsIn(t *testing.T, backend *SQLiteBackend, table retentionTable, deviceID string) []int64 {
	t.Helper()
	records, err := backend.retentionRecords(context.Background(), table, deviceID)
	require.NoError(t, err)
	var versions []int64
	for _, r := range records {
		versions = append(versions, r.version)
	}
	slices.Sort(versions)
	return versions
}

// remaining returns the versions of a device in dna_history, ascending.
func remaining(t *testing.T, backend *SQLiteBackend, deviceID string) []int64 {
	t.Helper()
	return versionsIn(t, backend, historyTable, deviceID)
}

// requireCurrent asserts that GetLatestByDeviceID returns the record with version.
func requireCurrent(t *testing.T, m *Manager, deviceID string, version int64) {
	t.Helper()
	record, err := m.GetLatestByDeviceID(context.Background(), deviceID)
	require.NoError(t, err)
	assert.Equal(t, version, record.Version, "current record of %s", deviceID)
}

func daysAgo(days int) time.Time { return time.Now().Add(-time.Duration(days) * 24 * time.Hour) }

func openRetentionManager(t *testing.T, config *Config, logger logging.Logger) (*Manager, *SQLiteBackend) {
	t.Helper()
	m, err := NewManager(config, logger)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, m.Close()) })
	backend, ok := m.storage.(*SQLiteBackend)
	require.True(t, ok)
	return m, backend
}

// newRetentionManager opens a manager on a new SQLite store; change edits the default
// configuration and may be nil.
func newRetentionManager(t *testing.T, change func(*Config)) (*Manager, *SQLiteBackend) {
	t.Helper()
	config := createTestConfig(t, BackendSQLite)
	if change != nil {
		change(config)
	}
	return openRetentionManager(t, config, logging.NewNoopLogger())
}

func sweep(t *testing.T, m *Manager) SweepResult {
	t.Helper()
	result, err := m.SweepHistory(context.Background())
	require.NoError(t, err)
	return result
}

const refusingTrigger = "refuse_delete"

// refuseDelete makes the database refuse the removal of one dna_history row.
func refuseDelete(t *testing.T, backend *SQLiteBackend, deviceID string, version int64) {
	t.Helper()
	_, err := backend.db.Exec(fmt.Sprintf(
		`CREATE TRIGGER %s BEFORE DELETE ON dna_history WHEN OLD.device_id='%s' AND OLD.version=%d
		 BEGIN SELECT RAISE(ABORT, 'refused'); END`, refusingTrigger, deviceID, version))
	require.NoError(t, err)
}

func allowDelete(t *testing.T, backend *SQLiteBackend) {
	t.Helper()
	_, err := backend.db.Exec("DROP TRIGGER " + refusingTrigger)
	require.NoError(t, err)
}

// hookedBackend is the real SQLite backend with a hook around each removal batch.
// batch counts from 1. Both hooks may be nil.
type hookedBackend struct {
	*SQLiteBackend
	before  func(ctx context.Context, batch int32, rows []retentionRecord)
	after   func(ctx context.Context, batch int32)
	batches atomic.Int32
}

func (b *hookedBackend) removeRetentionBatch(ctx context.Context, table retentionTable, rows []retentionRecord) (int64, error) {
	batch := b.batches.Add(1)
	if b.before != nil {
		b.before(ctx, batch, rows)
	}
	removed, err := b.SQLiteBackend.removeRetentionBatch(ctx, table, rows)
	if b.after != nil {
		b.after(ctx, batch)
	}
	return removed, err
}

// sweepHooked sweeps once through hooked and then gives m its own backend back, because
// GetLatestByDeviceID needs the SQLite backend itself.
func sweepHooked(t *testing.T, m *Manager, hooked *hookedBackend) SweepResult {
	t.Helper()
	m.storage = hooked
	result := sweep(t, m)
	m.pruneWg.Wait()
	m.storage = hooked.SQLiteBackend
	return result
}

func TestRetention_CurrentRecordStaysHoweverOld(t *testing.T) {
	ctx := context.Background()
	m, backend := newRetentionManager(t, nil)
	putRecord(t, backend, "silent", 1, daysAgo(400))
	for version, days := range []int{300, 200, 100} {
		putRecord(t, backend, "all-old", int64(version+1), daysAgo(days))
	}

	assert.Equal(t, SweepResult{Records: 2, Devices: 1}, sweep(t, m))

	assert.Equal(t, []int64{1}, remaining(t, backend, "silent"))
	assert.Equal(t, []int64{3}, remaining(t, backend, "all-old"))
	requireCurrent(t, m, "silent", 1)
	requireCurrent(t, m, "all-old", 3)

	// The next stored record has a version above every version the device had.
	for deviceID, next := range map[string]int64{"silent": 2, "all-old": 4} {
		require.NoError(t, m.Store(ctx, deviceID, createTestDNA(t, deviceID, map[string]string{"os": "linux"}), nil))
		m.pruneWg.Wait()
		requireCurrent(t, m, deviceID, next)
	}
}

func TestRetention_AfterStoreKeepsTheCurrentRecord(t *testing.T) {
	m, backend := newRetentionManager(t, nil)
	for version, days := range []int{300, 200, 100} {
		putRecord(t, backend, "all-old", int64(version+1), daysAgo(days))
	}

	m.pruneAfterStore(context.Background(), "all-old")

	assert.Equal(t, []int64{3}, remaining(t, backend, "all-old"))
	requireCurrent(t, m, "all-old", 3)

	// A Store starts that removal itself: version 3 is historical after it.
	require.NoError(t, m.Store(context.Background(), "all-old", createTestDNA(t, "all-old", nil), nil))
	m.pruneWg.Wait()

	assert.Equal(t, []int64{4}, remaining(t, backend, "all-old"))
	requireCurrent(t, m, "all-old", 4)
}

func TestRetention_AgeAloneRemovesExactlyTheOldRecords(t *testing.T) {
	m, backend := newRetentionManager(t, nil)
	for version, days := range []int{200, 120, 91, 89, 30, 0} {
		putRecord(t, backend, "device", int64(version+1), daysAgo(days))
	}

	assert.Equal(t, SweepResult{Records: 3, Devices: 1}, sweep(t, m))

	assert.Equal(t, []int64{4, 5, 6}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 6)
}

func TestRetention_CountAloneKeepsTheNewestHistoricalRecords(t *testing.T) {
	m, backend := newRetentionManager(t, func(c *Config) { c.MaxRecordsPerDevice = 3 })
	start := time.Now().Add(-time.Hour)
	for version := int64(1); version <= 8; version++ {
		putRecord(t, backend, "device", version, start.Add(time.Duration(version)*time.Minute))
	}

	assert.Equal(t, SweepResult{Records: 4, Devices: 1}, sweep(t, m))

	assert.Equal(t, []int64{5, 6, 7, 8}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 8)
}

func TestRetention_AgeAndCountTogether(t *testing.T) {
	m, backend := newRetentionManager(t, func(c *Config) { c.MaxRecordsPerDevice = 4 })
	// Age takes versions 1 and 2; the count then takes version 3 too.
	for version, days := range []int{200, 100, 7, 6, 5, 4, 3, 2} {
		putRecord(t, backend, "over", int64(version+1), daysAgo(days))
	}
	for version, days := range []int{3, 2, 1} {
		putRecord(t, backend, "inside", int64(version+1), daysAgo(days))
	}

	assert.Equal(t, SweepResult{Records: 3, Devices: 1}, sweep(t, m))

	assert.Equal(t, []int64{4, 5, 6, 7, 8}, remaining(t, backend, "over"))
	assert.Equal(t, []int64{1, 2, 3}, remaining(t, backend, "inside"))
	requireCurrent(t, m, "over", 8)
	requireCurrent(t, m, "inside", 3)
}

func TestRetention_HighestVersionAndNewestTimeBothStay(t *testing.T) {
	m, backend := newRetentionManager(t, nil)
	for version, days := range map[int64]int{10: 202, 11: 201, 12: 200, 1: 91} {
		putRecord(t, backend, "device", version, daysAgo(days))
	}

	assert.Equal(t, SweepResult{Records: 2, Devices: 1}, sweep(t, m))

	assert.Equal(t, []int64{1, 12}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 12)
}

func TestRetention_StoppedAfterABatchIsFinishedByANewManager(t *testing.T) {
	config := createTestConfig(t, BackendSQLite)
	config.BatchSize = 2
	m, backend := openRetentionManager(t, config, logging.NewNoopLogger())
	for version := int64(1); version <= 5; version++ {
		putRecord(t, backend, "device", version, daysAgo(200-int(version)))
	}
	putRecord(t, backend, "device", 6, time.Now())
	refuseDelete(t, backend, "device", 3) // a row of the second batch

	result, err := m.SweepHistory(context.Background())

	require.Error(t, err)
	assert.Equal(t, SweepResult{Records: 2, Devices: 1}, result)
	assert.Equal(t, []int64{3, 4, 5, 6}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 6)
	require.NoError(t, m.Close())

	reopened, backend := openRetentionManager(t, config, logging.NewNoopLogger())
	allowDelete(t, backend)

	assert.Equal(t, SweepResult{Records: 3, Devices: 1}, sweep(t, reopened))
	assert.Equal(t, []int64{6}, remaining(t, backend, "device"))
	requireCurrent(t, reopened, "device", 6)
}

func TestRetention_StoreBetweenBatches(t *testing.T) {
	ctx := context.Background()
	m, backend := newRetentionManager(t, func(c *Config) { c.BatchSize = 2 })
	for version := int64(1); version <= 6; version++ {
		putRecord(t, backend, "device", version, daysAgo(200-int(version)))
	}
	dna := createTestDNA(t, "device", map[string]string{"os": "linux"})

	var storeErr error
	hooked := &hookedBackend{SQLiteBackend: backend}
	hooked.after = func(_ context.Context, batch int32) {
		if batch == 1 {
			storeErr = m.Store(ctx, "device", dna, nil)
		}
	}
	result := sweepHooked(t, m, hooked)

	require.NoError(t, storeErr)
	assert.Greater(t, hooked.batches.Load(), int32(1), "the store ran between batches")
	assert.Equal(t, SweepResult{Records: 5, Devices: 1}, result)
	// Version 6 was the current record when this sweep selected, so it goes with the next.
	assert.Equal(t, []int64{6, 7}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 7)

	assert.Equal(t, SweepResult{Records: 1, Devices: 1}, sweep(t, m))
	assert.Equal(t, []int64{7}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 7)
}

func TestRetention_RowChangedAfterSelectionStays(t *testing.T) {
	m, backend := newRetentionManager(t, nil)
	for version, days := range []int{300, 200, 100} {
		putRecord(t, backend, "device", int64(version+1), daysAgo(days))
	}
	putRecord(t, backend, "device", 4, time.Now())

	hooked := &hookedBackend{SQLiteBackend: backend}
	hooked.before = func(_ context.Context, batch int32, _ []retentionRecord) {
		if batch == 1 {
			putRecord(t, backend, "device", 2, time.Now().Add(-time.Hour))
		}
	}
	result := sweepHooked(t, m, hooked)

	assert.Equal(t, SweepResult{Records: 2, Devices: 1}, result)
	assert.Equal(t, []int64{2, 4}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 4)
}

func TestRetention_SharedContentStaysAndDoesNotBlockTheSweep(t *testing.T) {
	m, backend := newRetentionManager(t, func(c *Config) { c.BatchSize = 2 })
	// The three oldest rows of owner are the stored content of borrower's reference:
	// more than one batch of rows that stay, ahead of the ones that go.
	for version := int64(1); version <= 3; version++ {
		putContent(t, backend, "owner", version, daysAgo(300-int(version)), "shared")
	}
	for version := int64(4); version <= 6; version++ {
		putRecord(t, backend, "owner", version, daysAgo(200-int(version)))
	}
	putRecord(t, backend, "owner", 7, time.Now())
	putReference(t, backend, "borrower", 1, daysAgo(400), "shared")
	putRecord(t, backend, "borrower", 2, daysAgo(400))

	assert.Equal(t, SweepResult{Records: 3, Devices: 1}, sweep(t, m))
	assert.Equal(t, SweepResult{}, sweep(t, m), "a second sweep has nothing to remove")

	assert.Equal(t, []int64{1, 2, 3, 7}, remaining(t, backend, "owner"))
	assert.Equal(t, []int64{1}, versionsIn(t, backend, referencesTable, "borrower"))
	requireCurrent(t, m, "owner", 7)
	requireCurrent(t, m, "borrower", 2)
}

func TestRetention_FailureOfOneDeviceIsLoggedCountedAndRetried(t *testing.T) {
	logger := logging.NewCapturingLogger()
	m, backend := openRetentionManager(t, createTestConfig(t, BackendSQLite), logger)
	// The refused device sorts first, so the sweep has to go on to reach the other.
	for _, deviceID := range []string{"a-refused", "b-other"} {
		for version, days := range []int{300, 200, 0} {
			putRecord(t, backend, deviceID, int64(version+1), daysAgo(days))
		}
	}
	refuseDelete(t, backend, "a-refused", 1)

	result, err := m.SweepHistory(context.Background())

	require.Error(t, err)
	assert.Equal(t, SweepResult{Records: 2, Devices: 1}, result)
	assert.Equal(t, []int64{1, 2, 3}, remaining(t, backend, "a-refused"))
	assert.Equal(t, []int64{3}, remaining(t, backend, "b-other"))
	entry, logged := logger.FindError("Failed to remove old DNA records of a device")
	require.True(t, logged)
	assert.Equal(t, "a-refused", entry["device_id"])
	assert.Contains(t, entry["error"], "refused")
	assert.Equal(t, RetentionTotals{RemovedRecords: 2, FailedSweeps: 1}, m.RetentionTotals())
	requireCurrent(t, m, "a-refused", 3)
	requireCurrent(t, m, "b-other", 3)

	allowDelete(t, backend)

	assert.Equal(t, SweepResult{Records: 2, Devices: 1}, sweep(t, m))
	assert.Equal(t, []int64{3}, remaining(t, backend, "a-refused"))
	assert.Equal(t, RetentionTotals{RemovedRecords: 4, FailedSweeps: 1}, m.RetentionTotals())
	requireCurrent(t, m, "a-refused", 3)
	requireCurrent(t, m, "b-other", 3)
}

func TestRetention_ZeroLimitsRemoveNothing(t *testing.T) {
	m, backend := newRetentionManager(t, func(c *Config) {
		c.RetentionPeriod = 0
		c.MaxRecordsPerDevice = 0
	})
	for version, days := range []int{900, 400, 200} {
		putRecord(t, backend, "device", int64(version+1), daysAgo(days))
	}

	assert.Equal(t, SweepResult{}, sweep(t, m))

	assert.Equal(t, []int64{1, 2, 3}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 3)
}

func TestRetention_ZeroBatchSizeUsesTheDefault(t *testing.T) {
	m, backend := newRetentionManager(t, func(c *Config) { c.BatchSize = 0 })
	for version, days := range []int{300, 200, 100} {
		putRecord(t, backend, "device", int64(version+1), daysAgo(days))
	}

	assert.Equal(t, SweepResult{Records: 2, Devices: 1}, sweep(t, m))

	assert.Equal(t, []int64{3}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 3)
}

func TestRetentionLimits_OverLimits(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	row := func(table retentionTable, version int64, hour int) retentionRecord {
		return retentionRecord{table: table, id: version, version: version, storedAt: base.Add(time.Duration(hour) * time.Hour)}
	}
	history := func(version int64, hour int) retentionRecord { return row(historyTable, version, hour) }
	reference := func(version int64, hour int) retentionRecord { return row(referencesTable, version, hour) }

	tests := []struct {
		name       string
		limits     retentionLimits
		history    []retentionRecord
		references []retentionRecord
		want       []retentionRecord
	}{
		{name: "no rows", limits: retentionLimits{cutoff: base, maxHistorical: 1}},
		{
			name:    "one row is the current one",
			limits:  retentionLimits{cutoff: base.Add(24 * time.Hour), maxHistorical: 1},
			history: []retentionRecord{history(1, 0)},
		},
		{
			name:       "the count covers history and references together",
			limits:     retentionLimits{maxHistorical: 2},
			history:    []retentionRecord{history(1, 1), history(3, 3), history(5, 5)},
			references: []retentionRecord{reference(2, 2), reference(4, 4), reference(6, 6)},
			// 5 and 6 are the current rows of their tables.
			want: []retentionRecord{history(1, 1), reference(2, 2)},
		},
		{
			name:    "equal stored times are ordered by version",
			limits:  retentionLimits{maxHistorical: 1},
			history: []retentionRecord{history(3, 0), history(1, 0), history(4, 0), history(2, 0)},
			want:    []retentionRecord{history(1, 0), history(2, 0)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.limits.overLimits(tt.history, tt.references)
			if len(tt.want) == 0 {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRetention_StoredTimeInAnotherZoneIsComparedAsATime(t *testing.T) {
	m, backend := newRetentionManager(t, nil)
	zone := time.FixedZone("EDT", -4*3600)
	cutoff := daysAgo(90)
	// As text, the row of version 2 is before the cutoff; as a time it is after it.
	for version, storedAt := range map[int64]time.Time{1: cutoff.Add(-24 * time.Hour), 2: cutoff.Add(time.Hour)} {
		putRecord(t, backend, "device", version, storedAt)
		_, err := backend.db.Exec(`UPDATE dna_history SET timestamp = ? WHERE device_id = ? AND version = ?`,
			storedAt.In(zone).Format(sqliteTimestampLayout), "device", version)
		require.NoError(t, err)
	}
	putRecord(t, backend, "device", 3, time.Now())

	assert.Equal(t, SweepResult{Records: 1, Devices: 1}, sweep(t, m))

	assert.Equal(t, []int64{2, 3}, remaining(t, backend, "device"))
	requireCurrent(t, m, "device", 3)
}
