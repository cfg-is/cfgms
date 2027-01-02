// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	common "github.com/cfgis/cfgms/api/proto/common"
	dnaStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/pkg/lease"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// Retention of the DNA history on PostgreSQL. Every test has its own database and
// skips when PostgreSQL is unreachable.

// retentionWait is how long a test waits for an event before it fails.
const retentionWait = 30 * time.Second

const day = 24 * time.Hour

// retentionCluster is a PostgreSQL database that holds a DNA history, with a connection
// of its own for writing and reading rows beside the storage managers.
type retentionCluster struct {
	dsn string
	db  *sql.DB
}

func newRetentionCluster(t *testing.T) *retentionCluster {
	t.Helper()
	dsn := isolatedQueueDatabaseDSN(t)
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return &retentionCluster{dsn: dsn, db: db}
}

// open opens the manager of one controller node with the default settings.
func (c *retentionCluster) open(t *testing.T) *dnaStorage.Manager {
	t.Helper()
	mgr := openClusterDNAManager(t, c.dsn)
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr
}

// openWith opens the manager of one controller node with changed settings.
func (c *retentionCluster) openWith(t *testing.T, change func(*dnaStorage.Config)) *dnaStorage.Manager {
	t.Helper()
	cfg := dnaStorage.DefaultConfig()
	cfg.Backend = dnaStorage.BackendDatabase
	cfg.DatabaseURL = c.dsn
	change(cfg)
	mgr, err := dnaStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr
}

func smallBatches(cfg *dnaStorage.Config) { cfg.BatchSize = 2 }

// configHashOf is the config_hash of the row that a test writes with version.
func configHashOf(version int64) string { return fmt.Sprintf("hash-v%d", version) }

func contentHashOf(deviceID string, version int64) string {
	return fmt.Sprintf("content-%s-%d", deviceID, version)
}

type sqlExecutor interface {
	Exec(query string, args ...any) (sql.Result, error)
}

const insertHistoryRow = `INSERT INTO dna_history
	(device_id, timestamp, version, dna_json, content_hash, original_size, compressed_size, compression_ratio)
	VALUES ($1, $2, $3, $4, $5, 1, 1, 1)`

func writeHistoryRow(t *testing.T, x sqlExecutor, query, deviceID string, version int64, age time.Duration, configHash string) {
	t.Helper()
	dnaJSON, err := json.Marshal(&common.DNA{Id: deviceID, ConfigHash: configHash})
	require.NoError(t, err)
	_, err = x.Exec(query, deviceID, time.Now().Add(-age), version, string(dnaJSON), contentHashOf(deviceID, version))
	require.NoError(t, err)
}

// row writes one dna_history row that was stored age ago.
func (c *retentionCluster) row(t *testing.T, deviceID string, version int64, age time.Duration) {
	t.Helper()
	writeHistoryRow(t, c.db, insertHistoryRow, deviceID, version, age, configHashOf(version))
}

// rows writes one row for each age, with versions from 1 in the order of ages.
func (c *retentionCluster) rows(t *testing.T, deviceID string, ages ...time.Duration) {
	t.Helper()
	for i, age := range ages {
		c.row(t, deviceID, int64(i+1), age)
	}
}

// sixOldAndOneNew writes versions 1 to 6, all over the age limit and oldest first, and
// version 7 as the current record.
func (c *retentionCluster) sixOldAndOneNew(t *testing.T, deviceID string) {
	t.Helper()
	c.rows(t, deviceID, 200*day, 199*day, 198*day, 197*day, 196*day, 195*day, time.Hour)
}

func (c *retentionCluster) versionsIn(t *testing.T, query, deviceID string) []int64 {
	t.Helper()
	rows, err := c.db.Query(query, deviceID)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var versions []int64
	for rows.Next() {
		var v int64
		require.NoError(t, rows.Scan(&v))
		versions = append(versions, v)
	}
	require.NoError(t, rows.Err())
	return versions
}

// versions returns the versions of the dna_history rows of deviceID, lowest first.
func (c *retentionCluster) versions(t *testing.T, deviceID string) []int64 {
	t.Helper()
	return c.versionsIn(t, `SELECT version FROM dna_history WHERE device_id = $1 ORDER BY version`, deviceID)
}

// reference writes one dna_references row that was stored age ago.
func (c *retentionCluster) reference(t *testing.T, deviceID string, version int64, age time.Duration, contentHash string) {
	t.Helper()
	_, err := c.db.Exec(`INSERT INTO dna_references (device_id, content_hash, version, timestamp) VALUES ($1, $2, $3, $4)`,
		deviceID, contentHash, version, time.Now().Add(-age))
	require.NoError(t, err)
}

// referenceVersions returns the versions of the dna_references rows of deviceID, lowest first.
func (c *retentionCluster) referenceVersions(t *testing.T, deviceID string) []int64 {
	t.Helper()
	return c.versionsIn(t, `SELECT version FROM dna_references WHERE device_id = $1 ORDER BY version`, deviceID)
}

// requireCurrentRecord asserts that the latest record of deviceID is the one with
// version and configHash.
func requireCurrentRecord(t *testing.T, mgr *dnaStorage.Manager, deviceID string, version int64, configHash string) {
	t.Helper()
	record, err := mgr.GetLatestByDeviceID(context.Background(), deviceID)
	require.NoError(t, err, "current record of %s", deviceID)
	assert.Equal(t, version, record.Version, "current version of %s", deviceID)
	assert.Equal(t, configHash, record.DNA.GetConfigHash(), "current record of %s", deviceID)
}

func requireSweep(t *testing.T, mgr *dnaStorage.Manager, records int64, devices int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), retentionWait)
	defer cancel()
	result, err := mgr.SweepHistory(ctx)
	require.NoError(t, err)
	assert.Equal(t, dnaStorage.SweepResult{Records: records, Devices: devices}, result)
}

func storeDNAWithHash(t *testing.T, mgr *dnaStorage.Manager, deviceID, configHash string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), retentionWait)
	defer cancel()
	require.NoError(t, mgr.Store(ctx, deviceID, &common.DNA{Id: deviceID, ConfigHash: configHash}, nil))
}

type sweepOutcome struct {
	result dnaStorage.SweepResult
	err    error
}

// startSweep runs one sweep beside the test.
func startSweep(t *testing.T, mgr *dnaStorage.Manager) (context.CancelFunc, <-chan sweepOutcome) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan sweepOutcome, 1)
	go func() {
		result, err := mgr.SweepHistory(ctx)
		done <- sweepOutcome{result: result, err: err}
	}()
	return cancel, done
}

func receiveSweep(t *testing.T, done <-chan sweepOutcome) sweepOutcome {
	t.Helper()
	select {
	case outcome := <-done:
		return outcome
	case <-time.After(retentionWait):
		t.Fatal("the sweep did not end")
		return sweepOutcome{}
	}
}

// blockedDeletes counts the DELETE statements of the database that wait for a lock.
func (c *retentionCluster) blockedDeletes(t assert.TestingT) int {
	var n int
	assert.NoError(t, c.db.QueryRow(`SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock'
		  AND query LIKE '%DELETE FROM dna_history%'`).Scan(&n))
	return n
}

func (c *retentionCluster) waitForBlockedDeletes(t *testing.T, want int) {
	t.Helper()
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.Equal(ct, want, c.blockedDeletes(ct))
	}, retentionWait, 10*time.Millisecond, "DELETE statements that wait for a lock")
}

// holdRow locks one dna_history row from another connection until release is called.
func (c *retentionCluster) holdRow(t *testing.T, deviceID string, version int64) (release func()) {
	t.Helper()
	tx, err := c.db.Begin()
	require.NoError(t, err)
	release = sync.OnceFunc(func() { assert.NoError(t, tx.Rollback()) })
	t.Cleanup(release)
	var id int64
	require.NoError(t, tx.QueryRow(
		`SELECT id FROM dna_history WHERE device_id = $1 AND version = $2 FOR UPDATE`, deviceID, version).Scan(&id))
	return release
}

// A device keeps its current record however old it is, and its next record gets a
// version above every version it had.
func TestClusterDNARetention_CurrentRecordStays(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.open(t)
	c.rows(t, "silent-one", 400*day)
	c.rows(t, "silent-many", 400*day, 300*day, 200*day, 150*day, 100*day)

	requireSweep(t, mgr, 4, 1)

	assert.Equal(t, []int64{1}, c.versions(t, "silent-one"))
	assert.Equal(t, []int64{5}, c.versions(t, "silent-many"))
	requireCurrentRecord(t, mgr, "silent-one", 1, configHashOf(1))
	requireCurrentRecord(t, mgr, "silent-many", 5, configHashOf(5))

	for device, highest := range map[string]int64{"silent-one": 1, "silent-many": 5} {
		storeDNAWithHash(t, mgr, device, "hash-next")
		record, err := mgr.GetLatestByDeviceID(context.Background(), device)
		require.NoError(t, err)
		assert.Greater(t, record.Version, highest, "version of the next record of %s", device)
		assert.Equal(t, "hash-next", record.DNA.GetConfigHash())
	}
}

// With fewer records than the count limit, exactly those over the age limit go.
func TestClusterDNARetention_AgeAlone(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.open(t)
	c.rows(t, "aged", 200*day, 150*day, 120*day, 95*day, 91*day, 89*day, 60*day, 30*day, 10*day, time.Hour)

	requireSweep(t, mgr, 5, 1)

	assert.Equal(t, []int64{6, 7, 8, 9, 10}, c.versions(t, "aged"))
	requireCurrentRecord(t, mgr, "aged", 10, configHashOf(10))
}

// With only young records, the newest N historical records and the current one stay.
func TestClusterDNARetention_CountAlone(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.openWith(t, func(cfg *dnaStorage.Config) { cfg.MaxRecordsPerDevice = 3 })
	c.rows(t, "busy", 10*time.Hour, 9*time.Hour, 8*time.Hour, 7*time.Hour, 6*time.Hour,
		5*time.Hour, 4*time.Hour, 3*time.Hour, 2*time.Hour, time.Hour)

	requireSweep(t, mgr, 6, 1)

	assert.Equal(t, []int64{7, 8, 9, 10}, c.versions(t, "busy"))
	requireCurrentRecord(t, mgr, "busy", 10, configHashOf(10))
}

// Both rules in one sweep: a device inside the limits loses nothing.
func TestClusterDNARetention_BothRulesTwoDevices(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.openWith(t, func(cfg *dnaStorage.Config) { cfg.MaxRecordsPerDevice = 3 })
	c.rows(t, "over", 200*day, 100*day, 6*time.Hour, 5*time.Hour, 4*time.Hour, 3*time.Hour, 2*time.Hour, time.Hour)
	c.rows(t, "inside", 4*time.Hour, 3*time.Hour, 2*time.Hour, time.Hour)

	requireSweep(t, mgr, 4, 1)

	assert.Equal(t, []int64{5, 6, 7, 8}, c.versions(t, "over"))
	assert.Equal(t, []int64{1, 2, 3, 4}, c.versions(t, "inside"))
	requireCurrentRecord(t, mgr, "over", 8, configHashOf(8))
	requireCurrentRecord(t, mgr, "inside", 4, configHashOf(4))
}

// Version numbers that do not follow the order of the stores: the row with the highest
// version and the row with the newest time both stay, also when both are over the age
// limit.
func TestClusterDNARetention_VersionOrder(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.open(t)
	c.row(t, "restored", 1, time.Hour)
	c.row(t, "restored", 2, 2*day)
	c.row(t, "restored", 10, 200*day)
	c.row(t, "restored", 11, 190*day)
	c.row(t, "restored", 12, 180*day)
	c.row(t, "restored-silent", 1, 100*day)
	c.row(t, "restored-silent", 5, 200*day)
	c.row(t, "restored-silent", 6, 150*day)

	requireSweep(t, mgr, 3, 2)

	assert.Equal(t, []int64{1, 2, 12}, c.versions(t, "restored"))
	assert.Equal(t, []int64{1, 6}, c.versions(t, "restored-silent"))
	requireCurrentRecord(t, mgr, "restored", 12, configHashOf(12))
	requireCurrentRecord(t, mgr, "restored-silent", 6, configHashOf(6))
}

// A store that writes a new record into an old row while the sweep removes it: the
// DELETE waits for the store and then leaves the row.
func TestClusterDNARetention_StoreIntoASelectedRow(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.open(t)
	c.rows(t, "raced", 200*day, 190*day, 180*day, time.Hour)

	tx, err := c.db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() }) // no-op after the commit
	writeHistoryRow(t, tx, insertHistoryRow+`
		ON CONFLICT (device_id, version) DO UPDATE SET timestamp=EXCLUDED.timestamp, dna_json=EXCLUDED.dna_json`,
		"raced", 2, 0, "hash-rewritten")

	_, done := startSweep(t, mgr)
	c.waitForBlockedDeletes(t, 1)
	require.NoError(t, tx.Commit())

	outcome := receiveSweep(t, done)
	require.NoError(t, outcome.err)
	assert.Equal(t, dnaStorage.SweepResult{Records: 2, Devices: 1}, outcome.result)
	assert.Equal(t, []int64{2, 4}, c.versions(t, "raced"))
	var configHash string
	var age float64
	require.NoError(t, c.db.QueryRow(`SELECT dna_json ->> 'config_hash', EXTRACT(EPOCH FROM now() - timestamp)
		FROM dna_history WHERE device_id = 'raced' AND version = 2`).Scan(&configHash, &age))
	assert.Equal(t, "hash-rewritten", configHash)
	assert.Less(t, age, day.Seconds(), "the row has the time of the store")
	requireCurrentRecord(t, mgr, "raced", 4, configHashOf(4))
}

// A sweep removes the oldest records first, one batch in each transaction. One that is
// stopped keeps what it has removed and is not a failure, and a sweep of a newly opened
// manager finishes the work.
func TestClusterDNARetention_StoppedSweepIsFinishedLater(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.openWith(t, smallBatches)
	c.sixOldAndOneNew(t, "batched")
	release := c.holdRow(t, "batched", 3)

	cancel, done := startSweep(t, mgr)
	c.waitForBlockedDeletes(t, 1)
	assert.Equal(t, []int64{3, 4, 5, 6, 7}, c.versions(t, "batched"), "the first batch is committed")
	cancel()

	outcome := receiveSweep(t, done)
	require.ErrorIs(t, outcome.err, context.Canceled)
	assert.Equal(t, dnaStorage.SweepResult{Records: 2, Devices: 1}, outcome.result)
	assert.Equal(t, dnaStorage.RetentionTotals{RemovedRecords: 2}, mgr.RetentionTotals())
	c.waitForBlockedDeletes(t, 0)
	release()
	assert.Equal(t, []int64{3, 4, 5, 6, 7}, c.versions(t, "batched"))
	requireCurrentRecord(t, mgr, "batched", 7, configHashOf(7))
	require.NoError(t, mgr.Close())

	reopened := c.openWith(t, smallBatches)
	requireSweep(t, reopened, 4, 1)
	assert.Equal(t, []int64{7}, c.versions(t, "batched"))
	requireCurrentRecord(t, reopened, "batched", 7, configHashOf(7))
}

// A store for the device that is being swept succeeds, and its record is the current one.
func TestClusterDNARetention_StoreDuringASweep(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.openWith(t, smallBatches)
	c.sixOldAndOneNew(t, "storing")
	release := c.holdRow(t, "storing", 3)

	_, done := startSweep(t, mgr)
	c.waitForBlockedDeletes(t, 1)
	storeDNAWithHash(t, mgr, "storing", "hash-during")
	requireCurrentRecord(t, mgr, "storing", 8, "hash-during")
	require.Equal(t, 1, c.blockedDeletes(t), "the store ran while the sweep was between its batches")
	release()

	outcome := receiveSweep(t, done)
	require.NoError(t, outcome.err)
	assert.Equal(t, dnaStorage.SweepResult{Records: 6, Devices: 1}, outcome.result)
	assert.Equal(t, []int64{7, 8}, c.versions(t, "storing"))
	requireCurrentRecord(t, mgr, "storing", 8, "hash-during")
}

// A dna_history row that holds the content of a kept reference stays. Rows of that kind
// that fill a whole batch do not keep the sweep from the rows after them, and do not
// make it loop.
func TestClusterDNARetention_SharedContentStays(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.openWith(t, smallBatches)
	c.rows(t, "owner", 200*day, 199*day, 198*day, 197*day, time.Hour)
	c.row(t, "referrer", 4, 400*day)
	for version := int64(1); version <= 3; version++ {
		c.reference(t, "referrer", version, time.Duration(4-version)*time.Hour, contentHashOf("owner", version))
	}

	requireSweep(t, mgr, 1, 1)
	requireSweep(t, mgr, 0, 0)

	assert.Equal(t, []int64{1, 2, 3, 5}, c.versions(t, "owner"))
	assert.Equal(t, []int64{4}, c.versions(t, "referrer"))
	assert.Equal(t, []int64{1, 2, 3}, c.referenceVersions(t, "referrer"))
	requireCurrentRecord(t, mgr, "owner", 5, configHashOf(5))
	requireCurrentRecord(t, mgr, "referrer", 4, configHashOf(4))
}

// References follow the same rule: the current one stays however old it is, the other
// old ones go, and with them the history rows that held only their content.
func TestClusterDNARetention_OldReferencesGo(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.openWith(t, smallBatches)
	c.rows(t, "owner", 200*day, 199*day, 198*day, 197*day, time.Hour)
	c.row(t, "a-referrer", 5, 400*day)
	for version := int64(1); version <= 4; version++ {
		c.reference(t, "a-referrer", version, time.Duration(200-version)*day, contentHashOf("owner", version))
	}

	// Three references and the three history rows that they held.
	requireSweep(t, mgr, 6, 2)

	assert.Equal(t, []int64{4}, c.referenceVersions(t, "a-referrer"))
	assert.Equal(t, []int64{4, 5}, c.versions(t, "owner"))
	requireCurrentRecord(t, mgr, "owner", 5, configHashOf(5))
	requireCurrentRecord(t, mgr, "a-referrer", 5, configHashOf(5))
}

// Every node of a cluster stores, so a store removes nothing on PostgreSQL. A removal
// that a store started would run while the later stores of this test do.
func TestClusterDNARetention_StoreRemovesNothing(t *testing.T) {
	const stores = 30
	c := newRetentionCluster(t)
	mgr := c.openWith(t, func(cfg *dnaStorage.Config) { cfg.MaxRecordsPerDevice = 2 })
	c.rows(t, "over", 200*day, 199*day, 198*day, 197*day, 196*day)
	want := []int64{1, 2, 3, 4, 5}

	for version := int64(6); version < 6+stores; version++ {
		storeDNAWithHash(t, mgr, "over", configHashOf(version))
		want = append(want, version)
	}

	assert.Equal(t, want, c.versions(t, "over"))
	assert.Equal(t, dnaStorage.RetentionTotals{}, mgr.RetentionTotals())
	last := want[len(want)-1]
	requireCurrentRecord(t, mgr, "over", last, configHashOf(last))
}

// claimCountingLeaseStore counts the claims that reach a real lease store.
type claimCountingLeaseStore struct {
	business.LeaseStore
	claims atomic.Int64
}

func (s *claimCountingLeaseStore) AcquireOrRenew(ctx context.Context, name, holderID string, ttl time.Duration) (*business.LeaseState, error) {
	state, err := s.LeaseStore.AcquireOrRenew(ctx, name, holderID, ttl)
	s.claims.Add(1)
	return state, err
}

func (s *claimCountingLeaseStore) waitForClaims(t *testing.T, more int64) {
	t.Helper()
	want := s.claims.Load() + more
	require.Eventually(t, func() bool { return s.claims.Load() >= want },
		retentionWait, 5*time.Millisecond, "maintenance cycles of the node")
}

// The maintenance cycle is what sweeps on PostgreSQL: the next cycle of the node that
// holds the lease removes the records, and the other node removes none.
func TestClusterDNARetention_OnlyTheLeaseHolderSweeps(t *testing.T) {
	c := newRetentionCluster(t)
	const (
		leaseName = "dna-retention-test"
		ttl       = 10 * time.Minute
		renew     = time.Minute
	)
	leases := pkgtesting.SetupTestLeaseStore(t)

	node := func(holderID string) (*claimCountingLeaseStore, *lease.Manager, lease.SingletonJob) {
		t.Helper()
		store := &claimCountingLeaseStore{LeaseStore: leases}
		leaseManager, err := lease.NewManager(store, ttl, renew, renew)
		require.NoError(t, err)
		job, err := lease.NewSingletonJob(leaseManager, leaseName, holderID, ttl, renew, nil)
		require.NoError(t, err)
		return store, leaseManager, job
	}
	storeA, leaseManagerA, jobA := node("node-a")
	storeB, _, jobB := node("node-b")

	// Node A holds the lease before node B can ask for it.
	_, acquired, err := leaseManagerA.TryAcquire(context.Background(), leaseName, "node-a", ttl)
	require.NoError(t, err)
	require.True(t, acquired)

	often := func(cfg *dnaStorage.Config) { cfg.FlushInterval = 20 * time.Millisecond }
	mgrA := c.openWith(t, often)
	mgrA.SetMaintenanceLease(jobA)
	mgrB := c.openWith(t, often)
	mgrB.SetMaintenanceLease(jobB)

	// A manager runs one cycle at a time, so after a claim of each node no cycle
	// without a lease is running. Only then are there records to remove.
	storeA.waitForClaims(t, 1)
	storeB.waitForClaims(t, 1)
	tx, err := c.db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() }) // no-op after the commit
	for i, age := range []time.Duration{200 * day, 199 * day, 198 * day, 197 * day, 196 * day, time.Hour} {
		writeHistoryRow(t, tx, insertHistoryRow, "leased", int64(i+1), age, configHashOf(int64(i+1)))
	}
	require.NoError(t, tx.Commit())

	require.Eventually(t, func() bool { return mgrA.RetentionTotals().RemovedRecords >= 5 },
		retentionWait, 5*time.Millisecond, "the lease holder sweeps")
	storeB.waitForClaims(t, 3)

	assert.Equal(t, dnaStorage.RetentionTotals{RemovedRecords: 5}, mgrA.RetentionTotals())
	assert.Equal(t, dnaStorage.RetentionTotals{}, mgrB.RetentionTotals())
	assert.Equal(t, []int64{6}, c.versions(t, "leased"))
	requireCurrentRecord(t, mgrA, "leased", 6, configHashOf(6))
	requireCurrentRecord(t, mgrB, "leased", 6, configHashOf(6))
}

// A sweep whose context is cancelled removes nothing.
func TestClusterDNARetention_CancelledContextRemovesNothing(t *testing.T) {
	c := newRetentionCluster(t)
	mgr := c.open(t)
	c.rows(t, "kept", 200*day, 199*day, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := mgr.SweepHistory(ctx)

	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, dnaStorage.SweepResult{}, result)
	assert.Equal(t, dnaStorage.RetentionTotals{}, mgr.RetentionTotals())
	assert.Equal(t, []int64{1, 2, 3}, c.versions(t, "kept"))
	requireCurrentRecord(t, mgr, "kept", 3, configHashOf(3))
}
