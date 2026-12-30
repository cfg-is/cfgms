// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	common "github.com/cfgis/cfgms/api/proto/common"
	dnaStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

const (
	removedRecordsSignal = "cfgms_dna_history_removed_records_total"
	failedSweepsSignal   = "cfgms_dna_history_sweep_failures_total"
)

// newRetentionSignalsTestServer returns a server with a SQLite DNA storage, and a second
// handle on its database file for writing rows beside the store.
func newRetentionSignalsTestServer(t *testing.T) (*Server, *sql.DB) {
	t.Helper()
	cfg := dnaStorage.DefaultConfig()
	cfg.DataDir = t.TempDir()
	mgr, err := dnaStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Close() })
	db, err := sqlitefile.Open(filepath.Join(cfg.DataDir, "dna.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	srv := newSignalSourceTestServer(t)
	srv.dnaStorageManager = mgr
	return srv, db
}

// writeSQLiteDNAHistory writes old records with versions 1 to old, and a current record
// with the version after them.
func writeSQLiteDNAHistory(t *testing.T, db *sql.DB, deviceID string, old int) {
	t.Helper()
	for version := 1; version <= old+1; version++ {
		age := time.Hour
		if version <= old {
			age = time.Duration(200-version) * day
		}
		dnaJSON, err := json.Marshal(&common.DNA{Id: deviceID, ConfigHash: configHashOf(int64(version))})
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO dna_history
			(device_id, timestamp, version, dna_json, content_hash, original_size, compressed_size, compression_ratio)
			VALUES (?, ?, ?, ?, ?, 1, 1, 1)`,
			deviceID, time.Now().Add(-age).UTC().Format("2006-01-02 15:04:05.999999999 -0700 MST"),
			version, string(dnaJSON), contentHashOf(deviceID, int64(version)))
		require.NoError(t, err)
	}
}

func sqliteRowCount(t *testing.T, db *sql.DB, deviceID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM dna_history WHERE device_id = ?`, deviceID).Scan(&n))
	return n
}

// sample is the line of an unlabeled counter in the signal text.
func sample(name string, value int) string { return fmt.Sprintf("\n%s %d\n", name, value) }

// waitForSamples waits until the signal text has every sample line of want, and returns
// that text.
func waitForSamples(t *testing.T, srv *Server, want ...string) string {
	t.Helper()
	var body string
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var sb strings.Builder
		assert.NoError(ct, srv.healthCollector.Signals().WriteText(&sb))
		body = sb.String()
		for _, line := range want {
			assert.Contains(ct, body, line)
		}
	}, retentionWait, 10*time.Millisecond)
	return body
}

// Both counters are exported as 0 before any sweep, so that a rate over them has a
// starting sample.
func TestDNARetentionSignals_ExportedAsZeroFromTheStart(t *testing.T) {
	srv, _ := newRetentionSignalsTestServer(t)
	require.NoError(t, registerDNARetentionSignals(srv))

	var sb strings.Builder
	require.NoError(t, srv.healthCollector.Signals().WriteText(&sb))
	assert.Contains(t, sb.String(), "\n"+removedRecordsSignal+" 0\n")
	assert.Contains(t, sb.String(), "\n"+failedSweepsSignal+" 0\n")
}

// The removed records are counted after a sweep. Neither counter carries a label or a
// device identity.
func TestDNARetentionSignals_CountRemovedRecords(t *testing.T) {
	srv, db := newRetentionSignalsTestServer(t)
	require.NoError(t, registerDNARetentionSignals(srv))
	writeSQLiteDNAHistory(t, db, "device-swept", 4)
	startFastCollector(t, srv)

	result, err := srv.dnaStorageManager.SweepHistory(context.Background())
	require.NoError(t, err)
	require.Equal(t, dnaStorage.SweepResult{Records: 4, Devices: 1}, result)

	body := waitForSamples(t, srv, sample(removedRecordsSignal, 4))
	assert.NotContains(t, body, sample(failedSweepsSignal, 1))
	assert.Contains(t, body, "# TYPE "+removedRecordsSignal+" counter\n")
	assert.Contains(t, body, "# TYPE "+failedSweepsSignal+" counter\n")
	assert.NotContains(t, body, "{", "the retention counters carry no labels")
	assert.NotContains(t, body, "device-swept", "no device identity may appear in a signal")
	requireCurrentRecord(t, srv.dnaStorageManager, "device-swept", 5, configHashOf(5))
}

// A sweep that the database refuses for one device counts as failed, and the records
// that it removed for the other device are counted.
func TestDNARetentionSignals_CountFailedSweeps(t *testing.T) {
	srv, db := newRetentionSignalsTestServer(t)
	writeSQLiteDNAHistory(t, db, "device-refused", 2)
	writeSQLiteDNAHistory(t, db, "device-swept", 3)
	_, err := db.Exec(`CREATE TRIGGER refuse_delete BEFORE DELETE ON dna_history
		WHEN OLD.device_id = 'device-refused'
		BEGIN SELECT RAISE(ABORT, 'delete refused by the test'); END`)
	require.NoError(t, err)
	require.NoError(t, registerDNARetentionSignals(srv))
	startFastCollector(t, srv)

	result, err := srv.dnaStorageManager.SweepHistory(context.Background())
	require.Error(t, err)
	require.Equal(t, dnaStorage.SweepResult{Records: 3, Devices: 1}, result)

	body := waitForSamples(t, srv, sample(removedRecordsSignal, 3), sample(failedSweepsSignal, 1))
	assert.NotContains(t, body, "{", "the retention counters carry no labels")
	assert.NotContains(t, body, "device-", "no device identity may appear in a signal")
	assert.Equal(t, 3, sqliteRowCount(t, db, "device-refused"))
	assert.Equal(t, 1, sqliteRowCount(t, db, "device-swept"))
	requireCurrentRecord(t, srv.dnaStorageManager, "device-refused", 3, configHashOf(3))
	requireCurrentRecord(t, srv.dnaStorageManager, "device-swept", 4, configHashOf(4))
}

// Without DNA storage no counter is registered.
func TestDNARetentionSignals_AbsentWithoutDNAStorage(t *testing.T) {
	srv := newSignalSourceTestServer(t)
	require.NoError(t, registerDNARetentionSignals(srv))
	assert.Empty(t, scrapeStewardSignals(t, srv))
}
