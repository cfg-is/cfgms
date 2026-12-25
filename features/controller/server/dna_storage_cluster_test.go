// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package server

import (
	"context"
	"database/sql"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	common "github.com/cfgis/cfgms/api/proto/common"
	dnaStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/pkg/logging"
)

// openClusterDNAManager opens a DNA storage manager of one controller node on dsn,
// with the settings of newDNAStorageManager in cluster mode.
func openClusterDNAManager(t *testing.T, dsn string) *dnaStorage.Manager {
	t.Helper()
	cfg := dnaStorage.DefaultConfig()
	cfg.Backend = dnaStorage.BackendDatabase
	cfg.DatabaseURL = dsn
	require.False(t, cfg.EnableDeduplication, "the controller does not deduplicate DNA records")
	mgr, err := dnaStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	return mgr
}

// storedConfigHashes returns the config_hash of every dna_history row of deviceID,
// oldest version first.
func storedConfigHashes(t *testing.T, db *sql.DB, deviceID string) []string {
	t.Helper()
	rows, err := db.Query(
		`SELECT dna_json::json ->> 'config_hash' FROM dna_history WHERE device_id = $1 ORDER BY version`, deviceID)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var hashes []string
	for rows.Next() {
		var hash string
		require.NoError(t, rows.Scan(&hash))
		hashes = append(hashes, hash)
	}
	require.NoError(t, rows.Err())
	return hashes
}

// TestClusterDNAStorage_LatestIsTheRecordStoredLast: two controller nodes, each with
// its own storage manager on one PostgreSQL database, and a node that starts again.
// The latest record of a steward is the one stored last by any of them, and no store
// overwrites an earlier record. It skips when PostgreSQL is unreachable.
func TestClusterDNAStorage_LatestIsTheRecordStoredLast(t *testing.T) {
	dsn := isolatedQueueDatabaseDSN(t)
	ctx := context.Background()
	const stewardID = "steward-cluster-dna"

	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	store := func(mgr *dnaStorage.Manager, configHash string) {
		t.Helper()
		require.NoError(t, mgr.Store(ctx, stewardID, &common.DNA{Id: stewardID, ConfigHash: configHash}, nil))
	}
	requireLatest := func(mgr *dnaStorage.Manager, configHash, node string) {
		t.Helper()
		record, err := mgr.GetLatestByDeviceID(ctx, stewardID)
		require.NoError(t, err)
		assert.Equal(t, configHash, record.DNA.GetConfigHash(), "latest record read by %s", node)
	}

	nodeA := openClusterDNAManager(t, dsn)
	nodeB := openClusterDNAManager(t, dsn)
	t.Cleanup(func() { _ = nodeB.Close() })

	store(nodeA, "hash-1")
	store(nodeA, "hash-2")
	store(nodeA, "hash-3")
	store(nodeB, "hash-4")
	requireLatest(nodeA, "hash-4", "node A")
	requireLatest(nodeB, "hash-4", "node B")
	assert.Equal(t, []string{"hash-1", "hash-2", "hash-3", "hash-4"}, storedConfigHashes(t, db, stewardID))

	require.NoError(t, nodeA.Close())
	restarted := openClusterDNAManager(t, dsn)
	t.Cleanup(func() { _ = restarted.Close() })
	store(restarted, "hash-5")
	requireLatest(restarted, "hash-5", "node A after a restart")
	requireLatest(nodeB, "hash-5", "node B")
	assert.Equal(t, []string{"hash-1", "hash-2", "hash-3", "hash-4", "hash-5"}, storedConfigHashes(t, db, stewardID))
}
