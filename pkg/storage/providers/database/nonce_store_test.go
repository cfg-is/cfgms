// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database provides unit tests for the PostgreSQL NonceStore (Issue #3755).
package database

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// newTestNonceStore creates a NonceStore backed by the test Postgres database.
// The schema is initialised fresh; the test is skipped when Postgres is unavailable.
func newTestNonceStore(t *testing.T) *DatabaseNonceStore {
	t.Helper()
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	schemas := NewDatabaseSchemas()
	ctx := context.Background()
	require.NoError(t, schemas.CreateRefreshNoncesTable(ctx, db))

	store, err := NewDatabaseNonceStore(db, getTestConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestDatabaseNonceStore_PutAndConsume(t *testing.T) {
	store := newTestNonceStore(t)
	ctx := context.Background()

	require.NoError(t, store.PutNonce(ctx, "refresh-nonce:dev-1", []byte("payload-1"), time.Minute))

	entry, found, err := store.GetAndConsumeNonce(ctx, "refresh-nonce:dev-1")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, []byte("payload-1"), entry)
}

func TestDatabaseNonceStore_ConsumeIsSingleUse(t *testing.T) {
	store := newTestNonceStore(t)
	ctx := context.Background()

	require.NoError(t, store.PutNonce(ctx, "refresh-nonce:dev-2", []byte("payload-2"), time.Minute))

	_, found, err := store.GetAndConsumeNonce(ctx, "refresh-nonce:dev-2")
	require.NoError(t, err)
	require.True(t, found)

	// Second consume on the same key must find nothing — proves single-use.
	_, found, err = store.GetAndConsumeNonce(ctx, "refresh-nonce:dev-2")
	require.NoError(t, err)
	assert.False(t, found, "nonce must not be consumable twice")
}

func TestDatabaseNonceStore_ConsumeNotFound(t *testing.T) {
	store := newTestNonceStore(t)
	ctx := context.Background()

	_, found, err := store.GetAndConsumeNonce(ctx, "refresh-nonce:never-issued")
	require.NoError(t, err)
	assert.False(t, found)
}

func TestDatabaseNonceStore_ExpiredNonceNotConsumable(t *testing.T) {
	store := newTestNonceStore(t)
	ctx := context.Background()

	// A negative TTL produces an expires_at already in the past.
	require.NoError(t, store.PutNonce(ctx, "refresh-nonce:dev-3", []byte("payload-3"), -time.Second))

	_, found, err := store.GetAndConsumeNonce(ctx, "refresh-nonce:dev-3")
	require.NoError(t, err)
	assert.False(t, found, "expired nonce must not be consumable")
}

func TestDatabaseNonceStore_PutOverwritesPriorEntry(t *testing.T) {
	store := newTestNonceStore(t)
	ctx := context.Background()

	require.NoError(t, store.PutNonce(ctx, "refresh-nonce:dev-4", []byte("first"), time.Minute))
	require.NoError(t, store.PutNonce(ctx, "refresh-nonce:dev-4", []byte("second"), time.Minute))

	entry, found, err := store.GetAndConsumeNonce(ctx, "refresh-nonce:dev-4")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, []byte("second"), entry, "second Put must overwrite the first")
}

func TestDatabaseNonceStore_PutEmptyKeyRejected(t *testing.T) {
	store := newTestNonceStore(t)
	ctx := context.Background()

	err := store.PutNonce(ctx, "", []byte("payload"), time.Minute)
	assert.Error(t, err)
}

// TestDatabaseNonceStore_CrossInstanceHandoff proves the core cross-node
// requirement at the store layer: a nonce PUT via one *DatabaseNonceStore
// instance is consumable via a second, independent instance backed by the
// same Postgres database — simulating two controller nodes.
func TestDatabaseNonceStore_CrossInstanceHandoff(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, NewDatabaseSchemas().CreateRefreshNoncesTable(context.Background(), db))

	// Two independent *sql.DB connections against the same test database,
	// simulating two controller nodes that do not share a pool.
	dbA := getTestDB(t)
	t.Cleanup(func() { _ = dbA.Close() })
	nodeA, err := NewDatabaseNonceStore(dbA, getTestConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = nodeA.Close() })

	dbB := getTestDB(t)
	t.Cleanup(func() { _ = dbB.Close() })
	nodeB, err := NewDatabaseNonceStore(dbB, getTestConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = nodeB.Close() })

	ctx := context.Background()
	require.NoError(t, nodeA.PutNonce(ctx, "refresh-nonce:cross-node", []byte("issued-by-a"), time.Minute))

	entry, found, err := nodeB.GetAndConsumeNonce(ctx, "refresh-nonce:cross-node")
	require.NoError(t, err)
	require.True(t, found, "nonce issued on node A must be consumable on node B")
	assert.Equal(t, []byte("issued-by-a"), entry)

	// Double-consumption must fail on both nodes.
	_, found, err = nodeA.GetAndConsumeNonce(ctx, "refresh-nonce:cross-node")
	require.NoError(t, err)
	assert.False(t, found, "nonce already consumed via node B must not be consumable via node A")

	_, found, err = nodeB.GetAndConsumeNonce(ctx, "refresh-nonce:cross-node")
	require.NoError(t, err)
	assert.False(t, found, "nonce already consumed must not be consumable twice on the same node either")
}

// One call removes more than one batch, and two nodes may remove at the same time.
func TestDatabaseNonceStore_RemovesMoreThanOneBatch(t *testing.T) {
	store := newTestNonceStore(t)
	ctx := context.Background()
	const abandoned = 2*expiredNonceBatch + 1
	_, err := store.db.ExecContext(ctx, `DELETE FROM refresh_nonces`)
	require.NoError(t, err)
	insert := func() {
		t.Helper()
		_, err := store.db.ExecContext(ctx, `INSERT INTO refresh_nonces (key, entry, expires_at)
			SELECT 'abandoned:' || n, 'x', now() - interval '1 day' FROM generate_series(1, $1::integer) n`, abandoned)
		require.NoError(t, err)
	}
	insert()
	all, err := store.RemoveNoncesExpiredBefore(ctx, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	require.EqualValues(t, abandoned, all)
	insert()

	type result struct {
		removed int64
		err     error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			removed, err := store.RemoveNoncesExpiredBefore(ctx, time.Now().Add(-time.Hour))
			results <- result{removed, err}
		}()
	}
	var removed int64
	for range 2 {
		r := <-results
		require.NoError(t, r.err)
		removed += r.removed
	}
	// A node skips rows the other one holds, so the last ones can wait for a later pass.
	last, err := store.RemoveNoncesExpiredBefore(ctx, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	assert.EqualValues(t, abandoned, removed+last, "each row is removed once")
	var left int
	require.NoError(t, store.db.QueryRowContext(ctx, `SELECT count(*) FROM refresh_nonces`).Scan(&left))
	assert.Zero(t, left)
}

// Encrypted entries are allowed only while no live node is below the version that reads
// them. The answer follows the nodes and changes nothing that keeps one out.
func TestDatabaseNonceStore_SealedNoncesAllowedFollowsTheLiveNodes(t *testing.T) {
	ctx := context.Background()
	db := contractEnv(t, SchemaVersion, true)
	store, err := NewDatabaseNonceStore(db, getTestConfig())
	require.NoError(t, err)
	requireAllowed := func(want bool, why string) {
		t.Helper()
		allowed, err := store.SealedNoncesAllowed(ctx)
		require.NoError(t, err)
		assert.Equal(t, want, allowed, why)
	}

	requireAllowed(true, "no other node")
	insertNode(t, db, "node-same", sealedNonceReaderVersion, 0)
	insertNode(t, db, "node-gone", sealedNonceReaderVersion-1, business.NodeRegistryStaleAfter+time.Minute)
	requireAllowed(true, "a node of this version, and one that is gone")
	insertNode(t, db, "node-previous", sealedNonceReaderVersion-1, 0)
	requireAllowed(false, "a live node of the previous version")
	_, err = db.Exec(`DELETE FROM cfgms_node_registry WHERE node_id = 'node-previous'`)
	require.NoError(t, err)
	requireAllowed(true, "the previous version is gone")

	previous := schemaRange{SchemaVersion: sealedNonceReaderVersion - 1}
	require.NoError(t, checkSchemaVersion(ctx, db, previous), "a rollback by one version starts")
	requireAllowed(false, "a node of the previous version that has not registered yet")
	requireUnchanged(t, db, 0, 0)

	_, err = db.Exec(`DELETE FROM cfgms_schema_version`)
	require.NoError(t, err)
	_, err = store.SealedNoncesAllowed(ctx)
	require.Error(t, err, "without the version record there is no answer")
}
