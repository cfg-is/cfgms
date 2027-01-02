// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	pendingPrefix = "pending-sign:"
	otherPrefix   = "other:"
)

// previousPendingRecord is the pending signature record as the previous version writes
// and reads it.
type previousPendingRecord struct {
	Data struct {
		Challenge string `json:"challenge"`
	} `json:"data"`
	Expires   time.Time `json:"expires"`
	AccountID string    `json:"account_id"`
	Envelope  struct {
		Content []byte `json:"content"`
	} `json:"envelope"`
}

// pendingRecord is a record in the form of the previous version.
func pendingRecord(value string) []byte {
	content, _ := json.Marshal([]byte(`{"parameters":{"param_token":"` + value + `"}}`))
	return fmt.Appendf(nil, `{"data":{"challenge":"challenge-of-%s"},"expires":"2030-01-01T00:00:00Z",`+
		`"account_id":"acct-1","envelope":{"content":%s},"hash":[1,2,3]}`, value, content)
}

func sealedNonces(store business.NonceStore, secrets secretsif.SecretStore) business.NonceStore {
	return NewSealedNonceStore(store, secrets, nil, pendingPrefix)
}

func flatfileNonces(t *testing.T) business.NonceStore {
	t.Helper()
	store, err := interfaces.CreateNonceStoreFromConfig("flatfile", map[string]interface{}{"root": t.TempDir()})
	require.NoError(t, err)
	return store
}

// nonceRow returns every column of the stored row as text.
func nonceRow(t *testing.T, db *sql.DB, key string) string {
	t.Helper()
	var row string
	require.NoError(t, db.QueryRow(`SELECT key || ' ' || convert_from(entry, 'UTF8') || ' ' || expires_at::text
		FROM refresh_nonces WHERE key = $1`, key).Scan(&row))
	return row
}

func requireConsumedOnce(t *testing.T, store business.NonceStore, key string, want []byte) {
	t.Helper()
	got, found, err := store.GetAndConsumeNonce(context.Background(), key)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, string(want), string(got))
	_, found, err = store.GetAndConsumeNonce(context.Background(), key)
	require.NoError(t, err)
	assert.False(t, found, "a record is consumed once")
}

// A pending record that one node stores follows the at-rest rule in every column, and
// another node consumes it unchanged, once.
func TestSealedNonceStore_AnotherNodeConsumesTheRecord(t *testing.T) {
	dsn, value := newIsolatedDatabaseDSN(t), randomValue(t)
	db, secrets := openTestDB(t, dsn), NewTestSecretBackend(t)
	nodeA := sealedNonces(clusterStorageFor(t, dsn).GetNonceStore(), secrets.Store(t))
	nodeB := sealedNonces(clusterStorageFor(t, dsn).GetNonceStore(), secrets.Store(t))
	record := pendingRecord(value)

	require.NoError(t, nodeA.PutNonce(context.Background(), pendingPrefix+"s1", record, time.Minute))
	row := nonceRow(t, db, pendingPrefix+"s1")
	assert.Contains(t, row, sealedNoncePrefix)
	var plain previousPendingRecord
	require.NoError(t, json.Unmarshal(record, &plain))
	encoded, err := json.Marshal(plain.Envelope.Content)
	require.NoError(t, err)
	for _, part := range []string{value, strings.Trim(string(encoded), `"`), "challenge", "envelope", "acct-1", "hash"} {
		assert.NotContains(t, row, part)
	}
	requireConsumedOnce(t, nodeB, pendingPrefix+"s1", record)

	require.NoError(t, nodeA.PutNonce(context.Background(), otherPrefix+"s1", []byte("other"), time.Minute))
	assert.Contains(t, nonceRow(t, db, otherPrefix+"s1"), "other", "records under other keys are stored as they are")
	requireConsumedOnce(t, nodeB, otherPrefix+"s1", []byte("other"))
}

// Beside a live node of the previous version, both read what the other stores. Once that
// node is gone, records are stored encrypted, without a restart or a setting. The
// previous version refuses such a record rather than misread it.
func TestSealedNonceStore_BesideThePreviousVersion(t *testing.T) {
	ctx := context.Background()
	dsn, value := newIsolatedDatabaseDSN(t), randomValue(t)
	db := openTestDB(t, dsn)
	previous := clusterStorageFor(t, dsn).GetNonceStore() // the previous version uses the store itself
	node := sealedNonces(clusterStorageFor(t, dsn).GetNonceStore(), NewTestSecretBackend(t).Store(t))
	record := pendingRecord(value)
	registerNode(t, db, 5)

	require.NoError(t, node.PutNonce(ctx, pendingPrefix+"new-to-previous", record, time.Minute))
	requireConsumedOnce(t, previous, pendingPrefix+"new-to-previous", record)
	require.NoError(t, previous.PutNonce(ctx, pendingPrefix+"previous-to-new", record, time.Minute))
	requireConsumedOnce(t, node, pendingPrefix+"previous-to-new", record)
	require.ErrorIs(t, sealedNonces(previous, nil).PutNonce(ctx, pendingPrefix+"keyless", record, time.Minute),
		errQueueKeyUnavailable, "a node without the key stores nothing, also beside the previous version")

	_, err := db.Exec(`UPDATE cfgms_node_registry SET updated_at = now() - interval '10 minutes'`)
	require.NoError(t, err)
	require.NoError(t, node.PutNonce(ctx, pendingPrefix+"s2", record, time.Minute))
	assert.Contains(t, nonceRow(t, db, pendingPrefix+"s2"), sealedNoncePrefix)
	stored, found, err := previous.GetAndConsumeNonce(ctx, pendingPrefix+"s2")
	require.NoError(t, err)
	require.True(t, found)
	require.Error(t, json.Unmarshal(stored, &previousPendingRecord{}))
}

// Without the key nothing is stored, and a record stays in the store until the key is
// available. No error names a value.
func TestSealedNonceStore_WithoutTheKey(t *testing.T) {
	ctx := context.Background()
	raw, value, backend := flatfileNonces(t), randomValue(t), NewTestSecretBackend(t)
	node := sealedNonces(raw, backend.Store(t))
	record := pendingRecord(value)
	require.NoError(t, node.PutNonce(ctx, pendingPrefix+"stored", record, time.Minute))

	for name, secrets := range map[string]secretsif.SecretStore{"no store": nil, "unreadable": backend.WithoutKeyFile(t).Store(t)} {
		t.Run(name, func(t *testing.T) {
			keyless := sealedNonces(raw, secrets)
			err := keyless.PutNonce(ctx, pendingPrefix+"new", record, time.Minute)
			require.ErrorIs(t, err, errQueueKeyUnavailable)
			assert.NotContains(t, err.Error(), value)
			_, found, err := raw.GetAndConsumeNonce(ctx, pendingPrefix+"new")
			require.NoError(t, err)
			assert.False(t, found, "nothing is stored")
			_, _, err = keyless.GetAndConsumeNonce(ctx, pendingPrefix+"stored")
			require.ErrorIs(t, err, errQueueKeyUnavailable)
			require.NoError(t, keyless.PutNonce(ctx, otherPrefix+"new", []byte("other"), time.Minute))
			requireConsumedOnce(t, keyless, otherPrefix+"new", []byte("other"))
		})
	}
	requireConsumedOnce(t, node, pendingPrefix+"stored", record)
}

// A record that was moved to another key, changed, or encrypted under another secret is
// consumed, refused and logged without a value.
func TestSealedNonceStore_RecordThatDoesNotOpenIsRefused(t *testing.T) {
	ctx := context.Background()
	raw, value := flatfileNonces(t), randomValue(t)
	logger, logged := captureLogger(t)
	node := NewSealedNonceStore(raw, NewTestSecretBackend(t).Store(t), logger, pendingPrefix)
	stored := func(store business.NonceStore) []byte {
		require.NoError(t, store.PutNonce(ctx, pendingPrefix+"a", pendingRecord(value), time.Minute))
		entry, found, err := raw.GetAndConsumeNonce(ctx, pendingPrefix+"a")
		require.NoError(t, err)
		require.True(t, found)
		return entry
	}
	own := stored(node)
	for name, tc := range map[string]struct {
		id    string
		entry []byte
	}{
		"another key":    {"b", own},
		"changed":        {"a", []byte(strings.Replace(string(own), `"ciphertext":"`, `"ciphertext":"AAAA`, 1))},
		"cut":            {"a", own[:len(own)/2]},
		"empty envelope": {"a", []byte(sealedNoncePrefix + `null}`)},
		"another secret": {"a", stored(sealedNonces(raw, NewTestSecretBackend(t).Store(t)))},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, raw.PutNonce(ctx, pendingPrefix+tc.id, tc.entry, time.Minute))
			entry, found, err := node.GetAndConsumeNonce(ctx, pendingPrefix+tc.id)
			require.NoError(t, err)
			assert.False(t, found)
			assert.Empty(t, entry)
			_, found, err = raw.GetAndConsumeNonce(ctx, pendingPrefix+tc.id)
			require.NoError(t, err)
			assert.False(t, found, "it is consumed")
		})
	}
	assert.Equal(t, 5, strings.Count(logged(), "does not open"))
	assert.NotContains(t, logged(), value)
}

func TestNewSealedNonceStore_NoStore(t *testing.T) {
	assert.Nil(t, NewSealedNonceStore(nil, nil, nil))
	StartNonceCleanup(nil, nil)()
}

// The background cleanup removes expired records of any form, those of the previous
// version included, also what is stored after its first pass.
func TestNonceCleanup_RemovesExpiredRecords(t *testing.T) {
	ctx := context.Background()
	dsn, value := newIsolatedDatabaseDSN(t), randomValue(t)
	db := openTestDB(t, dsn)
	previous := clusterStorageFor(t, dsn).GetNonceStore()
	node := sealedNonces(clusterStorageFor(t, dsn).GetNonceStore(), NewTestSecretBackend(t).Store(t))
	abandoned := -nonceExpiryMargin - time.Minute
	count := func() (n int) {
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM refresh_nonces`).Scan(&n))
		return n
	}
	require.NoError(t, previous.PutNonce(ctx, pendingPrefix+"previous", pendingRecord(value), abandoned))
	require.NoError(t, node.PutNonce(ctx, pendingPrefix+"new", pendingRecord(value), abandoned))
	require.NoError(t, node.PutNonce(ctx, pendingPrefix+"live", pendingRecord(value), time.Hour))
	require.NoError(t, node.PutNonce(ctx, pendingPrefix+"just-expired", pendingRecord(value), -time.Second))

	stop := startNonceCleanup(node, nil, quickPace)
	defer stop()
	require.Eventually(t, func() bool { return count() == 2 }, 30*time.Second, 10*time.Millisecond)
	require.NoError(t, previous.PutNonce(ctx, pendingPrefix+"later", pendingRecord(value), abandoned))
	require.Eventually(t, func() bool { return count() == 2 }, 30*time.Second, 10*time.Millisecond)
	stop()
	assert.Contains(t, nonceRow(t, db, pendingPrefix+"just-expired"), sealedNoncePrefix, "kept for the margin")
	requireConsumedOnce(t, node, pendingPrefix+"live", pendingRecord(value))
}

func TestNonceCleanup_FailureIsLoggedAndTriedAgain(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	db := openTestDB(t, dsn)
	store := clusterStorageFor(t, dsn).GetNonceStore()
	require.NoError(t, store.PutNonce(context.Background(), "a", []byte("x"), -time.Hour))
	_, err := db.Exec(`ALTER TABLE refresh_nonces RENAME TO refresh_nonces_away`)
	require.NoError(t, err)
	logger, logged := captureLogger(t)
	stop := startNonceCleanup(store, logger, quickPace)
	defer stop()
	require.Eventually(t, func() bool { return strings.Contains(logged(), "not all removed") }, 30*time.Second, 10*time.Millisecond)
	_, err = db.Exec(`ALTER TABLE refresh_nonces_away RENAME TO refresh_nonces`)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		var n int
		return db.QueryRow(`SELECT count(*) FROM refresh_nonces`).Scan(&n) == nil && n == 0
	}, 30*time.Second, 10*time.Millisecond)
}
