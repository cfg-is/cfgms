// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

// newTestSessionTokenStore opens a fresh SQLite-backed session token store in a temp dir.
func newTestSessionTokenStore(t *testing.T) *sqlite.SQLiteSessionTokenStore {
	t.Helper()
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	store, err := p.CreateSessionTokenStore(map[string]interface{}{
		"path": filepath.Join(dir, "session_tokens.db"),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// makeTokenSession returns a session with the given channel, ready for store insertion.
func makeTokenSession(id, channel string) *session.Session {
	now := time.Now().UTC().Truncate(time.Second)
	return &session.Session{
		ID:                id,
		PrincipalID:       "test-principal",
		ConnectionName:    "test-ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(8 * time.Hour),
		Assurance:         session.AssuranceBasic,
		Channel:           channel,
	}
}

// TestSQLiteSessionTokenStore_ChannelRoundTrip verifies that the channel field
// survives a Set → Get round-trip through SQLite (Issue #3310).
func TestSQLiteSessionTokenStore_ChannelRoundTrip(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok, err := session.GenerateToken()
	require.NoError(t, err)
	hash := session.HashToken(tok)

	sess := makeTokenSession("ch-roundtrip-id", "cli")
	require.NoError(t, store.Set(ctx, hash, sess))

	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.Equal(t, "cli", got.Channel, "channel must survive Set → Get")
}

// TestSQLiteSessionTokenStore_EmptyChannelRoundTrip verifies that an empty channel
// (simulating a back-filled record) is stored and retrieved as an empty string,
// not coerced to any other value.
func TestSQLiteSessionTokenStore_EmptyChannelRoundTrip(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok, err := session.GenerateToken()
	require.NoError(t, err)
	hash := session.HashToken(tok)

	sess := makeTokenSession("empty-ch-id", "")
	require.NoError(t, store.Set(ctx, hash, sess))

	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.Equal(t, "", got.Channel, "empty channel must round-trip as empty, not be grandfathered")
}

// TestSQLiteSessionTokenStore_GetByID verifies that GetByID returns a session record by
// session ID rather than token hash (Issue #3310).
func TestSQLiteSessionTokenStore_GetByID(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok, err := session.GenerateToken()
	require.NoError(t, err)
	hash := session.HashToken(tok)

	sess := makeTokenSession("get-by-id-sess", "cli")
	require.NoError(t, store.Set(ctx, hash, sess))

	got, err := store.GetByID(ctx, sess.ID)
	require.NoError(t, err)
	assert.Equal(t, sess.ID, got.ID)
	assert.Equal(t, "cli", got.Channel)
}

// TestSQLiteSessionTokenStore_GetByIDMissingReturnsNotFound verifies GetByID returns
// ErrSessionNotFound for an unknown session ID.
func TestSQLiteSessionTokenStore_GetByIDMissingReturnsNotFound(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	_, err := store.GetByID(ctx, "no-such-session-id")
	assert.True(t, errors.Is(err, session.ErrSessionNotFound))
}

// TestSQLiteSessionTokenStore_GetByIDAfterDeleteReturnsNotFound verifies GetByID
// returns ErrSessionNotFound after the session has been deleted.
func TestSQLiteSessionTokenStore_GetByIDAfterDeleteReturnsNotFound(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok, err := session.GenerateToken()
	require.NoError(t, err)
	sess := makeTokenSession("del-get-by-id", "web")
	require.NoError(t, store.Set(ctx, session.HashToken(tok), sess))
	require.NoError(t, store.Delete(ctx, sess.ID))

	_, err = store.GetByID(ctx, sess.ID)
	assert.True(t, errors.Is(err, session.ErrSessionNotFound))
}

// TestSQLiteSessionTokenStore_ChannelInListAll verifies that the channel field is
// returned correctly by ListAll, so manager.List can filter by channel after a restart.
func TestSQLiteSessionTokenStore_ChannelInListAll(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	// Insert one CLI and one web session.
	cliTok, err := session.GenerateToken()
	require.NoError(t, err)
	webTok, err := session.GenerateToken()
	require.NoError(t, err)
	cliSess := makeTokenSession("list-cli-id", "cli")
	webSess := makeTokenSession("list-web-id", "web")
	require.NoError(t, store.Set(ctx, session.HashToken(cliTok), cliSess))
	require.NoError(t, store.Set(ctx, session.HashToken(webTok), webSess))

	all, err := store.ListAll(ctx)
	require.NoError(t, err)

	channels := make(map[string]string) // session ID → channel
	for _, s := range all {
		channels[s.ID] = s.Channel
	}

	assert.Equal(t, "cli", channels["list-cli-id"], "CLI session must have channel=cli in ListAll")
	assert.Equal(t, "web", channels["list-web-id"], "Web session must have channel=web in ListAll")
}

// TestSQLiteSessionTokenStore_ManagerCrossChannelRejectAfterRestart verifies the full
// cross-channel rejection path using a real SQLite store — session issued with channel A,
// rehydrated from the durable store, and validated against a manager with channel B.
func TestSQLiteSessionTokenStore_ManagerCrossChannelRejectAfterRestart(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	cliCfg := session.Config{
		IdleTimeout:     5 * time.Minute,
		AbsoluteTimeout: 1 * time.Hour,
		GraceWindow:     30 * time.Second,
		Channel:         "cli",
	}
	webCfg := session.Config{
		IdleTimeout:     60 * time.Minute,
		AbsoluteTimeout: 12 * time.Hour,
		GraceWindow:     30 * time.Second,
		Channel:         "web",
	}

	// Issue a CLI session and persist it to the SQLite store.
	cliMgr := session.NewManager(cliCfg, store, time.Now)
	_, cliToken, err := cliMgr.Issue(ctx, "alice", "ctrl", "")
	require.NoError(t, err)

	// Simulate restart: fresh managers over the same store (empty in-memory maps).
	freshCliMgr := session.NewManager(cliCfg, store, time.Now)
	freshWebMgr := session.NewManager(webCfg, store, time.Now)

	// CLI manager must accept the CLI token (store-rehydration path).
	_, err = freshCliMgr.Validate(ctx, cliToken)
	assert.NoError(t, err, "CLI manager must accept CLI token after restart")

	// Web manager must reject the CLI token (store-rehydration path, channel mismatch).
	_, err = freshWebMgr.Validate(ctx, cliToken)
	assert.Error(t, err, "web manager must reject CLI token after restart")
}

// TestSQLiteSessionTokenStore_GetAndGetByIDAgree characterizes that Get (by token hash)
// and GetByID (by session ID) decode the same row identically, and apply the same
// found / expired / not-found outcomes (Issue #5795).
func TestSQLiteSessionTokenStore_GetAndGetByIDAgree(t *testing.T) {
	ctx := context.Background()

	t.Run("found decodes identically", func(t *testing.T) {
		store := newTestSessionTokenStore(t)
		tok, err := session.GenerateToken()
		require.NoError(t, err)
		hash := session.HashToken(tok)

		sess := makeTokenSession("agree-found", "web")
		sess.BoundIP = "10.0.0.7"
		sess.RootScoped = true
		sess.LastProvenAt = sess.IssuedAt.Add(time.Minute)
		sess.CredentialID = []byte{1, 2, 3}
		sess.LoginCredentialID = []byte{4, 5}
		require.NoError(t, store.Set(ctx, hash, sess))

		byHash, err := store.Get(ctx, hash)
		require.NoError(t, err)
		byID, err := store.GetByID(ctx, sess.ID)
		require.NoError(t, err)
		assert.Equal(t, byHash, byID)
		assert.Equal(t, sess.ID, byHash.ID)
		assert.Equal(t, "10.0.0.7", byHash.BoundIP)
		assert.True(t, byHash.RootScoped)
		assert.True(t, sess.LastProvenAt.Equal(byHash.LastProvenAt))
		assert.Equal(t, []byte{1, 2, 3}, byHash.CredentialID)
		assert.Equal(t, []byte{4, 5}, byHash.LoginCredentialID)
	})

	t.Run("expired hash is not found by either", func(t *testing.T) {
		store := newTestSessionTokenStore(t)
		tok, err := session.GenerateToken()
		require.NoError(t, err)
		hash := session.HashToken(tok)

		sess := makeTokenSession("agree-expired", "web")
		require.NoError(t, store.Set(ctx, hash, sess))
		require.NoError(t, store.StampGraceExpiry(ctx, hash, time.Now().Add(-time.Minute)))

		_, err = store.Get(ctx, hash)
		assert.True(t, errors.Is(err, session.ErrSessionNotFound))
		_, err = store.GetByID(ctx, sess.ID)
		assert.True(t, errors.Is(err, session.ErrSessionNotFound))
	})

	t.Run("missing is not found by either", func(t *testing.T) {
		store := newTestSessionTokenStore(t)
		_, err := store.Get(ctx, "no-such-hash")
		assert.True(t, errors.Is(err, session.ErrSessionNotFound))
		_, err = store.GetByID(ctx, "no-such-id")
		assert.True(t, errors.Is(err, session.ErrSessionNotFound))
	})
}

// TestSQLiteSessionTokenStore_CSRFTokenHashRoundTrip verifies the CSRF token hash
// (Issue #6321) round-trips through Set, Get, GetByID, ListAll and Update, is carried
// to the new row by Rotate so GetByID, Get(previousHash) and Get(newHash) all agree, and
// disappears with Delete.
func TestSQLiteSessionTokenStore_CSRFTokenHashRoundTrip(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	hashA := session.HashToken(mustToken(t))
	hashB := session.HashToken(mustToken(t))
	sess := makeTokenSession("csrf-roundtrip-id", "web")
	sess.CSRFTokenHash = "aa11"
	require.NoError(t, store.Set(ctx, hashA, sess))

	got, err := store.Get(ctx, hashA)
	require.NoError(t, err)
	assert.Equal(t, "aa11", got.CSRFTokenHash, "Get")
	got, err = store.GetByID(ctx, sess.ID)
	require.NoError(t, err)
	assert.Equal(t, "aa11", got.CSRFTokenHash, "GetByID")
	all, err := store.ListAll(ctx)
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, "aa11", all[0].CSRFTokenHash, "ListAll")

	// A later Update keeps the column: the upsert's DO UPDATE list names it.
	sess.CSRFTokenHash = "bb22"
	require.NoError(t, store.Update(ctx, hashA, sess))
	got, err = store.Get(ctx, hashA)
	require.NoError(t, err)
	assert.Equal(t, "bb22", got.CSRFTokenHash, "Update")

	// Rotate (Renew/Elevate): every live row carries the hash.
	require.NoError(t, store.Rotate(ctx, hashA, hashB, sess, time.Now().Add(30*time.Second)))
	for name, lookup := range map[string]func() (*session.Session, error){
		"GetByID":       func() (*session.Session, error) { return store.GetByID(ctx, sess.ID) },
		"Get(previous)": func() (*session.Session, error) { return store.Get(ctx, hashA) },
		"Get(new)":      func() (*session.Session, error) { return store.Get(ctx, hashB) },
	} {
		got, err := lookup()
		require.NoError(t, err, name)
		assert.Equal(t, "bb22", got.CSRFTokenHash, name)
	}

	require.NoError(t, store.Delete(ctx, sess.ID))
	_, err = store.GetByID(ctx, sess.ID)
	assert.ErrorIs(t, err, session.ErrSessionNotFound)
	_, err = store.Get(ctx, hashB)
	assert.ErrorIs(t, err, session.ErrSessionNotFound)
}

// TestSQLiteSessionTokenStore_NoCSRFTokenHashByDefault verifies a session stored without
// a hash reads back with none (the column default is the empty string).
func TestSQLiteSessionTokenStore_NoCSRFTokenHashByDefault(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	hash := session.HashToken(mustToken(t))
	require.NoError(t, store.Set(ctx, hash, makeTokenSession("no-csrf-id", "web")))
	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.Empty(t, got.CSRFTokenHash)
}

func mustToken(t *testing.T) string {
	t.Helper()
	tok, err := session.GenerateToken()
	require.NoError(t, err)
	return tok
}

// TestSQLiteSessionTokenStore_BackfillAddsCSRFTokenHash opens a database whose
// session_token_records table predates the csrf_token_hash column and verifies the
// provider adds it on open, existing rows read back with no hash, and a new hash can be
// stored (Issue #6321).
func TestSQLiteSessionTokenStore_BackfillAddsCSRFTokenHash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy_session_tokens.db")
	ctx := context.Background()

	legacy, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = legacy.ExecContext(ctx, `CREATE TABLE session_token_records (
		token_hash TEXT PRIMARY KEY, session_id TEXT NOT NULL, principal_id TEXT NOT NULL,
		connection_name TEXT NOT NULL, tenant_id TEXT NOT NULL, issued_at TEXT NOT NULL,
		last_activity TEXT NOT NULL, absolute_expires_at TEXT NOT NULL, hash_expires_at TEXT,
		assurance INTEGER NOT NULL DEFAULT 1, bound_ip TEXT NOT NULL DEFAULT '',
		last_proven_at TEXT, credential_id BLOB, login_credential_id BLOB,
		root_scoped INTEGER NOT NULL DEFAULT 0, channel TEXT NOT NULL DEFAULT '')`)
	require.NoError(t, err)
	_, err = legacy.ExecContext(ctx, `INSERT INTO session_token_records
		(token_hash, session_id, principal_id, connection_name, tenant_id, issued_at, last_activity, absolute_expires_at, channel)
		VALUES ('legacy-hash', 'legacy-sess', 'admin', 'ctrl', 'tenant-1',
		        '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z', 'web')`)
	require.NoError(t, err)
	require.NoError(t, legacy.Close())

	store, err := sqlite.NewSQLiteProvider(dir).CreateSessionTokenStore(map[string]interface{}{"path": path})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	got, err := store.Get(ctx, "legacy-hash")
	require.NoError(t, err)
	assert.Empty(t, got.CSRFTokenHash, "a legacy row carries no CSRF hash")

	got.CSRFTokenHash = "cc33"
	require.NoError(t, store.Update(ctx, "legacy-hash", got))
	got, err = store.GetByID(ctx, "legacy-sess")
	require.NoError(t, err)
	assert.Equal(t, "cc33", got.CSRFTokenHash)
}

// TestSQLiteSessionTokenStore_KeyBindingRoundTrip verifies the device key fields
// (Issue #6648) round-trip through Set, Get, GetByID, ListAll and Update, and that
// Rotate gives both the new current row and the grace row the same values.
func TestSQLiteSessionTokenStore_KeyBindingRoundTrip(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	hashA := session.HashToken(mustToken(t))
	hashB := session.HashToken(mustToken(t))
	sess := makeTokenSession("key-roundtrip-id", "web")
	sess.KeyThumbprint = "thumb-aa"
	sess.KeyAlgorithm = "ES256"
	require.NoError(t, store.Set(ctx, hashA, sess))

	check := func(name string, got *session.Session, err error) {
		t.Helper()
		require.NoError(t, err, name)
		assert.Equal(t, "thumb-aa", got.KeyThumbprint, name)
		assert.Equal(t, "ES256", got.KeyAlgorithm, name)
	}
	got, err := store.Get(ctx, hashA)
	check("Get", got, err)
	got, err = store.GetByID(ctx, sess.ID)
	check("GetByID", got, err)
	all, err := store.ListAll(ctx)
	require.NoError(t, err)
	require.Len(t, all, 1)
	check("ListAll", all[0], nil)

	sess.LastActivity = sess.LastActivity.Add(time.Minute)
	require.NoError(t, store.Update(ctx, hashA, sess))
	got, err = store.Get(ctx, hashA)
	check("Update", got, err)

	require.NoError(t, store.Rotate(ctx, hashA, hashB, sess, time.Now().Add(30*time.Second)))
	got, err = store.Get(ctx, hashB)
	check("Rotate new row", got, err)
	got, err = store.Get(ctx, hashA)
	check("Rotate grace row", got, err)
	all, err = store.ListAll(ctx)
	require.NoError(t, err)
	require.Len(t, all, 1)
	check("ListAll after Rotate", all[0], nil)
}

// TestSQLiteSessionTokenStore_NoKeyBindingByDefault verifies a session stored without a
// key reads back with empty key fields.
func TestSQLiteSessionTokenStore_NoKeyBindingByDefault(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()
	hash := session.HashToken(mustToken(t))
	require.NoError(t, store.Set(ctx, hash, makeTokenSession("no-key-id", "web")))
	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.Empty(t, got.KeyThumbprint)
	assert.Empty(t, got.KeyAlgorithm)
}

// TestSQLiteSessionTokenStore_BackfillAddsKeyBindingColumns opens a database whose
// session table predates the key columns (the layout before Issue #6648): rows written
// by the previous version read back with empty key fields.
func TestSQLiteSessionTokenStore_BackfillAddsKeyBindingColumns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pre_key_binding.db")
	ctx := context.Background()

	legacy, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = legacy.ExecContext(ctx, `CREATE TABLE session_token_records (
		token_hash TEXT PRIMARY KEY, session_id TEXT NOT NULL, principal_id TEXT NOT NULL,
		connection_name TEXT NOT NULL, tenant_id TEXT NOT NULL, issued_at TEXT NOT NULL,
		last_activity TEXT NOT NULL, absolute_expires_at TEXT NOT NULL, hash_expires_at TEXT,
		assurance INTEGER NOT NULL DEFAULT 1, bound_ip TEXT NOT NULL DEFAULT '',
		last_proven_at TEXT, credential_id BLOB, login_credential_id BLOB,
		root_scoped INTEGER NOT NULL DEFAULT 0, channel TEXT NOT NULL DEFAULT '',
		csrf_token_hash TEXT NOT NULL DEFAULT '')`)
	require.NoError(t, err)
	_, err = legacy.ExecContext(ctx, `INSERT INTO session_token_records
		(token_hash, session_id, principal_id, connection_name, tenant_id, issued_at, last_activity, absolute_expires_at, channel)
		VALUES ('old-hash', 'old-sess', 'admin', 'ctrl', 'tenant-1',
		        '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z', 'web')`)
	require.NoError(t, err)
	require.NoError(t, legacy.Close())

	store, err := sqlite.NewSQLiteProvider(dir).CreateSessionTokenStore(map[string]interface{}{"path": path})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	got, err := store.Get(ctx, "old-hash")
	require.NoError(t, err)
	assert.Equal(t, "", got.KeyThumbprint)
	assert.Equal(t, "", got.KeyAlgorithm)

	got.KeyThumbprint = "thumb-new"
	got.KeyAlgorithm = "ES256"
	require.NoError(t, store.Update(ctx, "old-hash", got))
	got, err = store.GetByID(ctx, "old-sess")
	require.NoError(t, err)
	assert.Equal(t, "", got.KeyThumbprint, "an Update never gives an existing row a key")
	assert.Equal(t, "", got.KeyAlgorithm)

	// The proof-ID table is created on open too.
	ok, err := store.ReserveProofID(ctx, "proof-after-upgrade", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestSQLiteSessionTokenStore_ReserveProofID(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()
	future := time.Now().Add(time.Minute)

	ok, err := store.ReserveProofID(ctx, "proof-1", future)
	require.NoError(t, err)
	assert.True(t, ok, "first reservation")
	ok, err = store.ReserveProofID(ctx, "proof-1", future)
	require.NoError(t, err)
	assert.False(t, ok, "second reservation of the same id")
	ok, err = store.ReserveProofID(ctx, "proof-2", future)
	require.NoError(t, err)
	assert.True(t, ok, "a different id")

	_, err = store.ReserveProofID(ctx, "", future)
	assert.Error(t, err, "empty id")
}

func TestSQLiteSessionTokenStore_ReserveProofIDConcurrent(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()
	future := time.Now().Add(time.Minute)

	var wins atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := store.ReserveProofID(ctx, "proof-race", future)
			if err != nil {
				errs <- err
				return
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, int32(1), wins.Load(), "exactly one of 16 callers wins")
}

// newProofTestStore opens a store on a temp database and a second raw handle on the
// same file for inspecting and seeding rows.
func newProofTestStore(t *testing.T) (*sqlite.SQLiteSessionTokenStore, *sql.DB) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "proofs.db")
	store, err := sqlite.NewSQLiteProvider(dir).CreateSessionTokenStore(map[string]interface{}{"path": path})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	return store, raw
}

func proofRows(t *testing.T, raw *sql.DB, id string) int {
	t.Helper()
	var n int
	require.NoError(t, raw.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM session_proof_ids WHERE proof_id = ?`, id).Scan(&n))
	return n
}

func TestSQLiteSessionTokenStore_ReserveProofIDExpiredCanBeReserved(t *testing.T) {
	store, raw := newProofTestStore(t)
	ctx := context.Background()

	// An expiry that is not ahead of the store's clock is refused and not recorded.
	ok, err := store.ReserveProofID(ctx, "proof-past", time.Now().Add(-time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "expired proof is refused")
	assert.Equal(t, 0, proofRows(t, raw, "proof-past"), "nothing recorded for an expired proof")
	ok, err = store.ReserveProofID(ctx, "proof-past", time.Now().Add(-time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "still refused, so it can never be replayed")

	// A live id is refused a second time.
	ok, err = store.ReserveProofID(ctx, "proof-live", time.Now().Add(10*time.Second))
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = store.ReserveProofID(ctx, "proof-live", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "recorded and not yet expired")

	// Once the recorded expiry has passed, an offer in the past does not take the row
	// over, and a new future expiry reserves the id again.
	exp := time.Now().Add(time.Second)
	ok, err = store.ReserveProofID(ctx, "proof-short", exp)
	require.NoError(t, err)
	require.True(t, ok)
	require.Eventually(t, func() bool { return time.Now().After(exp.Add(50 * time.Millisecond)) },
		10*time.Second, 50*time.Millisecond)
	ok, err = store.ReserveProofID(ctx, "proof-short", time.Now().Add(-time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "expired row, expired offer")
	ok, err = store.ReserveProofID(ctx, "proof-short", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.True(t, ok, "an id whose recorded expiry has passed counts as never recorded")
	assert.Equal(t, 1, proofRows(t, raw, "proof-short"))
}

// TestSQLiteSessionTokenStore_ReserveProofIDWholeSecondExpiry covers the production
// shape of an expiry (whole seconds): it stops counting as used as soon as it passes.
func TestSQLiteSessionTokenStore_ReserveProofIDWholeSecondExpiry(t *testing.T) {
	store, _ := newProofTestStore(t)
	ctx := context.Background()

	exp := time.Now().Add(4 * time.Second).Truncate(time.Second)
	ok, err := store.ReserveProofID(ctx, "proof-whole", exp)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = store.ReserveProofID(ctx, "proof-whole", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "still live")

	// Wait for the local clock to pass exp without asking the store, then make one
	// call. The store reads its own clock after start, so a correct store sees the
	// expiry as passed however late the call runs; a store that keeps the id until a
	// later whole second refuses it, because the call starts within moments of exp.
	for !time.Now().After(exp) {
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	ok, err = store.ReserveProofID(ctx, "proof-whole", time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.True(t, start.After(exp), "the call must start after the expiry")
	assert.True(t, ok, "a call that started after the expiry must reserve the id")
}

// TestSQLiteSessionTokenStore_ReserveProofIDPurge verifies expired ids are removed and
// live ones kept, that the purge runs at most once per interval, and that a zero
// interval means the default rather than "every call".
func TestSQLiteSessionTokenStore_ReserveProofIDPurge(t *testing.T) {
	store, raw := newProofTestStore(t)
	ctx := context.Background()
	reserve := func(id string, d time.Duration) {
		t.Helper()
		_, err := store.ReserveProofID(ctx, id, time.Now().Add(d))
		require.NoError(t, err)
	}

	// The first call purges (nothing yet); later calls within the interval do not.
	reserve("first", time.Minute)
	expiry := time.Now().Add(time.Second)
	_, err := store.ReserveProofID(ctx, "expired", expiry)
	require.NoError(t, err)
	reserve("live", time.Minute)
	require.Eventually(t, func() bool { return time.Now().After(expiry.Add(50 * time.Millisecond)) },
		10*time.Second, 50*time.Millisecond)

	store.SetProofPurgeInterval(0) // zero means the default, not "purge every call"
	reserve("probe-zero", time.Minute)
	assert.Equal(t, 1, proofRows(t, raw, "expired"), "within the interval the expired row is not purged")

	store.SetProofPurgeInterval(time.Nanosecond)
	require.Eventually(t, func() bool {
		reserve("probe-"+time.Now().Format("150405.000000000"), time.Minute)
		return proofRows(t, raw, "expired") == 0
	}, 10*time.Second, 50*time.Millisecond, "the expired row is purged")
	assert.Equal(t, 1, proofRows(t, raw, "live"))
	assert.Equal(t, 1, proofRows(t, raw, "first"))
	ok, err := store.ReserveProofID(ctx, "live", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "a live id survives the purge")
}

// TestSQLiteSessionTokenStore_KeyImmutableOnUpdate verifies the device key is written
// when a row is inserted and an Update of that row never changes it.
func TestSQLiteSessionTokenStore_KeyImmutableOnUpdate(t *testing.T) {
	store, _ := newProofTestStore(t)
	ctx := context.Background()
	hashA := session.HashToken(mustToken(t))
	hashB := session.HashToken(mustToken(t))

	sess := makeTokenSession("key-immutable", "web")
	sess.KeyThumbprint, sess.KeyAlgorithm = "K1", "ES256"
	require.NoError(t, store.Set(ctx, hashA, sess))

	other := *sess
	other.KeyThumbprint, other.KeyAlgorithm = "K2", "ES384"
	other.BoundIP = "203.0.113.7"
	require.NoError(t, store.Update(ctx, hashA, &other))
	got, err := store.Get(ctx, hashA)
	require.NoError(t, err)
	assert.Equal(t, "K1", got.KeyThumbprint, "update with another key")
	assert.Equal(t, "ES256", got.KeyAlgorithm)
	assert.Equal(t, "203.0.113.7", got.BoundIP, "the other mutable fields changed")

	empty := *sess
	empty.KeyThumbprint, empty.KeyAlgorithm = "", ""
	require.NoError(t, store.Update(ctx, hashA, &empty))
	got, err = store.Get(ctx, hashA)
	require.NoError(t, err)
	assert.Equal(t, "K1", got.KeyThumbprint, "update with empty key fields")
	assert.Equal(t, "ES256", got.KeyAlgorithm)

	// Rotate writes the new row with the key of the session it is given; the grace row
	// keeps its own.
	rot := *sess
	rot.KeyThumbprint, rot.KeyAlgorithm = "K2", "ES384"
	require.NoError(t, store.Rotate(ctx, hashA, hashB, &rot, time.Now().Add(time.Minute)))
	got, err = store.Get(ctx, hashB)
	require.NoError(t, err)
	assert.Equal(t, "K2", got.KeyThumbprint, "new row")
	assert.Equal(t, "ES384", got.KeyAlgorithm)
	got, err = store.Get(ctx, hashA)
	require.NoError(t, err)
	assert.Equal(t, "K1", got.KeyThumbprint, "grace row")
	assert.Equal(t, "ES256", got.KeyAlgorithm)
}

// TestSQLiteSessionTokenStore_RowWithoutKeyColumnsStaysUnkeyed seeds a row with the
// statement the previous version used (it names no key column).
func TestSQLiteSessionTokenStore_RowWithoutKeyColumnsStaysUnkeyed(t *testing.T) {
	store, raw := newProofTestStore(t)
	ctx := context.Background()
	_, err := raw.ExecContext(ctx, `INSERT INTO session_token_records
		(token_hash, session_id, principal_id, connection_name, tenant_id, issued_at, last_activity,
		 absolute_expires_at, hash_expires_at, assurance, bound_ip, last_proven_at, credential_id,
		 login_credential_id, root_scoped, channel, csrf_token_hash)
		VALUES ('prev-hash', 'prev-sess', 'admin', 'ctrl', 'tenant-1', '2026-01-01T00:00:00Z',
		        '2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z', NULL, 1, '', NULL, NULL, NULL, 0, 'web', '')`)
	require.NoError(t, err)

	got, err := store.Get(ctx, "prev-hash")
	require.NoError(t, err)
	assert.Equal(t, "", got.KeyThumbprint)
	assert.Equal(t, "", got.KeyAlgorithm)

	got.KeyThumbprint, got.KeyAlgorithm = "K9", "ES256"
	require.NoError(t, store.Update(ctx, "prev-hash", got))
	got, err = store.Get(ctx, "prev-hash")
	require.NoError(t, err)
	assert.Equal(t, "", got.KeyThumbprint, "stays empty after an Update")
	assert.Equal(t, "", got.KeyAlgorithm)
}

// seedRotatedSession stores sess and rotates it once per entry of graceExpiries, so it
// holds len(graceExpiries)+1 rows. It returns the token hashes, oldest first.
func seedRotatedSession(t *testing.T, store *sqlite.SQLiteSessionTokenStore, sess *session.Session, graceExpiries ...time.Time) []string {
	t.Helper()
	ctx := context.Background()
	hashes := []string{session.HashToken(mustToken(t))}
	require.NoError(t, store.Set(ctx, hashes[0], sess))
	for _, expiry := range graceExpiries {
		next := session.HashToken(mustToken(t))
		require.NoError(t, store.Rotate(ctx, hashes[len(hashes)-1], next, sess, expiry))
		hashes = append(hashes, next)
	}
	return hashes
}

// makeExpiredSession returns a session whose absolute expiry passed an hour ago.
func makeExpiredSession(id, tenantID string) *session.Session {
	sess := makeTokenSession(id, "web")
	sess.TenantID = tenantID
	sess.AbsoluteExpiresAt = time.Now().UTC().Add(-time.Hour)
	return sess
}

// countExpiredRows counts the rows whose absolute expiry has passed, comparing times
// rather than the stored text.
func countExpiredRows(t *testing.T, raw *sql.DB) int {
	t.Helper()
	rows, err := raw.QueryContext(context.Background(), `SELECT absolute_expires_at FROM session_token_records`)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	now := time.Now()
	n := 0
	for rows.Next() {
		var text string
		require.NoError(t, rows.Scan(&text))
		expiresAt, err := time.Parse(time.RFC3339Nano, text)
		require.NoError(t, err)
		if expiresAt.Before(now) {
			n++
		}
	}
	require.NoError(t, rows.Err())
	return n
}

func sessionRows(t *testing.T, raw *sql.DB, sessionID string) int {
	t.Helper()
	var n int
	require.NoError(t, raw.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM session_token_records WHERE session_id = ?`, sessionID).Scan(&n))
	return n
}

func listedExpiredIDs(t *testing.T, store *sqlite.SQLiteSessionTokenStore) []string {
	t.Helper()
	all, err := store.ListAll(context.Background())
	require.NoError(t, err)
	var ids []string
	for _, s := range all {
		if s.AbsoluteExpiresAt.Before(time.Now()) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// purgeFixture is a store holding two expired sessions and one live session, each with
// three rows.
type purgeFixture struct {
	store      *sqlite.SQLiteSessionTokenStore
	raw        *sql.DB
	live       *session.Session
	liveHashes []string
}

func newPurgeFixture(t *testing.T) purgeFixture {
	t.Helper()
	store, raw := newProofTestStore(t)
	past := time.Now().Add(-time.Minute)
	future := time.Now().Add(time.Hour)
	// The live session is written first: the first write of a new store purges, and the
	// default interval then holds the purge off while the expired rows are seeded.
	live := makeTokenSession("purge-live", "web")
	// Close to its expiry, so that a purge cutoff ahead of the clock would remove it.
	live.AbsoluteExpiresAt = time.Now().UTC().Add(10 * time.Minute)
	liveHashes := seedRotatedSession(t, store, live, past, future)
	seedRotatedSession(t, store, makeExpiredSession("purge-expired-a", "tenant-1"), past, past)
	seedRotatedSession(t, store, makeExpiredSession("purge-expired-b", ""), past, past)

	require.Equal(t, 6, countExpiredRows(t, raw), "expired rows are present before the trigger")
	require.ElementsMatch(t, []string{"purge-expired-a", "purge-expired-b"}, listedExpiredIDs(t, store),
		"without a purge ListAll returns the expired sessions")
	return purgeFixture{store: store, raw: raw, live: live, liveHashes: liveHashes}
}

func TestSQLiteSessionTokenStore_PurgesExpiredRows(t *testing.T) {
	ctx := context.Background()
	triggers := map[string]func(t *testing.T, f purgeFixture){
		"set": func(t *testing.T, f purgeFixture) {
			require.NoError(t, f.store.Set(ctx, session.HashToken(mustToken(t)), makeTokenSession("purge-trigger", "web")))
		},
		"rotate": func(t *testing.T, f purgeFixture) {
			require.NoError(t, f.store.Rotate(ctx, f.liveHashes[2], session.HashToken(mustToken(t)), f.live,
				time.Now().Add(time.Hour)))
		},
	}
	// Rows of the live session after the trigger: a Rotate adds one.
	wantLiveRows := map[string]int{"set": 3, "rotate": 4}
	for name, trigger := range triggers {
		t.Run(name, func(t *testing.T) {
			f := newPurgeFixture(t)
			f.store.SetSessionPurge(time.Nanosecond, 0)
			trigger(t, f)

			assert.Equal(t, 0, countExpiredRows(t, f.raw), "no expired row remains")
			assert.Equal(t, wantLiveRows[name], sessionRows(t, f.raw, f.live.ID), "every live row remains")
			assert.Empty(t, listedExpiredIDs(t, f.store))
			_, err := f.store.Get(ctx, f.liveHashes[1])
			assert.NoError(t, err, "the in-grace hash still works")
		})
	}
}

// seedExpiredRows writes one live session and then count expired single-row sessions,
// with the default interval holding the purge off after the first write.
func seedExpiredRows(t *testing.T, store *sqlite.SQLiteSessionTokenStore, raw *sql.DB, count int) {
	t.Helper()
	seedRotatedSession(t, store, makeTokenSession("seed-live", "web"))
	for i := 0; i < count; i++ {
		seedRotatedSession(t, store, makeExpiredSession("seed-expired-"+strconv.Itoa(i), "tenant-1"))
	}
	require.Equal(t, count, countExpiredRows(t, raw))
}

func TestSQLiteSessionTokenStore_PurgeRemovesAtMostOneBatch(t *testing.T) {
	store, raw := newProofTestStore(t)
	seedExpiredRows(t, store, raw, 7)
	store.SetSessionPurge(time.Nanosecond, 3)

	for i, want := range []int{4, 1, 0} {
		seedRotatedSession(t, store, makeTokenSession("batch-trigger-"+strconv.Itoa(i), "web"))
		assert.Equal(t, want, countExpiredRows(t, raw), "expired rows after trigger %d", i+1)
	}
	assert.Equal(t, 1, sessionRows(t, raw, "seed-live"), "the live row is untouched")
	assert.Equal(t, 1, sessionRows(t, raw, "batch-trigger-0"))
}

func TestSQLiteSessionTokenStore_PurgeFailureDoesNotFailWrites(t *testing.T) {
	store, raw := newProofTestStore(t)
	ctx := context.Background()
	seedExpiredRows(t, store, raw, 2)
	_, err := raw.ExecContext(ctx, `CREATE TRIGGER refuse_purge BEFORE DELETE ON session_token_records
		BEGIN SELECT RAISE(ABORT, 'purge refused'); END`)
	require.NoError(t, err)
	store.SetSessionPurge(time.Nanosecond, 0)

	_, err = store.PurgeExpiredSessions(ctx, time.Now(), 1000)
	require.Error(t, err, "the trigger refuses the purge's delete")

	live := makeTokenSession("fail-live", "web")
	hashes := seedRotatedSession(t, store, live, time.Now().Add(time.Hour))
	assert.NotZero(t, store.LastSessionPurge(), "the writes attempted a purge")
	for _, hash := range hashes {
		got, err := store.Get(ctx, hash)
		require.NoError(t, err)
		assert.Equal(t, live.ID, got.ID)
	}
	assert.Equal(t, 2, countExpiredRows(t, raw), "the delete was refused")
}

func TestSQLiteSessionTokenStore_RevokedAndPurgedTokensRefused(t *testing.T) {
	store, raw := newProofTestStore(t)
	ctx := context.Background()
	cfg := session.DefaultConfig()
	current := session.NewManager(cfg, store, time.Now)
	behind := session.NewManager(cfg, store, func() time.Time { return time.Now().Add(-9 * time.Hour) })

	// Issued first, so that it takes the new store's initial purge.
	revoked, revokedToken, err := current.Issue(ctx, "alice", "ctrl", "tenant-1")
	require.NoError(t, err)
	expired, expiredToken, err := behind.Issue(ctx, "bob", "ctrl", "tenant-1")
	require.NoError(t, err)
	require.Equal(t, 1, sessionRows(t, raw, expired.ID), "the expired row is stored before the purge")
	require.NoError(t, current.Revoke(ctx, revoked.ID))

	store.SetSessionPurge(time.Nanosecond, 0)
	_, _, err = current.Issue(ctx, "carol", "ctrl", "tenant-1")
	require.NoError(t, err)

	assert.Equal(t, 0, sessionRows(t, raw, expired.ID), "no row of the purged session remains")
	_, err = store.Get(ctx, session.HashToken(expiredToken))
	assert.ErrorIs(t, err, session.ErrSessionNotFound)

	other := session.NewManager(cfg, store, time.Now)
	_, err = other.Validate(ctx, expiredToken)
	assert.Error(t, err, "another node refuses the purged token")
	_, err = other.Validate(ctx, revokedToken)
	assert.Error(t, err, "another node refuses the revoked token")
	_, err = behind.Validate(ctx, expiredToken)
	assert.Error(t, err, "the issuing manager refuses its own purged token")
}

// TestSQLiteSessionTokenStore_PurgeCutoffWithinOneSecond pins the purge cutoff against
// the stored text, which is not ordered inside one second ("...:05Z" sorts after
// "...:05.5Z"): a row whose expiry is ahead of now is never removed, a row of an earlier
// second is, and a row that expired earlier in now's own second waits for a later purge.
func TestSQLiteSessionTokenStore_PurgeCutoffWithinOneSecond(t *testing.T) {
	// Far ahead of the wall clock, so the purges the writes run themselves remove nothing.
	second := time.Date(2099, 3, 4, 12, 0, 5, 0, time.UTC)
	expiries := map[string]time.Duration{
		"earlier-second":         -100 * time.Millisecond,
		"earlier-second-whole":   -time.Second,
		"same-second-whole":      0,
		"same-second-before-now": 200 * time.Millisecond,
		"same-second-after-now":  350 * time.Millisecond,
		"same-second-later":      500 * time.Millisecond,
		"next-second-whole":      time.Second,
		"next-second-fraction":   time.Second + 5*time.Millisecond,
	}
	cases := map[string]struct {
		now  time.Time
		kept []string
	}{
		"now with a fraction": {now: second.Add(300 * time.Millisecond), kept: []string{"same-second-whole",
			"same-second-before-now", "same-second-after-now", "same-second-later", "next-second-whole", "next-second-fraction"}},
		"now on a whole second": {now: second, kept: []string{"same-second-whole", "same-second-before-now",
			"same-second-after-now", "same-second-later", "next-second-whole", "next-second-fraction"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store, raw := newProofTestStore(t)
			ctx := context.Background()
			for id, offset := range expiries {
				sess := makeTokenSession(id, "web")
				sess.AbsoluteExpiresAt = second.Add(offset)
				require.NoError(t, store.Set(ctx, session.HashToken(mustToken(t)), sess))
			}
			removed, err := store.PurgeExpiredSessions(ctx, tc.now, 1000)
			require.NoError(t, err)
			assert.EqualValues(t, len(expiries)-len(tc.kept), removed)
			for id := range expiries {
				want := 0
				if slices.Contains(tc.kept, id) {
					want = 1
				}
				assert.Equal(t, want, sessionRows(t, raw, id), "session %s", id)
			}
		})
	}
}
