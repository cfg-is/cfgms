// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
)

// mustGenerateToken generates a session token, failing the test if crypto/rand is unavailable.
func mustGenerateToken(t *testing.T) string {
	t.Helper()
	tok, err := session.GenerateToken()
	require.NoError(t, err)
	return tok
}

// newTestSessionTokenStore creates a DatabaseSessionTokenStore against the test Postgres
// instance, skipping if it is not available.
func newTestSessionTokenStore(t *testing.T) *DatabaseSessionTokenStore {
	t.Helper()
	if testing.Short() {
		t.Skip("Skipping database tests in short mode")
	}
	db := getTestDB(t) // skips if postgres not reachable
	t.Cleanup(func() { _ = db.Close() })
	// Start clean: outside keep-schema mode this drops every provider table so the
	// store recreates it; in keep-schema mode it only truncates, leaving the schema
	// created by the other revision intact.
	ctx := context.Background()
	require.NoError(t, resetSchemaForTest(ctx, db))

	store, err := NewDatabaseSessionTokenStore(db, getTestConfig())
	require.NoError(t, err)
	return store
}

// TestDatabaseSessionTokenStore_Set verifies basic Set/Get round-trip.
func TestDatabaseSessionTokenStore_Set(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok, err := session.GenerateToken()
	require.NoError(t, err)
	hash := session.HashToken(tok)
	now := time.Now().UTC().Truncate(time.Millisecond)
	sess := &session.Session{
		ID:                "set-test-id",
		PrincipalID:       "alice",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(8 * time.Hour),
	}

	require.NoError(t, store.Set(ctx, hash, sess))
	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.Equal(t, sess.ID, got.ID)
	assert.Equal(t, sess.PrincipalID, got.PrincipalID)
	assert.Equal(t, sess.TenantID, got.TenantID)
}

// TestDatabaseSessionTokenStore_GetMissReturnsNotFound confirms ErrSessionNotFound.
func TestDatabaseSessionTokenStore_GetMissReturnsNotFound(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	_, err := store.Get(ctx, "0000000000000000000000000000000000000000000000000000000000000000")
	assert.True(t, errors.Is(err, session.ErrSessionNotFound))
}

// TestDatabaseSessionTokenStore_DeleteRemovesAllHashes verifies all hashes for a
// session_id are deleted and ErrSessionNotFound is returned afterwards.
func TestDatabaseSessionTokenStore_DeleteRemovesAllHashes(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	t1 := mustGenerateToken(t)
	t2 := mustGenerateToken(t)
	h1, h2 := session.HashToken(t1), session.HashToken(t2)
	now := time.Now().UTC()
	sess := &session.Session{
		ID:                "del-test-id",
		PrincipalID:       "bob",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}

	require.NoError(t, store.Set(ctx, h1, sess))
	require.NoError(t, store.Set(ctx, h2, sess))
	require.NoError(t, store.Delete(ctx, sess.ID))

	_, err := store.Get(ctx, h1)
	assert.True(t, errors.Is(err, session.ErrSessionNotFound), "h1 should be gone after Delete")
	_, err = store.Get(ctx, h2)
	assert.True(t, errors.Is(err, session.ErrSessionNotFound), "h2 should be gone after Delete")
}

// TestDatabaseSessionTokenStore_DeleteIdempotent verifies double-Delete returns ErrSessionNotFound.
func TestDatabaseSessionTokenStore_DeleteIdempotent(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	now := time.Now().UTC()
	sess := &session.Session{
		ID:                "del-idem-id",
		PrincipalID:       "carol",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}
	require.NoError(t, store.Set(ctx, session.HashToken(tok), sess))
	require.NoError(t, store.Delete(ctx, sess.ID))

	err := store.Delete(ctx, sess.ID)
	assert.True(t, errors.Is(err, session.ErrSessionNotFound))
}

// TestDatabaseSessionTokenStore_StampGraceExpiry verifies that a grace-stamped hash
// is rejected after the expiry time passes.
func TestDatabaseSessionTokenStore_StampGraceExpiry(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	hash := session.HashToken(tok)
	now := time.Now().UTC()
	sess := &session.Session{
		ID:                "grace-test-id",
		PrincipalID:       "dave",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}
	require.NoError(t, store.Set(ctx, hash, sess))

	// Stamp with a past expiry — the hash should be immediately unreachable.
	pastExpiry := now.Add(-time.Second)
	require.NoError(t, store.StampGraceExpiry(ctx, hash, pastExpiry))

	_, err := store.Get(ctx, hash)
	assert.True(t, errors.Is(err, session.ErrSessionNotFound), "grace-expired hash must not be returned")
}

// TestDatabaseSessionTokenStore_ListAllDeduplicates verifies one result per session_id.
func TestDatabaseSessionTokenStore_ListAllDeduplicates(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	mkSess := func(id string) *session.Session {
		return &session.Session{
			ID:                id,
			PrincipalID:       "listuser",
			ConnectionName:    "ctrl",
			TenantID:          "tenant-1",
			IssuedAt:          now,
			LastActivity:      now,
			AbsoluteExpiresAt: now.Add(time.Hour),
		}
	}

	// s1: one hash.
	t1 := mustGenerateToken(t)
	s1 := mkSess("list-s1")
	require.NoError(t, store.Set(ctx, session.HashToken(t1), s1))

	// s2: two hashes (simulates current + grace slot from Renew).
	t2a := mustGenerateToken(t)
	t2b := mustGenerateToken(t)
	s2 := mkSess("list-s2")
	require.NoError(t, store.Set(ctx, session.HashToken(t2a), s2))
	require.NoError(t, store.Set(ctx, session.HashToken(t2b), s2))

	all, err := store.ListAll(ctx)
	require.NoError(t, err)
	counts := make(map[string]int)
	for _, s := range all {
		counts[s.ID]++
	}
	assert.Equal(t, 1, counts["list-s1"], "s1 should appear once")
	assert.Equal(t, 1, counts["list-s2"], "s2 should appear once (dedup)")
}

// TestDatabaseSessionTokenStore_NoRawToken verifies the raw token is never a valid key.
func TestDatabaseSessionTokenStore_NoRawToken(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	hash := session.HashToken(tok)
	now := time.Now().UTC()
	sess := &session.Session{
		ID:                "no-raw-id",
		PrincipalID:       "eve",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}
	require.NoError(t, store.Set(ctx, hash, sess))

	// Raw token lookup must miss.
	_, err := store.Get(ctx, tok)
	assert.True(t, errors.Is(err, session.ErrSessionNotFound), "raw token must not be a valid key")

	// Hash lookup must hit.
	_, err = store.Get(ctx, hash)
	assert.NoError(t, err)
}

// TestDatabaseSessionTokenStore_SetUpdatesExistingEntry verifies upsert semantics.
func TestDatabaseSessionTokenStore_SetUpdatesExistingEntry(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	hash := session.HashToken(tok)
	now := time.Now().UTC()
	sess := &session.Session{
		ID:                "update-test-id",
		PrincipalID:       "frank",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}
	require.NoError(t, store.Set(ctx, hash, sess))

	updated := *sess
	// Postgres TIMESTAMP WITH TIME ZONE columns store microsecond precision, so the
	// value Get() returns is rounded to microseconds; round the expectation the same
	// way rather than comparing against a nanosecond-precision time.Now() value that
	// the column can never represent exactly.
	updated.LastActivity = now.Add(5 * time.Minute).Round(time.Microsecond)
	require.NoError(t, store.Set(ctx, hash, &updated))

	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.True(t, got.LastActivity.Equal(updated.LastActivity),
		"LastActivity should be updated; got %v want %v", got.LastActivity, updated.LastActivity)
}

// TestRoundToStorablePrecision verifies the microsecond-quantization helper against the
// exact values from the Issue #3864 CI failure: Postgres returned 2026-09-03
// 01:42:51.117902 +0000 UTC for a value written as .117901613 (nanosecond precision) —
// i.e. Postgres rounds to the nearest microsecond rather than truncating.
func TestRoundToStorablePrecision(t *testing.T) {
	in := time.Date(2026, 9, 3, 1, 42, 51, 117901613, time.UTC)
	want := time.Date(2026, 9, 3, 1, 42, 51, 117902000, time.UTC)

	got := roundToStorablePrecision(in)
	assert.True(t, got.Equal(want), "got %v want %v", got, want)

	assert.True(t, roundToStorablePrecision(time.Time{}).IsZero(), "zero time must remain zero")

	// A value already at microsecond precision must round-trip unchanged.
	exact := time.Date(2026, 9, 3, 1, 42, 51, 117902000, time.UTC)
	assert.True(t, roundToStorablePrecision(exact).Equal(exact))
}

// TestComputeStorableSessionTimestamps verifies computeStorableSessionTimestamps
// rounds every write-path timestamp field to microsecond precision, purely in memory
// — no Postgres required. This is the revert-proof counterpart to the round-3
// acceptance-review finding on PR #3869: a round-trip through Postgres cannot
// distinguish "the write path rounds" from "it doesn't", because Postgres rounds
// TIMESTAMPTZ values to microsecond precision on write regardless of what the client
// sends (verified against a real Postgres instance: neutralizing
// roundToStorablePrecision to an identity function left every round-trip test still
// passing). Testing the pure computation directly, instead of through a round-trip,
// is the only way to detect a regression here.
func TestComputeStorableSessionTimestamps(t *testing.T) {
	issuedAt := time.Date(2026, 9, 3, 1, 42, 51, 117901613, time.UTC)
	lastActivity := time.Date(2026, 9, 3, 2, 0, 0, 500000500, time.UTC)
	absoluteExpiresAt := time.Date(2026, 9, 3, 9, 42, 51, 999999999, time.UTC)
	lastProvenAt := time.Date(2026, 9, 3, 1, 50, 0, 250000250, time.UTC)

	sess := &session.Session{
		IssuedAt:          issuedAt,
		LastActivity:      lastActivity,
		AbsoluteExpiresAt: absoluteExpiresAt,
		LastProvenAt:      lastProvenAt,
	}

	ts := computeStorableSessionTimestamps(sess)

	assert.True(t, ts.issuedAt.Equal(issuedAt.Round(time.Microsecond)),
		"issuedAt not rounded: got %v", ts.issuedAt)
	assert.True(t, ts.lastActivity.Equal(lastActivity.Round(time.Microsecond)),
		"lastActivity not rounded: got %v", ts.lastActivity)
	assert.True(t, ts.absoluteExpiresAt.Equal(absoluteExpiresAt.Round(time.Microsecond)),
		"absoluteExpiresAt not rounded: got %v", ts.absoluteExpiresAt)
	require.IsType(t, time.Time{}, ts.lastProvenAt)
	assert.True(t, ts.lastProvenAt.(time.Time).Equal(lastProvenAt.Round(time.Microsecond)),
		"lastProvenAt not rounded: got %v", ts.lastProvenAt)

	// None of the inputs happened to already sit on a microsecond boundary, so a
	// reverted (identity) implementation would leave these fields unequal to the
	// rounded expectation above — that is what makes this assertion revert-proof.
	assert.NotEqual(t, issuedAt, ts.issuedAt, "fixture must carry a sub-microsecond remainder")

	// sess itself must be untouched: computeStorableSessionTimestamps must not mutate
	// the caller's Session, since it may already be registered in session.Manager's
	// in-memory index — reachable by a concurrent reader/writer holding a different
	// lock — before Set's caller (manager.issue) gets a chance to guard it.
	assert.Equal(t, issuedAt, sess.IssuedAt, "sess.IssuedAt must not be mutated")
	assert.Equal(t, lastActivity, sess.LastActivity, "sess.LastActivity must not be mutated")
	assert.Equal(t, absoluteExpiresAt, sess.AbsoluteExpiresAt, "sess.AbsoluteExpiresAt must not be mutated")
	assert.Equal(t, lastProvenAt, sess.LastProvenAt, "sess.LastProvenAt must not be mutated")

	// A zero LastProvenAt (no strong-factor proof yet) must produce a nil param, not
	// the zero time rounded to some non-zero value.
	zeroSess := &session.Session{
		IssuedAt:          issuedAt,
		LastActivity:      lastActivity,
		AbsoluteExpiresAt: absoluteExpiresAt,
	}
	zeroTS := computeStorableSessionTimestamps(zeroSess)
	assert.Nil(t, zeroTS.lastProvenAt, "zero LastProvenAt must produce a nil SQL param")
}

// TestDatabaseSessionTokenStore_SetSurvivesNanosecondPrecisionInput exercises Set()
// with a raw, unrounded time.Now() (nanosecond precision) end to end against real
// Postgres, and confirms both that the write succeeds and that the caller's Session
// is left untouched by Set (see TestComputeStorableSessionTimestamps for the
// revert-proof assertion on the rounding logic itself, which a DB round-trip cannot
// provide since Postgres rounds on write regardless of client-side rounding).
func TestDatabaseSessionTokenStore_SetSurvivesNanosecondPrecisionInput(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	hash := session.HashToken(tok)
	// A raw time.Now() carries nanosecond precision that essentially never lands
	// exactly on a microsecond boundary — do not round it before calling Set.
	now := time.Now().UTC()
	issuedAt := now
	absoluteExpiresAt := now.Add(time.Hour)

	sess := &session.Session{
		ID:                "nanosecond-input-id",
		PrincipalID:       "grace",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          issuedAt,
		LastActivity:      issuedAt,
		AbsoluteExpiresAt: absoluteExpiresAt,
	}

	require.NoError(t, store.Set(ctx, hash, sess))

	// Set must not mutate the caller's Session.
	assert.Equal(t, issuedAt, sess.IssuedAt, "sess.IssuedAt must not be mutated by Set")
	assert.Equal(t, issuedAt, sess.LastActivity, "sess.LastActivity must not be mutated by Set")
	assert.Equal(t, absoluteExpiresAt, sess.AbsoluteExpiresAt, "sess.AbsoluteExpiresAt must not be mutated by Set")

	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.True(t, got.IssuedAt.Equal(issuedAt.Round(time.Microsecond)),
		"got.IssuedAt: got %v want %v", got.IssuedAt, issuedAt.Round(time.Microsecond))
}

// TestDatabaseSessionTokenStore_NoRawTokenInStoredRows performs a raw-SQL scan of
// every row to confirm neither the token value nor its base64 representation appears.
// This is the Postgres-backed analog of TestNoRawTokenInDurableStore from providers_test.go.
func TestDatabaseSessionTokenStore_NoRawTokenInStoredRows(t *testing.T) {
	store := newTestSessionTokenStore(t)
	cfg := session.DefaultConfig()
	ctx := context.Background()

	mgr := session.NewManager(cfg, store, time.Now)
	_, tok, err := mgr.Issue(ctx, "forensic-user", "ctrl", "tenant-1")
	require.NoError(t, err)

	// Query every column of every row for the raw token value.
	rows, err := store.db.QueryContext(ctx, `
		SELECT token_hash, session_id, principal_id, connection_name, tenant_id
		FROM session_token_store`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var tokenHash, sessionID, principalID, connectionName, tenantID string
		require.NoError(t, rows.Scan(&tokenHash, &sessionID, &principalID, &connectionName, &tenantID))

		assert.False(t, strings.Contains(tokenHash, tok), "raw token found in token_hash column")
		assert.False(t, strings.Contains(sessionID, tok), "raw token found in session_id column")
		assert.False(t, strings.Contains(principalID, tok), "raw token found in principal_id column")
		assert.False(t, strings.Contains(connectionName, tok), "raw token found in connection_name column")
		assert.False(t, strings.Contains(tenantID, tok), "raw token found in tenant_id column")

		// The stored token_hash must equal the expected SHA-256 hash.
		expected := session.HashToken(tok)
		assert.Equal(t, expected, tokenHash, "stored hash must be SHA-256(token)")
	}
	require.NoError(t, rows.Err())
}

// legacySessionTokenStoreSchema is the session_token_store DDL from Issue #2775, before the
// four device-continuity columns (Issue #2788) were added. Used to simulate a pre-#2788
// deployment whose live table must be upgraded in place by BackfillSessionTokenStoreContinuity.
const legacySessionTokenStoreSchema = `
	CREATE TABLE session_token_store (
		token_hash          TEXT NOT NULL PRIMARY KEY,
		session_id          TEXT NOT NULL,
		principal_id        TEXT NOT NULL,
		connection_name     TEXT NOT NULL,
		tenant_id           TEXT NOT NULL,
		issued_at           TIMESTAMP WITH TIME ZONE NOT NULL,
		last_activity       TIMESTAMP WITH TIME ZONE NOT NULL,
		absolute_expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
		hash_expires_at     TIMESTAMP WITH TIME ZONE
	);`

// pgColumnExists reports whether the named column is present on session_token_store.
func pgColumnExists(ctx context.Context, t *testing.T, db *sql.DB, column string) bool {
	t.Helper()
	var exists bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = 'session_token_store' AND column_name = $1
		)`, column).Scan(&exists)
	require.NoError(t, err)
	return exists
}

// TestBackfillSessionTokenStoreContinuity_UpgradePath exercises the true pre-#2788 upgrade
// scenario: a live session_token_store table created without the four continuity columns,
// carrying an existing human-session row. BackfillSessionTokenStoreContinuity must add all
// four columns, default the existing row to assurance=1 / empty bound_ip, leave the nullable
// columns NULL, and be safe to run a second time.
func TestBackfillSessionTokenStoreContinuity_UpgradePath(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database tests in short mode")
	}
	skipInKeepSchemaMode(t, "drops and recreates shared session_token_store")
	db := getTestDB(t) // skips if postgres not reachable
	// Registered before the drop cleanup so it runs after it (cleanups run LIFO).
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	// Start from a clean slate, then create the legacy-shaped table.
	_, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS session_token_store")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, "DROP TABLE IF EXISTS session_token_store") })

	_, err = db.ExecContext(ctx, legacySessionTokenStoreSchema)
	require.NoError(t, err, "create legacy session_token_store table")

	// Seed a pre-#2788 human-session row.
	_, err = db.ExecContext(ctx, `
		INSERT INTO session_token_store
			(token_hash, session_id, principal_id, connection_name, tenant_id,
			 issued_at, last_activity, absolute_expires_at)
		VALUES ('legacy-hash', 'legacy-sess', 'admin', 'ctrl', 'tenant-1',
			now(), now(), now() + interval '8 hours')`)
	require.NoError(t, err, "seed legacy row")

	continuityCols := []string{"assurance", "bound_ip", "last_proven_at", "credential_id"}
	for _, col := range continuityCols {
		assert.False(t, pgColumnExists(ctx, t, db, col), "pre-condition: %s absent before back-fill", col)
	}

	schemas := NewDatabaseSchemas()

	// First back-fill — must add all four columns.
	require.NoError(t, schemas.BackfillSessionTokenStoreContinuity(ctx, db), "first back-fill")
	for _, col := range continuityCols {
		assert.True(t, pgColumnExists(ctx, t, db, col), "%s present after back-fill", col)
	}

	// The pre-existing human-session row must default to assurance=1 / empty bound_ip,
	// with the nullable columns left NULL.
	var assurance int
	var boundIP string
	var lastProven, credentialID sql.NullString
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT assurance, bound_ip, last_proven_at, credential_id::text
		FROM session_token_store WHERE token_hash='legacy-hash'`).
		Scan(&assurance, &boundIP, &lastProven, &credentialID))
	assert.Equal(t, 1, assurance, "legacy row must default to assurance=1 (AssuranceBasic)")
	assert.Equal(t, "", boundIP, "legacy row must default to empty bound_ip")
	assert.False(t, lastProven.Valid, "legacy row last_proven_at must be NULL")
	assert.False(t, credentialID.Valid, "legacy row credential_id must be NULL")

	// Second back-fill must be a no-op and must not error (idempotency).
	require.NoError(t, schemas.BackfillSessionTokenStoreContinuity(ctx, db), "second back-fill (idempotency)")
	for _, col := range continuityCols {
		assert.True(t, pgColumnExists(ctx, t, db, col), "%s still present after second back-fill", col)
	}
	var count int
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM session_token_store WHERE token_hash='legacy-hash'`).Scan(&count))
	assert.Equal(t, 1, count, "legacy row must survive the idempotent second back-fill")
}

// preChannelSessionTokenSchema is the DDL for session_token_store immediately before
// Issue #3310 added the channel column. Used to test the backfill upgrade path.
const preChannelSessionTokenSchema = `
	CREATE TABLE session_token_store (
		token_hash          TEXT NOT NULL PRIMARY KEY,
		session_id          TEXT NOT NULL,
		principal_id        TEXT NOT NULL,
		connection_name     TEXT NOT NULL,
		tenant_id           TEXT NOT NULL,
		issued_at           TIMESTAMP WITH TIME ZONE NOT NULL,
		last_activity       TIMESTAMP WITH TIME ZONE NOT NULL,
		absolute_expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
		hash_expires_at     TIMESTAMP WITH TIME ZONE,
		assurance           INTEGER NOT NULL DEFAULT 1,
		bound_ip            TEXT    NOT NULL DEFAULT '',
		last_proven_at      TIMESTAMP WITH TIME ZONE,
		credential_id       BYTEA,
		root_scoped         BOOLEAN NOT NULL DEFAULT FALSE
	);`

// TestDatabaseSessionTokenStore_ChannelRoundTrip verifies that the channel field
// survives a Set → Get round-trip through Postgres (Issue #3310).
func TestDatabaseSessionTokenStore_ChannelRoundTrip(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	hash := session.HashToken(tok)
	now := time.Now().UTC().Truncate(time.Millisecond)
	sess := &session.Session{
		ID:                "ch-rt-id",
		PrincipalID:       "alice",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(8 * time.Hour),
		Assurance:         session.AssuranceBasic,
		Channel:           "cli",
	}

	require.NoError(t, store.Set(ctx, hash, sess))
	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.Equal(t, "cli", got.Channel, "channel must survive Set → Get")
}

// TestDatabaseSessionTokenStore_EmptyChannelRoundTrip verifies that an empty channel
// (simulating a back-filled legacy record) is stored and retrieved as an empty string,
// not coerced to any other value.
func TestDatabaseSessionTokenStore_EmptyChannelRoundTrip(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	hash := session.HashToken(tok)
	now := time.Now().UTC().Truncate(time.Millisecond)
	sess := &session.Session{
		ID:                "empty-ch-id",
		PrincipalID:       "bob",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
		Assurance:         session.AssuranceBasic,
		Channel:           "",
	}

	require.NoError(t, store.Set(ctx, hash, sess))
	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.Equal(t, "", got.Channel, "empty channel must round-trip as empty string")
}

// TestDatabaseSessionTokenStore_GetByID verifies that GetByID returns a session record
// by session ID rather than token hash (Issue #3310).
func TestDatabaseSessionTokenStore_GetByID(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	hash := session.HashToken(tok)
	now := time.Now().UTC().Truncate(time.Millisecond)
	sess := &session.Session{
		ID:                "get-by-id-pg",
		PrincipalID:       "carol",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
		Assurance:         session.AssuranceBasic,
		Channel:           "web",
	}
	require.NoError(t, store.Set(ctx, hash, sess))

	got, err := store.GetByID(ctx, sess.ID)
	require.NoError(t, err)
	assert.Equal(t, sess.ID, got.ID)
	assert.Equal(t, "web", got.Channel)
}

// TestDatabaseSessionTokenStore_GetByIDMissingReturnsNotFound verifies GetByID returns
// ErrSessionNotFound for an unknown session ID.
func TestDatabaseSessionTokenStore_GetByIDMissingReturnsNotFound(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	_, err := store.GetByID(ctx, "no-such-session-pg")
	assert.True(t, errors.Is(err, session.ErrSessionNotFound))
}

// TestDatabaseSessionTokenStore_GetByIDAfterDeleteReturnsNotFound verifies GetByID
// returns ErrSessionNotFound after the session has been deleted.
func TestDatabaseSessionTokenStore_GetByIDAfterDeleteReturnsNotFound(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	tok := mustGenerateToken(t)
	now := time.Now().UTC()
	sess := &session.Session{
		ID:                "del-get-by-id-pg",
		PrincipalID:       "dave",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
		Channel:           "cli",
	}
	require.NoError(t, store.Set(ctx, session.HashToken(tok), sess))
	require.NoError(t, store.Delete(ctx, sess.ID))

	_, err := store.GetByID(ctx, sess.ID)
	assert.True(t, errors.Is(err, session.ErrSessionNotFound))
}

// TestDatabaseSessionTokenStore_ChannelInListAll verifies that the channel field is
// returned correctly by ListAll, allowing manager.List to filter by channel after restart.
func TestDatabaseSessionTokenStore_ChannelInListAll(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	mkSess := func(id, channel string) *session.Session {
		return &session.Session{
			ID:                id,
			PrincipalID:       "listuser",
			ConnectionName:    "ctrl",
			TenantID:          "tenant-1",
			IssuedAt:          now,
			LastActivity:      now,
			AbsoluteExpiresAt: now.Add(time.Hour),
			Assurance:         session.AssuranceBasic,
			Channel:           channel,
		}
	}

	cliTok := mustGenerateToken(t)
	webTok := mustGenerateToken(t)
	require.NoError(t, store.Set(ctx, session.HashToken(cliTok), mkSess("ch-list-cli", "cli")))
	require.NoError(t, store.Set(ctx, session.HashToken(webTok), mkSess("ch-list-web", "web")))

	all, err := store.ListAll(ctx)
	require.NoError(t, err)

	channels := make(map[string]string)
	for _, s := range all {
		channels[s.ID] = s.Channel
	}
	assert.Equal(t, "cli", channels["ch-list-cli"], "CLI session must have channel=cli in ListAll")
	assert.Equal(t, "web", channels["ch-list-web"], "web session must have channel=web in ListAll")
}

// TestBackfillAddsChannelColumn verifies the channel column upgrade path: a live
// session_token_store table without the channel column is upgraded in place by
// BackfillSessionTokenStoreContinuity, and the idempotent re-run is safe (Issue #3310).
func TestBackfillAddsChannelColumn(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database tests in short mode")
	}
	skipInKeepSchemaMode(t, "drops and recreates shared session_token_store")
	db := getTestDB(t)
	// Registered before the drop cleanup so it runs after it (cleanups run LIFO).
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	_, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS session_token_store")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, "DROP TABLE IF EXISTS session_token_store") })

	// Create the pre-#3310 schema (no channel column).
	_, err = db.ExecContext(ctx, preChannelSessionTokenSchema)
	require.NoError(t, err, "create pre-channel session_token_store")

	// Seed a row with the pre-channel schema to verify the existing row survives.
	_, err = db.ExecContext(ctx, `
		INSERT INTO session_token_store
			(token_hash, session_id, principal_id, connection_name, tenant_id,
			 issued_at, last_activity, absolute_expires_at, assurance, bound_ip)
		VALUES ('pre-ch-hash', 'pre-ch-sess', 'admin', 'ctrl', 'tenant-1',
			now(), now(), now() + interval '8 hours', 1, '')`)
	require.NoError(t, err, "seed pre-channel row")

	assert.False(t, pgColumnExists(ctx, t, db, "channel"),
		"pre-condition: channel absent before back-fill")

	schemas := NewDatabaseSchemas()

	// First back-fill must add the channel column.
	require.NoError(t, schemas.BackfillSessionTokenStoreContinuity(ctx, db), "first back-fill")
	assert.True(t, pgColumnExists(ctx, t, db, "channel"),
		"channel column must be present after back-fill")

	// Existing row must default to empty string for channel.
	var channel string
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT channel FROM session_token_store WHERE token_hash='pre-ch-hash'`).Scan(&channel))
	assert.Equal(t, "", channel, "legacy row must default to empty channel after back-fill")

	// Second back-fill must be idempotent and error-free.
	require.NoError(t, schemas.BackfillSessionTokenStoreContinuity(ctx, db), "second back-fill (idempotency)")
	assert.True(t, pgColumnExists(ctx, t, db, "channel"),
		"channel still present after second back-fill")
}

// TestDatabaseProvider_CreateSessionTokenStore verifies the plugin factory constructs
// a working store from test config.
func TestDatabaseProvider_CreateSessionTokenStore(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database tests in short mode")
	}
	db := setupTestDatabase(t)
	defer func() { _ = db.Close() }()

	p := &DatabaseProvider{}
	store, err := p.CreateSessionTokenStore(getTestConfig())
	require.NoError(t, err)
	require.NotNil(t, store)
	defer func() { _ = store.Close() }()

	// Basic smoke test: round-trip a session.
	ctx := context.Background()
	tok := mustGenerateToken(t)
	now := time.Now().UTC()
	sess := &session.Session{
		ID:                "factory-test",
		PrincipalID:       "smoke",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}
	require.NoError(t, store.Set(ctx, session.HashToken(tok), sess))
	got, err := store.Get(ctx, session.HashToken(tok))
	require.NoError(t, err)
	assert.Equal(t, "factory-test", got.ID)
}

// TestDatabaseSessionTokenStore_GetAndGetByIDAgree characterizes that Get (by token hash)
// and GetByID (by session ID) decode the same row identically and apply the same
// found / expired / not-found outcomes (Issue #5795). Runs against PostgreSQL in CI.
func TestDatabaseSessionTokenStore_GetAndGetByIDAgree(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Millisecond)
	newSess := func(id string) *session.Session {
		return &session.Session{
			ID:                id,
			PrincipalID:       "erin",
			ConnectionName:    "ctrl",
			TenantID:          "tenant-1",
			IssuedAt:          now,
			LastActivity:      now,
			AbsoluteExpiresAt: now.Add(time.Hour),
			Assurance:         session.AssuranceBasic,
			BoundIP:           "10.0.0.7",
			RootScoped:        true,
			CredentialID:      []byte{1, 2, 3},
			LoginCredentialID: []byte{4, 5},
			Channel:           "web",
		}
	}

	t.Run("found decodes identically", func(t *testing.T) {
		hash := session.HashToken(mustGenerateToken(t))
		sess := newSess("agree-found-pg")
		require.NoError(t, store.Set(ctx, hash, sess))

		byHash, err := store.Get(ctx, hash)
		require.NoError(t, err)
		byID, err := store.GetByID(ctx, sess.ID)
		require.NoError(t, err)
		assert.Equal(t, byHash, byID)
		assert.Equal(t, []byte{1, 2, 3}, byHash.CredentialID)
		assert.Equal(t, []byte{4, 5}, byHash.LoginCredentialID)
	})

	t.Run("expired hash is not found by either", func(t *testing.T) {
		hash := session.HashToken(mustGenerateToken(t))
		sess := newSess("agree-expired-pg")
		require.NoError(t, store.Set(ctx, hash, sess))
		require.NoError(t, store.StampGraceExpiry(ctx, hash, time.Now().Add(-time.Minute)))

		_, err := store.Get(ctx, hash)
		assert.True(t, errors.Is(err, session.ErrSessionNotFound))
		_, err = store.GetByID(ctx, sess.ID)
		assert.True(t, errors.Is(err, session.ErrSessionNotFound))
	})
}

// TestDatabaseSessionTokenStore_CSRFTokenHashRoundTrip verifies the CSRF token hash
// (Issue #6321) round-trips through Set, Get, GetByID, ListAll and Update, is carried to
// the new row by Rotate so GetByID, Get(previousHash) and Get(newHash) all agree, and
// disappears with Delete.
func TestDatabaseSessionTokenStore_CSRFTokenHashRoundTrip(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	hashA := session.HashToken(mustGenerateToken(t))
	hashB := session.HashToken(mustGenerateToken(t))
	now := time.Now().UTC().Truncate(time.Millisecond)
	sess := &session.Session{
		ID:                "csrf-roundtrip-pg",
		PrincipalID:       "carol",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
		Assurance:         session.AssuranceBasic,
		Channel:           "web",
		CSRFTokenHash:     "aa11",
	}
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

// TestBackfillAddsCSRFTokenHashColumn verifies a session_token_store table that predates
// csrf_token_hash gains the column from BackfillSessionTokenStoreContinuity, existing
// rows read back with an empty hash, and the idempotent re-run is safe (Issue #6321).
func TestBackfillAddsCSRFTokenHashColumn(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database tests in short mode")
	}
	db := getTestDB(t) // skips if postgres not reachable
	// Registered before the DROP SCHEMA cleanup below so it runs after it (cleanups run
	// LIFO); closing first would make the drop fail silently and leak the schema.
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	// Work in a throwaway schema so the shared session_token_store (with the column from
	// migration 019 and its RLS policies) is never dropped or recreated. One connection
	// keeps the session-level search_path in effect for every statement below.
	db.SetMaxOpenConns(1)
	var suffix [6]byte
	_, err := rand.Read(suffix[:])
	require.NoError(t, err)
	schemaName := "csrf_backfill_" + hex.EncodeToString(suffix[:])
	_, err = db.ExecContext(ctx, "CREATE SCHEMA "+pq.QuoteIdentifier(schemaName))
	require.NoError(t, err, "create scratch schema")
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+pq.QuoteIdentifier(schemaName)+" CASCADE")
	})
	_, err = db.ExecContext(ctx, "SET search_path TO "+pq.QuoteIdentifier(schemaName))
	require.NoError(t, err, "scope the connection to the scratch schema")

	csrfColumnPresent := func() bool {
		var exists bool
		require.NoError(t, db.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema()
				  AND table_name = 'session_token_store' AND column_name = 'csrf_token_hash'
			)`).Scan(&exists))
		return exists
	}

	_, err = db.ExecContext(ctx, preChannelSessionTokenSchema)
	require.NoError(t, err, "create pre-csrf session_token_store")
	_, err = db.ExecContext(ctx, `
		INSERT INTO session_token_store
			(token_hash, session_id, principal_id, connection_name, tenant_id,
			 issued_at, last_activity, absolute_expires_at)
		VALUES ('pre-csrf-hash', 'pre-csrf-sess', 'admin', 'ctrl', 'tenant-1',
			now(), now(), now() + interval '8 hours')`)
	require.NoError(t, err, "seed pre-csrf row")
	assert.False(t, csrfColumnPresent(), "pre-condition: column absent")

	schemas := NewDatabaseSchemas()
	require.NoError(t, schemas.BackfillSessionTokenStoreContinuity(ctx, db), "first back-fill")
	assert.True(t, csrfColumnPresent(), "column present after back-fill")

	var hash string
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT csrf_token_hash FROM session_token_store WHERE token_hash='pre-csrf-hash'`).Scan(&hash))
	assert.Equal(t, "", hash, "legacy row must default to an empty CSRF hash")

	// Issue #6648: the same back-fill adds the device key columns; a row written
	// before it reads as empty strings.
	var thumbprint, algorithm string
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT key_thumbprint, key_algorithm FROM session_token_store WHERE token_hash='pre-csrf-hash'`).
		Scan(&thumbprint, &algorithm))
	assert.Equal(t, "", thumbprint, "legacy row must default to an empty key thumbprint")
	assert.Equal(t, "", algorithm, "legacy row must default to an empty key algorithm")

	require.NoError(t, schemas.BackfillSessionTokenStoreContinuity(ctx, db), "second back-fill (idempotency)")
	assert.True(t, csrfColumnPresent())
}

// TestDatabaseSessionTokenStore_KeyBindingRoundTrip verifies the device key fields
// (Issue #6648) round-trip through Set, Get, GetByID, ListAll and Update, and that
// Rotate gives both the new current row and the grace row the same values.
func TestDatabaseSessionTokenStore_KeyBindingRoundTrip(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	hashA := session.HashToken(mustGenerateToken(t))
	hashB := session.HashToken(mustGenerateToken(t))
	now := time.Now().UTC().Truncate(time.Millisecond)
	sess := &session.Session{
		ID:                "key-roundtrip-pg",
		PrincipalID:       "dave",
		ConnectionName:    "ctrl",
		TenantID:          "tenant-1",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
		Assurance:         session.AssuranceBasic,
		Channel:           "web",
		KeyThumbprint:     "thumb-aa",
		KeyAlgorithm:      "ES256",
	}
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

// TestDatabaseSessionTokenStore_NoKeyBindingByDefault verifies a session stored without
// a key reads back with empty key fields.
func TestDatabaseSessionTokenStore_NoKeyBindingByDefault(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()
	hash := session.HashToken(mustGenerateToken(t))
	now := time.Now().UTC().Truncate(time.Millisecond)
	require.NoError(t, store.Set(ctx, hash, &session.Session{
		ID: "no-key-pg", PrincipalID: "p", ConnectionName: "c", TenantID: "tenant-1",
		IssuedAt: now, LastActivity: now, AbsoluteExpiresAt: now.Add(time.Hour),
		Assurance: session.AssuranceBasic, Channel: "web",
	}))
	got, err := store.Get(ctx, hash)
	require.NoError(t, err)
	assert.Empty(t, got.KeyThumbprint)
	assert.Empty(t, got.KeyAlgorithm)
}

func TestDatabaseSessionTokenStore_ReserveProofID(t *testing.T) {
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

// countReservations runs n concurrent reservations of id on the given stores
// (round-robin) and returns how many returned true.
func countReservations(t *testing.T, stores []*DatabaseSessionTokenStore, id string, n int) int32 {
	t.Helper()
	future := time.Now().Add(time.Minute)
	var wins atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(st *DatabaseSessionTokenStore) {
			defer wg.Done()
			ok, err := st.ReserveProofID(context.Background(), id, future)
			if err != nil {
				errs <- err
				return
			}
			if ok {
				wins.Add(1)
			}
		}(stores[i%len(stores)])
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	return wins.Load()
}

func TestDatabaseSessionTokenStore_ReserveProofIDConcurrent(t *testing.T) {
	store := newTestSessionTokenStore(t)
	assert.Equal(t, int32(1), countReservations(t, []*DatabaseSessionTokenStore{store}, "proof-race", 16),
		"exactly one of 16 callers wins")
}

// TestDatabaseSessionTokenStore_ReserveProofIDTwoNodes uses two stores on separate
// connection pools (two controller nodes sharing one database).
func TestDatabaseSessionTokenStore_ReserveProofIDTwoNodes(t *testing.T) {
	nodeA := newTestSessionTokenStore(t)
	dbB := getTestDB(t)
	t.Cleanup(func() { _ = dbB.Close() })
	nodeB, err := NewDatabaseSessionTokenStore(dbB, getTestConfig())
	require.NoError(t, err)

	assert.Equal(t, int32(1), countReservations(t, []*DatabaseSessionTokenStore{nodeA, nodeB}, "proof-two-nodes", 16),
		"exactly one reservation across two nodes")
	ok, err := nodeB.ReserveProofID(context.Background(), "proof-two-nodes", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.False(t, ok)
}

func (s *DatabaseSessionTokenStore) proofRows(t *testing.T, id string) int {
	t.Helper()
	var n int
	require.NoError(t, s.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM session_proof_ids WHERE proof_id = $1`, id).Scan(&n))
	return n
}

func TestDatabaseSessionTokenStore_ReserveProofIDExpiredCanBeReserved(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	// An expiry that is not ahead of the store's clock is refused and not recorded.
	ok, err := store.ReserveProofID(ctx, "proof-past", time.Now().Add(-time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "expired proof is refused")
	assert.Equal(t, 0, store.proofRows(t, "proof-past"), "nothing recorded for an expired proof")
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
	require.Eventually(t, func() bool { return time.Now().After(exp.Add(100 * time.Millisecond)) },
		10*time.Second, 50*time.Millisecond)
	ok, err = store.ReserveProofID(ctx, "proof-short", time.Now().Add(-time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "expired row, expired offer")
	ok, err = store.ReserveProofID(ctx, "proof-short", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.True(t, ok, "an id whose recorded expiry has passed counts as never recorded")
	assert.Equal(t, 1, store.proofRows(t, "proof-short"))
}

// TestDatabaseSessionTokenStore_ReserveProofIDWholeSecondExpiry covers the production
// shape of an expiry (whole seconds).
func TestDatabaseSessionTokenStore_ReserveProofIDWholeSecondExpiry(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()

	exp := time.Now().Add(4 * time.Second).Truncate(time.Second)
	ok, err := store.ReserveProofID(ctx, "proof-whole", exp)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = store.ReserveProofID(ctx, "proof-whole", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "still live")

	require.Eventually(t, func() bool {
		ok, err := store.ReserveProofID(ctx, "proof-whole", time.Now().Add(time.Minute))
		require.NoError(t, err)
		return ok
	}, 10*time.Second, 50*time.Millisecond, "reservable again after the expiry")
}

// TestDatabaseSessionTokenStore_ReserveProofIDPurge verifies expired ids are removed and
// live ones kept, that the purge runs at most once per interval, and that a zero
// interval means the default rather than "every call".
func TestDatabaseSessionTokenStore_ReserveProofIDPurge(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()
	reserve := func(id string, d time.Duration) {
		t.Helper()
		_, err := store.ReserveProofID(ctx, id, time.Now().Add(d))
		require.NoError(t, err)
	}

	reserve("first", time.Minute)
	expiry := time.Now().Add(time.Second)
	_, err := store.ReserveProofID(ctx, "expired", expiry)
	require.NoError(t, err)
	reserve("live", time.Minute)
	require.Eventually(t, func() bool { return time.Now().After(expiry.Add(100 * time.Millisecond)) },
		10*time.Second, 50*time.Millisecond)

	store.proofPurgeInterval = 0 // zero means the default, not "purge every call"
	reserve("probe-zero", time.Minute)
	assert.Equal(t, 1, store.proofRows(t, "expired"), "within the interval the expired row is not purged")

	store.proofPurgeInterval = time.Nanosecond
	n := 0
	require.Eventually(t, func() bool {
		n++
		reserve(fmt.Sprintf("probe-%d", n), time.Minute)
		return store.proofRows(t, "expired") == 0
	}, 10*time.Second, 50*time.Millisecond, "the expired row is purged")
	assert.Equal(t, 1, store.proofRows(t, "live"))
	assert.Equal(t, 1, store.proofRows(t, "first"))
	ok, err := store.ReserveProofID(ctx, "live", time.Now().Add(time.Minute))
	require.NoError(t, err)
	assert.False(t, ok, "a live id survives the purge")
}

func keyTestSession(id string) *session.Session {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return &session.Session{
		ID: id, PrincipalID: "p", ConnectionName: "c", TenantID: "tenant-1",
		IssuedAt: now, LastActivity: now, AbsoluteExpiresAt: now.Add(time.Hour),
		Assurance: session.AssuranceBasic, Channel: "web",
	}
}

// TestDatabaseSessionTokenStore_KeyImmutableOnUpdate verifies the device key is written
// when a row is inserted and an Update of that row never changes it.
func TestDatabaseSessionTokenStore_KeyImmutableOnUpdate(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()
	hashA := session.HashToken(mustGenerateToken(t))
	hashB := session.HashToken(mustGenerateToken(t))

	sess := keyTestSession("key-immutable-pg")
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

// TestDatabaseSessionTokenStore_RowWithoutKeyColumnsStaysUnkeyed seeds a row with the
// statement the previous version used (it names no key column).
func TestDatabaseSessionTokenStore_RowWithoutKeyColumnsStaysUnkeyed(t *testing.T) {
	store := newTestSessionTokenStore(t)
	ctx := context.Background()
	_, err := store.db.ExecContext(ctx, `INSERT INTO session_token_store
		(token_hash, session_id, principal_id, connection_name, tenant_id, issued_at, last_activity,
		 absolute_expires_at, hash_expires_at, assurance, bound_ip, last_proven_at, credential_id,
		 login_credential_id, root_scoped, channel, csrf_token_hash)
		VALUES ('prev-hash', 'prev-sess', 'admin', 'ctrl', 'tenant-1', now(), now(),
		        now() + interval '8 hours', NULL, 1, '', NULL, NULL, NULL, FALSE, 'web', '')`)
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

// sessionRowsByID is the number of rows a seeded three-row session holds.
const sessionRowsByID = 3

// purgeTestTenants are the tenants the purge tests seed; the empty one is a tenant too.
var purgeTestTenants = []string{"purge-tenant-a", "purge-tenant-b", ""}

// holdSessionPurge keeps store's writes from purging until a test shortens
// sessionPurgeInterval, including the first write of a fresh store, which otherwise purges.
func holdSessionPurge(store *DatabaseSessionTokenStore) *DatabaseSessionTokenStore {
	store.sessionPurgeInterval = time.Hour
	store.lastSessionPurge.Store(time.Now().Unix())
	return store
}

// newPurgeSeeder returns a superuser store on a freshly reset schema whose session
// purge is held off.
func newPurgeSeeder(t *testing.T) *DatabaseSessionTokenStore {
	t.Helper()
	return holdSessionPurge(newTestSessionTokenStore(t))
}

// newProbeSessionStore returns a store whose pool logs in as a new role that row-level
// security applies to, with DELETE on the table only when canDelete is set. Its purge is
// held off like newPurgeSeeder's.
func newProbeSessionStore(t *testing.T, admin *sql.DB, role string, canDelete bool) *DatabaseSessionTokenStore {
	t.Helper()
	secret := make([]byte, 16)
	_, err := rand.Read(secret)
	require.NoError(t, err)
	probe := provisionTableProbe(t, admin, role, hex.EncodeToString(secret), "session_token_store")
	if canDelete {
		_, err = admin.ExecContext(context.Background(),
			"GRANT DELETE ON session_token_store TO "+pq.QuoteIdentifier(role))
		require.NoError(t, err)
	}
	var super, bypass bool
	require.NoError(t, probe.QueryRowContext(context.Background(),
		`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&super, &bypass))
	require.False(t, super, "the probe role must not be a superuser")
	require.False(t, bypass, "the probe role must not bypass row-level security")
	return holdSessionPurge(&DatabaseSessionTokenStore{db: probe})
}

// newPurgeSession returns a session of tenantID whose absolute expiry is expiresIn from now.
func newPurgeSession(t *testing.T, tenantID string, expiresIn time.Duration) *session.Session {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	return &session.Session{
		ID:                mustGenerateToken(t),
		PrincipalID:       "purge-principal",
		TenantID:          tenantID,
		IssuedAt:          now.Add(-9 * time.Hour),
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(expiresIn),
	}
}

// seedSession stores one session with one row and returns it and its hash.
func seedSession(t *testing.T, store *DatabaseSessionTokenStore, tenantID string, expiresIn time.Duration) (*session.Session, string) {
	t.Helper()
	sess := newPurgeSession(t, tenantID, expiresIn)
	hash := session.HashToken(mustGenerateToken(t))
	require.NoError(t, store.Set(context.Background(), hash, sess))
	return sess, hash
}

// seedRotatedSession stores a session with three rows: hashes[0] rotated away and past
// its grace, hashes[1] rotated away and in grace, hashes[2] current.
func seedRotatedSession(t *testing.T, store *DatabaseSessionTokenStore, tenantID string, expiresIn time.Duration) (*session.Session, []string) {
	t.Helper()
	ctx := context.Background()
	sess, first := seedSession(t, store, tenantID, expiresIn)
	hashes := []string{first, session.HashToken(mustGenerateToken(t)), session.HashToken(mustGenerateToken(t))}
	require.NoError(t, store.Rotate(ctx, hashes[0], hashes[1], sess, time.Now().Add(-time.Minute)))
	require.NoError(t, store.Rotate(ctx, hashes[1], hashes[2], sess, time.Now().Add(time.Hour)))
	return sess, hashes
}

// countSessionRows counts the rows matching where, as the superuser.
func countSessionRows(t *testing.T, admin *sql.DB, where string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, admin.QueryRowContext(context.Background(),
		"SELECT count(*) FROM session_token_store WHERE "+where, args...).Scan(&n))
	return n
}

// countExpiredRows counts the rows past their absolute expiry, as the superuser.
func countExpiredRows(t *testing.T, admin *sql.DB) int {
	t.Helper()
	return countSessionRows(t, admin, "absolute_expires_at < NOW()")
}

// countListedExpired counts the sessions ListAll returns that are past their absolute expiry.
func countListedExpired(t *testing.T, store *DatabaseSessionTokenStore) int {
	t.Helper()
	listed, err := store.ListAll(context.Background())
	require.NoError(t, err)
	n := 0
	for _, sess := range listed {
		if sess.AbsoluteExpiresAt.Before(time.Now()) {
			n++
		}
	}
	return n
}

// TestDatabaseSessionTokenStore_PurgesExpiredRowsUnderRLS proves that a purge run by Set
// or Rotate removes the expired rows of every tenant under row-level security, and no
// row of a live session.
func TestDatabaseSessionTokenStore_PurgesExpiredRowsUnderRLS(t *testing.T) {
	ctx := context.Background()
	triggers := map[string]func(t *testing.T, store *DatabaseSessionTokenStore, live *session.Session, current string){
		"set": func(t *testing.T, store *DatabaseSessionTokenStore, _ *session.Session, _ string) {
			seedSession(t, store, purgeTestTenants[0], time.Hour)
		},
		"rotate": func(t *testing.T, store *DatabaseSessionTokenStore, live *session.Session, current string) {
			next := session.HashToken(mustGenerateToken(t))
			require.NoError(t, store.Rotate(ctx, current, next, live, time.Now().Add(time.Hour)))
		},
	}
	for name, trigger := range triggers {
		t.Run(name, func(t *testing.T) {
			admin := newPurgeSeeder(t).db
			store := newProbeSessionStore(t, admin, "cfgms_session_purge_rls_probe", true)
			live, hashes := seedRotatedSession(t, store, purgeTestTenants[0], 8*time.Hour)
			for _, tenantID := range purgeTestTenants {
				seedRotatedSession(t, store, tenantID, -time.Hour)
				require.Equal(t, sessionRowsByID,
					countSessionRows(t, admin, "tenant_id = $1 AND absolute_expires_at < NOW()", tenantID))
			}
			require.Equal(t, len(purgeTestTenants), countListedExpired(t, store))

			store.sessionPurgeInterval = time.Nanosecond
			trigger(t, store, live, hashes[2])

			for _, tenantID := range purgeTestTenants {
				assert.Zero(t, countSessionRows(t, admin, "tenant_id = $1 AND absolute_expires_at < NOW()", tenantID),
					"tenant %q", tenantID)
			}
			assert.GreaterOrEqual(t, countSessionRows(t, admin, "session_id = $1", live.ID), sessionRowsByID)
			for _, hash := range hashes {
				assert.Equal(t, 1, countSessionRows(t, admin, "token_hash = $1", hash))
			}
			assert.Zero(t, countListedExpired(t, store))
			got, err := store.Get(ctx, hashes[1])
			require.NoError(t, err)
			assert.Equal(t, live.ID, got.ID)
		})
	}
}

// TestDatabaseSessionTokenStore_PurgeRemovesAtMostOneBatch proves that one purge removes
// no more than its batch and that later purges remove the rest.
func TestDatabaseSessionTokenStore_PurgeRemovesAtMostOneBatch(t *testing.T) {
	store := newPurgeSeeder(t)
	live, _ := seedRotatedSession(t, store, purgeTestTenants[0], 8*time.Hour)
	for i := range 7 {
		seedSession(t, store, purgeTestTenants[i%len(purgeTestTenants)], -time.Hour)
	}
	require.Equal(t, 7, countExpiredRows(t, store.db))

	store.sessionPurgeInterval = time.Nanosecond
	store.sessionPurgeBatch = 3
	for _, remaining := range []int{4, 1, 0} {
		seedSession(t, store, purgeTestTenants[0], time.Hour)
		assert.Equal(t, remaining, countExpiredRows(t, store.db))
	}
	assert.Equal(t, sessionRowsByID, countSessionRows(t, store.db, "session_id = $1", live.ID))
	assert.Equal(t, sessionRowsByID+3, countSessionRows(t, store.db, "TRUE"))
}

// TestDatabaseSessionTokenStore_PurgeFailureDoesNotFailWrites proves that a purge the
// database refuses leaves Set and Rotate successful and the expired rows in place.
func TestDatabaseSessionTokenStore_PurgeFailureDoesNotFailWrites(t *testing.T) {
	ctx := context.Background()
	admin := newPurgeSeeder(t).db
	store := newProbeSessionStore(t, admin, "cfgms_session_purge_nodelete_probe", false)
	live, current := seedSession(t, store, purgeTestTenants[0], 8*time.Hour)
	for _, tenantID := range purgeTestTenants {
		seedSession(t, store, tenantID, -time.Hour)
	}
	store.sessionPurgeInterval = time.Nanosecond

	removed, err := store.purgeExpiredSessions(ctx, defaultSessionPurgeBatch)
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr)
	require.EqualValues(t, pgInsufficientPrivilege, pqErr.Code)
	require.Zero(t, removed)

	store.lastSessionPurge.Store(0)
	added, addedHash := seedSession(t, store, purgeTestTenants[1], time.Hour)
	next := session.HashToken(mustGenerateToken(t))
	require.NoError(t, store.Rotate(ctx, current, next, live, time.Now().Add(time.Hour)))

	assert.NotZero(t, store.lastSessionPurge.Load(), "the writes must have attempted a purge")
	assert.Equal(t, 1, countSessionRows(t, admin, "token_hash = $1 AND session_id = $2", addedHash, added.ID))
	assert.Equal(t, 1, countSessionRows(t, admin, "token_hash = $1 AND session_id = $2", next, live.ID))
	assert.Equal(t, len(purgeTestTenants), countExpiredRows(t, admin))
}

// purgeConcurrently runs one purge on each store, released at the same moment, and
// returns how many rows they removed in total.
func purgeConcurrently(t *testing.T, stores ...*DatabaseSessionTokenStore) int64 {
	t.Helper()
	var wg sync.WaitGroup
	var total atomic.Int64
	start := make(chan struct{})
	errs := make([]error, len(stores))
	for i, store := range stores {
		wg.Go(func() {
			<-start
			n, err := store.purgeExpiredSessions(context.Background(), defaultSessionPurgeBatch)
			total.Add(n)
			errs[i] = err
		})
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		assert.NoError(t, err, "store %d", i)
	}
	return total.Load()
}

// TestDatabaseSessionTokenStore_PurgeTwoInstancesConcurrently proves that two nodes
// purging the same rows at once neither fail nor deadlock, remove each expired row
// once and keep every live row.
func TestDatabaseSessionTokenStore_PurgeTwoInstancesConcurrently(t *testing.T) {
	const rounds, expiredSessions = 10, 60
	seeder := newPurgeSeeder(t)
	nodeA := newProbeSessionStore(t, seeder.db, "cfgms_session_purge_node_a_probe", true)
	nodeB := newProbeSessionStore(t, seeder.db, "cfgms_session_purge_node_b_probe", true)
	for _, tenantID := range purgeTestTenants {
		seedRotatedSession(t, seeder, tenantID, 8*time.Hour)
	}
	liveRows := len(purgeTestTenants) * sessionRowsByID

	for round := range rounds {
		for i := range expiredSessions {
			seedRotatedSession(t, seeder, purgeTestTenants[i%len(purgeTestTenants)], -time.Hour)
		}
		require.Equal(t, expiredSessions*sessionRowsByID, countExpiredRows(t, seeder.db), "round %d", round)

		removed := purgeConcurrently(t, nodeA, nodeB)

		require.EqualValues(t, expiredSessions*sessionRowsByID, removed, "round %d", round)
		require.Zero(t, countExpiredRows(t, seeder.db), "round %d", round)
		require.Equal(t, liveRows, countSessionRows(t, seeder.db, "TRUE"), "round %d", round)
	}
}

// TestDatabaseSessionTokenStore_RevokedAndPurgedTokensRefused proves that a node with no
// cached state refuses both a revoked token and one whose expired row was purged.
func TestDatabaseSessionTokenStore_RevokedAndPurgedTokensRefused(t *testing.T) {
	ctx := context.Background()
	admin := newPurgeSeeder(t).db
	store := newProbeSessionStore(t, admin, "cfgms_session_purge_manager_probe", true)
	newManager := func(offset time.Duration) session.Manager {
		return session.NewManager(session.DefaultConfig(), store, func() time.Time { return time.Now().Add(offset) })
	}
	current, past := newManager(0), newManager(-9*time.Hour)

	revoked, revokedToken, err := current.Issue(ctx, "alice", "ctrl", purgeTestTenants[0])
	require.NoError(t, err)
	_, expiredToken, err := past.Issue(ctx, "bob", "ctrl", purgeTestTenants[1])
	require.NoError(t, err)
	_, err = past.Validate(ctx, expiredToken)
	require.NoError(t, err, "the token is accepted by the issuer's clock before the purge")
	require.NoError(t, current.Revoke(ctx, revoked.ID))
	expiredHash := session.HashToken(expiredToken)
	require.Equal(t, 1, countSessionRows(t, admin, "token_hash = $1", expiredHash))

	store.sessionPurgeInterval = time.Nanosecond
	_, liveToken, err := current.Issue(ctx, "carol", "ctrl", purgeTestTenants[0])
	require.NoError(t, err)

	assert.Zero(t, countSessionRows(t, admin, "token_hash = $1", expiredHash))
	_, err = store.Get(ctx, expiredHash)
	assert.ErrorIs(t, err, session.ErrSessionNotFound)

	fresh := newManager(0)
	for name, token := range map[string]string{"revoked": revokedToken, "purged": expiredToken} {
		_, err = fresh.Validate(ctx, token)
		assert.Error(t, err, "%s token on a fresh node", name)
	}
	_, err = past.Validate(ctx, expiredToken)
	assert.Error(t, err, "the issuing node must refuse its purged token")
	_, err = fresh.Validate(ctx, liveToken)
	assert.NoError(t, err, "a live token is still accepted")
}

// TestDatabaseSessionTokenStore_PurgeSkipsLockedRows proves that the purge never waits:
// a row another transaction holds (another node's purge) or a session whose advisory
// lock is held (an Update, Rotate or Delete of it is running) is left for a later purge,
// the other expired rows are removed, and the purge returns at once.
func TestDatabaseSessionTokenStore_PurgeSkipsLockedRows(t *testing.T) {
	holds := map[string]func(tx *sql.Tx, sessionID, tokenHash string) error{
		"row lock": func(tx *sql.Tx, _, tokenHash string) error {
			_, err := tx.Exec(`SELECT token_hash FROM session_token_store WHERE token_hash = $1 FOR UPDATE`, tokenHash)
			return err
		},
		"session lock": func(tx *sql.Tx, sessionID, _ string) error {
			return lockSession(context.Background(), tx, sessionID)
		},
	}
	for name, hold := range holds {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			admin := newPurgeSeeder(t).db
			store := newProbeSessionStore(t, admin, "cfgms_session_purge_lock_probe", true)
			held, heldHash := seedSession(t, store, purgeTestTenants[0], -time.Hour)
			for _, tenantID := range purgeTestTenants {
				seedSession(t, store, tenantID, -time.Hour)
			}

			tx, err := admin.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			require.NoError(t, hold(tx, held.ID, heldHash))

			purgeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			removed, err := store.purgeExpiredSessions(purgeCtx, defaultSessionPurgeBatch)
			require.NoError(t, err, "the purge must not wait for the held session")
			assert.EqualValues(t, len(purgeTestTenants), removed)
			require.NoError(t, tx.Rollback())

			assert.Equal(t, 1, countSessionRows(t, admin, "session_id = $1", held.ID), "the held session is left")
			removed, err = store.purgeExpiredSessions(ctx, defaultSessionPurgeBatch)
			require.NoError(t, err)
			assert.EqualValues(t, 1, removed, "a later purge removes it")
		})
	}
}
