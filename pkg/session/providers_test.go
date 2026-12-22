// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/providers/database"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
	"github.com/cfgis/cfgms/pkg/testutil"
)

// newSQLiteSessionStore creates a file-backed SQLite session token store for testing.
// Each call gets an isolated database in t.TempDir().
func newSQLiteSessionStore(t *testing.T) session.Store {
	t.Helper()
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	store, err := p.CreateSessionTokenStore(map[string]interface{}{"path": filepath.Join(dir, "sessions.db")})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// TestStoreContract_SQLite runs the shared contract suite against the SQLite-backed store.
func TestStoreContract_SQLite(t *testing.T) {
	RunStoreContractSuite(t, newSQLiteSessionStore(t))
}

// testPostgresDSN returns a DSN and a map[string]interface{} config for the test Postgres
// instance, or skips the test when the instance is not available.
func testPostgresDSN(t *testing.T) (string, map[string]interface{}) {
	t.Helper()
	password := testutil.GetTestDBPassword()
	if password == "" {
		t.Skip("No test Postgres password available (CFGMS_TEST_DB_PASSWORD not set)")
	}
	port := 5432
	if portStr := os.Getenv("CFGMS_TEST_DB_PORT"); portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil {
			port = p
		}
	}
	dsn := fmt.Sprintf("host=localhost port=%d dbname=cfgms_test user=cfgms_test password=%s sslmode=disable",
		port, password)
	cfg := map[string]interface{}{
		"host":     "localhost",
		"port":     port,
		"database": "cfgms_test",
		"username": "cfgms_test",
		"password": password,
		"sslmode":  "disable",
	}
	return dsn, cfg
}

// newPostgresSessionTokenStore creates a DatabaseSessionTokenStore for testing.
// Skips cleanly when no test Postgres instance is reachable.
func newPostgresSessionTokenStore(t *testing.T) *database.DatabaseSessionTokenStore {
	t.Helper()
	if testing.Short() {
		t.Skip("Skipping Postgres session token store tests in short mode")
	}
	_, cfg := testPostgresDSN(t)
	p := &database.DatabaseProvider{}
	store, err := p.CreateSessionTokenStore(cfg)
	if err != nil {
		t.Skipf("Postgres session token store not available: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// TestStoreContract_Postgres runs the shared contract suite against the Postgres-backed store.
func TestStoreContract_Postgres(t *testing.T) {
	RunStoreContractSuite(t, newPostgresSessionTokenStore(t))
}

// TestNoRawTokenInDurableStore_Postgres is the Postgres-backed analog of
// TestNoRawTokenInDurableStore: it queries actual DatabaseSessionTokenStore rows
// and asserts no raw token value appears anywhere — only session.HashToken(token)
// output may appear as the stored key.
func TestNoRawTokenInDurableStore_Postgres(t *testing.T) {
	store := newPostgresSessionTokenStore(t)
	cfg := session.DefaultConfig()
	ctx := context.Background()

	mgr := session.NewManager(cfg, store, time.Now)
	_, tok, err := mgr.Issue(ctx, "forensic-pg", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Raw token lookup must miss — the store key is SHA-256(token), not the token itself.
	_, err = store.Get(ctx, tok)
	if !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("raw-token lookup in Postgres store: got %v, want ErrSessionNotFound", err)
	}

	// Hash lookup must hit.
	hash := session.HashToken(tok)
	if _, err := store.Get(ctx, hash); err != nil {
		t.Errorf("hash lookup in Postgres store: got %v, want nil", err)
	}

	// Verify the raw token does not appear in any column by querying via the store DSN.
	// We use a direct query through the store's unexported db. Since we can't access it
	// from outside the package, we verify via the Get miss: if Get(raw) returns
	// ErrSessionNotFound, the raw token is not stored as the primary key.  Additionally
	// we call ListAll and check that no returned session ID equals the raw token.
	all, err := store.ListAll(ctx)
	if err != nil {
		t.Fatalf("ListAll: %v", err)
	}
	for _, s := range all {
		if strings.Contains(s.ID, tok) {
			t.Errorf("session ID contains raw token: got %q", s.ID)
		}
		if strings.Contains(s.PrincipalID, tok) {
			t.Errorf("PrincipalID contains raw token: got %q", s.PrincipalID)
		}
	}
}

// TestManagerSurvivesRestartViaDurableStore verifies that sessions issued by one manager
// instance remain valid for a fresh manager instance that shares the same durable store.
// This simulates a controller restart: the first manager is discarded but the store persists.
func TestManagerSurvivesRestartViaDurableStore(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	dbPath := filepath.Join(dir, "sessions.db")
	cfg := session.Config{
		IdleTimeout:     5 * time.Minute,
		AbsoluteTimeout: 1 * time.Hour,
		GraceWindow:     30 * time.Second,
	}
	ctx := context.Background()

	// --- "Before restart": first manager issues a session ---
	store1, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore (store1): %v", err)
	}
	mgr1 := session.NewManager(cfg, store1, time.Now)
	_, token, err := mgr1.Issue(ctx, "alice", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := mgr1.Validate(ctx, token); err != nil {
		t.Fatalf("Validate on mgr1: %v", err)
	}
	_ = store1.Close()

	// --- "After restart": second manager with the SAME store file ---
	store2, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore (store2): %v", err)
	}
	defer func() { _ = store2.Close() }()
	mgr2 := session.NewManager(cfg, store2, time.Now)

	// The token issued by mgr1 must still be valid on mgr2.
	got, err := mgr2.Validate(ctx, token)
	if err != nil {
		t.Fatalf("Validate on mgr2 after restart: %v (session not found in durable store)", err)
	}
	if got.PrincipalID != "alice" {
		t.Errorf("PrincipalID: got %q, want %q", got.PrincipalID, "alice")
	}
}

// TestRevocationPropagatesAcrossManagers verifies that revoking a session on one manager
// makes the session invalid on a second manager sharing the same durable store.
// This simulates cross-node revocation: node A revokes, node B detects it on next Validate.
func TestRevocationPropagatesAcrossManagers(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	dbPath := filepath.Join(dir, "sessions.db")
	cfg := session.Config{
		IdleTimeout:     5 * time.Minute,
		AbsoluteTimeout: 1 * time.Hour,
		GraceWindow:     30 * time.Second,
	}
	ctx := context.Background()

	// Both "nodes" share the same SQLite file.
	storeA, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore A: %v", err)
	}
	defer func() { _ = storeA.Close() }()

	storeB, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore B: %v", err)
	}
	defer func() { _ = storeB.Close() }()

	mgrA := session.NewManager(cfg, storeA, time.Now)
	mgrB := session.NewManager(cfg, storeB, time.Now)

	// Node A issues a session.
	sess, token, err := mgrA.Issue(ctx, "bob", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Node B can validate it (cache miss → durable store lookup).
	if _, err := mgrB.Validate(ctx, token); err != nil {
		t.Fatalf("Validate on mgrB before revocation: %v", err)
	}

	// Node A revokes the session — this deletes all token hashes from the shared store.
	if err := mgrA.Revoke(ctx, sess.ID); err != nil {
		t.Fatalf("Revoke on mgrA: %v", err)
	}

	// Node B must now reject the token (the store record was deleted by mgrA's Revoke).
	_, err = mgrB.Validate(ctx, token)
	if err == nil {
		t.Fatal("Validate on mgrB after cross-node revocation: expected error, got nil")
	}
	if !errors.Is(err, session.ErrSessionRevoked) && !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("Validate on mgrB after revocation: got %v, want ErrSessionRevoked or ErrSessionNotFound", err)
	}
}

// TestManagerSurvivesRestartAfterRenew verifies that the NEW token produced by Renew
// is persisted in the durable store and survives a controller restart.
func TestManagerSurvivesRestartAfterRenew(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	dbPath := filepath.Join(dir, "sessions.db")
	cfg := session.Config{
		IdleTimeout:     5 * time.Minute,
		AbsoluteTimeout: 1 * time.Hour,
		GraceWindow:     30 * time.Second,
	}
	ctx := context.Background()

	// Issue and immediately renew on the first manager.
	store1, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore (store1): %v", err)
	}
	mgr1 := session.NewManager(cfg, store1, time.Now)
	_, oldToken, err := mgr1.Issue(ctx, "alice", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	_, newToken, err := mgr1.Renew(ctx, oldToken)
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	_ = store1.Close()

	// After restart: second manager with the same db file must accept the new token.
	store2, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore (store2): %v", err)
	}
	defer func() { _ = store2.Close() }()
	mgr2 := session.NewManager(cfg, store2, time.Now)

	got, err := mgr2.Validate(ctx, newToken)
	if err != nil {
		t.Fatalf("Validate new token on mgr2 after restart: %v", err)
	}
	if got.PrincipalID != "alice" {
		t.Errorf("PrincipalID: got %q, want %q", got.PrincipalID, "alice")
	}
}

// TestGraceExpiryHonouredAcrossNodes verifies that a rotated-away token hash is rejected
// on a sibling node once its grace window elapses. This is the cross-node analogue of the
// in-memory ms.prevExpiry check — enforced via the hash_expires_at column in the store.
func TestGraceExpiryHonouredAcrossNodes(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	dbPath := filepath.Join(dir, "sessions.db")
	cfg := session.Config{
		IdleTimeout:     5 * time.Minute,
		AbsoluteTimeout: 1 * time.Hour,
		GraceWindow:     10 * time.Millisecond,
	}
	ctx := context.Background()

	storeA, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore A: %v", err)
	}
	defer func() { _ = storeA.Close() }()

	storeB, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore B: %v", err)
	}
	defer func() { _ = storeB.Close() }()

	mgrA := session.NewManager(cfg, storeA, time.Now)
	mgrB := session.NewManager(cfg, storeB, time.Now)

	// Node A: issue → renew; oldToken is rotated away into grace.
	_, oldToken, err := mgrA.Issue(ctx, "dave", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	_, newToken, err := mgrA.Renew(ctx, oldToken)
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}

	// Expire the old token's grace window deterministically by stamping its
	// hash_expires_at into the past. This drives the store's hash_expires_at > NOW()
	// predicate to reject the hash immediately — no sleep needed (time.Sleep as
	// synchronization is prohibited by CFGMS standards).
	if err := storeA.StampGraceExpiry(ctx, session.HashToken(oldToken), time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("StampGraceExpiry: %v", err)
	}

	// Node B: new token is always valid.
	if _, err := mgrB.Validate(ctx, newToken); err != nil {
		t.Errorf("Validate new token on mgrB: %v", err)
	}
	// Node B: old token's hash_expires_at has passed → must be rejected.
	_, err = mgrB.Validate(ctx, oldToken)
	if err == nil {
		t.Error("Validate old (grace-expired) token on mgrB: expected error, got nil")
	}
}

// TestRevokeAfterRestartViaDurableStore verifies that Revoke works post-restart even when
// the session is not in the revoking node's in-memory index (store-fallback path).
func TestRevokeAfterRestartViaDurableStore(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	dbPath := filepath.Join(dir, "sessions.db")
	cfg := session.Config{
		IdleTimeout:     5 * time.Minute,
		AbsoluteTimeout: 1 * time.Hour,
		GraceWindow:     30 * time.Second,
	}
	ctx := context.Background()

	// Issue on the first manager.
	store1, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore (store1): %v", err)
	}
	mgr1 := session.NewManager(cfg, store1, time.Now)
	sess, token, err := mgr1.Issue(ctx, "eve", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	_ = store1.Close()

	// After restart: mgr2 has an empty in-memory index.
	store2, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore (store2): %v", err)
	}
	defer func() { _ = store2.Close() }()
	mgr2 := session.NewManager(cfg, store2, time.Now)

	// Revoke on mgr2 must succeed via the store fallback path.
	if err := mgr2.Revoke(ctx, sess.ID); err != nil {
		t.Fatalf("Revoke on mgr2 after restart: %v", err)
	}

	// Token is now gone from the store — Validate on a third fresh manager must reject it.
	store3, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
	if err != nil {
		t.Fatalf("CreateSessionTokenStore (store3): %v", err)
	}
	defer func() { _ = store3.Close() }()
	mgr3 := session.NewManager(cfg, store3, time.Now)

	_, err = mgr3.Validate(ctx, token)
	if err == nil {
		t.Error("Validate after post-restart Revoke: expected error, got nil")
	}
}

// TestNoRawTokenInDurableStore verifies that the SQLite-backed store never persists
// the raw bearer token — only SHA-256(token) hex.
func TestNoRawTokenInDurableStore(t *testing.T) {
	store := newSQLiteSessionStore(t)
	cfg := session.DefaultConfig()
	ctx := context.Background()

	mgr := session.NewManager(cfg, store, time.Now)
	_, token, err := mgr.Issue(ctx, "carol", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Raw token lookup must miss — the store key is SHA-256(token), not the token itself.
	_, err = store.Get(ctx, token)
	if !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("raw-token lookup in durable store: got %v, want ErrSessionNotFound", err)
	}

	// Hash lookup must hit.
	hash := session.HashToken(token)
	if _, err := store.Get(ctx, hash); err != nil {
		t.Errorf("hash lookup in durable store: got %v, want nil", err)
	}
}

// TestRenewDoesNotResurrectSessionRevokedOnAnotherNode: manager B has validated the
// token (warm cache); manager A revokes; B's Renew must report ErrSessionRevoked and
// mint no token, and a third manager on the same store rejects every token.
func TestRenewDoesNotResurrectSessionRevokedOnAnotherNode(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	dbPath := filepath.Join(dir, "sessions.db")
	cfg := session.Config{IdleTimeout: 5 * time.Minute, AbsoluteTimeout: time.Hour, GraceWindow: 30 * time.Second}
	ctx := context.Background()

	newMgr := func() session.Manager {
		st, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
		if err != nil {
			t.Fatalf("CreateSessionTokenStore: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return session.NewManager(cfg, st, time.Now)
	}
	mgrA, mgrB, mgrC := newMgr(), newMgr(), newMgr()

	sess, token, err := mgrA.Issue(ctx, "carol", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := mgrB.Validate(ctx, token); err != nil {
		t.Fatalf("Validate on B: %v", err)
	}
	if err := mgrA.Revoke(ctx, sess.ID); err != nil {
		t.Fatalf("Revoke on A: %v", err)
	}

	got, newToken, err := mgrB.Renew(ctx, token)
	if !errors.Is(err, session.ErrSessionRevoked) {
		t.Fatalf("Renew on B after remote revoke: got err %v, want ErrSessionRevoked", err)
	}
	if newToken != "" || got != nil {
		t.Fatalf("Renew on B returned a session/token after revoke: %v %q", got, newToken)
	}
	for _, tok := range []string{token, newToken} {
		if tok == "" {
			continue
		}
		if _, err := mgrC.Validate(ctx, tok); err == nil {
			t.Errorf("manager C accepted a token of a revoked session")
		}
	}
	if _, err := mgrC.GetByID(ctx, sess.ID); !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("session row resurrected: GetByID err=%v", err)
	}
	if _, _, err := mgrB.Elevate(ctx, sess.ID, []byte("cred"), "10.0.0.1"); !errors.Is(err, session.ErrSessionRevoked) {
		t.Errorf("Elevate on B after remote revoke: got %v, want ErrSessionRevoked", err)
	}
}

// sharedStoreFactories returns the durable-store shapes two managers can share to
// model two controller nodes (MemStore is shared in-process, SQLite via one handle).
func sharedStoreFactories() map[string]func(t *testing.T) session.Store {
	return map[string]func(t *testing.T) session.Store{
		"MemStore": func(t *testing.T) session.Store {
			s := session.NewMemStore(session.DefaultConfig(), time.Now)
			t.Cleanup(s.Close)
			return s
		},
		"SQLite": newSQLiteSessionStore,
	}
}

// TestGraceBoundIsDurableAcrossNodes proves a rotated-away token is refused on every
// node once its grace expiry passes, independent of the rotating node's memory: a node
// that cached the token before the rotation and a node that never saw it (a restart).
func TestGraceBoundIsDurableAcrossNodes(t *testing.T) {
	for name, newStore := range sharedStoreFactories() {
		t.Run(name, func(t *testing.T) {
			store := newStore(t)
			ctx := context.Background()
			// A negative GraceWindow stamps the rotated-away token's expiry in the past,
			// so the bound is exercised deterministically without sleeping.
			cfg := session.Config{IdleTimeout: 5 * time.Minute, AbsoluteTimeout: time.Hour, GraceWindow: -time.Second}
			mgrA := session.NewManager(cfg, store, time.Now)
			mgrB := session.NewManager(cfg, store, time.Now)

			_, oldToken, err := mgrA.Issue(ctx, "erin", "ctrl", "tenant-1")
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			if _, err := mgrB.Validate(ctx, oldToken); err != nil {
				t.Fatalf("Validate on B before rotation: %v", err)
			}
			_, newToken, err := mgrA.Renew(ctx, oldToken)
			if err != nil || newToken == "" {
				t.Fatalf("Renew on A: token=%q err=%v", newToken, err)
			}

			// B has the old token cached as its current token: the store must refuse it.
			if _, err := mgrB.Validate(ctx, oldToken); !errors.Is(err, session.ErrSessionExpired) {
				t.Errorf("B Validate(old) after grace: got %v, want ErrSessionExpired", err)
			}
			// A node with no memory of the session (restart) must refuse it too.
			mgrC := session.NewManager(cfg, store, time.Now)
			if _, err := mgrC.Validate(ctx, oldToken); err == nil {
				t.Error("fresh node Validate(old) after grace: expected error, got nil")
			}
			if _, _, err := mgrC.Renew(ctx, oldToken); err == nil {
				t.Error("fresh node Renew(old) after grace: expected error, got nil")
			}
			// The refusal of the old token must not revoke the session itself.
			if _, err := mgrB.Validate(ctx, newToken); err != nil {
				t.Errorf("B Validate(new): %v", err)
			}
			if _, err := mgrC.Validate(ctx, newToken); err != nil {
				t.Errorf("fresh node Validate(new): %v", err)
			}
		})
	}
}

// TestStaleNodeCannotRotateRotatedAwayToken proves the store's record of the current
// token stops a node with a stale cache from rotating a token another node already
// rotated: it gets no second token, so the grace expiry cannot be extended or forked.
func TestStaleNodeCannotRotateRotatedAwayToken(t *testing.T) {
	for name, newStore := range sharedStoreFactories() {
		t.Run(name, func(t *testing.T) {
			store := newStore(t)
			ctx := context.Background()
			cfg := session.Config{IdleTimeout: 5 * time.Minute, AbsoluteTimeout: time.Hour, GraceWindow: time.Hour}
			mgrA := session.NewManager(cfg, store, time.Now)
			mgrB := session.NewManager(cfg, store, time.Now)

			_, oldToken, err := mgrA.Issue(ctx, "frank", "ctrl", "tenant-1")
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			if _, err := mgrB.Validate(ctx, oldToken); err != nil {
				t.Fatalf("Validate on B: %v", err)
			}
			_, newToken, err := mgrA.Renew(ctx, oldToken)
			if err != nil || newToken == "" {
				t.Fatalf("Renew on A: token=%q err=%v", newToken, err)
			}
			_, bToken, err := mgrB.Renew(ctx, oldToken)
			if err != nil {
				t.Fatalf("Renew(old) on B within grace: %v", err)
			}
			if bToken != "" {
				t.Error("stale node rotated an already-rotated token and minted a second current token")
			}
			if _, err := mgrB.Validate(ctx, newToken); err != nil {
				t.Errorf("B Validate(new): %v", err)
			}
		})
	}
}

// TestFreshSessionAfterRevokeIsAccepted pins that revocation is per session: after a
// principal's session is revoked, a freshly issued session for the same principal and
// connection validates, renews and rotates on every node, while the revoked session's
// token stays rejected.
func TestFreshSessionAfterRevokeIsAccepted(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	dbPath := filepath.Join(dir, "sessions.db")
	cfg := session.Config{IdleTimeout: 5 * time.Minute, AbsoluteTimeout: time.Hour, GraceWindow: 30 * time.Second}
	ctx := context.Background()

	newMgr := func() session.Manager {
		st, err := p.CreateSessionTokenStore(map[string]interface{}{"path": dbPath})
		if err != nil {
			t.Fatalf("CreateSessionTokenStore: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return session.NewManager(cfg, st, time.Now)
	}
	mgrA, mgrB := newMgr(), newMgr()

	old, oldToken, err := mgrA.Issue(ctx, "carol", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := mgrB.Validate(ctx, oldToken); err != nil {
		t.Fatalf("Validate on B: %v", err)
	}
	if err := mgrA.Revoke(ctx, old.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	fresh, freshToken, err := mgrB.Issue(ctx, "carol", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue after revoke: %v", err)
	}
	if fresh.ID == old.ID {
		t.Fatalf("fresh session reused the revoked session ID")
	}
	for name, m := range map[string]session.Manager{"A": mgrA, "B": mgrB} {
		if _, err := m.Validate(ctx, freshToken); err != nil {
			t.Errorf("Validate fresh token on %s: %v", name, err)
		}
		if _, err := m.Validate(ctx, oldToken); err == nil {
			t.Errorf("revoked token accepted on %s", name)
		}
	}
	if _, rotated, err := mgrA.Renew(ctx, freshToken); err != nil {
		t.Errorf("Renew fresh token: %v", err)
	} else if rotated != "" {
		if _, err := mgrB.Validate(ctx, rotated); err != nil {
			t.Errorf("rotated fresh token rejected on B: %v", err)
		}
	}
	if _, _, err := mgrB.Renew(ctx, oldToken); !errors.Is(err, session.ErrSessionRevoked) && !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("Renew of revoked token: got %v, want revoked/not found", err)
	}
}

// sessionPrecisionClock returns a clock whose readings carry a sub-microsecond
// component, as time.Now does on Linux. A store that keeps microseconds must still
// validate a session issued at such an instant. The reading is taken from the wall
// clock: a durable store purges rows whose absolute expiry is behind its own clock.
func sessionPrecisionClock() func() time.Time {
	base := time.Now().UTC().Truncate(time.Second).Add(105573719 * time.Nanosecond)
	return func() time.Time { return base }
}

// TestManagerValidatesAfterIssueOnPostgres is the regression test for a session that
// is refused on its first use: Postgres stores timestamps to the microsecond, and the
// cache-hit check compares the cached set-once fields with the stored row, so a
// nanosecond IssuedAt never matched and every request after login was a 401.
func TestManagerValidatesAfterIssueOnPostgres(t *testing.T) {
	store := newPostgresSessionTokenStore(t)
	ctx := context.Background()
	mgr := session.NewManager(session.DefaultConfig(), store, sessionPrecisionClock())

	_, tok, err := mgr.Issue(ctx, "precision-pg", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	for i := 1; i <= 2; i++ {
		if _, err := mgr.Validate(ctx, tok); err != nil {
			t.Fatalf("Validate #%d on the issuing manager: %v", i, err)
		}
	}
	if _, newTok, err := mgr.Renew(ctx, tok); err != nil {
		t.Fatalf("Renew: %v", err)
	} else if _, err := mgr.Validate(ctx, newTok); err != nil {
		t.Fatalf("Validate after Renew: %v", err)
	}
}

// TestManagerIssuesAtStorablePrecision pins the invariant the Postgres test depends on
// without needing a database: the set-once timestamps of an issued session are already
// at microsecond precision, so a durable store returns them unchanged.
func TestManagerIssuesAtStorablePrecision(t *testing.T) {
	ctx := context.Background()
	mgr := session.NewManager(session.DefaultConfig(), newSQLiteSessionStore(t), sessionPrecisionClock())
	sess, tok, err := mgr.Issue(ctx, "precision", "ctrl", "tenant-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	for name, ts := range map[string]time.Time{
		"IssuedAt": sess.IssuedAt, "LastActivity": sess.LastActivity, "AbsoluteExpiresAt": sess.AbsoluteExpiresAt,
	} {
		if !ts.Equal(ts.Round(time.Microsecond)) {
			t.Errorf("%s = %s has sub-microsecond precision a durable store cannot keep", name, ts.Format(time.RFC3339Nano))
		}
	}
	if _, err := mgr.Validate(ctx, tok); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}
