// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
)

// thumbprint pads a short label to a 43-character base64url string, the shape of a
// real RFC 7638 SHA-256 thumbprint.
func thumbprint(label string) string {
	const pad = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	return (label + "-" + pad)[:43]
}

var (
	thumbA = thumbprint("device-a")
	thumbB = thumbprint("device-b")
)

func keyA() *session.KeyBinding {
	return &session.KeyBinding{Thumbprint: thumbA, Algorithm: session.KeyAlgorithmES256}
}

func keyBindingConfig(channel string) session.Config {
	return session.Config{
		IdleTimeout:     15 * time.Minute,
		AbsoluteTimeout: 8 * time.Hour,
		GraceWindow:     30 * time.Second,
		Channel:         channel,
	}
}

// keyEnv is a manager over a real MemStore with a fixed, advanceable clock.
type keyEnv struct {
	t     *testing.T
	clock *fakeClock
	store *session.MemStore
	mgr   session.Manager
	n     atomic.Int64
}

func newKeyEnv(t *testing.T, cfg session.Config) *keyEnv {
	t.Helper()
	clock := &fakeClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	store := session.NewMemStore(cfg, clock.Now)
	t.Cleanup(store.Close)
	return &keyEnv{t: t, clock: clock, store: store, mgr: session.NewManager(cfg, store, clock.Now)}
}

// another returns a second manager on the same store (a second controller node, or
// the other channel's manager) sharing the clock.
func (e *keyEnv) another(cfg session.Config) session.Manager {
	return session.NewManager(cfg, e.store, e.clock.Now)
}

// proof builds a fresh proof (new one-time ID) from key, valid for 60 seconds.
// The token is the session token the proof is made for.
func (e *keyEnv) proof(key session.KeyBinding, token string) *session.Proof {
	return e.proofWithID(key, fmt.Sprintf("jti-%d", e.n.Add(1)), token)
}

func (e *keyEnv) proofWithID(key session.KeyBinding, id, token string) *session.Proof {
	return session.NewProof(key, id, e.clock.Now().Add(60*time.Second), token)
}

func (e *keyEnv) ctx(p *session.Proof) context.Context {
	return session.WithProof(context.Background(), p)
}

func (e *keyEnv) issueBound(mgr session.Manager, key *session.KeyBinding) (*session.Session, string) {
	e.t.Helper()
	sess, tok, err := mgr.IssueWith(context.Background(), session.IssueParams{
		PrincipalID: "alice", ConnectionName: "ctrl", TenantID: "tenant-1", Key: key,
	})
	require.NoError(e.t, err)
	return sess, tok
}

func (e *keyEnv) storedLastActivity(token string) time.Time {
	e.t.Helper()
	row, err := e.store.Get(context.Background(), session.HashToken(token))
	require.NoError(e.t, err)
	return row.LastActivity
}

// reserveCountingStore decorates a real Store and counts ReserveProofID calls. When
// failNext is set the next call returns an error instead of reaching the store.
type reserveCountingStore struct {
	session.Store
	reserves atomic.Int32
	failNext atomic.Bool
}

func (s *reserveCountingStore) ReserveProofID(ctx context.Context, id string, exp time.Time) (bool, error) {
	s.reserves.Add(1)
	if s.failNext.CompareAndSwap(true, false) {
		return false, errors.New("store unavailable")
	}
	return s.Store.ReserveProofID(ctx, id, exp)
}

func TestKeyBinding_IssueAndValidate(t *testing.T) {
	t.Run("ValidatesWithMatchingProofAndMovesLastActivity", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		sess, tok := e.issueBound(e.mgr, keyA())
		require.Equal(t, thumbA, sess.KeyThumbprint)
		require.Equal(t, session.KeyAlgorithmES256, sess.KeyAlgorithm)

		e.clock.advance(2 * time.Minute)
		got, err := e.mgr.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
		require.NoError(t, err)
		require.True(t, got.LastActivity.After(sess.LastActivity), "LastActivity must move")
		require.Equal(t, thumbA, got.KeyThumbprint)
		require.Equal(t, session.KeyAlgorithmES256, got.KeyAlgorithm)
	})

	t.Run("WithoutProofIsRefusedByValidateAndRenewAndChangesNothing", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		sess, tok := e.issueBound(e.mgr, keyA())
		before := e.storedLastActivity(tok)

		e.clock.advance(2 * time.Minute)
		_, err := e.mgr.Validate(context.Background(), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
		_, newTok, err := e.mgr.Renew(context.Background(), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
		require.Empty(t, newTok)

		require.True(t, before.Equal(e.storedLastActivity(tok)), "store LastActivity must be unchanged")
		// The token is still the current one: a Renew with a proof rotates and hands
		// back a new token (a prior-token Renew would return an empty one).
		renewed, newTok, err := e.mgr.Renew(e.ctx(e.proof(*keyA(), tok)), tok)
		require.NoError(t, err)
		require.NotEmpty(t, newTok, "no rotation may have happened before")
		require.Equal(t, sess.ID, renewed.ID)
	})

	t.Run("ProofFromAnotherKeyOrAnotherAlgorithmIsRefused", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, tok := e.issueBound(e.mgr, keyA())

		_, err := e.mgr.Validate(e.ctx(e.proof(session.KeyBinding{Thumbprint: thumbB, Algorithm: session.KeyAlgorithmES256}, tok)), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "other thumbprint")
		_, err = e.mgr.Validate(e.ctx(e.proof(session.KeyBinding{Thumbprint: thumbA, Algorithm: session.KeyAlgorithmES384}, tok)), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "other algorithm")
		// Neither refusal spent anything: the real key still works.
		_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
		require.NoError(t, err)
	})
}

func TestKeyBinding_ProofIsSpentOnce(t *testing.T) {
	t.Run("OneProofObjectServesValidateThenRenew", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, tok := e.issueBound(e.mgr, keyA())
		ctx := e.ctx(e.proof(*keyA(), tok))
		_, err := e.mgr.Validate(ctx, tok)
		require.NoError(t, err)
		_, newTok, err := e.mgr.Renew(ctx, tok)
		require.NoError(t, err)
		require.NotEmpty(t, newTok)
	})

	t.Run("SecondProofObjectWithSameIdIsRefused", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, tok := e.issueBound(e.mgr, keyA())
		_, err := e.mgr.Validate(e.ctx(e.proofWithID(*keyA(), "jti-same", tok)), tok)
		require.NoError(t, err)
		_, err = e.mgr.Validate(e.ctx(e.proofWithID(*keyA(), "jti-same", tok)), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
	})

	t.Run("ReplayIsRefusedOnASecondNodeSharingTheStore", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, tok := e.issueBound(e.mgr, keyA())
		nodeB := e.another(keyBindingConfig("cli"))
		_, err := nodeB.Validate(e.ctx(e.proof(*keyA(), tok)), tok) // node B caches the session
		require.NoError(t, err)
		_, err = e.mgr.Validate(e.ctx(e.proofWithID(*keyA(), "jti-replay", tok)), tok)
		require.NoError(t, err)
		_, err = nodeB.Validate(e.ctx(e.proofWithID(*keyA(), "jti-replay", tok)), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
		nodeC := e.another(keyBindingConfig("cli")) // a node that has not cached it
		_, err = nodeC.Validate(e.ctx(e.proofWithID(*keyA(), "jti-replay", tok)), tok)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
		_, err = nodeB.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
		require.NoError(t, err, "a fresh ID is accepted on the second node")
	})

	t.Run("ReplayIsRefusedAcrossTheWebAndCliManagersOnOneStore", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		web := e.another(keyBindingConfig("web"))
		_, cliTok := e.issueBound(e.mgr, keyA())
		_, webTok := e.issueBound(web, keyA())

		_, err := e.mgr.Validate(e.ctx(e.proofWithID(*keyA(), "jti-x", cliTok)), cliTok)
		require.NoError(t, err)
		_, err = web.Validate(e.ctx(e.proofWithID(*keyA(), "jti-x", webTok)), webTok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "cli proof replayed on web")

		_, err = web.Validate(e.ctx(e.proofWithID(*keyA(), "jti-y", webTok)), webTok)
		require.NoError(t, err)
		_, err = e.mgr.Validate(e.ctx(e.proofWithID(*keyA(), "jti-y", cliTok)), cliTok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "web proof replayed on cli")
	})

	t.Run("ProofUsedAfterItsExpiryIsRefused", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, tok := e.issueBound(e.mgr, keyA())
		p := e.proof(*keyA(), tok)
		e.clock.advance(61 * time.Second)
		_, err := e.mgr.Validate(e.ctx(p), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
	})
}

func TestKeyBinding_KeyCarriesThroughLifecycle(t *testing.T) {
	t.Run("RenewKeepsTheKeyForBothTokens", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		sess, oldTok := e.issueBound(e.mgr, keyA())
		e.clock.advance(time.Minute)
		renewed, newTok, err := e.mgr.Renew(e.ctx(e.proof(*keyA(), oldTok)), oldTok)
		require.NoError(t, err)
		require.NotEmpty(t, newTok)
		require.Equal(t, thumbA, renewed.KeyThumbprint)
		require.Equal(t, session.KeyAlgorithmES256, renewed.KeyAlgorithm)

		byID, err := e.mgr.GetByID(context.Background(), sess.ID)
		require.NoError(t, err)
		require.Equal(t, thumbA, byID.KeyThumbprint)
		require.Equal(t, session.KeyAlgorithmES256, byID.KeyAlgorithm)

		_, err = e.mgr.Validate(context.Background(), newTok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "renewed token without proof")
		_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), newTok)), newTok)
		require.NoError(t, err, "renewed token with proof")

		_, err = e.mgr.Validate(context.Background(), oldTok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "prior token in grace without proof")
		_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), oldTok)), oldTok)
		require.NoError(t, err, "prior token in grace with proof")
	})

	t.Run("ElevateKeepsTheKey", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		sess, tok := e.issueBound(e.mgr, keyA())
		elevated, newTok, err := e.mgr.Elevate(context.Background(), sess.ID, []byte{1, 2, 3}, "198.51.100.7")
		require.NoError(t, err)
		require.NotEmpty(t, newTok)
		require.Equal(t, sess.KeyThumbprint, elevated.KeyThumbprint)
		require.Equal(t, sess.KeyAlgorithm, elevated.KeyAlgorithm)

		_, err = e.mgr.Validate(context.Background(), newTok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
		got, err := e.mgr.Validate(e.ctx(e.proof(*keyA(), newTok)), newTok)
		require.NoError(t, err)
		require.Equal(t, thumbA, got.KeyThumbprint)
		_, err = e.mgr.Validate(context.Background(), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "pre-elevation token is bound too")
	})

	t.Run("BindCSRFTokenHashKeepsTheKey", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		sess, tok := e.issueBound(e.mgr, keyA())
		require.NoError(t, e.mgr.BindCSRFTokenHash(context.Background(), sess.ID, "csrf-hash"))
		got, err := e.mgr.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
		require.NoError(t, err)
		require.Equal(t, "csrf-hash", got.CSRFTokenHash)
		require.Equal(t, thumbA, got.KeyThumbprint)
		require.Equal(t, session.KeyAlgorithmES256, got.KeyAlgorithm)
		row, err := e.store.GetByID(context.Background(), sess.ID)
		require.NoError(t, err)
		require.Equal(t, thumbA, row.KeyThumbprint)
	})
}

func TestKeyBinding_RequireKeyBinding(t *testing.T) {
	cfg := keyBindingConfig("cli")
	cfg.RequireKeyBinding = true

	t.Run("IssuanceWithoutAKeyIsRefusedAndStoresNothing", func(t *testing.T) {
		e := newKeyEnv(t, cfg)
		ctx := context.Background()
		_, _, err := e.mgr.Issue(ctx, "alice", "ctrl", "t")
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "Issue")
		_, _, err = e.mgr.IssueRootScoped(ctx, "alice", "ctrl", "t")
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "IssueRootScoped")
		_, _, err = e.mgr.IssueBound(ctx, "alice", "ctrl", "t", false, []byte{1}, []byte{2})
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "IssueBound")
		_, _, err = e.mgr.IssueWith(ctx, session.IssueParams{PrincipalID: "alice"})
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "IssueWith")
		all, err := e.store.ListAll(ctx)
		require.NoError(t, err)
		require.Empty(t, all)

		_, _, err = e.mgr.IssueWith(ctx, session.IssueParams{PrincipalID: "alice", Key: keyA()})
		require.NoError(t, err, "a key-bound issuance still works")
	})

	t.Run("StoredSessionWithNoKeyIsRefusedByValidateAndRenew", func(t *testing.T) {
		e := newKeyEnv(t, cfg)
		lax := e.another(keyBindingConfig("cli"))
		_, tok, err := lax.Issue(context.Background(), "alice", "ctrl", "t")
		require.NoError(t, err)
		// This manager never caches the session (it refuses it while loading it from
		// the store), so the client sees the unknown-token answer.
		_, err = e.mgr.Validate(context.Background(), tok)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
		_, _, err = e.mgr.Renew(context.Background(), tok)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
		// An unrelated proof does not help a session that has no key.
		_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
	})
}

func TestKeyBinding_Allowlist(t *testing.T) {
	t.Run("ManagerWithAnotherListRefusesTheSessionAndTheIssuance", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, tok := e.issueBound(e.mgr, keyA()) // ES256, allowed by the default list

		strict := keyBindingConfig("cli")
		strict.KeyAlgorithms = []string{session.KeyAlgorithmES384}
		b := e.another(strict)
		// B refuses the session while loading it, so the client sees an unknown token.
		_, err := b.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
		_, _, err = b.Renew(e.ctx(e.proof(*keyA(), tok)), tok)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
		_, _, err = b.IssueWith(context.Background(), session.IssueParams{PrincipalID: "alice", Key: keyA()})
		require.ErrorIs(t, err, session.ErrKeyAlgorithmNotAllowed)
		_, _, err = b.IssueWith(context.Background(), session.IssueParams{
			PrincipalID: "alice", Key: &session.KeyBinding{Thumbprint: thumbA, Algorithm: session.KeyAlgorithmES384},
		})
		require.NoError(t, err)
	})

	t.Run("UnknownAlgorithmIsNotAllowedOnADefaultManager", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		for _, alg := range []string{"RS256", "none", "", "es256"} {
			_, _, err := e.mgr.IssueWith(context.Background(), session.IssueParams{
				PrincipalID: "alice", Key: &session.KeyBinding{Thumbprint: thumbA, Algorithm: alg},
			})
			require.ErrorIs(t, err, session.ErrKeyAlgorithmNotAllowed, "alg %q", alg)
		}
		all, err := e.store.ListAll(context.Background())
		require.NoError(t, err)
		require.Empty(t, all)
	})

	t.Run("EmptyThumbprintIsRefusedAtIssuance", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, _, err := e.mgr.IssueWith(context.Background(), session.IssueParams{
			PrincipalID: "alice", Key: &session.KeyBinding{Algorithm: session.KeyAlgorithmES256},
		})
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
	})
}

func TestKeyBinding_SessionWithNoKey(t *testing.T) {
	t.Run("ValidatesWithoutAProofAndIgnoresAnUnrelatedOne", func(t *testing.T) {
		cfg := keyBindingConfig("cli")
		clock := &fakeClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
		counting := &reserveCountingStore{Store: session.NewMemStore(cfg, clock.Now)}
		mgr := session.NewManager(cfg, counting, clock.Now)
		_, tok, err := mgr.Issue(context.Background(), "alice", "ctrl", "t")
		require.NoError(t, err)

		_, err = mgr.Validate(context.Background(), tok)
		require.NoError(t, err)

		p := session.NewProof(*keyA(), "jti-unrelated", clock.Now().Add(time.Minute), "")
		_, err = mgr.Validate(session.WithProof(context.Background(), p), tok)
		require.NoError(t, err)
		require.EqualValues(t, 0, counting.reserves.Load(), "the unrelated proof must not be consumed")
		require.NoError(t, mgr.ConsumeProof(context.Background(), p), "it can still be consumed by its owner")
		require.EqualValues(t, 1, counting.reserves.Load())
	})
}

func TestKeyBinding_RevokedBoundSession(t *testing.T) {
	e := newKeyEnv(t, keyBindingConfig("cli"))
	sess, tok := e.issueBound(e.mgr, keyA())
	require.NoError(t, e.mgr.Revoke(context.Background(), sess.ID))

	_, err := e.mgr.Validate(context.Background(), tok)
	require.ErrorIs(t, err, session.ErrSessionProofInvalid, "no proof: the same answer as for a live session")
	require.NotErrorIs(t, err, session.ErrSessionRevoked)
	_, _, err = e.mgr.Renew(context.Background(), tok)
	require.ErrorIs(t, err, session.ErrSessionProofInvalid)

	_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
	require.ErrorIs(t, err, session.ErrSessionRevoked)
	_, _, err = e.mgr.Renew(e.ctx(e.proof(*keyA(), tok)), tok)
	require.ErrorIs(t, err, session.ErrSessionRevoked)
}

func TestKeyBinding_ExpiredBoundSessionWithoutProofLooksLikeAnyOther(t *testing.T) {
	e := newKeyEnv(t, keyBindingConfig("cli"))
	_, tok := e.issueBound(e.mgr, keyA())
	e.clock.advance(9 * time.Hour)
	_, err := e.mgr.Validate(context.Background(), tok)
	require.ErrorIs(t, err, session.ErrSessionProofInvalid)
	_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
	require.ErrorIs(t, err, session.ErrSessionExpired)
}

func TestConsumeProof(t *testing.T) {
	newCounting := func(t *testing.T) (session.Manager, *reserveCountingStore, *fakeClock) {
		t.Helper()
		cfg := keyBindingConfig("cli")
		clock := &fakeClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
		mem := session.NewMemStore(cfg, clock.Now)
		t.Cleanup(mem.Close)
		counting := &reserveCountingStore{Store: mem}
		return session.NewManager(cfg, counting, clock.Now), counting, clock
	}
	ctx := context.Background()

	t.Run("NilAndEmptyProofsAreInvalid", func(t *testing.T) {
		mgr, counting, clock := newCounting(t)
		exp := clock.Now().Add(time.Minute)
		require.ErrorIs(t, mgr.ConsumeProof(ctx, nil), session.ErrSessionProofInvalid)
		require.ErrorIs(t, mgr.ConsumeProof(ctx, session.NewProof(*keyA(), "", exp, "")), session.ErrSessionProofInvalid)
		require.ErrorIs(t, mgr.ConsumeProof(ctx, session.NewProof(session.KeyBinding{Algorithm: "ES256"}, "jti", exp, "")), session.ErrSessionProofInvalid)
		require.EqualValues(t, 0, counting.reserves.Load())
	})

	t.Run("TheSameObjectTwiceWritesOnce", func(t *testing.T) {
		mgr, counting, clock := newCounting(t)
		p := session.NewProof(*keyA(), "jti-1", clock.Now().Add(time.Minute), "")
		require.NoError(t, mgr.ConsumeProof(ctx, p))
		require.NoError(t, mgr.ConsumeProof(ctx, p))
		require.EqualValues(t, 1, counting.reserves.Load())
	})

	t.Run("TwoObjectsWithTheSameKeyAndIdSecondIsRefused", func(t *testing.T) {
		mgr, _, clock := newCounting(t)
		exp := clock.Now().Add(time.Minute)
		require.NoError(t, mgr.ConsumeProof(ctx, session.NewProof(*keyA(), "jti-1", exp, "")))
		require.ErrorIs(t, mgr.ConsumeProof(ctx, session.NewProof(*keyA(), "jti-1", exp, "")), session.ErrSessionProofInvalid)
	})

	t.Run("TheSameIdUnderTwoKeysIsAcceptedForBoth", func(t *testing.T) {
		mgr, _, clock := newCounting(t)
		exp := clock.Now().Add(time.Minute)
		require.NoError(t, mgr.ConsumeProof(ctx, session.NewProof(*keyA(), "jti-1", exp, "")))
		other := session.KeyBinding{Thumbprint: thumbB, Algorithm: session.KeyAlgorithmES256}
		require.NoError(t, mgr.ConsumeProof(ctx, session.NewProof(other, "jti-1", exp, "")))
	})

	t.Run("AnExpiredProofIsInvalidAndNotRecorded", func(t *testing.T) {
		mgr, counting, clock := newCounting(t)
		p := session.NewProof(*keyA(), "jti-1", clock.Now().Add(time.Minute), "")
		clock.advance(2 * time.Minute)
		require.ErrorIs(t, mgr.ConsumeProof(ctx, p), session.ErrSessionProofInvalid)
		require.EqualValues(t, 0, counting.reserves.Load())
	})

	t.Run("AStoreErrorFailsClosedAndLeavesTheProofUnspent", func(t *testing.T) {
		mgr, counting, clock := newCounting(t)
		p := session.NewProof(*keyA(), "jti-1", clock.Now().Add(time.Minute), "")
		counting.failNext.Store(true)
		err := mgr.ConsumeProof(ctx, p)
		require.Error(t, err)
		require.NotErrorIs(t, err, session.ErrSessionProofInvalid)
		require.NoError(t, mgr.ConsumeProof(ctx, p), "the proof was not marked consumed by the failure")
		require.EqualValues(t, 2, counting.reserves.Load(), "the second call reached the store")
	})

	t.Run("ValidateReturnsTheStoreErrorForABoundSession", func(t *testing.T) {
		mgr, counting, clock := newCounting(t)
		_, tok, err := mgr.IssueWith(ctx, session.IssueParams{PrincipalID: "alice", Key: keyA()})
		require.NoError(t, err)
		counting.failNext.Store(true)
		p := session.NewProof(*keyA(), "jti-1", clock.Now().Add(time.Minute), tok)
		_, err = mgr.Validate(session.WithProof(ctx, p), tok)
		require.Error(t, err)
		require.NotErrorIs(t, err, session.ErrSessionProofInvalid)
	})
}

// alteredKeyStore stands for a row changed outside the manager (another writer in
// the database): once set, Get returns the row with another key thumbprint.
type alteredKeyStore struct {
	session.Store
	altered atomic.Bool
}

func (s *alteredKeyStore) Get(ctx context.Context, hash string) (*session.Session, error) {
	row, err := s.Store.Get(ctx, hash)
	if err == nil && s.altered.Load() {
		cp := *row
		cp.KeyThumbprint = thumbB
		return &cp, nil
	}
	return row, err
}

func TestKeyBinding_CachedSessionWhoseStoredKeyChangedIsNotTheSameSession(t *testing.T) {
	e := newKeyEnv(t, keyBindingConfig("cli"))
	_, tok := e.issueBound(e.mgr, keyA())
	deco := &alteredKeyStore{Store: e.store}
	nodeB := session.NewManager(keyBindingConfig("cli"), deco, e.clock.Now)
	_, err := nodeB.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
	require.NoError(t, err, "node B now has the session cached")

	deco.altered.Store(true)
	_, err = nodeB.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
	require.ErrorIs(t, err, session.ErrSessionNotFound)
}
