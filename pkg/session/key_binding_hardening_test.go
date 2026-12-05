// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
)

func TestKeyBinding_ClockSkewBetweenManagerAndStore(t *testing.T) {
	setup := func(t *testing.T) (session.Manager, *fakeClock, string) {
		t.Helper()
		cfg := keyBindingConfig("cli")
		mgrClock := &fakeClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
		storeClock := &fakeClock{t: mgrClock.Now().Add(5 * time.Second)}
		store := session.NewMemStore(cfg, storeClock.Now)
		t.Cleanup(store.Close)
		mgr := session.NewManager(cfg, store, mgrClock.Now)
		_, tok, err := mgr.IssueWith(context.Background(), session.IssueParams{PrincipalID: "alice", Key: keyA()})
		require.NoError(t, err)
		return mgr, mgrClock, tok
	}

	t.Run("ProofTheStoreSeesAsExpiredIsRefusedEveryTime", func(t *testing.T) {
		mgr, clock, tok := setup(t)
		for i := 0; i < 2; i++ {
			p := session.NewProof(*keyA(), "jti-short", clock.Now().Add(3*time.Second), tok)
			_, err := mgr.Validate(session.WithProof(context.Background(), p), tok)
			require.ErrorIs(t, err, session.ErrSessionProofInvalid, "attempt %d", i+1)
		}
	})

	t.Run("ProofWithRoomValidatesOnceOnly", func(t *testing.T) {
		mgr, clock, tok := setup(t)
		mk := func() context.Context {
			return session.WithProof(context.Background(), session.NewProof(*keyA(), "jti-long", clock.Now().Add(30*time.Second), tok))
		}
		_, err := mgr.Validate(mk(), tok)
		require.NoError(t, err)
		_, err = mgr.Validate(mk(), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
	})
}

func TestKeyBinding_ConsumedProofDoesNotOutliveItsExpiry(t *testing.T) {
	e := newKeyEnv(t, keyBindingConfig("cli"))
	_, tok := e.issueBound(e.mgr, keyA())
	ctx := e.ctx(e.proof(*keyA(), tok))
	_, err := e.mgr.Validate(ctx, tok)
	require.NoError(t, err)
	e.clock.advance(61 * time.Second)
	_, err = e.mgr.Validate(ctx, tok)
	require.ErrorIs(t, err, session.ErrSessionProofInvalid)
}

func TestKeyBinding_ProofIsTiedToItsToken(t *testing.T) {
	t.Run("ProofForSessionAIsRefusedForSessionBAndAcceptedForA", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, tokA := e.issueBound(e.mgr, keyA())
		_, tokB := e.issueBound(e.mgr, keyA())
		p := e.proof(*keyA(), tokA)
		_, err := e.mgr.Validate(e.ctx(p), tokB)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
		_, _, err = e.mgr.Renew(e.ctx(p), tokB)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
		_, err = e.mgr.Validate(e.ctx(p), tokA)
		require.NoError(t, err, "the refusals did not spend the proof")
	})

	t.Run("ProofMadeWithNoTokenIsRefusedForAnyKeyedSession", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, tok := e.issueBound(e.mgr, keyA())
		_, err := e.mgr.Validate(e.ctx(e.proof(*keyA(), "")), tok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid)
	})

	t.Run("ProofForTheOldTokenServesOnlyTheOldTokenAfterRenew", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		_, oldTok := e.issueBound(e.mgr, keyA())
		_, newTok, err := e.mgr.Renew(e.ctx(e.proof(*keyA(), oldTok)), oldTok)
		require.NoError(t, err)
		_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), oldTok)), oldTok)
		require.NoError(t, err, "old token inside the grace window")
		_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), oldTok)), newTok)
		require.ErrorIs(t, err, session.ErrSessionProofInvalid, "proof for the old token on the new token")
		_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), newTok)), newTok)
		require.NoError(t, err)
	})
}

func TestKeyBinding_RefusedRequestLeavesNoStateOnTheNode(t *testing.T) {
	e := newKeyEnv(t, keyBindingConfig("cli"))
	ctx := context.Background()
	sess, tok := e.issueBound(e.mgr, keyA())
	nodeB := e.another(keyBindingConfig("cli"))
	wrongKey := session.KeyBinding{Thumbprint: thumbB, Algorithm: session.KeyAlgorithmES256}

	_, err := nodeB.Validate(ctx, "not-a-token")
	require.ErrorIs(t, err, session.ErrSessionNotFound, "unknown token")
	_, err = nodeB.Validate(ctx, tok)
	require.ErrorIs(t, err, session.ErrSessionNotFound, "keyed token, no proof, not cached")
	_, err = nodeB.Validate(e.ctx(e.proof(wrongKey, tok)), tok)
	require.ErrorIs(t, err, session.ErrSessionNotFound, "wrong key")
	_, err = nodeB.Validate(e.ctx(e.proof(*keyA(), "some-other-token")), tok)
	require.ErrorIs(t, err, session.ErrSessionNotFound, "proof for another token")

	_, _, err = nodeB.Elevate(ctx, sess.ID, []byte("cred"), "198.51.100.7")
	require.ErrorIs(t, err, session.ErrSessionNotFound, "Elevate must not see the refused session")
	require.ErrorIs(t, nodeB.BindCSRFTokenHash(ctx, sess.ID, "csrf"), session.ErrSessionNotFound)

	_, err = e.mgr.Validate(ctx, tok)
	require.ErrorIs(t, err, session.ErrSessionProofInvalid, "cached on node A, no proof")

	_, err = nodeB.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
	require.NoError(t, err)
	_, _, err = nodeB.Elevate(ctx, sess.ID, []byte("cred"), "198.51.100.7")
	require.NoError(t, err, "after a good proof the node knows the session")
}

func TestKeyBinding_RevokedSessionAnswersByCacheState(t *testing.T) {
	e := newKeyEnv(t, keyBindingConfig("cli"))
	ctx := context.Background()
	sess, tok := e.issueBound(e.mgr, keyA())
	nodeB := e.another(keyBindingConfig("cli"))
	require.NoError(t, e.mgr.Revoke(ctx, sess.ID))

	_, err := e.mgr.Validate(ctx, tok)
	require.ErrorIs(t, err, session.ErrSessionProofInvalid, "cached node, no proof")
	_, err = nodeB.Validate(ctx, tok)
	require.ErrorIs(t, err, session.ErrSessionNotFound, "node that never cached it, no proof")
	_, err = nodeB.Validate(e.ctx(e.proof(*keyA(), tok)), tok)
	require.ErrorIs(t, err, session.ErrSessionNotFound, "node that never cached it, with proof")
}

func TestKeyBinding_Allowlist_UnknownNamesAndThumbprintShape(t *testing.T) {
	issue := func(mgr session.Manager, thumb, alg string) error {
		_, _, err := mgr.IssueWith(context.Background(), session.IssueParams{
			PrincipalID: "alice", Key: &session.KeyBinding{Thumbprint: thumb, Algorithm: alg},
		})
		return err
	}

	t.Run("ListOfOnlyUnknownNamesAllowsNothing", func(t *testing.T) {
		cfg := keyBindingConfig("cli")
		cfg.KeyAlgorithms = []string{"", "none"}
		e := newKeyEnv(t, cfg)
		for _, alg := range []string{"", "none", session.KeyAlgorithmES256, session.KeyAlgorithmES384} {
			require.ErrorIs(t, issue(e.mgr, thumbA, alg), session.ErrKeyAlgorithmNotAllowed, "alg %q", alg)
		}
	})

	t.Run("UnknownNamesAreIgnoredAndKnownOnesStay", func(t *testing.T) {
		cfg := keyBindingConfig("cli")
		cfg.KeyAlgorithms = []string{"none", session.KeyAlgorithmES384}
		e := newKeyEnv(t, cfg)
		require.NoError(t, issue(e.mgr, thumbA, session.KeyAlgorithmES384))
		require.ErrorIs(t, issue(e.mgr, thumbA, session.KeyAlgorithmES256), session.ErrKeyAlgorithmNotAllowed)
		require.ErrorIs(t, issue(e.mgr, thumbA, "none"), session.ErrKeyAlgorithmNotAllowed)
	})

	t.Run("ThumbprintMustBe43Base64urlCharacters", func(t *testing.T) {
		e := newKeyEnv(t, keyBindingConfig("cli"))
		require.NoError(t, issue(e.mgr, thumbprint("ok-_"), session.KeyAlgorithmES256))
		for name, thumb := range map[string]string{
			"42 characters": thumbA[:42],
			"44 characters": thumbA + "a",
			"plus sign":     thumbA[:42] + "+",
			"slash":         thumbA[:42] + "/",
			"padding":       thumbA[:42] + "=",
			"empty":         "",
		} {
			require.ErrorIs(t, issue(e.mgr, thumb, session.KeyAlgorithmES256), session.ErrSessionProofInvalid, name)
		}
		all, err := e.store.ListAll(context.Background())
		require.NoError(t, err)
		require.Len(t, all, 1, "only the valid issuance was stored")
	})
}

func TestKeyBinding_ElevateUnderRequireKeyBindingKeepsTheKey(t *testing.T) {
	cfg := keyBindingConfig("cli")
	cfg.RequireKeyBinding = true
	e := newKeyEnv(t, cfg)
	sess, _ := e.issueBound(e.mgr, keyA())
	elevated, newTok, err := e.mgr.Elevate(context.Background(), sess.ID, []byte("cred"), "198.51.100.7")
	require.NoError(t, err)
	require.Equal(t, thumbA, elevated.KeyThumbprint)
	require.Equal(t, session.KeyAlgorithmES256, elevated.KeyAlgorithm)
	_, err = e.mgr.Validate(e.ctx(e.proof(*keyA(), newTok)), newTok)
	require.NoError(t, err)
}

func TestKeyBinding_TwoManagersReservingOneProofConcurrently(t *testing.T) {
	e := newKeyEnv(t, keyBindingConfig("cli"))
	_, tok := e.issueBound(e.mgr, keyA())
	nodeB := e.another(keyBindingConfig("cli"))
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("jti-race-%d", i)
		managers := []session.Manager{e.mgr, nodeB}
		results := make([]error, len(managers))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for j, mgr := range managers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, results[j] = mgr.Validate(e.ctx(e.proofWithID(*keyA(), id, tok)), tok)
			}()
		}
		close(start)
		wg.Wait()
		var ok int
		for _, err := range results {
			if err == nil {
				ok++
			} else {
				// The loser is refused with the proof error, or, on a node that had not
				// cached the session yet, with the unknown-token error.
				require.True(t, errors.Is(err, session.ErrSessionProofInvalid) || errors.Is(err, session.ErrSessionNotFound), "%v", err)
			}
		}
		require.Equal(t, 1, ok, "round %d: exactly one manager may spend the proof", i)
	}
}
