// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
)

// keyedTestSession returns a session that carries a device key.
func keyedTestSession(id string, cfg session.Config) *session.Session {
	sess := makeTestSession(id, cfg)
	sess.Channel = "cli"
	sess.KeyThumbprint = "thumb-" + id
	sess.KeyAlgorithm = session.KeyAlgorithmES256
	return sess
}

func requireKey(t *testing.T, got *session.Session, want *session.Session, where string) {
	t.Helper()
	require.Equal(t, want.KeyThumbprint, got.KeyThumbprint, "%s: KeyThumbprint", where)
	require.Equal(t, want.KeyAlgorithm, got.KeyAlgorithm, "%s: KeyAlgorithm", where)
}

// runKeyBindingStoreContract covers the device key columns and ReserveProofID for
// every Store implementation (ADR-014 Amendment 1, A1.3 and A1.6).
func runKeyBindingStoreContract(t *testing.T, store session.Store) {
	t.Helper()
	cfg := session.DefaultConfig()
	ctx := context.Background()

	t.Run("KeyFieldsRoundTripThroughEveryRead", func(t *testing.T) {
		sess := keyedTestSession("sc-key-roundtrip", cfg)
		h1 := session.HashToken(mustGenerateToken(t))
		h2 := session.HashToken(mustGenerateToken(t))
		require.NoError(t, store.Set(ctx, h1, sess))

		got, err := store.Get(ctx, h1)
		require.NoError(t, err)
		requireKey(t, got, sess, "Set+Get")

		require.NoError(t, store.Update(ctx, h1, sess))
		got, err = store.Get(ctx, h1)
		require.NoError(t, err)
		requireKey(t, got, sess, "Update+Get")

		require.NoError(t, store.Rotate(ctx, h1, h2, sess, time.Now().Add(time.Minute)))
		for name, h := range map[string]string{"prior row": h1, "new row": h2} {
			got, err = store.Get(ctx, h)
			require.NoError(t, err, name)
			requireKey(t, got, sess, "Rotate "+name)
		}

		got, err = store.GetByID(ctx, sess.ID)
		require.NoError(t, err)
		requireKey(t, got, sess, "GetByID")

		all, err := store.ListAll(ctx)
		require.NoError(t, err)
		var found bool
		for _, s := range all {
			if s.ID == sess.ID {
				found = true
				requireKey(t, s, sess, "ListAll")
			}
		}
		require.True(t, found, "session missing from ListAll")
	})

	t.Run("UpdateNeverChangesTheKeyOfAnExistingRow", func(t *testing.T) {
		sess := keyedTestSession("sc-key-immutable", cfg)
		h := session.HashToken(mustGenerateToken(t))
		require.NoError(t, store.Set(ctx, h, sess))

		changed := *sess
		changed.KeyThumbprint = "thumb-other-key"
		changed.KeyAlgorithm = session.KeyAlgorithmES384
		changed.LastActivity = sess.LastActivity.Add(time.Minute)
		require.NoError(t, store.Update(ctx, h, &changed))
		got, err := store.Get(ctx, h)
		require.NoError(t, err)
		requireKey(t, got, sess, "Update with another key")
		require.WithinDuration(t, changed.LastActivity, got.LastActivity, time.Millisecond, "the other fields are written")

		cleared := changed
		cleared.KeyThumbprint, cleared.KeyAlgorithm = "", ""
		require.NoError(t, store.Update(ctx, h, &cleared))
		got, err = store.Get(ctx, h)
		require.NoError(t, err)
		requireKey(t, got, sess, "Update with empty key fields")
	})

	t.Run("SessionWithNoKeyReadsBackEmptyKeyFields", func(t *testing.T) {
		sess := makeTestSession("sc-key-none", cfg)
		h := session.HashToken(mustGenerateToken(t))
		require.NoError(t, store.Set(ctx, h, sess))
		got, err := store.Get(ctx, h)
		require.NoError(t, err)
		require.Empty(t, got.KeyThumbprint)
		require.Empty(t, got.KeyAlgorithm)
	})

	t.Run("ReserveProofIDFirstTrueThenFalse", func(t *testing.T) {
		id := fmt.Sprintf("proof-%d", time.Now().UnixNano())
		exp := time.Now().Add(time.Minute)
		first, err := store.ReserveProofID(ctx, id, exp)
		require.NoError(t, err)
		require.True(t, first, "first reservation")
		second, err := store.ReserveProofID(ctx, id, exp)
		require.NoError(t, err)
		require.False(t, second, "second reservation of the same id")
		other, err := store.ReserveProofID(ctx, id+"-other", exp)
		require.NoError(t, err)
		require.True(t, other, "another id")
	})

	t.Run("ReserveProofIDPastExpiryIsRefusedAndNothingIsRecorded", func(t *testing.T) {
		id := fmt.Sprintf("proof-past-%d", time.Now().UnixNano())
		first, err := store.ReserveProofID(ctx, id, time.Now().Add(-time.Second))
		require.NoError(t, err)
		require.False(t, first, "an expiry in the past is refused")
		again, err := store.ReserveProofID(ctx, id, time.Now().Add(time.Minute))
		require.NoError(t, err)
		require.True(t, again, "nothing was recorded by the refused call")
	})

	t.Run("ReserveProofIDStillRecordedIdIsRefused", func(t *testing.T) {
		id := fmt.Sprintf("proof-live-%d", time.Now().UnixNano())
		first, err := store.ReserveProofID(ctx, id, time.Now().Add(10*time.Second))
		require.NoError(t, err)
		require.True(t, first)
		blocked, err := store.ReserveProofID(ctx, id, time.Now().Add(10*time.Second))
		require.NoError(t, err)
		require.False(t, blocked, "still inside the expiry")
	})

	t.Run("ReserveProofIDIsReservableAgainAfterItsExpiryPasses", func(t *testing.T) {
		id := fmt.Sprintf("proof-short-%d", time.Now().UnixNano())
		first, err := store.ReserveProofID(ctx, id, time.Now().Add(time.Second))
		require.NoError(t, err)
		require.True(t, first)
		require.Eventually(t, func() bool {
			// A NEW future expiry: an id can only be reserved again with one.
			ok, err := store.ReserveProofID(ctx, id, time.Now().Add(time.Minute))
			return err == nil && ok
		}, 10*time.Second, 50*time.Millisecond)
	})

	t.Run("ReserveProofIDWholeSecondExpiryIsReservableAgainAfterItPasses", func(t *testing.T) {
		// Production expiries are whole seconds.
		exp := time.Now().Add(2 * time.Second).Truncate(time.Second)
		if !exp.After(time.Now().Add(500 * time.Millisecond)) {
			exp = exp.Add(time.Second)
		}
		id := fmt.Sprintf("proof-whole-%d", time.Now().UnixNano())
		first, err := store.ReserveProofID(ctx, id, exp)
		require.NoError(t, err)
		require.True(t, first)
		require.Eventually(t, func() bool {
			ok, err := store.ReserveProofID(ctx, id, time.Now().Add(time.Minute))
			return err == nil && ok
		}, 10*time.Second, 50*time.Millisecond)
	})

	t.Run("ReserveProofIDRejectsEmptyId", func(t *testing.T) {
		ok, err := store.ReserveProofID(ctx, "", time.Now().Add(time.Minute))
		require.Error(t, err)
		require.False(t, ok)
	})

	t.Run("ReserveProofIDConcurrentCallersGetExactlyOneTrue", func(t *testing.T) {
		id := fmt.Sprintf("proof-race-%d", time.Now().UnixNano())
		exp := time.Now().Add(time.Minute)
		const callers = 16
		var wins atomic.Int32
		errs := make(chan error, callers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, err := store.ReserveProofID(ctx, id, exp)
				if err != nil {
					errs <- err
					return
				}
				if ok {
					wins.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		require.EqualValues(t, 1, wins.Load(), "exactly one caller may reserve the id")
	})
}

// TestMemStoreReserveProofIDExpiryEqualToNowIsRefused controls the store clock, which
// the shared contract suite cannot.
func TestMemStoreReserveProofIDExpiryEqualToNowIsRefused(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	store := session.NewMemStore(session.DefaultConfig(), clock.Now)
	t.Cleanup(store.Close)
	ctx := context.Background()

	ok, err := store.ReserveProofID(ctx, "id-1", clock.Now())
	require.NoError(t, err)
	require.False(t, ok, "expiry equal to the store clock")
	ok, err = store.ReserveProofID(ctx, "id-1", clock.Now().Add(time.Nanosecond))
	require.NoError(t, err)
	require.True(t, ok, "nothing was recorded by the refused call")
	ok, err = store.ReserveProofID(ctx, "id-1", clock.Now().Add(time.Minute))
	require.NoError(t, err)
	require.False(t, ok, "still inside the recorded expiry")
	clock.advance(time.Second)
	ok, err = store.ReserveProofID(ctx, "id-1", clock.Now().Add(time.Minute))
	require.NoError(t, err)
	require.True(t, ok, "after the recorded expiry passed, with a new future expiry")
}
