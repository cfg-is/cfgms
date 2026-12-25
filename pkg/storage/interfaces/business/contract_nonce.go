// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package business

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// NonceStoreExpiryContract verifies that a NonceStore removes exactly the entries that
// expired before a given time. The store may hold other entries.
func NonceStoreExpiryContract(t *testing.T, store NonceStore) {
	t.Helper()
	ctx := context.Background()
	const abandoned, recent, live, renewed = "expiry:abandoned", "expiry:recent", "expiry:live", "expiry:renewed"
	require.NoError(t, store.PutNonce(ctx, abandoned, []byte("a"), -time.Hour))
	require.NoError(t, store.PutNonce(ctx, recent, []byte("b"), -time.Minute))
	require.NoError(t, store.PutNonce(ctx, live, []byte("c"), time.Hour))
	require.NoError(t, store.PutNonce(ctx, renewed, []byte("d"), -time.Hour))
	require.NoError(t, store.PutNonce(ctx, renewed, []byte("e"), time.Hour))

	cutoff := time.Now().Add(-10 * time.Minute)
	removed, err := store.RemoveNoncesExpiredBefore(ctx, cutoff)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, removed, int64(1), "the abandoned entry")
	removed, err = store.RemoveNoncesExpiredBefore(ctx, cutoff)
	require.NoError(t, err)
	assert.Zero(t, removed, "nothing is left that expired before the time")
	removed, err = store.RemoveNoncesExpiredBefore(ctx, time.Now())
	require.NoError(t, err)
	assert.GreaterOrEqual(t, removed, int64(1), "the entry that expired after the first time was kept")

	for key, want := range map[string]string{live: "c", renewed: "e"} {
		entry, found, err := store.GetAndConsumeNonce(ctx, key)
		require.NoError(t, err)
		require.True(t, found, key)
		assert.Equal(t, want, string(entry), key)
	}
}
