// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Contract of business.RateCounterStore.AddWindow. The PostgreSQL store has the same
// cases in its provider tests.
package interfaces_test

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

func TestRateCounterStoreContract_AddWindow(t *testing.T) {
	ctx := context.Background()
	store := pkgtesting.SetupTestRateCounterStore()

	count, start, err := store.AddWindow(ctx, "k", time.Hour, 40)
	require.NoError(t, err)
	assert.Equal(t, 40, count)

	count, again, err := store.IncrementWindow(ctx, "k", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, 41, count)
	assert.True(t, start.Equal(again), "one window")

	count, _, found, err := store.Peek(ctx, "k", time.Hour)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, 41, count)

	for _, amount := range []int{0, -1} {
		_, _, err = store.AddWindow(ctx, "k", time.Hour, amount)
		assert.Error(t, err, "amount %d", amount)
		_, _, err = store.AddWindow(ctx, "untracked", time.Hour, amount)
		assert.Error(t, err, "amount %d", amount)
	}
	_, _, found, err = store.Peek(ctx, "untracked", time.Hour)
	require.NoError(t, err)
	assert.False(t, found, "a refused amount records nothing")

	for _, amount := range []int{business.MaxRateCounterCount, math.MaxInt} {
		count, _, err = store.AddWindow(ctx, "k", time.Hour, amount)
		require.NoError(t, err)
		assert.Equal(t, business.MaxRateCounterCount, count, "the count stops at the maximum")
	}
}

func TestRateCounterStoreContract_ParallelAddsAreAllCounted(t *testing.T) {
	ctx := context.Background()
	store := pkgtesting.SetupTestRateCounterStore()
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := store.AddWindow(ctx, "k", time.Hour, 3)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	count, _, _, err := store.Peek(ctx, "k", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, 60, count)
}
