// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRawPlaces_BoundsTheNodeAndEachAccount(t *testing.T) {
	var places RawPlaces
	take := func(account string) func() {
		t.Helper()
		release, err := places.Take(account)
		require.NoError(t, err, account)
		return release
	}
	refused := func(account string, want error, why string) {
		t.Helper()
		release, err := places.Take(account)
		assert.ErrorIs(t, err, want, why)
		assert.Nil(t, release)
	}
	first, second := take("a"), take("a")
	refused("a", ErrRawPlacesOfAccountTaken, "two places of one account")
	third, fourth := take("b"), take("c")
	refused("d", ErrRawPlacesTaken, "four places of the node")
	refused("b", ErrRawPlacesTaken, "four places of the node, one its own")
	refused("a", ErrRawPlacesOfAccountTaken, "its own places are full, whatever the node has")
	assert.Equal(t, MaxRawPlaces, places.Taken())

	first()
	first()
	assert.Equal(t, 3, places.Taken(), "a place is given back once")
	assert.Equal(t, map[string]int{"a": 1, "b": 1, "c": 1}, places.byAccount)
	again := take("a")
	refused("a", ErrRawPlacesOfAccountTaken, "the account has two again")
	for _, release := range []func(){second, third, fourth, again} {
		release()
	}
	assert.Zero(t, places.Taken())
	assert.Empty(t, places.byAccount, "no entry stays for an account without a place")
}

func TestRawPlaces_InParallel(t *testing.T) {
	var places RawPlaces
	var node atomic.Int32
	var accounts [3]atomic.Int32
	var wg sync.WaitGroup
	for i := range 48 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			account := i % len(accounts)
			for range 200 {
				release, err := places.Take(fmt.Sprint(account))
				if err != nil {
					continue
				}
				assert.LessOrEqual(t, node.Add(1), int32(MaxRawPlaces))
				assert.LessOrEqual(t, accounts[account].Add(1), int32(MaxRawPlacesOfAccount))
				accounts[account].Add(-1)
				node.Add(-1)
				release()
			}
		}()
	}
	wg.Wait()
	assert.Zero(t, places.Taken())
	assert.Empty(t, places.byAccount)
}
