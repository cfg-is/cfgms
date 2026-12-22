// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlstore

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestPurgeDue(t *testing.T) {
	var last atomic.Int64
	const now = int64(1_000_000)

	assert.True(t, PurgeDue(&last, 30*time.Second, time.Hour, now), "the first call runs")
	assert.Equal(t, now, last.Load())
	assert.False(t, PurgeDue(&last, 30*time.Second, time.Hour, now+29), "within the interval")
	assert.True(t, PurgeDue(&last, 30*time.Second, time.Hour, now+30), "once the interval has passed")

	assert.False(t, PurgeDue(&last, 0, time.Hour, now+60), "zero means the fallback, not every call")
	assert.True(t, PurgeDue(&last, 0, time.Hour, now+30+3600))

	assert.True(t, PurgeDue(&last, time.Nanosecond, time.Hour, now+30+3600), "sub-second: every call")
}

func TestPurgeDue_OneWinnerPerInterval(t *testing.T) {
	var last atomic.Int64
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if PurgeDue(&last, 30*time.Second, time.Hour, 1_000_000) {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), wins.Load())
}
