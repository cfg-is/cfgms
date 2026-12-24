// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One Next reads a bounded part of what lies there. The next one goes on from
// that place, and the count of unreadable lines with it.
func TestScanOfUnreadableDataIsBounded(t *testing.T) {
	longLine := strings.Repeat("y", 100<<10) + "\n"
	for name, tc := range map[string]struct {
		plant  func(t *testing.T, dir string)
		calls  int // that return nothing yet
		wanted []string
	}{
		"lines without an end": {func(t *testing.T, dir string) {
			for n := uint64(1); n <= 2; n++ {
				addRaw(t, segmentPath(dir, n), "")
				require.NoError(t, os.Truncate(segmentPath(dir, n), scanBytes+scanBytes/4))
			}
		}, 2, []string{"gap:2", "m1"}},
		"many lines": {func(t *testing.T, dir string) {
			addRaw(t, segmentPath(dir, 1), strings.Repeat(longLine, 90))
		}, 2, []string{"gap:90", "m1"}},
		"many files": {func(t *testing.T, dir string) {
			for n := uint64(1); n <= scanSegments+1; n++ {
				addRaw(t, segmentPath(dir, n), "")
			}
		}, 1, []string{"m1"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tc.plant(t, dir)
			w, r := openW(t, dir, Limits{}), openR(t, dir)
			appendRange(t, w, 1, 1)
			for range tc.calls {
				b, err := r.Next(10)
				require.NoError(t, err)
				assert.Empty(t, b.Items)
				assert.True(t, b.More)
			}
			b, err := r.Next(10)
			require.NoError(t, err)
			assert.False(t, b.More)
			var got []string
			for _, it := range b.Items {
				got = append(got, label(it))
			}
			assert.Equal(t, tc.wanted, got)
		})
	}
}

// Unreadable data at the end is read once; after that the store has an end.
func TestUnreadableDataAtTheEndIsReadOnce(t *testing.T) {
	dir := t.TempDir()
	addRaw(t, segmentPath(dir, 1), "")
	require.NoError(t, os.Truncate(segmentPath(dir, 1), scanBytes+scanBytes/4))
	r := openR(t, dir)
	for i, more := range []bool{true, false, false} {
		b, err := r.Next(10)
		require.NoError(t, err)
		assert.Empty(t, b.Items)
		assert.Equal(t, more, b.More, "call %d", i)
	}
}

func TestMoreOfAFullBatch(t *testing.T) {
	w, m := openW(t, t.TempDir(), small), NewMemory(0)
	r := openR(t, w.dir)
	for _, a := range []Appender{w, m} {
		appendRange(t, a, 1, 2)
	}
	for _, s := range []Source{r, m} {
		for limit, more := range map[int]bool{0: true, 2: true, 3: false} {
			b, err := s.Next(limit)
			require.NoError(t, err)
			assert.Equal(t, more, b.More, "limit %d", limit)
			assert.Len(t, b.Items, min(limit, 2))
		}
	}
}

// The writer reads no more than it keeps: what is over the bound goes first.
func TestOpenWriterEvictsBeforeItReads(t *testing.T) {
	dir := t.TempDir()
	for n := uint64(1); n <= 3; n++ {
		addRaw(t, segmentPath(dir, n), "")
		require.NoError(t, os.Truncate(segmentPath(dir, n), 1<<30))
	}
	addRaw(t, segmentPath(dir, 4), `{"epoch":"ab","seq":7,"message":"m7"}`+"\n")
	w := openW(t, dir, small)
	assert.Equal(t, []string{segmentPath(dir, 4)}, segments(t, dir))
	assert.Equal(t, uint64(7), w.seq)
}

// Entries that were evicted before anything was read are missing since the store
// was made, however often it was opened since.
func TestGapBeforeTheFirstReadStartsWithTheStore(t *testing.T) {
	dir := t.TempDir()
	before := time.Now()
	w := openW(t, dir, small)
	after := time.Now()
	w.Skip(1)
	require.NoError(t, w.Close())
	w = openW(t, dir, small)
	appendRange(t, w, 2, 2)
	items, err := next(openR(t, dir), 5)
	require.NoError(t, err)
	require.NotNil(t, items[0].Gap)
	assert.WithinRange(t, items[0].Gap.From, before, after)

	w.Since(entry(1).Time)
	w.Since(time.Now())
	items, err = next(openR(t, dir), 5)
	require.NoError(t, err)
	assert.True(t, items[0].Gap.From.Equal(entry(1).Time), "the log began elsewhere")

	m := NewMemory(1 << 10)
	appendRange(t, m, 1, 50)
	items, err = next(m, 5)
	require.NoError(t, err)
	assert.WithinRange(t, items[0].Gap.From, before, time.Now())
}

// After a discard the next gap starts at the discard, and its size is only that of
// the new owner's loss.
func TestGapAfterADiscardStartsThere(t *testing.T) {
	dir := t.TempDir()
	w, r := openW(t, dir, small), openR(t, dir)
	require.NoError(t, r.Bind("a"))
	appendRange(t, w, 1, 100)
	before := time.Now()
	require.ErrorIs(t, r.Bind("b"), ErrDiscarded)
	after := time.Now()
	w.Skip(2)
	r = openR(t, dir)
	require.NoError(t, r.Bind("b"))
	items, err := next(r, 5)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, uint64(2), items[0].Gap.Count)
	assert.WithinRange(t, items[0].Gap.From, before, after)
}
