// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Entries that are lost at the end are known without a later entry, also after a
// restart, and are reported once.
func TestLossAtTheEndIsReportedOnce(t *testing.T) {
	for name, reopen := range map[string]bool{"same run": false, "after a restart": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			w := openW(t, dir, small)
			appendRange(t, w, 1, 2)
			w.Skip(2)
			w.Skip(1)
			require.NoError(t, w.Close())
			if reopen {
				w = openW(t, dir, small)
			}

			items, err := next(openR(t, dir), 10)
			require.NoError(t, err)
			require.Len(t, items, 3)
			gap := items[2]
			require.NotNil(t, gap.Gap)
			assert.Equal(t, uint64(3), gap.Gap.Count)
			assert.Equal(t, entry(2).Time, gap.Gap.From)
			assert.False(t, gap.Gap.To.IsZero())
			assert.Equal(t, uint64(5), gap.Seq)

			r := openR(t, dir)
			assert.Equal(t, []string{"m1", "m2", "gap:3"}, drain(t, r))
			assert.False(t, r.Pending())
			assert.Empty(t, drain(t, openR(t, dir)), "the position is stored")
			if !reopen {
				w = openW(t, dir, small)
			}
			appendRange(t, w, 6, 6)
			assert.Equal(t, []string{"m6"}, drain(t, openR(t, dir)), "no second gap")
		})
	}
}

// The numbers go on after the loss, so that a later entry shows it as well.
func TestLossBeforeARestartIsPartOfTheNextGap(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 1)
	w.Skip(4)
	require.NoError(t, w.Close())
	appendRange(t, openW(t, dir, small), 6, 6)
	assert.Equal(t, []string{"m1", "gap:4", "m6"}, drain(t, openR(t, dir)))
}

func TestLossInAnEmptyStore(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	w.Skip(2)
	r := openR(t, dir)
	assert.Equal(t, []string{"gap:2"}, drain(t, r))
	appendRange(t, w, 3, 3)
	assert.Equal(t, []string{"m3"}, drain(t, r))
}

func TestSkipAfterClose(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 1)
	require.NoError(t, w.Close())
	w.Skip(1)
	w.Skip(1)
	assert.Equal(t, []string{"m1", "gap:2"}, drain(t, openR(t, dir)))
}

// The entry that does not fit is the last one ever logged.
func TestDroppedLastEntrySurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	n := 0
	for len(segments(t, dir)) < 4 {
		n++
		require.NoError(t, w.Append(entry(n)))
	}
	oldest := segments(t, dir)[0]
	require.NoError(t, os.Remove(oldest))
	require.NoError(t, os.MkdirAll(filepath.Join(oldest, "held"), 0o700))
	var err error
	for err == nil {
		n++
		err = w.Append(entry(n))
	}
	require.ErrorIs(t, err, ErrDropped)
	require.NoError(t, w.Close())
	assert.LessOrEqual(t, dirSize(t, dir), small.MaxBytes)

	openW(t, dir, small)
	got := drain(t, openR(t, dir))
	assert.Equal(t, []string{fmt.Sprintf("m%d", n-1), "gap:1"}, got[len(got)-2:])
}

func TestInvalidDropsFileIsIgnored(t *testing.T) {
	valid, err := encodeFixed(drops{Epoch: "ab", Seq: 9, Time: entry(9).Time})
	require.NoError(t, err)
	require.Len(t, valid, dropsBytes)
	tooHigh, err := encodeFixed(drops{Epoch: "ab", Seq: maxStored + 1, Time: entry(9).Time})
	require.NoError(t, err)
	other, err := encodeFixed(drops{Epoch: "ab", Seq: 1234567, Time: entry(1).Time})
	require.NoError(t, err)
	for name, content := range map[string]string{
		"empty": "", "garbage": strings.Repeat("x", dropsBytes), "short": string(valid[:100]),
		"torn": string(other[:60]) + string(valid[60:]), "number out of range": string(tooHigh),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			w := openW(t, dir, small)
			appendRange(t, w, 1, 1)
			require.NoError(t, w.Close())
			path := filepath.Join(dir, dropsName)
			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			assert.Equal(t, []string{"m1"}, drain(t, openR(t, dir)))

			w = openW(t, dir, small)
			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, int64(dropsBytes), info.Size(), "the writer makes a new one")
			w.Skip(1)
			assert.Equal(t, []string{"gap:1"}, drain(t, openR(t, dir)))
		})
	}
	d, ok := decodeDrops(valid)
	assert.True(t, ok)
	assert.Equal(t, uint64(9), d.Seq)
}

// A number near the end of the range, planted in a line, a segment name or the
// cursor, must not make what is logged later invalid or unseen.
func TestPlantedHighNumbers(t *testing.T) {
	const high = uint64(maxCounter) - 1
	line := fmt.Sprintf(`{"epoch":"ab","seq":%d,"message":"planted"}`+"\n", high)
	cursorAt := func(segment uint64) string {
		return fmt.Sprintf(`{"segment":%d,"offset":0,"epoch":"ab","seq":%d,"time":"2026-01-01T00:00:00Z"}`, segment, high)
	}
	for name, plant := range map[string]func(t *testing.T, dir string){
		"line":    func(t *testing.T, dir string) { addRaw(t, segments(t, dir)[0], line) },
		"segment": func(t *testing.T, dir string) { addRaw(t, segmentPath(dir, high), line) },
		"cursor":  func(t *testing.T, dir string) { addRaw(t, filepath.Join(dir, cursorName), cursorAt(1)) },
		"cursor and its segment": func(t *testing.T, dir string) {
			addRaw(t, filepath.Join(dir, cursorName), cursorAt(high))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			w := openW(t, dir, small)
			appendRange(t, w, 1, 2)
			require.NoError(t, w.Close())
			plant(t, dir)

			// The first run reads what was planted, so that its cursor holds it.
			drain(t, openR(t, dir))
			seen := map[string]bool{}
			for run := range 2 {
				w = openW(t, dir, small)
				first := 10 * (run + 1)
				appendRange(t, w, first, first+1)
				require.NoError(t, w.Close())
				r := openR(t, dir)
				items, err := next(r, 100)
				require.NoError(t, err)
				var got []string
				for _, it := range items {
					got = append(got, label(it))
					if it.Entry != nil && it.Entry.Message == fmt.Sprintf("m%d", first) {
						id := fmt.Sprint(it.Epoch, it.Seq)
						assert.False(t, seen[id], "an identity is used once")
						seen[id] = true
						assert.LessOrEqual(t, it.Seq, uint64(maxStored))
					}
				}
				require.GreaterOrEqual(t, len(got), 2)
				assert.Equal(t, messages(first, first+1), got[len(got)-2:])
				require.NoError(t, r.Commit(items[len(items)-1]))
				assert.False(t, r.Pending())
			}
			assert.Len(t, seen, 2)
		})
	}
}

// A cursor that cannot be written still moves in memory.
func TestCommitMovesOnWhenTheCursorCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, tempName, "held"), 0o700))
	w, r := openW(t, dir, small), openR(t, dir)
	appendRange(t, w, 1, 3)
	items, err := next(r, 2)
	require.NoError(t, err)
	require.Error(t, r.Commit(items[1]))
	items, err = next(r, 5)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, "m3", items[0].Entry.Message)

	require.NoError(t, os.RemoveAll(filepath.Join(dir, tempName)))
	require.NoError(t, r.Commit(items[0]))
	assert.Empty(t, drain(t, openR(t, dir)))
}
