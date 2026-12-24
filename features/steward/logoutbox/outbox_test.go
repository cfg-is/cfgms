// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var small = Limits{MaxBytes: 9 << 10, SegmentBytes: 2 << 10}

func entry(i int) Entry {
	return Entry{
		Time:  time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC),
		Level: "INFO", Component: "steward", Message: fmt.Sprintf("m%d", i),
		CorrelationID: "c-1", Fields: map[string]string{"n": fmt.Sprint(i)},
	}
}

func openW(t *testing.T, dir string, l Limits) *Writer {
	t.Helper()
	w, err := OpenWriter(dir, l)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func openR(t *testing.T, dir string) *Reader {
	t.Helper()
	r, err := OpenReader(dir, ReaderOptions{})
	require.NoError(t, err)
	return r
}

func appendRange(t *testing.T, a Appender, from, to int) {
	t.Helper()
	for i := from; i <= to; i++ {
		require.NoError(t, a.Append(entry(i)))
	}
}

// next is s.Next for a test that does not look at More.
func next(s Source, limit int) ([]Item, error) {
	b, err := s.Next(limit)
	return b.Items, err
}

// drain reads and commits everything, returning messages and "gap:N" marks.
func drain(t *testing.T, s Source) []string {
	t.Helper()
	var out []string
	for {
		b, err := s.Next(7)
		require.NoError(t, err)
		if n := len(b.Items); n > 0 {
			require.NoError(t, s.Commit(b.Items[n-1]))
		} else if !b.More {
			return out
		}
		for _, it := range b.Items {
			out = append(out, label(it))
		}
	}
}

func label(it Item) string {
	if it.Gap != nil {
		return fmt.Sprintf("gap:%d", it.Gap.Count)
	}
	return it.Entry.Message
}

func messages(from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("m%d", i))
	}
	return out
}

func segments(t *testing.T, dir string) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*"+segmentSuffix))
	require.NoError(t, err)
	return names
}

func dirSize(t *testing.T, dir string) (total int64) {
	t.Helper()
	list, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range list {
		info, err := e.Info()
		require.NoError(t, err)
		if info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	return total
}

func addRaw(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString(data)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func TestRoundTripAndLayout(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	w := openW(t, dir, Limits{})
	r := openR(t, dir)
	assert.False(t, r.Pending())
	require.NoError(t, w.Append(entry(1)))
	assert.True(t, r.Pending())

	items, err := next(r, 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, entry(1), *items[0].Entry)
	assert.Equal(t, uint64(1), items[0].Seq)
	assert.Len(t, items[0].Epoch, 16)

	again, err := next(r, 10)
	require.NoError(t, err)
	assert.Equal(t, items, again, "Next does not move the cursor")
	require.NoError(t, r.Commit(items[0]))
	assert.False(t, r.Pending())
	assert.FileExists(t, filepath.Join(dir, "0000000000000001.log"))
	assert.FileExists(t, filepath.Join(dir, cursorName))

	require.NoError(t, w.Close())
	require.NoError(t, w.Close())
	assert.ErrorIs(t, w.Append(entry(2)), ErrClosed)
}

func TestInvalidLimits(t *testing.T) {
	for _, l := range []Limits{
		{MaxBytes: 4 << 10, SegmentBytes: 2 << 10},
		{SegmentBytes: 10},
		{MaxBytes: 1 << 30, SegmentBytes: maxSegmentBytes + 1},
	} {
		_, err := OpenWriter(t.TempDir(), l)
		assert.Error(t, err, "%+v", l)
	}
}

// Nothing is lost or repeated inside the bound, however reader and writer stop
// and start.
func TestRandomStopAndReopen(t *testing.T) {
	for seed := range uint64(4) {
		rng := rand.New(rand.NewPCG(seed, 1))
		dir := t.TempDir()
		limits := Limits{MaxBytes: 4 << 20, SegmentBytes: 2 << 10}
		w, r := openW(t, dir, limits), openR(t, dir)
		var got []string
		written := 0
		for range 300 {
			switch rng.IntN(8) {
			case 0:
				require.NoError(t, w.Close())
				w = openW(t, dir, limits)
			case 1:
				r = openR(t, dir)
			case 2, 3:
				items, err := next(r, 1+rng.IntN(9))
				require.NoError(t, err)
				keep := rng.IntN(len(items) + 1)
				for _, it := range items[:keep] {
					got = append(got, label(it))
				}
				if keep > 0 {
					require.NoError(t, r.Commit(items[keep-1]))
				}
			default:
				written++
				require.NoError(t, w.Append(entry(written)))
			}
		}
		got = append(got, drain(t, openR(t, dir))...)
		require.Equal(t, messages(1, written), got, "seed %d", seed)
	}
}

// The directory never exceeds MaxBytes, and what is read plus what the gaps
// count is everything written.
func TestBoundHoldsAndGapsAreExact(t *testing.T) {
	for seed := range uint64(3) {
		rng := rand.New(rand.NewPCG(seed, 2))
		dir := t.TempDir()
		w, r := openW(t, dir, small), openR(t, dir)
		written, read, gapped, last := 0, 0, 0, 0
		take := func(n int) {
			items, err := next(r, n)
			require.NoError(t, err)
			for _, it := range items {
				if it.Gap != nil {
					gapped += int(it.Gap.Count)
					last += int(it.Gap.Count)
				} else {
					read++
					last++
					require.Equal(t, fmt.Sprintf("m%d", last), strings.Fields(it.Entry.Message)[0], "seed %d", seed)
				}
			}
			if len(items) > 0 {
				require.NoError(t, r.Commit(items[len(items)-1]))
			}
		}
		for range 500 {
			switch rng.IntN(20) {
			case 0:
				require.NoError(t, w.Close())
				w = openW(t, dir, small)
			case 1:
				r = openR(t, dir)
			case 2:
				take(1 + rng.IntN(5))
			default:
				written++
				e := entry(written)
				e.Message += " " + strings.Repeat("x", rng.IntN(700))
				require.NoError(t, w.Append(e))
				require.LessOrEqual(t, dirSize(t, dir), small.MaxBytes, "seed %d", seed)
			}
		}
		take(1 << 20)
		assert.Equal(t, written, read+gapped, "seed %d", seed)
		assert.Positive(t, gapped)
	}
}

func TestEvictionGivesExactGap(t *testing.T) {
	dir := t.TempDir()
	w, r := openW(t, dir, small), openR(t, dir)
	appendRange(t, w, 1, 3)
	require.Equal(t, messages(1, 3), drain(t, r))
	appendRange(t, w, 4, 200)

	items, err := next(r, 2)
	require.NoError(t, err)
	require.Len(t, items, 2)
	gap, first := items[0].Gap, items[1].Entry
	require.NotNil(t, gap)
	require.NotNil(t, first)
	n := int(gap.Count)
	assert.Equal(t, fmt.Sprintf("m%d", 4+n), first.Message)
	assert.Equal(t, entry(3).Time, gap.From)
	assert.Equal(t, first.Time, gap.To)

	// A committed gap stays committed, and its entry is still to come.
	require.NoError(t, r.Commit(items[0]))
	assert.Equal(t, messages(4+n, 200), drain(t, openR(t, dir)))
}

// A hole inside one segment: the gap ends at the byte where the entry before it
// did, and committing it alone must still take effect.
func TestCommittingOnlyAGapInsideASegment(t *testing.T) {
	dir := t.TempDir()
	w, r := openW(t, dir, small), openR(t, dir)
	appendRange(t, w, 1, 1)
	require.Equal(t, messages(1, 1), drain(t, r))
	addRaw(t, segments(t, dir)[0], `{"epoch":"ab","seq":5,"message":"m5"}`+"\n")

	items, err := next(r, 1)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.NotNil(t, items[0].Gap)
	require.NoError(t, r.Commit(items[0]))
	assert.Equal(t, []string{"m5"}, drain(t, openR(t, dir)))
}

func TestEvictionBeforeFirstRead(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 200)
	got := drain(t, openR(t, dir))
	require.True(t, strings.HasPrefix(got[0], "gap:"), got[0])
	n := 200 - (len(got) - 1)
	assert.Equal(t, fmt.Sprintf("gap:%d", n), got[0])
	assert.Equal(t, messages(n+1, 200), got[1:])
}

func TestLowerLimitsOnReopen(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, Limits{MaxBytes: 1 << 20, SegmentBytes: 2 << 10})
	appendRange(t, w, 1, 300)
	require.NoError(t, w.Close())
	w = openW(t, dir, small)
	assert.LessOrEqual(t, dirSize(t, dir), small.MaxBytes)
	appendRange(t, w, 301, 301)
	assert.LessOrEqual(t, dirSize(t, dir), small.MaxBytes)
}

// A removal that fails drops the new entry instead of passing the bound, and the
// next gap counts it. A non-empty directory cannot be removed by anyone.
func TestRemovalFailureDropsTheNewEntry(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	n := 0
	for len(segments(t, dir)) < 4 {
		n++
		require.NoError(t, w.Append(entry(n)))
	}
	oldest := segments(t, dir)[0]
	saved := filepath.Join(t.TempDir(), "saved")
	require.NoError(t, os.Rename(oldest, saved))
	require.NoError(t, os.MkdirAll(filepath.Join(oldest, "held"), 0o700))

	dropped := 0
	for range 200 {
		n++
		if err := w.Append(entry(n)); err != nil {
			require.ErrorIs(t, err, ErrDropped)
			dropped++
		}
		require.LessOrEqual(t, dirSize(t, dir), small.MaxBytes)
	}
	require.Positive(t, dropped)
	assert.Equal(t, uint64(dropped), w.Dropped())

	require.NoError(t, os.RemoveAll(oldest))
	require.NoError(t, os.Rename(saved, oldest))
	n++
	require.NoError(t, w.Append(entry(n)))
	got := drain(t, openR(t, dir))
	require.GreaterOrEqual(t, len(got), 2)
	assert.Equal(t, fmt.Sprintf("m%d", n), got[len(got)-1])
	total := 0
	for _, s := range got {
		var c int
		if _, err := fmt.Sscanf(s, "gap:%d", &c); err == nil {
			total += c
		} else {
			total++
		}
	}
	assert.Equal(t, n, total)
}

func TestTornLastLine(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 2)
	require.NoError(t, w.Close())
	addRaw(t, segments(t, dir)[0], `{"epoch":"ab","seq":3,"mess`)

	r := openR(t, dir)
	assert.Equal(t, messages(1, 2), drain(t, r), "a last line may still be in flight")
	assert.False(t, r.Pending())

	w = openW(t, dir, small)
	appendRange(t, w, 3, 3)
	assert.Len(t, segments(t, dir), 2, "a torn segment is not continued")
	assert.Equal(t, []string{"gap:1", "m3"}, drain(t, r))
}

func TestInvalidLineCountsAsOne(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 1)
	seg := segments(t, dir)[0]
	addRaw(t, seg, "not json\n")
	appendRange(t, w, 2, 2)
	addRaw(t, seg, `{"epoch":"ab","seq":"3"}`+"\n"+strings.Repeat("y", maxLineBytes+10)+"\n")
	appendRange(t, w, 3, 3)
	assert.Equal(t, []string{"m1", "gap:1", "m2", "gap:2", "m3"}, drain(t, openR(t, dir)))
}

// After a power loss the last lines are gone and the next writer numbers again:
// no gap, nothing skipped, nothing repeated.
func TestPowerLoss(t *testing.T) {
	for name, readBefore := range map[string]int{"read less than survives": 2, "read more than survives": 6} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			w, r := openW(t, dir, small), openR(t, dir)
			appendRange(t, w, 1, 6)
			items, err := next(r, readBefore)
			require.NoError(t, err)
			require.NoError(t, r.Commit(items[len(items)-1]))
			require.NoError(t, w.Close())

			seg := segments(t, dir)[0]
			data, err := os.ReadFile(seg)
			require.NoError(t, err)
			lines := strings.SplitAfter(string(data), "\n")
			require.NoError(t, os.WriteFile(seg, []byte(strings.Join(lines[:4], "")), 0o600))

			w = openW(t, dir, small)
			appendRange(t, w, 7, 9)
			want := append(messages(min(readBefore, 4)+1, 4), messages(7, 9)...)
			assert.Equal(t, want, drain(t, openR(t, dir)))
		})
	}
}

func TestSegmentsLostBelowTheCursor(t *testing.T) {
	dir := t.TempDir()
	w, r := openW(t, dir, small), openR(t, dir)
	appendRange(t, w, 1, 40)
	require.Len(t, drain(t, r), 40)
	require.NoError(t, w.Close())
	for _, s := range segments(t, dir) {
		require.NoError(t, os.Remove(s))
	}
	w = openW(t, dir, small)
	appendRange(t, w, 41, 42)
	assert.Equal(t, messages(41, 42), drain(t, openR(t, dir)))
}

func TestCorruptCursorStartsAtTheOldest(t *testing.T) {
	for name, content := range map[string]string{
		"garbage": "{{{", "empty": "", "negative": `{"segment":1,"offset":-4}`,
		"huge segment": `{"segment":18446744073709551615}`, "unknown field": `{"segment":1,"x":1}`,
		"oversized": strings.Repeat(" ", maxSmallBytes+1) + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			w := openW(t, dir, small)
			appendRange(t, w, 1, 200)
			require.NoError(t, os.WriteFile(filepath.Join(dir, cursorName), []byte(content), 0o600))
			r := openR(t, dir)
			got := drain(t, r)
			assert.Equal(t, messages(201-len(got), 200), got, "no gap can be known")
			assert.Empty(t, drain(t, openR(t, dir)), "the commit replaced the cursor")
		})
	}
}

func TestReadOnly(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 3)
	r, err := OpenReader(dir, ReaderOptions{ReadOnly: true})
	require.NoError(t, err)
	assert.Equal(t, messages(1, 3), drain(t, r))
	assert.False(t, r.Pending())
	assert.NoFileExists(t, filepath.Join(dir, cursorName))

	missingDir := filepath.Join(t.TempDir(), "absent")
	r, err = OpenReader(missingDir, ReaderOptions{ReadOnly: true})
	require.NoError(t, err)
	assert.Empty(t, drain(t, r))
	assert.NoDirExists(t, missingDir)
}

func TestCommitNeverMovesBack(t *testing.T) {
	dir := t.TempDir()
	w, r := openW(t, dir, small), openR(t, dir)
	appendRange(t, w, 1, 3)
	items, err := next(r, 3)
	require.NoError(t, err)
	require.NoError(t, r.Commit(items[2]))
	require.NoError(t, r.Commit(items[0]))
	assert.Empty(t, drain(t, r))
	assert.Error(t, r.Commit(Item{}))
}

func TestLongEntriesAreCut(t *testing.T) {
	limit := int(small.SegmentBytes / 4)
	long := strings.Repeat("é<\x01", 4000)
	disk := t.TempDir()
	w := openW(t, disk, small)
	mem := NewMemory(small.SegmentBytes)
	for _, a := range []Appender{w, mem} {
		require.NoError(t, a.Append(Entry{Message: long, Fields: map[string]string{"k": "v"}}))
		require.NoError(t, a.Append(Entry{Message: "short", Component: long, Fields: map[string]string{"big": long, "k": "v"}}))
	}
	info, err := os.Stat(segments(t, disk)[0])
	require.NoError(t, err)
	assert.LessOrEqual(t, info.Size(), int64(2*limit))
	for _, s := range []Source{openR(t, disk), mem} {
		items, err := next(s, 5)
		require.NoError(t, err)
		require.Len(t, items, 2)
		assert.True(t, strings.HasSuffix(items[0].Entry.Message, truncatedMark))
		assert.True(t, strings.HasPrefix(items[0].Entry.Message, "é<"))
		assert.Equal(t, "v", items[0].Entry.Fields["k"])
		assert.Equal(t, map[string]string{"k": "v"}, items[1].Entry.Fields)
	}
}

func TestConcurrentAppend(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, Limits{MaxBytes: 4 << 20, SegmentBytes: 4 << 10})
	mem := NewMemory(4 << 20)
	r := openR(t, dir)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 100 {
				assert.NoError(t, w.Append(entry(g*1000+i)))
				assert.NoError(t, mem.Append(entry(g*1000+i)))
			}
		})
	}
	var disk, memory []string
	for len(disk) < 800 || len(memory) < 800 {
		disk = append(disk, drain(t, r)...)
		memory = append(memory, drain(t, mem)...)
	}
	wg.Wait()
	for _, got := range [][]string{disk, memory} {
		seen := map[string]bool{}
		for _, m := range got {
			assert.False(t, seen[m] || strings.HasPrefix(m, "gap"), m)
			seen[m] = true
		}
		assert.Len(t, seen, 800)
	}
}

func TestMemory(t *testing.T) {
	m := NewMemory(2 << 10)
	assert.False(t, m.Pending())
	fields := map[string]string{"a": "1"}
	require.NoError(t, m.Append(Entry{Message: "m1", Fields: fields}))
	fields["a"] = "changed"
	items, err := next(m, 5)
	require.NoError(t, err)
	assert.Equal(t, "1", items[0].Entry.Fields["a"])
	require.NoError(t, m.Commit(items[0]))
	assert.False(t, m.Pending())

	appendRange(t, m, 2, 100)
	assert.LessOrEqual(t, m.used, m.max)
	got := drain(t, m)
	n := 99 - (len(got) - 1)
	assert.Equal(t, fmt.Sprintf("gap:%d", n), got[0])
	assert.Equal(t, messages(n+2, 100), got[1:])
	require.NoError(t, m.Commit(items[0]), "an old item does not move the cursor back")
	assert.Empty(t, drain(t, m))
	assert.Error(t, m.Commit(Item{}))

	require.NoError(t, m.Close())
	assert.ErrorIs(t, m.Append(entry(1)), ErrClosed)
}

// Epoch and sequence number identify an entry, so two rings (a process before
// and after a restart) must never share an epoch.
func TestMemoryStoresNeverShareAnEpoch(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		m := NewMemory(0)
		appendRange(t, m, 1, 1)
		items, err := next(m, 1)
		require.NoError(t, err)
		require.Len(t, items[0].Epoch, 16)
		require.False(t, seen[items[0].Epoch])
		seen[items[0].Epoch] = true
		assert.Error(t, NewMemory(0).Commit(items[0]), "an item of another store")
	}
}

func TestForeignNamesAreIgnored(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"notes.txt", "1.log", "0000000000000000.log", "000000000000000a.log"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("x\n"), 0o600))
	}
	w := openW(t, dir, small)
	appendRange(t, w, 1, 1)
	assert.Equal(t, []string{"m1"}, drain(t, openR(t, dir)))
}

func TestDirectoryInPlaceOfSegmentOrCursor(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(segmentPath(dir, 1), 0o700))
	require.NoError(t, os.Mkdir(filepath.Join(dir, cursorName), 0o700))
	w := openW(t, dir, small)
	appendRange(t, w, 1, 2)
	r := openR(t, dir)
	items, err := next(r, 5)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Error(t, r.Commit(items[1]), "a cursor that cannot be written is reported")
}

func FuzzDecodeLine(f *testing.F) {
	f.Add([]byte(`{"epoch":"ab","seq":1,"time":"2026-01-01T00:00:00Z","message":"m","fields":{"a":"b"}}`))
	f.Add([]byte(`{"epoch":"","seq":0}`))
	f.Add([]byte("\x00\x00"))
	f.Fuzz(func(t *testing.T, line []byte) {
		r, ok := decodeRecord(line)
		if !ok {
			return
		}
		assert.NotZero(t, r.Seq)
		assert.NotEmpty(t, r.Epoch)
		out, err := encodeRecord(r, 1<<10)
		if err == nil {
			assert.LessOrEqual(t, len(out), 1<<10)
			_, ok = decodeRecord(out[:len(out)-1])
			assert.True(t, ok)
		}
	})
}

func FuzzDecodeCursor(f *testing.F) {
	f.Add([]byte(`{"segment":1,"offset":2,"epoch":"ab","seq":3,"time":"2026-01-01T00:00:00Z"}`))
	f.Add([]byte(`{"offset":-1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if c, ok := decodeCursor(data); ok {
			assert.GreaterOrEqual(t, c.Offset, int64(0))
			assert.LessOrEqual(t, c.Seq, uint64(maxCounter))
			assert.LessOrEqual(t, c.Segment, uint64(maxCounter))
		}
	})
}

// Entries that were lost before they reached the writer are counted in the gap
// ahead of the next entry.
func TestSkipIsReportedAsAGap(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWriter(dir, Limits{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	require.NoError(t, w.Append(Entry{Time: time.Now(), Message: "a"}))
	w.Skip(3)
	require.NoError(t, w.Append(Entry{Time: time.Now(), Message: "b"}))

	r, err := OpenReader(dir, ReaderOptions{})
	require.NoError(t, err)
	items, err := next(r, 10)
	require.NoError(t, err)
	require.Len(t, items, 3)
	require.NotNil(t, items[1].Gap)
	assert.Equal(t, uint64(3), items[1].Gap.Count)
	assert.Equal(t, "b", items[2].Entry.Message)
}

// A read-only reader hands its position over to the reader that follows it.
func TestPositionContinuesOnAnotherReader(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWriter(dir, Limits{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	for _, m := range []string{"a", "b", "c"} {
		require.NoError(t, w.Append(Entry{Time: time.Now(), Message: m}))
	}
	first, err := OpenReader(dir, ReaderOptions{ReadOnly: true})
	require.NoError(t, err)
	_, ok := first.Position()
	assert.False(t, ok, "nothing was committed yet")
	items, err := next(first, 2)
	require.NoError(t, err)
	require.NoError(t, first.Commit(items[1]))

	second, err := OpenReader(dir, ReaderOptions{})
	require.NoError(t, err)
	at, ok := first.Position()
	require.True(t, ok)
	require.NoError(t, second.Commit(at))
	items, err = next(second, 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, "c", items[0].Entry.Message)
}
