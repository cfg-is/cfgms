// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Limits bounds a disk store. A zero value takes the default.
type Limits struct {
	// MaxBytes is the most the directory may hold, all files included. It must
	// be at least twice SegmentBytes plus 2 KiB.
	MaxBytes int64
	// SegmentBytes is the size of one segment, from 1 KiB to 16 MiB. An entry
	// longer than a quarter of it (or than 256 KiB) is cut.
	SegmentBytes int64
}

// Default limits.
const (
	DefaultMaxBytes     = 16 << 20
	DefaultSegmentBytes = 1 << 20
	minSegmentBytes     = 1 << 10

	// maxSkip bounds one Skip, so that the numbers stay valid.
	maxSkip = maxCounter / 1000
)

type segment struct {
	n    uint64
	size int64
}

// Writer appends entries to a disk store. It is safe for concurrent use. There
// must be only one Writer for a directory at a time.
type Writer struct {
	mu       sync.Mutex
	dir      string
	limits   Limits
	epoch    string
	seq      uint64
	segments []segment // oldest first; all regular files
	total    int64
	lastN    uint64   // highest segment number ever seen
	f        *os.File // open on the last of segments, or nil
	dropped  uint64
	closed   bool
	lost     drops     // what the drops file holds
	checked  time.Time // when f was last compared with its path
}

var _ Appender = (*Writer)(nil)

// OpenWriter opens the store in dir, creating it when missing. It continues the
// last segment only when that ends in a complete line and is not full.
func OpenWriter(dir string, limits Limits) (*Writer, error) {
	if limits.MaxBytes == 0 {
		limits.MaxBytes = DefaultMaxBytes
	}
	if limits.SegmentBytes == 0 {
		limits.SegmentBytes = DefaultSegmentBytes
	}
	if limits.SegmentBytes < minSegmentBytes || limits.SegmentBytes > maxSegmentBytes ||
		limits.MaxBytes-fixedReserve < 2*limits.SegmentBytes {
		return nil, fmt.Errorf("logoutbox: invalid limits: %d bytes in segments of %d", limits.MaxBytes, limits.SegmentBytes)
	}
	if err := prepareDir(dir); err != nil {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	epoch, err := newEpoch()
	if err != nil {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	w := &Writer{dir: dir, limits: limits, epoch: epoch}
	if err := w.load(); err != nil {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	return w, nil
}

// newEpoch is a random name for one run of a writer: with the sequence number
// it identifies an entry.
func newEpoch() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// load reads what is on disk: sizes, the last sequence number, and whether the
// last segment can be continued.
func (w *Writer) load() error {
	if err := w.loadSegments(); err != nil {
		return err
	}
	// The limits may be smaller than what an earlier writer used, and files may
	// have been planted. This comes first, so that only the bound is read below. A
	// removal that fails is tried again by Append, which drops rather than grows.
	w.evict(0)
	continuable := w.loadSequence()

	// A cursor past the end of the data means a power loss took lines that were
	// read. Writing below the cursor would hide entries from the reader, so go
	// to a segment past it. Numbering also continues from the cursor.
	c := readCursor(w.dir)
	w.seq = max(w.seq, usable(c.Seq), w.loadDrops())
	if usable(c.Segment) > w.lastN {
		w.lastN, continuable = c.Segment, false
	}
	if continuable && (c.Segment != w.lastN || c.Offset <= w.segments[len(w.segments)-1].size) {
		w.continueLast()
	}
	return nil
}

// loadDrops returns the number of the last entry that an earlier writer lost, and
// makes the drops file when there is no valid one. A failure must not keep the log
// from the disk: the file is tried again at the next loss.
func (w *Writer) loadDrops() uint64 {
	w.lost, _ = readDrops(w.dir)
	if w.lost.Since.IsZero() {
		w.lost.Since = time.Now().UTC()
		_ = w.writeDrops()
	}
	return w.lost.Seq
}

// Since says that the store holds the log from t on, when that is earlier than its
// creation: the entries that follow were kept elsewhere until now.
func (w *Writer) Since(t time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t.Before(w.lost.Since) {
		w.lost.Since = storable(t.UTC())
		_ = w.writeDrops() // tried again at the next loss
	}
}

func (w *Writer) loadSegments() error {
	numbers, err := listSegments(w.dir)
	if err != nil {
		return err
	}
	for _, n := range numbers {
		if usable(n) == 0 {
			// Not from a writer. The reader reads in the order of the names, so it
			// would wait there and never see a new segment.
			_ = os.Remove(segmentPath(w.dir, n))
			continue
		}
		w.lastN = max(w.lastN, n)
		info, err := os.Lstat(segmentPath(w.dir, n))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		w.segments = append(w.segments, segment{n: n, size: info.Size()})
		w.total += info.Size()
	}
	return nil
}

// loadSequence takes the number of the newest valid line and reports whether
// the last segment ends in a complete line and has room. It reads about MaxBytes
// at most, also when segments could not be removed.
func (w *Writer) loadSequence() (continuable bool) {
	left := w.limits.MaxBytes
	for i := len(w.segments) - 1; i >= 0 && left > 0; i-- {
		s := w.segments[i]
		left -= s.size
		seq, complete, ok := scanSegment(segmentPath(w.dir, s.n))
		if i == len(w.segments)-1 {
			continuable = ok && complete && s.n == w.lastN && s.size < w.limits.SegmentBytes
		}
		if seq > 0 {
			w.seq = seq
			break
		}
	}
	return continuable
}

// continueLast opens the last segment for appending. When it cannot be opened
// safely, the next Append starts a new one.
func (w *Writer) continueLast() {
	f, info, err := openFile(segmentPath(w.dir, w.lastN), openAppend)
	if err != nil {
		return
	}
	w.f = f
	last := &w.segments[len(w.segments)-1]
	w.total += info.Size() - last.size
	last.size = info.Size()
}

// scanSegment returns the last sequence number that can be continued, and whether
// the segment is empty or ends in a newline.
func scanSegment(path string) (seq uint64, complete, ok bool) {
	f, _, err := openFile(path, openRead)
	if err != nil {
		return 0, false, false
	}
	defer func() { _ = f.Close() }()
	lines := newLineReader(f, 0, maxSegmentBytes)
	complete = true
	for {
		line, n, done, err := lines.next()
		if err != nil {
			return seq, false, false
		}
		if n == 0 {
			return seq, complete, true
		}
		complete = done
		if r, valid := decodeRecord(line); done && valid && usable(r.Seq) != 0 {
			seq = r.Seq
		}
	}
}

// Append stores e with one write. It never waits for the reader.
func (w *Writer) Append(e Entry) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return ErrClosed
	}
	w.checkFile()
	// A dropped entry keeps its number: the hole is what the reader reports.
	w.seq++
	limit := int(min(w.limits.SegmentBytes/4, maxLineBytes))
	line, err := encodeRecord(record{Epoch: w.epoch, Seq: w.seq, Entry: e}, limit)
	if err != nil {
		return w.drop(e.Time, err)
	}
	need := int64(len(line))

	if w.f != nil && w.segments[len(w.segments)-1].size+need > w.limits.SegmentBytes {
		w.closeSegment()
	}
	if !w.evict(need) {
		return w.drop(e.Time, errors.New("no room: an old segment cannot be removed"))
	}
	if w.f == nil {
		if err := w.newSegment(); err != nil {
			return w.drop(e.Time, err)
		}
	}
	n, err := w.f.Write(line)
	w.segments[len(w.segments)-1].size += int64(n)
	w.total += int64(n)
	if err != nil {
		w.cutBack(int64(n))
		w.closeSegment()
		return w.drop(e.Time, err)
	}
	return nil
}

// checkFile looks, at most once a second, whether the open segment is still in the
// directory. When somebody deleted it, what was in it is lost and what is written
// now would be too: the directory is made again, and a new segment follows.
func (w *Writer) checkFile() {
	if time.Since(w.checked) < time.Second {
		return
	}
	w.checked = time.Now()
	if !w.isGone() {
		return
	}
	w.closeSegment()
	w.segments, w.total = nil, 0
	// What cannot be repaired here makes the next write fail, which is a loss that
	// is recorded.
	_ = prepareDir(w.dir)
	_ = w.loadSegments()
	if w.seq > 0 {
		_ = w.saveDrops(w.checked)
	} else {
		_ = w.writeDrops()
	}
}

func (w *Writer) isGone() bool {
	if w.f == nil {
		_, err := os.Lstat(w.dir)
		return errors.Is(err, os.ErrNotExist)
	}
	open, err := w.f.Stat()
	if err != nil {
		return false
	}
	named, err := os.Lstat(segmentPath(w.dir, w.lastN))
	return errors.Is(err, os.ErrNotExist) || (err == nil && !os.SameFile(open, named))
}

// cutBack removes the n bytes of a partial line from the open segment, so that the
// reader does not count it beside the loss. Where it fails the line stays, and
// nothing is ever appended after it.
func (w *Writer) cutBack(n int64) {
	last := &w.segments[len(w.segments)-1]
	if n == 0 || w.f.Truncate(last.size-n) != nil {
		return
	}
	last.size -= n
	w.total -= n
}

// drop records that the entry numbered w.seq, logged at the given time, is lost.
func (w *Writer) drop(at time.Time, cause error) error {
	w.dropped++
	return errors.Join(fmt.Errorf("%w: %w", ErrDropped, cause), w.saveDrops(at))
}

// Skip records that count entries were lost: the reader reports them as a Gap. It
// also works after Close, as long as no other Writer has the directory.
func (w *Writer) Skip(count uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if count == 0 {
		return
	}
	w.seq += min(count, maxSkip)
	// When this fails the loss is still known from the numbering, unless the
	// process ends before the next entry.
	_ = w.saveDrops(time.Now())
}

// Dropped is the number of entries this writer could not store.
func (w *Writer) Dropped() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dropped
}

// evict removes the oldest segments until need more bytes fit. The open segment
// is never removed.
func (w *Writer) evict(need int64) bool {
	for w.total+need+fixedReserve > w.limits.MaxBytes {
		if len(w.segments) == 0 || (w.f != nil && len(w.segments) == 1) {
			return false
		}
		oldest := w.segments[0]
		if err := os.Remove(segmentPath(w.dir, oldest.n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false
		}
		w.segments = w.segments[1:]
		w.total -= oldest.size
	}
	return true
}

func (w *Writer) newSegment() error {
	var err error
	// A few tries step over names that something else has taken.
	for range 8 {
		w.lastN++
		var f *os.File
		if f, _, err = openFile(segmentPath(w.dir, w.lastN), openCreate); err == nil {
			w.f = f
			w.segments = append(w.segments, segment{n: w.lastN})
			return nil
		}
		if !errors.Is(err, os.ErrExist) && !errors.Is(err, errUnsafeFile) {
			break
		}
	}
	return err
}

func (w *Writer) closeSegment() {
	if w.f != nil {
		_ = w.f.Close() // nothing is buffered in the process
		w.f = nil
	}
}

// Close closes the writer. It may be called more than once.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}
