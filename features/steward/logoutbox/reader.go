// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
)

// ReaderOptions configures a Reader.
type ReaderOptions struct {
	// ReadOnly makes the reader write nothing: Commit lives in memory.
	ReadOnly bool
}

// Reader reads a disk store. There must be only one Reader for a directory at a
// time; its methods are safe for concurrent use.
type Reader struct {
	mu   sync.Mutex
	dir  string
	opts ReaderOptions
	cur  cursor
	// curUnsaved: cur is further than the cursor file, which could not be written.
	curUnsaved bool

	owner      string // set by Bind
	ownerSaved bool   // the owner file holds owner
	stale      bool   // what is stored may belong to another owner
	discarded  bool   // something was, and Bind did not report it yet

	stopped *stop // where the last scan ended
}

// errStoreGone is returned by Next while the files it was reading are missing.
var errStoreGone = errors.New("logoutbox: the stored log was deleted")

var _ Source = (*Reader)(nil)

// OpenReader opens the store in dir for reading. Unless opts.ReadOnly is set the
// directory is created when missing.
func OpenReader(dir string, opts ReaderOptions) (*Reader, error) {
	check := prepareDir
	if opts.ReadOnly {
		check = checkDir
	}
	if err := check(dir); err != nil && (!opts.ReadOnly || !errors.Is(err, os.ErrNotExist)) {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	return &Reader{dir: dir, opts: opts, cur: readCursor(dir)}, nil
}

// Next returns up to limit items after the cursor without moving it. Unreadable
// lines are reported as part of the gap ahead of the next readable entry. With an
// error it returns what it read before. One call reads at most scanBytes; the next
// one goes on from there.
func (r *Reader) Next(limit int) (Batch, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stale {
		return Batch{More: true}, errNotCleared
	}
	return r.next(limit)
}

func (r *Reader) next(limit int) (Batch, error) {
	if limit <= 0 {
		return Batch{More: true}, nil
	}
	// The last loss is read before the segments: every entry with a lower number
	// is then either in the segments listed below, or lost.
	lost, _ := readDrops(r.dir)
	// The list is taken before any segment is read: a segment with a newer one
	// in it is finished, so an incomplete last line there is torn, not in flight.
	numbers, err := r.list()
	if err != nil {
		return Batch{}, fmt.Errorf("logoutbox: %w", err)
	}
	s := r.start(limit)
	if s.at.Time.IsZero() {
		s.at.Time = lost.Since
	}
	if err := s.run(r.dir, numbers); err != nil {
		return Batch{Items: s.items, More: true}, fmt.Errorf("logoutbox: %w", err)
	}
	if !s.full() {
		s.lostAtEnd(lost)
	}
	r.stopped = s.stop(r.cur)
	if r.isGone(numbers) {
		err = errStoreGone
	}
	return Batch{Items: s.items, More: s.full()}, err
}

// list returns the numbers of the segments. When the cursor names a segment that no
// writer can have made, the cursor starts again at the oldest: waiting for such a
// segment would be for ever.
func (r *Reader) list() ([]uint64, error) {
	numbers, err := listSegments(r.dir)
	if errors.Is(err, os.ErrNotExist) && r.opts.ReadOnly {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if r.cur.Segment > maxStored && newest(numbers) < r.cur.Segment {
		r.cur = cursor{unknown: true}
	}
	return numbers, nil
}

func newest(numbers []uint64) uint64 {
	if len(numbers) == 0 {
		return 0
	}
	return numbers[len(numbers)-1]
}

// isGone reports whether the segment that was read last is missing and no newer
// one exists. A writer never leaves the store like that: files were deleted, and
// what they held may not have been read.
func (r *Reader) isGone(numbers []uint64) bool {
	return !r.opts.ReadOnly && r.cur.Offset > 0 && newest(numbers) < r.cur.Segment
}

const (
	// scanBytes and scanSegments bound what one Next reads, whatever lies in the
	// directory. scanBytes is more than the longest line.
	scanBytes    = 4 << 20
	scanSegments = 256
)

// scan collects the items of one Next call.
type scan struct {
	limit int
	items []Item
	at    cursor // the last entry seen
	bad   uint64 // unreadable lines since then
	end   cursor // where the data read so far ends; only its position counts
	// inside: end lies inside a line that is too long and already counted.
	inside bool

	left   int64 // bytes that may still be read
	opened int   // segments
	spent  bool  // left or the number of segments stopped the scan
}

// stop is where a scan ended, so that the next one need not read the same
// unreadable data again. It holds as long as the cursor is at after.
type stop struct {
	after, end cursor
	bad        uint64
	inside     bool
}

func (r *Reader) start(limit int) scan {
	s := scan{limit: limit, at: r.cur, end: r.cur, left: scanBytes}
	if r.stopped != nil && samePlace(r.stopped.after, r.cur) {
		s.end, s.bad, s.inside = r.stopped.end, r.stopped.bad, r.stopped.inside
	}
	return s
}

// stop returns nil when the limit ended the scan: the entry read last is then
// perhaps not among the items.
func (s *scan) stop(from cursor) *stop {
	if len(s.items) >= s.limit {
		return nil
	}
	if n := len(s.items); n > 0 {
		from = s.items[n-1].pos
	}
	return &stop{after: from, end: s.end, bad: s.bad, inside: s.inside}
}

// full reports whether the scan ended before the end of the data.
func (s *scan) full() bool { return s.spent || len(s.items) >= s.limit }

// run reads on through the listed segments until it has enough.
func (s *scan) run(dir string, numbers []uint64) error {
	if len(numbers) == 0 {
		return nil
	}
	n, offset := s.end.Segment, s.end.Offset
	if n == 0 {
		n, offset = numbers[0], 0
	}
	for {
		finished := n < newest(numbers)
		if err := s.segment(dir, n, offset, finished); err != nil {
			return err
		}
		if !finished || s.full() {
			return nil
		}
		n, offset, s.inside = following(dir, numbers, n), 0, false
	}
}

// following is the segment after n. The next number is tried by name first,
// because a listing taken while the writer runs may miss a new file.
func following(dir string, numbers []uint64, n uint64) uint64 {
	if _, err := os.Lstat(segmentPath(dir, n+1)); err == nil {
		return n + 1
	}
	i, _ := slices.BinarySearch(numbers, n+1)
	return numbers[i] // n is below the newest, so there is one
}

// lostAtEnd adds a gap for entries that were lost after the last one stored. It
// is called when the scan reached the end of the data.
func (s *scan) lostAtEnd(lost drops) {
	if lost.Seq == 0 || (!s.at.unknown && lost.Seq <= s.at.Seq) {
		return
	}
	var count uint64 // 0 when the last entry before the loss is not known
	if !s.at.unknown {
		count = missing(s.at, lost.Seq+1, s.bad)
	}
	pos := cursor{Segment: max(s.end.Segment, 1), Offset: s.end.Offset, Epoch: lost.Epoch, Seq: lost.Seq, Time: lost.Time}
	s.items = append(s.items, Item{
		Gap:   &Gap{From: s.at.Time, To: lost.Time, Count: count},
		Epoch: lost.Epoch, Seq: lost.Seq, pos: pos,
	})
	s.bad = 0
}

func (s *scan) segment(dir string, n uint64, offset int64, final bool) error {
	s.end = cursor{Segment: n, Offset: offset}
	if s.opened++; s.opened > scanSegments {
		s.spent = true
		return nil
	}
	f, _, err := openFile(segmentPath(dir, n), openRead)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, errUnsafeFile) {
		return nil // evicted, or not ours; the numbering shows what is missing
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	lines := newLineReader(f, offset, s.left)
	return s.lines(&lines, final)
}

// lines takes what lines returns, until the scan has enough.
func (s *scan) lines(lines *lineReader, final bool) error {
	for len(s.items) < s.limit {
		line, size, complete, err := lines.next()
		if err != nil {
			return err
		}
		s.spent = !complete && size >= s.left
		if size == 0 || (!complete && !s.takesPart(size, final)) {
			return nil
		}
		s.left -= size
		s.line(line, size, complete)
	}
	return nil
}

// takesPart decides on size bytes without a newline at their end. What is too long
// for a line, or the rest of that, is passed over at once. A shorter part is read
// again later, unless nothing can follow in this segment.
func (s *scan) takesPart(size int64, final bool) bool {
	return s.inside || size > maxLineBytes || (final && !s.spent)
}

// line takes the next size bytes: a line, or a part of one that is too long. A torn
// or invalid line is only counted, once.
func (s *scan) line(line []byte, size int64, complete bool) {
	before := s.end
	s.end.Offset += size
	counted := s.inside
	s.inside = !complete && (counted || size > maxLineBytes)
	if counted {
		return
	}
	rec, ok := decodeRecord(line)
	if !complete || !ok {
		s.bad++
		return
	}
	s.items = appendItems(s.items, s.limit, s.at, before, s.end, rec, s.bad)
	s.at = cursor{Epoch: rec.Epoch, Seq: rec.Seq, Time: rec.Time}
	s.bad = 0
}

// Commit moves the cursor past item, durably unless the reader is read-only. When
// the cursor cannot be written it still moves in memory, so that a full disk does
// not make the same items come again for as long as this process runs.
func (r *Reader) Commit(item Item) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := item.pos
	if c.Segment == 0 {
		return errors.New("logoutbox: item does not come from a disk reader")
	}
	// A gap ends where the previous entry did; only its number is further on.
	if cmp.Or(cmp.Compare(c.Segment, r.cur.Segment), cmp.Compare(c.Offset, r.cur.Offset)) < 0 ||
		(c.Segment == r.cur.Segment && c.Offset == r.cur.Offset && c.Seq <= r.cur.Seq) {
		return nil
	}
	r.cur, r.curUnsaved = c, true
	if r.opts.ReadOnly {
		return nil
	}
	if err := errors.Join(r.saveCursor(), r.restoreOwner()); err != nil {
		return fmt.Errorf("logoutbox: %w", err)
	}
	return nil
}

func (r *Reader) saveCursor() error {
	if err := replaceSmall(r.dir, cursorName, r.cur); err != nil {
		return err
	}
	r.curUnsaved = false
	return nil
}

// Position is what was committed last, for Commit on another Reader of the same
// store. ok is false when nothing was.
func (r *Reader) Position() (item Item, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Item{Epoch: r.cur.Epoch, Seq: r.cur.Seq, pos: r.cur}, r.cur.Segment != 0
}

// Pending reports whether Next has anything to return.
func (r *Reader) Pending() bool {
	b, err := r.Next(1)
	return err == nil && (b.More || len(b.Items) > 0)
}
