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
}

var _ Source = (*Reader)(nil)

// OpenReader opens the store in dir for reading. Unless opts.ReadOnly is set the
// directory is created when missing.
func OpenReader(dir string, opts ReaderOptions) (*Reader, error) {
	check := prepareDir
	if opts.ReadOnly {
		check = checkDir
	}
	if err := check(dir); err != nil && !(opts.ReadOnly && errors.Is(err, os.ErrNotExist)) {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	return &Reader{dir: dir, opts: opts, cur: readCursor(dir)}, nil
}

// Next returns up to limit items after the cursor without moving it. Unreadable
// lines are reported as part of the gap ahead of the next readable entry. With an
// error it returns what it read before.
func (r *Reader) Next(limit int) ([]Item, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stale {
		return nil, errNotCleared
	}
	return r.next(limit)
}

func (r *Reader) next(limit int) ([]Item, error) {
	if limit <= 0 {
		return nil, nil
	}
	// The last loss is read before the segments: every entry with a lower number
	// is then either in the segments listed below, or lost.
	lost, _ := readDrops(r.dir)
	// The list is taken before any segment is read: a segment with a newer one
	// in it is finished, so an incomplete last line there is torn, not in flight.
	numbers, err := listSegments(r.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	if r.cur.Segment > maxStored && (len(numbers) == 0 || r.cur.Segment > numbers[len(numbers)-1]) {
		// No writer numbers a segment like that; waiting for it would be for ever.
		r.cur = cursor{unknown: true}
	}
	s := scan{limit: limit, at: r.cur, end: r.cur}
	if err := s.run(r.dir, numbers); err != nil {
		return s.items, fmt.Errorf("logoutbox: %w", err)
	}
	s.lostAtEnd(lost)
	return s.items, nil
}

// run reads from the cursor through the listed segments until it has enough.
func (s *scan) run(dir string, numbers []uint64) error {
	if len(numbers) == 0 {
		return nil
	}
	newest := numbers[len(numbers)-1]
	n, offset := s.at.Segment, s.at.Offset
	if n == 0 {
		n, offset = numbers[0], 0
	}
	for {
		finished := n < newest
		if err := s.segment(dir, n, offset, finished); err != nil {
			return err
		}
		if !finished || len(s.items) >= s.limit {
			return nil
		}
		n, offset = following(dir, numbers, n), 0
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

// scan collects the items of one Next call.
type scan struct {
	limit int
	items []Item
	at    cursor // the last entry seen
	bad   uint64 // unreadable lines since then
	end   cursor // where the data read so far ends; only its position counts
}

// lostAtEnd adds a gap for entries that were lost after the last one stored. It
// does nothing when the limit stopped the scan before the end of the data.
func (s *scan) lostAtEnd(lost drops) {
	if len(s.items) >= s.limit || lost.Seq == 0 || (!s.at.unknown && lost.Seq <= s.at.Seq) {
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
}

func (s *scan) segment(dir string, n uint64, offset int64, final bool) error {
	s.end = cursor{Segment: n, Offset: offset}
	f, _, err := openFile(segmentPath(dir, n), openRead)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, errUnsafeFile) {
		return nil // evicted, or not ours; the numbering shows what is missing
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	lines := newLineReader(f, offset)
	for len(s.items) < s.limit {
		line, size, complete, err := lines.next()
		if err != nil {
			return err
		}
		if size == 0 || (!complete && !final) {
			return nil
		}
		s.line(cursor{Segment: n, Offset: offset}, offset+size, line, complete)
		offset += size
		s.end.Offset = offset
	}
	return nil
}

// line takes one line that starts at before and ends at offset end of the same
// segment. A torn or invalid line is only counted.
func (s *scan) line(before cursor, end int64, line []byte, complete bool) {
	rec, ok := decodeRecord(line)
	if !complete || !ok {
		s.bad++
		return
	}
	after := cursor{Segment: before.Segment, Offset: end}
	s.items = appendItems(s.items, s.limit, s.at, before, after, rec, s.bad)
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
	if err := r.saveCursor(); err != nil {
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
	items, err := r.Next(1)
	return err == nil && len(items) > 0
}
