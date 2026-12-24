// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/cfgis/cfgms/pkg/atomicfile"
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
}

var _ Source = (*Reader)(nil)

// OpenReader opens the store in dir for reading. Unless opts.ReadOnly is set the
// directory is created when missing.
func OpenReader(dir string, opts ReaderOptions) (*Reader, error) {
	if !opts.ReadOnly {
		if err := prepareDir(dir); err != nil {
			return nil, fmt.Errorf("logoutbox: %w", err)
		}
	}
	return &Reader{dir: dir, opts: opts, cur: readCursor(dir)}, nil
}

// Next returns up to limit items after the cursor without moving it. Unreadable
// lines are reported as part of the gap ahead of the next readable entry.
func (r *Reader) Next(limit int) ([]Item, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if limit <= 0 {
		return nil, nil
	}
	// The list is taken before any segment is read: a segment with a newer one
	// in it is finished, so an incomplete last line there is torn, not in flight.
	numbers, err := listSegments(r.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	if len(numbers) == 0 {
		return nil, nil
	}
	s := scan{limit: limit, at: r.cur}
	if err := s.run(r.dir, numbers); err != nil && len(s.items) == 0 {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	return s.items, nil
}

// run reads from the cursor through the listed segments until it has enough.
func (s *scan) run(dir string, numbers []uint64) error {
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
}

func (s *scan) segment(dir string, n uint64, offset int64, final bool) error {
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

// Commit moves the cursor past item, durably unless the reader is read-only.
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
	if !r.opts.ReadOnly {
		if err := writeCursor(r.dir, c); err != nil {
			return fmt.Errorf("logoutbox: %w", err)
		}
	}
	r.cur = c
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

func writeCursor(dir string, c cursor) error {
	data, err := marshalLine(c)
	if err != nil {
		return err
	}
	if len(data) > maxCursorBytes {
		return errors.New("cursor is too large")
	}
	tmp := filepath.Join(dir, cursorTempName)
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, _, err := openFile(tmp, openCreate)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := atomicfile.AtomicReplace(tmp, filepath.Join(dir, cursorName)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}
