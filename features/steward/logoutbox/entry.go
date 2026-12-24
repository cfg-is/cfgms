// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"
	"unicode/utf8"
)

// Entry is one log entry.
type Entry struct {
	Time          time.Time         `json:"time"`
	Level         string            `json:"level,omitempty"`
	Component     string            `json:"component,omitempty"`
	Message       string            `json:"message,omitempty"`
	CorrelationID string            `json:"correlation_id,omitempty"`
	Fields        map[string]string `json:"fields,omitempty"`
}

// Gap stands for entries that are missing from the store. From is the time of
// the last entry before the gap, or that of the store's creation when there is
// none, To the time of the first entry after it, or of the last one lost when nothing follows. Count is 0
// when it is not known how many there are.
type Gap struct {
	From  time.Time
	To    time.Time
	Count uint64
}

// Item is one thing a Source returns: exactly one of Entry and Gap is set.
// Epoch and Seq identify an entry; for a gap they name the position just before
// the entry that follows it.
type Item struct {
	Entry *Entry
	Gap   *Gap
	Epoch string
	Seq   uint64

	pos cursor
}

// Appender is the writing side of a store.
type Appender interface {
	// Append stores e. An error means e was not stored.
	Append(e Entry) error
	Close() error
}

// Batch is what one Next returns.
type Batch struct {
	Items []Item
	// More is false only when the store was read to its end, so that nothing
	// stored before the call is left. Items may be empty with More set.
	More bool
}

// Source is the reading side of a store.
type Source interface {
	// Next returns up to max items after the cursor without moving it. With an
	// error it still returns the items it read before it; more may be missing.
	Next(max int) (Batch, error)
	// Commit moves the cursor past item. It never moves the cursor back.
	Commit(item Item) error
	// Pending reports whether Next has, or may later have, something to return.
	Pending() bool
	// Bind says whose log this is. The first owner takes what is stored; another
	// one never gets it: it is discarded, and Bind returns ErrDiscarded once.
	// Bind takes effect also when it returns an error, except that a store it
	// could not clear yet returns nothing. Call it again until it returns nil.
	Bind(owner string) error
}

var (
	// ErrDropped is returned by Append when the entry could not be stored within
	// the size limit. The reader sees it as part of a Gap.
	ErrDropped = errors.New("logoutbox: entry dropped")
	// ErrDiscarded is returned by Bind when it removed the entries of another
	// owner. It is not a failure.
	ErrDiscarded = errors.New("logoutbox: the entries of another owner were discarded")
	// ErrClosed is returned by Append after Close.
	ErrClosed = errors.New("logoutbox: writer is closed")
)

const (
	maxLineBytes  = 256 << 10
	maxEpochBytes = 64
	// maxCounter bounds numbers taken from files, so that adding to them cannot
	// overflow or outgrow the 16-digit segment name.
	maxCounter = 1e15
	// maxStored is the highest number from a file that a writer continues from.
	// A higher one is not from this package; it would leave no room to go on.
	maxStored     = maxCounter / 2
	truncatedMark = "[truncated]"
)

type record struct {
	Epoch string `json:"epoch"`
	Seq   uint64 `json:"seq"`
	Entry
}

// marshalLine is one JSON object followed by a newline.
func marshalLine(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encodeRecord returns the stored line for r, no longer than limit. In a longer
// entry the short strings are capped, then fields are removed, then the message
// is cut.
func encodeRecord(r record, limit int) ([]byte, error) {
	r.Time = storable(r.Time)
	line, err := marshalLine(r)
	if err != nil || len(line) <= limit {
		return line, err
	}
	r.Level, r.Component, r.CorrelationID = cut(r.Level, 16), cut(r.Component, 64), cut(r.CorrelationID, 64)
	if line, err = marshalLine(r); err != nil || len(line) <= limit {
		return line, err
	}
	original := r.Message
	r.Message = truncatedMark
	if r.Fields, err = trimFields(r, limit*3/4); err != nil {
		return nil, err
	}
	return fitMessage(r, original, limit)
}

// storable returns t, or the present when JSON cannot hold the year of t.
func storable(t time.Time) time.Time {
	if y := t.Year(); y < 0 || y > 9999 {
		return time.Now().UTC()
	}
	return t
}

// usable returns n, or 0 when a writer cannot continue from it.
func usable(n uint64) uint64 {
	if n > maxStored {
		return 0
	}
	return n
}

// trimFields returns a copy of r's fields, the largest removed until the line
// is no longer than budget or none is left.
func trimFields(r record, budget int) (map[string]string, error) {
	r.Fields = maps.Clone(r.Fields)
	names := slices.Collect(maps.Keys(r.Fields))
	size := func(name string) int { return len(name) + len(r.Fields[name]) }
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(size(b)-size(a), cmp.Compare(a, b)) })
	for _, name := range names {
		line, err := marshalLine(r)
		if err != nil {
			return nil, err
		}
		if len(line) <= budget {
			break
		}
		delete(r.Fields, name)
	}
	return r.Fields, nil
}

// fitMessage encodes r with the longest prefix of message that fits limit.
// Escaping makes the encoded length uneven, so the length is searched for.
func fitMessage(r record, message string, limit int) ([]byte, error) {
	var fitted []byte
	for low, high := 0, min(len(message), limit); low <= high; {
		keep := (low + high) / 2
		r.Message = cut(message, keep)
		if len(r.Message) < len(message) {
			r.Message += truncatedMark
		}
		line, err := marshalLine(r)
		if err != nil {
			return nil, err
		}
		if len(line) <= limit {
			fitted, low = line, keep+1
		} else {
			high = keep - 1
		}
	}
	if fitted == nil {
		return nil, ErrDropped
	}
	return fitted, nil
}

// cut returns at most n bytes of s, ending on a rune boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// decodeRecord parses one stored line. The known fields must have their exact
// types and epoch and seq must be present; fields added by a newer writer are
// ignored.
func decodeRecord(line []byte) (record, bool) {
	var r record
	if len(line) > maxLineBytes || json.Unmarshal(line, &r) != nil {
		return record{}, false
	}
	if r.Epoch == "" || len(r.Epoch) > maxEpochBytes || r.Seq == 0 || r.Seq > maxCounter {
		return record{}, false
	}
	return r, true
}

// cursor is the reader's position: the next byte to read, and the last entry
// read.
type cursor struct {
	Segment uint64    `json:"segment"`
	Offset  int64     `json:"offset"`
	Epoch   string    `json:"epoch"`
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`

	// unknown marks a cursor without a last sequence number, because the cursor
	// file was unreadable or entries were passed over unread: the first entry
	// reveals no gap.
	unknown bool
}

func decodeCursor(data []byte) (cursor, bool) {
	var c cursor
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.More() {
		return cursor{}, false
	}
	if c.Offset < 0 || c.Segment > maxCounter || c.Seq > maxCounter || len(c.Epoch) > maxEpochBytes {
		return cursor{}, false
	}
	// A cursor that read something has its number.
	c.unknown = c.Segment > 0 && c.Seq == 0
	return c, true
}

// samePlace reports whether both cursors are behind the same item.
func samePlace(a, b cursor) bool {
	return a.Segment == b.Segment && a.Offset == b.Offset && a.Epoch == b.Epoch && a.Seq == b.Seq
}

// missing is the number of entries lost between prev and the entry numbered seq,
// given bad unreadable lines in between. A sequence that went back (a power loss
// took lines that the next writer numbered again) is not a loss.
func missing(prev cursor, seq, bad uint64) uint64 {
	var hole uint64
	if !prev.unknown && seq > prev.Seq+1 {
		hole = seq - prev.Seq - 1
	}
	return max(hole, bad)
}

// appendItems adds the items for the entry r, which follows at and ends at end,
// keeping len(items) within limit. before is the position just ahead of r.
func appendItems(items []Item, limit int, at, before, end cursor, r record, bad uint64) []Item {
	if n := missing(at, r.Seq, bad); n > 0 {
		before.Epoch, before.Seq, before.Time = r.Epoch, r.Seq-1, at.Time
		items = append(items, Item{
			Gap:   &Gap{From: at.Time, To: r.Time, Count: n},
			Epoch: r.Epoch, Seq: r.Seq - 1, pos: before,
		})
	}
	if len(items) < limit {
		e := r.Entry
		end.Epoch, end.Seq, end.Time = r.Epoch, r.Seq, r.Time
		items = append(items, Item{Entry: &e, Epoch: r.Epoch, Seq: r.Seq, pos: end})
	}
	return items
}
