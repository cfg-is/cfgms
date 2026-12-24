// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"
)

// Memory is a store held in memory: a ring bounded by the size its entries would
// take on disk. It is both the writer and the reader, and safe for concurrent
// use.
type Memory struct {
	mu      sync.Mutex
	epoch   string
	max     int
	used    int
	seq     uint64
	entries []memoryEntry
	cur     cursor
	closed  bool
	owner   string
	since   time.Time // From of a gap when nothing was read yet
}

type memoryEntry struct {
	rec  record
	size int
}

var (
	_ Appender = (*Memory)(nil)
	_ Source   = (*Memory)(nil)
)

// NewMemory returns a ring of at most maxBytes; zero or less takes
// DefaultSegmentBytes. An entry longer than a quarter of it is cut. Every ring
// has its own random epoch, so a restarted process never reuses the identity of
// an entry.
func NewMemory(maxBytes int64) *Memory {
	if maxBytes <= 0 {
		maxBytes = DefaultSegmentBytes
	}
	epoch, err := newEpoch()
	if err != nil {
		// crypto/rand.Read does not fail on supported systems.
		panic(fmt.Sprintf("logoutbox: %v", err))
	}
	return &Memory{epoch: epoch, max: int(maxBytes), since: time.Now().UTC()}
}

// Epoch is the name of this ring, which no other one has.
func (m *Memory) Epoch() string { return m.epoch }

// Append stores e, evicting the oldest entries to make room.
func (m *Memory) Append(e Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	m.seq++
	e.Fields = maps.Clone(e.Fields)
	rec := record{Epoch: m.epoch, Seq: m.seq, Entry: e}
	line, err := encodeRecord(rec, min(m.max/4, maxLineBytes))
	if err != nil {
		return errors.Join(ErrDropped, err)
	}
	// Keep what the line holds, so that a cut entry reads the same as from disk.
	stored, ok := decodeRecord(line[:len(line)-1])
	if !ok {
		return ErrDropped
	}
	for len(m.entries) > 0 && m.used+len(line) > m.max {
		m.pop()
	}
	m.entries = append(m.entries, memoryEntry{rec: stored, size: len(line)})
	m.used += len(line)
	return nil
}

func (m *Memory) pop() {
	m.used -= m.entries[0].size
	m.entries[0] = memoryEntry{}
	m.entries = m.entries[1:]
}

// Next returns up to limit items after the cursor without moving it.
func (m *Memory) Next(limit int) (Batch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var items []Item
	at := m.cur
	if at.Time.IsZero() {
		at.Time = m.since
	}
	for _, e := range m.entries {
		if len(items) >= limit {
			break
		}
		rec := e.rec
		rec.Fields = maps.Clone(rec.Fields)
		items = appendItems(items, limit, at, cursor{}, cursor{}, rec, 0)
		at = cursor{Epoch: rec.Epoch, Seq: rec.Seq, Time: rec.Time}
	}
	return Batch{Items: items, More: len(items) >= limit}, nil
}

// Commit moves the cursor past item and frees what is behind it.
func (m *Memory) Commit(item Item) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if item.pos.Epoch != m.epoch {
		return errors.New("logoutbox: item does not come from a memory store")
	}
	if item.pos.Seq <= m.cur.Seq {
		return nil
	}
	m.cur = item.pos
	for len(m.entries) > 0 && m.entries[0].rec.Seq <= m.cur.Seq {
		m.pop()
	}
	return nil
}

// Bind says whose log this is; see Source.
func (m *Memory) Bind(owner string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if owner == "" {
		return errors.New("logoutbox: an owner is required")
	}
	previous := m.owner
	m.owner = owner
	if previous == "" || previous == owner {
		return nil
	}
	m.cur = cursor{Epoch: m.epoch, Seq: m.seq, Time: time.Now().UTC()}
	if len(m.entries) == 0 {
		return nil
	}
	m.entries, m.used = nil, 0
	return ErrDiscarded
}

// Pending reports whether anything is unread.
func (m *Memory) Pending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries) > 0
}

// Close stops Append; what is stored stays readable.
func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}
