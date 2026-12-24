// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"sync"
	"time"
)

const (
	// QueueEntries and QueueBytes bound what log calls leave waiting for a slow
	// disk. What NewQueue was given comes on top.
	QueueEntries = 1024
	QueueBytes   = 4 << 20

	// queuePatience is how long a log call waits for its entry to be stored.
	// Close and Flush wait twice as long for the last ones.
	queuePatience = time.Second
)

// QueueWriter is what a Queue needs of a Writer.
type QueueWriter interface {
	Appender
	Skip(count uint64)
}

var _ Appender = (*Queue)(nil)

// Queue writes entries to the disk store in one goroutine at a time, which
// exists only while there is something to write. A log call normally returns after
// its entry is stored, but a disk that hangs holds it up for a short time only, and
// the calls after it not at all until the disk has caught up.
type Queue struct {
	w        QueueWriter
	patience time.Duration

	maxItems, maxBytes int // log calls find no room beyond this

	mu      sync.Mutex
	items   []queued
	bytes   int // of the entries in items
	running bool
	done    chan struct{} // closed when the goroutine that runs has ended
	stalled bool          // a call waited in vain and the disk has not caught up
	closed  bool          // entries are only counted, as lost
	ended   bool          // w was told to close
}

// queued is an entry, or a number of entries that were lost after the one
// queued before it.
type queued struct {
	entry  Entry
	size   int
	lost   uint64
	stored chan struct{}
}

// NewQueue returns a queue that writes first to w before everything else. patience is
// how long a call waits for the disk; zero takes the default of one second.
func NewQueue(w QueueWriter, first []Item, patience time.Duration) *Queue {
	if patience <= 0 {
		patience = queuePatience
	}
	q := &Queue{w: w, patience: patience}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, item := range first {
		if item.Gap != nil {
			q.lose(item.Gap.Count)
			continue
		}
		q.push(*item.Entry)
	}
	q.maxItems, q.maxBytes = QueueEntries+len(q.items), QueueBytes+q.bytes
	if len(q.items) > 0 {
		q.start()
	}
	return q
}

// Append stores e. When it cannot wait for e any longer, or has no room for it, e is
// stored later or counted as lost, and the reader shows the loss: it returns no error.
func (q *Queue) Append(e Entry) error {
	q.mu.Lock()
	if q.closed || len(q.items) >= q.maxItems || q.bytes >= q.maxBytes {
		q.lose(1)
		q.start()
		q.mu.Unlock()
		return nil
	}
	stored := q.push(e)
	q.start()
	wait := !q.stalled
	q.mu.Unlock()
	if wait && !doneWithin(stored, q.patience) {
		q.mu.Lock()
		q.stalled = q.running
		q.mu.Unlock()
	}
	return nil
}

// push, lose, start and take are called with mu held.
func (q *Queue) push(e Entry) (stored chan struct{}) {
	stored = make(chan struct{})
	size := len(e.Message)
	for k, v := range e.Fields {
		size += len(k) + len(v)
	}
	q.items = append(q.items, queued{entry: e, size: size, stored: stored})
	q.bytes += size
	return stored
}

func (q *Queue) lose(count uint64) {
	if n := len(q.items); n > 0 && q.items[n-1].lost > 0 {
		q.items[n-1].lost += count
		return
	}
	q.items = append(q.items, queued{lost: count})
}

func (q *Queue) start() {
	if !q.running {
		q.running, q.done = true, make(chan struct{})
		go q.work()
	}
}

func (q *Queue) take() (item queued, ok bool) {
	if len(q.items) == 0 {
		return queued{}, false
	}
	item = q.items[0]
	q.items[0] = queued{}
	q.items = q.items[1:]
	q.bytes -= item.size
	return item, true
}

// work writes until nothing is left. It ends the writer once the queue is closed.
func (q *Queue) work() {
	for {
		q.mu.Lock()
		item, ok := q.take()
		end := !ok && q.closed && !q.ended
		if !ok && !end {
			q.running, q.stalled = false, false
			close(q.done)
			q.mu.Unlock()
			return
		}
		q.ended = q.ended || end
		q.mu.Unlock()
		q.write(item, end)
	}
}

func (q *Queue) write(item queued, end bool) {
	switch {
	case end:
		_ = q.w.Close() // nothing is buffered in the process
	case item.lost > 0:
		q.w.Skip(item.lost)
	default:
		_ = q.w.Append(item.entry) // a refused entry is a gap on disk
		close(item.stored)
	}
}

// Busy reports whether something is not stored yet.
func (q *Queue) Busy() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.running
}

// Close stores what is queued, but waits for a disk that hangs only for a short
// time. Entries put later are counted as lost.
func (q *Queue) Close() error {
	q.mu.Lock()
	q.closed = true
	q.start()
	done := q.done
	q.mu.Unlock()
	doneWithin(done, 2*q.patience)
	return nil
}

// Flush waits for what is queued, for a short time only. It returns false when
// something is left.
func (q *Queue) Flush() bool {
	q.mu.Lock()
	running, done := q.running, q.done
	q.mu.Unlock()
	return !running || doneWithin(done, 2*q.patience)
}

func doneWithin(done <-chan struct{}, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}
