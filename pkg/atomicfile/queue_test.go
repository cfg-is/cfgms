// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package atomicfile

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func queueLen(path string) (int, bool) {
	lockQueuesMu.Lock()
	defer lockQueuesMu.Unlock()
	q, ok := lockQueues[filepath.Clean(path)]
	if !ok {
		return 0, false
	}
	return len(q.waiters), true
}

func TestQueuedLock_NoProgressReturnsSentinel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.lock")
	unlock, err := QueuedLockFile(context.Background(), path, 5*time.Second)
	require.NoError(t, err)
	defer unlock()

	start := time.Now()
	second, err := QueuedLockFile(context.Background(), path, 200*time.Millisecond)
	assert.Nil(t, second)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrLockNoProgress), "got %v", err)
	assert.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond)

	n, ok := queueLen(path)
	assert.True(t, ok)
	assert.Equal(t, 1, n, "the timed-out waiter must have left the queue")
}

func TestQueuedLock_QueueRemovedWhenEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.lock")
	const n = 8
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := QueuedLockFile(context.Background(), path, 5*time.Second)
			if !assert.NoError(t, err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			unlock()
		}()
	}
	wg.Wait()

	_, ok := queueLen(path)
	assert.False(t, ok, "no queue entry may remain once every holder has released")
}

func TestQueuedLock_QueueRemovedAfterFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.lock")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	unlock, err := QueuedLockFile(ctx, path, time.Second)
	assert.Nil(t, unlock)
	assert.ErrorIs(t, err, context.Canceled)
	_, ok := queueLen(path)
	assert.False(t, ok)

	// Cancelled while queued behind a holder.
	held, err := QueuedLockFile(context.Background(), path, 5*time.Second)
	require.NoError(t, err)
	ctx2, cancel2 := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel2)
	_, err = QueuedLockFile(ctx2, path, 5*time.Second)
	assert.ErrorIs(t, err, context.Canceled)
	held()
	_, ok = queueLen(path)
	assert.False(t, ok)
}

func TestQueuedLock_FIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.lock")
	const n = 6
	const noProgress = 5 * time.Second

	first, err := QueuedLockFile(context.Background(), path, noProgress)
	require.NoError(t, err)
	releaseFirst := sync.OnceFunc(first)

	acquired := make(chan int)
	failed := make(chan error, n)
	release := make(chan struct{})
	var wg sync.WaitGroup
	t.Cleanup(func() {
		releaseFirst()
		close(release)
		wg.Wait()
	})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			unlock, err := QueuedLockFile(context.Background(), path, noProgress)
			if err != nil {
				failed <- fmt.Errorf("waiter %d: %w", i, err)
				return
			}
			defer unlock()
			select {
			case acquired <- i:
			case <-release:
				return
			}
			<-release
		}(i)
		require.Eventually(t, func() bool {
			l, _ := queueLen(path)
			return l == i+2
		}, stallDeadline, time.Millisecond, "waiter %d must be queued before the next one starts", i)
	}

	var order []int
	var errs []error
	releaseFirst()
	for len(order)+len(errs) < n {
		select {
		case i := <-acquired:
			order = append(order, i)
			release <- struct{}{}
		case err := <-failed:
			errs = append(errs, err)
		}
	}

	assert.Equal(t, []int{0, 1, 2, 3, 4, 5}, order, "waiters acquire in arrival order")
	assert.Empty(t, errs, "no waiter may return an error")
}

// stallDeadline bounds a wait for a state that a working queue always reaches.
// A passing run never waits it out; it only turns a broken queue into a failure
// instead of a hang.
const stallDeadline = 10 * time.Second

// manualTimers replaces noProgressTimer with timers that fire only when the
// test sends on their channel. Timers are recorded per duration in the order
// they were armed: a goroutine that becomes head arms one or two timers, so only
// a duration of its own tells a waiter's timers apart from the holders'.
type manualTimers struct {
	mu     sync.Mutex
	timers map[time.Duration][]*manualTimer
}

type manualTimer struct {
	c       chan time.Time
	stopped atomic.Bool
}

func installManualTimers(t *testing.T) *manualTimers {
	t.Helper()
	ft := &manualTimers{timers: map[time.Duration][]*manualTimer{}}
	original := noProgressTimer
	t.Cleanup(func() { noProgressTimer = original })
	noProgressTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		tm := &manualTimer{c: make(chan time.Time, 1)}
		ft.mu.Lock()
		ft.timers[d] = append(ft.timers[d], tm)
		ft.mu.Unlock()
		return tm.c, func() bool { return !tm.stopped.Swap(true) }
	}
	return ft
}

func (ft *manualTimers) armed(d time.Duration) []*manualTimer {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return append([]*manualTimer(nil), ft.timers[d]...)
}

func (ft *manualTimers) waitArmed(t *testing.T, d time.Duration, n int) []*manualTimer {
	t.Helper()
	require.Eventually(t, func() bool { return len(ft.armed(d)) >= n },
		stallDeadline, time.Millisecond, "timer %d for duration %s was never armed", n, d)
	got := ft.armed(d)
	require.Len(t, got, n, "one head change arms exactly one new timer")
	return got
}

func TestQueuedLock_ProgressRestartsTimer(t *testing.T) {
	ft := installManualTimers(t)
	path := filepath.Join(t.TempDir(), "k.lock")
	const holderNoProgress = 5 * time.Second
	const waiterNoProgress = 7 * time.Second
	const holders = 4

	type result struct {
		unlock func()
		err    error
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var results []chan result
	t.Cleanup(func() {
		cancel()
		wg.Wait()
		for _, done := range results {
			select {
			case r := <-done:
				if r.unlock != nil {
					r.unlock()
				}
			default:
			}
		}
	})
	lock := func(noProgress time.Duration) <-chan result {
		done := make(chan result, 1)
		results = append(results, done)
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := QueuedLockFile(ctx, path, noProgress)
			done <- result{unlock, err}
		}()
		return done
	}
	await := func(done <-chan result, who string) result {
		t.Helper()
		select {
		case r := <-done:
			return r
		case <-time.After(stallDeadline):
			require.FailNow(t, "the queue stalled", "%s never returned from QueuedLockFile", who)
			return result{}
		}
	}
	requireQueueLen := func(want int) {
		t.Helper()
		require.Eventually(t, func() bool { l, _ := queueLen(path); return l == want },
			stallDeadline, time.Millisecond, "queue length %d", want)
	}

	held := make([]<-chan result, holders)
	for i := range held {
		held[i] = lock(holderNoProgress)
		requireQueueLen(i + 1)
	}
	waiter := lock(waiterNoProgress)
	requireQueueLen(holders + 1)
	ft.waitArmed(t, waiterNoProgress, 1)

	releaseHead := func(i int) {
		t.Helper()
		r := await(held[i], fmt.Sprintf("holder %d", i))
		require.NoError(t, r.err, "holder %d", i)
		r.unlock()
	}
	requireWaiterQueued := func(queued int) {
		t.Helper()
		select {
		case r := <-waiter:
			require.FailNow(t, "the waiter gave up while the head kept changing", "%v", r.err)
		default:
		}
		l, _ := queueLen(path)
		require.Equal(t, queued, l, "the waiter must still be in the queue")
	}

	releaseHead(0)
	ft.waitArmed(t, waiterNoProgress, 2)
	releaseHead(1)
	timers := ft.waitArmed(t, waiterNoProgress, 3)
	assert.True(t, timers[0].stopped.Load(), "a head change stops the timer it replaces")
	assert.True(t, timers[1].stopped.Load(), "a head change stops the timer it replaces")

	timers[0].c <- time.Now()
	requireWaiterQueued(3)

	// A waiter that gave up on the replaced timer arms no further one, so the
	// next head change tells "still waiting" apart from "not scheduled yet".
	releaseHead(2)
	timers = ft.waitArmed(t, waiterNoProgress, 4)
	requireWaiterQueued(2)

	timers[3].c <- time.Now()
	r := await(waiter, "the waiter")
	assert.Nil(t, r.unlock)
	require.ErrorIs(t, r.err, ErrLockNoProgress)
	l, ok := queueLen(path)
	assert.True(t, ok)
	assert.Equal(t, 1, l, "the timed-out waiter must have left the queue")

	releaseHead(3)
	_, ok = queueLen(path)
	assert.False(t, ok, "no queue entry may remain once every holder has released")
}

func TestQueuedLock_CleansPathSpellings(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "k.lock")
	b := filepath.Join(dir, ".", "sub", "..", "k.lock")
	unlock, err := QueuedLockFile(context.Background(), a, 5*time.Second)
	require.NoError(t, err)
	defer unlock()

	// Same queue: the second spelling is a waiter, so the queue holds two.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = QueuedLockFile(context.Background(), b, 100*time.Millisecond)
	}()
	require.Eventually(t, func() bool { l, _ := queueLen(a); return l == 2 }, 2*time.Second, time.Millisecond)
	<-done
}

func TestQueuedLock_UnopenableLockFileIsHardFailure(t *testing.T) {
	// The parent directory does not exist, so the OS lock cannot be taken.
	path := filepath.Join(t.TempDir(), "missing", "k.lock")
	unlock, err := QueuedLockFile(context.Background(), path, 2*time.Second)
	assert.Nil(t, unlock)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrLockNoProgress), "a hard open error is not a no-progress timeout: %v", err)
	_, ok := queueLen(path)
	assert.False(t, ok)
}
