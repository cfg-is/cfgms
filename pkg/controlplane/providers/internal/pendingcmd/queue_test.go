// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package pendingcmd

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/controlplane/types"
)

func cmd(id string) *types.SignedCommand {
	return &types.SignedCommand{Command: types.Command{ID: id}}
}

// recorder is a handler that records command IDs in the order it sees them.
type recorder struct {
	mu  sync.Mutex
	ids []string
}

func (r *recorder) handle(_ context.Context, sc *types.SignedCommand) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = append(r.ids, sc.Command.ID)
	return nil
}

func (r *recorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ids...)
}

// drainSync runs Drain to completion on the calling goroutine.
func drainSync(q *Queue) {
	q.Drain(func(h func(context.Context, *types.SignedCommand) error, sc *types.SignedCommand) {
		_ = h(context.Background(), sc)
	})
}

func TestQueue_HoldsCommandsUntilSubscribe(t *testing.T) {
	q := New(8)

	for _, id := range []string{"a", "b", "c"} {
		h, dropped := q.Admit(cmd(id))
		assert.Nil(t, h, "no handler is subscribed, so the command must be held")
		assert.False(t, dropped)
	}

	rec := &recorder{}
	require.True(t, q.Subscribe(rec.handle), "Subscribe must report a backlog to drain")
	drainSync(q)

	assert.Equal(t, []string{"a", "b", "c"}, rec.seen(), "held commands are delivered in arrival order")
}

func TestQueue_LiveAfterSubscribeWithEmptyBacklog(t *testing.T) {
	q := New(8)
	rec := &recorder{}
	assert.False(t, q.Subscribe(rec.handle), "no backlog, nothing to drain")

	h, dropped := q.Admit(cmd("live"))
	require.NotNil(t, h, "a subscribed queue with no backlog dispatches live")
	assert.False(t, dropped)
}

// Commands that arrive while the backlog drains are queued behind it, so a
// command received earlier is never handled after one received later.
func TestQueue_CommandsDuringDrainQueueBehindBacklog(t *testing.T) {
	q := New(8)
	_, _ = q.Admit(cmd("first"))

	rec := &recorder{}
	require.True(t, q.Subscribe(rec.handle))

	h, _ := q.Admit(cmd("second"))
	assert.Nil(t, h, "while draining, a new command must queue behind the backlog")

	drainSync(q)
	assert.Equal(t, []string{"first", "second"}, rec.seen())

	h, _ = q.Admit(cmd("third"))
	assert.NotNil(t, h, "once drained, commands dispatch live again")
}

func TestQueue_OverflowIsReported(t *testing.T) {
	q := New(2)
	_, dropped := q.Admit(cmd("a"))
	assert.False(t, dropped)
	_, dropped = q.Admit(cmd("b"))
	assert.False(t, dropped)
	_, dropped = q.Admit(cmd("c"))
	assert.True(t, dropped, "a command beyond the limit must be reported as dropped")

	rec := &recorder{}
	require.True(t, q.Subscribe(rec.handle))
	drainSync(q)
	assert.Equal(t, []string{"a", "b"}, rec.seen(), "the earliest commands are kept")
}

func TestQueue_ResetClearsHandlerAndBacklog(t *testing.T) {
	q := New(8)
	_, _ = q.Admit(cmd("stale"))
	q.Reset()

	rec := &recorder{}
	assert.False(t, q.Subscribe(rec.handle), "Reset must discard the backlog")

	q.Reset()
	h, _ := q.Admit(cmd("after-reset"))
	assert.Nil(t, h, "Reset must clear the handler")
}

// Concurrent admits while a drain runs must deliver every command exactly once.
func TestQueue_ConcurrentAdmitDuringDrain(t *testing.T) {
	const n = 200
	q := New(n * 2)
	for i := 0; i < n/2; i++ {
		_, _ = q.Admit(cmd(fmt.Sprintf("pre-%d", i)))
	}

	rec := &recorder{}
	require.True(t, q.Subscribe(rec.handle))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		drainSync(q)
	}()
	for i := 0; i < n/2; i++ {
		if h, _ := q.Admit(cmd(fmt.Sprintf("post-%d", i))); h != nil {
			_ = h(context.Background(), cmd(fmt.Sprintf("post-%d", i)))
		}
	}
	wg.Wait()

	require.Eventually(t, func() bool { return len(rec.seen()) == n }, 2*time.Second, time.Millisecond)
	seen := map[string]int{}
	for _, id := range rec.seen() {
		seen[id]++
	}
	for id, count := range seen {
		assert.Equal(t, 1, count, "command %s delivered %d times", id, count)
	}
	pre := rec.seen()[:n/2]
	for i, id := range pre {
		assert.Equal(t, fmt.Sprintf("pre-%d", i), id, "the backlog is delivered first, in order")
	}
}

func pushCmd(id string) *types.SignedCommand {
	return &types.SignedCommand{Command: types.Command{ID: id, Type: types.CommandPushSigningCert}}
}

// admitted admits sc, which q must hold or dispatch, and returns it.
func admitted(t *testing.T, q *Queue, sc *types.SignedCommand) *types.SignedCommand {
	t.Helper()
	_, dropped := q.Admit(sc)
	require.False(t, dropped)
	require.NotNil(t, sc.Position)
	return sc
}

// earlierEnded reports whether every push before sc has ended. The queue closes the
// channel inside EndPush and Reset, so no wait is needed.
func earlierEnded(sc *types.SignedCommand) bool {
	select {
	case <-sc.Position.EarlierPushesEnded():
		return true
	default:
		return false
	}
}

// liveQueue returns a queue that dispatches live.
func liveQueue(t *testing.T) *Queue {
	t.Helper()
	q := New(8)
	require.False(t, q.Subscribe((&recorder{}).handle))
	return q
}

func TestQueue_PushWaitsForEarlierPush(t *testing.T) {
	q := liveQueue(t)
	first := admitted(t, q, pushCmd("push-1"))
	second := admitted(t, q, pushCmd("push-2"))

	assert.True(t, earlierEnded(first), "nothing came before the first push")
	assert.False(t, earlierEnded(second))

	first.Position.EndPush()
	assert.True(t, earlierEnded(second))
}

func TestQueue_PushesEndOutOfOrder(t *testing.T) {
	q := liveQueue(t)
	first := admitted(t, q, pushCmd("push-1"))
	second := admitted(t, q, pushCmd("push-2"))
	third := admitted(t, q, pushCmd("push-3"))

	second.Position.EndPush()
	second.Position.EndPush()
	assert.False(t, earlierEnded(third), "the first push is still open")

	first.Position.EndPush()
	assert.True(t, earlierEnded(second))
	assert.True(t, earlierEnded(third))

	fourth := admitted(t, q, pushCmd("push-4"))
	assert.NotPanics(t, func() {
		first.Position.EndPush()
		second.Position.EndPush()
	})
	assert.False(t, earlierEnded(fourth), "ending a push again must not end the place of another one")
}

func TestQueue_NonPushSeesEarlierPushesAndOpensNoPlace(t *testing.T) {
	q := liveQueue(t)
	before := admitted(t, q, cmd("before"))
	push := admitted(t, q, pushCmd("push-1"))
	after := admitted(t, q, cmd("after"))

	assert.True(t, earlierEnded(before))
	assert.False(t, earlierEnded(after))
	after.Position.EndPush()
	assert.False(t, earlierEnded(after), "a command that is no push has no place to end")

	push.Position.EndPush()
	assert.True(t, earlierEnded(after))
	assert.True(t, earlierEnded(admitted(t, q, pushCmd("push-2"))), "a push does not wait for other commands")
}

func TestQueue_HeldAndLivePushesShareOneOrder(t *testing.T) {
	q := New(8)
	held := admitted(t, q, pushCmd("held"))
	require.True(t, q.Subscribe((&recorder{}).handle))
	duringDrain := admitted(t, q, pushCmd("during-drain"))
	drainSync(q)

	live := pushCmd("live")
	h, _ := q.Admit(live)
	require.NotNil(t, h, "the queue must be live after the drain")

	assert.True(t, earlierEnded(held))
	assert.False(t, earlierEnded(duringDrain))
	held.Position.EndPush()
	assert.True(t, earlierEnded(duringDrain))
	assert.False(t, earlierEnded(live))
	duringDrain.Position.EndPush()
	assert.True(t, earlierEnded(live))
}

func TestQueue_ResetClosesEveryPlace(t *testing.T) {
	for name, newQueue := range map[string]func(*testing.T) *Queue{
		"held pushes": func(*testing.T) *Queue { return New(8) },
		"live pushes": liveQueue,
	} {
		t.Run(name, func(t *testing.T) {
			q := newQueue(t)
			first := admitted(t, q, pushCmd("old-1"))
			second := admitted(t, q, pushCmd("old-2"))
			other := admitted(t, q, cmd("old-other"))
			require.False(t, earlierEnded(second))

			q.Reset()
			assert.True(t, earlierEnded(second))
			assert.True(t, earlierEnded(other))
			assert.Empty(t, q.pushes)

			fresh := admitted(t, q, pushCmd("new-1"))
			next := admitted(t, q, pushCmd("new-2"))
			assert.True(t, earlierEnded(fresh), "a push after Reset must not wait for an old one")

			assert.NotPanics(t, func() {
				second.Position.EndPush()
				first.Position.EndPush()
			})
			assert.False(t, earlierEnded(next), "an old push must not end the place of a new one")
			fresh.Position.EndPush()
			assert.True(t, earlierEnded(next))
		})
	}
}

func TestQueue_DroppedPushOpensNoPlace(t *testing.T) {
	q := New(2)
	first := admitted(t, q, pushCmd("push-1"))
	second := admitted(t, q, pushCmd("push-2"))

	lost := pushCmd("push-3")
	_, dropped := q.Admit(lost)
	require.True(t, dropped)
	assert.Nil(t, lost.Position)
	assert.Len(t, q.pushes, 2, "nobody would ever end the place of a dropped push")

	require.True(t, q.Subscribe((&recorder{}).handle))
	drainSync(q)
	first.Position.EndPush()
	second.Position.EndPush()
	assert.True(t, earlierEnded(admitted(t, q, pushCmd("push-4"))))
}

func TestDeliver_EndsPlaceOfRefusedPush(t *testing.T) {
	refusal := errors.New("refused")
	for name, tc := range map[string]struct {
		handler Handler
		run     func(t *testing.T, deliver func() error)
		ends    bool
	}{
		"error": {
			handler: func(context.Context, *types.SignedCommand) error { return refusal },
			run:     func(t *testing.T, deliver func() error) { assert.ErrorIs(t, deliver(), refusal) },
			ends:    true,
		},
		"panic": {
			handler: func(context.Context, *types.SignedCommand) error { panic("handler exploded") },
			run: func(t *testing.T, deliver func() error) {
				assert.PanicsWithValue(t, "handler exploded", func() { _ = deliver() })
			},
			ends: true,
		},
		"accepted": {
			handler: func(context.Context, *types.SignedCommand) error { return nil },
			run:     func(t *testing.T, deliver func() error) { assert.NoError(t, deliver()) },
			ends:    false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := liveQueue(t)
			push := admitted(t, q, pushCmd("push-1"))
			next := admitted(t, q, pushCmd("push-2"))

			tc.run(t, func() error { return Deliver(context.Background(), tc.handler, push) })
			assert.Equal(t, tc.ends, earlierEnded(next))

			push.Position.EndPush()
			assert.True(t, earlierEnded(next))
		})
	}
}
