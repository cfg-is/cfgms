// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sendsEvery records n sends of monitor events, the first at from.
func sendsEvery(l *FactSendHistory, from time.Time, gap time.Duration, n int) {
	for i := range n {
		l.record(from.Add(time.Duration(i)*gap), false)
	}
}

func TestFactSendLimit(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	for name, tc := range map[string]struct {
		sends func(*FactSendHistory)
		event time.Time // zero: at once
		run   time.Time
	}{
		"first send at once": {sends: func(*FactSendHistory) {}},
		"gap after a run send": {
			sends: func(l *FactSendHistory) { l.record(t0, true) },
			event: at(time.Minute), run: at(time.Minute),
		},
		"gap after the last send": {
			sends: func(l *FactSendHistory) {
				l.record(t0, true)
				l.record(at(10*time.Minute), false)
			},
			event: at(11 * time.Minute), run: at(11 * time.Minute),
		},
		"19 sends in the window leave one": {
			sends: func(l *FactSendHistory) {
				l.record(t0, true)
				sendsEvery(l, at(time.Minute), time.Minute, 18)
			},
			event: at(19 * time.Minute), run: at(19 * time.Minute),
		},
		"20 sends wait for the oldest to leave the window": {
			sends: func(l *FactSendHistory) {
				sendsEvery(l, t0, time.Minute, 19)
				l.record(at(19*time.Minute), true)
			},
			event: at(time.Hour), run: at(49 * time.Minute),
		},
		"the window slides": {
			sends: func(l *FactSendHistory) { sendsEvery(l, t0, time.Minute, 21) },
			event: at(time.Minute + time.Hour), run: at(30 * time.Minute),
		},
		"an old window leaves the gap": {
			sends: func(l *FactSendHistory) {
				sendsEvery(l, t0, time.Second, 19)
				l.record(at(2*time.Hour), false)
			},
			event: at(2*time.Hour + time.Minute), run: at(30 * time.Minute),
		},
		"an old run send overrides the used up window": {
			sends: func(l *FactSendHistory) {
				l.record(t0, true)
				sendsEvery(l, at(time.Minute), time.Minute, 19)
			},
			event: at(time.Hour), run: at(30 * time.Minute),
		},
		"an old run send overrides the gap": {
			sends: func(l *FactSendHistory) {
				l.record(t0, true)
				l.record(at(30*time.Minute-time.Second), false)
			},
			event: at(31*time.Minute - time.Second), run: at(30 * time.Minute),
		},
	} {
		t.Run(name, func(t *testing.T) {
			history := &FactSendHistory{}
			history.begin(t0)
			l := &factSendLimit{minGap: time.Minute, window: time.Hour, runMaxAge: 30 * time.Minute, history: history}
			tc.sends(history)
			assert.Equal(t, tc.event, l.eventAllowedAt(), "event")
			assert.Equal(t, tc.run, l.runAllowedAt(), "run")
			assert.LessOrEqual(t, len(history.sends), maxFactSendsPerWindow)
		})
	}
}

func TestNewTransportClient_FactSendHistory(t *testing.T) {
	newClient := func(history *FactSendHistory) *TransportClient {
		c, err := NewTransportClient(&TransportConfig{
			ControllerURL: "localhost:4433", Logger: newTestLogger(t), CertStoreDir: t.TempDir(), FactSends: history,
		})
		require.NoError(t, err)
		return c
	}
	shared := &FactSendHistory{}
	assert.Same(t, shared, newClient(shared).newFactSender().limit.history)
	assert.Same(t, shared, newClient(shared).newFactSender().limit.history)

	for name, own := range map[string]*TransportClient{"configured": newClient(nil), "directly constructed": {}} {
		history := own.newFactSender().limit.history
		require.NotNil(t, history, name)
		assert.Same(t, history, own.newFactSender().limit.history, "%s: one for all senders of a client", name)
		assert.NotSame(t, history, newClient(nil).newFactSender().limit.history, name)
	}
}

// The sender of a client that ends can still record a send while the next one reads.
func TestFactSendHistory_IsSafeForTwoSenders(t *testing.T) {
	history := &FactSendHistory{}
	start := time.Now()
	var senders sync.WaitGroup
	for range 2 {
		senders.Go(func() {
			l := &factSendLimit{minGap: time.Minute, window: time.Hour, runMaxAge: 30 * time.Minute, history: history}
			history.begin(start)
			for range maxFactSendsPerWindow {
				history.record(start, true)
				assert.False(t, l.runAllowedAt().After(start.Add(30*time.Minute)))
				assert.False(t, l.eventAllowedAt().Before(start.Add(time.Minute)))
			}
		})
	}
	senders.Wait()
	l := &factSendLimit{minGap: time.Minute, window: time.Hour, runMaxAge: 30 * time.Minute, history: history}
	assert.Equal(t, start.Add(time.Hour), l.eventAllowedAt(), "the sends of both used up the hour")
}
