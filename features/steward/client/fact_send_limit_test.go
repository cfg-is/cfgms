// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// sendsEvery records n sends of monitor events, the first at from.
func sendsEvery(l *factSendLimit, from time.Time, gap time.Duration, n int) {
	for i := range n {
		l.record(from.Add(time.Duration(i)*gap), false)
	}
}

func TestFactSendLimit(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	for name, tc := range map[string]struct {
		sends func(*factSendLimit)
		event time.Time // zero: at once
		run   time.Time
	}{
		"first send at once": {sends: func(*factSendLimit) {}},
		"gap after a run send": {
			sends: func(l *factSendLimit) { l.record(t0, true) },
			event: at(time.Minute), run: at(time.Minute),
		},
		"gap after the last send": {
			sends: func(l *factSendLimit) {
				l.record(t0, true)
				l.record(at(10*time.Minute), false)
			},
			event: at(11 * time.Minute), run: at(11 * time.Minute),
		},
		"19 sends in the window leave one": {
			sends: func(l *factSendLimit) {
				l.record(t0, true)
				sendsEvery(l, at(time.Minute), time.Minute, 18)
			},
			event: at(19 * time.Minute), run: at(19 * time.Minute),
		},
		"20 sends wait for the oldest to leave the window": {
			sends: func(l *factSendLimit) {
				sendsEvery(l, t0, time.Minute, 19)
				l.record(at(19*time.Minute), true)
			},
			event: at(time.Hour), run: at(49 * time.Minute),
		},
		"the window slides": {
			sends: func(l *factSendLimit) { sendsEvery(l, t0, time.Minute, 21) },
			event: at(time.Minute + time.Hour), run: at(30 * time.Minute),
		},
		"an old window leaves the gap": {
			sends: func(l *factSendLimit) {
				sendsEvery(l, t0, time.Second, 19)
				l.record(at(2*time.Hour), false)
			},
			event: at(2*time.Hour + time.Minute), run: at(30 * time.Minute),
		},
		"an old run send overrides the used up window": {
			sends: func(l *factSendLimit) {
				l.record(t0, true)
				sendsEvery(l, at(time.Minute), time.Minute, 19)
			},
			event: at(time.Hour), run: at(30 * time.Minute),
		},
		"an old run send overrides the gap": {
			sends: func(l *factSendLimit) {
				l.record(t0, true)
				l.record(at(30*time.Minute-time.Second), false)
			},
			event: at(31*time.Minute - time.Second), run: at(30 * time.Minute),
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := &factSendLimit{minGap: time.Minute, window: time.Hour, runMaxAge: 30 * time.Minute, lastRun: t0}
			tc.sends(l)
			assert.Equal(t, tc.event, l.eventAllowedAt(), "event")
			assert.Equal(t, tc.run, l.runAllowedAt(), "run")
			assert.LessOrEqual(t, len(l.sends), maxFactSendsPerWindow)
		})
	}
}
