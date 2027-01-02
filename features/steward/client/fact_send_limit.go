// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"sync"
	"time"
)

// Each send costs the controller one event with all fragments, one record in the
// history and work under a lock. The numbers are those of the controller's bulk
// lane. They hold for the sends of monitor events and runs together.
const (
	defaultFactSendMinGap  = 60 * time.Second
	defaultFactSendsWindow = time.Hour
	maxFactSendsPerWindow  = 20

	// defaultRunSendMaxAge is the age of the last send of a run at which the next one
	// goes out whatever the limit says, so events cannot hold back the regular facts.
	defaultRunSendMaxAge = 30 * time.Minute
)

// FactSendHistory holds the sends that the limit counts. The limit is one per
// steward, so all clients of a steward process share one history: a client that
// replaces another one goes on with the counts of that one. It is not on disk; a
// restart of the process starts it again. The zero value is ready to use.
type FactSendHistory struct {
	mu      sync.Mutex
	sends   []time.Time // the last maxFactSendsPerWindow sends, oldest first
	lastRun time.Time   // the last send of a run, or the start of the first sender
}

// begin gives the first sender a time to count from while no run was sent yet.
func (h *FactSendHistory) begin(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lastRun.IsZero() {
		h.lastRun = now
	}
}

func (h *FactSendHistory) record(at time.Time, ofRun bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ofRun {
		h.lastRun = at
	}
	h.sends = append(h.sends, at)
	if extra := len(h.sends) - maxFactSendsPerWindow; extra > 0 {
		h.sends = append([]time.Time(nil), h.sends[extra:]...)
	}
}

// factSendLimit says when the next send may go out. Only sends count, not reads
// that found no change.
type factSendLimit struct {
	minGap    time.Duration
	window    time.Duration
	runMaxAge time.Duration

	history *FactSendHistory
}

// eventAllowedAt returns the earliest time of a send for a monitor event.
func (l *factSendLimit) eventAllowedAt() time.Time {
	l.history.mu.Lock()
	defer l.history.mu.Unlock()
	return l.afterSends(l.history.sends)
}

func (l *factSendLimit) afterSends(sends []time.Time) time.Time {
	if len(sends) == 0 {
		return time.Time{}
	}
	at := sends[len(sends)-1].Add(l.minGap)
	if len(sends) < maxFactSendsPerWindow {
		return at
	}
	return later(at, sends[0].Add(l.window))
}

// runAllowedAt returns the earliest time of a send for a run.
func (l *factSendLimit) runAllowedAt() time.Time {
	l.history.mu.Lock()
	defer l.history.mu.Unlock()
	at := l.afterSends(l.history.sends)
	if aged := l.history.lastRun.Add(l.runMaxAge); aged.Before(at) {
		return aged
	}
	return at
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
