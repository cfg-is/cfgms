// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import "time"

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

// factSendLimit says when the next send may go out. Only sends count, not reads
// that found no change.
type factSendLimit struct {
	minGap    time.Duration
	window    time.Duration
	runMaxAge time.Duration

	sends   []time.Time // the last maxFactSendsPerWindow sends, oldest first
	lastRun time.Time   // the last send of a run, or the start of the sender
}

// eventAllowedAt returns the earliest time of a send for a monitor event.
func (l *factSendLimit) eventAllowedAt() time.Time {
	if len(l.sends) == 0 {
		return time.Time{}
	}
	at := l.sends[len(l.sends)-1].Add(l.minGap)
	if len(l.sends) < maxFactSendsPerWindow {
		return at
	}
	return later(at, l.sends[0].Add(l.window))
}

// runAllowedAt returns the earliest time of a send for a run.
func (l *factSendLimit) runAllowedAt() time.Time {
	at := l.eventAllowedAt()
	if aged := l.lastRun.Add(l.runMaxAge); aged.Before(at) {
		return aged
	}
	return at
}

func (l *factSendLimit) record(at time.Time, ofRun bool) {
	if ofRun {
		l.lastRun = at
	}
	l.sends = append(l.sends, at)
	if extra := len(l.sends) - maxFactSendsPerWindow; extra > 0 {
		l.sends = append([]time.Time(nil), l.sends[extra:]...)
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
