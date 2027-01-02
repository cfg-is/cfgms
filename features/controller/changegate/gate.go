// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package changegate holds back the requests that can write to the controller's database
// while something else needs the database for itself.
package changegate

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	// InProgressLimit is the age from which a change in progress is not waited for: it can
	// take minutes (a workflow fan-out does), so the pause does not begin at all.
	InProgressLimit = 5 * time.Second

	drainPoll = 20 * time.Millisecond
)

// ErrInProgress means that Pause found a change that takes too long to wait for. Nothing
// is paused then.
var ErrInProgress = errors.New("a change through the API is still in progress")

// Gate keeps the requests that can write to the controller's database from meeting a
// long write lock on it: such a request would not be answered in time, and its change
// would still be stored later. While the gate is closed they are refused before they write.
// The zero value is an open gate.
type Gate struct {
	mu       sync.Mutex
	running  map[*time.Time]struct{} // when each request that passed the gate and can still write did so
	reopened chan struct{}           // nil while the gate is open; closed when it opens again
}

// Enter registers a request and returns the function that ends it, which may be called
// again. While the gate is closed Enter waits, and returns nil when it stays closed for wait
// or ctx ends first.
func (g *Gate) Enter(ctx context.Context, wait time.Duration) (leave func()) {
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	for {
		leave, reopened := g.enter()
		if leave != nil {
			return leave
		}
		select {
		case <-reopened:
		case <-timeout.C:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

// enter registers a request and returns the function that ends it, which may be called
// again. While the gate is closed it returns the channel that is closed when the gate opens.
func (g *Gate) enter() (leave func(), reopened <-chan struct{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reopened != nil {
		return nil, g.reopened
	}
	if g.running == nil {
		g.running = make(map[*time.Time]struct{})
	}
	since := time.Now()
	g.running[&since] = struct{}{}
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.running, &since)
	}, nil
}

// close closes the gate, or returns the channel of the pause that closed it already. It
// leaves the gate open and returns ErrInProgress when a change is in progress for
// InProgressLimit.
func (g *Gate) close() (open func(), reopened <-chan struct{}, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reopened != nil {
		return nil, g.reopened, nil
	}
	for since := range g.running {
		if time.Since(*since) >= InProgressLimit {
			return nil, nil, ErrInProgress
		}
	}
	ch := make(chan struct{})
	g.reopened = ch
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.reopened = nil
		close(ch)
	}), nil, nil
}

func (g *Gate) drained() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.running) == 0
}

// Pause closes the gate and returns once the changes in progress are over; resume opens it
// again. When a change is in progress for InProgressLimit or not over within limit, or ctx
// ends, Pause returns an error (ErrInProgress or that of ctx) and the gate is open. While
// another pause holds the gate, Pause waits for its end first.
func (g *Gate) Pause(ctx context.Context, limit time.Duration) (resume func(), err error) {
	open, other, err := g.close()
	for ; other != nil; open, other, err = g.close() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-other:
		}
	}
	if err != nil {
		return nil, err
	}
	tick := time.NewTicker(drainPoll)
	defer tick.Stop()
	for end := time.Now().Add(limit); !g.drained(); {
		if time.Now().After(end) {
			open()
			return nil, ErrInProgress
		}
		select {
		case <-ctx.Done():
			open()
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
	return open, nil
}
