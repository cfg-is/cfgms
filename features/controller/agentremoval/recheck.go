// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval

import (
	"context"
	"sync"
	"time"
)

// rechecks holds the later looks at removals that a connect could not act on: at
// most one timer per steward, on the node that holds the connection. A restarted
// node needs none, because its stewards connect again.
type rechecks struct {
	mu      sync.Mutex
	pending map[string]*recheck
	closed  bool
	running sync.WaitGroup
	// ctx is the context of the looks; Close ends it.
	ctx    context.Context
	cancel context.CancelFunc
}

type recheck struct{ stop func() bool }

// lookAgain looks at the steward's removal once more after d, in place of any
// look already set for it.
func (s *Service) lookAgain(stewardID string, d time.Duration) {
	c := &s.later
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if c.pending == nil {
		c.pending = make(map[string]*recheck)
		c.ctx, c.cancel = context.WithCancel(context.Background())
	}
	if old := c.pending[stewardID]; old != nil {
		old.stop()
	}
	entry := &recheck{}
	c.pending[stewardID] = entry
	entry.stop = s.after(d, func() { s.recheck(stewardID, entry) })
}

func (s *Service) after(d time.Duration, f func()) (stop func() bool) {
	if s.After != nil {
		return s.After(d, f)
	}
	return time.AfterFunc(d, f).Stop
}

// recheck is the later look entry stands for. It sets no further one.
func (s *Service) recheck(stewardID string, entry *recheck) {
	c := &s.later
	c.mu.Lock()
	if c.closed || c.pending[stewardID] != entry {
		c.mu.Unlock()
		return
	}
	delete(c.pending, stewardID)
	ctx := c.ctx
	c.running.Add(1)
	c.mu.Unlock()
	defer c.running.Done()

	if _, err := s.deliver(ctx, stewardID); err != nil {
		s.warn("the removal was not delivered", stewardID, err)
	}
}

// Close stops the later looks and waits for the ones that run. After it the
// service sets none.
func (s *Service) Close() {
	c := &s.later
	c.mu.Lock()
	c.closed = true
	for _, entry := range c.pending {
		entry.stop()
	}
	c.pending = nil
	if c.cancel != nil {
		c.cancel()
	}
	c.mu.Unlock()
	c.running.Wait()
}
