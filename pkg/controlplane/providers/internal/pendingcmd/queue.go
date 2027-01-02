// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package pendingcmd holds the commands a steward-side control plane provider
// receives before a command handler is subscribed, and hands them to the handler
// when it subscribes (Issue #4678).
//
// A steward opens its control stream before it has built its command handler, and
// the controller sends commands as soon as the stream registers — the on-connect
// signing-cert refresh, queued deliveries. A provider that drops commands with no
// handler loses exactly those; the lost signing-cert push leaves a steward that
// missed a rotation unable to verify anything the controller sends it.
package pendingcmd

import (
	"context"
	"sync"

	"github.com/cfgis/cfgms/pkg/controlplane/types"
)

// DefaultLimit bounds the commands held before subscription. The window is the
// time between a steward opening its control stream and subscribing — normally
// milliseconds — so the limit only matters for a misbehaving sender.
const DefaultLimit = 256

// Handler is the command handler signature (interfaces.CommandHandler), declared
// here so the controlplane interfaces package need not be imported.
type Handler = func(ctx context.Context, sc *types.SignedCommand) error

// Queue routes a provider's received commands: live to the subscribed handler,
// or held in arrival order while no handler is subscribed or a backlog is still
// draining. The zero value is not usable; call New.
type Queue struct {
	mu       sync.Mutex
	handler  Handler
	backlog  []*types.SignedCommand
	draining bool
	limit    int

	// pushes holds the open places of the admitted push_signing_cert commands,
	// oldest first.
	pushes []*pushPlace
}

// pushPlace is the place of one push_signing_cert command in stream order.
type pushPlace struct {
	ended  bool
	passed chan struct{} // closed when this push and every one before it have ended
}

// New returns a Queue holding at most limit commands (DefaultLimit if limit <= 0).
func New(limit int) *Queue {
	if limit <= 0 {
		limit = DefaultLimit
	}
	return &Queue{limit: limit}
}

// Admit takes a received command. It returns the handler when the command
// should be dispatched now. It returns nil when the command was held instead —
// no handler yet, or a backlog still draining ahead of it — with dropped set if
// the backlog was full and the command was discarded.
//
// Admit sets the command's stream position, so a provider calls it from its receive
// loop, in stream order, before it starts a goroutine for the command. A dropped
// command gets no position.
func (q *Queue) Admit(sc *types.SignedCommand) (h Handler, dropped bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.handler != nil && !q.draining {
		sc.Position = q.nextPosition(sc)
		return q.handler, false
	}
	if len(q.backlog) >= q.limit {
		return nil, true
	}
	sc.Position = q.nextPosition(sc)
	q.backlog = append(q.backlog, sc)
	return nil, false
}

// nextPosition returns the position behind every push admitted so far and, when sc is a
// push itself, opens its place. q.mu must be held.
func (q *Queue) nextPosition(sc *types.SignedCommand) *types.StreamPosition {
	var earlier <-chan struct{}
	if n := len(q.pushes); n > 0 {
		earlier = q.pushes[n-1].passed
	}
	if sc.Command.Type != types.CommandPushSigningCert {
		return types.NewStreamPosition(earlier, nil)
	}
	place := &pushPlace{passed: make(chan struct{})}
	q.pushes = append(q.pushes, place)
	return types.NewStreamPosition(earlier, func() { q.endPush(place) })
}

// endPush ends place. The places behind it pass once every earlier one has ended too.
func (q *Queue) endPush(place *pushPlace) {
	q.mu.Lock()
	defer q.mu.Unlock()
	place.ended = true
	for len(q.pushes) > 0 && q.pushes[0].ended {
		close(q.pushes[0].passed)
		q.pushes[0] = nil
		q.pushes = q.pushes[1:]
	}
}

// Deliver runs h for sc and returns its error. It ends the place of a push that h did
// not accept, because h returned an error or panicked; a panic goes on to the caller.
// The place of an accepted push stays open until the handler ends it.
func Deliver(ctx context.Context, h Handler, sc *types.SignedCommand) error {
	accepted := false
	defer func() {
		if !accepted {
			sc.Position.EndPush()
		}
	}()
	err := h(ctx, sc)
	accepted = err == nil
	return err
}

// Subscribe sets the handler. It reports whether held commands are waiting; if
// so the caller must run Drain, and until Drain finishes every newly admitted
// command queues behind the backlog so arrival order is preserved.
func (q *Queue) Subscribe(h Handler) (mustDrain bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.handler = h
	if h == nil || len(q.backlog) == 0 || q.draining {
		return false
	}
	q.draining = true
	return true
}

// Drain hands each held command, oldest first, to dispatch together with the
// current handler, until the backlog is empty. dispatch runs on Drain's
// goroutine and must finish with a command before Drain takes the next one.
func (q *Queue) Drain(dispatch func(h Handler, sc *types.SignedCommand)) {
	for {
		q.mu.Lock()
		if len(q.backlog) == 0 || q.handler == nil {
			q.draining = false
			q.mu.Unlock()
			return
		}
		sc := q.backlog[0]
		q.backlog[0] = nil
		q.backlog = q.backlog[1:]
		h := q.handler
		q.mu.Unlock()

		dispatch(h, sc)
	}
}

// Reset clears the handler, discards held commands and closes every open place
// (provider Stop).
func (q *Queue) Reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.handler = nil
	q.backlog = nil
	q.draining = false
	for _, place := range q.pushes {
		close(place.passed)
	}
	q.pushes = nil
}
