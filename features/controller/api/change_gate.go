// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// changePauseWait is how long a request waits for the end of a pause before it is
	// refused. It leaves the larger part of the 15 seconds in which the HTTP servers
	// answer (WriteTimeout in Server.Start) for the request itself. The refusal has as
	// long again to reach the client.
	changePauseWait = 5 * time.Second

	// changeInProgressLimit is the age from which a change in progress is not waited for:
	// it can take minutes (a workflow fan-out does), so the pause does not begin at all.
	changeInProgressLimit = 5 * time.Second

	// changeDrainLimit is how long PauseChanges waits for the younger changes in progress.
	changeDrainLimit = 10 * time.Second

	// changePauseRetryAfter is the Retry-After of a refused request.
	changePauseRetryAfter = 30 * time.Second

	changeDrainPoll = 20 * time.Millisecond
)

// ErrChangesInProgress means that PauseChanges found a change that takes too long to wait
// for. Nothing is paused then.
var ErrChangesInProgress = errors.New("a change through the API is still in progress")

// changeGate keeps the requests that can write to the controller's database from meeting a
// long write lock on it: such a request would not be answered in time, and its change
// would still be stored later. While the gate is closed they are refused before they write.
// The zero value is an open gate.
type changeGate struct {
	mu       sync.Mutex
	running  map[*time.Time]struct{} // when each request that passed the gate and can still write did so
	reopened chan struct{}           // nil while the gate is open; closed when it opens again
}

// enter registers a request and returns the function that ends it, which may be called
// again. While the gate is closed it returns the channel that is closed when the gate opens.
func (g *changeGate) enter() (leave func(), reopened <-chan struct{}) {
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
// leaves the gate open and returns ErrChangesInProgress when a change is in progress for
// changeInProgressLimit.
func (g *changeGate) close() (open func(), reopened <-chan struct{}, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reopened != nil {
		return nil, g.reopened, nil
	}
	for since := range g.running {
		if time.Since(*since) >= changeInProgressLimit {
			return nil, nil, ErrChangesInProgress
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

func (g *changeGate) drained() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.running) == 0
}

// pause closes the gate and waits until drained. See Server.PauseChanges.
func (g *changeGate) pause(ctx context.Context, limit time.Duration) (resume func(), err error) {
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
	tick := time.NewTicker(changeDrainPoll)
	defer tick.Stop()
	for end := time.Now().Add(limit); !g.drained(); {
		if time.Now().After(end) {
			open()
			return nil, ErrChangesInProgress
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

// PauseChanges stops the requests that can write to the controller's database: those that
// can change something (canChange), and the check of a session, which writes. It returns
// once the ones in progress are over. Until resume is called, a new one waits for a moment
// and is then refused with 503 and Retry-After, and nothing of it is carried out later.
// Other requests go on.
//
// When a change takes too long to wait for, or ctx ends, PauseChanges returns an error
// (ErrChangesInProgress or that of ctx) and nothing is paused.
func (s *Server) PauseChanges(ctx context.Context) (resume func(), err error) {
	return s.changes.pause(ctx, changeDrainLimit)
}

// changeGateMiddleware applies the pause of PauseChanges to the requests that can change
// something. authenticationMiddleware applies it to the check of a session.
func (s *Server) changeGateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !canChange(r) {
			next.ServeHTTP(w, r)
			return
		}
		if leave, ok := s.passChangeGate(w, r); ok {
			defer leave()
			next.ServeHTTP(w, r)
		}
	})
}

// passChangeGate passes the gate or answers the request with a refusal.
func (s *Server) passChangeGate(w http.ResponseWriter, r *http.Request) (leave func(), ok bool) {
	if leave = s.enterChange(r.Context()); leave != nil {
		return leave, true
	}
	// The body may have taken most of the time in which the server answers. A writer without
	// a deadline, as in a test, needs none.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(changePauseWait))
	w.Header().Set("Retry-After", strconv.Itoa(int(changePauseRetryAfter.Seconds())))
	s.writeErrorResponse(w, http.StatusServiceUnavailable,
		"The controller is not accepting changes at the moment. This request was not carried out; send it again later",
		"CHANGES_PAUSED")
	return nil, false
}

// enterChange passes the gate, or returns nil when it stays closed for changePauseWait.
func (s *Server) enterChange(ctx context.Context) (leave func()) {
	timeout := time.NewTimer(changePauseWait)
	defer timeout.Stop()
	for {
		leave, reopened := s.changes.enter()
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

// registrationStatusPath is the prefix of the one read that changes something without a
// session: the poll of an approved registration claims it (handleRegistrationStatus).
const registrationStatusPath = "/api/v1/registration/status/"

// canChange reports whether r can change something by itself, apart from its session.
func canChange(r *http.Request) bool {
	switch r.Method {
	case http.MethodOptions:
		return false
	case http.MethodGet, http.MethodHead:
		return strings.HasPrefix(r.URL.Path, registrationStatusPath)
	default:
		return true
	}
}

// presentsSession reports whether r carries a session credential, valid or not, that
// authenticate looks at: a cookie beside a header credential is not one.
func presentsSession(r *http.Request) bool {
	if _, _, present := sessionBearerToken(r); present {
		return true
	}
	if hasHeaderCredentials(r) {
		return false
	}
	_, err := r.Cookie(cookieWebSession)
	return err == nil
}
