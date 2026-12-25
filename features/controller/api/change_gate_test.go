// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gateAnswer is the answer to a request that was sent to a real HTTP server.
type gateAnswer struct {
	code       int
	body       string
	retryAfter string
	cookies    int
	took       time.Duration
}

func askGate(t *testing.T, url, method, path string, set func(*http.Request)) gateAnswer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url+path, strings.NewReader("{}"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if set != nil {
		set(req)
	}
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return gateAnswer{code: resp.StatusCode, body: string(body), retryAfter: resp.Header.Get("Retry-After"),
		cookies: len(resp.Cookies()), took: time.Since(start)}
}

// While changes are paused, a request that can write is refused with a clear answer before
// its response would be lost, and what only reads goes on. A session is neither checked nor
// renewed then, so it is good after the pause.
func TestPauseChanges_RefusesWhatCanWrite(t *testing.T) {
	srv, mgr, _ := setupTestServerWithWebSession(t, time.Now)
	cookie := issueWebSession(t, srv, mgr, "gate-user", "default")
	key, err := srv.generateEphemeralKey("gate", []string{"steward:list"}, time.Hour, "default")
	require.NoError(t, err)
	server := httptest.NewServer(srv.GetRouter())
	t.Cleanup(server.Close)
	withCookie := func(r *http.Request) { r.AddCookie(cookie) }
	withKey := func(r *http.Request) { r.Header.Set("X-API-Key", key.Key) }

	resume, err := srv.PauseChanges(t.Context())
	require.NoError(t, err)

	refused := map[string]struct {
		method, path string
		set          func(*http.Request)
	}{
		"change without a credential": {http.MethodPost, "/api/v1/register", nil},
		"change with an API key":      {http.MethodPost, "/api/v1/registration/approve-all", withKey},
		"change in a session":         {http.MethodDelete, "/api/v1/api-keys/x", withCookie},
		"read in a web session":       {http.MethodGet, "/api/v1/stewards", withCookie},
		"read in a bearer session": {http.MethodGet, "/api/v1/stewards", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+cookie.Value)
		}},
		"claim of a registration": {http.MethodGet, registrationStatusPath + "x", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer registration-token")
		}},
	}
	var group sync.WaitGroup
	answers := make(map[string]gateAnswer, len(refused))
	var mu sync.Mutex
	for name, tc := range refused {
		group.Go(func() {
			answer := askGate(t, server.URL, tc.method, tc.path, tc.set)
			mu.Lock()
			defer mu.Unlock()
			answers[name] = answer
		})
	}
	read := askGate(t, server.URL, http.MethodGet, "/api/v1/stewards", withKey)
	// The key counts, so the cookie beside it is not looked at.
	both := askGate(t, server.URL, http.MethodGet, "/api/v1/stewards", func(r *http.Request) { withKey(r); withCookie(r) })
	health := askGate(t, server.URL, http.MethodGet, "/api/v1/health", withCookie)
	ready := askGate(t, server.URL, http.MethodGet, "/api/v1/ready", withCookie)
	page := askGate(t, server.URL, http.MethodGet, "/", withCookie)
	group.Wait()

	for name := range refused {
		answer := answers[name]
		assert.Equal(t, http.StatusServiceUnavailable, answer.code, name)
		assert.Contains(t, answer.body, "CHANGES_PAUSED", name)
		assert.Equal(t, "30", answer.retryAfter, name)
		assert.Zero(t, answer.cookies, name)
		assert.Less(t, answer.took, 2*changePauseWait, name)
	}
	assert.Equal(t, http.StatusOK, read.code, read.body)
	assert.Equal(t, http.StatusOK, both.code, both.body)
	for name, answer := range map[string]gateAnswer{"health": health, "ready": ready, "page": page} {
		assert.NotContains(t, answer.body, "CHANGES_PAUSED", name)
	}
	assert.Less(t, read.took+both.took+health.took+ready.took+page.took, changePauseWait, "none of them waits")

	resume()
	after := askGate(t, server.URL, http.MethodGet, "/api/v1/stewards", withCookie)
	assert.Contains(t, []int{http.StatusOK, http.StatusForbidden}, after.code, "the session is known: %s", after.body)
	assert.NotZero(t, after.cookies, "and is renewed again")
}

// A request that comes during a short pause is carried out after it.
func TestPauseChanges_ShortPauseIsWaitedFor(t *testing.T) {
	srv := setupTestServer(t)
	server := httptest.NewServer(srv.GetRouter())
	t.Cleanup(server.Close)
	resume, err := srv.PauseChanges(t.Context())
	require.NoError(t, err)
	time.AfterFunc(300*time.Millisecond, resume)

	answer := askGate(t, server.URL, http.MethodPost, "/api/v1/register", nil)
	assert.NotContains(t, answer.body, "CHANGES_PAUSED")
	assert.GreaterOrEqual(t, answer.took, 250*time.Millisecond)
}

// slowRequest sends the head of a change whose body follows when the caller writes it.
func slowRequest(t *testing.T, server *httptest.Server, contentType string) net.Conn {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = io.WriteString(conn, "POST /api/v1/register HTTP/1.1\r\nHost: controller\r\nContent-Type: "+
		contentType+"\r\nContent-Length: 2\r\n\r\n")
	require.NoError(t, err)
	return conn
}

// A caller without a credential cannot hold a pause up by sending a body slowly, whatever
// type it gives it: the request counts once the body is there.
func TestPauseChanges_DoesNotWaitForTheBodyOfAStranger(t *testing.T) {
	srv := setupTestServer(t)
	arrived := make(chan struct{}, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		srv.GetRouter().ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	for _, contentType := range []string{"application/json", "application/octet-stream"} {
		slowRequest(t, server, contentType)
		<-arrived
	}
	require.Never(t, func() bool { return !srv.changes.drained() }, 500*time.Millisecond, 5*time.Millisecond)
	resume, err := srv.PauseChanges(t.Context())
	require.NoError(t, err)
	resume()
}

// The refusal reaches a client whose body took so long that the server's time to answer is
// over when the wait ends.
func TestPauseChanges_RefusalAfterALateBodyArrives(t *testing.T) {
	srv := setupTestServer(t)
	server := httptest.NewUnstartedServer(srv.GetRouter())
	server.Config.WriteTimeout = changePauseWait
	server.Start()
	t.Cleanup(server.Close)
	resume, err := srv.PauseChanges(t.Context())
	require.NoError(t, err)
	defer resume()

	conn := slowRequest(t, server, "application/json")
	time.Sleep(changePauseWait / 5)
	_, err = io.WriteString(conn, "{}")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Contains(t, string(body), "CHANGES_PAUSED")
}

// The pause begins once the changes in progress have been answered. When one takes longer,
// there is no pause.
func TestChangeGate_WaitsForChangesInProgress(t *testing.T) {
	var gate changeGate
	leave, _ := gate.enter()
	require.NotNil(t, leave)

	resume, err := gate.pause(t.Context(), 50*time.Millisecond)
	require.ErrorIs(t, err, ErrChangesInProgress)
	require.Nil(t, resume)
	other, _ := gate.enter()
	require.NotNil(t, other, "the gate is open again")
	other()

	time.AfterFunc(100*time.Millisecond, leave)
	start := time.Now()
	resume, err = gate.pause(t.Context(), time.Minute)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, time.Since(start), 90*time.Millisecond)
	refused, reopened := gate.enter()
	require.Nil(t, refused)
	resume()
	resume() // may be called again
	<-reopened
	leave, _ = gate.enter()
	require.NotNil(t, leave)
	leave()
}

// A change that has been in progress for long, as the start of a fan-out can be, does not
// close the gate for the other requests at all.
func TestChangeGate_LongChangePutsThePauseOff(t *testing.T) {
	var gate changeGate
	leave, _ := gate.enter()
	require.NotNil(t, leave)
	for since := range gate.running {
		*since = since.Add(-changeInProgressLimit)
	}
	start := time.Now()
	_, err := gate.pause(t.Context(), time.Minute)
	require.ErrorIs(t, err, ErrChangesInProgress)
	assert.Less(t, time.Since(start), 10*time.Second, "at once")
	leave()
	leave() // may be called again
	resume, err := gate.pause(t.Context(), time.Second)
	require.NoError(t, err)
	resume()
}

func TestChangeGate_EndedContextPausesNothing(t *testing.T) {
	var gate changeGate
	leave, _ := gate.enter()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err := gate.pause(ctx, time.Minute)
	require.ErrorIs(t, err, context.Canceled)
	leave()

	resume, err := gate.pause(t.Context(), time.Second)
	require.NoError(t, err)
	_, err = gate.pause(ctx, time.Second) // while another pause holds
	require.ErrorIs(t, err, context.Canceled)
	resume()
}

// A read in a session writes only while the session is checked, so one that goes on for
// long, a download or a websocket, does not keep a pause from beginning.
func TestPauseChanges_DoesNotWaitForALongReadInASession(t *testing.T) {
	srv, mgr, _ := setupTestServerWithWebSession(t, time.Now)
	cookie := issueWebSession(t, srv, mgr, "gate-user", "default")
	reading, done := make(chan struct{}), make(chan struct{})
	handler := srv.authenticationMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(reading)
		<-done
	}))
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		r := httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil)
		r.AddCookie(cookie)
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}()
	<-reading
	start := time.Now()
	resume, err := srv.PauseChanges(t.Context())
	require.NoError(t, err)
	assert.Less(t, time.Since(start), changeInProgressLimit)
	resume()
	close(done)
	<-ended
}
