// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package scriptrelay

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// relayCallResult is what the script side of one relay call observed.
type relayCallResult struct {
	status int
	body   string
	header http.Header
	err    error
}

// relayCall performs one HTTP request over the relay socket, as the script
// helper does, and returns the response it read.
func relayCall(socketPath, method, path, body string) relayCallResult {
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		return relayCallResult{err: err}
	}
	defer func() { _ = conn.Close() }()
	_, err = fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: cfgms\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		method, path, len(body), body)
	if err != nil {
		return relayCallResult{err: err}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return relayCallResult{err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return relayCallResult{status: resp.StatusCode, body: string(b), header: resp.Header, err: err}
}

// relayResponse builds a CommandRelayResponse with params shaped as the steward
// sees them after the transport decode: sequence and status are float64.
func relayResponse(execID string, seq float64, status float64, body string, headers map[string]interface{}) *cpTypes.Command {
	params := map[string]interface{}{
		"execution_id": execID,
		"sequence":     seq,
		"status":       status,
		"body":         cpTypes.EncodeRelayBody([]byte(body)),
	}
	if headers != nil {
		params["headers"] = headers
	}
	return &cpTypes.Command{
		ID:        fmt.Sprintf("resp-%s-%v", execID, seq),
		Type:      cpTypes.CommandRelayResponse,
		StewardID: "steward-1",
		Timestamp: time.Now(),
		Params:    params,
	}
}

// waitForEvents waits until the relay has published n request events.
func waitForEvents(t *testing.T, events func() []cpTypes.Event, n int) []cpTypes.Event {
	t.Helper()
	require.Eventually(t, func() bool { return len(events()) >= n }, 30*time.Second, 5*time.Millisecond,
		"relay must publish request event %d", n)
	return events()
}

// recvResult waits for a relay call's result. The bound only catches a hang; no
// assertion depends on it being short.
func recvResult(t *testing.T, ch <-chan relayCallResult) relayCallResult {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(30 * time.Second):
		t.Fatal("relay call did not return")
		return relayCallResult{}
	}
}

// startCall starts a relay call in the background and waits until the relay has
// published its request event, which happens after the request is registered as
// the one waiting for an answer.
func startCall(t *testing.T, r *Relay, events func() []cpTypes.Event, n int, method, path, body string) <-chan relayCallResult {
	t.Helper()
	ch := make(chan relayCallResult, 1)
	go func() { ch <- relayCall(r.SocketPath(), method, path, body) }()
	evs := waitForEvents(t, events, n)
	require.EqualValues(t, n, evs[n-1].Details["sequence"])
	return ch
}

// TestRelay_AnswerIsMatchedToTheWaitingRequest proves an answer reaches the
// waiting request only when its sequence and execution are that request's. Each
// wrong answer is delivered while request 2 is waiting, before its own answer: had
// a wrong one been taken, the buffered slot would hold it and request 2 would
// read it instead of its own.
func TestRelay_AnswerIsMatchedToTheWaitingRequest(t *testing.T) {
	execID := uniqueExecID("test-exec-seq")
	r, events := newTestRelay(t, execID)
	r.Start(context.Background())
	defer r.Stop()

	first := startCall(t, r, events, 1, "GET", "/api/v1/one", "")
	r.DeliverRelayResponse(relayResponse(execID, 1, 200, "answer-to-one", nil))
	got := recvResult(t, first)
	require.NoError(t, got.err)
	require.Equal(t, "answer-to-one", got.body)

	// A duplicate of answer 1 while nothing waits.
	r.DeliverRelayResponse(relayResponse(execID, 1, 200, "duplicate-of-one", nil))

	second := startCall(t, r, events, 2, "GET", "/api/v1/two", "")
	r.DeliverRelayResponse(relayResponse(execID, 1, 200, "stale-answer-to-one", nil))
	r.DeliverRelayResponse(relayResponse("other-execution", 2, 200, "answer-from-other-execution", nil))
	r.DeliverRelayResponse(relayResponse(execID, 3, 200, "answer-to-future-three", nil))
	r.DeliverRelayResponse(relayResponse(execID, 2.5, 200, "fractional-sequence", nil))
	r.DeliverRelayResponse(relayResponse(execID, 2, 201, "answer-to-two", nil))
	r.DeliverRelayResponse(relayResponse(execID, 2, 200, "duplicate-of-two", nil))
	got = recvResult(t, second)
	require.NoError(t, got.err)
	assert.Equal(t, 201, got.status)
	assert.Equal(t, "answer-to-two", got.body)

	third := startCall(t, r, events, 3, "GET", "/api/v1/three", "")
	r.DeliverRelayResponse(relayResponse(execID, 3, 200, "answer-to-three", nil))
	got = recvResult(t, third)
	require.NoError(t, got.err)
	assert.Equal(t, "answer-to-three", got.body)
}

// TestRelay_IntegerSequenceAccepted proves an in-process answer whose sequence is
// an int or int64 is matched like the float64 the transport delivers.
func TestRelay_IntegerSequenceAccepted(t *testing.T) {
	for name, seq := range map[string]interface{}{"int": int(1), "int64": int64(1)} {
		t.Run(name, func(t *testing.T) {
			execID := uniqueExecID("test-exec-intseq")
			r, events := newTestRelay(t, execID)
			r.Start(context.Background())
			defer r.Stop()

			call := startCall(t, r, events, 1, "GET", "/api/v1/x", "")
			resp := relayResponse(execID, 1, 200, "ok", nil)
			resp.Params["sequence"] = seq
			r.DeliverRelayResponse(resp)
			got := recvResult(t, call)
			require.NoError(t, got.err)
			assert.Equal(t, "ok", got.body)
		})
	}
}

// TestRelay_UnansweredRequestTimesOut proves a request with no answer gets 504.
func TestRelay_UnansweredRequestTimesOut(t *testing.T) {
	r, _ := newTestRelay(t, uniqueExecID("test-exec-timeout"))
	r.responseTimeout = 10 * time.Millisecond
	r.Start(context.Background())
	defer r.Stop()

	got := relayCall(r.SocketPath(), "GET", "/api/v1/x", "")
	require.NoError(t, got.err)
	assert.Equal(t, http.StatusGatewayTimeout, got.status)
}

// TestRelay_DeliverAfterStop proves an answer delivered after Stop neither
// blocks nor panics.
func TestRelay_DeliverAfterStop(t *testing.T) {
	execID := uniqueExecID("test-exec-afterstop")
	r, _ := newTestRelay(t, execID)
	r.Start(context.Background())
	r.Stop()
	r.DeliverRelayResponse(relayResponse(execID, 1, 200, "late", nil))
}

// TestRelay_SilentConnectionDoesNotBlockStop proves a client that connects and
// sends nothing does not keep Stop from returning.
func TestRelay_SilentConnectionDoesNotBlockStop(t *testing.T) {
	r, _ := newTestRelay(t, uniqueExecID("test-exec-silent"))
	r.Start(context.Background())

	conn, err := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	// Wait until the relay has accepted the connection and is reading from it.
	require.Eventually(t, func() bool {
		r.connMu.Lock()
		defer r.connMu.Unlock()
		return r.conn != nil
	}, 30*time.Second, 5*time.Millisecond)

	stopped := make(chan struct{})
	go func() { r.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop must return while a silent connection is open")
	}
}

// TestRelay_SilentConnectionIsClosedAfterReadTimeout proves a connection that
// sends no request is closed once the read deadline passes.
func TestRelay_SilentConnectionIsClosedAfterReadTimeout(t *testing.T) {
	r, _ := newTestRelay(t, uniqueExecID("test-exec-readto"))
	r.readTimeout = 20 * time.Millisecond
	r.Start(context.Background())
	defer r.Stop()

	conn, err := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(30*time.Second)))
	n, err := conn.Read(make([]byte, 1))
	assert.Zero(t, n)
	assert.ErrorIs(t, err, io.EOF, "the relay must close the silent connection")
}

// TestRelay_RequestBodyOverCapRefused proves a body over the 1 MiB cap is answered
// 413 and never forwarded, whether its length is declared or chunked.
func TestRelay_RequestBodyOverCapRefused(t *testing.T) {
	big := strings.Repeat("a", maxRequestBody+1)
	for _, chunked := range []bool{false, true} {
		t.Run(fmt.Sprintf("chunked=%v", chunked), func(t *testing.T) {
			r, events := newTestRelay(t, uniqueExecID("test-exec-big"))
			r.Start(context.Background())
			defer r.Stop()

			conn, err := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			go func() {
				if chunked {
					_, _ = fmt.Fprintf(conn, "POST /api/v1/x HTTP/1.1\r\nHost: cfgms\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(big), big)
				} else {
					_, _ = fmt.Fprintf(conn, "POST /api/v1/x HTTP/1.1\r\nHost: cfgms\r\nContent-Length: %d\r\n\r\n%s", len(big), big)
				}
			}()
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
			assert.Len(t, events(), 0, "an oversized request must not be forwarded")
		})
	}
}

// TestRelay_RequestBodyAtCapForwarded proves a body of exactly the cap is forwarded.
func TestRelay_RequestBodyAtCapForwarded(t *testing.T) {
	execID := uniqueExecID("test-exec-atcap")
	r, events := newTestRelay(t, execID)
	r.Start(context.Background())
	defer r.Stop()

	body := strings.Repeat("b", maxRequestBody)
	call := startCall(t, r, events, 1, "POST", "/api/v1/x", body)
	got, ok := cpTypes.DecodeRelayBody(events()[0].Details["body"])
	require.True(t, ok)
	assert.Equal(t, len(body), len(got))
	r.DeliverRelayResponse(relayResponse(execID, 1, 200, "", nil))
	require.NoError(t, recvResult(t, call).err)
}

// TestRelay_RequestBodyReadErrorRefused proves a body that ends before its
// declared length is answered 400 and never forwarded.
func TestRelay_RequestBodyReadErrorRefused(t *testing.T) {
	r, events := newTestRelay(t, uniqueExecID("test-exec-short"))
	r.Start(context.Background())
	defer r.Stop()

	conn, err := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = fmt.Fprintf(conn, "POST /api/v1/x HTTP/1.1\r\nHost: cfgms\r\nContent-Length: 10\r\n\r\nabc")
	require.NoError(t, err)
	require.NoError(t, conn.(*net.UnixConn).CloseWrite())

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Len(t, events(), 0, "a truncated request must not be forwarded")
}

// TestRelay_OnlyContentTypeAndAcceptForwarded proves request headers such as
// Authorization and Cookie never leave the device.
func TestRelay_OnlyContentTypeAndAcceptForwarded(t *testing.T) {
	execID := uniqueExecID("test-exec-reqhdr")
	r, events := newTestRelay(t, execID)
	r.Start(context.Background())
	defer r.Stop()

	conn, err := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = fmt.Fprintf(conn, "GET /api/v1/x HTTP/1.1\r\nHost: cfgms\r\nAuthorization: Bearer secret\r\nCookie: s=1\r\nX-Custom: c\r\nAccept: application/json\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)

	evs := waitForEvents(t, events, 1)
	assert.Equal(t, map[string]string{"Accept": "application/json", "Content-Type": "application/json"}, evs[0].Details["headers"])
	r.DeliverRelayResponse(relayResponse(execID, 1, 200, "", nil))
}

// TestRelay_ResponseStatusValidated proves only an integral float64 status in
// 200-599 is passed to the script, anything else becomes 502 with no body, and
// 204 and 304 carry no body.
func TestRelay_ResponseStatusValidated(t *testing.T) {
	cases := []struct {
		name       string
		status     interface{}
		wantStatus int
		wantBody   string
	}{
		{"200", float64(200), 200, "payload"},
		{"599", float64(599), 599, "payload"},
		{"404", float64(404), 404, "payload"},
		{"199", float64(199), 502, ""},
		{"100", float64(100), 502, ""},
		{"600", float64(600), 502, ""},
		{"fraction", float64(200.5), 502, ""},
		{"int", int(200), 502, ""},
		{"string", "200", 502, ""},
		{"missing", nil, 502, ""},
		{"204", float64(204), 204, ""},
		{"304", float64(304), 304, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			execID := uniqueExecID("test-exec-status")
			r, events := newTestRelay(t, execID)
			r.Start(context.Background())
			defer r.Stop()

			conn, err := net.DialTimeout("unix", r.SocketPath(), 2*time.Second)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			_, err = fmt.Fprintf(conn, "GET /api/v1/x HTTP/1.1\r\nHost: cfgms\r\nConnection: close\r\n\r\n")
			require.NoError(t, err)
			waitForEvents(t, events, 1)

			resp := relayResponse(execID, 1, 0, "payload", nil)
			if tc.status == nil {
				delete(resp.Params, "status")
			} else {
				resp.Params["status"] = tc.status
			}
			r.DeliverRelayResponse(resp)

			raw, err := io.ReadAll(conn)
			require.NoError(t, err)
			head, body, found := strings.Cut(string(raw), "\r\n\r\n")
			require.True(t, found, "response %q", raw)
			assert.True(t, strings.HasPrefix(head, fmt.Sprintf("HTTP/1.1 %d ", tc.wantStatus)), "status line of %q", head)
			assert.Contains(t, head, fmt.Sprintf("\r\nContent-Length: %d", len(tc.wantBody)))
			assert.Equal(t, tc.wantBody, body)
		})
	}
}

// TestRelay_ResponseBodyMustBeEncoded proves a response body without the b64:
// prefix, or of another type, is never passed to the script: the script sees 502
// and an empty body.
func TestRelay_ResponseBodyMustBeEncoded(t *testing.T) {
	cases := map[string]interface{}{
		"plain base64": "aGVsbG8=",
		"float64":      float64(1234),
		"bool":         true,
		"missing":      nil,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			execID := uniqueExecID("test-exec-body")
			r, events := newTestRelay(t, execID)
			r.Start(context.Background())
			defer r.Stop()

			resCh := make(chan relayCallResult, 1)
			go func() { resCh <- relayCall(r.SocketPath(), "GET", "/api/v1/x", "") }()
			waitForEvents(t, events, 1)

			resp := relayResponse(execID, 1, 200, "", nil)
			if body == nil {
				delete(resp.Params, "body")
			} else {
				resp.Params["body"] = body
			}
			r.DeliverRelayResponse(resp)

			got := recvResult(t, resCh)
			require.NoError(t, got.err)
			assert.Equal(t, http.StatusBadGateway, got.status)
			assert.Empty(t, got.body)
		})
	}
}

// TestRelay_RequestEventCarriesEncodedBody proves the request body reaches the
// controller in the b64: form.
func TestRelay_RequestEventCarriesEncodedBody(t *testing.T) {
	execID := uniqueExecID("test-exec-reqbody")
	r, events := newTestRelay(t, execID)
	r.Start(context.Background())
	defer r.Stop()

	resCh := make(chan relayCallResult, 1)
	go func() { resCh <- relayCall(r.SocketPath(), "POST", "/api/v1/y?q=1", `{"a":1}`) }()
	evs := waitForEvents(t, events, 1)

	assert.Equal(t, "POST", evs[0].Details["method"])
	assert.Equal(t, "/api/v1/y?q=1", evs[0].Details["path"])
	body, ok := cpTypes.DecodeRelayBody(evs[0].Details["body"])
	require.True(t, ok, "request body must be b64:-encoded, got %#v", evs[0].Details["body"])
	assert.Equal(t, `{"a":1}`, string(body))

	r.DeliverRelayResponse(relayResponse(execID, 1, 200, "{}", nil))
	got := recvResult(t, resCh)
	require.NoError(t, got.err)
	assert.Equal(t, 200, got.status)
}

// TestRelay_OnlyContentTypeHeaderIsForwarded proves the controller's headers are
// not copied to the script's connection: only a clean Content-Type is.
func TestRelay_OnlyContentTypeHeaderIsForwarded(t *testing.T) {
	cases := []struct {
		name        string
		headers     map[string]interface{}
		wantCT      string
		wantNoExtra []string
	}{
		{
			name:        "content type kept, others dropped",
			headers:     map[string]interface{}{"Content-Type": "application/json", "Set-Cookie": "a=b", "X-Test": "x"},
			wantCT:      "application/json",
			wantNoExtra: []string{"Set-Cookie", "X-Test"},
		},
		{
			name:        "lower-case content type key",
			headers:     map[string]interface{}{"content-type": "text/plain"},
			wantCT:      "text/plain",
			wantNoExtra: nil,
		},
		{
			name:        "content type with CRLF dropped",
			headers:     map[string]interface{}{"Content-Type": "text/plain\r\nX-Injected: 1"},
			wantCT:      "",
			wantNoExtra: []string{"X-Injected"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			execID := uniqueExecID("test-exec-hdr")
			r, events := newTestRelay(t, execID)
			r.Start(context.Background())
			defer r.Stop()

			resCh := make(chan relayCallResult, 1)
			go func() { resCh <- relayCall(r.SocketPath(), "GET", "/api/v1/x", "") }()
			waitForEvents(t, events, 1)
			r.DeliverRelayResponse(relayResponse(execID, 1, 200, "hello", tc.headers))

			got := recvResult(t, resCh)
			require.NoError(t, got.err)
			assert.Equal(t, "hello", got.body)
			assert.Equal(t, tc.wantCT, got.header.Get("Content-Type"))
			assert.Equal(t, "5", got.header.Get("Content-Length"))
			for _, h := range tc.wantNoExtra {
				assert.Empty(t, got.header.Get(h), "header %s must not be forwarded", h)
			}
		})
	}
}
