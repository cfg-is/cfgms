// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package scriptrelay implements the per-execution API relay for library
// scripts with a non-empty RequiredAPIScope. The relay opens a unix socket
// (Linux/macOS) or named pipe (Windows) and proxies the script's REST calls over
// the steward's existing mTLS connection to the controller. The script reaches
// the relay through its environment only (CFGMS_API_SOCKET and a helper on the
// shell's search path, see InstallHelper); the steward never changes the
// script text.
//
// A relay serves only the process tree of its own run: before a request on a
// connection is read, the connecting process must be the script's root process
// (reported by the executor through ScriptStarted) or one of its descendants
// (Linux, macOS), or a member of the run's Job Object (Windows). Any other
// connection is closed unread.
package scriptrelay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// defaultResponseTimeout bounds how long one script API call waits for the controller.
const defaultResponseTimeout = 30 * time.Second

// defaultReadTimeout bounds how long the relay waits for the script to send one
// complete request, so a connection that stays silent is closed.
const defaultReadTimeout = 30 * time.Second

// maxRequestBody is the largest request body the relay forwards; a larger one is
// answered 413.
const maxRequestBody = 1 << 20

// forwardedRequestHeaders are the only request headers sent to the controller;
// credentials and anything else the script sets stay on the device.
var forwardedRequestHeaders = []string{"Content-Type", "Accept"}

// maxExecIDLabelLen bounds how much of the execution ID is embedded in the socket
// directory or pipe name. The worst-case unix socket path is a ~49-byte macOS
// $TMPDIR + "/cfgms-" (7) + label + "-" (1) + a 10-digit os.MkdirTemp suffix +
// "/api.sock" (9) = 76 + label bytes, which must stay under the 104-byte macOS
// sun_path limit. 24 bytes keeps that path at 100 while still carrying enough
// of the execution ID for CFGMS_API_SOCKET consumers to identify the execution.
const maxExecIDLabelLen = 24

// execIDLabel returns the execution ID reduced to [A-Za-z0-9_-], every other
// character replaced by '_', truncated to maxExecIDLabelLen. It only labels the
// socket directory or pipe; uniqueness and unpredictability come from a random
// suffix, so the label never makes the path predictable.
func execIDLabel(executionID string) string {
	var b strings.Builder
	for _, c := range executionID {
		if b.Len() >= maxExecIDLabelLen {
			break
		}
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// StatusCallback is called to publish control-plane events to the controller.
// Same type as commands.StatusCallback to avoid cross-package imports.
type StatusCallback func(ctx context.Context, event *cpTypes.Event)

// Relay manages the per-execution socket / named-pipe for script API relay.
// It accepts HTTP requests from the script process, forwards them as
// EventRelayRequest events to the controller, and writes back the
// CommandRelayResponse it receives via DeliverRelayResponse.
//
// Only one connection is accepted at a time (scripts are single-threaded
// API callers). Each connection handles exactly one HTTP request-response
// cycle, then closes. Stop must be called after script execution completes.
type Relay struct {
	executionID string
	stewardID   string

	// runAs is the account a logged_in_user script runs as, nil when the script
	// runs as the steward's own account. On Linux and macOS the socket
	// directory, the socket and the helper directory are given to its primary
	// group (owner unchanged); on Windows the pipe DACL grants its SID read and
	// write.
	runAs *script.ExecutionUser

	// rootOnce guards the single write of root; rootReady is closed after it,
	// by ScriptStarted or by Stop. root is the run's script process tree, nil
	// when it was never reported or could not be recorded: every connection is
	// then refused.
	rootOnce  sync.Once
	rootReady chan struct{}
	root      *processRoot

	// refused counts refused connections (atomic), for refuse and Stop.
	refused int64

	// socketPath is the path advertised to the script via CFGMS_API_SOCKET.
	socketPath string

	// publish sends EventRelayRequest events to the controller.
	publish StatusCallback

	seq int64 // atomic; per-relay request sequence counter

	// responseTimeout bounds the wait for the controller's answer to one request.
	responseTimeout time.Duration

	// pendingMu guards pendingSeq and pendingCh: the sequence of the request now
	// waiting for an answer (0 when none) and the channel its answer goes to.
	pendingMu  sync.Mutex
	pendingSeq int64
	pendingCh  chan *cpTypes.Command

	// readTimeout bounds the wait for one complete request from the script.
	readTimeout time.Duration

	// connMu guards conn, the connection being served, so Stop can close it.
	connMu sync.Mutex
	conn   net.Conn

	ln       net.Listener
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	// helperMu guards removeHelper, which removes the helper directory
	// InstallHelper wrote (nil when there is none), and helperClosed, set by
	// Stop so no helper directory is written after it.
	helperMu     sync.Mutex
	removeHelper func()
	helperClosed bool

	logger logging.Logger
}

// NewRelay creates a Relay for the given execution. Call Start to begin
// accepting connections, and pass ScriptStarted to the executor
// (script.Executor.SetOnStart) so the relay learns the process tree it serves.
// The caller is responsible for calling Stop after script execution completes
// to clean up the socket directory.
//
// runAs is the account a logged_in_user script runs as (script.ResolveExecutionUser),
// nil for a script that runs as the steward's own account. The socket (Linux,
// macOS: group access for its primary group; Windows: a pipe ACE for its SID)
// and the helper directory are made usable by it.
func NewRelay(executionID, stewardID string, runAs *script.ExecutionUser, publish StatusCallback, logger logging.Logger) (*Relay, error) {
	if executionID == "" {
		return nil, fmt.Errorf("relay: executionID must not be empty")
	}
	r := &Relay{
		executionID:     executionID,
		stewardID:       stewardID,
		runAs:           runAs,
		publish:         publish,
		responseTimeout: defaultResponseTimeout,
		readTimeout:     defaultReadTimeout,
		rootReady:       make(chan struct{}),
		stopCh:          make(chan struct{}),
		logger:          logger,
	}
	if err := initSocket(r); err != nil {
		return nil, fmt.Errorf("relay: init socket: %w", err)
	}
	return r, nil
}

// SocketPath returns the socket path that should be set in CFGMS_API_SOCKET.
func (r *Relay) SocketPath() string { return r.socketPath }

// Start begins accepting connections in a background goroutine.
func (r *Relay) Start(ctx context.Context) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.serveLoop(ctx)
	}()
}

// ScriptStarted records the run's script process: its root process and, on
// Windows, the Job Object that holds it and every process it starts. It is the
// hook the executor calls right after the process started
// (script.Executor.SetOnStart). Only the first call counts, and none after
// Stop. When the root cannot be recorded (the process is already gone, or on
// Windows it has no job) every connection is refused.
func (r *Relay) ScriptStarted(p script.StartedProcess) {
	r.rootOnce.Do(func() {
		root, err := newProcessRoot(p, r.expectedPeerUID())
		if err != nil {
			r.logger.Warn("relay: cannot record the script process; every connection will be refused",
				"execution_id", logging.SanitizeLogValue(r.executionID),
				"error", logging.SanitizeLogValue(err.Error()))
			root = nil
		}
		r.root = root
		close(r.rootReady)
	})
}

// Stop stops accepting connections, closes the connection being served, waits
// for the serve loop to end and cleans up the socket and the helper directory.
func (r *Relay) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
		// A ScriptStarted after Stop records nothing.
		r.rootOnce.Do(func() { close(r.rootReady) })
		if r.ln != nil {
			_ = r.ln.Close()
		}
		r.connMu.Lock()
		if r.conn != nil {
			_ = r.conn.Close()
		}
		r.connMu.Unlock()
		r.wg.Wait()
		if r.root != nil {
			r.root.close()
		}
		if n := atomic.LoadInt64(&r.refused); n > 1 {
			r.logger.Warn("relay: refused connections from processes outside the script's process tree",
				"execution_id", logging.SanitizeLogValue(r.executionID),
				"count", n)
		}
		cleanupSocket(r)
		r.removeHelperDir()
	})
}

// DeliverRelayResponse hands a CommandRelayResponse to the request waiting for
// it. The answer is delivered only when its execution_id is this relay's and its
// sequence is that of the request now waiting; anything else (a late answer to a
// request that already timed out, an answer for another execution, a duplicate)
// is dropped. It never blocks.
func (r *Relay) DeliverRelayResponse(cmd *cpTypes.Command) {
	if execID, _ := cmd.Params["execution_id"].(string); execID != r.executionID {
		return
	}
	seq, ok := relaySequence(cmd.Params["sequence"])
	if !ok {
		return
	}
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	if r.pendingCh == nil || seq != r.pendingSeq {
		return
	}
	r.pendingCh <- cmd // buffered 1; cleared below so a duplicate cannot reach it
	r.pendingSeq, r.pendingCh = 0, nil
}

// relaySequence reads the sequence param. Over the transport it arrives as a
// float64; an in-process command may carry an integer.
func relaySequence(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n < 1 || n > math.MaxInt64 || n != math.Trunc(n) {
			return 0, false
		}
		return int64(n), true
	case int64:
		return n, n > 0
	case int:
		return int64(n), n > 0
	}
	return 0, false
}

// awaitResponse registers seq as the request waiting for an answer and returns
// the channel the answer will arrive on, plus a function that withdraws it.
func (r *Relay) awaitResponse(seq int64) (<-chan *cpTypes.Command, func()) {
	ch := make(chan *cpTypes.Command, 1)
	r.pendingMu.Lock()
	r.pendingSeq, r.pendingCh = seq, ch
	r.pendingMu.Unlock()
	return ch, func() {
		r.pendingMu.Lock()
		if r.pendingSeq == seq {
			r.pendingSeq, r.pendingCh = 0, nil
		}
		r.pendingMu.Unlock()
	}
}

// serveLoop accepts one connection at a time and handles each HTTP request.
func (r *Relay) serveLoop(ctx context.Context) {
	for {
		// Check for stop before each accept.
		select {
		case <-r.stopCh:
			return
		default:
		}

		// Accept with a deadline so we can check stopCh periodically.
		if dl, ok := r.ln.(interface{ SetDeadline(time.Time) error }); ok {
			_ = dl.SetDeadline(time.Now().Add(500 * time.Millisecond))
		}

		conn, err := r.ln.Accept()
		acceptedAt := peerClockNow()
		if err != nil {
			select {
			case <-r.stopCh:
				return
			default:
			}
			if isNetTimeout(err) {
				continue
			}
			r.logger.Debug("relay: accept error",
				"execution_id", logging.SanitizeLogValue(r.executionID),
				"error", logging.SanitizeLogValue(err.Error()))
			return
		}

		if !r.trackConn(conn) {
			_ = conn.Close()
			return
		}
		if r.admit(conn, acceptedAt) {
			r.handleConn(ctx, conn)
		} else {
			_ = conn.Close()
		}
		r.trackConn(nil)
	}
}

// admit reports whether conn comes from the run's script process tree. Nothing
// is read from conn. A connection that arrives before the executor reported the
// script process (ScriptStarted) is held until it does, for at most the read
// timeout, and then judged; one that is still unjudged then, or arrives when the
// process could not be recorded, is refused. acceptedAt is the peerClockNow
// reading taken when conn was accepted: a peer process that started after it
// cannot be the one that connected (its process id was reused).
func (r *Relay) admit(conn net.Conn, acceptedAt uint64) bool {
	hold := time.NewTimer(r.readTimeout)
	defer hold.Stop()
	select {
	case <-r.rootReady:
	case <-r.stopCh:
		return false
	case <-hold.C:
		r.refuse(errors.New("the script process was not reported in time"))
		return false
	}
	if r.root == nil {
		r.refuse(errors.New("the script process is not recorded"))
		return false
	}
	if err := r.root.admits(conn, acceptedAt); err != nil {
		r.refuse(err)
		return false
	}
	return true
}

// expectedPeerUID is the user id a served process must run as: the session
// user's for a logged_in_user run, the steward's otherwise (-1 on Windows,
// where the job decides).
func (r *Relay) expectedPeerUID() int {
	if r.runAs != nil {
		return r.runAs.UID
	}
	return os.Geteuid()
}

// refuse logs a refused connection: the first of a relay at Warn with the
// execution ID only, later ones at Debug (Stop reports their number), so a
// process that keeps dialing cannot flood the log. The reason is logged at
// Debug.
func (r *Relay) refuse(reason error) {
	if atomic.AddInt64(&r.refused, 1) == 1 {
		r.logger.Warn("relay: refused a connection from a process outside the script's process tree",
			"execution_id", logging.SanitizeLogValue(r.executionID))
	}
	r.logger.Debug("relay: connection refusal reason",
		"execution_id", logging.SanitizeLogValue(r.executionID),
		"error", logging.SanitizeLogValue(reason.Error()))
}

// trackConn records conn as the connection being served (nil when none). It
// reports false, recording nothing, when Stop has already begun, so Stop never
// misses a connection accepted while it runs.
func (r *Relay) trackConn(conn net.Conn) bool {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	if conn != nil {
		select {
		case <-r.stopCh:
			return false
		default:
		}
	}
	r.conn = conn
	return true
}

// handleConn reads one HTTP request, relays it to the controller, and writes
// the response back. Closes the connection on return.
func (r *Relay) handleConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	req, body, failStatus := r.readRequest(conn)
	if failStatus != 0 {
		writeHTTPError(conn, failStatus, http.StatusText(failStatus))
		return
	}
	if req == nil {
		return
	}

	seq := atomic.AddInt64(&r.seq, 1)

	headers := make(map[string]string, len(forwardedRequestHeaders))
	for _, k := range forwardedRequestHeaders {
		if v := req.Header.Get(k); v != "" {
			headers[k] = v
		}
	}

	event := &cpTypes.Event{
		ID:        fmt.Sprintf("relay_%s_%d", r.executionID, seq),
		Type:      cpTypes.EventRelayRequest,
		StewardID: r.stewardID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": r.executionID,
			"sequence":     seq,
			"method":       req.Method,
			"path":         req.URL.RequestURI(),
			"headers":      headers,
			"body":         cpTypes.EncodeRelayBody(body),
		},
	}

	// Register before publishing: the answer may arrive before publish returns.
	responseCh, withdraw := r.awaitResponse(seq)
	defer withdraw()

	r.publish(ctx, event)

	var responseCmd *cpTypes.Command
	select {
	case responseCmd = <-responseCh:
	case <-r.stopCh:
		writeHTTPError(conn, http.StatusServiceUnavailable, "relay stopped")
		return
	case <-ctx.Done():
		writeHTTPError(conn, http.StatusGatewayTimeout, "context cancelled")
		return
	case <-time.After(r.responseTimeout):
		writeHTTPError(conn, http.StatusGatewayTimeout, "relay response timeout")
		return
	}

	writeRelayResponse(conn, responseCmd)
}

// readRequest reads one request and its body under the read deadline. It returns
// a nil request and no status when nothing usable arrived (the connection is just
// closed), and a non-zero status the script is answered with when the body is
// over maxRequestBody (413) or cannot be read (400).
func (r *Relay) readRequest(conn net.Conn) (*http.Request, []byte, int) {
	_ = conn.SetReadDeadline(time.Now().Add(r.readTimeout))
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		r.logger.Debug("relay: read request error",
			"execution_id", logging.SanitizeLogValue(r.executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, nil, 0
	}
	// req.Body is not closed: closing drains the rest of an oversized body, and
	// the connection is closed after this one request anyway.
	if req.ContentLength > maxRequestBody {
		return nil, nil, http.StatusRequestEntityTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxRequestBody+1))
	if err != nil {
		return nil, nil, http.StatusBadRequest
	}
	if len(body) > maxRequestBody {
		return nil, nil, http.StatusRequestEntityTooLarge
	}
	return req, body, 0
}

// writeRelayResponse writes a CommandRelayResponse to the script's connection.
// Of the controller's headers only a Content-Type without CR or LF is written. A
// body that is not in the EncodeRelayBody form, or a status outside 200-599, is
// never passed through: the script gets 502 with an empty body. 204 and 304 carry
// no body.
func writeRelayResponse(conn net.Conn, cmd *cpTypes.Command) {
	statusCode, ok := relayStatus(cmd.Params["status"])
	bodyBytes, bodyOK := cpTypes.DecodeRelayBody(cmd.Params["body"])
	if !ok || !bodyOK {
		statusCode, bodyBytes = http.StatusBadGateway, nil
	}
	if statusCode == http.StatusNoContent || statusCode == http.StatusNotModified {
		bodyBytes = nil
	}

	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\n", statusCode, http.StatusText(statusCode))
	if ct := relayContentType(cmd.Params["headers"]); ct != "" {
		_, _ = fmt.Fprintf(conn, "Content-Type: %s\r\n", ct)
	}
	_, _ = fmt.Fprintf(conn, "Content-Length: %d\r\nConnection: close\r\n\r\n", len(bodyBytes))
	_, _ = conn.Write(bodyBytes)
}

// relayStatus reads the status param, which arrives as a float64.
func relayStatus(v interface{}) (int, bool) {
	f, ok := v.(float64)
	if !ok || f < 200 || f > 599 || f != math.Trunc(f) {
		return 0, false
	}
	return int(f), true
}

// relayContentType returns the Content-Type from the response headers param, or
// "" when absent, not a string, or containing CR or LF.
func relayContentType(v interface{}) string {
	headers, ok := v.(map[string]interface{})
	if !ok {
		return ""
	}
	for k, hv := range headers {
		if !strings.EqualFold(k, "Content-Type") {
			continue
		}
		s, ok := hv.(string)
		if !ok || strings.ContainsAny(s, "\r\n") {
			return ""
		}
		return s
	}
	return ""
}

// writeHTTPError writes a minimal HTTP error response to the connection.
func writeHTTPError(conn net.Conn, code int, msg string) {
	body := []byte(msg)
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), msg)
}

// isNetTimeout reports whether err is a net.Error timeout.
func isNetTimeout(err error) bool {
	if ne, ok := err.(net.Error); ok {
		return ne.Timeout()
	}
	return false
}
