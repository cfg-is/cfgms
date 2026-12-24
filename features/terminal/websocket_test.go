// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package terminal

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// withTestTenant wraps an http.Handler to inject a test tenant ID into the request context.
func withTestTenant(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), ctxkeys.TenantID, "test-tenant")
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// getTestShell returns the appropriate shell for the current platform
func getTestShell() string {
	if runtime.GOOS == "windows" {
		return "powershell"
	}
	return "bash"
}

// waitForSessionCleanup waits for sessions to be cleaned up with exponential backoff
func waitForSessionCleanup(t *testing.T, manager SessionManager, expectedCount int) {
	t.Helper()

	maxRetries := 10
	retryDelay := 10 * time.Millisecond

	for i := 0; i < maxRetries; i++ {
		time.Sleep(retryDelay)
		activeSessions := manager.GetActiveSessions()
		if len(activeSessions) == expectedCount {
			return
		}
		retryDelay *= 2 // Exponential backoff
		if retryDelay > 500*time.Millisecond {
			retryDelay = 500 * time.Millisecond // Cap at 500ms
		}
	}

	// Final assertion with detailed message
	activeSessions := manager.GetActiveSessions()
	assert.Len(t, activeSessions, expectedCount, "Expected %d sessions after cleanup, but found %d", expectedCount, len(activeSessions))
}

// waitForActiveSessions polls until the manager has at least minCount active
// sessions. This is a hang detector, not a performance budget: what callers
// assert on is that registration happens at all, not how fast. Server-side
// registration is a single mutex-guarded map write that follows the client's
// completed handshake — near-instant floor — but a loaded CI runner can stall
// the goroutine well past a couple hundred milliseconds. 10s keeps generous
// headroom over that floor while still failing fast on a genuine hang.
func waitForActiveSessions(t *testing.T, manager SessionManager, minCount int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if len(manager.GetActiveSessions()) >= minCount {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	assert.GreaterOrEqual(t, len(manager.GetActiveSessions()), minCount,
		"timed out waiting for %d active session(s)", minCount)
}

// waitForResize polls until the session reflects the given terminal dimensions,
// reading the mutex-guarded fields safely. It asserts on timeout rather than
// sleeping a fixed interval, so it verifies the server actually processed the
// resize message.
func waitForResize(t *testing.T, session *Session, cols, rows int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		session.mu.RLock()
		gotCols, gotRows := session.Cols, session.Rows
		session.mu.RUnlock()
		if gotCols == cols && gotRows == rows {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	session.mu.RLock()
	gotCols, gotRows := session.Cols, session.Rows
	session.mu.RUnlock()
	assert.Equal(t, cols, gotCols, "timed out waiting for resize to apply cols")
	assert.Equal(t, rows, gotRows, "timed out waiting for resize to apply rows")
}

// waitForLogEntry polls capLogger until an entry with the given message appears,
// then returns the session_id value from that entry.
func waitForLogEntry(t *testing.T, capLogger *kvCapturingLogger, msg string) (string, bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := sessionIDInEntry(capLogger.allEntries(), msg); ok {
			return v, true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return sessionIDInEntry(capLogger.allEntries(), msg)
}

func TestWebSocketHandlerCreation(t *testing.T) {
	logger := logging.NewNoopLogger()
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          100,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, logger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, logger, nil)
	require.NoError(t, err)
	assert.NotNil(t, handler)
}

func TestWebSocketUpgrade(t *testing.T) {
	logger := logging.NewNoopLogger()
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          100,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, logger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, logger, nil)
	require.NoError(t, err)

	// Create test server with tenant middleware
	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer func() {
		server.Close() // Test server close doesn't return error
	}()

	// Convert HTTP URL to WebSocket URL
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")

	// Test WebSocket connection (use platform-appropriate shell)
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(), headers)
	require.NoError(t, err)
	defer func() {
		if err := conn.Close(); err != nil {
			t.Logf("Failed to close connection: %v", err)
		}
	}()

	// Connection should be established
	assert.NotNil(t, conn)

	// Test connection close
	err = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
	assert.NoError(t, err)
}

func TestWebSocketMessageHandling(t *testing.T) {
	logger := logging.NewNoopLogger()
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          100,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, logger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, logger, nil)
	require.NoError(t, err)

	// Create test server with tenant middleware
	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer func() {
		server.Close() // Test server close doesn't return error
	}()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")

	// Connect to WebSocket (use platform-appropriate shell)
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(), headers)
	require.NoError(t, err)
	defer func() {
		if err := conn.Close(); err != nil {
			t.Logf("Failed to close connection: %v", err)
		}
	}()

	// Wait for the server to establish the session before driving messages.
	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	session := sessions[0]

	// Test data message
	dataMsg := &TerminalMessage{
		Type: MessageTypeData,
		Data: []byte("echo 'hello world'\n"),
	}

	err = conn.WriteJSON(dataMsg)
	assert.NoError(t, err)

	// Test resize message
	resizeMsg := &TerminalMessage{
		Type: MessageTypeResize,
		Data: []byte(`{"cols": 120, "rows": 30}`),
	}

	err = conn.WriteJSON(resizeMsg)
	assert.NoError(t, err)

	// Assert the resize was actually applied to server-side session state,
	// polling with a deadline rather than sleeping a fixed interval.
	waitForResize(t, session, 120, 30)
}

func TestWebSocketAuthentication(t *testing.T) {
	logger := logging.NewNoopLogger()
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          100,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, logger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, logger, nil)
	require.NoError(t, err)

	tests := []struct {
		name       string
		queryPath  string
		wantStatus int
	}{
		{
			name:       "valid parameters",
			queryPath:  "?steward_id=test-steward&user_id=test-user&shell=bash",
			wantStatus: http.StatusSwitchingProtocols,
		},
		{
			name:       "missing steward_id",
			queryPath:  "?user_id=test-user&shell=bash",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "missing user_id",
			queryPath:  "?steward_id=test-steward&shell=bash",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid shell",
			queryPath:  "?steward_id=test-steward&user_id=test-user&shell=invalid",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "no parameters",
			queryPath:  "",
			wantStatus: http.StatusBadRequest,
		},
		{
			// All query params valid, but auth middleware has not set TenantID in context.
			name:       "missing tenant in context",
			queryPath:  "?steward_id=test-steward&user_id=test-user&shell=bash",
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// "valid parameters" requires the tenant ID to be present in context.
			var srv http.Handler = http.HandlerFunc(handler.HandleWebSocket)
			if tt.wantStatus == http.StatusSwitchingProtocols {
				srv = withTestTenant(srv)
			}

			// Create test server
			server := httptest.NewServer(srv)
			defer func() {
				server.Close() // Test server close doesn't return error
			}()

			wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + tt.queryPath

			// Set same-origin header so the upgrader passes origin validation
			headers := http.Header{"Origin": {server.URL}}
			conn, resp, err := websocket.DefaultDialer.Dial(wsURL, headers)

			if tt.wantStatus == http.StatusSwitchingProtocols {
				require.NoError(t, err)
				require.NotNil(t, conn)
				if err := conn.Close(); err != nil {
					t.Logf("Failed to close connection: %v", err)
				}
			} else {
				require.Error(t, err)
				require.NotNil(t, resp)
				assert.Equal(t, tt.wantStatus, resp.StatusCode)
			}
		})
	}
}

func TestWebSocketBidirectionalCommunication(t *testing.T) {
	logger := logging.NewNoopLogger()
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          100,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, logger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, logger, nil)
	require.NoError(t, err)

	// Create test server with tenant middleware
	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer func() {
		server.Close() // Test server close doesn't return error
	}()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")

	// Connect to WebSocket (use platform-appropriate shell)
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(), headers)
	require.NoError(t, err)
	defer func() {
		_ = conn.Close() // Only matters on an early exit; the test closes it below
	}()

	// Wait for the server to establish the session so we can drive both directions.
	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	session := sessions[0]

	// Client → server direction: send input over the WebSocket.
	inputMsg := &TerminalMessage{
		Type: MessageTypeData,
		Data: []byte("echo 'test'\n"),
	}
	require.NoError(t, conn.WriteJSON(inputMsg))

	// Server → client direction: inject steward output and require it to be
	// relayed to the WebSocket client. This drives real output through the
	// session rather than passing unconditionally on a read timeout.
	testOutput := []byte("CFGMS_BIDI_OUTPUT_SENTINEL_67890")
	require.NoError(t, session.HandleOutput(context.Background(), testOutput))

	// One deadline covers the whole loop: a failed read is permanent on this
	// connection, so retrying it can never succeed.
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	found := false
	for !found {
		var outputMsg TerminalMessage
		if readErr := conn.ReadJSON(&outputMsg); readErr != nil {
			t.Logf("Reading from the WebSocket stopped: %v", readErr)
			break
		}
		if outputMsg.Type == MessageTypeData && string(outputMsg.Data) == string(testOutput) {
			found = true
		}
	}
	assert.True(t, found, "steward output must be relayed back to the WebSocket client")

	// The server handles the input frame on its own goroutine, which nothing else
	// in this test waits for. Left in flight, it can recreate the recording file
	// while t.TempDir() is being removed. The recording holds one frame per
	// message, so the second frame means both the input and the output are in it.
	// Frames are counted here because a recording comes back still compressed
	// until the session has ended; the content is checked below.
	assert.Eventually(t, func() bool {
		recording, recErr := manager.GetSessionRecording(session.ID)
		return recErr == nil && len(recording.Events) >= 2
	}, 10*time.Second, 5*time.Millisecond, "server must record the input frame and the output frame")

	// End the session before the manager is stopped and the directory is removed.
	if err := conn.Close(); err != nil {
		t.Logf("Failed to close connection: %v", err)
	}
	waitForSessionCleanup(t, manager, 0)

	recording, err := manager.GetSessionRecording(session.ID)
	require.NoError(t, err)
	assert.Contains(t, string(recording.Data), string(inputMsg.Data), "input must be in the session recording")
	assert.Contains(t, string(recording.Data), string(testOutput), "output must be in the session recording")
}

func TestWebSocketSessionCleanup(t *testing.T) {
	logger := logging.NewNoopLogger()
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          100,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, logger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, logger, nil)
	require.NoError(t, err)

	// Create test server with tenant middleware
	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer func() {
		server.Close() // Test server close doesn't return error
	}()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")

	// Connect to WebSocket (use platform-appropriate shell)
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(), headers)
	require.NoError(t, err)

	// Wait for session to be created (session creation is asynchronous)
	waitForActiveSessions(t, manager, 1)

	// Check that session was created
	activeSessions := manager.GetActiveSessions()
	assert.Len(t, activeSessions, 1)

	// Close connection
	if err := conn.Close(); err != nil {
		t.Logf("Failed to close connection: %v", err)
	}

	// Wait for session cleanup (cleanup is asynchronous)
	waitForSessionCleanup(t, manager, 0)
}

func TestWebSocketConcurrentConnections(t *testing.T) {
	logger := logging.NewNoopLogger()
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          10,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, logger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, logger, nil)
	require.NoError(t, err)

	// Create test server with tenant middleware
	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer func() {
		server.Close() // Test server close doesn't return error
	}()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")

	// Create multiple concurrent connections (use platform-appropriate shell)
	connections := make([]*websocket.Conn, 3)
	headers := http.Header{"Origin": {server.URL}}
	for i := 0; i < 3; i++ {
		conn, _, err := websocket.DefaultDialer.Dial(
			wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(),
			headers,
		)
		require.NoError(t, err)
		connections[i] = conn
	}

	// Wait for all connections to establish sessions (session creation is asynchronous)
	waitForActiveSessions(t, manager, 3)

	// All sessions should be active
	activeSessions := manager.GetActiveSessions()
	assert.Len(t, activeSessions, 3)

	// Clean up connections
	for _, conn := range connections {
		if err := conn.Close(); err != nil {
			t.Logf("Failed to close connection: %v", err)
		}
	}

	// Wait for all sessions to be cleaned up (cleanup is asynchronous)
	waitForSessionCleanup(t, manager, 0)
}

// TestWebSocketOriginCheck verifies the origin enforcement logic.
func TestWebSocketOriginCheck(t *testing.T) {
	logger := logging.NewNoopLogger()
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          100,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, logger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	// getTestShell(), not a hardcoded "bash": on native Windows CI, "bash" is
	// not in ValidateShell's Windows set (features/terminal/shell/executor.go
	// isShellSupported), so CreateSession fails after the WebSocket upgrade
	// already succeeded — the client Dial reports success while the server
	// never registers a session, and waitForActiveSessions below times out at
	// 0 regardless of how generous its deadline is (merge queue eviction
	// 2026-08-08, run 31277309585: TestWebSocketOriginCheck/same_origin_accepted,
	// allowlist_origin_accepted, and port_qualified_allowlist all failed at
	// "0" active sessions).
	queryParams := "?steward_id=test-steward&user_id=test-user&shell=" + getTestShell()

	t.Run("same_origin_accepted", func(t *testing.T) {
		handler, err := NewWebSocketHandler(manager, logger, nil)
		require.NoError(t, err)

		server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
		defer server.Close()

		wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + queryParams
		headers := http.Header{"Origin": {server.URL}}
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, headers)
		require.NoError(t, err, "same-origin request must be accepted")
		// The WebSocket handshake completes before the server goroutine calls
		// CreateSession, so the accepted Dial races the server-side session's
		// creation and teardown. Wait for both ends deterministically instead of
		// letting the subtest return (and eventually the manager Stop / t.TempDir
		// cleanup run) while the server is still creating or recording the
		// session — an in-flight StartRecording can create the .rec file after
		// t.TempDir's RemoveAll has already listed the directory.
		waitForActiveSessions(t, manager, 1)
		if err := conn.Close(); err != nil {
			t.Logf("Failed to close connection: %v", err)
		}
		waitForSessionCleanup(t, manager, 0)
	})

	t.Run("cross_origin_rejected", func(t *testing.T) {
		handler, err := NewWebSocketHandler(manager, logger, nil)
		require.NoError(t, err)

		server := httptest.NewServer(http.HandlerFunc(handler.HandleWebSocket))
		defer server.Close()

		wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + queryParams
		headers := http.Header{"Origin": {"http://evil.example.com"}}
		_, resp, err := websocket.DefaultDialer.Dial(wsURL, headers)
		require.Error(t, err, "cross-origin request must be rejected")
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("allowlist_origin_accepted", func(t *testing.T) {
		allowlist := []string{"trusted.example.com"}
		handler, err := NewWebSocketHandler(manager, logger, allowlist)
		require.NoError(t, err)

		server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
		defer server.Close()

		wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + queryParams
		headers := http.Header{"Origin": {"http://trusted.example.com"}}
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, headers)
		require.NoError(t, err, "allowlist-matched origin must be accepted")
		// See same_origin_accepted above: wait for the server-side session
		// lifecycle to fully settle before this subtest returns.
		waitForActiveSessions(t, manager, 1)
		if err := conn.Close(); err != nil {
			t.Logf("Failed to close connection: %v", err)
		}
		waitForSessionCleanup(t, manager, 0)
	})

	t.Run("empty_origin_rejected", func(t *testing.T) {
		handler, err := NewWebSocketHandler(manager, logger, nil)
		require.NoError(t, err)

		server := httptest.NewServer(http.HandlerFunc(handler.HandleWebSocket))
		defer server.Close()

		wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + queryParams
		// No Origin header
		_, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
		require.Error(t, err, "missing Origin header must be rejected")
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("port_qualified_allowlist", func(t *testing.T) {
		allowlist := []string{"trusted.example.com:8443"}
		handler, err := NewWebSocketHandler(manager, logger, allowlist)
		require.NoError(t, err)

		server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
		defer server.Close()

		wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + queryParams

		// Exact port match is accepted.
		headers := http.Header{"Origin": {"http://trusted.example.com:8443"}}
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, headers)
		require.NoError(t, err, "port-qualified allowlist origin must be accepted")
		// See same_origin_accepted above: wait for the server-side session
		// lifecycle to fully settle before this subtest returns.
		waitForActiveSessions(t, manager, 1)
		if err := conn.Close(); err != nil {
			t.Logf("Failed to close connection: %v", err)
		}
		waitForSessionCleanup(t, manager, 0)

		// Same host without port is rejected — allowlist matching is port-sensitive.
		headers = http.Header{"Origin": {"http://trusted.example.com"}}
		_, resp, err := websocket.DefaultDialer.Dial(wsURL, headers)
		require.Error(t, err, "allowlist host without port must be rejected when allowlist entry is port-qualified")
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})
}

// TestWaitForActiveSessionsToleratesSlowRegistration proves waitForActiveSessions
// survives session registration that lands after the old 2s deadline but within
// the current 10s one. Under the old 2s deadline this test would fail.
//
// Registration goes through the real DefaultSessionManager — the same component
// the WebSocket handler registers sessions in — with the CreateSession call
// deliberately deferred. That models a server-side session write lagging the
// client's completed handshake, a generic registration race independent of the
// shell-selection bug that actually caused the 2026-08-08 Windows merge-queue
// evictions (TestWebSocketOriginCheck hardcoded shell=bash, which
// features/terminal/shell/executor.go's isShellSupported rejects on Windows, so
// CreateSession never succeeded there; see queryParams above).
func TestWaitForActiveSessionsToleratesSlowRegistration(t *testing.T) {
	const delay = 3 * time.Second

	manager, err := NewSessionManager(&Config{
		SessionTimeout: 30 * time.Minute,
		MaxSessions:    10,
	}, logging.NewNoopLogger())
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	createErr := make(chan error, 1)
	go func() {
		time.Sleep(delay)
		_, createSessionErr := manager.CreateSession(context.Background(), &SessionRequest{
			TenantID:  "test-tenant",
			StewardID: "test-steward-001",
			UserID:    "test-user",
			Shell:     getTestShell(),
			Cols:      80,
			Rows:      24,
		})
		createErr <- createSessionErr
	}()

	start := time.Now()
	ok := t.Run("waits past the old 2s deadline", func(t *testing.T) {
		waitForActiveSessions(t, manager, 1)
	})
	require.NoError(t, <-createErr, "delayed session registration must succeed")
	require.True(t, ok, "waitForActiveSessions must tolerate registration delayed beyond the old 2s deadline")
	require.GreaterOrEqual(t, time.Since(start), delay)
}

// TestGenerateSecureToken verifies the token is cryptographically random and properly encoded.
func TestGenerateSecureToken(t *testing.T) {
	token, err := generateSecureToken()
	require.NoError(t, err)
	assert.NotEmpty(t, token)

	// Must decode as valid base64url
	decoded, err := base64.URLEncoding.DecodeString(token)
	require.NoError(t, err, "token must be valid base64url-encoded")

	// 32 bytes of entropy → 44-char base64 with padding (or 43 without)
	assert.Equal(t, 32, len(decoded), "decoded token must be 32 bytes")

	// Two consecutive tokens must differ
	token2, err := generateSecureToken()
	require.NoError(t, err)
	assert.NotEqual(t, token, token2, "tokens must be unique")

	// Must not contain time or PID markers from the old format
	assert.NotContains(t, token, "terminal_token_")
}

// sessionIDInEntry returns the "session_id" value from the first log entry whose
// message exactly matches msg. Returns ("", false) when not found.
func sessionIDInEntry(entries []kvLogEntry, msg string) (string, bool) {
	for _, e := range entries {
		if e.msg != msg {
			continue
		}
		for i := 0; i+1 < len(e.kvs); i += 2 {
			if k, ok := e.kvs[i].(string); ok && k == "session_id" {
				if v, ok := e.kvs[i+1].(string); ok {
					return v, true
				}
			}
		}
	}
	return "", false
}

// failConn wraps net.Conn to return an error on Write when failWrites is set.
// Used to simulate a broken write path while leaving reads intact so that
// readMessages stays blocked and writeMessages can attempt (and fail) a ping.
type failConn struct {
	net.Conn
	mu         sync.Mutex
	failWrites bool
}

func (c *failConn) setFailWrites(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failWrites = v
}

func (c *failConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	fail := c.failWrites
	c.mu.Unlock()
	if fail {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

// failListener wraps net.Listener and returns failConn wrappers so tests can
// inject write failures on all accepted connections after the fact.
type failListener struct {
	net.Listener
	mu    sync.Mutex
	conns []*failConn
}

func (l *failListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	fc := &failConn{Conn: conn}
	l.mu.Lock()
	l.conns = append(l.conns, fc)
	l.mu.Unlock()
	return fc, nil
}

func (l *failListener) setAllFailWrites(v bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		c.setFailWrites(v)
	}
}

// TestWebSocketStewardOutputRelay verifies that data injected via session.HandleOutput
// is forwarded to the connected WebSocket client in real time.
func TestWebSocketStewardOutputRelay(t *testing.T) {
	capLogger := &kvCapturingLogger{}
	config := &Config{
		SessionTimeout:       30 * time.Minute,
		MaxSessions:          100,
		RecordSessions:       true,
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, capLogger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, capLogger, nil)
	require.NoError(t, err)

	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(
		wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(),
		headers,
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	session := sessions[0]

	// Inject steward output directly; simulates data arriving from the steward.
	testOutput := []byte("CFGMS_TEST_OUTPUT_SENTINEL_12345")
	err = session.HandleOutput(context.Background(), testOutput)
	require.NoError(t, err)

	// Poll WebSocket messages until the sentinel arrives.
	deadline := time.Now().Add(2 * time.Second)
	found := false
	for time.Now().Before(deadline) && !found {
		if setErr := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); setErr != nil {
			t.Logf("Failed to set read deadline: %v", setErr)
		}
		var msg TerminalMessage
		if readErr := conn.ReadJSON(&msg); readErr != nil {
			continue
		}
		if msg.Type == MessageTypeData && string(msg.Data) == string(testOutput) {
			found = true
		}
	}
	assert.True(t, found, "steward output must be relayed to the WebSocket client")
}

// TestWebSocketSlowClientDoesNotBlockOutput verifies that HandleOutput returns
// without blocking even when the output channel buffer is saturated, so a slow
// WebSocket consumer cannot stall the steward output path.
func TestWebSocketSlowClientDoesNotBlockOutput(t *testing.T) {
	capLogger := &kvCapturingLogger{}
	config := &Config{
		SessionTimeout: 30 * time.Minute,
		MaxSessions:    100,
		RecordSessions: true,
		// Isolate recording I/O in a per-test directory.
		RecordingStoragePath: t.TempDir(),
	}

	manager, err := NewSessionManager(config, capLogger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, capLogger, nil)
	require.NoError(t, err)

	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(
		wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(),
		headers,
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	// Stop the manager before conn/server teardown (LIFO: this defer runs first).
	// manager.Stop closes all sessions and calls recorder.Close(), which releases
	// the .rec file handle held in DefaultSessionRecorder.activeWrites. Without
	// this, t.TempDir()'s cleanup races an open handle — on Windows (NT) you
	// cannot unlink a file while it is open, so the cleanup fails intermittently.
	defer func() {
		if m, ok := manager.(*DefaultSessionManager); ok {
			_ = m.Stop(context.Background())
		}
	}()

	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	session := sessions[0]

	// Flood HandleOutput with far more messages than the channel buffer capacity.
	// A blocking implementation would deadlock here once outputCh is full.
	// The non-blocking select/default must return for every call regardless of
	// how fast the WebSocket consumer drains the buffer.
	//
	// The result is reported over a buffered channel and asserted on the test
	// goroutine — never with t.Errorf/t.Fatal from inside the worker — so that a
	// timeout cannot race the worker into calling t.* after the test returns.
	ctx := context.Background()
	result := make(chan error, 1)
	go func() {
		for i := 0; i < 1000; i++ {
			if err := session.HandleOutput(ctx, []byte("x")); err != nil {
				result <- err
				return
			}
		}
		result <- nil
	}()

	select {
	case err := <-result:
		// All 1000 calls completed — non-blocking behaviour confirmed.
		require.NoError(t, err, "HandleOutput returned unexpected error")
	case <-time.After(10 * time.Second):
		t.Fatal("HandleOutput blocked: 1000 iterations did not complete within 10 s; likely blocking on full output channel")
	}
}

// TestWebSocketSessionIDRedaction_Established verifies that the Info log
// "WebSocket terminal session established" passes session_id through RedactedID.
func TestWebSocketSessionIDRedaction_Established(t *testing.T) {
	capLogger := &kvCapturingLogger{}
	config := &Config{SessionTimeout: 30 * time.Minute, MaxSessions: 100, RecordSessions: true, RecordingStoragePath: t.TempDir()}
	manager, err := NewSessionManager(config, capLogger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, capLogger, nil)
	require.NoError(t, err)

	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(
		wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(),
		headers,
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	sessionID := sessions[0].ID

	value, found := waitForLogEntry(t, capLogger, "WebSocket terminal session established")
	require.True(t, found, "expected 'WebSocket terminal session established' log entry with session_id")
	assert.Equal(t, logging.RedactedID(sessionID), value, "session_id must be redacted in established log")
	assert.NotEqual(t, sessionID, value, "raw session ID must not appear in log")
	assert.True(t, strings.HasSuffix(value, "…"), "redacted ID must end with ellipsis")
}

// TestWebSocketSessionIDRedaction_Ended verifies that the Info log
// "WebSocket terminal session ended" passes session_id through RedactedID.
func TestWebSocketSessionIDRedaction_Ended(t *testing.T) {
	capLogger := &kvCapturingLogger{}
	config := &Config{SessionTimeout: 30 * time.Minute, MaxSessions: 100, RecordSessions: true, RecordingStoragePath: t.TempDir()}
	manager, err := NewSessionManager(config, capLogger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, capLogger, nil)
	require.NoError(t, err)

	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(
		wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(),
		headers,
	)
	require.NoError(t, err)

	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	sessionID := sessions[0].ID

	// Close the connection gracefully to trigger the session-ended log.
	_ = conn.WriteMessage(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
	_ = conn.Close()

	value, found := waitForLogEntry(t, capLogger, "WebSocket terminal session ended")
	require.True(t, found, "expected 'WebSocket terminal session ended' log entry with session_id")
	assert.Equal(t, logging.RedactedID(sessionID), value, "session_id must be redacted in ended log")
	assert.NotEqual(t, sessionID, value, "raw session ID must not appear in log")
	assert.True(t, strings.HasSuffix(value, "…"), "redacted ID must end with ellipsis")
}

// TestWebSocketSessionIDRedaction_ReadError verifies that the Warn log
// "WebSocket read error" passes session_id through RedactedID.
// A NormalClosure (1000) close frame is not in the server's expected-codes list
// [GoingAway, AbnormalClosure], so IsUnexpectedCloseError returns true and the
// Warn is emitted.
func TestWebSocketSessionIDRedaction_ReadError(t *testing.T) {
	capLogger := &kvCapturingLogger{}
	config := &Config{SessionTimeout: 30 * time.Minute, MaxSessions: 100, RecordSessions: true, RecordingStoragePath: t.TempDir()}
	manager, err := NewSessionManager(config, capLogger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, capLogger, nil)
	require.NoError(t, err)

	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(
		wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(),
		headers,
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	sessionID := sessions[0].ID

	// Send NormalClosure (1000) — not in server's expected-codes list → Warn logged.
	_ = conn.WriteMessage(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))

	value, found := waitForLogEntry(t, capLogger, "WebSocket read error")
	require.True(t, found, "expected 'WebSocket read error' log entry with session_id")
	assert.Equal(t, logging.RedactedID(sessionID), value, "session_id must be redacted in read-error log")
	assert.NotEqual(t, sessionID, value, "raw session ID must not appear in log")
	assert.True(t, strings.HasSuffix(value, "…"), "redacted ID must end with ellipsis")
}

// TestWebSocketSessionIDRedaction_HandleMessageError verifies that the Error log
// "Failed to handle message" passes session_id through RedactedID.
// A Resize message with invalid JSON triggers the error path.
func TestWebSocketSessionIDRedaction_HandleMessageError(t *testing.T) {
	capLogger := &kvCapturingLogger{}
	config := &Config{SessionTimeout: 30 * time.Minute, MaxSessions: 100, RecordSessions: true, RecordingStoragePath: t.TempDir()}
	manager, err := NewSessionManager(config, capLogger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, capLogger, nil)
	require.NoError(t, err)

	server := httptest.NewServer(withTestTenant(http.HandlerFunc(handler.HandleWebSocket)))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	headers := http.Header{"Origin": {server.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(
		wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(),
		headers,
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	sessionID := sessions[0].ID

	// Send a Resize message with invalid JSON data to trigger handleMessage error.
	badMsg := &TerminalMessage{
		Type: MessageTypeResize,
		Data: []byte("not-valid-json"),
	}
	err = conn.WriteJSON(badMsg)
	require.NoError(t, err)

	value, found := waitForLogEntry(t, capLogger, "Failed to handle message")
	require.True(t, found, "expected 'Failed to handle message' log entry with session_id")
	assert.Equal(t, logging.RedactedID(sessionID), value, "session_id must be redacted in handle-message-error log")
	assert.NotEqual(t, sessionID, value, "raw session ID must not appear in log")
	assert.True(t, strings.HasSuffix(value, "…"), "redacted ID must end with ellipsis")
}

// TestWebSocketSessionIDRedaction_PingFailure verifies that the Warn log
// "Failed to send ping" passes session_id through RedactedID.
// A failListener injects write failures on the server-side connection while
// leaving reads unblocked, so readMessages keeps running and the ping ticker
// can fire and fail.
func TestWebSocketSessionIDRedaction_PingFailure(t *testing.T) {
	capLogger := &kvCapturingLogger{}
	config := &Config{SessionTimeout: 30 * time.Minute, MaxSessions: 100, RecordSessions: true, RecordingStoragePath: t.TempDir()}
	manager, err := NewSessionManager(config, capLogger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, capLogger, nil)
	require.NoError(t, err)
	handler.pingInterval = 50 * time.Millisecond

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	fl := &failListener{Listener: rawLn}

	httpServer := &http.Server{
		Handler: withTestTenant(http.HandlerFunc(handler.HandleWebSocket)),
	}
	go func() { _ = httpServer.Serve(fl) }()
	defer func() { _ = httpServer.Close() }()

	wsURL := "ws://" + rawLn.Addr().String()
	headers := http.Header{"Origin": {"http://" + rawLn.Addr().String()}}
	conn, _, err := websocket.DefaultDialer.Dial(
		wsURL+"?steward_id=test-steward&user_id=test-user&shell="+getTestShell(),
		headers,
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	waitForActiveSessions(t, manager, 1)
	sessions := manager.GetActiveSessions()
	require.Len(t, sessions, 1)
	sessionID := sessions[0].ID

	// Fail all server-side writes; the next ping tick (≤50 ms away) will fail.
	fl.setAllFailWrites(true)

	value, found := waitForLogEntry(t, capLogger, "Failed to send ping")
	require.True(t, found, "expected 'Failed to send ping' log entry with session_id")
	assert.Equal(t, logging.RedactedID(sessionID), value, "session_id must be redacted in ping-failure log")
	assert.NotEqual(t, sessionID, value, "raw session ID must not appear in log")
	assert.True(t, strings.HasSuffix(value, "…"), "redacted ID must end with ellipsis")

	// Close the client to unblock readMessages so the goroutine can finish.
	_ = conn.Close()
	waitForSessionCleanup(t, manager, 0)
}

// kvValueForKey returns the string value of the given key in the first entry
// matching msg, and whether it was found.
func kvValueForKey(entries []kvLogEntry, msg, key string) (string, bool) {
	for _, e := range entries {
		if e.msg != msg {
			continue
		}
		for i := 0; i+1 < len(e.kvs); i += 2 {
			if k, ok := e.kvs[i].(string); ok && k == key {
				if v, ok := e.kvs[i+1].(string); ok {
					return v, true
				}
			}
		}
	}
	return "", false
}

// TestWebSocketHandler_SanitizesRemoteAddrOnUpgradeFailure covers the
// log-injection finding at features/terminal/websocket.go:129 (Issue #4086):
// r.RemoteAddr is attacker-influenced (a reverse proxy or the client's own
// connection metadata can smuggle control characters into it) and was logged
// bare. This drives the upgrade-failure path directly — httptest.ResponseRecorder
// does not implement http.Hijacker, so h.upgrader.Upgrade always fails against
// it, deterministically triggering the "Failed to upgrade WebSocket connection"
// log line without needing a real WebSocket handshake.
//
// This fails on revert: removing the logging.SanitizeLogValue wrap at that call
// site makes the captured remote_addr argument the raw, control-character string.
func TestWebSocketHandler_SanitizesRemoteAddrOnUpgradeFailure(t *testing.T) {
	capLogger := &kvCapturingLogger{}
	config := &Config{
		SessionTimeout: 30 * time.Minute,
		MaxSessions:    100,
	}
	manager, err := NewSessionManager(config, capLogger)
	require.NoError(t, err)
	stopManagerOnCleanup(t, manager)

	handler, err := NewWebSocketHandler(manager, capLogger, nil)
	require.NoError(t, err)

	const maliciousRemoteAddr = "1.2.3.4\nSTATUS 200 OK"
	req := httptest.NewRequest(http.MethodGet, "/?steward_id=test-steward&user_id=test-user&shell="+getTestShell(), nil)
	req.Host = "example.com"
	req.RemoteAddr = maliciousRemoteAddr
	req.Header.Set("Origin", "http://example.com")
	req = req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantID, "test-tenant"))

	rec := httptest.NewRecorder()
	handler.HandleWebSocket(rec, req)

	got, found := kvValueForKey(capLogger.allEntries(), "Failed to upgrade WebSocket connection", "remote_addr")
	require.True(t, found, "expected 'Failed to upgrade WebSocket connection' log entry with remote_addr")
	assert.Equal(t, logging.SanitizeLogValue(maliciousRemoteAddr), got)
	assert.False(t, capLogger.allKVContains(maliciousRemoteAddr), "raw remote_addr must never appear in a log entry")
}
