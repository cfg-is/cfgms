// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"
)

// restartServerAndRepoint starts a new server on an ephemeral port and updates
// the client's addr so the reconnection loop dials the new server.
// This avoids UDP port reuse issues where quic-go's internal transport holds
// the socket after listener close.
func restartServerAndRepoint(t *testing.T, client *Provider, tc *testCA, reg registry.Registry) *Provider {
	t.Helper()
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)

	// Point the client's reconnection loop at the new server address.
	// SetAddrUnderSendMu holds sendMu because dialAndOpenStream reads addr under sendMu.
	SetAddrUnderSendMu(client, server.ListenAddr())

	return server
}

// newTestClient creates a ModeClient Provider pre-configured with fast backoff
// and short QUIC timeouts for reconnection tests. Fast backoff avoids timeouts
// under the race detector; short QUIC timeouts ensure server failures are
// detected quickly on loaded CI machines even when CONNECTION_CLOSE frames are
// delayed by goroutine scheduling.
func newTestClient(t *testing.T, addr string, tlsConfig *tls.Config, stewardID string) *Provider {
	t.Helper()
	p := New(ModeClient,
		withBackoff(&backoff{
			initial:    50 * time.Millisecond,
			max:        200 * time.Millisecond,
			multiplier: 2.0,
			jitter:     0.1,
		}),
		withQUICConfig(&quicgo.Config{
			MaxIdleTimeout:  3 * time.Second,
			KeepAlivePeriod: 200 * time.Millisecond,
		}),
	)
	require.NoError(t, p.Initialize(context.Background(), map[string]interface{}{
		"mode":       "client",
		"addr":       addr,
		"tls_config": tlsConfig,
		"steward_id": stewardID,
	}))
	return p
}

func TestReconnectAfterServerRestart(t *testing.T) {
	tc := newTestCA(t)
	reg := registry.NewRegistry()

	// Start server
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))

	listenAddr := server.ListenAddr()

	// Set up command handler before connecting — handler survives reconnection
	received := make(chan *types.SignedCommand, 1)

	client := newTestClient(t, listenAddr, tc.clientTLSConfig(t, "steward-reconnect"), "steward-reconnect")
	require.NoError(t, client.SubscribeCommands(context.Background(), "steward-reconnect", func(ctx context.Context, sc *types.SignedCommand) error {
		received <- sc
		return nil
	}))
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	// Verify initial connection
	require.Eventually(t, func() bool {
		_, ok := reg.Get("steward-reconnect")
		return ok
	}, 5*time.Second, 10*time.Millisecond)
	assert.True(t, client.IsConnected())

	server.ForceStop()

	// Client should detect disconnection
	require.Eventually(t, func() bool {
		return GetState(client) != StateConnected
	}, 5*time.Second, 10*time.Millisecond, "client should detect disconnection")

	// Restart server (new port, client addr updated automatically)
	server2 := restartServerAndRepoint(t, client, tc, reg)

	// Client should reconnect automatically
	require.Eventually(t, func() bool {
		return GetState(client) == StateConnected
	}, 30*time.Second, 100*time.Millisecond, "client should reconnect")

	// Steward should be back in the registry
	require.Eventually(t, func() bool {
		_, ok := reg.Get("steward-reconnect")
		return ok
	}, 5*time.Second, 10*time.Millisecond, "steward should be re-registered")

	// Verify commands work after reconnect
	require.NoError(t, server2.SendCommand(context.Background(), &types.SignedCommand{Command: types.Command{
		ID:        "cmd-after-reconnect",
		Type:      types.CommandSyncConfig,
		StewardID: "steward-reconnect",
		Timestamp: time.Now(),
	}}))

	select {
	case got := <-received:
		assert.Equal(t, "cmd-after-reconnect", got.Command.ID)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for command after reconnect")
	}
}

func TestStopDuringReconnection(t *testing.T) {
	tc := newTestCA(t)
	reg := registry.NewRegistry()

	// Start and immediately stop server to force reconnection
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	listenAddr := server.ListenAddr()

	client := newTestClient(t, listenAddr, tc.clientTLSConfig(t, "steward-stop-reconnect"), "steward-stop-reconnect")
	require.NoError(t, client.Start(context.Background()))

	// Wait for connection
	require.Eventually(t, func() bool {
		return GetState(client) == StateConnected
	}, 5*time.Second, 10*time.Millisecond)

	// Kill server to trigger reconnection
	server.ForceStop()

	// Wait for client to enter reconnecting state. Use 15s to accommodate
	// loaded CI machines where goroutine scheduling under the race detector
	// can delay QUIC disconnect propagation beyond the default 5s budget.
	require.Eventually(t, func() bool {
		s := GetState(client)
		return s == StateReconnecting || s == StateDisconnected
	}, 15*time.Second, 10*time.Millisecond)

	// Stop the client during reconnection — should not hang or leak goroutines
	done := make(chan struct{})
	go func() {
		_ = client.Stop(context.Background())
		close(done)
	}()

	select {
	case <-done:
		// Clean shutdown — success
	case <-time.After(5 * time.Second):
		t.Fatal("client.Stop() hung during reconnection")
	}

	assert.Equal(t, StateDisconnected, GetState(client))
}

func TestSendsDuringDisconnectionReturnErrors(t *testing.T) {
	tc := newTestCA(t)
	reg := registry.NewRegistry()

	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	listenAddr := server.ListenAddr()

	client := newTestClient(t, listenAddr, tc.clientTLSConfig(t, "steward-send-err"), "steward-send-err")
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	require.Eventually(t, func() bool {
		return GetState(client) == StateConnected
	}, 5*time.Second, 10*time.Millisecond)

	// Kill server
	server.ForceStop()

	// Wait for disconnection
	require.Eventually(t, func() bool {
		return GetState(client) != StateConnected
	}, 5*time.Second, 10*time.Millisecond)

	// All send methods should return errors (state may be disconnected or reconnecting)
	err := client.PublishEvent(context.Background(), &types.Event{
		ID: "evt-fail", Type: types.EventError, StewardID: "steward-send-err", Timestamp: time.Now(), Severity: "error",
	})
	require.Error(t, err)
	assert.True(t, assert.ObjectsAreEqual(true,
		strings.Contains(err.Error(), "disconnected") || strings.Contains(err.Error(), "reconnecting")),
		"error should mention disconnected or reconnecting, got: %s", err.Error())

	err = client.SendHeartbeat(context.Background(), &types.Heartbeat{
		StewardID: "steward-send-err", Status: types.StatusHealthy, Timestamp: time.Now(),
	})
	require.Error(t, err)

	err = client.SendResponse(context.Background(), &types.Response{
		CommandID: "cmd-1", StewardID: "steward-send-err", Timestamp: time.Now(),
	})
	require.Error(t, err)

	// DeliveryFailures should be incremented
	clientStats, err := client.GetStats(context.Background())
	require.NoError(t, err)
	assert.GreaterOrEqual(t, clientStats.DeliveryFailures, int64(3))
}

func TestOnStateChangeCallback(t *testing.T) {
	tc := newTestCA(t)
	reg := registry.NewRegistry()

	var mu sync.Mutex
	var transitions []ConnectionState

	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	listenAddr := server.ListenAddr()

	client := New(ModeClient,
		withBackoff(&backoff{initial: 50 * time.Millisecond, max: 200 * time.Millisecond, multiplier: 2.0, jitter: 0.1}),
		withQUICConfig(&quicgo.Config{MaxIdleTimeout: 3 * time.Second, KeepAlivePeriod: 200 * time.Millisecond}),
	)
	require.NoError(t, client.Initialize(context.Background(), map[string]interface{}{
		"mode":       "client",
		"addr":       listenAddr,
		"tls_config": tc.clientTLSConfig(t, "steward-callback"),
		"steward_id": "steward-callback",
		"on_state_change": func(state ConnectionState) {
			mu.Lock()
			transitions = append(transitions, state)
			mu.Unlock()
		},
	}))
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	t.Cleanup(server.ForceStop)

	// Should have seen Connecting → Connected
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(transitions) >= 2
	}, 5*time.Second, 10*time.Millisecond)

	mu.Lock()
	assert.Equal(t, StateConnecting, transitions[0])
	assert.Equal(t, StateConnected, transitions[1])
	mu.Unlock()

	// Stop should produce Disconnected
	_ = client.Stop(context.Background())

	mu.Lock()
	lastState := transitions[len(transitions)-1]
	mu.Unlock()
	assert.Equal(t, StateDisconnected, lastState)
}

func TestReconnectStatsTracking(t *testing.T) {
	tc := newTestCA(t)
	reg := registry.NewRegistry()

	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	listenAddr := server.ListenAddr()

	client := newTestClient(t, listenAddr, tc.clientTLSConfig(t, "steward-stats-reconnect"), "steward-stats-reconnect")
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	require.Eventually(t, func() bool {
		return GetState(client) == StateConnected
	}, 5*time.Second, 10*time.Millisecond)

	// Kill server to trigger reconnection attempts
	server.ForceStop()

	// Wait for all reconnect stats to be populated. Capture them in one atomic
	// snapshot inside the closure to eliminate the TOCTOU window that existed
	// when a separate GetStats call followed the Eventually condition check.
	var capturedStats *types.ControlPlaneStats
	require.Eventually(t, func() bool {
		stats, err := client.GetStats(context.Background())
		if err != nil {
			return false
		}
		v, ok := stats.ProviderMetrics["reconnect_attempts"]
		if !ok {
			return false
		}
		attempts, ok := v.(int64)
		if !ok || attempts < 1 {
			return false
		}
		if stats.ProviderMetrics["last_connected_at"] == nil {
			return false
		}
		if stats.ProviderMetrics["last_disconnected_at"] == nil {
			return false
		}
		if stats.ProviderMetrics["connection_state"] == "connected" {
			return false
		}
		capturedStats = stats
		return true
	}, 10*time.Second, 50*time.Millisecond,
		"reconnect stats must be fully populated after server kill")

	assert.Greater(t, capturedStats.ProviderMetrics["reconnect_attempts"].(int64), int64(0))
	assert.NotNil(t, capturedStats.ProviderMetrics["last_connected_at"])
	assert.NotNil(t, capturedStats.ProviderMetrics["last_disconnected_at"])
	assert.NotEqual(t, "connected", capturedStats.ProviderMetrics["connection_state"])

	// Restart server so cleanup reconnection stops
	_ = restartServerAndRepoint(t, client, tc, reg)

	// Wait for reconnection
	require.Eventually(t, func() bool {
		return GetState(client) == StateConnected
	}, 30*time.Second, 100*time.Millisecond)
}

// TestProvider_Reconnect verifies that calling Reconnect on a connected client
// causes it to close the current connection and reach StateConnected again within
// 5 seconds via the real gRPC-over-QUIC backoff-reconnect loop. No mocks.
func TestProvider_Reconnect(t *testing.T) {
	tc := newTestCA(t)
	reg := registry.NewRegistry()
	const stewardID = "steward-reconnect-method"

	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)

	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	// Wait for initial connection
	require.Eventually(t, func() bool {
		return GetState(client) == StateConnected
	}, 5*time.Second, 10*time.Millisecond, "client must reach StateConnected before Reconnect")

	// Calling Reconnect on a server-mode provider must return an error
	serverErr := server.Reconnect(context.Background())
	require.Error(t, serverErr, "Reconnect on server-mode provider must return error")

	// Call Reconnect — closes connection, launches reconnectLoop
	require.NoError(t, client.Reconnect(context.Background()))

	// The client must re-establish the connection within 5 seconds
	require.Eventually(t, func() bool {
		return GetState(client) == StateConnected
	}, 5*time.Second, 10*time.Millisecond, "client must reach StateConnected again after Reconnect")

	// The steward must be present in the server registry after reconnect
	require.Eventually(t, func() bool {
		_, ok := reg.Get(stewardID)
		return ok
	}, 5*time.Second, 10*time.Millisecond, "steward must be re-registered after Reconnect")
}

func TestRapidDisconnectReconnectCycles(t *testing.T) {
	tc := newTestCA(t)

	var serverCount atomic.Int32

	// Start initial server
	reg := registry.NewRegistry()
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	listenAddr := server.ListenAddr()

	client := newTestClient(t, listenAddr, tc.clientTLSConfig(t, "steward-rapid"), "steward-rapid")
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	require.Eventually(t, func() bool {
		return GetState(client) == StateConnected
	}, 5*time.Second, 10*time.Millisecond)

	// Rapid kill/restart cycles
	for i := 0; i < 3; i++ {
		server.ForceStop()

		require.Eventually(t, func() bool {
			return GetState(client) != StateConnected
		}, 5*time.Second, 10*time.Millisecond)

		// Restart server (new port, client addr updated automatically)
		server = restartServerAndRepoint(t, client, tc, reg)
		serverCount.Add(1)

		require.Eventually(t, func() bool {
			return GetState(client) == StateConnected
		}, 30*time.Second, 100*time.Millisecond, "should reconnect after cycle %d", i)
	}

	// Should have exactly one registry entry (no duplicates).
	// Both conditions are checked atomically inside the closure to avoid a
	// TOCTOU window between two separate Eventually calls.
	require.Eventually(t, func() bool {
		_, ok := reg.Get("steward-rapid")
		return ok && reg.Count() == 1
	}, 5*time.Second, 10*time.Millisecond, "steward should be registered with no duplicates")
}

// TestStopWhileStreamOpens_ClosesTheNewConnection stops the client between the opening of
// a stream and its publication. Stop finds no connection to close then, so the dial has to
// close its own.
func TestStopWhileStreamOpens_ClosesTheNewConnection(t *testing.T) {
	const stewardID = "steward-stop-while-opening"
	tc := newTestCA(t)
	reg := registry.NewRegistry()
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)
	listener := server.listener
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)

	// The dial takes this lock after it opened the stream and before it publishes it.
	client.declaredCapsMu.Lock()
	started := make(chan error, 1)
	go func() { started <- client.Start(context.Background()) }()
	opened := assert.Eventually(t, func() bool {
		_, ok := reg.Get(stewardID)
		return ok
	}, 30*time.Second, 5*time.Millisecond, "the server has the stream")
	openConns := listener.ActiveConnections()
	stopErr := client.Stop(context.Background())
	client.declaredCapsMu.Unlock()
	dialErr := <-started
	require.True(t, opened)
	require.NoError(t, stopErr)
	require.Positive(t, openConns, "the dial has its connection open when Stop runs")

	assert.ErrorIs(t, dialErr, context.Canceled)
	client.sendMu.Lock()
	conn, stream := client.grpcConn, client.controlStream
	client.sendMu.Unlock()
	assert.Nil(t, conn, "a stopped client keeps no connection")
	assert.Nil(t, stream, "a stopped client keeps no stream")
	// The server still runs, so its shutdown does not end the connection for the client.
	assert.Eventually(t, func() bool { return listener.ActiveConnections() == 0 },
		30*time.Second, 10*time.Millisecond, "the connection the dial opened is closed")
}

// TestReconnectOverLiveConnection_ClosesOnlyTheReplacedOne runs the reconnect loop while a
// connection is published, as happens when Reconnect is called during Start: the loop it
// starts and the first dial of Start each publish a connection.
func TestReconnectOverLiveConnection_ClosesOnlyTheReplacedOne(t *testing.T) {
	const stewardID = "steward-replaced-connection"
	tc := newTestCA(t)
	reg := registry.NewRegistry()
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)
	listener := server.listener

	received := make(chan *types.SignedCommand, 1)
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	require.NoError(t, client.SubscribeCommands(context.Background(), stewardID, func(_ context.Context, sc *types.SignedCommand) error {
		received <- sc
		return nil
	}))
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	published := func() *grpc.ClientConn {
		client.sendMu.Lock()
		defer client.sendMu.Unlock()
		return client.grpcConn
	}
	first := published()
	require.NotNil(t, first)
	var firstSession string
	require.Eventually(t, func() bool {
		conn, ok := reg.Get(stewardID)
		if ok {
			firstSession = conn.ConnectionID
		}
		return ok
	}, 30*time.Second, 5*time.Millisecond, "the server has the first stream")

	client.reconnectLoop()
	attempts := client.reconnectAttempts.Load()

	second := published()
	require.NotNil(t, second)
	require.NotSame(t, first, second)
	assert.Equal(t, connectivity.Shutdown, first.GetState(), "the replaced connection is closed")
	require.Eventually(t, func() bool {
		conn, ok := reg.Get(stewardID)
		return ok && conn.ConnectionID != firstSession && listener.ActiveConnections() == 1
	}, 30*time.Second, 10*time.Millisecond, "the server is left with the new connection only")

	require.NoError(t, server.SendCommand(context.Background(), &types.SignedCommand{Command: types.Command{
		ID:        "cmd-after-replacement",
		Type:      types.CommandSyncConfig,
		StewardID: stewardID,
		Timestamp: time.Now(),
	}}))
	select {
	case got := <-received:
		assert.Equal(t, "cmd-after-replacement", got.Command.ID)
	case <-time.After(30 * time.Second):
		t.Fatal("no command over the new connection")
	}
	assert.Same(t, second, published(), "the end of the replaced stream leaves the new connection published")
	assert.Equal(t, StateConnected, GetState(client))
	assert.Equal(t, attempts, client.reconnectAttempts.Load(), "the end of the replaced stream starts no reconnect")

	require.NoError(t, client.Stop(context.Background()))
	assert.Eventually(t, func() bool { return listener.ActiveConnections() == 0 },
		30*time.Second, 10*time.Millisecond, "no client connection is open after Stop")
}

// TestStopWhileDisconnectIsReported_ClosesTheEndedConnection stops the client while its
// receive loop reports the disconnect to the state callback.
func TestStopWhileDisconnectIsReported_ClosesTheEndedConnection(t *testing.T) {
	const stewardID = "steward-stop-in-callback"
	tc := newTestCA(t)
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   registry.NewRegistry(),
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)

	reported := make(chan struct{})
	release := make(chan struct{})
	var once, releaseOnce sync.Once
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	client.onStateChange = func(state ConnectionState) {
		if state == StateDisconnected {
			once.Do(func() {
				close(reported)
				<-release
			})
		}
	}
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	client.sendMu.Lock()
	conn := client.grpcConn
	client.sendMu.Unlock()
	require.NotNil(t, conn)

	server.ForceStop()
	select {
	case <-reported:
	case <-time.After(30 * time.Second):
		t.Fatal("the client did not report the disconnect")
	}
	require.NoError(t, client.Stop(context.Background()))
	assert.Equal(t, connectivity.Shutdown, conn.GetState(), "the connection is closed when Stop returns")
}

// startReconnectServer starts a server on an ephemeral port and returns it with its
// listener, whose connection count shows what the client left open.
func startReconnectServer(t *testing.T, tc *testCA, reg registry.Registry, opts ...option) (*Provider, *quictransport.Listener) {
	t.Helper()
	server := New(ModeServer, opts...)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)
	return server, server.listener
}

// receiveCommands subscribes client to its commands and returns the IDs that arrive.
func receiveCommands(t *testing.T, client *Provider, stewardID string) <-chan string {
	t.Helper()
	received := make(chan string, 64)
	require.NoError(t, client.SubscribeCommands(context.Background(), stewardID, func(_ context.Context, sc *types.SignedCommand) error {
		received <- sc.Command.ID
		return nil
	}))
	return received
}

// commandArrives sends commands until one arrives. A command that the server hands to a
// connection the client has just closed is lost, so one send is no proof.
func commandArrives(server *Provider, stewardID string, received <-chan string, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		err := server.SendCommand(context.Background(), &types.SignedCommand{Command: types.Command{
			ID:        "cmd-after-reconnect",
			Type:      types.CommandSyncConfig,
			StewardID: stewardID,
			Timestamp: time.Now(),
		}})
		wait := 20 * time.Millisecond
		if err == nil {
			wait = 500 * time.Millisecond
		}
		select {
		case <-received:
			return true
		case <-time.After(wait):
		}
	}
	return false
}

// publishedConn returns the connection of the client's current stream, or nil without one.
func publishedConn(client *Provider) *grpc.ClientConn {
	client.sendMu.Lock()
	defer client.sendMu.Unlock()
	if client.controlStream == nil {
		return nil
	}
	return client.grpcConn
}

// stateHold stops the goroutine that reports the wanted state until release is called.
type stateHold struct {
	want     atomic.Int32
	reached  chan struct{}
	released chan struct{}
	once     sync.Once
}

// holdNextState installs a hold on client. It takes effect once arm is called.
func holdNextState(t *testing.T, client *Provider) *stateHold {
	t.Helper()
	h := &stateHold{reached: make(chan struct{}), released: make(chan struct{})}
	h.want.Store(-1)
	client.onStateChange = func(state ConnectionState) {
		// #nosec G115 -- ConnectionState is a small closed enum.
		if h.want.CompareAndSwap(int32(state), -1) {
			close(h.reached)
			<-h.released
		}
	}
	t.Cleanup(h.release)
	return h
}

func (h *stateHold) arm(state ConnectionState) {
	// #nosec G115 -- ConnectionState is a small closed enum.
	h.want.Store(int32(state))
}

func (h *stateHold) release() { h.once.Do(func() { close(h.released) }) }

func (h *stateHold) requireReached(t *testing.T) {
	t.Helper()
	select {
	case <-h.reached:
	case <-time.After(30 * time.Second):
		t.Fatal("the reconnect loop did not reach the state to hold it in")
	}
}

// TestReconnectWhileLoopPublishesStream_EndsWithAWorkingStream calls Reconnect while the
// running loop has published its stream and has not returned yet.
func TestReconnectWhileLoopPublishesStream_EndsWithAWorkingStream(t *testing.T) {
	const stewardID = "steward-reconnect-meets-loop"
	tc := newTestCA(t)
	server, listener := startReconnectServer(t, tc, registry.NewRegistry())
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	received := receiveCommands(t, client, stewardID)
	hold := holdNextState(t, client)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	t.Cleanup(hold.release)

	hold.arm(StateConnected)
	require.NoError(t, client.Reconnect(context.Background()))
	hold.requireReached(t)
	held := publishedConn(client)
	require.NotNil(t, held, "the loop has published its stream")

	require.NoError(t, client.Reconnect(context.Background()))
	// The held loop is the only one that could dial, so the server is left with nothing.
	require.Eventually(t, func() bool { return listener.ActiveConnections() == 0 },
		30*time.Second, 10*time.Millisecond, "the second Reconnect closes the stream of the held loop")
	hold.release()

	require.Eventually(t, func() bool { return publishedConn(client) != nil },
		30*time.Second, 10*time.Millisecond, "the second Reconnect leads to a new stream")
	assert.NotSame(t, held, publishedConn(client))
	assert.True(t, commandArrives(server, stewardID, received, 30*time.Second), "a command arrives over the new stream")
	assert.True(t, client.IsConnected())
}

// TestIsConnected_FalseWithoutAStream looks at the client while a Reconnect has cleared the
// stream and the loop that has to dial again is held.
func TestIsConnected_FalseWithoutAStream(t *testing.T) {
	const stewardID = "steward-no-stream"
	tc := newTestCA(t)
	server, _ := startReconnectServer(t, tc, registry.NewRegistry())
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	hold := holdNextState(t, client)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	t.Cleanup(hold.release)

	hold.arm(StateConnected)
	require.NoError(t, client.Reconnect(context.Background()))
	hold.requireReached(t)
	assert.True(t, client.IsConnected(), "the held loop has published its stream")

	require.NoError(t, client.Reconnect(context.Background()))
	assert.False(t, client.IsConnected(), "Reconnect has cleared the stream")
	err := client.SendHeartbeat(context.Background(), &types.Heartbeat{StewardID: stewardID, Timestamp: time.Now()})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "provider is connected")
	stats, err := client.GetStats(context.Background())
	require.NoError(t, err)
	assert.NotEqual(t, "connected", stats.ProviderMetrics["connection_state"])
	hold.release()

	deadline := time.Now().Add(30 * time.Second)
	for !client.IsConnected() {
		require.True(t, time.Now().Before(deadline), "the client connects again")
		time.Sleep(time.Millisecond)
	}
	assert.NotNil(t, publishedConn(client), "IsConnected is true only with a published stream")
}

// TestReconnectedStreamEndsWhileLoopIsHeld_DialsAgain ends the new stream before the loop
// that opened it has returned.
func TestReconnectedStreamEndsWhileLoopIsHeld_DialsAgain(t *testing.T) {
	const stewardID = "steward-stream-ends-at-once"
	tc := newTestCA(t)
	reg := registry.NewRegistry()
	server, _ := startReconnectServer(t, tc, reg)
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	received := receiveCommands(t, client, stewardID)
	hold := holdNextState(t, client)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	t.Cleanup(hold.release)

	hold.arm(StateConnected)
	require.NoError(t, client.Reconnect(context.Background()))
	hold.requireReached(t)
	conn := publishedConn(client)
	require.NotNil(t, conn)
	server.ForceStop()
	require.Eventually(t, func() bool { return conn.GetState() != connectivity.Ready },
		30*time.Second, 5*time.Millisecond, "the connection of the new stream ends")
	server2 := restartServerAndRepoint(t, client, tc, reg)
	hold.release()

	assert.True(t, commandArrives(server2, stewardID, received, 60*time.Second), "the client dials again")
}

// TestReconnectDuringDial_DialsAgain calls Reconnect while a dial has opened its stream and
// has not published it. That dial may have presented the old certificate, so its session
// must not become the client's connection.
func TestReconnectDuringDial_DialsAgain(t *testing.T) {
	setup := func(t *testing.T, stewardID string) (server, client *Provider, listener *quictransport.Listener, session func() string) {
		t.Helper()
		tc := newTestCA(t)
		reg := registry.NewRegistry()
		server, listener = startReconnectServer(t, tc, reg)
		client = newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
		t.Cleanup(func() { _ = client.Stop(context.Background()) })
		return server, client, listener, func() string {
			if conn, ok := reg.Get(stewardID); ok {
				return conn.ConnectionID
			}
			return ""
		}
	}
	// openedSession waits for the server to have a session other than before, while the
	// dial that opened it is held.
	openedSession := func(t *testing.T, session func() string, before string) string {
		t.Helper()
		var opened string
		require.Eventually(t, func() bool {
			opened = session()
			return opened != "" && opened != before
		}, 30*time.Second, 5*time.Millisecond, "the dial has opened its stream")
		return opened
	}
	requireAnswered := func(t *testing.T, server, client *Provider, listener *quictransport.Listener, session func() string, stewardID, opened string, received <-chan string) {
		t.Helper()
		require.True(t, commandArrives(server, stewardID, received, 30*time.Second))
		assert.NotEqual(t, opened, session(), "the session of the dial in progress is not the answer")
		assert.Eventually(t, func() bool { return listener.ActiveConnections() == 1 },
			30*time.Second, 10*time.Millisecond, "one connection is left")
		assert.True(t, client.IsConnected())
	}

	t.Run("of a loop", func(t *testing.T) {
		const stewardID = "steward-reconnect-in-loop-dial"
		server, client, listener, session := setup(t, stewardID)
		received := receiveCommands(t, client, stewardID)
		require.NoError(t, client.Start(context.Background()))
		first := openedSession(t, session, "")

		// The dial takes this lock after it opened the stream and before it publishes it.
		client.declaredCapsMu.Lock()
		var unlock sync.Once
		release := func() { unlock.Do(client.declaredCapsMu.Unlock) }
		defer release()
		require.NoError(t, client.Reconnect(context.Background()))
		opened := openedSession(t, session, first)
		require.NoError(t, client.Reconnect(context.Background()))
		release()
		requireAnswered(t, server, client, listener, session, stewardID, opened, received)
	})

	t.Run("of Start", func(t *testing.T) {
		const stewardID = "steward-reconnect-in-start"
		server, client, listener, session := setup(t, stewardID)
		received := receiveCommands(t, client, stewardID)

		client.declaredCapsMu.Lock()
		var unlock sync.Once
		release := func() { unlock.Do(client.declaredCapsMu.Unlock) }
		defer release()
		started := make(chan error, 1)
		go func() { started <- client.Start(context.Background()) }()
		opened := openedSession(t, session, "")
		require.NoError(t, client.Reconnect(context.Background()))
		release()
		select {
		case err := <-started:
			require.NoError(t, err)
		case <-time.After(60 * time.Second):
			t.Fatal("Start did not return")
		}
		requireAnswered(t, server, client, listener, session, stewardID, opened, received)
	})
}

// TestReconnectDuringHangingDial_DoesNotWaitForIt calls Reconnect while the loop dials an
// address that does not answer. That dial gives up only after 20 seconds.
func TestReconnectDuringHangingDial_DoesNotWaitForIt(t *testing.T) {
	const stewardID = "steward-hanging-dial"
	tc := newTestCA(t)
	server, _ := startReconnectServer(t, tc, registry.NewRegistry())
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	client.quicConfigOverride = nil
	received := receiveCommands(t, client, stewardID)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	SetAddrUnderSendMu(client, silent.LocalAddr().String())
	require.NoError(t, client.Reconnect(context.Background()))
	require.NoError(t, silent.SetReadDeadline(time.Now().Add(30*time.Second)))
	_, _, err = silent.ReadFrom(make([]byte, 2048))
	require.NoError(t, err, "the loop dials the silent address")

	SetAddrUnderSendMu(client, server.ListenAddr())
	require.NoError(t, client.Reconnect(context.Background()))
	assert.True(t, commandArrives(server, stewardID, received, 15*time.Second), "the client is back before the dial gives up")
}

// TestReconnectDuringTwoHangingDials_EndsBoth calls Reconnect while Start and the loop of an
// earlier Reconnect both dial an address that does not answer. Neither may be left to wait for
// the end of its dial, which takes 20 seconds.
func TestReconnectDuringTwoHangingDials_EndsBoth(t *testing.T) {
	const stewardID = "steward-two-hanging-dials"
	tc := newTestCA(t)
	server, listener := startReconnectServer(t, tc, registry.NewRegistry())
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	client := newTestClient(t, silent.LocalAddr().String(), tc.clientTLSConfig(t, stewardID), stewardID)
	client.quicConfigOverride = nil
	received := receiveCommands(t, client, stewardID)

	// Each dial has its own source address.
	dialers := make(map[string]struct{})
	waitForDialers := func(n int) {
		t.Helper()
		require.NoError(t, silent.SetReadDeadline(time.Now().Add(30*time.Second)))
		buf := make([]byte, 2048)
		for len(dialers) < n {
			_, from, err := silent.ReadFrom(buf)
			require.NoError(t, err, "%d of %d dials seen", len(dialers), n)
			dialers[from.String()] = struct{}{}
		}
	}

	started := make(chan error, 1)
	go func() { started <- client.Start(context.Background()) }()
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	waitForDialers(1)
	require.NoError(t, client.Reconnect(context.Background()))
	waitForDialers(3)
	attempts := client.reconnectAttempts.Load()

	SetAddrUnderSendMu(client, server.ListenAddr())
	require.NoError(t, client.Reconnect(context.Background()))
	limit := time.After(15 * time.Second)
	select {
	case err := <-started:
		require.NoError(t, err)
	case <-limit:
		t.Fatal("Start still waits for its old dial")
	}
	for client.reconnectAttempts.Load() == attempts {
		select {
		case <-limit:
			t.Fatal("the loop still waits for its old dial")
		case <-time.After(5 * time.Millisecond):
		}
	}
	assert.True(t, commandArrives(server, stewardID, received, 30*time.Second))
	assert.Eventually(t, func() bool { return listener.ActiveConnections() == 1 },
		30*time.Second, 10*time.Millisecond, "one connection is left")
}

// TestReconnectDuringStart_StartEndsConnected lets the loop of a Reconnect connect the
// client while the first dial of Start is held until the time for Start is over.
func TestReconnectDuringStart_StartEndsConnected(t *testing.T) {
	const stewardID = "steward-reconnect-beside-start"
	tc := newTestCA(t)
	server, listener := startReconnectServer(t, tc, registry.NewRegistry())
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	received := receiveCommands(t, client, stewardID)
	client.initialConnectTimeout = 100 * time.Millisecond
	dialing, release := make(chan struct{}), make(chan struct{})
	var dials atomic.Int32
	var releaseOnce sync.Once
	releaseDial := func() { releaseOnce.Do(func() { close(release) }) }
	client.hostAttributes = func() map[string]string {
		if dials.Add(1) == 1 {
			close(dialing)
			<-release
		}
		return nil
	}
	begun := time.Now()
	started := make(chan error, 1)
	go func() { started <- client.Start(context.Background()) }()
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	t.Cleanup(releaseDial)
	select {
	case <-dialing:
	case <-time.After(30 * time.Second):
		t.Fatal("Start did not dial")
	}
	require.NoError(t, client.Reconnect(context.Background()))
	require.Eventually(t, func() bool {
		return publishedConn(client) != nil && time.Since(begun) > client.initialConnectTimeout
	}, 30*time.Second, 5*time.Millisecond, "the loop connects the client")
	releaseDial()

	select {
	case err := <-started:
		require.NoError(t, err)
	case <-time.After(60 * time.Second):
		t.Fatal("Start did not return")
	}
	assert.True(t, client.IsConnected())
	assert.True(t, commandArrives(server, stewardID, received, 30*time.Second))
	assert.Eventually(t, func() bool { return listener.ActiveConnections() == 1 },
		30*time.Second, 10*time.Millisecond, "one connection is left")
}

// TestRefusalBesideReconnect_StartsNoEpisode lets the refusal of an old stream meet a
// Reconnect. An episode started after it would silence the refusal of the new credentials.
func TestRefusalBesideReconnect_StartsNoEpisode(t *testing.T) {
	client := New(ModeClient)
	client.ctx, client.cancel = context.WithCancel(context.Background())
	client.cancel()
	refusal := status.Error(codes.PermissionDenied, "refused")
	for round := 0; round < 5000; round++ {
		gen := client.credGen.Load()
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			client.noteStreamRefusal(refusal, gen)
		}()
		go func() {
			defer wg.Done()
			<-start
			assert.NoError(t, client.Reconnect(context.Background()))
		}()
		close(start)
		wg.Wait()
		require.False(t, client.IdentityRejectionActive(), "round %d", round)
	}
}

// refuseFirst refuses the first left admissions and admits every later one.
type refuseFirst struct{ left atomic.Int64 }

func (c *refuseFirst) IsApproved(context.Context, string) (bool, error) {
	return c.left.Add(-1) < 0, nil
}

// TestReconnectDuringLongBackoff_DialsBeforeTheWaitEnds covers the three places in which a
// Reconnect can meet an escalated backoff. The first wait is short, every later one is
// longer than the test.
func TestReconnectDuringLongBackoff_DialsBeforeTheWaitEnds(t *testing.T) {
	const refuseAll = 1 << 30
	setup := func(t *testing.T, stewardID string, refusals int64) (server, client *Provider, checker *refuseFirst, reg registry.Registry) {
		t.Helper()
		tc := newTestCA(t)
		checker = &refuseFirst{}
		checker.left.Store(refusals)
		reg = registry.NewRegistry()
		server, _ = startReconnectServer(t, tc, reg, WithApprovalChecker(checker))
		client = newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
		client.backoffOverride = &backoff{initial: 50 * time.Millisecond, max: 5 * time.Minute, multiplier: 6000}
		return server, client, checker, reg
	}
	start := func(t *testing.T, client *Provider) {
		t.Helper()
		require.NoError(t, client.Start(context.Background()))
		t.Cleanup(func() { _ = client.Stop(context.Background()) })
	}
	backoffSteps := func(client *Provider) int {
		client.backoffMu.Lock()
		defer client.backoffMu.Unlock()
		if client.reconnectBackoff == nil {
			return 0
		}
		return client.reconnectBackoff.attempt
	}

	t.Run("in the wait", func(t *testing.T) {
		const stewardID = "steward-in-the-wait"
		server, client, checker, _ := setup(t, stewardID, refuseAll)
		received := receiveCommands(t, client, stewardID)
		start(t, client)
		require.Eventually(t, func() bool { return backoffSteps(client) == 2 },
			30*time.Second, 5*time.Millisecond, "the loop starts its second wait")
		// The step is taken a moment before the wait starts.
		time.Sleep(200 * time.Millisecond)

		checker.left.Store(0)
		require.NoError(t, client.Reconnect(context.Background()))
		assert.True(t, commandArrives(server, stewardID, received, 20*time.Second), "the client is back before the wait ends")
	})

	t.Run("just before the wait", func(t *testing.T) {
		const stewardID = "steward-before-the-wait"
		server, client, checker, _ := setup(t, stewardID, refuseAll)
		received := receiveCommands(t, client, stewardID)
		reached, release := make(chan struct{}), make(chan struct{})
		var releaseOnce sync.Once
		client.onStateChange = func(state ConnectionState) {
			// The second wait has not been drawn yet when its loop reports this state.
			if state == StateReconnecting && backoffSteps(client) == 1 {
				close(reached)
				<-release
			}
		}
		start(t, client)
		t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
		select {
		case <-reached:
		case <-time.After(30 * time.Second):
			t.Fatal("the loop did not reach its second wait")
		}

		checker.left.Store(0)
		require.NoError(t, client.Reconnect(context.Background()))
		releaseOnce.Do(func() { close(release) })
		assert.True(t, commandArrives(server, stewardID, received, 20*time.Second), "the Reconnect is not lost")
	})

	t.Run("with no loop running", func(t *testing.T) {
		const stewardID = "steward-no-loop"
		server, client, _, reg := setup(t, stewardID, 1)
		received := receiveCommands(t, client, stewardID)
		start(t, client)
		require.Eventually(t, func() bool {
			_, ok := reg.Get(stewardID)
			return ok && backoffSteps(client) == 1 && client.IsConnected()
		}, 30*time.Second, 5*time.Millisecond, "the second dial is admitted and has carried no message")

		require.NoError(t, client.Reconnect(context.Background()))
		assert.True(t, commandArrives(server, stewardID, received, 20*time.Second), "the first dial does not wait the escalated backoff")
	})
}

// TestReconnectRepeated_LeavesOneConnection calls Reconnect from parallel goroutines, on a
// connected client and while loops run.
func TestReconnectRepeated_LeavesOneConnection(t *testing.T) {
	const stewardID = "steward-reconnect-repeated"
	tc := newTestCA(t)
	server, listener := startReconnectServer(t, tc, registry.NewRegistry())
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	received := receiveCommands(t, client, stewardID)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	// One round per pause: the pauses spread the calls over the wait, the dial and the
	// publication of the loops that the earlier rounds started.
	for round := 0; round < 10; round++ {
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				assert.NoError(t, client.Reconnect(context.Background()))
			}()
		}
		wg.Wait()
		time.Sleep(time.Duration(round) * 15 * time.Millisecond)
	}

	require.True(t, commandArrives(server, stewardID, received, 30*time.Second), "a command arrives after the last Reconnect")
	require.Eventually(t, func() bool { return listener.ActiveConnections() == 1 },
		30*time.Second, 10*time.Millisecond, "one connection is open at the server")
	conn, attempts := publishedConn(client), client.reconnectAttempts.Load()
	require.NotNil(t, conn)
	assert.Never(t, func() bool {
		return listener.ActiveConnections() != 1 || publishedConn(client) != conn || client.reconnectAttempts.Load() != attempts
	}, time.Second, 10*time.Millisecond, "no loop is left that replaces the connection")

	require.NoError(t, client.Stop(context.Background()))
	require.Eventually(t, func() bool { return listener.ActiveConnections() == 0 },
		30*time.Second, 10*time.Millisecond, "no connection is open after Stop")
	require.NoError(t, client.Reconnect(context.Background()))
	assert.Never(t, func() bool { return listener.ActiveConnections() != 0 },
		time.Second, 10*time.Millisecond, "a Reconnect after Stop dials nothing")
	assert.False(t, client.IsConnected())
}

// startUDPRelay forwards packets between one client and target until cut is set. It returns
// the address the client dials.
func startUDPRelay(t *testing.T, target string) (addr string, cut *atomic.Bool) {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	back, err := net.Dial("udp", target)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = front.Close()
		_ = back.Close()
	})
	cut = &atomic.Bool{}
	var client atomic.Pointer[net.Addr]
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			client.Store(&from)
			if !cut.Load() {
				_, _ = back.Write(buf[:n])
			}
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			if to := client.Load(); to != nil && !cut.Load() {
				_, _ = front.WriteTo(buf[:n], *to)
			}
		}
	}()
	return front.LocalAddr().String(), cut
}

// TestReconnectOverDeadPath_ReturnsBeforeTheNewVerdict calls Reconnect while sends are stuck
// on a path that no longer answers. The caller treats a refusal reported before the return as
// one of the old credentials, so Reconnect must return before the new dial can be refused.
func TestReconnectOverDeadPath_ReturnsBeforeTheNewVerdict(t *testing.T) {
	const (
		stewardID = "steward-dead-path"
		initial   = 2 * time.Second
	)
	tc := newTestCA(t)
	server, _ := startReconnectServer(t, tc, registry.NewRegistry())
	refusing, _ := startReconnectServer(t, tc, registry.NewRegistry(), WithApprovalChecker(rejectAll{}))
	relay, cut := startUDPRelay(t, server.ListenAddr())
	client := newTestClient(t, relay, tc.clientTLSConfig(t, stewardID), stewardID)
	client.backoffOverride = &backoff{initial: initial, max: time.Minute, multiplier: 2}
	client.quicConfigOverride = nil
	refused := make(chan struct{}, 1)
	client.onIdentityRejected = func(error) { refused <- struct{}{} }
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	cut.Store(true)
	for i := 0; i < 12; i++ {
		go func() {
			_ = client.PublishEvent(context.Background(), &types.Event{
				ID: strings.Repeat("x", 16000), Type: types.EventError, StewardID: stewardID, Timestamp: time.Now(),
			})
		}()
	}
	// The sends fill the send window; nothing reports when they are stuck.
	time.Sleep(time.Second)
	SetAddrUnderSendMu(client, refusing.ListenAddr())

	returned := make(chan error, 1)
	go func() { returned <- client.Reconnect(context.Background()) }()
	select {
	case err := <-returned:
		require.NoError(t, err)
	case <-refused:
		t.Fatal("the new credentials were refused before Reconnect returned")
	}
	select {
	case <-refused:
	case <-time.After(30 * time.Second):
		t.Fatal("the refusal of the new credentials is reported")
	}
}

// TestRefusedStream_IsWithdrawnBeforeTheRefusalIsKnown checks that no stream is published
// once the refusal that Start waits for is recorded.
func TestRefusedStream_IsWithdrawnBeforeTheRefusalIsKnown(t *testing.T) {
	const (
		stewardID = "steward-refused-at-start"
		lookers   = 4
	)
	tc := newTestCA(t)
	server, _ := startReconnectServer(t, tc, registry.NewRegistry(), WithApprovalChecker(rejectAll{}))
	tlsConfig := tc.clientTLSConfig(t, stewardID)
	for round := 0; round < 10; round++ {
		client := newTestClient(t, server.ListenAddr(), tlsConfig, stewardID)
		// The dial that follows the refusal must not publish a stream during the look.
		client.backoffOverride = &backoff{initial: time.Minute, max: time.Minute, multiplier: 1}
		client.admissionWindow = 30 * time.Second
		// The lookers compete for sendMu, so one of them gets it between any two uses of it
		// by the receive loop.
		var published atomic.Bool
		var wg sync.WaitGroup
		done := make(chan struct{})
		for i := 0; i < lookers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					client.sendMu.Lock()
					select {
					case <-client.rejectedCh:
						if client.controlStream != nil {
							published.Store(true)
						}
					default:
					}
					client.sendMu.Unlock()
					select {
					case <-done:
						return
					default:
					}
				}
			}()
		}
		err := client.Start(context.Background())
		connected := client.IsConnected()
		close(done)
		wg.Wait()
		require.NoError(t, client.Stop(context.Background()))
		require.ErrorIs(t, err, interfaces.ErrIdentityRejected)
		assert.False(t, connected, "round %d: a refused client is not connected when Start returns", round)
		assert.False(t, published.Load(), "round %d: the refused stream is still published", round)
	}
}

// TestStartContextEnds_ClientIsNotConnected ends the context of Start without a Stop.
func TestStartContextEnds_ClientIsNotConnected(t *testing.T) {
	const stewardID = "steward-context-ends"
	tc := newTestCA(t)
	server, listener := startReconnectServer(t, tc, registry.NewRegistry())
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	require.True(t, client.IsConnected())

	cancel()
	assert.Eventually(t, func() bool { return !client.IsConnected() && listener.ActiveConnections() == 0 },
		30*time.Second, 10*time.Millisecond)
}

// TestClientReceiveLoop_OnePerStream starts a second receive loop on the published stream,
// as a Reconnect between the publication by Start and its receive loop does.
func TestClientReceiveLoop_OnePerStream(t *testing.T) {
	const stewardID = "steward-one-receive-loop"
	tc := newTestCA(t)
	server, _ := startReconnectServer(t, tc, registry.NewRegistry())
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	received := receiveCommands(t, client, stewardID)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	require.True(t, commandArrives(server, stewardID, received, 30*time.Second), "the first receive loop runs")

	second := make(chan struct{})
	go func() {
		client.clientReceiveLoop()
		close(second)
	}()
	select {
	case <-second:
	case <-time.After(10 * time.Second):
		t.Fatal("a second receive loop reads from the stream")
	}
	assert.True(t, commandArrives(server, stewardID, received, 30*time.Second), "the first receive loop goes on")
}

// TestReconnect_FirstDialWaitsTheInitialInterval keeps a reconnect command to many stewards
// from bringing them all back in the same instant.
func TestReconnect_FirstDialWaitsTheInitialInterval(t *testing.T) {
	const (
		stewardID = "steward-initial-interval"
		initial   = time.Second
	)
	tc := newTestCA(t)
	reg := registry.NewRegistry()
	server, _ := startReconnectServer(t, tc, reg)
	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	client.backoffOverride = &backoff{initial: initial, max: time.Minute, multiplier: 2}
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	var first string
	require.Eventually(t, func() bool {
		conn, ok := reg.Get(stewardID)
		if ok {
			first = conn.ConnectionID
		}
		return ok
	}, 30*time.Second, 5*time.Millisecond)

	asked := time.Now()
	require.NoError(t, client.Reconnect(context.Background()))
	require.Eventually(t, func() bool {
		conn, ok := reg.Get(stewardID)
		return ok && conn.ConnectionID != first
	}, 30*time.Second, 5*time.Millisecond, "the client is back")
	assert.GreaterOrEqual(t, time.Since(asked), initial-5*time.Millisecond)
}

// TestCloseEndedConn_ClosesBeforeItWithdraws lets another goroutine look at the client the
// moment closeEndedConn releases sendMu. A Stop at that moment finds no connection to
// close, so the ended one has to be closed already.
func TestCloseEndedConn_ClosesBeforeItWithdraws(t *testing.T) {
	const (
		rounds = 20
		queue  = 5 * time.Millisecond
	)
	client := New(ModeClient)
	for round := 0; round < rounds; round++ {
		conn, err := grpc.NewClient("passthrough:///127.0.0.1:0", grpc.WithTransportCredentials(quictransport.TransportCredentials()))
		require.NoError(t, err)
		seen := make(chan connectivity.State, 1)

		client.sendMu.Lock()
		client.grpcConn = conn
		go func() { client.closeEndedConn(conn) }()
		time.Sleep(queue)
		go func() {
			for {
				client.sendMu.Lock()
				withdrawn, state := client.grpcConn != conn, conn.GetState()
				client.sendMu.Unlock()
				if withdrawn {
					seen <- state
					return
				}
			}
		}()
		time.Sleep(queue)
		// Taking the lock back at once puts it in starvation mode: every unlock then hands
		// it straight to the next waiter, first closeEndedConn, then the goroutine that looks.
		client.sendMu.Unlock()
		client.sendMu.Lock()
		time.Sleep(queue)
		client.sendMu.Unlock()

		select {
		case state := <-seen:
			require.Equal(t, connectivity.Shutdown, state, "round %d", round)
		case <-time.After(30 * time.Second):
			t.Fatal("the connection was not withdrawn")
		}
	}
}
