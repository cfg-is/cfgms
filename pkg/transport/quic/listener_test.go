// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDefaultQuicConfig_TunedValues guards the intentional tuning decisions in
// defaultQuicConfig so that future refactors cannot silently regress them.
//
// HandshakeIdleTimeout 30s: quic-go defaults to 5s, which is too aggressive for
// macOS CI after many rapid socket open/close cycles (e.g. reconnect test suites).
// This value was deliberately increased; any change must be reviewed against
// macOS CI timing and documented.
func TestDefaultQuicConfig_TunedValues(t *testing.T) {
	cfg := defaultQuicConfig()

	if cfg.MaxIdleTimeout != 90*time.Second {
		t.Errorf("MaxIdleTimeout: want 90s, got %s (see Story #504 keepalive rationale)", cfg.MaxIdleTimeout)
	}
	if cfg.KeepAlivePeriod != 20*time.Second {
		t.Errorf("KeepAlivePeriod: want 20s, got %s (see epic #1664 NGFW alignment rationale)", cfg.KeepAlivePeriod)
	}
	if cfg.HandshakeIdleTimeout != 30*time.Second {
		t.Errorf("HandshakeIdleTimeout: want 30s, got %s (quic-go default 5s is too short for macOS CI under load)", cfg.HandshakeIdleTimeout)
	}
}

// TestListener_AcceptAndClose verifies that Accept returns a valid net.Conn
// with correct address fields.
func TestListener_AcceptAndClose(t *testing.T) {
	tlsPair := newTestTLSPair(t)

	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)

	// Addr should be a valid non-empty address.
	require.NotNil(t, lis.Addr())
	assert.NotEmpty(t, lis.Addr().String())

	// Accept in a goroutine.
	type acceptResult struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan acceptResult, 1)
	go func() {
		conn, aerr := lis.Accept()
		acceptCh <- acceptResult{conn: conn, err: aerr}
	}()

	// Dial and write a byte to trigger stream notification on the server side.
	clientConn, err := Dial(t.Context(), lis.Addr().String(), tlsPair.client, nil)
	require.NoError(t, err)
	defer func() { _ = clientConn.Close() }()

	_, err = clientConn.Write([]byte{0x00})
	require.NoError(t, err)

	// Wait for Accept with a bounded timeout.
	select {
	case result := <-acceptCh:
		require.NoError(t, result.err)
		require.NotNil(t, result.conn)
		assert.NotNil(t, result.conn.LocalAddr())
		assert.NotNil(t, result.conn.RemoteAddr())
		_ = result.conn.Close()
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Accept")
	}

	require.NoError(t, lis.Close())
}

// TestDefaultQuicConfig_Fields verifies all DoS-resilience field values set by
// defaultQuicConfig so that future refactors cannot silently regress them.
func TestDefaultQuicConfig_Fields(t *testing.T) {
	cfg := defaultQuicConfig()

	assert.Equal(t, int64(1), cfg.MaxIncomingStreams,
		"MaxIncomingStreams: one bidirectional stream per QUIC connection is the design contract (doc.go:17)")
	assert.Equal(t, int64(-1), cfg.MaxIncomingUniStreams,
		"MaxIncomingUniStreams: gRPC uses only bidirectional streams; unidirectional must be disabled")
	assert.Equal(t, uint64(512*1024), cfg.InitialStreamReceiveWindow,
		"InitialStreamReceiveWindow: 512 KB explicit default; set to document and protect the choice")
	assert.Equal(t, uint64(1*1024*1024), cfg.InitialConnectionReceiveWindow,
		"InitialConnectionReceiveWindow: 1 MB; with MaxIncomingStreams=1 effectively same as stream window")
	assert.False(t, cfg.Allow0RTT,
		"Allow0RTT: false; 0-RTT allows replay of early data, insecure for mTLS connections")
	assert.False(t, cfg.DisablePathMTUDiscovery,
		"DisablePathMTUDiscovery: false; MTU discovery is safe and useful, set explicitly to document intent")
}

// TestRequireAddressValidation verifies that requireAddressValidation allows verified
// addresses and rejects unverified ones.
func TestRequireAddressValidation(t *testing.T) {
	verified := &quicgo.ClientInfo{AddrVerified: true}
	cfg, err := requireAddressValidation(verified)
	assert.Nil(t, cfg, "verified address: config override should be nil (use server defaults)")
	assert.NoError(t, err, "verified address must be allowed")

	unverified := &quicgo.ClientInfo{AddrVerified: false}
	cfg, err = requireAddressValidation(unverified)
	assert.Nil(t, cfg, "unverified address: config override should be nil")
	assert.Error(t, err, "unverified address must be rejected")
}

// TestListen_RequiresAddressValidation verifies that address validation is configured
// on every listener and that honest clients are not blocked.
func TestListen_RequiresAddressValidation(t *testing.T) {
	// This test verifies Retry transparency: honest clients respond to Retry
	// tokens automatically via quic-go's built-in handling. It does NOT test
	// adversarial IP-spoofing rejection, which requires a crafted UDP packet
	// outside the scope of unit testing.

	tlsPair := newTestTLSPair(t)

	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	// (1) GetConfigForClient must be non-nil on the effective listener config.
	require.NotNil(t, lis.cfg, "effective QUIC config must be stored on the listener")
	assert.NotNil(t, lis.cfg.GetConfigForClient,
		"GetConfigForClient must be injected by Listen() for address validation")

	// (2) A normal Dial+Listen round-trip must succeed: honest clients are not blocked.
	acceptCh := make(chan error, 1)
	go func() {
		conn, aerr := lis.Accept()
		if aerr == nil {
			_ = conn.Close()
		}
		acceptCh <- aerr
	}()

	clientConn, err := Dial(t.Context(), lis.Addr().String(), tlsPair.client, nil)
	require.NoError(t, err, "honest client must connect successfully despite address validation")
	defer func() { _ = clientConn.Close() }()

	_, err = clientConn.Write([]byte{0x00})
	require.NoError(t, err)

	select {
	case aerr := <-acceptCh:
		require.NoError(t, aerr, "honest client must not be blocked by address validation")
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Accept — honest client may have been blocked")
	}
}

// TestListen_PreservesCallerGetConfigForClient verifies that Listen() does not
// overwrite a caller-provided GetConfigForClient callback.
func TestListen_PreservesCallerGetConfigForClient(t *testing.T) {
	tlsPair := newTestTLSPair(t)

	customCalled := false
	customCallback := func(info *quicgo.ClientInfo) (*quicgo.Config, error) {
		customCalled = true
		return nil, nil
	}

	customCfg := &quicgo.Config{
		GetConfigForClient: customCallback,
	}

	lis, err := Listen("127.0.0.1:0", tlsPair.server, customCfg)
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	// The caller's GetConfigForClient must be preserved, not overwritten.
	assert.NotNil(t, lis.cfg.GetConfigForClient, "GetConfigForClient must remain non-nil")

	// Verify it's the caller's callback (not requireAddressValidation) by calling it.
	_, _ = lis.cfg.GetConfigForClient(&quicgo.ClientInfo{AddrVerified: true})
	assert.True(t, customCalled, "Listen() must not overwrite a caller-provided GetConfigForClient")
}

// TestListen_DoesNotMutateCallerConfig verifies that Listen() does not modify
// the caller's *quicgo.Config pointer in-place.
func TestListen_DoesNotMutateCallerConfig(t *testing.T) {
	tlsPair := newTestTLSPair(t)

	callerCfg := &quicgo.Config{
		MaxIdleTimeout: 60 * time.Second,
		// GetConfigForClient is intentionally nil to verify Listen() doesn't set it on the caller's struct.
	}

	lis, err := Listen("127.0.0.1:0", tlsPair.server, callerCfg)
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	// Listen() must inject GetConfigForClient only on its internal copy, not on the caller's struct.
	assert.Nil(t, callerCfg.GetConfigForClient,
		"Listen() must not mutate the caller's *quicgo.Config in-place")
}

// TestListener_SlowHandshakePeerDoesNotBlockOthers verifies that a peer which
// completes the TLS handshake but never opens a stream does not prevent other
// peers from being accepted. This is the core DoS-resilience property of the
// concurrent accept queue introduced in Issue #932.
func TestListener_SlowHandshakePeerDoesNotBlockOthers(t *testing.T) {
	tlsPair := newTestTLSPair(t)

	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan acceptResult, 1)
	go func() {
		conn, aerr := lis.Accept()
		acceptCh <- acceptResult{conn: conn, err: aerr}
	}()

	// Peer-1: complete TLS handshake but never open a stream (simulates stalling peer).
	peer1, err := quicgo.DialAddr(t.Context(), lis.Addr().String(), tlsPair.client, nil)
	require.NoError(t, err)
	defer func() { _ = peer1.CloseWithError(0, "") }()

	// Peer-2: dial normally and open a stream.
	peer2, err := Dial(t.Context(), lis.Addr().String(), tlsPair.client, nil)
	require.NoError(t, err)
	defer func() { _ = peer2.Close() }()

	// Write a byte to trigger stream notification on the server side.
	_, err = peer2.Write([]byte{0x00})
	require.NoError(t, err)

	// Accept must deliver peer-2's conn within 2 seconds despite peer-1 stalling.
	select {
	case result := <-acceptCh:
		require.NoError(t, result.err)
		require.NotNil(t, result.conn)
		_ = result.conn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("Accept blocked for >2s: slow-peer stalled the accept loop")
	}
}

// TestListener_MaxConnectionsIncludesSlowPeers proves that peers which finish
// TLS but never open the gRPC stream still consume the configured connection
// budget and cannot create an unbounded goroutine set.
func TestListener_MaxConnectionsIncludesSlowPeers(t *testing.T) {
	tlsPair := newTestTLSPair(t)
	limits := ListenerLimits{
		MaxConnections:    1,
		ReadyQueueSize:    1,
		StreamOpenTimeout: 2 * time.Second,
	}
	lis, err := ListenWithLimits("127.0.0.1:0", tlsPair.server, nil, limits)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })

	peer1, err := quicgo.DialAddr(t.Context(), lis.Addr().String(), tlsPair.client, nil)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return lis.ActiveConnections() == 1 },
		time.Second, 10*time.Millisecond)

	// A second handshake may appear successful client-side before the server's
	// CONNECTION_CLOSE arrives, but it must never allocate a second slot.
	peer2Ctx, cancelPeer2 := context.WithTimeout(t.Context(), time.Second)
	defer cancelPeer2()
	peer2, _ := quicgo.DialAddr(peer2Ctx, lis.Addr().String(), tlsPair.client, nil)
	if peer2 != nil {
		_ = peer2.CloseWithError(0, "")
	}
	assert.Equal(t, 1, lis.ActiveConnections())

	require.NoError(t, peer1.CloseWithError(0, ""))
	require.Eventually(t, func() bool { return lis.ActiveConnections() == 0 },
		3*time.Second, 10*time.Millisecond)
}

func TestListenWithLimits_RejectsInvalidBudgets(t *testing.T) {
	tlsPair := newTestTLSPair(t)
	_, err := ListenWithLimits("127.0.0.1:0", tlsPair.server, nil, ListenerLimits{})
	require.ErrorContains(t, err, "max connections")

	_, err = ListenWithLimits("127.0.0.1:0", tlsPair.server, nil, ListenerLimits{
		MaxConnections:    1,
		ReadyQueueSize:    2,
		StreamOpenTimeout: time.Second,
	})
	require.ErrorContains(t, err, "ready queue size")
}

// TestListener_CloseUnblocksAccept verifies that Close causes a blocked Accept
// to return with an error rather than hanging indefinitely.
func TestListener_CloseUnblocksAccept(t *testing.T) {
	tlsPair := newTestTLSPair(t)

	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		_, aerr := lis.Accept()
		errCh <- aerr
	}()

	// Close the listener, which should unblock Accept.
	require.NoError(t, lis.Close())

	select {
	case err := <-errCh:
		assert.Error(t, err, "Accept should return an error after Close")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Accept to unblock after Close")
	}
}

// dialWithStream dials lis and writes one byte, so the server side sees the
// connection's first stream.
func dialWithStream(t *testing.T, lis *Listener, tlsPair *testTLSPair) net.Conn {
	t.Helper()

	dialCtx, cancel := context.WithTimeout(t.Context(), testHandshakeTimeout)
	defer cancel()
	conn, err := Dial(dialCtx, lis.Addr().String(), tlsPair.client, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.Write([]byte{0x00})
	require.NoError(t, err)
	return conn
}

// requireClosedByPeer requires qc to end within stopNoticeLimit because the
// server closed it.
func requireClosedByPeer(t *testing.T, qc *quicgo.Conn) {
	t.Helper()

	select {
	case <-qc.Context().Done():
	case <-time.After(stopNoticeLimit):
		require.FailNow(t, "the client did not see the listener close", "waited %s", stopNoticeLimit)
	}
	cause := context.Cause(qc.Context())
	var appErr *quicgo.ApplicationError
	var transportErr *quicgo.TransportError
	closedByPeer := errors.As(cause, &appErr) && appErr.Remote ||
		errors.As(cause, &transportErr) && transportErr.Remote
	assert.True(t, closedByPeer, "the close must come from the server, got: %v", cause)
}

// ticketSignal is a TLS session cache that keeps nothing and reports the first
// session ticket. A server sends it only after its side of the handshake is done.
type ticketSignal struct {
	once     sync.Once
	received chan struct{}
}

func (s *ticketSignal) Get(string) (*tls.ClientSessionState, bool) { return nil, false }

func (s *ticketSignal) Put(string, *tls.ClientSessionState) {
	s.once.Do(func() { close(s.received) })
}

// TestListener_CloseEndsQueuedConnection verifies that a connection waiting in
// the ready queue, which no Accept call ever took, is closed with the listener.
func TestListener_CloseEndsQueuedConnection(t *testing.T) {
	tlsPair := newTestTLSPair(t)
	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })

	client := dialWithStream(t, lis, tlsPair).(*Conn)
	require.Eventually(t, func() bool { return len(lis.conns) == 1 },
		stopNoticeLimit, 10*time.Millisecond, "the connection did not reach the ready queue")

	require.NoError(t, lis.Close())
	requireClosedByPeer(t, client.quicConn)
}

// TestListener_CloseEndsConnectionNotYetTaken verifies that a connection whose
// handshake completed, but which acceptLoop had not taken when Close began, is
// closed too. The canceled context stops acceptLoop before the client dials.
func TestListener_CloseEndsConnectionNotYetTaken(t *testing.T) {
	tlsPair := newTestTLSPair(t)
	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	lis.cancel()
	lis.wg.Wait()

	dialCtx, cancel := context.WithTimeout(t.Context(), testHandshakeTimeout)
	defer cancel()
	ticket := &ticketSignal{received: make(chan struct{})}
	clientTLS := tlsPair.client.Clone()
	clientTLS.ClientSessionCache = ticket
	client, err := quicgo.DialAddr(dialCtx, lis.Addr().String(), clientTLS, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.CloseWithError(0, "") })
	select {
	case <-ticket.received:
	case <-dialCtx.Done():
		require.FailNow(t, "the server did not finish the handshake")
	}

	require.NoError(t, lis.Close())
	requireClosedByPeer(t, client)
}

// TestListener_TracksOnlyOpenConnections verifies that a listener that keeps
// running holds nothing for connections that ended, whichever side ended them
// and whether or not they ever opened a stream.
func TestListener_TracksOnlyOpenConnections(t *testing.T) {
	tlsPair := newTestTLSPair(t)
	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })

	for _, serverCloses := range []bool{true, false} {
		client := dialWithStream(t, lis, tlsPair)
		server, aerr := lis.Accept()
		require.NoError(t, aerr)
		require.Equal(t, 1, lis.open.len())
		if !serverCloses {
			require.NoError(t, client.Close())
		}
		require.NoError(t, server.Close())
		requireListenerIdle(t, lis)
	}

	noStream, err := quicgo.DialAddr(t.Context(), lis.Addr().String(), tlsPair.client, nil)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return lis.open.len() == 1 }, stopNoticeLimit, 10*time.Millisecond)
	require.NoError(t, noStream.CloseWithError(0, ""))
	requireListenerIdle(t, lis)
}

func requireListenerIdle(t *testing.T, lis *Listener) {
	t.Helper()

	require.Eventually(t, func() bool { return lis.open.len() == 0 && lis.ActiveConnections() == 0 },
		closeGrace+stopNoticeLimit, 10*time.Millisecond, "the listener still holds a connection that ended")
}
