// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

const (
	defaultMaxConnections  = 50000
	defaultReadyQueueSize  = 64
	defaultStreamOpenLimit = 5 * time.Second
)

// ListenerLimits bounds resources owned by a public QUIC listener.
type ListenerLimits struct {
	// MaxConnections is the maximum number of handshaken connections, including
	// peers waiting to open their first stream and connections already handed to gRPC.
	MaxConnections int
	// ReadyQueueSize limits completed connections waiting for net.Listener.Accept.
	ReadyQueueSize int
	// StreamOpenTimeout limits both the wait for a peer's first stream and the
	// time that completed stream may wait for the consumer's Accept call.
	StreamOpenTimeout time.Duration
}

func defaultListenerLimits() ListenerLimits {
	return ListenerLimits{
		MaxConnections:    defaultMaxConnections,
		ReadyQueueSize:    defaultReadyQueueSize,
		StreamOpenTimeout: defaultStreamOpenLimit,
	}
}

func (l ListenerLimits) validate() error {
	if l.MaxConnections < 1 {
		return fmt.Errorf("quic: max connections must be at least 1")
	}
	if l.ReadyQueueSize < 1 || l.ReadyQueueSize > l.MaxConnections {
		return fmt.Errorf("quic: ready queue size must be between 1 and max connections")
	}
	if l.StreamOpenTimeout <= 0 {
		return fmt.Errorf("quic: stream open timeout must be positive")
	}
	return nil
}

// LimitsForMaxConnections returns the standard listener budgets with the
// supplied deployment connection ceiling.
func LimitsForMaxConnections(maxConnections int) ListenerLimits {
	queueSize := defaultReadyQueueSize
	if maxConnections < queueSize {
		queueSize = maxConnections
	}
	return ListenerLimits{
		MaxConnections:    maxConnections,
		ReadyQueueSize:    queueSize,
		StreamOpenTimeout: defaultStreamOpenLimit,
	}
}

// defaultQuicConfig returns the default QUIC configuration for the transport adapter.
//
// Keepalive tuning rationale (epic #1664, Story #504):
//
//   - KeepAlivePeriod 20s: Aligned with the steward heartbeat base interval (20 s ± 10 s
//     jitter, epic #1664). The worst-case effective heartbeat interval is 30 s — the QUIC
//     PING at 20 s ensures at least one keepalive fires before the 30 s NGFW UDP idle
//     timeout, keeping the UDP pinhole open even when the heartbeat fires near its maximum
//     jitter. At 50k stewards this produces ~2,500 PING frames/sec.
//
//   - MaxIdleTimeout 90s: 4.5× the keepalive period. A connection is torn down only
//     after ~4 missed keepalives AND no application traffic. This is generous enough
//     to survive transient network blips while still detecting genuinely dead connections
//     well before the controller's steward-offline threshold (60 s, epic #1664).
//
//   - HandshakeIdleTimeout 30s: quic-go defaults to 5s, which is too aggressive for
//     macOS CI environments under load (many rapid UDP socket open/close cycles exhaust
//     the kernel socket buffer, causing handshakes to stall). 30s matches the typical
//     TLS handshake timeout used by HTTP/2 clients and is still well within acceptable
//     connection-establishment latency for a management plane.
//
// DoS resilience fields (Issue #931):
//
//   - MaxIncomingStreams 1: one bidirectional stream per QUIC connection is the design
//     contract (see doc.go). Restricting to 1 prevents stream-flood attacks.
//
//   - MaxIncomingUniStreams -1: disable unidirectional streams entirely. gRPC uses only
//     bidirectional streams, so any unidirectional stream is unexpected traffic.
//
//   - InitialStreamReceiveWindow 512 KB: quic-go default; set explicitly so the choice
//     is documented and testable.
//
//   - InitialConnectionReceiveWindow 1 MB: with MaxIncomingStreams=1, this is effectively
//     the same as the stream window in practice.
//
//   - Allow0RTT false: 0-RTT allows replay of early data, which is insecure for mTLS
//     connections. Always disabled.
//
//   - DisablePathMTUDiscovery false: MTU discovery is safe and useful; set explicitly
//     to document intent and prevent accidental regression.
//
// All values can be overridden by passing a custom *quic.Config to Listen/Dial.
func defaultQuicConfig() *quicgo.Config {
	return &quicgo.Config{
		MaxIdleTimeout:                 90 * time.Second,
		KeepAlivePeriod:                20 * time.Second,
		HandshakeIdleTimeout:           30 * time.Second,
		MaxIncomingStreams:             1,
		MaxIncomingUniStreams:          -1,
		InitialStreamReceiveWindow:     512 * 1024,
		InitialConnectionReceiveWindow: 1 * 1024 * 1024,
		Allow0RTT:                      false,
		DisablePathMTUDiscovery:        false,
	}
}

// requireAddressValidation is a GetConfigForClient callback that rejects any
// connection whose source address has not been verified via QUIC's Retry mechanism.
// It is defense-in-depth: Listen() also sets Transport.VerifySourceAddress so that
// the Retry round-trip always completes before this callback is invoked, ensuring
// that AddrVerified is true for every legitimate connection that reaches this gate.
func requireAddressValidation(info *quicgo.ClientInfo) (*quicgo.Config, error) {
	if !info.AddrVerified {
		return nil, errors.New("quic: address validation required")
	}
	return nil, nil
}

// Listener wraps a QUIC listener to implement net.Listener.
//
// Each accepted QUIC connection opens its first bidirectional stream, which is
// wrapped as a net.Conn for gRPC to use. gRPC handles its own HTTP/2
// multiplexing within that stream.
//
// Connections are accepted concurrently: Listen() starts a background goroutine
// that accepts QUIC connections and spawns a per-connection goroutine to wait
// for the first stream. Each connection has a 5-second deadline to open its
// first stream; peers that stall are disconnected and do not block other peers.
type Listener struct {
	ql                *quicgo.Listener
	tr                *quicgo.Transport // non-nil: Listen() owns this transport's UDP socket
	cfg               *quicgo.Config    // effective config after Listen() injection
	ctx               context.Context
	cancel            context.CancelFunc
	conns             chan net.Conn // buffered queue of ready connections
	slots             chan struct{} // one token per accepted QUIC connection
	streamOpenTimeout time.Duration
	wg                sync.WaitGroup // tracks acceptLoop and acceptStream goroutines
	open              *connTracker   // every accepted connection that has not ended
	closeParallelism  int            // how many connections Close closes at a time
}

// Compile-time check that Listener implements net.Listener.
var _ net.Listener = (*Listener)(nil)

// Listen creates a new QUIC listener on the given address.
//
// tlsConfig must have NextProtos set to a value agreed with the client.
// If quicConfig is nil, sensible defaults (MaxIdleTimeout: 90s,
// KeepAlivePeriod: 20s, HandshakeIdleTimeout: 30s, MaxIncomingStreams: 1,
// and other DoS-resilience fields) are used. See defaultQuicConfig for rationale.
//
// Listen enforces QUIC address validation (Retry) on every inbound connection
// as an anti-amplification measure. The Transport's VerifySourceAddress triggers a
// Retry round-trip for every first-attempt connection; GetConfigForClient =
// requireAddressValidation then gates the now-verified connection. Caller-provided
// GetConfigForClient callbacks are preserved unchanged.
func Listen(addr string, tlsConfig *tls.Config, quicConfig *quicgo.Config) (*Listener, error) {
	return ListenWithLimits(addr, tlsConfig, quicConfig, defaultListenerLimits())
}

// ListenWithLimits is Listen with an explicit connection and queue budget.
func ListenWithLimits(addr string, tlsConfig *tls.Config, quicConfig *quicgo.Config, limits ListenerLimits) (*Listener, error) {
	if err := validateServerTLSConfig(tlsConfig); err != nil {
		return nil, err
	}
	if err := limits.validate(); err != nil {
		return nil, err
	}
	if quicConfig == nil {
		quicConfig = defaultQuicConfig()
	}
	// Shallow copy to avoid mutating the caller's config pointer in-place.
	cfgCopy := *quicConfig
	quicConfig = &cfgCopy
	if quicConfig.GetConfigForClient == nil {
		quicConfig.GetConfigForClient = requireAddressValidation
	}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	// VerifySourceAddress triggers a QUIC Retry for every first-attempt
	// connection. Honest clients respond to the Retry token automatically
	// via quic-go's built-in handling. IP-spoofed senders cannot complete
	// the round-trip, so they are silently dropped after the Retry.
	tr := &quicgo.Transport{
		Conn:                udpConn,
		VerifySourceAddress: func(net.Addr) bool { return true },
	}
	ql, err := tr.Listen(tlsConfig, quicConfig)
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	l := &Listener{
		ql:                ql,
		tr:                tr,
		cfg:               quicConfig,
		ctx:               ctx,
		cancel:            cancel,
		conns:             make(chan net.Conn, limits.ReadyQueueSize),
		slots:             make(chan struct{}, limits.MaxConnections),
		streamOpenTimeout: limits.StreamOpenTimeout,
		open:              newConnTracker(),
		closeParallelism:  closeParallelism,
	}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		l.acceptLoop()
	}()
	return l, nil
}

// acceptLoop runs in a background goroutine started by Listen(). It accepts
// QUIC connections and spawns a per-connection goroutine for stream acceptance,
// so no single slow peer can block others from being accepted.
func (l *Listener) acceptLoop() {
	for {
		quicConn, err := l.ql.Accept(l.ctx)
		if err != nil {
			return
		}
		select {
		case l.slots <- struct{}{}:
		default:
			_ = quicConn.CloseWithError(2, "connection limit reached")
			continue
		}
		l.open.add(quicConn)
		l.wg.Add(1)
		go l.acceptStream(quicConn)
	}
}

// acceptStream waits up to 5 seconds for the peer to open its first
// bidirectional stream. On success the wrapped Conn is pushed to l.conns.
// On timeout the QUIC connection is closed so the peer is not left dangling.
func (l *Listener) acceptStream(quicConn *quicgo.Conn) {
	defer l.wg.Done()
	releaseSlot := true
	defer func() {
		if releaseSlot {
			<-l.slots
		}
	}()

	ctx, cancel := context.WithTimeout(l.ctx, l.streamOpenTimeout)
	defer cancel()
	stream, err := quicConn.AcceptStream(ctx)
	if err != nil {
		_ = quicConn.CloseWithError(1, "stream accept timeout")
		return
	}
	local := newAddr(quicConn.LocalAddr().String())
	remote := newAddr(quicConn.RemoteAddr().String())
	conn := newConnWithCloseHook(quicConn, stream, local, remote, func() { <-l.slots })
	conn.deferClose = true
	queueTimer := time.NewTimer(l.streamOpenTimeout)
	defer queueTimer.Stop()
	select {
	case l.conns <- conn:
		releaseSlot = false
	case <-l.ctx.Done():
		_ = quicConn.CloseWithError(1, "listener closed")
	case <-queueTimer.C:
		_ = quicConn.CloseWithError(2, "listener accept queue timeout")
	}
}

// Accept waits for and returns the next connection.
//
// It returns connections from the internal accept queue, which is populated
// concurrently by acceptLoop and acceptStream. Accept returns immediately once
// a peer has completed the TLS handshake and opened its first stream.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.ctx.Done():
		return nil, l.ctx.Err()
	}
}

// Close stops the listener and closes every connection it accepted, including
// those gRPC holds, so each peer learns of the stop at once. Any blocked Accept
// call will return with an error.
func (l *Listener) Close() error {
	l.cancel()
	// Wait for acceptLoop and all in-flight acceptStream goroutines to exit
	// before closing the underlying QUIC infrastructure. This ensures that
	// by the time Close returns, every goroutine we own has exited, so the
	// quic-go transport goroutines (runSendQueue, listen) can proceed to
	// their own exit without competing I/O from our side.
	l.wg.Wait()
	// Close the quic-go listener first, so a peer that is closed early cannot
	// complete a new handshake here while the others are still being closed.
	err := l.ql.Close()
	l.trackUntaken()
	// Transport.Close ends connections without a CONNECTION_CLOSE, so close
	// them while the transport can still send one.
	l.open.closeAll(l.closeParallelism)
	if l.tr != nil {
		_ = l.tr.Close()
		// Transport.Close with createdConn=false does not close the underlying UDP
		// socket; close it explicitly to release the file descriptor.
		if cerr := l.tr.Conn.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	return err
}

// trackUntaken tracks the connections that completed their handshake but that
// acceptLoop did not take before it exited. The closed quic-go listener returns
// them first and then an error.
func (l *Listener) trackUntaken() {
	for {
		quicConn, err := l.ql.Accept(context.Background())
		if err != nil {
			return
		}
		l.open.add(quicConn)
	}
}

// Addr returns the listener's network address.
func (l *Listener) Addr() net.Addr {
	return l.ql.Addr()
}

// ActiveConnections returns the number of QUIC connections consuming a slot.
func (l *Listener) ActiveConnections() int {
	return len(l.slots)
}
