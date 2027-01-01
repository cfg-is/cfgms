// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

// Conn wraps a QUIC stream to implement net.Conn.
//
// Read, Write, Close, and deadline operations delegate to the underlying
// QUIC stream. Address methods return the addresses from the parent QUIC
// connection. The parent connection reference is kept so that TLS state
// from the QUIC handshake can be exposed via TLSConnectionState.
type Conn struct {
	quicConn   *quicgo.Conn
	stream     *quicgo.Stream
	localAddr  net.Addr
	remoteAddr net.Addr
	closeOnce  sync.Once
	closeErr   error
	onClose    func()
	// deferClose delays the connection-level close after Close so data already
	// written can be delivered. Only a listener sets it, because it tracks the
	// connection and closes it when the listener closes first.
	deferClose bool
	// readFailure is the QUIC transport error that ended a Read, if any.
	readFailure atomic.Pointer[quicgo.TransportError]
}

// closeParallelism is how many connections a listener closes at a time.
const closeParallelism = 64

// connTracker holds the open connections of a listener so that the listener can
// close them all before its transport, which would end them without telling the
// peer.
type connTracker struct {
	mu   sync.Mutex
	open map[*quicgo.Conn]struct{}
}

func newConnTracker() *connTracker {
	return &connTracker{open: make(map[*quicgo.Conn]struct{})}
}

// add tracks qc until it ends.
func (t *connTracker) add(qc *quicgo.Conn) {
	t.mu.Lock()
	t.open[qc] = struct{}{}
	t.mu.Unlock()
	context.AfterFunc(qc.Context(), func() { t.remove(qc) })
}

func (t *connTracker) remove(qc *quicgo.Conn) {
	t.mu.Lock()
	delete(t.open, qc)
	t.mu.Unlock()
}

func (t *connTracker) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.open)
}

// closeAll closes every tracked connection, at most parallelism at a time, and
// returns when all of them have ended. A connection stays tracked until then,
// so a concurrent second call waits for it too.
func (t *connTracker) closeAll(parallelism int) {
	t.mu.Lock()
	open := slices.Collect(maps.Keys(t.open))
	t.mu.Unlock()

	var wg sync.WaitGroup
	limit := make(chan struct{}, parallelism)
	for _, qc := range open {
		limit <- struct{}{}
		wg.Go(func() {
			_ = qc.CloseWithError(0, "")
			<-limit
		})
	}
	wg.Wait()
}

// Compile-time check that Conn implements net.Conn.
var _ net.Conn = (*Conn)(nil)

// newConn creates a Conn from a QUIC connection, one of its streams, and the
// pre-computed addresses. The quicConn reference is required so that
// TLSConnectionState can expose the peer certificate after the handshake.
func newConn(quicConn *quicgo.Conn, stream *quicgo.Stream, localAddr, remoteAddr net.Addr) *Conn {
	return newConnWithCloseHook(quicConn, stream, localAddr, remoteAddr, nil)
}

func newConnWithCloseHook(quicConn *quicgo.Conn, stream *quicgo.Stream, localAddr, remoteAddr net.Addr, onClose func()) *Conn {
	return &Conn{
		quicConn:   quicConn,
		stream:     stream,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
		onClose:    onClose,
	}
}

// Read reads data from the QUIC stream.
func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.stream.Read(b)
	if err != nil {
		var te *quicgo.TransportError
		if errors.As(err, &te) {
			c.readFailure.CompareAndSwap(nil, te)
		}
	}
	return n, err
}

// ReadFailure returns the QUIC transport error that ended a Read of c, or nil.
// A TLS server refuses a client certificate after the client's handshake is
// complete, so that refusal reaches the client here and not from Dial.
func (c *Conn) ReadFailure() *quicgo.TransportError {
	return c.readFailure.Load()
}

// Write writes data to the QUIC stream.
func (c *Conn) Write(b []byte) (int, error) {
	return c.stream.Write(b)
}

// closeGrace bounds how long a listener-side Close waits for the peer to take delivery of the
// data written before Close before it tears the QUIC connection down.
const closeGrace = time.Second

// Close closes the QUIC stream and then the underlying QUIC connection.
//
// The stream write half is closed first (STREAM_FIN after every byte already
// written). The QUIC connection (CONNECTION_CLOSE with application error code
// 0) is closed only once the peer has closed the connection itself or
// closeGrace elapses. CONNECTION_CLOSE discards stream data the peer has not
// yet received, so closing it immediately lost gRPC's final status trailers
// and a refused client saw a transport error instead of the status. Closing at
// the connection level gives the peer a prompt signal, which a stream-only
// close does not (the peer would wait for the ~90s idle timeout). A listener
// that closes first ends the connection itself, without the grace period.
//
// The returned error is the stream close error only; the result of the
// deferred connection close is not reported. With a grace period the listener
// slot is released when the QUIC connection closes, not when Close returns.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.stream.Close()
		if c.deferClose && c.quicConn.Context().Err() == nil {
			go func() {
				t := time.NewTimer(closeGrace)
				defer t.Stop()
				select {
				case <-c.quicConn.Context().Done():
				case <-t.C:
				}
				_ = c.quicConn.CloseWithError(0, "")
				// The slot is held until the QUIC connection is actually closed so
				// MaxConnections keeps bounding live connections.
				c.releaseSlot()
			}()
			return
		}
		_ = c.quicConn.CloseWithError(0, "")
		c.releaseSlot()
	})
	return c.closeErr
}

func (c *Conn) releaseSlot() {
	if c.onClose != nil {
		c.onClose()
	}
}

// LocalAddr returns the local QUIC connection address.
func (c *Conn) LocalAddr() net.Addr {
	return c.localAddr
}

// RemoteAddr returns the remote QUIC connection address.
func (c *Conn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// SetDeadline sets the read and write deadline on the QUIC stream.
func (c *Conn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

// SetReadDeadline sets the read deadline on the QUIC stream.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the QUIC stream.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

// TLSConnectionState returns the TLS connection state from the underlying QUIC
// connection. The state includes the negotiated cipher suite, the peer's
// certificate chain, and the ALPN protocol, all of which are established
// during the QUIC handshake.
//
// Returns nil if the parent connection reference is not available.
func (c *Conn) TLSConnectionState() *tls.ConnectionState {
	if c.quicConn == nil {
		return nil
	}
	state := c.quicConn.ConnectionState().TLS
	return &state
}
