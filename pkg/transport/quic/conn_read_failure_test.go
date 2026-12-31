// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package quic

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConn_ReadFailure_RefusedClientCertificate shows that a server's refusal of
// the client certificate comes after Dial succeeded, on a Read.
func TestConn_ReadFailure_RefusedClientCertificate(t *testing.T) {
	server := newTestTLSPair(t)
	other := newTestTLSPair(t)

	ln, err := Listen("127.0.0.1:0", server.server, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	clientTLS := other.client.Clone()
	clientTLS.RootCAs = server.client.RootCAs
	clientTLS.MinVersion = tls.VersionTLS13

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := Dial(ctx, ln.Addr().String(), clientTLS, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	qc, ok := conn.(*Conn)
	require.True(t, ok)
	assert.Nil(t, qc.ReadFailure(), "nothing has failed before a Read")

	require.NoError(t, qc.SetReadDeadline(time.Now().Add(30*time.Second)))
	_, err = qc.Read(make([]byte, 1))
	require.Error(t, err)

	failure := qc.ReadFailure()
	require.NotNil(t, failure, "read error: %v", err)
	assert.True(t, failure.Remote)
	assert.GreaterOrEqual(t, failure.ErrorCode, quicgo.TransportErrorCode(0x100), "a TLS alert")
}

func TestConn_ReadFailure_DeadlineIsNotOne(t *testing.T) {
	_, clientConn := dialPair(t, newTestTLSPair(t))
	require.NoError(t, clientConn.SetReadDeadline(time.Now()))
	_, err := clientConn.Read(make([]byte, 1))
	require.Error(t, err)
	assert.Nil(t, clientConn.ReadFailure())
}
