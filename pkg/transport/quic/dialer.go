// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package quic

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"

	quicgo "github.com/quic-go/quic-go"
)

// Dial establishes a QUIC connection to addr and opens the first bidirectional
// stream, returning it as a net.Conn.
//
// tlsConfig must have NextProtos set to a value matching the server's config.
// If quicConfig is nil, sensible defaults are used.
//
// The client socket is opened in the address family of the remote address. On
// macOS a dual-stack socket can get the port that an IPv4 server on the same
// host holds (TestDualStackSocketCanGetAnIPv4ServersPort), and that server would
// then receive every answer meant for the client.
//
// The returned net.Conn is suitable for use as a gRPC transport connection when
// paired with grpc.WithTransportCredentials(insecure.NewCredentials()), since
// TLS is handled at the QUIC layer.
func Dial(ctx context.Context, addr string, tlsConfig *tls.Config, quicConfig *quicgo.Config) (net.Conn, error) {
	if err := validateClientTLSConfig(tlsConfig); err != nil {
		return nil, err
	}
	if quicConfig == nil {
		quicConfig = defaultQuicConfig()
	}
	quicConn, err := dialConn(ctx, addr, tlsConfig, quicConfig)
	if err != nil {
		return nil, err
	}

	stream, err := quicConn.OpenStreamSync(ctx)
	if err != nil {
		_ = quicConn.CloseWithError(1, "stream open failed")
		return nil, err
	}

	localAddr := newAddr(quicConn.LocalAddr().String())
	remoteAddr := newAddr(quicConn.RemoteAddr().String())
	return newConn(quicConn, stream, localAddr, remoteAddr), nil
}

// dialConn makes the QUIC connection for Dial, on a socket of its own.
func dialConn(ctx context.Context, addr string, tlsConfig *tls.Config, quicConfig *quicgo.Config) (*quicgo.Conn, error) {
	tlsConfig, err := withServerName(tlsConfig, addr)
	if err != nil {
		return nil, err
	}
	remote, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	socket, err := openDialSocket(remote)
	if err != nil {
		return nil, err
	}
	quicConn, err := quicgo.Dial(ctx, socket, remote, tlsConfig, quicConfig)
	if err != nil {
		_ = socket.Close()
		return nil, err
	}
	// quic-go does not close a socket that it is given. The context ends after
	// the close message to the peer was sent.
	context.AfterFunc(quicConn.Context(), func() { _ = socket.Close() })
	return quicConn, nil
}

// openDialSocket opens a client socket on a free port, in the address family of
// remote.
func openDialSocket(remote *net.UDPAddr) (*net.UDPConn, error) {
	return net.ListenUDP(dialNetwork(remote.IP), nil)
}

func dialNetwork(remote net.IP) string {
	if remote.To4() != nil {
		return "udp4"
	}
	return "udp6"
}

// withServerName returns a config that verifies the server certificate against
// the host part of addr, unless the caller chose a name. quic-go sees only the
// resolved address and would verify against the IP. cfg is not changed.
func withServerName(cfg *tls.Config, addr string) (*tls.Config, error) {
	if cfg.ServerName != "" {
		return cfg, nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("quic: dial address: %w", err)
	}
	if host == "" {
		return nil, fmt.Errorf("quic: dial address %q has no host to verify the server certificate against", addr)
	}
	cfg = cfg.Clone()
	cfg.ServerName = host
	return cfg, nil
}

// NewDialer returns a function compatible with grpc.WithContextDialer.
//
// Example:
//
//	conn, err := grpc.NewClient(addr,
//	    grpc.WithContextDialer(quic.NewDialer(tlsConfig, nil)),
//	    grpc.WithTransportCredentials(insecure.NewCredentials()),
//	)
func NewDialer(tlsConfig *tls.Config, quicConfig *quicgo.Config) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		return Dial(ctx, addr, tlsConfig, quicConfig)
	}
}

// DialTarget wraps a host:port address with gRPC's passthrough resolver scheme.
//
// grpc.NewClient defaults to the dns resolver, which resolves the host to an IP
// address before invoking a custom contextDialer. Dial then verifies
// the server certificate against that IP literal rather than the original
// hostname, so mTLS fails whenever the certificate carries DNS SANs
// (the normal case for a controller addressed by hostname). Routing through the
// passthrough resolver hands the address to the dialer verbatim, preserving the
// hostname for QUIC's TLS verification.
//
// An address that already carries a resolver scheme (contains "://") is
// returned unchanged.
func DialTarget(addr string) string {
	if strings.Contains(addr, "://") {
		return addr
	}
	return "passthrough:///" + addr
}
