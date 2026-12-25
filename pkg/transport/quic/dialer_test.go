// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package quic

import (
	"context"
	"crypto/x509"
	"net"
	"runtime"
	"runtime/debug"
	"strconv"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDialer_ReturnsNetConn verifies that Dial returns a valid net.Conn.
// Skipped in short mode — QUIC dial requires UDP buffer allocation that can
// fail on CI runners with restricted socket buffer limits (macOS GitHub Actions).
func TestDialer_ReturnsNetConn(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping QUIC dial test in short mode — requires UDP buffer allocation")
	}
	tlsPair := newTestTLSPair(t)

	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	// Accept in the background. Server goroutine will return once it
	// receives the sync byte written below.
	go func() {
		conn, aerr := lis.Accept()
		if aerr == nil {
			_ = conn.Close()
		}
	}()

	conn, err := Dial(t.Context(), lis.Addr().String(), tlsPair.client, nil)
	require.NoError(t, err)
	require.NotNil(t, conn)

	// Write a byte to trigger stream notification so the server goroutine
	// doesn't leak waiting in AcceptStream.
	_, _ = conn.Write([]byte{0x00})

	assert.NotNil(t, conn.LocalAddr())
	assert.NotNil(t, conn.RemoteAddr())

	require.NoError(t, conn.Close())
}

// TestDialer_NewDialer_ContextDialer verifies that NewDialer returns a function
// with the correct signature for grpc.WithContextDialer.
// Skipped in short mode — same UDP buffer requirement as TestDialer_ReturnsNetConn.
func TestDialer_NewDialer_ContextDialer(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping QUIC dial test in short mode — requires UDP buffer allocation")
	}
	tlsPair := newTestTLSPair(t)

	dialFn := NewDialer(tlsPair.client, nil)

	lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()

	go func() {
		conn, aerr := lis.Accept()
		if aerr == nil {
			_ = conn.Close()
		}
	}()

	conn, err := dialFn(t.Context(), lis.Addr().String())
	require.NoError(t, err)
	require.NotNil(t, conn)

	_, _ = conn.Write([]byte{0x00})
	require.NoError(t, conn.Close())
}

// TestDialTarget verifies that bare host:port addresses are wrapped with the
// passthrough resolver scheme while addresses already carrying a scheme are
// returned unchanged.
func TestDialTarget(t *testing.T) {
	cases := []struct {
		name string
		addr string
		want string
	}{
		{"hostname and port", "fleet-controller:4433", "passthrough:///fleet-controller:4433"},
		{"localhost and port", "localhost:9080", "passthrough:///localhost:9080"},
		{"ip and port", "127.0.0.1:4433", "passthrough:///127.0.0.1:4433"},
		{"already passthrough", "passthrough:///already:1", "passthrough:///already:1"},
		{"explicit dns scheme", "dns:///host:1", "dns:///host:1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, DialTarget(tc.addr))
		})
	}
}

// TestDialer_InvalidAddr verifies that Dial returns an error when it cannot
// reach the target address within the given context deadline.
func TestDialer_InvalidAddr(t *testing.T) {
	tlsPair := newTestTLSPair(t)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	// Port 1 is privileged and almost certainly not listening.
	// QUIC/UDP will eventually give up or get ICMP unreachable.
	_, err := Dial(ctx, "127.0.0.1:1", tlsPair.client, nil)
	assert.Error(t, err, "Dial to unreachable address should fail")
}

// boundUDPPort returns a UDP socket on a free port of 127.0.0.1, and that port.
func boundUDPPort(t *testing.T) (*net.UDPConn, int) {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	return server, server.LocalAddr().(*net.UDPAddr).Port
}

// TestDialSocket_NeverGetsTheServersPort verifies that the socket of a dial
// never shares the port of an IPv4 server on the same host. macOS has 16,384
// ephemeral ports, so it takes many opens to see a shared port there.
func TestDialSocket_NeverGetsTheServersPort(t *testing.T) {
	opens := 5_000
	if runtime.GOOS == "darwin" {
		opens = 100_000
	}
	server, port := boundUDPPort(t)
	remote := server.LocalAddr().(*net.UDPAddr)

	for i := range opens {
		socket, err := openDialSocket(remote)
		require.NoError(t, err)
		got := socket.LocalAddr().(*net.UDPAddr).Port
		require.NoError(t, socket.Close())
		if got == port {
			t.Fatalf("open %d got port %d, which the server on %s holds", i+1, got, remote)
		}
	}
}

func TestDialNetwork(t *testing.T) {
	for ip, want := range map[string]string{
		"127.0.0.1":        "udp4",
		"::ffff:127.0.0.1": "udp4",
		"::1":              "udp6",
		"2001:db8::1":      "udp6",
	} {
		assert.Equal(t, want, dialNetwork(net.ParseIP(ip)), ip)
	}
}

// TestDial_SocketFamilyFollowsTheRemoteAddress verifies that a dial to an IPv4
// address uses an IPv4 socket. A dual-stack socket reports [::]:<port>.
func TestDial_SocketFamilyFollowsTheRemoteAddress(t *testing.T) {
	_, client := dialPair(t, newTestTLSPair(t))

	host, _, err := net.SplitHostPort(client.LocalAddr().String())
	require.NoError(t, err)
	ip := net.ParseIP(host)
	require.NotNil(t, ip, "local address %s", client.LocalAddr())
	assert.NotNil(t, ip.To4(), "local address %s is not an IPv4 address", client.LocalAddr())
}

// socketReleaseLimit is far below the 90 s idle timeout, so a peer that was not
// told of the close cannot end its side in time.
const socketReleaseLimit = 5 * time.Second

func requirePortReleased(t *testing.T, port int) {
	t.Helper()
	require.Eventually(t, func() bool {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
		if err != nil {
			return false
		}
		return socket.Close() == nil
	}, socketReleaseLimit, 10*time.Millisecond, "client port %d is still in use", port)
}

// TestDial_ReleasesItsSocket verifies that the client's UDP port is free again
// on every way a dial can end.
func TestDial_ReleasesItsSocket(t *testing.T) {
	// The garbage collector closes a socket that nothing refers to, which would
	// hide a dial that leaves its socket open.
	gcPercent := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(gcPercent) })

	tlsPair := newTestTLSPair(t)

	t.Run("after Close", func(t *testing.T) {
		server, client := dialPair(t, tlsPair)
		_, portText, err := net.SplitHostPort(client.LocalAddr().String())
		require.NoError(t, err)
		port, err := strconv.Atoi(portText)
		require.NoError(t, err)

		require.NoError(t, client.Close())
		requirePortReleased(t, port)
		select {
		case <-server.quicConn.Context().Done():
		case <-time.After(socketReleaseLimit):
			t.Fatal("the server was not told that the client closed the connection")
		}
		var closed *quicgo.ApplicationError
		require.ErrorAs(t, context.Cause(server.quicConn.Context()), &closed)
		assert.True(t, closed.Remote, "the client must close the connection")
	})

	t.Run("after a dial that got no answer", func(t *testing.T) {
		silent, _ := boundUDPPort(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dialErr := make(chan error, 1)
		go func() {
			_, err := Dial(ctx, silent.LocalAddr().String(), tlsPair.client, nil)
			dialErr <- err
		}()

		require.NoError(t, silent.SetReadDeadline(time.Now().Add(testHandshakeTimeout)))
		_, client, err := silent.ReadFromUDP(make([]byte, 2048))
		require.NoError(t, err)
		cancel()
		require.ErrorIs(t, <-dialErr, context.Canceled)
		requirePortReleased(t, client.Port)
	})

	t.Run("after a dial that got no stream", func(t *testing.T) {
		lis, err := quicgo.ListenAddr("127.0.0.1:0", tlsPair.server, &quicgo.Config{MaxIncomingStreams: -1})
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dialErr := make(chan error, 1)
		go func() {
			_, derr := Dial(ctx, lis.Addr().String(), tlsPair.client, nil)
			dialErr <- derr
		}()
		acceptCtx, cancelAccept := context.WithTimeout(t.Context(), testHandshakeTimeout)
		defer cancelAccept()
		server, err := lis.Accept(acceptCtx)
		require.NoError(t, err)
		cancel()
		require.ErrorIs(t, <-dialErr, context.Canceled)
		requirePortReleased(t, server.RemoteAddr().(*net.UDPAddr).Port)
	})
}

// TestDial_VerifiesTheDialledHostName verifies that a dial without a ServerName
// checks the certificate against the name in the address. Both certificates
// also carry 127.0.0.1, so a check against the resolved IP would accept both.
func TestDial_VerifiesTheDialledHostName(t *testing.T) {
	dial := func(t *testing.T, certHost string) error {
		tlsPair := newTestTLSPairForHost(t, certHost)
		lis, err := Listen("127.0.0.1:0", tlsPair.server, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		_, port, err := net.SplitHostPort(lis.Addr().String())
		require.NoError(t, err)

		clientTLS := tlsPair.client
		clientTLS.ServerName = ""
		before := clientTLS.Clone()
		ctx, cancel := context.WithTimeout(t.Context(), testHandshakeTimeout)
		defer cancel()
		conn, err := Dial(ctx, net.JoinHostPort("localhost", port), clientTLS, nil)
		if err == nil {
			require.NoError(t, conn.Close())
		}
		assert.Equal(t, before, clientTLS, "the caller's TLS config was changed")
		return err
	}

	t.Run("certificate for the name", func(t *testing.T) {
		require.NoError(t, dial(t, "localhost"))
	})
	t.Run("certificate for another name", func(t *testing.T) {
		var mismatch x509.HostnameError
		require.ErrorAs(t, dial(t, "controller.example.com"), &mismatch)
		assert.Equal(t, "localhost", mismatch.Host)
	})
}

// TestDial_RefusesAnAddressWithoutAHost verifies that a dial with no name to
// check the certificate against sends nothing.
func TestDial_RefusesAnAddressWithoutAHost(t *testing.T) {
	clientTLS := newTestTLSPair(t).client
	clientTLS.ServerName = ""

	for _, addr := range []string{":4433", "[]:4433", ""} {
		_, err := Dial(t.Context(), addr, clientTLS, nil)
		require.ErrorContains(t, err, "quic: dial address", addr)
	}
}
