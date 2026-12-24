// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package quic

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDualStackSocketCanGetAnIPv4ServersPort shows why Dial does not use a
// dual-stack socket: macOS can give one the port that an IPv4 server on the
// same host holds, and the server then receives the answers meant for the
// client.
func TestDualStackSocketCanGetAnIPv4ServersPort(t *testing.T) {
	const opens = 200_000
	_, port := boundUDPPort(t)

	for range opens {
		socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
		require.NoError(t, err)
		got := socket.LocalAddr().(*net.UDPAddr).Port
		require.NoError(t, socket.Close())
		if got == port {
			return
		}
	}
	t.Fatalf("no dual-stack socket got the server's port %d in %d opens. This disproves that a shared port "+
		"can cause a dial without an answer on this macOS version. If an earlier version did share the port, "+
		"this version no longer does and this test is obsolete: remove it.", port, opens)
}
