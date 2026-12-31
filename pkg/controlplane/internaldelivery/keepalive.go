// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package internaldelivery

import (
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

const (
	// peerPingTime is how long a connection with an open call is silent before the asking
	// node pings the other one. It is the shortest time that gRPC allows a client.
	peerPingTime = 10 * time.Second
	// peerPingTimeout is how long the asking node waits for the reply to a ping. Then the
	// connection is closed, its calls end, and the next call makes a new one.
	peerPingTimeout = 5 * time.Second
	// minPeerPingTime is the shortest time between two pings that a node takes. It is
	// shorter than peerPingTime, because pings can come closer together than they were sent.
	minPeerPingTime = peerPingTime / 2
)

// clientKeepalive finds a node that is gone without closing its connection.
func clientKeepalive() grpc.DialOption {
	return grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: peerPingTime, Timeout: peerPingTimeout})
}

// ServerKeepalive is the option that a delivery server needs to take the pings of
// ClusterAwareSender. A gRPC server without it closes a connection that pings more often
// than every 5 minutes.
func ServerKeepalive() grpc.ServerOption {
	return grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: minPeerPingTime})
}
