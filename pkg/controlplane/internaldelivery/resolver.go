// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package internaldelivery

import "context"

// NodeResolver resolves a controller node ID (as recorded by
// business.RoutingStore and reported by pkg/ha) to the address of that node's
// internal delivery gRPC listener. ClusterAwareSender uses this to dial the
// peer identified by a routing-table lookup.
//
// Implementations live outside this package (features/controller/server)
// because resolving a node ID to an address requires HA cluster membership
// knowledge this package does not have and must not depend on.
type NodeResolver interface {
	// ResolveDeliveryAddr returns the dial address (host:port) of nodeID's
	// internal delivery listener. ok is false when nodeID is not a known
	// cluster member, or its delivery address cannot be determined before ctx ends.
	ResolveDeliveryAddr(ctx context.Context, nodeID string) (addr string, ok bool)
}

// PeerLister is an optional capability of a NodeResolver: it lists the cluster's
// controller nodes. ClusterAwareSender relays a command event only through a
// resolver that has it.
type PeerLister interface {
	// PeerDeliveryAddrs returns the internal delivery address of every cluster node whose address is known, keyed by
	// node ID. The local node may be included; the caller skips it.
	PeerDeliveryAddrs(ctx context.Context) map[string]string
}
