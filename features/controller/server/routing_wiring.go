// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"fmt"
	"net"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/config"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/ha"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// routingTableConnectHook records a steward's connection ownership in the
// shared steward-routing table on every connect (ADR-031 Decision 3, Issue
// #3764). It implements the same OnConnect(ctx, stewardID) error contract as
// every other StewardOnConnectHook in the composite chain.
//
// A nil routingStore (no provider support, or a non-cluster deployment) makes
// OnConnect a no-op, so composing this hook unconditionally never changes
// connect behavior outside cluster mode.
type routingTableConnectHook struct {
	routingStore business.RoutingStore
	logger       logging.Logger
	localNodeID  string
}

// OnConnect implements the StewardOnConnectHook contract.
func (h *routingTableConnectHook) OnConnect(ctx context.Context, stewardID string) error {
	if h == nil || h.routingStore == nil {
		return nil
	}
	if err := h.routingStore.RecordConnection(ctx, stewardID, h.localNodeID); err != nil {
		if h.logger != nil {
			h.logger.Warn("internaldelivery: failed to record routing connection on connect",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return err
	}
	return nil
}

// haClusterNodeResolver implements internaldelivery.NodeResolver by combining
// pkg/ha's cluster membership (which knows every peer node's advertised host)
// with this node's own configured internal-delivery port.
//
// Simplifying assumption: every node in a deployment binds the internal
// delivery service on the SAME port (InternalDeliveryListenAddr's port),
// varying only by host — the same assumption pkg/ha itself makes for its own
// transport port. A deployment that needs per-node ports is out of scope for
// this story.
type haClusterNodeResolver struct {
	haManager *ha.Manager
	port      string
	logger    logging.Logger
}

// newHAClusterNodeResolver constructs a haClusterNodeResolver. localDeliveryListenAddr
// is THIS node's own configured internal delivery listen address
// (cfg.InternalDeliveryListenAddr); only its port is used, since a peer's
// advertised host comes from pkg/ha's cluster membership instead.
func newHAClusterNodeResolver(haManager *ha.Manager, localDeliveryListenAddr string, logger logging.Logger) (*haClusterNodeResolver, error) {
	_, port, err := net.SplitHostPort(localDeliveryListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid internal delivery listen address %q: %w", localDeliveryListenAddr, err)
	}
	return &haClusterNodeResolver{haManager: haManager, port: port, logger: logger}, nil
}

// newInternalDeliveryServer builds the handler a peer node's forwarded command
// resolves to on this node. It wraps the node-local controlPlane (the tracked
// one from trackCommandDelivery), never a cluster-aware sender, and restores
// the operator-origin marker only from a caller that passes the cluster-peer
// authorization (Issue #5665).
func newInternalDeliveryServer(cfg *config.Config, reg registry.Registry, controlPlane controlplaneInterfaces.ControlPlaneProvider, haManager *ha.Manager, logger logging.Logger) *internaldelivery.Server {
	deliveryServer := internaldelivery.NewServer(reg, controlPlane, logger)
	deliveryServer.SetPeerAuthorizer(internaldelivery.NewPeerAuthorizer(clusterPeerNodeIDs(haManager), logger))
	if cfg.HA.IsClusterMode() && cfg.InternalDeliveryListenAddr == "" {
		// Issue #4512: without the delivery listener this node can only reach
		// stewards connected to itself; say so rather than degrading silently.
		logger.Warn("internaldelivery: internal_delivery_listen_addr is not set in cluster mode; commands reach only stewards connected to this node")
	}
	return deliveryServer
}

// trackCommandDelivery returns the tracked node-local provider the delivery server and the cluster sender deliver through, the cluster sender newSender builds over it (nil outside cluster mode), and the provider the publisher and dispatcher send through.
//
// The order is the contract: "sent" and completion latency are recorded only
// by the node that hands the command to the steward's stream, while
// "send_failed" is recorded once on the node where the send started, after any
// forward to a peer failed. The steward's terminal event reaches that node
// directly, or through the sender's relay when the steward reported to another
// node after a reconnect.
func trackCommandDelivery(tracker *commands.Tracker, controlPlane controlplaneInterfaces.ControlPlaneProvider, newSender func(local controlplaneInterfaces.ControlPlaneProvider) *internaldelivery.ClusterAwareSender) (local controlplaneInterfaces.ControlPlaneProvider, sender *internaldelivery.ClusterAwareSender, dispatch controlplaneInterfaces.ControlPlaneProvider) {
	local = tracker.Local(controlPlane)
	sender = newSender(local)
	if sender != nil {
		tracker.SetRelay(sender.RelayCommandEvent)
	}
	return local, sender, tracker.Origin(selectDispatchControlPlane(local, sender))
}

// clusterPeerNodeIDs returns the function the API server hands to
// internaldelivery.PeerAuthorizer: the IDs of every controller node allowed to
// call this node's internal delivery RPC. Membership is read from pkg/ha on
// every call so a node joining or leaving takes effect without a restart, and
// the local node's own ID is included because a routing-table/self race can
// legitimately produce a loopback forward.
//
// A nil haManager (non-cluster deployment) yields an empty set, which the
// authorizer treats as deny-all.
func clusterPeerNodeIDs(haManager *ha.Manager) func() []string {
	return func() []string {
		if haManager == nil {
			return nil
		}
		var ids []string
		if local := haManager.GetLocalNode(); local != nil && local.ID != "" {
			ids = append(ids, local.ID)
		}
		nodes, err := haManager.GetClusterNodes()
		if err != nil {
			return ids
		}
		for _, n := range nodes {
			if n != nil && n.ID != "" {
				ids = append(ids, n.ID)
			}
		}
		return ids
	}
}

// PeerDeliveryAddrs implements internaldelivery.PeerLister with one membership read.
func (r *haClusterNodeResolver) PeerDeliveryAddrs() map[string]string {
	addrs := make(map[string]string)
	nodes, ok := r.clusterNodes()
	if !ok {
		return addrs
	}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if addr, ok := r.deliveryAddr(n); ok {
			addrs[n.ID] = addr
		}
	}
	return addrs
}

// ResolveDeliveryAddr implements internaldelivery.NodeResolver.
func (r *haClusterNodeResolver) ResolveDeliveryAddr(nodeID string) (string, bool) {
	nodes, ok := r.clusterNodes()
	if !ok {
		return "", false
	}
	for _, n := range nodes {
		if n != nil && n.ID == nodeID {
			return r.deliveryAddr(n)
		}
	}
	return "", false
}

// clusterNodes reads cluster membership once; ok is false without a manager or when the read fails.
func (r *haClusterNodeResolver) clusterNodes() ([]*ha.NodeInfo, bool) {
	if r.haManager == nil {
		return nil, false
	}
	nodes, err := r.haManager.GetClusterNodes()
	if err != nil {
		if r.logger != nil {
			r.logger.Warn("internaldelivery: failed to list cluster nodes for routing resolution",
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return nil, false
	}
	return nodes, true
}

func (r *haClusterNodeResolver) deliveryAddr(n *ha.NodeInfo) (string, bool) {
	host := n.Address
	if h, _, splitErr := net.SplitHostPort(n.Address); splitErr == nil {
		host = h
	}
	if host == "" {
		return "", false
	}
	return net.JoinHostPort(host, r.port), true
}
