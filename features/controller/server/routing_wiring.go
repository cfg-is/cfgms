// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/pkg/cache"
	"github.com/cfgis/cfgms/pkg/cert"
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
	members *clusterMembership
	port    string
}

// newHAClusterNodeResolver constructs a haClusterNodeResolver. localDeliveryListenAddr
// is THIS node's own configured internal delivery listen address
// (cfg.InternalDeliveryListenAddr); only its port is used, since a peer's
// advertised host comes from pkg/ha's cluster membership instead.
func newHAClusterNodeResolver(members *clusterMembership, localDeliveryListenAddr string) (*haClusterNodeResolver, error) {
	_, port, err := net.SplitHostPort(localDeliveryListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid internal delivery listen address %q: %w", localDeliveryListenAddr, err)
	}
	return &haClusterNodeResolver{members: members, port: port}, nil
}

// newInternalDeliveryServer builds the handler a peer node's forwarded command
// resolves to on this node. It wraps the node-local controlPlane (the tracked
// one from trackCommandDelivery), never a cluster-aware sender, and restores
// the operator-origin marker only from a caller whose certificate carries the
// cluster node marker and was issued by the signing CA of certManager, which is the
// one of all nodes of the cluster (Issue #5665).
func newInternalDeliveryServer(cfg *config.Config, reg registry.Registry, controlPlane controlplaneInterfaces.ControlPlaneProvider, members *clusterMembership, certManager *cert.Manager, logger logging.Logger) *internaldelivery.Server {
	deliveryServer := internaldelivery.NewServer(reg, controlPlane, logger)
	deliveryServer.SetPeerAuthorizer(internaldelivery.NewPeerAuthorizer(clusterPeerNodeIDs(members), logger).WithNodeCA(certManager.IsSigningCA))
	if cfg.HA.IsClusterMode() && cfg.InternalDeliveryListenAddr == "" {
		// Issue #4512: without the delivery listener this node can only reach
		// stewards connected to itself; say so rather than degrading silently.
		logger.Warn("internaldelivery: internal_delivery_listen_addr is not set in cluster mode; commands and live queries reach only stewards connected to this node")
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

const (
	// membershipLife is how long a read of the cluster membership is used again. A live
	// question about many devices asks for the membership once for each device, on both
	// nodes. A node that joins or leaves the cluster is seen after this time at the latest.
	membershipLife = 2 * time.Second
	// membershipReadLimit is how long one read of the cluster membership may take.
	membershipReadLimit = 2 * time.Second

	membershipKey = "nodes"
)

// errMembershipReadLimit is the error of a read that took longer than its limit.
var errMembershipReadLimit = errors.New("the cluster membership was not read in time")

// clusterMembership reads the nodes of the cluster for the peer authorizer and the
// node resolver. All of them share one, so that they share its reads.
type clusterMembership struct {
	// local returns this node, or nil.
	local func() *ha.NodeInfo
	// read reads all nodes from the store. Nil outside of a deployment with an HA manager.
	read func(context.Context) ([]*ha.NodeInfo, error)
	// readLimit is membershipReadLimit. Only tests change it.
	readLimit time.Duration
	// last holds the newest good read under membershipKey.
	last   *cache.Cache
	logger logging.Logger
	failed *internaldelivery.LogPause

	mu sync.Mutex
	// running is the read that has not returned yet, or nil. There is at most one.
	running *membershipRead
}

// membershipRead is one read of the membership.
type membershipRead struct {
	// limit ends when the read has no more time, and after done.
	limit context.Context
	// done is closed when the read returned. nodes and err are set before.
	done  chan struct{}
	nodes []*ha.NodeInfo
	err   error
}

// newClusterMembership returns the membership that haManager knows. A nil haManager
// has no nodes.
func newClusterMembership(haManager *ha.Manager, logger logging.Logger) *clusterMembership {
	m := &clusterMembership{
		readLimit: membershipReadLimit,
		last: cache.NewCache(cache.CacheConfig{
			Name: "cluster-membership", MaxRuntimeItems: 1, DefaultTTL: membershipLife,
		}),
		logger: logger, failed: internaldelivery.NewLogPause(nil),
	}
	if haManager != nil {
		m.local, m.read = haManager.GetLocalNode, haManager.GetClusterNodesContext
	}
	return m
}

// nodes returns the nodes of the cluster. The caller does not change them. Callers that
// come during a read wait for it and share its result. The wait of each ends with its ctx
// and with the limit of the read. A failed read is not kept.
func (m *clusterMembership) nodes(ctx context.Context) ([]*ha.NodeInfo, error) {
	m.mu.Lock()
	if kept, ok := m.last.Get(membershipKey); ok {
		m.mu.Unlock()
		return kept.([]*ha.NodeInfo), nil
	}
	if m.running == nil {
		m.start()
	}
	read := m.running
	m.mu.Unlock()

	nodes, err := read.wait(ctx)
	if err != nil && ctx.Err() == nil && m.failed.First(membershipKey) {
		m.logger.Warn("internaldelivery: failed to list the cluster nodes; more failures in the next minute are not logged",
			"error", logging.SanitizeLogValue(err.Error()))
	}
	return nodes, err
}

// start starts a read. The caller holds mu, and no other read runs. The read runs until
// the store returns: a store that does not return in time gets no second read.
func (m *clusterMembership) start() {
	limit, cancel := context.WithTimeout(context.Background(), m.readLimit)
	read := &membershipRead{limit: limit, done: make(chan struct{})}
	m.running = read
	go func() {
		defer cancel()
		nodes, err := m.readStore(limit)

		m.mu.Lock()
		defer m.mu.Unlock()
		if err == nil {
			err = m.last.Set(membershipKey, nodes, membershipLife)
		}
		read.nodes, read.err = nodes, err
		m.running = nil
		close(read.done)
	}()
}

// readStore reads the nodes. A panic of the store and a result after the limit are errors.
func (m *clusterMembership) readStore(limit context.Context) (nodes []*ha.NodeInfo, err error) {
	defer func() {
		if p := recover(); p != nil {
			nodes, err = nil, fmt.Errorf("the read of the cluster membership panicked: %v", p)
		}
	}()
	nodes, err = m.read(limit)
	if limit.Err() != nil {
		return nil, errMembershipReadLimit
	}
	return nodes, err
}

// wait returns the result of the read, or an error when ctx or the limit ends first.
func (r *membershipRead) wait(ctx context.Context) ([]*ha.NodeInfo, error) {
	select {
	case <-r.done:
		return r.nodes, r.err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-r.limit.Done():
	}
	select {
	case <-r.done:
		return r.nodes, r.err
	default:
		return nil, errMembershipReadLimit
	}
}

// clusterPeerNodeIDs returns the function the API server hands to
// internaldelivery.PeerAuthorizer: the IDs of every controller node allowed to
// call this node's internal delivery RPC. Membership comes from members on every
// call, so a node joining or leaving takes effect without a restart, and
// the local node's own ID is included because a routing-table/self race can
// legitimately produce a loopback forward. When the membership cannot be read, the
// local node's ID comes with the error.
//
// Without an HA manager (non-cluster deployment) it yields an empty set, which the
// authorizer treats as deny-all.
func clusterPeerNodeIDs(members *clusterMembership) internaldelivery.NodeIDSource {
	return func(ctx context.Context) ([]string, error) {
		if members == nil || members.read == nil {
			return nil, nil
		}
		var ids []string
		if local := members.local(); local != nil && local.ID != "" {
			ids = append(ids, local.ID)
		}
		nodes, err := members.nodes(ctx)
		for _, n := range nodes {
			if n != nil && n.ID != "" {
				ids = append(ids, n.ID)
			}
		}
		return ids, err
	}
}

// PeerDeliveryAddrs implements internaldelivery.PeerLister with one membership read.
func (r *haClusterNodeResolver) PeerDeliveryAddrs(ctx context.Context) map[string]string {
	addrs := make(map[string]string)
	for _, n := range r.clusterNodes(ctx) {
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
func (r *haClusterNodeResolver) ResolveDeliveryAddr(ctx context.Context, nodeID string) (string, bool) {
	for _, n := range r.clusterNodes(ctx) {
		if n != nil && n.ID == nodeID {
			return r.deliveryAddr(n)
		}
	}
	return "", false
}

// clusterNodes returns the cluster membership. It has no nodes without a manager or when
// the read fails, which clusterMembership logs.
func (r *haClusterNodeResolver) clusterNodes(ctx context.Context) []*ha.NodeInfo {
	if r.members.read == nil {
		return nil
	}
	nodes, err := r.members.nodes(ctx)
	if err != nil {
		return nil
	}
	return nodes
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
