// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package internaldelivery

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
)

// This file is the way of a live query to the node that holds the query stream of
// a steward: the asking side (ForwardLiveQuery) and the receiving side
// (Server.RunLiveQuery).

// Errors of a live query on another node, for errors.Is. That the steward is not
// connected or is locked down are ErrStewardNotConnected and
// ErrStewardLockedDown of pkg/controlplane/interfaces. Their texts hold no node
// name and no address.
var (
	// ErrPeerUnreachable means the node that holds the connection could not be asked,
	// or gave no reply.
	ErrPeerUnreachable = errors.New("internaldelivery: the controller node could not be asked")
	// ErrQueryRefusedByNode means the query check of the receiving node refused the query.
	ErrQueryRefusedByNode = errors.New("internaldelivery: the controller node refused the query")
	// ErrQueryNotChecked means the receiving node could not check the query, which says
	// nothing about the query.
	ErrQueryNotChecked = errors.New("internaldelivery: the controller node could not check the query")
	// ErrStewardDisconnected means the steward's stream ended before the answer came.
	ErrStewardDisconnected = errors.New("internaldelivery: steward disconnected during the query")
	// ErrNoAnswerInTime means the steward did not answer within the time limit.
	ErrNoAnswerInTime = errors.New("internaldelivery: no answer in time")
	// ErrTooManyLiveQueries means the query got no place among those that may run
	// at a time, on the asking or on the receiving node. It did not run.
	ErrTooManyLiveQueries = errors.New("internaldelivery: too many live queries between controller nodes are running")
)

const (
	// maxForwardedLiveQueries bounds the live queries that this node has open on all
	// other nodes at a time, over all questions. Each may bring back an answer of 8 MiB,
	// and one question may name every device of the fleet. A query over the limit waits
	// for a place until its time ends.
	maxForwardedLiveQueries = 256
	// maxLiveQueriesPerNode bounds those of them on one node. A query keeps its place until
	// its answer comes or its time ends, so one node that does not reply leaves half of the
	// places for the others.
	maxLiveQueriesPerNode = maxForwardedLiveQueries / 2
	// maxPeerLiveQueries bounds the live queries that this node runs at a time for all
	// other nodes: it has room for eight nodes that use all their places here. A query
	// over the limit is refused at once, because it waited on the asking node already.
	maxPeerLiveQueries = 8 * maxLiveQueriesPerNode

	// minLiveQueryTime is what a query needs at least: the way to the other node, the
	// check there, the steward, and the way back. With less time left it is not sent.
	minLiveQueryTime = time.Second
)

// maxLiveQueryReplyBytes is the receive limit of one RunLiveQuery reply. A steward
// may send a message of 8 MiB (maxRecvMsgSize in pkg/dataplane/providers/grpc),
// and the reply wraps that message in a few bytes more.
const maxLiveQueryReplyBytes = 8<<20 + 1024

// liveQueryStatus is the status of each error of a LiveQueryRunner, and the error
// that the asking node returns for the status. An error not in it is
// ErrPeerUnreachable for the asking node. The message is a part of it: gRPC itself
// uses some of the codes, so an error is an answer of the other node only when both
// are the same.
var liveQueryStatus = []struct {
	err     error
	code    codes.Code
	message string
}{
	{controlplaneInterfaces.ErrStewardLockedDown, codes.FailedPrecondition, "steward is locked down"},
	{ErrQueryRefusedByNode, codes.InvalidArgument, "the query check refused the query"},
	{ErrQueryNotChecked, codes.Unavailable, "the query could not be checked"},
	{ErrStewardDisconnected, codes.Aborted, "steward disconnected during the query"},
	{ErrNoAnswerInTime, codes.DeadlineExceeded, "no answer in time"},
	{ErrTooManyLiveQueries, codes.ResourceExhausted, "too many live queries are running"},
}

// liveQueryStatusOf returns the status of an error of a live query, or nil when
// liveQueryStatus does not have the error.
func liveQueryStatusOf(err error) error {
	for _, known := range liveQueryStatus {
		if errors.Is(err, known.err) {
			return status.Error(known.code, known.message)
		}
	}
	return nil
}

// liveQueryErrorOf returns the error that the other node answered with, or nil when
// err is not an answer of its RunLiveQuery.
func liveQueryErrorOf(err error) error {
	answer := status.Convert(err)
	for _, known := range liveQueryStatus {
		if answer.Code() == known.code && answer.Message() == known.message {
			return known.err
		}
	}
	return nil
}

// LiveQueryRunner runs a live query over the query streams of this node only.
type LiveQueryRunner interface {
	// RunLocalLiveQuery checks the query of req, sends it to the steward and
	// returns the steward's answer as it came. Its errors are those above,
	// ErrStewardNotConnected, ErrStewardLockedDown or that of ctx. It returns
	// ErrNoAnswerInTime before the deadline of ctx, so that the reply reaches the
	// asking node in time. It never asks another node.
	RunLocalLiveQuery(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error)
}

// SetLiveQueryRunner binds what runs the live queries of peers. Call it before the
// server serves. Without one, RunLiveQuery is refused as unimplemented.
func (s *Server) SetLiveQueryRunner(r LiveQueryRunner) { s.liveQueries = r }

// RunLiveQuery implements deliverypb.DeliveryServiceServer.RunLiveQuery.
func (s *Server) RunLiveQuery(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*deliverypb.RunLiveQueryResponse, error) {
	// This RPC needs a marked certificate, which the interceptor of the listener does not check.
	caller, err := s.authorizer.authorizeNode(ctx)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "permission denied")
	}
	if req.GetStewardId() == "" {
		return nil, status.Error(codes.InvalidArgument, "steward_id is required")
	}
	if s.liveQueries == nil {
		return nil, status.Error(codes.Unimplemented, "this node runs no live queries")
	}

	select {
	case s.liveQueryPlaces <- struct{}{}:
		defer func() { <-s.liveQueryPlaces }()
	default:
		return nil, liveQueryStatusOf(ErrTooManyLiveQueries)
	}

	runCtx := s.restoreOperatorOrigin(ctx, req, caller)
	principal, _ := controlplaneInterfaces.OperatorOriginFrom(runCtx)
	s.logger.Info("internaldelivery: running a live query for a controller node",
		"peer_node_id", logging.SanitizeLogValue(caller.id),
		"steward_id", logging.SanitizeLogValue(req.GetStewardId()),
		"operator_principal", logging.SanitizeLogValue(principal))
	answer, err := s.liveQueries.RunLocalLiveQuery(runCtx, req)
	switch {
	case err == nil:
		return &deliverypb.RunLiveQueryResponse{Answer: answer}, nil
	case errors.Is(err, controlplaneInterfaces.ErrStewardNotConnected):
		return &deliverypb.RunLiveQueryResponse{NotConnected: true}, nil
	}
	if known := liveQueryStatusOf(err); known != nil {
		return nil, known
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if s.callerLog.First(callerLogKey("live query failed", caller)) {
		s.logger.Warn("internaldelivery: live query failed; more of them for this node in the next minute are not logged",
			"peer_node_id", logging.SanitizeLogValue(caller.id),
			"steward_id", logging.SanitizeLogValue(req.GetStewardId()),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	return nil, status.Error(codes.Internal, "live query failed")
}

// ForwardLiveQuery asks the node that the routing table names for the steward of
// req to run the query, and returns the steward's answer. It puts the
// operator-origin marker of ctx into req. The time limit is that of ctx.
//
// Without such a node, or when that node has no stream of the steward, the error is
// ErrStewardNotConnected. A node that cannot be asked, or that gave no reply before
// the time ended, is ErrPeerUnreachable; why is in the log, once a minute for each
// node. It is also the error when less than minLiveQueryTime is left before the query
// asks for a place. That a node has no answer of the steward in time is a reply:
// ErrNoAnswerInTime. A query that waits for a place until less than minLiveQueryTime is
// left, or that gets none on that node, is ErrTooManyLiveQueries.
// When ctx is cancelled, or ended before the call, the error is its cause.
func (c *ClusterAwareSender) ForwardLiveQuery(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
	if ctx.Err() != nil { // no time was left to ask anybody
		return nil, context.Cause(ctx)
	}
	stewardID := req.GetStewardId()
	conn, nodeID, err := c.peerConnection(ctx, stewardID)
	if err != nil {
		return nil, err
	}

	if !timeForLiveQuery(ctx) {
		return nil, c.peerUnreachable(ctx, stewardID, nodeID, errors.New("no time was left to ask the node"))
	}
	leave, err := c.waitForLiveQueryPlace(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer leave()

	req.OperatorPrincipal, req.OperatorOrigin = controlplaneInterfaces.OperatorOriginFrom(ctx)
	resp, err := deliverypb.NewDeliveryServiceClient(conn).RunLiveQuery(ctx, req,
		grpc.MaxCallRecvMsgSize(maxLiveQueryReplyBytes))
	if err != nil {
		if known := liveQueryErrorOf(err); known != nil {
			return nil, known
		}
		return nil, c.peerUnreachable(ctx, stewardID, nodeID, err)
	}
	if resp.GetNotConnected() {
		return nil, controlplaneInterfaces.ErrStewardNotConnected
	}
	return resp.GetAnswer(), nil
}

// timeForLiveQuery reports whether the time that ctx has left is enough for a query.
func timeForLiveQuery(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return !ok || time.Until(deadline) >= minLiveQueryTime
}

// waitForLiveQueryPlace takes one of the maxLiveQueriesPerNode places of nodeID and one of
// the maxForwardedLiveQueries places, and returns what gives them back. It takes the place
// of the node first, so that a query that waits for its node holds no place of the others.
func (c *ClusterAwareSender) waitForLiveQueryPlace(ctx context.Context, nodeID string) (leave func(), _ error) {
	ofNode := c.livePlacesOf(nodeID)
	if err := takeLiveQueryPlace(ctx, ofNode); err != nil {
		return nil, err
	}
	if err := takeLiveQueryPlace(ctx, c.liveQueryPlaces); err != nil {
		<-ofNode
		return nil, err
	}
	leave = func() { <-c.liveQueryPlaces; <-ofNode }
	if !timeForLiveQuery(ctx) {
		leave()
		return nil, ErrTooManyLiveQueries
	}
	return leave, nil
}

// livePlacesOf returns the places for the live queries on a node. They are kept: a cluster
// has few nodes, and the routing table and the membership name them.
func (c *ClusterAwareSender) livePlacesOf(nodeID string) chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	places, ok := c.nodeQueryPlaces[nodeID]
	if !ok {
		places = make(chan struct{}, maxLiveQueriesPerNode)
		c.nodeQueryPlaces[nodeID] = places
	}
	return places
}

// takeLiveQueryPlace takes one of places. The error is ErrTooManyLiveQueries when none
// was free before the time of ctx ended.
func takeLiveQueryPlace(ctx context.Context, places chan struct{}) error {
	select {
	case places <- struct{}{}:
		return nil
	default:
	}
	select {
	case places <- struct{}{}:
		return nil
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ErrTooManyLiveQueries
		}
		return context.Cause(ctx)
	}
}

// peerConnection returns the connection to the node that the routing table names
// for the steward, and that node. Its errors are those of ForwardLiveQuery.
func (c *ClusterAwareSender) peerConnection(ctx context.Context, stewardID string) (*grpc.ClientConn, string, error) {
	if c.routingStore == nil || c.resolver == nil {
		return nil, "", controlplaneInterfaces.ErrStewardNotConnected
	}
	nodeID, err := c.lookupPeerNode(ctx, stewardID)
	switch {
	case errors.Is(err, errNoPeerRoute):
		return nil, "", controlplaneInterfaces.ErrStewardNotConnected
	case err != nil:
		return nil, "", c.peerUnreachable(ctx, stewardID, "", err)
	}
	addr, ok := c.resolver.ResolveDeliveryAddr(ctx, nodeID)
	if !ok {
		return nil, "", c.peerUnreachable(ctx, stewardID, nodeID, errors.New("no delivery address for the node"))
	}
	conn, err := c.dial(addr)
	if err != nil {
		return nil, "", c.peerUnreachable(ctx, stewardID, nodeID, err)
	}
	return conn, nodeID, nil
}

// peerUnreachable logs why the node could not be asked and returns the error for
// the caller: the cause of ctx when it was cancelled, else ErrPeerUnreachable.
func (c *ClusterAwareSender) peerUnreachable(ctx context.Context, stewardID, nodeID string, why error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return context.Cause(ctx)
	}
	if c.unreachable.First(nodeID) {
		c.logger.Warn("internaldelivery: a live query could not be forwarded; more of them to this node in the next minute are not logged",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"peer_node_id", logging.SanitizeLogValue(nodeID),
			"error", logging.SanitizeLogValue(why.Error()))
	}
	return ErrPeerUnreachable
}
