// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package internaldelivery implements the internal controller-to-controller
// delivery RPC (ADR-031 Decision 3, Issue #3764): the first inter-node gRPC
// service other than Raft's own transport. It lets node A ask node B to
// deliver a command to a steward B currently holds a control-plane
// connection for, using the shared steward-routing table
// (pkg/storage/interfaces/business.RoutingStore) to resolve which node to
// ask. The durable outbox (Issue #3757) remains the guarantee underneath
// this fast path: a forwarding failure here is never treated as a hard
// delivery failure, only as "use the outbox instead".
package internaldelivery

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	grpcconvert "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// Server implements deliverypb.DeliveryServiceServer. It is the receiving
// side of a peer's forwarded delivery request: it looks the target steward up
// in ITS OWN local registry and, if found, delivers via ITS OWN local
// control-plane provider — never via a cluster-aware wrapper, which would let
// a request for a steward this node does not have recurse into forwarding it
// right back out.
type Server struct {
	deliverypb.UnimplementedDeliveryServiceServer

	registry     registry.Registry
	controlPlane controlplaneInterfaces.ControlPlaneProvider
	logger       logging.Logger

	// authorizer says, inside the handler, who the caller is: RunLiveQuery and
	// the operator-origin marker (Issue #5665) need a caller with the cluster
	// node marker. The interceptor of the listener checks each RPC as well; the
	// check here does not depend on how the server is mounted. Nil refuses.
	authorizer *PeerAuthorizer

	// liveQueries runs the live queries of peers on this node's own query streams.
	liveQueries LiveQueryRunner
	// liveQueryPlaces has an entry for each live query of a peer that runs.
	liveQueryPlaces chan struct{}

	// callerLog limits the log lines about the calls of one node, by callerLogKey.
	callerLog *LogPause
}

// SetPeerAuthorizer binds the authorizer of RunLiveQuery, ReportCommandEvents and
// the operator-origin marker. Without one the two calls are refused and the marker
// is never restored, so every forwarded command is treated as automated.
func (s *Server) SetPeerAuthorizer(a *PeerAuthorizer) { s.authorizer = a }

// operatorOriginRequest is a request that can carry the operator-origin marker.
type operatorOriginRequest interface {
	GetOperatorOrigin() bool
	GetOperatorPrincipal() string
}

// restoreOperatorOrigin returns ctx carrying the operator-origin marker when req
// asks for it and the certificate of caller is marked (peerNode), and ctx unchanged
// otherwise. The request of any other caller is then run as automated
// (Issue #5665).
func (s *Server) restoreOperatorOrigin(ctx context.Context, req operatorOriginRequest, caller peerNode) context.Context {
	if !req.GetOperatorOrigin() {
		return ctx
	}
	if !caller.marked {
		if s.callerLog.First(callerLogKey("runs as automated", caller)) {
			s.logger.Warn("internaldelivery: a forwarded request runs as automated: the certificate of the caller is not a marked one of the signing CA; more of them from this node in the next minute are not logged",
				"peer_node_id", logging.SanitizeLogValue(caller.id))
		}
		return ctx
	}
	return controlplaneInterfaces.WithOperatorOrigin(ctx, req.GetOperatorPrincipal())
}

// callerLogKey is the key in callerLog for one kind of log line about caller.
func callerLogKey(kind string, caller peerNode) string { return kind + "\n" + caller.id }

// commandContext returns the context a forwarded command is sent with. Who the
// caller is matters only for a command that asks for the operator-origin marker.
func (s *Server) commandContext(ctx context.Context, req *deliverypb.DeliverCommandRequest) context.Context {
	if !req.GetOperatorOrigin() {
		return ctx
	}
	caller, err := s.authorizer.identify(ctx)
	if err != nil {
		return ctx
	}
	return s.restoreOperatorOrigin(ctx, req, caller)
}

// NewServer constructs the internal delivery gRPC service handler. reg and
// controlPlane must be the node-local registry and control-plane provider —
// the same pair the API server wires for direct steward delivery — not a
// ClusterAwareSender.
func NewServer(reg registry.Registry, controlPlane controlplaneInterfaces.ControlPlaneProvider, logger logging.Logger) *Server {
	if logger == nil {
		logger = logging.NewNoopLogger()
	}
	return &Server{
		registry: reg, controlPlane: controlPlane, logger: logger,
		liveQueryPlaces: make(chan struct{}, maxPeerLiveQueries),
		callerLog:       NewLogPause(nil),
	}
}

// DeliverCommand implements deliverypb.DeliveryServiceServer.DeliverCommand.
func (s *Server) DeliverCommand(ctx context.Context, req *deliverypb.DeliverCommandRequest) (*deliverypb.DeliverCommandResponse, error) {
	stewardID := req.GetStewardId()
	if stewardID == "" {
		return nil, status.Error(codes.InvalidArgument, "steward_id is required")
	}
	if req.GetCommand() == nil {
		return nil, status.Error(codes.InvalidArgument, "command is required")
	}

	if s.registry == nil {
		return &deliverypb.DeliverCommandResponse{NotConnected: true, Message: "no local registry configured"}, nil
	}
	if _, ok := s.registry.Get(stewardID); !ok {
		return &deliverypb.DeliverCommandResponse{NotConnected: true, Message: "steward not connected to this node"}, nil
	}

	cmd := grpcconvert.SignedCommandFromProto(req.GetCommand())
	if cmd == nil {
		return nil, status.Error(codes.InvalidArgument, "command could not be decoded")
	}
	// The command's own steward_id must match the requested target: a peer
	// forwarding a command addressed to one steward must never be able to
	// cause delivery to a different steward connected to this node by
	// mismatching the two fields.
	if cmd.Command.StewardID != stewardID {
		return nil, status.Error(codes.InvalidArgument, "command steward_id does not match request steward_id")
	}

	if err := s.controlPlane.SendCommand(s.commandContext(ctx, req), cmd); err != nil {
		if errors.Is(err, controlplaneInterfaces.ErrStewardLockedDown) {
			// This node's own gate refused the command. It is reported as a
			// refusal, never as "not connected", so the caller does not retry it
			// against another peer.
			return nil, status.Error(codes.FailedPrecondition, "steward is locked down")
		}
		if errors.Is(err, controlplaneInterfaces.ErrStewardNotConnected) {
			// The steward disconnected between our registry check above and the
			// send itself (race with a concurrent disconnect) — report exactly
			// as "not connected", not as a delivery error.
			return &deliverypb.DeliverCommandResponse{NotConnected: true, Message: "steward disconnected before delivery"}, nil
		}
		// The concrete failure is logged, never returned: the error text comes
		// from the local control-plane provider and can carry internal detail
		// back to the caller.
		s.logger.Warn("internaldelivery: local delivery failed",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, status.Error(codes.Internal, "local delivery failed")
	}

	return &deliverypb.DeliverCommandResponse{Delivered: true}, nil
}

// maxCommandEventIDLen bounds the identifiers a peer may report so a forged
// event cannot make this node hold or log arbitrarily large values.
const maxCommandEventIDLen = 256

// maxCommandEventsPerReport bounds one ReportCommandEvents request so a forged
// request cannot make this node run unbounded tracking work.
const maxCommandEventsPerReport = 512

// CommandEventReceiver is an optional capability of the node-local provider a
// Server delivers through: it lets the node's command tracking take a terminal
// event a steward reported to a peer node.
type CommandEventReceiver interface {
	// ReceiveCommandEvent takes a terminal command event a steward reported to a peer node and reports whether
	// this node was tracking the command.
	ReceiveCommandEvent(ctx context.Context, event *types.Event) bool
}

// ReportCommandEvents implements deliverypb.DeliveryServiceServer.ReportCommandEvents.
// It only feeds this node's command tracking; it never delivers a command,
// reads the registry, or relays the events onward.
func (s *Server) ReportCommandEvents(ctx context.Context, req *deliverypb.ReportCommandEventsRequest) (*deliverypb.ReportCommandEventsResponse, error) {
	// Checked here as well as by the listener's interceptor so the RPC stays
	// closed to non-peers however the server is mounted; a nil authorizer
	// denies rather than allows.
	if s.authorizer == nil || s.authorizer.Authorize(ctx) != nil {
		return nil, status.Error(codes.PermissionDenied, "permission denied")
	}
	events, ok := commandEventsFromProto(req.GetEvents())
	if !ok {
		return nil, status.Errorf(codes.InvalidArgument, "between 1 and %d events with steward_id, command_id and a terminal event_type are required", maxCommandEventsPerReport)
	}
	resolved := make([]bool, len(events))
	if receiver, ok := s.controlPlane.(CommandEventReceiver); ok {
		for i, event := range events {
			resolved[i] = receiver.ReceiveCommandEvent(ctx, event)
		}
	}
	return &deliverypb.ReportCommandEventsResponse{Resolved: resolved}, nil
}

// commandEventsFromProto converts the whole report, or reports false when any part of it is invalid.
func commandEventsFromProto(reports []*deliverypb.CommandEventReport) ([]*types.Event, bool) {
	if len(reports) == 0 || len(reports) > maxCommandEventsPerReport {
		return nil, false
	}
	now := time.Now()
	events := make([]*types.Event, len(reports))
	for i, r := range reports {
		eventType, ok := commandEventTypeFromProto(r.GetEventType())
		if !ok || !validCommandEventID(r.GetStewardId()) || !validCommandEventID(r.GetCommandId()) {
			return nil, false
		}
		events[i] = &types.Event{Type: eventType, StewardID: r.GetStewardId(), CommandID: r.GetCommandId(), Timestamp: now}
	}
	return events, true
}

func validCommandEventID(id string) bool {
	return id != "" && len(id) <= maxCommandEventIDLen
}

func commandEventTypeFromProto(t deliverypb.CommandEventType) (types.EventType, bool) {
	switch t {
	case deliverypb.CommandEventType_COMMAND_EVENT_TYPE_COMPLETED:
		return types.EventCommandCompleted, true
	case deliverypb.CommandEventType_COMMAND_EVENT_TYPE_FAILED:
		return types.EventCommandFailed, true
	default:
		return "", false
	}
}
