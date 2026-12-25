// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package osquery implements the controller side of ad-hoc osquery queries for
// Epic #2855 (Issue #3566). The controller sends queries to stewards; it never
// runs osquery itself. No steward opens the stream yet, so no query reaches one.
//
// Raw SQL is never sent. An OsqueryQueryRequest carries a catalog_id and its
// parameters; the REST handler checks both against the catalog before it calls
// QuerySteward.
//
// OsqueryHandler has two roles:
//
//   - HandleGRPC: the controller-side stream handler. Called by
//     compositeTransportServer.OsqueryQuery when the steward opens the
//     OsqueryQuery bidi stream. Extracts the mTLS peer ID, registers the stream,
//     and manages the send/receive loop for the controller side.
//
//   - QuerySteward: the controller-side dispatch path (Issue #3569). Sends an
//     OsqueryQueryRequest to a connected steward's open stream and waits for
//     the OsqueryQueryResponse. Used by the REST handler POST /api/v1/osquery/query.
package osquery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
)

// osqueryStreamEntry tracks one steward's open OsqueryQuery bidi stream.
// mu serialises queries so only one is in-flight per steward at a time (v1).
type osqueryStreamEntry struct {
	mu      sync.Mutex
	stream  grpc.BidiStreamingServer[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest]
	waiting chan *transportpb.OsqueryQueryResponse // non-nil while a query is in-flight
	done    chan struct{}                          // closed when the stream ends
}

// OsqueryHandler holds the open OsqueryQuery streams of the connected stewards
// and sends queries over them.
type OsqueryHandler struct {
	logger logging.Logger

	// streams is the controller-side registry of connected steward streams (Issue #3569).
	// guarded by streamsMu; populated by HandleGRPC, queried by QuerySteward.
	streamsMu sync.RWMutex
	streams   map[string]*osqueryStreamEntry // stewardID → stream entry

	// lockdown, when set, gates QuerySteward: a locked-down steward is queried
	// only when ctx carries the operator-origin marker (Issue #5666).
	lockdown controlplaneInterfaces.LockdownChecker
}

// WithLockdown wires the lockdown predicate used by QuerySteward.
func (h *OsqueryHandler) WithLockdown(c controlplaneInterfaces.LockdownChecker) *OsqueryHandler {
	h.lockdown = c
	return h
}

// NewOsqueryHandler returns an OsqueryHandler with no connected steward.
func NewOsqueryHandler(logger logging.Logger) *OsqueryHandler {
	return &OsqueryHandler{
		logger:  logger,
		streams: make(map[string]*osqueryStreamEntry),
	}
}

// HandleGRPC processes an OsqueryQuery bidi stream on the controller side.
//
// The steward (client) opens this stream and sends OsqueryQueryResponse result
// frames; the controller (server) sends OsqueryQueryRequest frames. HandleGRPC:
//
//   - Extracts the steward's mTLS peer ID (returns Unauthenticated if absent)
//   - Registers the stream in the controller-side stream registry (Issue #3569)
//   - Receives OsqueryQueryResponse frames and routes them to waiting QuerySteward callers
//   - Returns when the steward closes the stream or the context is cancelled
func (h *OsqueryHandler) HandleGRPC(stream grpc.BidiStreamingServer[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest]) error {
	ctx := stream.Context()

	peerID, err := extractMTLSPeerID(ctx)
	if err != nil {
		return err
	}

	entry := &osqueryStreamEntry{
		stream: stream,
		done:   make(chan struct{}),
	}

	h.streamsMu.Lock()
	h.streams[peerID] = entry
	h.streamsMu.Unlock()
	defer func() {
		h.streamsMu.Lock()
		delete(h.streams, peerID)
		h.streamsMu.Unlock()
		close(entry.done)
	}()

	if h.logger != nil {
		h.logger.Debug("osquery stream opened",
			"steward_id", logging.SanitizeLogValue(peerID))
	}
	defer func() {
		if h.logger != nil {
			h.logger.Debug("osquery stream closed",
				"steward_id", logging.SanitizeLogValue(peerID))
		}
	}()

	for {
		resp, err := stream.Recv()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("osquery stream recv: %w", err)
		}
		if h.logger != nil {
			h.logger.Debug("osquery response received from steward",
				"steward_id", logging.SanitizeLogValue(peerID),
				"catalog_id", logging.SanitizeLogValue(resp.GetCatalogId()),
				"row_count", len(resp.GetRows()))
		}

		// Route response to a waiting QuerySteward caller (Issue #3569).
		entry.mu.Lock()
		ch := entry.waiting
		entry.waiting = nil
		entry.mu.Unlock()

		if ch != nil {
			ch <- resp
		} else if h.logger != nil {
			h.logger.Debug("osquery response received with no waiting caller (response dropped)",
				"steward_id", logging.SanitizeLogValue(peerID),
				"catalog_id", logging.SanitizeLogValue(resp.GetCatalogId()))
		}
	}
}

// QuerySteward sends an OsqueryQueryRequest to a connected steward and returns
// the response rows (Issue #3569). It is called by the REST handler
// POST /api/v1/osquery/query for each targeted steward.
//
// Only one query may be in-flight per steward at a time (v1 constraint). A second
// concurrent call for the same steward returns an error immediately rather than
// blocking. The caller is responsible for retrying or reporting the error.
//
// Returns ErrStewardNotConnected when the steward has no open OsqueryQuery stream.
func (h *OsqueryHandler) QuerySteward(ctx context.Context, stewardID, catalogID string, params map[string]string) ([]*transportpb.OsqueryRow, error) {
	if err := controlplaneInterfaces.CheckControllerRequest(ctx, h.lockdown, stewardID); err != nil {
		return nil, err
	}
	h.streamsMu.RLock()
	entry := h.streams[stewardID]
	h.streamsMu.RUnlock()

	if entry == nil {
		return nil, ErrStewardNotConnected
	}

	entry.mu.Lock()
	if entry.waiting != nil {
		entry.mu.Unlock()
		return nil, errors.New("osquery: query already in-flight for this steward")
	}
	respCh := make(chan *transportpb.OsqueryQueryResponse, 1)
	entry.waiting = respCh

	req := &transportpb.OsqueryQueryRequest{
		StewardId: stewardID,
		CatalogId: catalogID,
		Params:    params,
	}
	if err := entry.stream.Send(req); err != nil {
		entry.waiting = nil
		entry.mu.Unlock()
		return nil, fmt.Errorf("osquery: sending request to steward: %w", err)
	}
	entry.mu.Unlock()

	select {
	case resp := <-respCh:
		if resp == nil {
			return nil, errors.New("osquery: stream ended without response")
		}
		return resp.GetRows(), nil
	case <-ctx.Done():
		entry.mu.Lock()
		if entry.waiting == respCh {
			entry.waiting = nil
		}
		entry.mu.Unlock()
		return nil, ctx.Err()
	case <-entry.done:
		return nil, errors.New("osquery: steward disconnected during query")
	}
}

// ErrStewardNotConnected is returned by QuerySteward when the target steward
// has no open OsqueryQuery bidi stream on this controller node.
var ErrStewardNotConnected = errors.New("osquery: steward not connected to osquery stream")

// extractMTLSPeerID extracts the steward ID from the mTLS peer certificate in ctx.
// Returns Unauthenticated if the peer is absent, non-TLS, or has an empty CN.
func extractMTLSPeerID(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "mTLS certificate required")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "mTLS certificate required")
	}
	id, err := quictransport.PeerStewardID(tlsInfo.State)
	if err != nil || id == "" {
		return "", status.Error(codes.Unauthenticated, "mTLS certificate required")
	}
	return id, nil
}
