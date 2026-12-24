// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"context"
	"io"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
)

// LogStreamConfig holds rate-limiting configuration for LogStream ingestion.
type LogStreamConfig struct {
	// RateLimitPerSteward is the maximum log entries per second per steward.
	RateLimitPerSteward int
}

// DefaultLogStreamConfig returns the default LogStream configuration.
func DefaultLogStreamConfig() LogStreamConfig {
	return LogStreamConfig{
		RateLimitPerSteward: 100,
	}
}

// tokenBucket implements a simple token-bucket rate limiter for per-steward ingest.
type tokenBucket struct {
	mu       sync.Mutex
	tokens   float64
	capacity float64
	rate     float64 // tokens per second
	lastFill time.Time
}

func newTokenBucket(ratePerSecond int) *tokenBucket {
	cap := float64(ratePerSecond)
	return &tokenBucket{
		tokens:   cap,
		capacity: cap,
		rate:     cap,
		lastFill: time.Now(),
	}
}

// tryConsume attempts to consume one token. Returns true if consumed, false if
// the bucket is empty (entry should be dropped).
func (tb *tokenBucket) tryConsume() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(tb.lastFill).Seconds()
	tb.lastFill = now
	tb.tokens += elapsed * tb.rate
	if tb.tokens > tb.capacity {
		tb.tokens = tb.capacity
	}
	if tb.tokens < 1 {
		return false
	}
	tb.tokens--
	return true
}

// LogStreamHandler handles LogStream RPCs from stewards. Each ingested LogEntry
// is CN-matched to the authenticated mTLS peer, tenant-derived server-side from
// the fleet registry, rate-limited per steward, and stored in the LogStore of the
// configured storage provider before it is acknowledged (Issues #2140, #7443).
type LogStreamHandler struct {
	logStore          timeseries.LogStore
	controllerService *service.ControllerService
	logger            logging.Logger
	config            LogStreamConfig

	mu           sync.Mutex
	dropCounters map[string]int64
	tokenBuckets map[string]*tokenBucket
}

// NewLogStreamHandler creates a new LogStreamHandler.
func NewLogStreamHandler(
	logStore timeseries.LogStore,
	controllerService *service.ControllerService,
	logger logging.Logger,
	config LogStreamConfig,
) *LogStreamHandler {
	return &LogStreamHandler{
		logStore:          logStore,
		controllerService: controllerService,
		logger:            logger,
		config:            config,
		dropCounters:      make(map[string]int64),
		tokenBuckets:      make(map[string]*tokenBucket),
	}
}

// GetDropCount returns the number of dropped entries for the given steward.
func (h *LogStreamHandler) GetDropCount(stewardID string) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropCounters[stewardID]
}

func (h *LogStreamHandler) getOrCreateBucket(stewardID string) *tokenBucket {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b, ok := h.tokenBuckets[stewardID]; ok {
		return b
	}
	b := newTokenBucket(h.config.RateLimitPerSteward)
	h.tokenBuckets[stewardID] = b
	return b
}

func (h *LogStreamHandler) incrementDropCounter(stewardID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dropCounters[stewardID]++
}

// HandleGRPC processes a LogStream RPC.
//
//  1. Extracts the CN from the mTLS peer — fails closed if absent or empty.
//     Then tells the steward in the gRPC header that log frames are understood.
//  2. CN-matches every received LogEntry against the peer CN; mismatches return
//     PermissionDenied without disclosing the peer CN in the error message.
//  3. Derives the tenant of each entry server-side from the steward's record and its
//     tenant moves; any wire-supplied tenant value is ignored to prevent a compromised steward from stamping
//     another tenant's events.
//  4. Applies a per-steward token-bucket rate limit; entries above the limit are
//     dropped (non-blocking) and counted per steward.
//  5. Stores each event as it arrives and fails the stream with Unavailable when
//     it cannot. Stores log frames in batches.
//
// On clean EOF, returns LogStreamResponse{EntriesReceived: N, Acknowledged: true}.
// N counts only what is durably stored.
func (h *LogStreamHandler) HandleGRPC(stream grpc.ClientStreamingServer[transportpb.LogEntry, transportpb.LogStreamResponse]) error {
	ctx := stream.Context()

	peerID, err := logStreamPeerID(ctx)
	if err != nil {
		return err
	}

	// Sent now, not with the response: the steward waits for it before it sends.
	if err := stream.SendHeader(metadata.Pairs(logging.StewardLogHeader, logging.StewardLogHeaderValue)); err != nil {
		return err
	}

	in := &logStreamIngest{h: h, peerID: peerID}
	bucket := h.getOrCreateBucket(peerID)

	for {
		entry, recvErr := stream.Recv()
		if recvErr == io.EOF {
			break
		}
		if recvErr != nil {
			return recvErr
		}

		// CN-match: entry StewardID must equal the authenticated peer CN.
		if entry.GetStewardId() != peerID {
			return status.Error(codes.PermissionDenied, "steward ID mismatch")
		}

		// Rate-limit: drop entries above per-steward budget without blocking.
		if !bucket.tryConsume() {
			h.incrementDropCounter(peerID)
			in.missed = true
			if h.logger != nil {
				h.logger.Warn("LogStream entry dropped: rate limit exceeded",
					"steward_id", logging.SanitizeLogValue(peerID),
					"drops", h.GetDropCount(peerID))
			}
			continue
		}

		if err := in.accept(ctx, entry); err != nil {
			return status.Error(codes.Unavailable, "entry not stored")
		}
	}
	in.storeFrames(ctx)

	return stream.SendAndClose(&transportpb.LogStreamResponse{
		EntriesReceived: in.received,
		Acknowledged:    true,
	})
}

// stewardTenancy is the tenancy of a steward in the fleet registry, with no tenant
// when the steward is not known. It never comes from the wire.
func (h *LogStreamHandler) stewardTenancy(ctx context.Context, stewardID string) (service.StewardTenancy, error) {
	if h.controllerService == nil {
		return service.StewardTenancy{}, nil
	}
	return h.controllerService.StewardTenancy(ctx, stewardID)
}

// logStreamPeerID returns the CN of the mTLS peer and fails closed without one.
func logStreamPeerID(ctx context.Context) (string, error) {
	refused := status.Error(codes.Unauthenticated, "mTLS certificate required")
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", refused
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return "", refused
	}
	peerID, err := quictransport.PeerStewardID(tlsInfo.State)
	if err != nil || peerID == "" {
		return "", refused
	}
	return peerID, nil
}
