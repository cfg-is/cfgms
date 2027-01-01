// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package grpc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	"github.com/cfgis/cfgms/pkg/dataplane/types"
)

// Session implements DataPlaneSession for the gRPC data plane provider.
//
// Client-mode sessions use a StewardTransportClient to initiate RPCs.
// Server-mode sessions no longer queue RPCs via channels; incoming DNA,
// Bulk, and Config RPCs are handled directly by DNAHandler, BulkHandler,
// and ConfigHandler in the controller transport layer.
type Session struct {
	mu sync.RWMutex

	id         string
	peerID     string
	mode       string // "server" or "client"
	localAddr  string
	remoteAddr string

	// Client mode
	client    transportpb.StewardTransportClient
	stewardID string // the steward this session fetches for

	// Provider back-reference for stats
	provider *Provider

	closed atomic.Bool
}

// ID returns the session identifier.
func (s *Session) ID() string { return s.id }

// PeerID returns the peer identifier.
func (s *Session) PeerID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.peerID
}

// --- Configuration Transfers ---

// SendConfig is a server-side operation. After the direct-handler rewrite,
// server-side config streaming is handled by ConfigHandler.HandleGRPC directly.
// Client mode is not applicable for config sending.
func (s *Session) SendConfig(_ context.Context, _ *types.ConfigTransfer) error {
	if s.closed.Load() {
		return fmt.Errorf("session closed")
	}

	switch s.mode {
	case "server":
		return fmt.Errorf("SendConfig server mode not supported: use ConfigHandler directly")
	default:
		return fmt.Errorf("SendConfig is a server-side operation (controller streams config to steward); use ReceiveConfig on the steward side")
	}
}

// ReceiveConfig receives configuration from the controller.
//
// Client mode: calls the SyncConfig RPC and collects config chunks.
// Server mode: not the typical direction; returns an error.
func (s *Session) ReceiveConfig(ctx context.Context) (*types.ConfigTransfer, error) {
	return s.ReceiveConfigIfChanged(ctx, "")
}

// ReceiveConfigIfChanged is ReceiveConfig that names the configuration the
// steward holds, so the controller can answer that it is unchanged.
func (s *Session) ReceiveConfigIfChanged(ctx context.Context, contentID string) (*types.ConfigTransfer, error) {
	if s.closed.Load() {
		return nil, fmt.Errorf("session closed")
	}

	switch s.mode {
	case "client":
		return s.clientReceiveConfig(ctx, contentID)
	default:
		return nil, fmt.Errorf("ReceiveConfig is a client-side operation (steward receives config from controller); use SendConfig on the server side")
	}
}

// configConnectBound is how long a config fetch waits for its stream to open,
// which includes the handshake of a connection that is not up yet.
// configIdleBound is how long an open stream may deliver nothing, before the
// first chunk and between two chunks. It is the longer one: the controller
// resolves and signs the configuration before it sends the first chunk. Both
// are variables so tests can lower them.
var (
	configConnectBound = 10 * time.Second
	configIdleBound    = 15 * time.Second
)

func (s *Session) clientReceiveConfig(ctx context.Context, contentID string) (*types.ConfigTransfer, error) {
	// Cancelling on return tears the RPC down when a bound trips mid-stream.
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	bound := time.AfterFunc(configConnectBound, func() { cancel(interfaces.ErrConfigNoAnswer) })
	defer bound.Stop()
	stream, err := s.openConfigStream(ctx, contentID)
	if err != nil {
		return nil, err
	}
	bound.Reset(configIdleBound)

	var chunks []*transportpb.ConfigChunk
	var budget configRecvBudget
	for {
		chunk, err := stream.Recv()
		if isEOF(err) {
			break
		}
		if err != nil {
			return nil, s.configFetchError(ctx, "failed to receive config chunk", err, interfaces.ErrConfigNoAnswer)
		}
		bound.Reset(configIdleBound)
		if err := budget.admit(chunk); err != nil {
			return nil, s.configFetchError(ctx, "config stream rejected", err, interfaces.ErrConfigNoAnswer)
		}
		chunks = append(chunks, chunk)
		s.provider.stats.bytesReceived.Add(int64(len(chunk.Data)))
	}

	if contentID != "" && len(chunks) == 1 && chunks[0].GetUnchanged() {
		return nil, interfaces.ErrConfigUnchanged
	}

	cfg, err := chunksToConfigTransfer(chunks)
	if err != nil {
		return nil, s.configFetchError(ctx, "failed to reassemble config", err, interfaces.ErrConfigNoAnswer)
	}

	s.provider.stats.configsReceived.Add(1)
	return cfg, nil
}

// openConfigStream asks the controller for the configuration, unless it is the
// one with contentID. It waits for the connection when that is not up yet.
func (s *Session) openConfigStream(ctx context.Context, contentID string) (grpc.ServerStreamingClient[transportpb.ConfigChunk], error) {
	stream, err := s.client.SyncConfig(ctx, &transportpb.ConfigSyncRequest{StewardId: s.stewardID, CurrentVersion: contentID})
	if err == nil {
		return stream, nil
	}
	if status.Code(err) == codes.Unavailable {
		// The dial failed. Another transfer can have started it, so it can fail
		// before this fetch's own bound.
		err = fmt.Errorf("%w: %w", interfaces.ErrConfigNotConnected, err)
	}
	return nil, s.configFetchError(ctx, "failed to initiate SyncConfig RPC", err, interfaces.ErrConfigNotConnected)
}

// configFetchError counts a failed config fetch and returns its error. When the
// session's bound ended the fetch, that is atBound and not the cancellation gRPC
// reports for it. Any other failure stays as it is, also when the bound passed
// at the same moment: callers act on the controller's status.
func (s *Session) configFetchError(ctx context.Context, step string, err, atBound error) error {
	s.provider.stats.transferErrors.Add(1)
	if status.Code(err) == codes.Canceled && errors.Is(context.Cause(ctx), interfaces.ErrConfigNoAnswer) {
		s.provider.stats.timeoutErrors.Add(1)
		err = atBound
	}
	return fmt.Errorf("%s: %w", step, err)
}

// --- DNA Transfers ---

// SendDNA sends DNA data to the controller.
//
// Client mode: calls the SyncDNA RPC, streams DNA chunks, and reads the response.
// Server mode: not the typical direction; returns an error.
func (s *Session) SendDNA(ctx context.Context, dna *types.DNATransfer) error {
	if s.closed.Load() {
		return fmt.Errorf("session closed")
	}

	switch s.mode {
	case "client":
		return s.clientSendDNA(ctx, dna)
	default:
		return fmt.Errorf("SendDNA is a client-side operation (steward streams DNA to controller); use ReceiveDNA on the server side")
	}
}

func (s *Session) clientSendDNA(ctx context.Context, dna *types.DNATransfer) error {
	stream, err := s.client.SyncDNA(ctx)
	if err != nil {
		s.provider.stats.transferErrors.Add(1)
		return fmt.Errorf("failed to initiate SyncDNA RPC: %w", err)
	}

	chunks, err := dnaTransferToChunks(dna)
	if err != nil {
		s.provider.stats.transferErrors.Add(1)
		return fmt.Errorf("failed to chunk DNA: %w", err)
	}

	for _, chunk := range chunks {
		if err := stream.Send(chunk); err != nil {
			s.provider.stats.transferErrors.Add(1)
			return fmt.Errorf("failed to send DNA chunk: %w", err)
		}
		s.provider.stats.bytesSent.Add(int64(len(chunk.Data)))
	}

	resp, err := stream.CloseAndRecv()
	if err != nil {
		s.provider.stats.transferErrors.Add(1)
		return fmt.Errorf("failed to close DNA stream: %w", err)
	}
	if !resp.GetAccepted() {
		return fmt.Errorf("DNA sync rejected by controller: %s", resp.GetMessage())
	}

	s.provider.stats.dnaSent.Add(1)
	return nil
}

// ReceiveDNA receives DNA data from a steward. After the direct-handler rewrite,
// server-side DNA reception is handled by DNAHandler.HandleGRPC directly.
func (s *Session) ReceiveDNA(_ context.Context) (*types.DNATransfer, error) {
	if s.closed.Load() {
		return nil, fmt.Errorf("session closed")
	}

	switch s.mode {
	case "server":
		return nil, fmt.Errorf("ReceiveDNA server mode not supported: use DNAHandler directly")
	default:
		return nil, fmt.Errorf("ReceiveDNA is a server-side operation (controller receives DNA from steward); use SendDNA on the client side")
	}
}

// --- Bulk Transfers ---

// SendBulk sends bulk data to the peer.
//
// Client mode: opens a BulkTransfer bidi stream and sends chunks.
// Server mode: not supported after direct-handler rewrite; use BulkHandler directly.
func (s *Session) SendBulk(ctx context.Context, bulk *types.BulkTransfer) error {
	if s.closed.Load() {
		return fmt.Errorf("session closed")
	}

	switch s.mode {
	case "client":
		return s.clientSendBulk(ctx, bulk)
	case "server":
		return fmt.Errorf("SendBulk server mode not supported: use BulkHandler directly")
	default:
		return fmt.Errorf("unsupported mode: %s", s.mode)
	}
}

func (s *Session) clientSendBulk(ctx context.Context, bulk *types.BulkTransfer) error {
	// Cancelling on return tears the RPC down when a bound trips mid-stream.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	stream, err := s.client.BulkTransfer(ctx)
	if err != nil {
		s.provider.stats.transferErrors.Add(1)
		return fmt.Errorf("failed to initiate BulkTransfer RPC: %w", err)
	}

	chunks, err := bulkTransferToChunks(bulk)
	if err != nil {
		s.provider.stats.transferErrors.Add(1)
		return fmt.Errorf("failed to chunk bulk data: %w", err)
	}

	for _, chunk := range chunks {
		if err := stream.Send(chunk); err != nil {
			s.provider.stats.transferErrors.Add(1)
			return fmt.Errorf("failed to send bulk chunk: %w", err)
		}
		s.provider.stats.bytesSent.Add(int64(len(chunk.Data)))
	}

	if err := stream.CloseSend(); err != nil {
		s.provider.stats.transferErrors.Add(1)
		return fmt.Errorf("failed to close bulk send: %w", err)
	}

	s.provider.stats.bulkSent.Add(1)
	return nil
}

// ReceiveBulk receives bulk data from the peer. After the direct-handler rewrite,
// server-side bulk reception is handled by BulkHandler.HandleGRPC directly.
func (s *Session) ReceiveBulk(ctx context.Context) (*types.BulkTransfer, error) {
	if s.closed.Load() {
		return nil, fmt.Errorf("session closed")
	}

	switch s.mode {
	case "client":
		return s.clientReceiveBulk(ctx)
	case "server":
		return nil, fmt.Errorf("ReceiveBulk server mode not supported: use BulkHandler directly")
	default:
		return nil, fmt.Errorf("unsupported mode: %s", s.mode)
	}
}

func (s *Session) clientReceiveBulk(ctx context.Context) (*types.BulkTransfer, error) {
	// Cancelling on return tears the RPC down when a bound trips mid-stream.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	stream, err := s.client.BulkTransfer(ctx)
	if err != nil {
		s.provider.stats.transferErrors.Add(1)
		return nil, fmt.Errorf("failed to initiate BulkTransfer RPC: %w", err)
	}

	var chunks []*transportpb.BulkChunk
	var budget bulkRecvBudget
	for {
		chunk, err := stream.Recv()
		if isEOF(err) {
			break
		}
		if err != nil {
			s.provider.stats.transferErrors.Add(1)
			return nil, fmt.Errorf("failed to receive bulk chunk: %w", err)
		}
		if err := budget.admit(chunk); err != nil {
			s.provider.stats.transferErrors.Add(1)
			return nil, fmt.Errorf("bulk stream rejected: %w", err)
		}
		chunks = append(chunks, chunk)
		s.provider.stats.bytesReceived.Add(int64(len(chunk.Data)))
	}

	bulk, err := chunksToBulkTransfer(chunks)
	if err != nil {
		s.provider.stats.transferErrors.Add(1)
		return nil, fmt.Errorf("failed to reassemble bulk: %w", err)
	}

	s.provider.stats.bulkReceived.Add(1)
	return bulk, nil
}

// --- Session Management ---

// Close gracefully closes the session and removes it from the provider's sessions map.
func (s *Session) Close(_ context.Context) error {
	s.closed.Store(true)
	s.provider.mu.Lock()
	delete(s.provider.sessions, s.id)
	s.provider.mu.Unlock()
	return nil
}

// IsClosed reports whether the session has been closed.
func (s *Session) IsClosed() bool {
	return s.closed.Load()
}

// LocalAddr returns the local network address.
func (s *Session) LocalAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.localAddr
}

// RemoteAddr returns the peer's network address.
func (s *Session) RemoteAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.remoteAddr
}
