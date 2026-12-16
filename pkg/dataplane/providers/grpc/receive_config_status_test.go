// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package grpc

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
)

// statusTransport is a real StewardTransport server whose SyncConfig fails with
// a fixed gRPC status.
type statusTransport struct {
	transportpb.UnimplementedStewardTransportServer
	err error
}

func (s *statusTransport) SyncConfig(_ *transportpb.ConfigSyncRequest, _ grpc.ServerStreamingServer[transportpb.ConfigChunk]) error {
	return s.err
}

// TestClientReceiveConfig_PreservesNotFoundCode asserts that a NotFound status
// returned by the controller reaches the caller of Session.ReceiveConfig with
// its gRPC code intact, so callers can tell "no configuration yet" from a fault.
func TestClientReceiveConfig_PreservesNotFoundCode(t *testing.T) {
	s := serverSession(t, &statusTransport{err: status.Error(codes.NotFound, "No configuration found for steward")})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := s.ReceiveConfig(ctx)
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Contains(t, err.Error(), "No configuration found for steward")
}
