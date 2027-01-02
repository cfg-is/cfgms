// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	dpgrpc "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

const messageSizeWait = 60 * time.Second

// newLimitedEnv connects a client to a server whose gRPC server has the options of
// the production server, and returns the events that arrive there.
func newLimitedEnv(t *testing.T, stewardID string) (*testEnv, <-chan *types.Event) {
	t.Helper()
	serverTLS, clientTLS := newTestTLSConfigs(t, stewardID)
	ln, err := quictransport.Listen("127.0.0.1:0", serverTLS, nil)
	require.NoError(t, err)
	grpcServer := grpc.NewServer(append(dpgrpc.ServerOptions(), grpc.Creds(quictransport.TransportCredentials()))...)

	env := &testEnv{server: New(ModeServer), client: New(ModeClient), registry: registry.NewRegistry()}
	require.NoError(t, env.server.Initialize(context.Background(), map[string]interface{}{
		"mode": "server", "grpc_server": grpcServer, "registry": env.registry,
	}))
	require.NoError(t, env.server.Start(context.Background()))
	transportpb.RegisterStewardTransportServer(grpcServer, env.server.ServerHandler())
	go func() { _ = grpcServer.Serve(ln) }()
	t.Cleanup(grpcServer.Stop)

	events := make(chan *types.Event, 4)
	require.NoError(t, env.server.SubscribeEvents(context.Background(), nil, func(_ context.Context, e *types.Event) error {
		events <- e
		return nil
	}))

	require.NoError(t, env.client.Initialize(context.Background(), map[string]interface{}{
		"mode": "client", "addr": ln.Addr().String(), "tls_config": clientTLS, "steward_id": stewardID,
	}))
	require.NoError(t, env.client.Start(context.Background()))
	t.Cleanup(func() { _ = env.client.Stop(context.Background()) })
	require.Eventually(t, func() bool { _, ok := env.registry.Get(stewardID); return ok },
		messageSizeWait, 10*time.Millisecond, "the control stream is open")
	return env, events
}

func eventMessage(event *types.Event) *transportpb.ControlMessage {
	return &transportpb.ControlMessage{Payload: &transportpb.ControlMessage_Event{Event: eventToProto(event)}}
}

// eventOfMessageSize returns an event whose control message has exactly size bytes.
func eventOfMessageSize(t *testing.T, stewardID, id string, size int) *types.Event {
	t.Helper()
	event := testEvent(stewardID, id)
	blob := size
	for range 4 { // the length prefixes change with the length
		event.Details = map[string]interface{}{"blob": strings.Repeat("x", blob)}
		blob -= proto.Size(eventMessage(event)) - size
	}
	require.Equal(t, size, proto.Size(eventMessage(event)))
	return event
}

func requireEvent(t *testing.T, events <-chan *types.Event, id string) {
	t.Helper()
	select {
	case got := <-events:
		require.Equal(t, id, got.ID)
	case <-time.After(messageSizeWait):
		require.FailNow(t, "no event reached the server", "id %s", id)
	}
}

func TestMessageSize_LimitOfTheProductionServer(t *testing.T) {
	const stewardID = "steward-message-size"
	env, events := newLimitedEnv(t, stewardID)
	ctx, cancel := context.WithTimeout(context.Background(), messageSizeWait)
	defer cancel()
	connection, ok := env.registry.Get(stewardID)
	require.True(t, ok)

	require.NoError(t, env.client.PublishEvent(ctx,
		eventOfMessageSize(t, stewardID, "at-the-limit", interfaces.MaxMessageBytes)))
	requireEvent(t, events, "at-the-limit")

	err := env.client.PublishEvent(ctx,
		eventOfMessageSize(t, stewardID, "above", interfaces.MaxMessageBytes+1))
	require.ErrorIs(t, err, interfaces.ErrMessageTooLarge)

	require.NoError(t, env.client.PublishEvent(ctx, testEvent(stewardID, "next")))
	requireEvent(t, events, "next")
	still, ok := env.registry.Get(stewardID)
	require.True(t, ok)
	assert.Same(t, connection, still, "the control stream is the one from before")

	// The limit is the server's own: one byte more, sent past the check of the
	// provider, ends the stream. The server can do so before Send has ended.
	env.client.sendMu.Lock()
	stream := env.client.controlStream
	env.client.sendMu.Unlock()
	_ = stream.Send(eventMessage(eventOfMessageSize(t, stewardID, "past-the-check", interfaces.MaxMessageBytes+1)))
	select {
	case <-stream.Context().Done():
	case <-time.After(messageSizeWait):
		require.FailNow(t, "the server kept a stream with a message above its limit")
	}
}
