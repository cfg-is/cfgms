// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package grpc

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	"github.com/cfgis/cfgms/pkg/dataplane/types"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
)

type configStream = grpc.ServerStreamingServer[transportpb.ConfigChunk]

// syncConfigServer is a real StewardTransport server that answers SyncConfig
// with serve.
type syncConfigServer struct {
	transportpb.UnimplementedStewardTransportServer
	serve func(*transportpb.ConfigSyncRequest, configStream) error
}

func (s *syncConfigServer) SyncConfig(req *transportpb.ConfigSyncRequest, stream configStream) error {
	return s.serve(req, stream)
}

// newMutualTLS returns the server and client side of one test CA.
func newMutualTLS(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	ca, err := cfgcert.NewCA(&cfgcert.CAConfig{Organization: "idle-test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	serverCert, err := ca.GenerateServerCertificate(&cfgcert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	clientCert, err := ca.GenerateClientCertificate(&cfgcert.ClientCertConfig{CommonName: "steward-idle", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	server, err = cfgcert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	client, err = cfgcert.CreateClientTLSConfig(clientCert.CertificatePEM, clientCert.PrivateKeyPEM, caPEM, "", tls.VersionTLS13)
	require.NoError(t, err)
	server.NextProtos = []string{quictransport.ALPNProtocol}
	client.NextProtos = []string{quictransport.ALPNProtocol}
	return server, client
}

// configServer serves SyncConfig with serve over QUIC and returns its address.
func configServer(t *testing.T, serverTLS *tls.Config, serve func(configStream) error) string {
	t.Helper()
	return configRequestServer(t, serverTLS, func(_ *transportpb.ConfigSyncRequest, s configStream) error { return serve(s) })
}

// configRequestServer is configServer for a serve that reads the request.
func configRequestServer(t *testing.T, serverTLS *tls.Config, serve func(*transportpb.ConfigSyncRequest, configStream) error) string {
	t.Helper()
	lis, err := quictransport.Listen("127.0.0.1:0", serverTLS, nil)
	require.NoError(t, err)
	gs := grpc.NewServer(append([]grpc.ServerOption{grpc.Creds(quictransport.TransportCredentials())}, ServerOptions()...)...)
	transportpb.RegisterStewardTransportServer(gs, &syncConfigServer{serve: serve})
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = gs.Serve(lis)
	}()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
		<-served
	})
	return lis.Addr().String()
}

// clientSession returns the session of a started client provider for addr.
func clientSession(t *testing.T, addr string, clientTLS *tls.Config) interfaces.DataPlaneSession {
	t.Helper()
	ctx := context.Background()
	p := New()
	require.NoError(t, p.Initialize(ctx, map[string]interface{}{
		"mode": "client", "server_addr": addr, "tls_config": clientTLS, "steward_id": "steward-idle",
	}))
	require.NoError(t, p.Start(ctx))
	t.Cleanup(func() { _ = p.Stop(context.Background()) })
	s, err := p.Connect(ctx, "")
	require.NoError(t, err)
	return s
}

func setConfigBounds(t *testing.T, connect, idle time.Duration) {
	t.Helper()
	oldConnect, oldIdle := configConnectBound, configIdleBound
	configConnectBound, configIdleBound = connect, idle
	t.Cleanup(func() { configConnectBound, configIdleBound = oldConnect, oldIdle })
}

// receiveWithin runs ReceiveConfig without a deadline of its own and fails the
// test when it does not return within limit.
func receiveWithin(t *testing.T, s interfaces.DataPlaneSession, limit time.Duration) (*types.ConfigTransfer, error) {
	t.Helper()
	return fetchWithin(t, limit, s.ReceiveConfig)
}

// checkWithin is receiveWithin for ReceiveConfigIfChanged.
func checkWithin(t *testing.T, s interfaces.DataPlaneSession, contentID string, limit time.Duration) (*types.ConfigTransfer, error) {
	t.Helper()
	return fetchWithin(t, limit, func(ctx context.Context) (*types.ConfigTransfer, error) {
		return s.ReceiveConfigIfChanged(ctx, contentID)
	})
}

func fetchWithin(t *testing.T, limit time.Duration, fetch func(context.Context) (*types.ConfigTransfer, error)) (*types.ConfigTransfer, error) {
	t.Helper()
	type result struct {
		cfg *types.ConfigTransfer
		err error
	}
	done := make(chan result, 1)
	go func() {
		cfg, err := fetch(context.Background())
		done <- result{cfg, err}
	}()
	select {
	case r := <-done:
		return r.cfg, r.err
	case <-time.After(limit):
		t.Fatalf("the config fetch did not return within %s", limit)
		return nil, nil
	}
}

func TestReceiveConfig_EndsWhenNothingAnswers(t *testing.T) {
	const bound = time.Second
	untilCancelled := func(s configStream) error {
		<-s.Context().Done()
		return s.Context().Err()
	}

	t.Run("the handler never answers", func(t *testing.T) {
		setConfigBounds(t, 30*time.Second, bound)
		serverTLS, clientTLS := newMutualTLS(t)
		released := make(chan struct{})
		s := clientSession(t, configServer(t, serverTLS, func(s configStream) error {
			defer close(released)
			return untilCancelled(s)
		}), clientTLS)

		_, err := receiveWithin(t, s, 10*bound)
		require.ErrorIs(t, err, interfaces.ErrConfigNoAnswer)
		assert.NotErrorIs(t, err, interfaces.ErrConfigNotConnected)
		select {
		case <-released:
		case <-time.After(10 * time.Second):
			t.Fatal("the controller still serves a fetch the steward gave up")
		}
	})

	t.Run("the handler stops after a chunk", func(t *testing.T) {
		setConfigBounds(t, 30*time.Second, bound)
		serverTLS, clientTLS := newMutualTLS(t)
		s := clientSession(t, configServer(t, serverTLS, func(s configStream) error {
			if err := s.Send(&transportpb.ConfigChunk{Data: []byte("{"), TotalChunks: 2, ConfigId: "c"}); err != nil {
				return err
			}
			return untilCancelled(s)
		}), clientTLS)

		_, err := receiveWithin(t, s, 10*bound)
		require.ErrorIs(t, err, interfaces.ErrConfigNoAnswer)
	})

	t.Run("the connection is never established", func(t *testing.T) {
		setConfigBounds(t, bound, 30*time.Second)
		silent, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = silent.Close() })
		_, clientTLS := newMutualTLS(t)
		s := clientSession(t, silent.LocalAddr().String(), clientTLS)

		_, err = receiveWithin(t, s, 10*bound)
		require.ErrorIs(t, err, interfaces.ErrConfigNotConnected)
		assert.ErrorIs(t, err, interfaces.ErrConfigNoAnswer, "a fetch without a connection had no answer either")
	})
}

// A dial that fails before the bound is a missing connection too. The error keeps
// the status of the failed RPC.
func TestReceiveConfig_FailedDialIsNotConnected(t *testing.T) {
	serverTLS, _ := newMutualTLS(t)
	_, foreignTLS := newMutualTLS(t)
	s := clientSession(t, configServer(t, serverTLS, func(configStream) error { return nil }), foreignTLS)

	_, err := receiveWithin(t, s, 30*time.Second)
	require.ErrorIs(t, err, interfaces.ErrConfigNotConnected)
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

// A stream that takes longer than the bound in all, but never pauses for as long
// as the bound, delivers the whole configuration.
func TestReceiveConfig_SlowStreamCompletes(t *testing.T) {
	const bound = 2 * time.Second
	setConfigBounds(t, 30*time.Second, bound)
	want := &types.ConfigTransfer{ID: "c", StewardID: "steward-idle", Version: "v1", Data: make([]byte, 4*types.DefaultChunkSize)}
	chunks, err := configTransferToChunks(want)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(chunks), 4)

	serverTLS, clientTLS := newMutualTLS(t)
	s := clientSession(t, configServer(t, serverTLS, func(s configStream) error {
		for _, c := range chunks {
			time.Sleep(bound / 2)
			if err := s.Send(c); err != nil {
				return err
			}
		}
		return nil
	}), clientTLS)

	start := time.Now()
	got, err := receiveWithin(t, s, 30*time.Second)
	require.NoError(t, err)
	assert.Equal(t, want.Data, got.Data)
	assert.Greater(t, time.Since(start), bound, "the stream lasted longer than the bound")
}

// A failure that is not the bound's own cancellation keeps its status, also when
// the bound has passed: callers act on NotFound and on a lockdown refusal.
func TestConfigFetchErrorKeepsTheControllersStatus(t *testing.T) {
	s := makeTestSession("client")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(interfaces.ErrConfigNoAnswer)

	err := s.configFetchError(ctx, "step", status.Error(codes.NotFound, "none"), interfaces.ErrConfigNoAnswer)
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.NotErrorIs(t, err, interfaces.ErrConfigNoAnswer)

	err = s.configFetchError(ctx, "step", status.FromContextError(ctx.Err()).Err(), interfaces.ErrConfigNotConnected)
	assert.ErrorIs(t, err, interfaces.ErrConfigNotConnected)
}

// A caller that ends its own context gets that error, not the bound's.
func TestReceiveConfig_CallerCancelIsNotTheBound(t *testing.T) {
	serverTLS, clientTLS := newMutualTLS(t)
	entered := make(chan struct{})
	s := clientSession(t, configServer(t, serverTLS, func(s configStream) error {
		close(entered)
		<-s.Context().Done()
		return s.Context().Err()
	}), clientTLS)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-entered
		cancel()
	}()
	_, err := s.ReceiveConfig(ctx)
	require.Error(t, err)
	assert.NotErrorIs(t, err, interfaces.ErrConfigNoAnswer)
}
