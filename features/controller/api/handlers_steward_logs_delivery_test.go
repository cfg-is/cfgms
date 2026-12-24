// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	controllerTransport "github.com/cfgis/cfgms/features/controller/transport"
	stewardClient "github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
)

// logStreamServer is the LogStream part of the controller's transport.
type logStreamServer struct {
	transportpb.UnimplementedStewardTransportServer
	handler *controllerTransport.LogStreamHandler
}

func (s *logStreamServer) LogStream(stream grpc.ClientStreamingServer[transportpb.LogEntry, transportpb.LogStreamResponse]) error {
	return s.handler.HandleGRPC(stream)
}

// connectStewardLogs returns a mutual TLS connection of stewardID to the real
// LogStream handler over mgr, with the production rate limit.
func connectStewardLogs(t *testing.T, server *Server, mgr *logging.LoggingManager, stewardID string) *grpc.ClientConn {
	t.Helper()
	ca, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig:    &cert.CAConfig{Organization: "CFGMS Log Delivery Test", Country: "US", ValidityDays: 1},
	})
	require.NoError(t, err)
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	serverCert, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{CommonName: "localhost", DNSNames: []string{"localhost"}, ValidityDays: 1})
	require.NoError(t, err)
	serverTLS, err := cert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	clientCert, err := ca.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: stewardID, ClientID: stewardID, ValidityDays: 1})
	require.NoError(t, err)
	clientTLS, err := cert.CreateClientTLSConfig(clientCert.CertificatePEM, clientCert.PrivateKeyPEM, caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)

	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	transportpb.RegisterStewardTransportServer(grpcServer, &logStreamServer{
		handler: controllerTransport.NewLogStreamHandler(mgr, server.controllerService, logging.NewNoopLogger(), controllerTransport.LogStreamConfig{}),
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// The steward's real sender against the controller's real handler, store and
// API. The steward logs while it has no connection, more than its store can
// hold; after it connects, the answer has every entry of the bound, in order,
// each once, and counts exactly what the bound cut off.
func TestStewardLogs_OfflineLogIsAnsweredAfterReconnect(t *testing.T) {
	f := newStewardLogsFixture(t)
	mgr := openStewardLogManager(t, f.dir)
	f.server.SetStewardEventLoggingManager(mgr)

	outbox := t.TempDir()
	writer, err := logoutbox.OpenWriter(outbox, logoutbox.Limits{MaxBytes: 32 << 10, SegmentBytes: 8 << 10})
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	const total = 500
	began := time.Now().Add(-3 * time.Hour).UTC()
	for i := range total {
		require.NoError(t, writer.Append(logoutbox.Entry{
			Time: began.Add(time.Duration(i) * time.Second), Level: "ERROR", Component: "service",
			Message: fmt.Sprintf("offline %04d", i), Fields: map[string]string{"error": "access denied"},
		}))
	}

	before := f.read(t, "source=steward")
	assert.Empty(t, before.Events)
	assert.Nil(t, before.Completeness.Sources["steward"].Through, "nothing has arrived yet, and the answer says so")

	reader, err := logoutbox.OpenReader(outbox, logoutbox.ReaderOptions{})
	require.NoError(t, err)
	shipper, err := stewardClient.NewLogShipper(stewardClient.LogShipperConfig{
		Sources:  []stewardClient.LogSource{{Name: logging.StewardLogSourceSteward, Store: reader}},
		Redact:   func(e logoutbox.Entry) logoutbox.Entry { return e },
		Interval: 100 * time.Millisecond, Pause: 10 * time.Millisecond,
	})
	require.NoError(t, err)
	client := transportpb.NewStewardTransportClient(connectStewardLogs(t, f.server, mgr, f.stewardID))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		shipper.Run(ctx, func() transportpb.StewardTransportClient { return client }, f.stewardID, nil)
	}()
	t.Cleanup(func() { cancel(); <-done })
	require.Eventually(t, func() bool { return !reader.Pending() }, 120*time.Second, 50*time.Millisecond)

	answer := f.read(t, "source=steward&level=ERROR&tail=1000")
	state := answer.Completeness.Sources["steward"]
	require.Len(t, state.Gaps, 1)
	lost := int(state.Gaps[0].Count)
	assert.Positive(t, lost)
	var want []string
	for i := lost; i < total; i++ {
		want = append(want, fmt.Sprintf("offline %04d", i))
	}
	assert.Equal(t, want, logMessages(answer))
	assert.False(t, answer.Completeness.Truncated)
	require.NotNil(t, state.Through)
	assert.WithinDuration(t, time.Now(), *state.Through, 2*time.Minute, "the whole log has arrived, so it is complete up to now")
	first := answer.Events[0].Detection
	assert.Equal(t, "service", first.Component)
	assert.Equal(t, "ERROR", first.Level)
	assert.Equal(t, "steward", first.Source)
	assert.Equal(t, "access denied", first.Fields["error"])
}
