// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/config"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

type stewardEventTestStream struct {
	entries []*transportpb.LogEntry
	pos     int
	ctx     context.Context
}

func (s *stewardEventTestStream) Recv() (*transportpb.LogEntry, error) {
	if s.pos >= len(s.entries) {
		return nil, io.EOF
	}
	e := s.entries[s.pos]
	s.pos++
	return e, nil
}
func (s *stewardEventTestStream) SendAndClose(*transportpb.LogStreamResponse) error { return nil }
func (s *stewardEventTestStream) SetHeader(metadata.MD) error                       { return nil }
func (s *stewardEventTestStream) SendHeader(metadata.MD) error                      { return nil }
func (s *stewardEventTestStream) SetTrailer(metadata.MD)                            {}
func (s *stewardEventTestStream) Context() context.Context                          { return s.ctx }
func (s *stewardEventTestStream) SendMsg(interface{}) error                         { return nil }
func (s *stewardEventTestStream) RecvMsg(interface{}) error                         { return nil }

func stewardEventPeerContext(t *testing.T, cn string) context.Context {
	t.Helper()
	ca, err := cfgcert.NewCA(&cfgcert.CAConfig{Organization: "CFGMS Steward Event Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	cert, err := ca.GenerateClientCertificate(&cfgcert.ClientCertConfig{CommonName: cn, ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	block, _ := pem.Decode(cert.CertificatePEM)
	require.NotNil(t, block)
	x509Cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return peer.NewContext(ctxkeys.WithSystem(context.Background()), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates:  []*x509.Certificate{x509Cert},
		VerifiedChains:    [][]*x509.Certificate{{x509Cert}},
		HandshakeComplete: true,
	}}})
}

func stewardEventTestConfig(dir string) *config.Config {
	return &config.Config{
		ListenAddr:  "127.0.0.1:0",
		Certificate: &config.CertificateConfig{EnableCertManagement: false},
		Storage: &config.StorageConfig{
			Provider:     "flatfile",
			FlatfileRoot: dir + "/flatfile",
			SQLitePath:   dir + "/cfgms.db",
		},
	}
}

// TestNew_WiresOneLogStore constructs the server the way production does (New, no
// setters) and verifies that the log-stream handler and the REST API share the
// store of the storage provider, and that an entry survives a restart.
func TestNew_WiresOneLogStore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	srv, err := New(stewardEventTestConfig(dir), logging.NewNoopLogger())
	require.NoError(t, err)

	store := srv.GetAPIServer().GetStewardLogStore()
	require.NotNil(t, store)
	assert.Same(t, srv.storageManager.GetLogStore(), store)

	const stewardID = "steward-4857"
	require.NoError(t, srv.controllerService.RegisterSteward(stewardID, "tenant-a", "", "active"))
	require.NoError(t, srv.newLogStreamHandler().HandleGRPC(&stewardEventTestStream{
		ctx: stewardEventPeerContext(t, stewardID),
		entries: []*transportpb.LogEntry{{
			StewardId: stewardID,
			Level:     transportpb.Severity_SEVERITY_INFO,
			Message:   "wiring-marker-4857",
			Timestamp: timestamppb.Now(),
		}},
	}))
	require.NoError(t, srv.Stop())

	srv, err = New(stewardEventTestConfig(dir), logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Stop() })
	entries, err := srv.GetAPIServer().GetStewardLogStore().Query(t.Context(), timeseries.LogQuery{StewardID: stewardID, Limit: 10})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "wiring-marker-4857", entries[0].Message)
	assert.Equal(t, "tenant-a", entries[0].TenantID)
}

// A provider without a log store does not keep the controller from starting. What
// stewards send is then refused, so that they keep it.
func TestNew_ProviderWithoutLogStoreRefusesStewardLogs(t *testing.T) {
	installSQLiteWithoutOptionalStoreCreators(t)
	logger := &recordingLogger{}
	srv := servernewCharNewServer(t, servernewCharConfig(t), logger)

	require.Nil(t, srv.storageManager.GetLogStore())
	assert.Nil(t, srv.httpServer.GetStewardLogStore(), "a missing store must not become a typed nil")
	assert.True(t, logger.containsAny("The storage provider has no log store"))

	const stewardID = "steward-no-log-store"
	require.NoError(t, srv.controllerService.RegisterSteward(stewardID, "tenant-a", "", "active"))
	err := srv.newLogStreamHandler().HandleGRPC(&stewardEventTestStream{
		ctx:     stewardEventPeerContext(t, stewardID),
		entries: []*transportpb.LogEntry{{StewardId: stewardID, Message: "event", Timestamp: timestamppb.Now()}},
	})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}
