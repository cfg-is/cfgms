// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
)

// osqueryStreamServer has the live query side of the controller's gRPC service.
type osqueryStreamServer struct {
	transportpb.UnimplementedStewardTransportServer
	handler *stewardosquery.OsqueryHandler
}

func (s *osqueryStreamServer) OsqueryQuery(stream grpc.BidiStreamingServer[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest]) error {
	return s.handler.HandleGRPC(stream)
}

// osqueryStreams connects stewards to a real OsqueryHandler over gRPC with mutual TLS.
type osqueryStreams struct {
	handler *stewardosquery.OsqueryHandler
	addr    string
	ca      *cert.CA
	caPEM   []byte
}

// osqueryTestPKI is the CA and server certificate of every osqueryStreams of this test
// process, made on first use. Issuing a steward certificate only reads the CA, so
// tests may do that at the same time.
var osqueryTestPKI = sync.OnceValues(func() (osqueryPKI, error) {
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "CFGMS Osquery API Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	if err != nil {
		return osqueryPKI{}, err
	}
	if err := ca.Initialize(nil); err != nil {
		return osqueryPKI{}, err
	}
	caPEM, err := ca.GetCACertificate()
	if err != nil {
		return osqueryPKI{}, err
	}
	server, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 1, KeySize: 2048,
	})
	if err != nil {
		return osqueryPKI{}, err
	}
	return osqueryPKI{ca: ca, caPEM: caPEM, server: server}, nil
})

type osqueryPKI struct {
	ca     *cert.CA
	caPEM  []byte
	server *cert.Certificate
}

func newOsqueryStreams(t *testing.T) *osqueryStreams {
	t.Helper()
	pki, err := osqueryTestPKI()
	require.NoError(t, err)
	tlsConfig, err := cert.CreateServerTLSConfig(pki.server.CertificatePEM, pki.server.PrivateKeyPEM, pki.caPEM, tls.VersionTLS13)
	require.NoError(t, err)

	handler := stewardosquery.NewOsqueryHandler(logging.NewNoopLogger())
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	transportpb.RegisterStewardTransportServer(server, &osqueryStreamServer{handler: handler})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return &osqueryStreams{handler: handler, addr: listener.Addr().String(), ca: pki.ca, caPEM: pki.caPEM}
}

// connect opens the stream of a steward that gives answer to every request, and
// returns when the controller has that stream.
func (s *osqueryStreams) connect(t *testing.T, stewardID string, answer *transportpb.OsqueryQueryResponse) {
	t.Helper()
	s.connectFunc(t, stewardID, func(*transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse { return answer })
}

// connectFunc is connect for a steward that answers with what answerTo returns. A nil
// answer is not sent.
func (s *osqueryStreams) connectFunc(t *testing.T, stewardID string,
	answerTo func(*transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse) {
	t.Helper()
	own := issueTestClientCert(t, s.ca, &cert.ClientCertConfig{CommonName: stewardID, ValidityDays: 1})
	tlsConfig, err := cert.CreateClientTLSConfig(own.CertificatePEM, own.PrivateKeyPEM, s.caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	conn, err := grpc.NewClient(s.addr, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	stream, err := transportpb.NewStewardTransportClient(conn).OsqueryQuery(context.Background())
	require.NoError(t, err)
	go func() {
		for {
			req, err := stream.Recv()
			if err != nil {
				return
			}
			answer := answerTo(req)
			if answer == nil {
				continue
			}
			resp := &transportpb.OsqueryQueryResponse{
				StewardId: stewardID, RequestId: req.GetRequestId(),
				Outcome: answer.GetOutcome(), Reason: answer.GetReason(), TableJson: answer.GetTableJson(),
			}
			if stream.Send(resp) != nil {
				return
			}
		}
	}()

	q, err := osquerymodule.CheckQuery("linux", []string{"os_version"}, "SELECT name FROM os_version")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_, err := s.handler.QuerySteward(ctx, stewardID, q, nil, nil)
		return !errors.Is(err, stewardosquery.ErrStewardNotConnected)
	}, 30*time.Second, 10*time.Millisecond, "the controller must have the stream of %s", stewardID)
}

// The answer that each kind of end of a steward gives, over real streams.
func TestFleetQuery_EveryStewardOutcomeOverRealStreams(t *testing.T) {
	streams := newOsqueryStreams(t)
	table := []byte(`{"columns":["days","note"],"rows":[["3","<b>\"x\"</b>"],["4",""]]}`)
	streams.connect(t, "s-complete", &transportpb.OsqueryQueryResponse{
		Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE, TableJson: table,
	})
	streams.connect(t, "s-partial", &transportpb.OsqueryQueryResponse{
		Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL, Reason: "the device cut the answer: row limit", TableJson: table,
	})
	streams.connect(t, "s-refused", &transportpb.OsqueryQueryResponse{
		Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED, Reason: "not allowed here",
	})
	streams.connect(t, "s-busy", &transportpb.OsqueryQueryResponse{
		Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY, Reason: "the limit of queries per minute is reached",
	})
	streams.connect(t, "s-malformed", &transportpb.OsqueryQueryResponse{
		Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE, TableJson: []byte(`{"columns":["a"],"rows":[["1","2"]]}`),
	})

	var fleet []string
	want := map[string]struct{ outcome, reason string }{
		"s-complete":  {"answered", ""},
		"s-partial":   {"partial", "the device cut the answer: row limit"},
		"s-refused":   {"failed", "osquery: steward refused the query: not allowed here"},
		"s-busy":      {"failed", "osquery: steward is busy: the limit of queries per minute is reached"},
		"s-malformed": {"failed", "osquery: malformed answer: a list has more than 1 values"},
		"s-offline":   {"not_reached", "no connection of the device for live questions was found"},
	}
	for id := range want {
		fleet = append(fleet, id)
	}
	server, person, _ := osquerySignalsServer(t, streams.handler, false, fleet...)

	got := answered(t, postFleetQuery(t, server, person, uptimeOfAll()))
	require.Len(t, got.Devices, len(want))
	rows := []map[string]string{{"days": "3", "note": `<b>"x"</b>`}, {"days": "4", "note": ""}}
	for _, device := range got.Devices {
		assert.Equal(t, want[device.DeviceID].outcome, device.Outcome, device.DeviceID)
		assert.Equal(t, want[device.DeviceID].reason, device.Reason, device.DeviceID)
		if device.DeviceID == "s-complete" || device.DeviceID == "s-partial" {
			assert.Equal(t, rows, device.Rows, device.DeviceID)
		} else {
			assert.Empty(t, device.Rows, device.DeviceID)
		}
	}
}

// The stewards of one platform get the same checked query, and all stewards of a
// question share its budget.
func TestFleetQuery_OneCheckAndOneBudget(t *testing.T) {
	disp := &stubOsqueryDispatcher{}
	server, person := fqServer(t, fqDevice("l-1", asMSPA, "linux"), fqDevice("l-2", asMSPA, "linux"),
		fqDevice("l-3", asMSPA, "linux"), fqDevice("w-1", asMSPA, "windows"))
	server.SetOsqueryDispatcher(disp)

	ask := func() map[string]osqueryDispatchCall {
		disp.calls = nil
		answered(t, postFleetQuery(t, server, person, uptimeOfAll()))
		byID := map[string]osqueryDispatchCall{}
		for _, call := range disp.calls {
			byID[call.stewardID] = call
		}
		require.Len(t, byID, 4)
		return byID
	}
	first := ask()
	assert.Same(t, first["l-1"].query, first["l-2"].query, "the query must be checked once for each platform")
	assert.Same(t, first["l-1"].query, first["l-3"].query)
	assert.NotSame(t, first["l-1"].query, first["w-1"].query)
	require.NotNil(t, first["l-1"].budget)
	for id, call := range first {
		assert.Same(t, first["l-1"].budget, call.budget, id)
	}
	assert.NotSame(t, first["l-1"].budget, ask()["l-1"].budget, "every question has its own budget")
}
