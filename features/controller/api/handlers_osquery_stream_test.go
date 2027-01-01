// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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
		_, err := s.handler.QuerySteward(ctx, stewardID, q, nil)
		return !errors.Is(err, stewardosquery.ErrStewardNotConnected)
	}, 30*time.Second, 10*time.Millisecond, "the controller must have the stream of %s", stewardID)
}

// TestOsqueryQuery_OverRealStreams asks stewards over real streams and proves what the
// API returns for each kind of answer.
func TestOsqueryQuery_OverRealStreams(t *testing.T) {
	streams := newOsqueryStreams(t)
	table := []byte(`{"columns":["hostname","note"],"rows":[["host-a","<b>\"x\"</b>"],["host-b",""]]}`)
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

	server := setupTestServer(t)
	server.SetOsqueryDispatcher(streams.handler)
	server.fleetQuery = fleetWithStewardIDs("s-complete", "s-partial", "s-refused", "s-busy", "s-malformed", "s-offline")
	rec := postOsqueryQuery(t, server, osqueryQueryRequest{CatalogID: "host_info", Selector: "all"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var body struct {
		Data struct {
			Summary map[string]any   `json:"summary"`
			Results []map[string]any `json:"results"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	delete(body.Data.Summary, "queried_at")
	assert.Equal(t, map[string]any{"matched": 6.0, "answered": 1.0, "partial": 1.0, "not_connected": 1.0, "failed": 3.0}, body.Data.Summary)
	rows := []any{
		map[string]any{"hostname": "host-a", "note": `<b>"x"</b>`},
		map[string]any{"hostname": "host-b", "note": ""},
	}
	assert.ElementsMatch(t, []map[string]any{
		{"steward_id": "s-complete", "outcome": "answered", "rows": rows},
		{"steward_id": "s-partial", "outcome": "partial", "rows": rows, "reason": "the device cut the answer: row limit"},
		{"steward_id": "s-refused", "outcome": "failed", "error": "osquery: steward refused the query: not allowed here"},
		{"steward_id": "s-busy", "outcome": "failed", "error": "osquery: steward is busy: the limit of queries per minute is reached"},
		{"steward_id": "s-malformed", "outcome": "failed", "error": "osquery: malformed answer: a list has more than 1 values"},
		{"steward_id": "s-offline", "outcome": "not_connected", "error": stewardosquery.ErrStewardNotConnected.Error()},
	}, body.Data.Results)
}

// TestOsqueryQuery_OneCheckAndOneBudget has two platforms. The stewards of one get the
// same checked query, and all stewards of a question share its budget.
func TestOsqueryQuery_OneCheckAndOneBudget(t *testing.T) {
	disp := &stubOsqueryDispatcher{}
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(disp)
	windows := onlineSteward("w-1", time.Now())
	windows.DNAAttributes = map[string]string{"os": "windows"}
	server.fleetQuery = seededFleetQuery(onlineSteward("l-1", time.Now()), onlineSteward("l-2", time.Now()), onlineSteward("l-3", time.Now()), windows)

	ask := func() map[string]osqueryDispatchCall {
		disp.calls = nil
		require.Equal(t, http.StatusOK, postOsqueryQuery(t, server, osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}).Code)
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

// waitingOsqueryDispatcher answers when release is closed.
type waitingOsqueryDispatcher struct {
	asked, release chan struct{}
}

func (d *waitingOsqueryDispatcher) QuerySteward(context.Context, string, *osquerymodule.CheckedQuery, *stewardosquery.Budget) (*stewardosquery.Answer, error) {
	d.asked <- struct{}{}
	<-d.release
	return answerWith([]map[string]string{{"hostname": "h"}}), nil
}

// TestOsqueryQuery_BusyController fills the places for live questions of the node.
func TestOsqueryQuery_BusyController(t *testing.T) {
	disp := &waitingOsqueryDispatcher{asked: make(chan struct{}, 2*maxLiveOsqueryQuestions), release: make(chan struct{})}
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithStewardIDs("steward-1", "steward-2")
	question := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}

	codes := make(chan int, maxLiveOsqueryQuestions)
	for range maxLiveOsqueryQuestions {
		req := makeOsqueryRequest(t, server, question, osqueryStrongPrincipal())
		go func() {
			rec := httptest.NewRecorder()
			server.handleOsqueryQuery(rec, req)
			codes <- rec.Code
		}()
	}
	for range 2 * maxLiveOsqueryQuestions { // each question asks both stewards at once
		<-disp.asked
	}

	rec := postOsqueryQuery(t, server, question)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "LIVE_QUERY_BUSY", errorCode(t, rec))
	assert.Empty(t, disp.asked, "a refused question must not reach a steward")

	close(disp.release)
	for range maxLiveOsqueryQuestions {
		assert.Equal(t, http.StatusOK, <-codes)
	}
	for range maxLiveOsqueryQuestions + 1 { // one after the other: every place came back
		assert.Equal(t, http.StatusOK, postOsqueryQuery(t, server, question).Code)
		<-disp.asked
		<-disp.asked
	}
	assert.Zero(t, server.osqueryQuestions.Load())
}
