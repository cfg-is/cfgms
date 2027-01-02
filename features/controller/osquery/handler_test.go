// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ---------------------------------------------------------------------------
// HandleGRPC stream recv loop tests (finding: recv loop had zero coverage)
// ---------------------------------------------------------------------------

// testCA is one in-memory CA for all tests: a key is slow to make.
var testCA = sync.OnceValues(func() (*cfgcert.CA, error) {
	ca, err := cfgcert.NewCA(&cfgcert.CAConfig{
		Organization: "CFGMS Osquery Handler Test",
		Country:      "US",
		ValidityDays: 1,
		KeySize:      2048,
	})
	if err != nil {
		return nil, err
	}
	return ca, ca.Initialize(nil)
})

func newTestCA(t *testing.T) *cfgcert.CA {
	t.Helper()
	ca, err := testCA()
	require.NoError(t, err)
	return ca
}

// newMTLSContext returns a context carrying a real x509 peer certificate with
// the given Common Name, satisfying quictransport.PeerStewardID's requirements.
func newMTLSContext(t *testing.T, ca *cfgcert.CA, cn string) context.Context {
	t.Helper()
	cert, err := ca.GenerateClientCertificate(&cfgcert.ClientCertConfig{
		CommonName:   cn,
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)

	block, _ := pem.Decode(cert.CertificatePEM)
	require.NotNil(t, block, "PEM decode must succeed")
	x509Cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	p := &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates:  []*x509.Certificate{x509Cert},
				VerifiedChains:    [][]*x509.Certificate{{x509Cert}},
				HandshakeComplete: true,
			},
		},
	}
	return peer.NewContext(context.Background(), p)
}

// recvStream implements grpc.BidiStreamingServer for HandleGRPC recv loop tests.
// Recv returns msgs in order then io.EOF; if errOnRecv is set, Recv returns it
// immediately (simulating a non-EOF stream error).
type recvStream struct {
	msgs      []*transportpb.OsqueryQueryResponse
	idx       int
	errOnRecv error
	ctx       context.Context
}

func (s *recvStream) Recv() (*transportpb.OsqueryQueryResponse, error) {
	if s.errOnRecv != nil {
		return nil, s.errOnRecv
	}
	if s.idx >= len(s.msgs) {
		return nil, io.EOF
	}
	msg := s.msgs[s.idx]
	s.idx++
	return msg, nil
}
func (s *recvStream) Send(*transportpb.OsqueryQueryRequest) error { return nil }
func (s *recvStream) SetHeader(metadata.MD) error                 { return nil }
func (s *recvStream) SendHeader(metadata.MD) error                { return nil }
func (s *recvStream) SetTrailer(metadata.MD)                      {}
func (s *recvStream) Context() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}
func (s *recvStream) SendMsg(interface{}) error { return nil }
func (s *recvStream) RecvMsg(interface{}) error { return nil }

var _ grpc.BidiStreamingServer[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest] = (*recvStream)(nil)

// TestOsqueryHandler_HandleGRPC_RecvLoop_EOF verifies that HandleGRPC processes
// OsqueryQueryResponse frames from the steward and returns nil on clean EOF.
func TestOsqueryHandler_HandleGRPC_RecvLoop_EOF(t *testing.T) {
	ca := newTestCA(t)
	peerCtx := newMTLSContext(t, ca, "steward-test-recv-001")

	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream := &recvStream{
		msgs: []*transportpb.OsqueryQueryResponse{
			{
				StewardId: "steward-test-recv-001",
				RequestId: "nobody-waits",
				TableJson: []byte("not even JSON: nobody decodes it"),
			},
		},
		ctx: peerCtx,
	}

	err := h.HandleGRPC(stream)
	require.NoError(t, err, "HandleGRPC must return nil after an answer nobody waits for and EOF")
}

// TestOsqueryHandler_HandleGRPC_RecvLoop_NonEOFError verifies that HandleGRPC
// propagates a non-EOF error from Recv wrapped with "osquery stream recv".
// This exercises the error-propagation branch (handler.go ~line 182).
func TestOsqueryHandler_HandleGRPC_RecvLoop_NonEOFError(t *testing.T) {
	ca := newTestCA(t)
	peerCtx := newMTLSContext(t, ca, "steward-test-recv-002")

	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream := &recvStream{
		errOnRecv: fmt.Errorf("simulated stream interruption"),
		ctx:       peerCtx,
	}

	err := h.HandleGRPC(stream)
	require.Error(t, err, "HandleGRPC must propagate non-EOF recv errors")
	assert.Contains(t, err.Error(), "osquery stream recv",
		"non-EOF recv error must be wrapped with 'osquery stream recv'")
}

// ---------------------------------------------------------------------------
// QuerySteward controller-side dispatch tests (Issue #3569)
// ---------------------------------------------------------------------------

// loopbackStream is a real in-process bidi stream (not a mock — it has no
// expectations and no generated behaviour): Send publishes the controller's
// request on sent, and Recv delivers whatever the test publishes on incoming.
// Closing incoming ends the stream with io.EOF, the same way a steward
// disconnect does.
//
// registered is closed on the first Recv call. HandleGRPC registers the stream
// entry before entering its recv loop, so observing that close is a deterministic
// happens-after signal that QuerySteward can find the steward — no sleeps.
type loopbackStream struct {
	ctx      context.Context
	sent     chan *transportpb.OsqueryQueryRequest
	incoming chan *transportpb.OsqueryQueryResponse
	sendErr  error

	registered chan struct{}
	once       sync.Once
	closeOnce  sync.Once
}

// end closes the stream from the steward side; Recv then returns io.EOF, which is
// what HandleGRPC sees when a steward disconnects. Safe to call more than once.
func (s *loopbackStream) end() {
	s.closeOnce.Do(func() { close(s.incoming) })
}

func newLoopbackStream(ctx context.Context) *loopbackStream {
	return &loopbackStream{
		ctx:        ctx,
		sent:       make(chan *transportpb.OsqueryQueryRequest, 4),
		incoming:   make(chan *transportpb.OsqueryQueryResponse, 4),
		registered: make(chan struct{}),
	}
}

func (s *loopbackStream) Recv() (*transportpb.OsqueryQueryResponse, error) {
	s.once.Do(func() { close(s.registered) })
	resp, ok := <-s.incoming
	if !ok {
		return nil, io.EOF
	}
	return resp, nil
}

func (s *loopbackStream) Send(req *transportpb.OsqueryQueryRequest) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.sent <- req
	return nil
}

func (s *loopbackStream) SetHeader(metadata.MD) error  { return nil }
func (s *loopbackStream) SendHeader(metadata.MD) error { return nil }
func (s *loopbackStream) SetTrailer(metadata.MD)       {}
func (s *loopbackStream) Context() context.Context     { return s.ctx }
func (s *loopbackStream) SendMsg(interface{}) error    { return nil }
func (s *loopbackStream) RecvMsg(interface{}) error    { return nil }

var _ grpc.BidiStreamingServer[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest] = (*loopbackStream)(nil)

// startStewardStream runs HandleGRPC for stewardID on a loopback stream; see
// runStream.
func startStewardStream(t *testing.T, h *osquery.OsqueryHandler, stewardID string) (*loopbackStream, func()) {
	t.Helper()
	stream := newLoopbackStream(newMTLSContext(t, newTestCA(t), stewardID))
	return stream, runStream(t, h, stream)
}

// runStream runs HandleGRPC on stream and blocks until the stream is registered.
// The returned function ends the stream and waits for HandleGRPC to return.
func runStream(t *testing.T, h *osquery.OsqueryHandler, stream *loopbackStream) func() {
	t.Helper()
	errCh := make(chan error, 1)
	go func() { errCh <- h.HandleGRPC(stream) }()

	select {
	case <-stream.registered:
	case err := <-errCh:
		t.Fatalf("HandleGRPC returned before registering the stream: %v", err)
	}

	return func() {
		stream.end()
		select {
		case err := <-errCh:
			require.NoError(t, err, "HandleGRPC must return nil on clean stream end")
		case <-time.After(5 * time.Second):
			t.Fatal("HandleGRPC did not return after the stream ended")
		}
	}
}

// testQuery is a checked query for the tests.
func testQuery(t *testing.T) *osquerymodule.CheckedQuery {
	t.Helper()
	q, err := osquerymodule.CheckQuery("linux", []string{"os_version"}, "SELECT name FROM os_version")
	require.NoError(t, err)
	return q
}

// nextRequest returns the next request the controller sent on the stream.
func nextRequest(t *testing.T, s *loopbackStream) *transportpb.OsqueryQueryRequest {
	t.Helper()
	select {
	case req := <-s.sent:
		return req
	case <-time.After(10 * time.Second):
		t.Fatal("no request reached the steward")
		return nil
	}
}

func complete(req *transportpb.OsqueryQueryRequest, name string) *transportpb.OsqueryQueryResponse {
	return &transportpb.OsqueryQueryResponse{
		StewardId: req.GetStewardId(), RequestId: req.GetRequestId(),
		Outcome:   transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE,
		TableJson: tableOf(name),
	}
}

// tableOf returns encoded rows with the column name and these values.
func tableOf(values ...string) []byte {
	rows := make([][]string, len(values))
	for i, value := range values {
		rows[i] = []string{value}
	}
	return table([]string{"name"}, rows)
}

func table(columns []string, rows [][]string) []byte {
	data, err := json.Marshal(map[string]any{"columns": columns, "rows": rows})
	if err != nil {
		panic(err)
	}
	return data
}

type queryResult struct {
	answer *osquery.Answer
	err    error
}

// startQuery runs QuerySteward in the background.
func startQuery(ctx context.Context, t *testing.T, h *osquery.OsqueryHandler, stewardID string) <-chan queryResult {
	t.Helper()
	return startBudgetQuery(ctx, t, h, stewardID, nil)
}

func startBudgetQuery(ctx context.Context, t *testing.T, h *osquery.OsqueryHandler, stewardID string, budget *osquery.Budget) <-chan queryResult {
	t.Helper()
	q := testQuery(t)
	done := make(chan queryResult, 1)
	go func() {
		a, err := h.QuerySteward(ctx, stewardID, q, nil, budget)
		done <- queryResult{a, err}
	}()
	return done
}

func wait(t *testing.T, done <-chan queryResult) queryResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(15 * time.Second):
		t.Fatal("QuerySteward did not return")
		return queryResult{}
	}
}

func TestQuerySteward_SendsTheCheckedQueryAndReturnsTheRows(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()

	done := startQuery(context.Background(), t, h, "steward-1")
	req := nextRequest(t, stream)
	assert.Equal(t, "steward-1", req.GetStewardId())
	assert.Equal(t, testQuery(t).SQL(), req.GetSql())
	assert.Equal(t, []string{"os_version"}, req.GetTables())
	assert.NotEmpty(t, req.GetRequestId())
	stream.incoming <- complete(req, "a")

	r := wait(t, done)
	require.NoError(t, r.err)
	assert.Equal(t, &osquery.Answer{Columns: []string{"name"}, Rows: [][]string{{"a"}}}, r.answer)
}

func TestQuerySteward_WithoutStreamOrQuery(t *testing.T) {
	h := osquery.NewOsqueryHandler(nil)
	_, err := h.QuerySteward(context.Background(), "nobody", testQuery(t), nil, nil)
	assert.ErrorIs(t, err, osquery.ErrStewardNotConnected)
	for _, q := range []*osquerymodule.CheckedQuery{nil, {}} {
		_, err = h.QuerySteward(context.Background(), "nobody", q, nil, nil)
		assert.ErrorContains(t, err, "no checked query")
	}
}

// TestQuerySteward_AnswersFindTheirQuery runs two queries on one stream and
// answers them in the other order.
func TestQuerySteward_AnswersFindTheirQuery(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()

	first := startQuery(context.Background(), t, h, "steward-1")
	firstReq := nextRequest(t, stream)
	second := startQuery(context.Background(), t, h, "steward-1")
	secondReq := nextRequest(t, stream)
	require.NotEqual(t, firstReq.GetRequestId(), secondReq.GetRequestId())

	stream.incoming <- complete(secondReq, "second")
	stream.incoming <- complete(firstReq, "first")
	assert.Equal(t, "second", wait(t, second).answer.Rows[0][0])
	assert.Equal(t, "first", wait(t, first).answer.Rows[0][0])
}

// TestQuerySteward_WrongAnswersReachNobody sends an answer in the name of another
// steward, one with an unknown request id and a second one for the same request.
func TestQuerySteward_WrongAnswersReachNobody(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()

	done := startQuery(context.Background(), t, h, "steward-1")
	req := nextRequest(t, stream)
	foreign := complete(req, "foreign")
	foreign.StewardId = "steward-2"
	unknown := complete(req, "unknown")
	unknown.RequestId = "other"
	stream.incoming <- foreign
	stream.incoming <- unknown
	stream.incoming <- complete(req, "right")
	stream.incoming <- complete(req, "again")

	r := wait(t, done)
	require.NoError(t, r.err)
	assert.Equal(t, "right", r.answer.Rows[0][0])

	next := startQuery(context.Background(), t, h, "steward-1")
	stream.incoming <- complete(nextRequest(t, stream), "next")
	assert.Equal(t, "next", wait(t, next).answer.Rows[0][0])
}

func TestQuerySteward_LateAnswerReachesNobody(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	h.SetAnswerTimeout(50 * time.Millisecond)
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()

	late := startQuery(context.Background(), t, h, "steward-1")
	lateReq := nextRequest(t, stream)
	assert.ErrorIs(t, wait(t, late).err, osquery.ErrNoAnswerInTime)
	assert.Zero(t, h.PendingQueries("steward-1"), "a query that ended must not stay in the list")

	h.SetAnswerTimeout(10 * time.Second)
	next := startQuery(context.Background(), t, h, "steward-1")
	nextReq := nextRequest(t, stream)
	stream.incoming <- complete(lateReq, "late")
	stream.incoming <- complete(nextReq, "next")
	assert.Equal(t, "next", wait(t, next).answer.Rows[0][0])
}

func TestQuerySteward_EndOfTheCaller(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()

	ctx, cancel := context.WithCancel(context.Background())
	done := startQuery(ctx, t, h, "steward-1")
	nextRequest(t, stream)
	cancel()
	assert.ErrorIs(t, wait(t, done).err, context.Canceled)
}

// TestQuerySteward_StewardThatDoesNotRead proves that a blocked Send holds up
// neither its caller nor the next one past the time limit.
func TestQuerySteward_StewardThatDoesNotRead(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	h.SetAnswerTimeout(50 * time.Millisecond)
	stream := newLoopbackStream(newMTLSContext(t, newTestCA(t), "steward-1"))
	stream.sent = make(chan *transportpb.OsqueryQueryRequest) // nobody reads it
	defer runStream(t, h, stream)()

	for range 2 {
		assert.ErrorIs(t, wait(t, startQuery(context.Background(), t, h, "steward-1")).err, osquery.ErrNoAnswerInTime)
	}
	<-stream.sent // lets the blocked call end
}

func TestQuerySteward_StewardDisconnects(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")

	done := startQuery(context.Background(), t, h, "steward-1")
	nextRequest(t, stream)
	stop()
	assert.ErrorIs(t, wait(t, done).err, osquery.ErrStewardDisconnected)
	_, err := h.QuerySteward(context.Background(), "steward-1", testQuery(t), nil, nil)
	assert.ErrorIs(t, err, osquery.ErrStewardNotConnected)
}

// TestHandleGRPC_NewerStreamReplacesTheOldOne reconnects while the old stream is
// still open: its query ends, the old call ends, and the end of the old call does
// not remove the new stream.
func TestHandleGRPC_NewerStreamReplacesTheOldOne(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	ca := newTestCA(t)
	oldStream := newLoopbackStream(newMTLSContext(t, ca, "steward-1"))
	oldEnded := make(chan error, 1)
	go func() { oldEnded <- h.HandleGRPC(oldStream) }()
	<-oldStream.registered
	done := startQuery(context.Background(), t, h, "steward-1")
	nextRequest(t, oldStream)

	newStream := newLoopbackStream(newMTLSContext(t, ca, "steward-1"))
	defer runStream(t, h, newStream)()

	assert.ErrorIs(t, wait(t, done).err, osquery.ErrStewardDisconnected)
	select {
	case err := <-oldEnded:
		assert.Equal(t, codes.Aborted, status.Code(err))
	case <-time.After(10 * time.Second):
		t.Fatal("the old stream was not ended")
	}
	oldStream.end()

	next := startQuery(context.Background(), t, h, "steward-1")
	newStream.incoming <- complete(nextRequest(t, newStream), "new")
	r := wait(t, next)
	require.NoError(t, r.err)
	assert.Equal(t, "new", r.answer.Rows[0][0])
}

// TestHandleGRPC_EndsWithItsContext has a stream whose Recv never ends, as after the
// revocation of the certificate: only the context that the handler sees ends.
func TestHandleGRPC_EndsWithItsContext(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	ctx, cancel := context.WithCancel(newMTLSContext(t, newTestCA(t), "steward-1"))
	stream := newLoopbackStream(ctx)
	defer stream.end()
	ended := make(chan error, 1)
	go func() { ended <- h.HandleGRPC(stream) }()
	<-stream.registered
	done := startQuery(context.Background(), t, h, "steward-1")
	nextRequest(t, stream)

	cancel()
	select {
	case err := <-ended:
		assert.Equal(t, codes.Canceled, status.Code(err))
	case <-time.After(10 * time.Second):
		t.Fatal("the call goes on after the end of its context")
	}
	assert.ErrorIs(t, wait(t, done).err, osquery.ErrStewardDisconnected)
	_, err := h.QuerySteward(context.Background(), "steward-1", testQuery(t), nil, nil)
	assert.ErrorIs(t, err, osquery.ErrStewardNotConnected)
}

func TestQuerySteward_SendFailure(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream := newLoopbackStream(newMTLSContext(t, newTestCA(t), "steward-1"))
	stream.sendErr = fmt.Errorf("simulated transport failure")
	defer runStream(t, h, stream)()
	_, err := h.QuerySteward(context.Background(), "steward-1", testQuery(t), nil, nil)
	assert.ErrorIs(t, err, osquery.ErrStewardDisconnected)
	assert.NotContains(t, err.Error(), stream.sendErr.Error(), "the text of the transport stays on the controller")
}

// TestQuerySteward_Outcomes covers what each answer of a steward becomes.
func TestQuerySteward_Outcomes(t *testing.T) {
	const (
		complete    = transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE
		partial     = transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL
		refused     = transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED
		failed      = transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED
		busy        = transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY
		unavailable = transportpb.OsqueryOutcome_OSQUERY_OUTCOME_UNAVAILABLE
	)
	one := tableOf("1")
	tests := []struct {
		name    string
		resp    *transportpb.OsqueryQueryResponse
		wantErr error
		check   func(t *testing.T, r queryResult)
	}{
		{"complete without rows", &transportpb.OsqueryQueryResponse{Outcome: complete, TableJson: tableOf()}, nil,
			func(t *testing.T, r queryResult) {
				assert.Empty(t, r.answer.Rows)
				assert.False(t, r.answer.Partial)
			}},
		{"partial", &transportpb.OsqueryQueryResponse{Outcome: partial, Reason: "row\nlimit", TableJson: one}, nil,
			func(t *testing.T, r queryResult) {
				assert.Equal(t, &osquery.Answer{Columns: []string{"name"}, Rows: [][]string{{"1"}}, Partial: true, Reason: "row_limit"}, r.answer)
			}},
		{"complete without a table", &transportpb.OsqueryQueryResponse{Outcome: complete}, osquery.ErrMalformedAnswer, nil},
		{"partial with rows of unlike length", &transportpb.OsqueryQueryResponse{
			Outcome: partial, TableJson: table([]string{"a", "b"}, [][]string{{"1", "2"}, {"3"}})}, osquery.ErrMalformedAnswer, nil},
		{"complete with too many rows", &transportpb.OsqueryQueryResponse{
			Outcome: complete, TableJson: tableOf(make([]string, osquerymodule.MaxAnswerRows+1)...)}, osquery.ErrMalformedAnswer, nil},
		{"refused with a reason", &transportpb.OsqueryQueryResponse{Outcome: refused, Reason: "no\nway", TableJson: one}, osquery.ErrRefused,
			func(t *testing.T, r queryResult) { assert.Contains(t, r.err.Error(), ": no_way") }},
		{"failed", &transportpb.OsqueryQueryResponse{Outcome: failed}, osquery.ErrQueryFailed, nil},
		{"busy", &transportpb.OsqueryQueryResponse{Outcome: busy}, osquery.ErrStewardBusy, nil},
		{"unavailable", &transportpb.OsqueryQueryResponse{Outcome: unavailable}, osquery.ErrUnavailable, nil},
		{"unspecified", &transportpb.OsqueryQueryResponse{TableJson: one}, osquery.ErrUnknownOutcome, nil},
		{"unknown", &transportpb.OsqueryQueryResponse{Outcome: 99}, osquery.ErrUnknownOutcome, nil},
	}
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			done := startQuery(context.Background(), t, h, "steward-1")
			req := nextRequest(t, stream)
			tt.resp.StewardId, tt.resp.RequestId = req.GetStewardId(), req.GetRequestId()
			stream.incoming <- tt.resp
			r := wait(t, done)
			if tt.wantErr != nil {
				assert.ErrorIs(t, r.err, tt.wantErr)
				assert.Nil(t, r.answer)
			} else {
				require.NoError(t, r.err)
			}
			if tt.check != nil {
				tt.check(t, r)
			}
		})
	}
}

// TestQuerySteward_TwoStewards runs queries on two stewards at once.
func TestQuerySteward_TwoStewards(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	done := map[string]<-chan queryResult{}
	for _, id := range []string{"steward-1", "steward-2"} {
		stream, stop := startStewardStream(t, h, id)
		defer stop()
		done[id] = startQuery(context.Background(), t, h, id)
		go func() {
			req := <-stream.sent
			stream.incoming <- complete(req, req.GetStewardId())
		}()
	}
	for id, d := range done {
		r := wait(t, d)
		require.NoError(t, r.err)
		assert.Equal(t, id, r.answer.Rows[0][0])
	}
}

// answerWith runs one query on the stream of steward-1, answers it with data and
// returns the result.
func answerWith(t *testing.T, h *osquery.OsqueryHandler, stream *loopbackStream, budget *osquery.Budget, data []byte) queryResult {
	t.Helper()
	done := startBudgetQuery(context.Background(), t, h, "steward-1", budget)
	resp := complete(nextRequest(t, stream), "")
	resp.TableJson = data
	stream.incoming <- resp
	return wait(t, done)
}

// TestQuerySteward_BudgetOfAQuestion proves that the queries of one question share
// its limit, and that what no longer fits makes the answer partial.
func TestQuerySteward_BudgetOfAQuestion(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()
	size := osquery.RowBytes([]string{"name"}, []string{"1"})
	budget := osquery.SpentBudget(3*size + 1)

	r := answerWith(t, h, stream, budget, tableOf("1", "2"))
	require.NoError(t, r.err)
	assert.False(t, r.answer.Partial)
	assert.Len(t, r.answer.Rows, 2)

	r = answerWith(t, h, stream, budget, table([]string{"name"}, [][]string{{"3"}, {"4", "too long"}}))
	assert.ErrorIs(t, r.err, osquery.ErrMalformedAnswer)
	assert.Equal(t, size+1, budget.Left(), "an answer that is refused takes nothing")

	r = answerWith(t, h, stream, budget, tableOf("3", "4"))
	require.NoError(t, r.err)
	assert.Equal(t, [][]string{{"3"}}, r.answer.Rows, "the rows that fit stay")
	assert.True(t, r.answer.Partial)
	assert.Contains(t, r.answer.Reason, "32 MiB for all devices of the whole question")

	r = answerWith(t, h, stream, budget, tableOf())
	require.NoError(t, r.err)
	assert.False(t, r.answer.Partial, "an answer without rows fits always")
	assert.EqualValues(t, 32<<20, osquery.NewBudget().Left())
}

// TestQuerySteward_OneStewardCannotTakeTheWholeBudget has short values under long
// names, which grow the most from the message to the answer of the API.
func TestQuerySteward_OneStewardCannotTakeTheWholeBudget(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()
	columns := make([]string, 256)
	for i := range columns {
		columns[i] = fmt.Sprintf("%0128d", i)
	}
	rows := make([][]string, 1000)
	for i := range rows {
		rows[i] = make([]string, len(columns))
	}
	budget := osquery.NewBudget()
	r := answerWith(t, h, stream, budget, table(columns, rows))
	require.NoError(t, r.err)
	assert.True(t, r.answer.Partial)
	assert.Contains(t, r.answer.Reason, "8 MiB for one device")
	assert.NotEmpty(t, r.answer.Rows)
	assert.GreaterOrEqual(t, budget.Left(), int64(osquery.QuestionBytes-osquery.StewardBytes))
}

// TestQuerySteward_RowsThatAreLeftOutTakeNoBudget has devices that send many versions in
// no order, which the controller counts and does not show, and then one with a match.
func TestQuerySteward_RowsThatAreLeftOutTakeNoBudget(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()
	q, err := osquery.NewQuestion("software", []osquery.Filter{{Column: "version", Op: osquery.OpGreater, Value: "100"}})
	require.NoError(t, err)
	columns := []string{"name", "version"}
	rows := slices.Repeat([][]string{{"package", "1:2.30-1ubuntu4"}, {"package", "100"}}, 1000)
	budget := q.NewBudget()

	r := answerWith(t, h, stream, budget, table(columns, rows))
	require.NoError(t, r.err)
	assert.False(t, r.answer.Partial)
	assert.EqualValues(t, osquery.QuestionBytes, budget.Left())
	var device osquery.DeviceAnswer
	device.SetLive(q, r.answer, nil, time.Now())
	assert.Empty(t, device.Rows.Rows)
	assert.Equal(t, 1000, device.NotCompared)

	match := []string{"package", "200.1"}
	r = answerWith(t, h, stream, budget, table(columns, [][]string{match}))
	require.NoError(t, r.err)
	assert.Equal(t, [][]string{match}, r.answer.Rows)
	assert.EqualValues(t, osquery.QuestionBytes-osquery.RowBytes(columns, match), budget.Left())
}

// TestRowBytes compares the size with the JSON of the same row.
func TestRowBytes(t *testing.T) {
	row := map[string]string{"a": "<&>\"\\\x01", "name": "plain é", "none": ""}
	data, err := json.Marshal(row)
	require.NoError(t, err)
	got := osquery.RowBytes([]string{"a", "name", "none"}, []string{row["a"], row["name"], row["none"]})
	assert.Equal(t, int64(len(data)+2), got, "with the comma after the row and one after its last value")
}

func TestQuerySteward_RiskyTablesNeedOpenings(t *testing.T) {
	h := osquery.NewOsqueryHandler(nil)
	stream, stop := startStewardStream(t, h, "steward-1")
	defer stop()
	q, err := osquerymodule.CheckQuery("linux", []string{"file", "uptime"}, "SELECT 1 FROM file, uptime", "file")
	require.NoError(t, err)

	for _, openings := range []*osquery.Openings{nil, {}, {Tables: []*transportpb.OsqueryTableOpening{{Table: "hash"}}}} {
		_, err = h.QuerySteward(context.Background(), "steward-1", q, openings, nil)
		assert.ErrorIs(t, err, osquery.ErrTableNotOpened)
	}
	assert.Empty(t, stream.sent, "nothing is sent")

	expires := time.Date(2026, 3, 1, 10, 0, 0, 0, time.FixedZone("x", 3600))
	tables := osquery.NewRawTableList([]string{"file", "hash", "uptime"}, []osquery.GrantedOpening{
		{QuerySetID: "set-1", TenantID: "root/a", QuerySetOpening: business.QuerySetOpening{Table: "file", Nonce: "n",
			ExpiresAt: expires, CredentialID: []byte{1}, AuthenticatorData: []byte{2}, ClientDataJSON: []byte{3}, Signature: []byte{4}}},
		{QuerySetID: "set-1", TenantID: "root/a", QuerySetOpening: business.QuerySetOpening{Table: "hash"}},
	})
	checks, _, err := osquery.CheckRaw("SELECT 1 FROM file, uptime", []osquery.RawTarget{{Platform: "linux", Tables: tables}})
	require.NoError(t, err)
	require.NotNil(t, checks[0].Openings)
	openings := checks[0].Openings.WithManifest("manifest")
	done := make(chan queryResult, 1)
	go func() {
		a, err := h.QuerySteward(context.Background(), "steward-1", q, openings, nil)
		done <- queryResult{a, err}
	}()
	req := nextRequest(t, stream)
	assert.Equal(t, "manifest", req.GetSignerManifest())
	require.Len(t, req.GetOpenings(), 1)
	got := req.GetOpenings()[0]
	assert.Equal(t, "file", got.GetTable())
	assert.Equal(t, "set-1", got.GetQuerySetId())
	assert.Equal(t, "root/a", got.GetTenantId())
	assert.Equal(t, "n", got.GetNonce())
	assert.Equal(t, "2026-03-01T09:00:00Z", got.GetExpiresAt())
	assert.Equal(t, []byte{1}, got.GetCredentialId())
	assert.Equal(t, []byte{2}, got.GetAuthenticatorData())
	assert.Equal(t, []byte{3}, got.GetClientDataJson())
	assert.Equal(t, []byte{4}, got.GetSignature())
	stream.incoming <- complete(req, "a")
	require.NoError(t, wait(t, done).err)
}
