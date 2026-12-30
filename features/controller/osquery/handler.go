// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package osquery is the controller side of live queries. The controller sends a
// query to a steward and never runs osquery itself.
//
// A steward opens the OsqueryQuery stream and keeps it open. HandleGRPC holds it,
// and QuerySteward sends a query over it and waits for the answer with the same
// request id. QuerySteward takes only a query that passed
// features/modules/extended/osquery.CheckQuery. The steward checks it again.
//
// What a steward sends is untrusted: answers for another steward or without a
// waiting query are dropped and never decoded, an answer in a wrong form is refused,
// the rows of one question have a limit over all stewards (Budget), and reasons are
// cleaned.
package osquery

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
)

// answerTimeout bounds one query from the request to the answer. The steward
// answers within 9 seconds.
const answerTimeout = 10 * time.Second

// Errors of QuerySteward, for errors.Is. The text of an error that comes from an
// answer ends with the cleaned reason of the steward.
var (
	// ErrStewardNotConnected means the steward has no open OsqueryQuery stream on
	// this controller node. Nothing was sent.
	ErrStewardNotConnected = errors.New("osquery: steward not connected to osquery stream")
	// ErrTableNotOpened means the query reads a risky table and no opening for it
	// was given. Nothing was sent.
	ErrTableNotOpened = errors.New("osquery: risky table without an opening")
	// ErrStewardDisconnected means the stream ended before the answer came.
	ErrStewardDisconnected = errors.New("osquery: steward disconnected during query")
	// ErrNoAnswerInTime means the steward did not answer within the time limit.
	ErrNoAnswerInTime = errors.New("osquery: no answer in time")
	// ErrRefused means the steward's own check refused the query.
	ErrRefused = errors.New("osquery: steward refused the query")
	// ErrQueryFailed means the query failed on the steward, was stopped there or
	// did not start.
	ErrQueryFailed = errors.New("osquery: query failed on the steward")
	// ErrStewardBusy means the steward runs another query or reached its limit of
	// queries per minute.
	ErrStewardBusy = errors.New("osquery: steward is busy")
	// ErrUnavailable means the steward has no osquery that it may run.
	ErrUnavailable = errors.New("osquery: not available on the steward")
	// ErrUnknownOutcome means the answer has no outcome this controller knows.
	ErrUnknownOutcome = errors.New("osquery: steward sent an answer without a known outcome")
	// ErrMalformedAnswer means the rows of the answer break the rules of their form.
	ErrMalformedAnswer = osquerymodule.ErrMalformedTable
)

// outcomeErrors maps the outcomes without rows to their errors.
var outcomeErrors = map[transportpb.OsqueryOutcome]error{
	transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED:     ErrRefused,
	transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED:      ErrQueryFailed,
	transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY:        ErrStewardBusy,
	transportpb.OsqueryOutcome_OSQUERY_OUTCOME_UNAVAILABLE: ErrUnavailable,
}

// Answer is the result of a query that ran.
type Answer struct {
	// Columns names the values of every row, in their order.
	Columns []string
	Rows    [][]string
	// Partial is true when a limit cut the rows off. Reason says which.
	Partial bool
	Reason  string
}

type serverStream = grpc.BidiStreamingServer[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest]

// stewardStream is the open stream of one steward.
type stewardStream struct {
	stream serverStream
	// turn is held by the one sender. A channel, so that waiting for it can end.
	turn chan struct{}
	// done is closed when the stream ended or a newer one replaced it.
	done chan struct{}
	end  sync.Once

	mu      sync.Mutex
	pending map[string]chan *transportpb.OsqueryQueryResponse // by request id
}

func newStewardStream(stream serverStream) *stewardStream {
	return &stewardStream{
		stream: stream, turn: make(chan struct{}, 1), done: make(chan struct{}),
		pending: map[string]chan *transportpb.OsqueryQueryResponse{},
	}
}

// finish releases everyone who waits on the stream.
func (s *stewardStream) finish() { s.end.Do(func() { close(s.done) }) }

// expect returns the channel that gets the answer with the request id.
func (s *stewardStream) expect(id string) <-chan *transportpb.OsqueryQueryResponse {
	answer := make(chan *transportpb.OsqueryQueryResponse, 1)
	s.mu.Lock()
	s.pending[id] = answer
	s.mu.Unlock()
	return answer
}

// take removes and returns the channel that waits for the request id, or nil.
func (s *stewardStream) take(id string) chan<- *transportpb.OsqueryQueryResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	answer := s.pending[id]
	delete(s.pending, id)
	return answer
}

// send sends req when no other request is being sent. A steward that does not
// read blocks Send, so the caller waits only until ctx ends. The blocked call
// keeps the turn, so there is never more than one.
func (s *stewardStream) send(ctx context.Context, req *transportpb.OsqueryQueryRequest) error {
	select {
	case s.turn <- struct{}{}:
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-s.done:
		return ErrStewardDisconnected
	}
	sent := make(chan error, 1)
	go func() {
		defer func() { <-s.turn }()
		sent <- s.stream.Send(req)
	}()
	select {
	case err := <-sent:
		if err != nil {
			return fmt.Errorf("osquery: sending request to steward: %w", err)
		}
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-s.done:
		return ErrStewardDisconnected
	}
}

// OsqueryHandler holds the open OsqueryQuery streams of the connected stewards
// and sends queries over them.
type OsqueryHandler struct {
	logger logging.Logger

	// streams holds the current stream of each steward by its ID.
	streamsMu sync.RWMutex
	streams   map[string]*stewardStream

	// lockdown, when set, gates QuerySteward: a locked-down steward is queried
	// only when ctx carries the operator-origin marker (Issue #5666).
	lockdown controlplaneInterfaces.LockdownChecker

	// answerTimeout is the constant of the same name. Only tests change it.
	answerTimeout time.Duration
}

// WithLockdown wires the lockdown predicate used by QuerySteward.
func (h *OsqueryHandler) WithLockdown(c controlplaneInterfaces.LockdownChecker) *OsqueryHandler {
	h.lockdown = c
	return h
}

// NewOsqueryHandler returns an OsqueryHandler with no connected steward.
func NewOsqueryHandler(logger logging.Logger) *OsqueryHandler {
	if logger == nil {
		logger = logging.NewNoopLogger()
	}
	return &OsqueryHandler{logger: logger, streams: make(map[string]*stewardStream), answerTimeout: answerTimeout}
}

// HandleGRPC holds the OsqueryQuery stream a steward opened until it ends. The
// steward is the mTLS peer. A newer stream of the same steward replaces this one:
// its waiting queries end as disconnected and it is closed.
func (h *OsqueryHandler) HandleGRPC(stream serverStream) error {
	stewardID, err := extractMTLSPeerID(stream.Context())
	if err != nil {
		return err
	}
	s := newStewardStream(stream)
	h.register(stewardID, s)
	defer h.unregister(stewardID, s)

	ended := make(chan error, 1)
	go func() { ended <- h.receive(stewardID, s) }()
	select {
	case err := <-ended:
		return err
	case <-s.done:
		// The end of this call ends the stream, and with it the receiver.
		return status.Error(codes.Aborted, "replaced by a newer stream of this steward")
	case <-stream.Context().Done():
		// The admission check of the server cancels this context when it ends the call.
		// It lies above the one Recv reads, so it can end first.
		return status.FromContextError(stream.Context().Err()).Err()
	}
}

func (h *OsqueryHandler) register(stewardID string, s *stewardStream) {
	h.streamsMu.Lock()
	old := h.streams[stewardID]
	h.streams[stewardID] = s
	h.streamsMu.Unlock()
	if old != nil {
		old.finish()
	}
	h.logger.Debug("osquery stream opened", "steward_id", logging.SanitizeLogValue(stewardID), "replaced", old != nil)
}

// unregister removes s, but not a newer stream that took its place.
func (h *OsqueryHandler) unregister(stewardID string, s *stewardStream) {
	h.streamsMu.Lock()
	if h.streams[stewardID] == s {
		delete(h.streams, stewardID)
	}
	h.streamsMu.Unlock()
	s.finish()
	h.logger.Debug("osquery stream closed", "steward_id", logging.SanitizeLogValue(stewardID))
}

// receive hands each answer to the query that waits for it, until the stream ends.
func (h *OsqueryHandler) receive(stewardID string, s *stewardStream) error {
	for {
		resp, err := s.stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("osquery stream recv: %w", err)
		}
		if resp.GetStewardId() != stewardID {
			h.logger.Warn("Dropped an osquery answer in the name of another steward",
				"steward_id", logging.SanitizeLogValue(stewardID))
			continue
		}
		if answer := s.take(resp.GetRequestId()); answer != nil {
			answer <- resp
			continue
		}
		h.logger.Debug("Dropped an osquery answer that no query waits for",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"request_id", logging.SanitizeLogValue(resp.GetRequestId()))
	}
}

// Openings is what shows a steward that a person opened the risky tables of a
// query. A nil Openings shows none.
type Openings struct {
	Tables []*transportpb.OsqueryTableOpening
	// SignerManifest is the signed roster of the credentials that may open a table.
	SignerManifest string
}

// NewOpenings builds the wire form of the stored openings of the set for exactly
// the given tables. A table without a stored opening gets none. It returns nil
// when there is no opening.
func NewOpenings(set *business.QuerySet, tables []string, signerManifest string) *Openings {
	openings := &Openings{SignerManifest: signerManifest}
	for _, table := range tables {
		stored := set.Opening(table)
		if stored == nil {
			continue
		}
		openings.Tables = append(openings.Tables, &transportpb.OsqueryTableOpening{
			Table: stored.Table, QuerySetId: set.ID, TenantId: set.TenantID, Nonce: stored.Nonce,
			ExpiresAt: stored.ExpiresAt.UTC().Format(time.RFC3339), CredentialId: stored.CredentialID,
			AuthenticatorData: stored.AuthenticatorData, ClientDataJson: stored.ClientDataJSON,
			Signature: stored.Signature,
		})
	}
	if len(openings.Tables) == 0 {
		return nil
	}
	return openings
}

// unopened returns the first risky table of q that openings does not hold.
func unopened(q *osquerymodule.CheckedQuery, openings *Openings) (string, bool) {
	for _, table := range q.RiskyTables() {
		if openings == nil || !slices.ContainsFunc(openings.Tables, func(o *transportpb.OsqueryTableOpening) bool {
			return o.GetTable() == table
		}) {
			return table, true
		}
	}
	return "", false
}

// QuerySteward runs q on a connected steward and returns its answer. openings
// must hold one for each risky table of q; without it nothing is sent. The answer
// must come within answerTimeout. A query that gave no rows because the steward
// refused it, failed, was busy or has no osquery is an error.
//
// The queries of one question share its budget. Rows that no longer fit are left out,
// and the answer is partial. A nil budget is one of its own for this query.
func (h *OsqueryHandler) QuerySteward(ctx context.Context, stewardID string, q *osquerymodule.CheckedQuery, openings *Openings, budget *Budget) (*Answer, error) {
	if err := h.maySend(ctx, stewardID, q, openings); err != nil {
		return nil, err
	}
	h.streamsMu.RLock()
	s := h.streams[stewardID]
	h.streamsMu.RUnlock()
	if s == nil {
		return nil, ErrStewardNotConnected
	}
	ctx, cancel := context.WithTimeoutCause(ctx, h.answerTimeout, ErrNoAnswerInTime)
	defer cancel()

	id := rand.Text()
	answer := s.expect(id)
	defer s.take(id)
	req := &transportpb.OsqueryQueryRequest{StewardId: stewardID, RequestId: id, Sql: q.SQL(), Tables: q.Tables()}
	openings.addTo(req)
	if err := s.send(ctx, req); err != nil {
		return nil, err
	}
	select {
	case resp := <-answer:
		return newAnswer(resp, budget)
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-s.done:
		return nil, ErrStewardDisconnected
	}
}

// maySend refuses a query that is not sent to the steward: under a lockdown, without a
// checked query, or with a risky table that has no opening.
func (h *OsqueryHandler) maySend(ctx context.Context, stewardID string, q *osquerymodule.CheckedQuery, openings *Openings) error {
	if err := controlplaneInterfaces.CheckControllerRequest(ctx, h.lockdown, stewardID); err != nil {
		return err
	}
	if q == nil || q.SQL() == "" {
		return errors.New("osquery: no checked query")
	}
	if table, missing := unopened(q, openings); missing {
		return fmt.Errorf("%w: %s", ErrTableNotOpened, table)
	}
	return nil
}

// addTo puts the openings and their roster into req.
func (o *Openings) addTo(req *transportpb.OsqueryQueryRequest) {
	if o != nil && len(o.Tables) > 0 {
		req.Openings, req.SignerManifest = o.Tables, o.SignerManifest
	}
}

// newAnswer checks what a steward sent. Its rows are decoded only here, so an answer
// that no query waits for costs nothing.
func newAnswer(resp *transportpb.OsqueryQueryResponse, budget *Budget) (*Answer, error) {
	reason := logging.SanitizeLogValue(resp.GetReason()) // also cuts a long text
	partial := resp.GetOutcome() == transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL
	if !partial && resp.GetOutcome() != transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE {
		return nil, outcomeError(resp.GetOutcome(), reason)
	}
	if budget == nil {
		budget = NewBudget()
	}
	taken := &share{budget: budget}
	table, err := osquerymodule.DecodeTable(resp.GetTableJson(), taken.keep)
	if err != nil {
		taken.drop()
		return nil, err
	}
	a := &Answer{Columns: table.Columns, Rows: table.Rows, Partial: partial}
	switch {
	case taken.full != "":
		a.Partial, a.Reason = true, "the controller cut the answer: "+taken.full
	case partial:
		a.Reason = reason
	}
	return a, nil
}

// outcomeError returns the error for an outcome without rows.
func outcomeError(outcome transportpb.OsqueryOutcome, reason string) error {
	err, known := outcomeErrors[outcome]
	switch {
	case !known:
		return ErrUnknownOutcome
	case reason == "":
		return err
	}
	return fmt.Errorf("%w: %s", err, reason)
}

// extractMTLSPeerID extracts the steward ID from the mTLS peer certificate in ctx.
// Returns Unauthenticated if the peer is absent, non-TLS, or has an empty CN.
func extractMTLSPeerID(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "mTLS certificate required")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "mTLS certificate required")
	}
	id, err := quictransport.PeerStewardID(tlsInfo.State)
	if err != nil || id == "" {
		return "", status.Error(codes.Unauthenticated, "mTLS certificate required")
	}
	return id, nil
}
