// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
)

// This file is the steward side of live queries. The steward opens the
// OsqueryQuery stream and answers each request on it. It trusts nothing in a
// request: it checks the address, the query and the installed osquery itself.

const (
	// maxOsqueryRequestID bounds the request id in bytes.
	maxOsqueryRequestID = 128
	// osqueryQueriesPerMinute is the budget of one steward, whoever asks.
	osqueryQueriesPerMinute = 30
	// osqueryRequestsPerMinute bounds all requests, also the refused ones. One more
	// ends the stream.
	osqueryRequestsPerMinute = 120
	// osqueryRequestTime bounds a request from its receipt to its answer. The
	// controller waits 10 seconds.
	osqueryRequestTime = 9 * time.Second
	// maxLoggedTables bounds the table names of one log line.
	maxLoggedTables = 8
	// maxTableOpenings bounds the openings of risky tables in one request: a query reads
	// at most four tables.
	maxTableOpenings = 4
	// maxShownTable bounds a table name in the text of a refusal, in characters.
	maxShownTable = 64
	// osqueryStreamStable is how long a stream must live to count as good: the
	// back-off starts again after it.
	osqueryStreamStable = 30 * time.Second
	// slowestAttempt is an attempt number with the longest back-off.
	slowestAttempt = 6
)

// errOsqueryFlood ends a stream with too many requests.
var errOsqueryFlood = errors.New("more than 120 live query requests in a minute")

// osqueryRunFunc runs one checked query. In production it is Runner.Run.
type osqueryRunFunc func(ctx context.Context, q *osquerymodule.CheckedQuery) (*osquerymodule.Result, error)

type osqueryStreamConfig struct {
	// clientSource returns the gRPC client of the control connection. It is asked
	// at every attempt, because a reconnect replaces the connection.
	clientSource func() transportpb.StewardTransportClient
	stewardID    string
	run          osqueryRunFunc
	// verifyOpening checks that a person opened a risky table. signerManifest is the
	// signed roster of the request. Without it every opening is refused.
	verifyOpening func(o *transportpb.OsqueryTableOpening, signerManifest string) error
	logger        logging.Logger
	onPanic       func(component string)
	// onClean is called after a query that did not panic.
	onClean func()
	// cleanUp, when set, runs once before the first stream is opened.
	cleanUp func() error
}

// osqueryStream keeps one OsqueryQuery stream open until close.
type osqueryStream struct {
	osqueryStreamConfig
	cancel context.CancelFunc
	done   chan struct{}

	// running is true while a query runs or its answer waits to be sent.
	running atomic.Bool
	// The goroutine of the loop owns these.
	queries      minuteBudget
	requests     minuteBudget
	lasted       time.Duration // how long the last stream lived
	toldTooOld   bool
	stableStream time.Duration
	// requestTime is osqueryRequestTime. Only tests change it.
	requestTime time.Duration
}

func newOsqueryStream(cfg osqueryStreamConfig) *osqueryStream {
	return &osqueryStream{
		osqueryStreamConfig: cfg,
		done:                make(chan struct{}),
		queries:             minuteBudget{most: osqueryQueriesPerMinute},
		requests:            minuteBudget{most: osqueryRequestsPerMinute},
		stableStream:        osqueryStreamStable,
		requestTime:         osqueryRequestTime,
	}
}

// startOsqueryStream opens the stream in the background. To end it and a running
// query, call cancel; done is closed when both are gone.
func startOsqueryStream(cfg osqueryStreamConfig) *osqueryStream {
	s := newOsqueryStream(cfg)
	var ctx context.Context
	ctx, s.cancel = context.WithCancel(context.Background())
	go func() {
		defer close(s.done)
		s.tidy()
		runWithReconnect(ctx, nil, func() error {
			return recoverToError(s.logger, componentOsqueryStream, s.onPanic, func() error { return s.serve(ctx) })
		}, s.failed)
	}()
	return s
}

// tidy removes what a steward that crashed left behind.
func (s *osqueryStream) tidy() {
	if s.cleanUp == nil {
		return
	}
	if err := recoverToError(s.logger, componentOsqueryStream, s.onPanic, s.cleanUp); err != nil {
		s.logger.Warn("Folders of old live queries were not removed", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// failed logs why the stream ended and returns the attempt number for the wait.
func (s *osqueryStream) failed(err error, attempt int) int {
	if s.lasted >= s.stableStream {
		attempt = 0
	}
	switch {
	case errors.Is(err, errNoClient):
	case errors.Is(err, errOsqueryFlood):
		s.logger.Warn("Closed the live query stream; trying again at the slowest rate",
			"error", logging.SanitizeLogValue(err.Error()))
		return slowestAttempt
	case status.Code(err) == codes.Unimplemented:
		if !s.toldTooOld {
			s.logger.Info("The controller does not support live queries; trying again at the slowest rate")
			s.toldTooOld = true
		}
		return slowestAttempt
	case errors.Is(err, io.EOF):
		s.logger.Info("The controller closed the live query stream, reconnecting", "attempt", attempt)
	default:
		s.logger.Warn("Live query stream failed, reconnecting",
			"error", logging.SanitizeLogValue(err.Error()), "attempt", attempt)
	}
	return attempt
}

// serve opens one stream and answers its requests until it ends. It returns
// after the running query is gone, so there is never a query without a stream.
func (s *osqueryStream) serve(ctx context.Context) error {
	s.lasted = 0
	client := s.clientSource()
	if client == nil {
		return errNoClient
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := client.OsqueryQuery(ctx)
	if err != nil {
		return err
	}
	opened := time.Now()
	defer func() { s.lasted = time.Since(opened) }()
	a := &osqueryAnswers{s: s, stream: stream}
	defer a.queries.Wait()
	defer cancel() // runs before the wait, so a running query is killed
	for {
		req, err := stream.Recv()
		if err != nil {
			return err
		}
		if !s.requests.take(time.Now()) {
			return errOsqueryFlood
		}
		a.handle(ctx, req)
	}
}

// osqueryAnswers answers the requests of one open stream.
type osqueryAnswers struct {
	s       *osqueryStream
	stream  transportpb.StewardTransport_OsqueryQueryClient
	sendMu  sync.Mutex // a gRPC stream allows one sender at a time
	queries sync.WaitGroup
}

// handle answers req, or starts its query and returns. A request gets exactly one
// answer while the stream lives, and none when the stream ends before it.
func (a *osqueryAnswers) handle(ctx context.Context, req *transportpb.OsqueryQueryRequest) {
	received := time.Now()
	if resp := a.s.admit(req, received); resp != nil {
		a.answer(req, resp, osqueryRun{}, received, nil)
		return
	}
	a.queries.Add(1)
	go func() {
		defer a.queries.Done()
		ctx, cancel := context.WithDeadlineCause(ctx, received.Add(a.s.requestTime), osquerymodule.ErrTimeLimit)
		defer cancel()
		resp, ran := a.s.query(ctx, req)
		// The next query may start when this answer has its turn to be sent. So a
		// controller that does not read cannot make answers pile up: one is being
		// sent, one waits for its turn, and every other request is busy.
		a.answer(req, resp, ran, received, func() { a.s.running.Store(false) })
	}()
}

// osqueryRun is what the log says about a query beside its answer.
type osqueryRun struct {
	rows int
	// opened are the tables of the verified openings.
	opened []string
}

// answer sends resp as the answer to req and logs the query without its text and
// its rows. atTurn, when set, runs when no other answer is being sent.
func (a *osqueryAnswers) answer(req *transportpb.OsqueryQueryRequest, resp *transportpb.OsqueryQueryResponse, ran osqueryRun, received time.Time, atTurn func()) {
	resp.StewardId = a.s.stewardID
	resp.RequestId = req.GetRequestId()
	tables := req.GetTables()
	a.s.logger.Info("Live query",
		"request_id", loggedRequestID(req),
		"tables", logging.SanitizeLogValue(strings.Join(tables[:min(len(tables), maxLoggedTables)], ",")),
		"table_count", len(tables),
		"opened", logging.SanitizeLogValue(strings.Join(ran.opened, ",")),
		"opened_count", len(ran.opened),
		"outcome", resp.GetOutcome().String(),
		"rows", ran.rows,
		"duration_ms", time.Since(received).Milliseconds())
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if atTurn != nil {
		atTurn()
	}
	if err := a.stream.Send(resp); err != nil {
		// The receiving side gets the reason and ends the stream.
		a.s.logger.Debug("Live query answer was not sent", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// loggedRequestID returns the request id for a log line. A request that is refused
// for its long id is logged too.
func loggedRequestID(req *transportpb.OsqueryQueryRequest) string {
	id := req.GetRequestId()
	return logging.SanitizeLogValue(id[:min(len(id), maxOsqueryRequestID)])
}

// admit returns the answer to a request that starts no query, or nil after it
// reserved the one place for a running query.
func (s *osqueryStream) admit(req *transportpb.OsqueryQueryRequest, now time.Time) *transportpb.OsqueryQueryResponse {
	switch id := req.GetRequestId(); {
	case req.GetStewardId() != s.stewardID:
		return osqueryRefusal(transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED, "the request is for another steward")
	case id == "" || len(id) > maxOsqueryRequestID:
		return osqueryRefusal(transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED, "the request id must have 1 to 128 bytes")
	case !s.running.CompareAndSwap(false, true):
		return osqueryRefusal(transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY, "another query is running on this device")
	}
	if !s.queries.take(now) {
		s.running.Store(false)
		return osqueryRefusal(transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY, "this device answers at most 30 queries per minute")
	}
	return nil
}

func osqueryRefusal(outcome transportpb.OsqueryOutcome, reason string) *transportpb.OsqueryQueryResponse {
	return &transportpb.OsqueryQueryResponse{Outcome: outcome, Reason: reason}
}

// openedTables verifies the openings of req and returns their tables. One opening that
// does not verify refuses the whole query. When a signature or the roster does not
// count, the controller learns only the table: the cause goes to the local log.
func (s *osqueryStream) openedTables(req *transportpb.OsqueryQueryRequest) ([]string, error) {
	openings := req.GetOpenings()
	if len(openings) > maxTableOpenings {
		return nil, fmt.Errorf("%w: a query can have at most %d table openings", osquerymodule.ErrQueryRefused, maxTableOpenings)
	}
	var opened []string
	for _, o := range openings {
		if problem := openingProblem(o.GetTable(), req.GetTables(), opened); problem != "" {
			return nil, fmt.Errorf("%w: the table %s %s", osquerymodule.ErrQueryRefused, shownTable(o.GetTable()), problem)
		}
		err := errors.New("this steward has no verifier for table openings")
		if s.verifyOpening != nil {
			err = s.verifyOpening(o, req.GetSignerManifest())
		}
		if err != nil {
			s.logger.Warn("The opening of a table was refused",
				"request_id", loggedRequestID(req),
				"table", logging.SanitizeLogValue(shownTable(o.GetTable())),
				"error", logging.SanitizeLogValue(err.Error()))
			return nil, fmt.Errorf("%w: the opening of the table %s is not valid on this device", osquerymodule.ErrQueryRefused, shownTable(o.GetTable()))
		}
		opened = append(opened, o.GetTable())
	}
	return opened, nil
}

// openingProblem says why an opening of table cannot count, whoever signed it, or returns
// "". tables are those of the request, opened those of its openings before this one.
func openingProblem(table string, tables, opened []string) string {
	review, reviewed := osquerymodule.ReviewOf(runtime.GOOS, table)
	switch {
	case slices.Contains(opened, table):
		return "has more than one opening"
	case !slices.Contains(tables, table):
		return "has an opening, but is not in your set of tables"
	case !reviewed || review.Verdict == osquerymodule.VerdictClosed:
		return "cannot be opened on this device"
	}
	return ""
}

// shownTable returns a table name of a request for a refusal. It cuts whole characters,
// because an answer with half of one cannot be sent.
func shownTable(table string) string {
	runes := []rune(logging.SanitizeLogValue(strings.ToValidUTF8(table[:min(len(table), 4*maxShownTable)], "")))
	return string(runes[:min(len(runes), maxShownTable)])
}

// query checks and runs one query. It returns the answer and what the log says about
// it. A panic becomes a failed answer.
func (s *osqueryStream) query(ctx context.Context, req *transportpb.OsqueryQueryRequest) (resp *transportpb.OsqueryQueryResponse, ran osqueryRun) {
	err := recoverToError(s.logger, componentOsqueryStream, s.onPanic, func() (err error) {
		if ran.opened, err = s.openedTables(req); err != nil {
			return err
		}
		q, err := osquerymodule.CheckQuery(runtime.GOOS, req.GetTables(), req.GetSql(), ran.opened...)
		if err != nil {
			return err
		}
		res, err := s.run(ctx, q)
		if err == nil {
			resp, ran.rows, err = osqueryAnswer(res)
		}
		if err != nil {
			// The errors of the runner hold neither the query nor what osquery printed.
			s.logger.Warn("Live query did not run to its end",
				"request_id", loggedRequestID(req), "error", logging.SanitizeLogValue(err.Error()))
		}
		return err
	})
	switch {
	case errors.Is(err, osquerymodule.ErrPanicked): // recovered by the runner
		s.onPanic(componentOsqueryStream)
	case !errors.Is(err, errPanicRecovered):
		s.onClean()
	}
	if err != nil {
		ran.rows = 0
		return osqueryFailure(err), ran
	}
	return resp, ran
}

// osqueryAnswer turns a result into an answer that is small enough to be sent, and
// returns its number of rows.
func osqueryAnswer(res *osquerymodule.Result) (*transportpb.OsqueryQueryResponse, int, error) {
	table, err := osquerymodule.EncodeTable(res.Rows)
	if err != nil {
		return nil, 0, err
	}
	resp := &transportpb.OsqueryQueryResponse{Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE, TableJson: table.JSON}
	if reason := cmp.Or(table.Cut, res.PartialReason); res.Partial || table.Cut != "" {
		resp.Outcome = transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL
		resp.Reason = "the device cut the answer: " + reason
	}
	return resp, table.Rows, nil
}

// osqueryFailures says what the controller is told for each error of a run. The
// text of such an error stays on the device, because it can hold local paths. A
// refusal of the query check or of an opening is not one of them: osqueryFailure sends
// its text, which names tables and words of the query.
// The first match counts: a stopped query says more than a folder that could not
// be removed after it.
var osqueryFailures = []struct {
	err     error
	outcome transportpb.OsqueryOutcome
	reason  string
}{
	{osquerymodule.ErrBusy, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY, "another query is running on this device"},
	{osquerymodule.ErrCheckFailed, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "this device could not check the query"},
	{osquerymodule.ErrStillRunning, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "the query was stopped, but its process has not ended yet"},
	{osquerymodule.ErrTimeLimit, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "the query was stopped by the time limit"},
	{osquerymodule.ErrMemoryLimit, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "the query was stopped by the memory limit"},
	{osquerymodule.ErrTempLimit, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "the query was stopped by the limit on temporary files"},
	{osquerymodule.ErrLimitNotApplied, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "a limit could not be put on the query, so it was stopped"},
	{osquerymodule.ErrNoVerifiedInstallation, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_UNAVAILABLE, "osquery is not installed on this device"},
	{osquerymodule.ErrWorkFolder, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "the work folder for queries on this device cannot be used safely"},
	{osquerymodule.ErrBinaryRefused, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_UNAVAILABLE, "the installed osquery did not pass the check of this device"},
	{osquerymodule.ErrColumns, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "the answer has more than 256 columns, or a column whose name is empty or longer than 128 bytes"},
	{osquerymodule.ErrOsqueryFailed, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "osquery ended with an error"},
}

// osqueryFailure returns the answer for an error of the check or of the run.
func osqueryFailure(err error) *transportpb.OsqueryQueryResponse {
	if errors.Is(err, osquerymodule.ErrQueryRefused) {
		return osqueryRefusal(transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED, err.Error())
	}
	for _, f := range osqueryFailures {
		if errors.Is(err, f.err) {
			return osqueryRefusal(f.outcome, f.reason)
		}
	}
	return osqueryRefusal(transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, "the query failed on this device")
}

// minuteBudget allows most uses in any period of a minute.
type minuteBudget struct {
	most int
	used []time.Time
}

func (b *minuteBudget) take(now time.Time) bool {
	b.used = slices.DeleteFunc(b.used, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if len(b.used) >= b.most {
		return false
	}
	b.used = append(b.used, now)
	return true
}

// startOsqueryStream opens the live query stream of the client on the control
// connection. A client has at most one, and none after cancelOsqueryStream.
func (c *TransportClient) startOsqueryStream() {
	c.mu.Lock()
	defer c.mu.Unlock()
	provider, ok := c.controlPlane.(*grpcCP.Provider)
	if !ok || c.osqueryStopped || c.osqueryStream != nil {
		return
	}
	run := c.osqueryRun
	if run == nil {
		run = osquerymodule.NewLocatedRunner(c.osqueryInstallation).Run
	}
	c.osqueryStream = startOsqueryStream(osqueryStreamConfig{
		clientSource:  provider.TransportClient,
		stewardID:     c.stewardID,
		run:           run,
		verifyOpening: c.verifyTableOpening,
		logger:        c.logger,
		onPanic:       c.recordComponentPanic,
		onClean:       func() { c.healthReasonRegistry().ClearIfCode(componentOsqueryStream, healthReasonCodePanic) },
		cleanUp:       func() error { return osquerymodule.RemoveLeftRuns(c.osqueryWorkFolder()) },
	})
}

// verifyTableOpening has the command handler verify the opening of a risky table. The
// handler is read at each call, because a new connection brings a new one.
func (c *TransportClient) verifyTableOpening(o *transportpb.OsqueryTableOpening, signerManifest string) error {
	c.mu.RLock()
	handler := c.commandHandler
	c.mu.RUnlock()
	if handler == nil {
		return errors.New("this steward has no command handler")
	}
	return handler.VerifyTableOpening(o, signerManifest)
}

// cancelOsqueryStream ends the live query stream for good and kills a running query.
// It does not wait: the channel it returns is closed when both are gone. It must not
// be called with c.mu held.
func (c *TransportClient) cancelOsqueryStream() (ended <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.osqueryStopped = true
	if c.osqueryStream == nil {
		none := make(chan struct{})
		close(none)
		return none
	}
	c.osqueryStream.cancel()
	return c.osqueryStream.done
}

// stopOsqueryStream is cancelOsqueryStream with a wait that lasts at most until ctx
// ends.
func (c *TransportClient) stopOsqueryStream(ctx context.Context) {
	select {
	case <-c.cancelOsqueryStream():
	case <-ctx.Done():
		c.logger.Warn("A live query has not ended yet; going on without it")
	}
}

// osqueryInstallation finds the osquery bundle that is installed now.
func (c *TransportClient) osqueryInstallation() (osquerymodule.Installation, error) {
	b, root, err := osquerymodule.FindInstalled(install.DefaultRoot())
	if err != nil {
		return osquerymodule.Installation{}, err
	}
	inst := c.osqueryWorkFolder()
	inst.Bundle = b
	inst.Root = root
	inst.TrustMode = c.effectiveModuleTrustMode()
	inst.AdditionalPublishers = c.moduleTrustAdditionalPublishers
	return inst, nil
}

// osqueryWorkFolder returns the part of an Installation that does not need a bundle:
// where the runs get their private folders, and its checks. The runner creates the
// folder and checks that only administrators can write there.
func (c *TransportClient) osqueryWorkFolder() osquerymodule.Installation {
	inst := osquerymodule.Installation{
		WorkRoot:     osqueryWorkRoot(runtime.GOOS, c.certStoreDir),
		CheckTree:    install.CheckProtectedTree,
		CheckParents: osquerymodule.CheckParents,
	}
	if c.osqueryCheckParents != nil {
		inst.CheckParents = c.osqueryCheckParents
	}
	return inst
}

// osqueryWorkRoot returns the work folder. It lies in the data folder of the steward,
// like the downloads of an upgrade. macOS has a fixed one: there the data folder
// depends on HOME, which a launchd daemon does not have.
func osqueryWorkRoot(goos, certStoreDir string) string {
	if goos == "darwin" {
		return "/Library/Application Support/cfgms/osquery"
	}
	return filepath.Join(certStoreDir, "osquery")
}
