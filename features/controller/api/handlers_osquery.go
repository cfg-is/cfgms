// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	"github.com/cfgis/cfgms/features/controller/health"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// stewardOsqueryDispatcher is the minimal interface satisfied by *osquery.OsqueryHandler.
// Defined here to keep the api package self-contained and to allow test doubles.
// It takes a checked query only: the controller validates catalog_id and params
// against the catalog before any fan-out (Issue #5449), builds the SQL from the
// catalog entry and checks it for the platform of each steward. The steward
// checks the SQL again before it runs it. The queries of one request share one
// budget for the rows of their answers.
type stewardOsqueryDispatcher interface {
	QuerySteward(ctx context.Context, stewardID string, query *osquerymodule.CheckedQuery, budget *stewardosquery.Budget) (*stewardosquery.Answer, error)
}

// maxLiveOsqueryQuestions bounds the requests that ask stewards at the same time on
// this controller node. With the budget of each request it bounds the memory of their
// answers. The number of stewards of one request has no limit of its own: a slow one
// must not make the others wait.
const maxLiveOsqueryQuestions = 8

// osqueryQueryRequest is the JSON body for POST /api/v1/osquery/query.
type osqueryQueryRequest struct {
	CatalogID string            `json:"catalog_id"`
	Params    map[string]string `json:"params,omitempty"`
	Selector  string            `json:"selector"`
}

// Per-steward outcome values carried on the wire in osqueryStewardResult.Outcome
// (Epic #6439). These are distinct from the osqueryOutcome* set below, which is
// the request-level signal label (ok/partial/failed) of the live-query metrics.
const (
	osqueryResultAnswered     = "answered"      // the steward returned the whole result (rows may be empty)
	osqueryResultPartial      = "partial"       // the steward returned rows, but not all of them
	osqueryResultNotConnected = "not_connected" // no open query stream on this node; nothing was sent
	osqueryResultFailed       = "failed"        // any other end without rows: not sent, refused, or ended in an error
)

// osqueryStewardResult is one steward's result within the aggregate response.
// Rows holds the answer of an answered or partial steward; Reason says why the
// rows of a partial steward are not complete; Error holds the sanitized error
// text of a not_connected or failed steward. Outcome is always one of the
// osqueryResult* values. LastSeen is set only on a not_connected result, from
// the fleet record's last heartbeat (see osqueryLastSeen).
type osqueryStewardResult struct {
	StewardID string       `json:"steward_id"`
	Rows      osqueryTable `json:"rows,omitzero"`
	Error     string       `json:"error,omitempty"`
	Reason    string       `json:"reason,omitempty"`
	Outcome   string       `json:"outcome"`
	LastSeen  *time.Time   `json:"last_seen,omitempty"`
}

// osqueryTable holds the rows of one steward, written as stewardosquery.Table writes them.
type osqueryTable struct {
	columns []string
	rows    [][]string
}

// IsZero makes omitzero leave out a table without rows.
func (t osqueryTable) IsZero() bool { return len(t.rows) == 0 }

func (t osqueryTable) MarshalJSON() ([]byte, error) {
	return stewardosquery.Table{Columns: t.columns, Rows: t.rows}.MarshalJSON()
}

// osqueryQuerySummary states how complete the answer is: how many stewards the
// selector matched and how many of them ended in each outcome. QueriedAt is the
// UTC time the fan-out was dispatched.
type osqueryQuerySummary struct {
	Matched      int       `json:"matched"`
	Answered     int       `json:"answered"`
	Partial      int       `json:"partial"`
	NotConnected int       `json:"not_connected"`
	Failed       int       `json:"failed"`
	QueriedAt    time.Time `json:"queried_at"`
}

// osqueryQueryResponse is returned by POST /api/v1/osquery/query: a summary of
// the answer's completeness and one result per matched steward, in match order.
type osqueryQueryResponse struct {
	Summary osqueryQuerySummary    `json:"summary"`
	Results []osqueryStewardResult `json:"results"`
}

// handleOsqueryQuery handles POST /api/v1/osquery/query.
//
// Accepts a catalog query ID, optional typed parameters, and a fleet selector.
// Sends the checked query to each targeted steward (QuerySteward) and returns
// per-steward results with partial success on individual steward failures. Each
// result carries an outcome (answered, partial, not_connected or failed),
// and the response carries a summary with the matched count, the count per
// outcome and the dispatch time. Every execution is audited.
func (s *Server) handleOsqueryQuery(w http.ResponseWriter, r *http.Request) {
	if s.osqueryDispatcher == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Osquery dispatch not configured", "SERVICE_UNAVAILABLE")
		return
	}

	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	req, entry, ok := s.decodeOsqueryQueryRequest(w, r)
	if !ok {
		return
	}

	filter, ok := s.osqueryTargetFilter(w, r, req.Selector, "POST /api/v1/osquery/query")
	if !ok {
		return
	}

	if s.fleetQuery == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return
	}

	release, ok := s.reserveOsqueryQuestion(w)
	if !ok {
		return
	}
	defer release() // after the response is written: until then its rows are in memory

	stewards, err := s.searchFleetForAction(w, r, filter, "POST /api/v1/osquery/query")
	if err != nil {
		s.logger.Error("Fleet query failed during osquery dispatch",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve fleet selector", "INTERNAL_ERROR")
		return
	}

	stewards = fleet.OnlyReachable(stewards)

	// A query runs on every matched steward: each one's tenant must pass the
	// caller's tenant decision, crossing included (Issue #4665).
	if !s.authorizeFleetTargets(w, r, stewards, "POST /api/v1/osquery/query") {
		return
	}

	stewardIDs := make([]string, 0, len(stewards))
	for _, sr := range stewards {
		stewardIDs = append(stewardIDs, sr.ID)
	}

	// Fan-out to all targeted stewards concurrently; collect partial results.
	dispatchStart := time.Now()
	results := s.fanOutOsqueryQuery(r.Context(), stewards, entry, req.Params)
	s.recordOsqueryQuerySignals(time.Since(dispatchStart), results)

	s.emitOsqueryAudit(r, principal.ID, req.CatalogID, stewardIDs)

	s.writeSuccessResponse(w, osqueryQueryResponse{
		Summary: summarizeOsqueryResults(results, dispatchStart),
		Results: results,
	})
}

// reserveOsqueryQuestion takes one of the maxLiveOsqueryQuestions places. The caller
// gives it back with release. On false the response has been written.
func (s *Server) reserveOsqueryQuestion(w http.ResponseWriter) (release func(), ok bool) {
	release, ok = takeQuestionPlace(&s.osqueryQuestions, maxLiveOsqueryQuestions)
	if !ok {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Too many live queries are running on this controller, try again in a few seconds", "LIVE_QUERY_BUSY")
	}
	return release, ok
}

// takeQuestionPlace takes one of the places that counter counts. The caller gives it
// back with release.
func takeQuestionPlace(counter *atomic.Int32, places int32) (release func(), ok bool) {
	release = func() { counter.Add(-1) }
	if counter.Add(1) > places {
		release()
		return nil, false
	}
	return release, true
}

// decodeOsqueryQueryRequest decodes the body of POST /api/v1/osquery/query and
// validates its catalog_id and params against the catalog. It returns the request
// and its catalog entry. On false the error response has been written.
func (s *Server) decodeOsqueryQueryRequest(w http.ResponseWriter, r *http.Request) (osqueryQueryRequest, *osquerymodule.CatalogEntry, bool) {
	var req osqueryQueryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return osqueryQueryRequest{}, nil, false
	}

	if req.CatalogID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "catalog_id is required", "MISSING_CATALOG_ID")
		return osqueryQueryRequest{}, nil, false
	}

	entry, err := osquerymodule.LookupCatalogEntry(req.CatalogID)
	if err != nil {
		s.logger.Debug("Unknown osquery catalog id",
			"catalog_id", logging.SanitizeLogValue(req.CatalogID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusBadRequest, "Unknown catalog_id", "INVALID_CATALOG_ID")
		return osqueryQueryRequest{}, nil, false
	}
	if err := osquerymodule.ValidateParams(entry, req.Params); err != nil {
		s.logger.Debug("Invalid osquery params",
			"catalog_id", logging.SanitizeLogValue(req.CatalogID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid params for catalog_id", "INVALID_PARAMS")
		return osqueryQueryRequest{}, nil, false
	}
	return req, entry, true
}

// osqueryTargetFilter parses the fleet selector of an osquery dispatch and enforces the
// caller's tenant authorization boundary on it. On false the response has been written.
func (s *Server) osqueryTargetFilter(w http.ResponseWriter, r *http.Request, selectorExpr, route string) (fleet.Filter, bool) {
	if selectorExpr == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "selector is required", "MISSING_SELECTOR")
		return fleet.Filter{}, false
	}

	filter, parsedTenantPath, err := selector.Parse(selectorExpr)
	if err != nil {
		s.logger.Debug("Invalid osquery selector",
			"selector", logging.SanitizeLogValue(selectorExpr),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid selector", "INVALID_SELECTOR")
		return fleet.Filter{}, false
	}

	// Enforce the tenant authz boundary. selector.Parse deliberately does not do
	// this — it returns the parsed tenant path and leaves the decision to the
	// caller. fleet.Filter{TenantSubtree: ""} is unrestricted, so an unset
	// TenantSubtree would fan a catalog query out across every tenant's stewards.
	sc := selectorScope{bound: callerTenantFilter(r.Context()), actionRoute: route}
	if rerr := s.scopeSelector(r, &filter, parsedTenantPath, sc); rerr != nil {
		s.writeSelectorResolveError(w, rerr)
		return fleet.Filter{}, false
	}
	return filter, true
}

// fanOutOsqueryQuery queries every steward concurrently and returns one result per
// steward, in stewards order. A steward's failure is recorded in its own result.
func (s *Server) fanOutOsqueryQuery(ctx context.Context, stewards []fleet.StewardResult, entry *osquerymodule.CatalogEntry, params map[string]string) []osqueryStewardResult {
	checks := checkOsqueryPlatforms(stewards, func(platform string) (*osquerymodule.CheckedQuery, error) {
		return entry.Check(platform, params)
	})
	results := make([]osqueryStewardResult, len(stewards))
	s.askStewards(ctx, stewards, checks, stewardosquery.NewBudget(), func(i int, answer *stewardosquery.Answer, err error) {
		results[i] = newOsqueryStewardResult(stewards[i], answer, err)
	})
	return results
}

// askStewards sends each steward its checked query, all at the same time, and returns
// when all have ended. checks has one for each steward, in the same order. done gets
// each end with the index of the steward, from the goroutine of that steward.
func (s *Server) askStewards(ctx context.Context, stewards []fleet.StewardResult, checks []stewardosquery.QueryCheck,
	budget *stewardosquery.Budget, done func(int, *stewardosquery.Answer, error)) {
	var wg sync.WaitGroup
	for i, sr := range stewards {
		wg.Add(1)
		go func(idx int, sr fleet.StewardResult) {
			defer wg.Done()
			var answer *stewardosquery.Answer
			err := checks[idx].Err
			if err == nil {
				answer, err = s.osqueryDispatcher.QuerySteward(ctx, sr.ID, checks[idx].Query, budget)
			}
			done(idx, answer, err)
		}(i, sr)
	}
	wg.Wait()
}

// checkOsqueryPlatforms returns the check of a query for each steward, in the same order.
// It checks the query once for each platform: a check compiles the query, which is too
// much work for each steward of a big fleet. A steward whose fleet record names no
// operating system gets no query.
func checkOsqueryPlatforms(stewards []fleet.StewardResult, check func(platform string) (*osquerymodule.CheckedQuery, error)) []stewardosquery.QueryCheck {
	platforms := map[string]stewardosquery.QueryCheck{"": {Err: stewardosquery.ErrPlatformUnknown}}
	checks := make([]stewardosquery.QueryCheck, len(stewards))
	for i, sr := range stewards {
		platform, _ := stewardBinaryPlatform(sr)
		if _, done := platforms[platform]; !done {
			query, err := check(platform)
			platforms[platform] = stewardosquery.QueryCheck{Query: query, Err: err}
		}
		checks[i] = platforms[platform]
	}
	return checks
}

// newOsqueryStewardResult classifies one steward's dispatch result. A nil error
// is answered, or partial when the steward or the controller cut the rows; the
// controller's ErrStewardNotConnected sentinel (matched by identity, wrapped or
// not) is not_connected; every other error is failed. The sanitized error text is
// kept on both error outcomes.
func newOsqueryStewardResult(sr fleet.StewardResult, answer *stewardosquery.Answer, dispErr error) osqueryStewardResult {
	res := osqueryStewardResult{StewardID: sr.ID}
	switch {
	case dispErr == nil && answer.Partial:
		res.Rows = osqueryTable{columns: answer.Columns, rows: answer.Rows}
		res.Reason = logging.SanitizeLogValue(answer.Reason)
		res.Outcome = osqueryResultPartial
	case dispErr == nil:
		res.Rows = osqueryTable{columns: answer.Columns, rows: answer.Rows}
		res.Outcome = osqueryResultAnswered
	case errors.Is(dispErr, stewardosquery.ErrStewardNotConnected):
		res.Error = logging.SanitizeLogValue(dispErr.Error())
		res.Outcome = osqueryResultNotConnected
		res.LastSeen = osqueryLastSeen(sr.LastHeartbeat)
	default:
		res.Error = logging.SanitizeLogValue(dispErr.Error())
		res.Outcome = osqueryResultFailed
	}
	return res
}

// osqueryLastSeen returns the last_seen value of a not_connected result: the
// fleet record's last heartbeat in UTC. A zero heartbeat (the steward was never
// heard from) yields nil, so last_seen is omitted. This zero-time rule lives
// here alone so it can be changed in one place.
func osqueryLastSeen(lastHeartbeat time.Time) *time.Time {
	if lastHeartbeat.IsZero() {
		return nil
	}
	t := lastHeartbeat.UTC()
	return &t
}

// summarizeOsqueryResults counts the results by outcome. Every result lands in
// exactly one count, so answered + partial + not_connected + failed == matched holds
// by construction; an unrecognised outcome counts as failed.
func summarizeOsqueryResults(results []osqueryStewardResult, queriedAt time.Time) osqueryQuerySummary {
	sum := osqueryQuerySummary{Matched: len(results), QueriedAt: queriedAt.UTC()}
	for _, res := range results {
		switch res.Outcome {
		case osqueryResultAnswered:
			sum.Answered++
		case osqueryResultPartial:
			sum.Partial++
		case osqueryResultNotConnected:
			sum.NotConnected++
		default:
			sum.Failed++
		}
	}
	return sum
}

// Live-query signals (Issue #6059). Every label value comes from the closed sets
// below; the catalog ID, query text and steward IDs never reach a label.
const (
	osqueryOutcomeOK      = "ok"      // every targeted steward answered
	osqueryOutcomePartial = "partial" // some, not all, answered
	osqueryOutcomeFailed  = "failed"  // no targeted steward answered

	osqueryStewardOK     = "steward_ok"
	osqueryStewardFailed = "steward_failed"
)

// osqueryQuerySignals holds the registered live-query metrics of one collector.
type osqueryQuerySignals struct {
	duration *health.Histogram
	queries  *health.Counter
	stewards *health.Counter
}

// osquerySignalsEntry registers the metrics for one signal registry exactly once.
type osquerySignalsEntry struct {
	once    sync.Once
	signals *osqueryQuerySignals
}

// osquerySignalsByRegistry maps a collector's signal registry to its live-query
// metrics. A registry rejects a second registration of the same name, so the
// handler registers lazily, once per registry.
var osquerySignalsByRegistry sync.Map // *health.SignalRegistry -> *osquerySignalsEntry

// osqueryQuerySignalsFor returns the live-query metrics registered on the
// health collector's registry, registering them on first use. It returns nil
// when there is no collector or registration failed.
func (s *Server) osqueryQuerySignalsFor() *osqueryQuerySignals {
	if s.healthCollector == nil {
		return nil
	}
	reg := s.healthCollector.Signals()
	if reg == nil {
		return nil
	}
	v, _ := osquerySignalsByRegistry.LoadOrStore(reg, &osquerySignalsEntry{})
	entry := v.(*osquerySignalsEntry)
	entry.once.Do(func() {
		sig, err := registerOsqueryQuerySignals(reg)
		if err != nil {
			s.logger.Warn("Failed to register osquery query signals",
				"error", logging.SanitizeLogValue(err.Error()))
			return
		}
		entry.signals = sig
	})
	return entry.signals
}

func registerOsqueryQuerySignals(reg *health.SignalRegistry) (*osqueryQuerySignals, error) {
	duration, err := reg.RegisterHistogram("cfgms_osquery_query_duration_seconds",
		"Duration of live fleet osquery fan-outs, from dispatch to the last steward response.",
		[]float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}, nil)
	if err != nil {
		return nil, err
	}
	queries, err := reg.RegisterCounter("cfgms_osquery_queries_total",
		"Live fleet osquery requests that reached dispatch, by outcome: ok (every steward answered), partial (some) or failed (none).",
		map[string][]string{"outcome": {osqueryOutcomeOK, osqueryOutcomePartial, osqueryOutcomeFailed}})
	if err != nil {
		return nil, err
	}
	stewards, err := reg.RegisterCounter("cfgms_osquery_steward_results_total",
		"Per-steward results of live fleet osquery requests: steward_ok or steward_failed.",
		map[string][]string{"result": {osqueryStewardOK, osqueryStewardFailed}})
	if err != nil {
		return nil, err
	}
	return &osqueryQuerySignals{duration: duration, queries: queries, stewards: stewards}, nil
}

// osqueryOutcome classifies a fan-out from its per-steward results. A request
// with no targeted steward has nothing that failed to answer and counts as ok.
func osqueryOutcome(ok, failed int) string {
	switch {
	case failed == 0:
		return osqueryOutcomeOK
	case ok == 0:
		return osqueryOutcomeFailed
	default:
		return osqueryOutcomePartial
	}
}

// recordOsqueryQuerySignals records the duration, outcome and per-steward result
// counts of a fan-out that reached dispatch. No-op when s.healthCollector is nil.
// A failed record is logged and dropped: a missing signal never fails the request.
func (s *Server) recordOsqueryQuerySignals(elapsed time.Duration, results []osqueryStewardResult) {
	var ok, failed int
	for _, res := range results {
		if res.Error != "" {
			failed++
		} else {
			ok++
		}
	}
	s.recordOsqueryCounts(elapsed, ok, failed)
}

// recordOsqueryCounts is recordOsqueryQuerySignals for a fan-out that is already counted.
func (s *Server) recordOsqueryCounts(elapsed time.Duration, ok, failed int) {
	sig := s.osqueryQuerySignalsFor()
	if sig == nil {
		return
	}
	record := func(err error) {
		if err != nil {
			s.logger.Warn("Failed to record osquery query signal",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	record(sig.duration.Observe(elapsed.Seconds(), nil))
	record(sig.queries.Inc(map[string]string{"outcome": osqueryOutcome(ok, failed)}))
	if ok > 0 {
		record(sig.stewards.Add(float64(ok), map[string]string{"result": osqueryStewardOK}))
	}
	if failed > 0 {
		record(sig.stewards.Add(float64(failed), map[string]string{"result": osqueryStewardFailed}))
	}
}

// emitOsqueryAudit records an osquery dispatch audit event.
// stewardIDs is the list of targeted steward IDs. No-op when auditManager is nil.
//
// The query has already run on the endpoints when this is called, so the write
// must not depend on the client still being connected: it uses a context that
// keeps the request's values but is not cancelled with it, bounded by
// auditWriteTimeout so a stalled audit path cannot hold the goroutine open.
func (s *Server) emitOsqueryAudit(r *http.Request, actorID, catalogID string, stewardIDs []string) {
	if s.auditManager == nil {
		return
	}

	b := audit.NewEventBuilder().
		Tenant("root").
		Type(business.AuditEventSystemAccess).
		Action("osquery.query.dispatch").
		User(actorID, business.AuditUserTypeHuman).
		Resource("osquery_catalog", logging.SanitizeLogValue(catalogID), "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityHigh).
		Request(s.getRequestID(r), r.Method, r.URL.Path, extractSourceIP(r, s.trustedProxies), r.Header.Get("User-Agent")).
		Detail("catalog_id", logging.SanitizeLogValue(catalogID)).
		Detail("target_count", fmt.Sprintf("%d", len(stewardIDs)))

	for i, sid := range stewardIDs {
		if i >= 10 {
			// Cap per-steward detail entries to avoid unbounded audit record size.
			b = b.Detail("targets_truncated", "true")
			break
		}
		b = b.Detail(fmt.Sprintf("steward_%d", i), logging.SanitizeLogValue(sid))
	}

	ctx, cancel := detachedAuditContext(r.Context())
	defer cancel()
	if err := s.auditManager.RecordEvent(ctx, b); err != nil {
		s.logger.Warn("Failed to emit osquery audit event",
			"error", logging.SanitizeLogValue(err.Error()),
			"catalog_id", logging.SanitizeLogValue(catalogID))
	}
}

// handleOsqueryCatalog handles GET /api/v1/osquery/catalog: the catalog entry ids
// and parameter schemas, never the SQL text (Issue #5449).
func (s *Server) handleOsqueryCatalog(w http.ResponseWriter, _ *http.Request) {
	s.writeSuccessResponse(w, osquerymodule.ListCatalog())
}

// Questions about the fleet (Issue #6542): POST /api/v1/query, POST /api/v1/query/raw and
// GET /api/v1/query/kinds. A question names a fact kind and filters, or it is a raw query
// over the tables of the query sets that allow raw queries.

const (
	fleetQueryRoute    = "POST /api/v1/query"
	fleetRawQueryRoute = "POST /api/v1/query/raw"
	fleetQueryMaxBody  = 1 << 20
	// maxQuestionDevices bounds the device ids that one request names.
	maxQuestionDevices = 10000
	// maxStoredQuestions bounds the questions that read stored facts at the same time on
	// this controller node, and storedReadBatch the devices whose facts one of them holds
	// at once: the whole DNA of a device is read for the few values of one kind.
	maxStoredQuestions = 8
	storedReadBatch    = 250
	// questionTime bounds the work of one question on devices or stored facts, from the
	// start of the request. It is below the write timeout of the server.
	questionTime        = 12 * time.Second
	fleetQuestionAction = "fleet.question"
	rawQueryResource    = "raw_query"
	// maxAuditDeviceIDs bounds the device ids in one audit record. The devices of a tenant
	// that are more have further records.
	maxAuditDeviceIDs = 1000
)

type fleetQueryRequest struct {
	Kind     string             `json:"kind"`
	Filters  []fleetQueryFilter `json:"filters"`
	Selector string             `json:"selector"`
	Devices  []string           `json:"devices"`
}

type fleetQueryFilter struct {
	Column string `json:"column"`
	Op     string `json:"op"`
	Value  string `json:"value"`
}

type fleetRawQueryRequest struct {
	SQL      string   `json:"sql"`
	Selector string   `json:"selector"`
	Devices  []string `json:"devices"`
}

// questionTarget is what a request says about the devices of its question.
type questionTarget struct {
	route    string
	selector string
	devices  []string
}

// Refusals of answerFleetQuestion, for errors.Is.
var (
	errQuestionKindNotAllowed = errors.New("your roles do not allow this kind of question for these devices")
	errRawNotAllowed          = errors.New("your roles do not allow raw queries for these devices")
	errQuestionUnavailable    = errors.New("the source of this kind of fact is not available on this controller")
	errQuestionBusy           = errors.New("too many questions are running")
	errOwnRawQueriesRunning   = errors.New("the account runs all the raw queries it may run at one time")
	errQuestionNotAudited     = errors.New("the audit record of the question could not be stored")
)

// fleetQuestion is a question of an asker about devices.
type fleetQuestion struct {
	asker     *queryAsker
	actorType business.AuditUserType
	question  stewardosquery.Question
	// raw is the text of a raw query, which then stands in place of question. It is nil
	// for a question over a fact kind.
	raw *string
	// devices are those that the caller of answerFleetQuestion has authorized the
	// asker to act on, the ADR-025 decision included.
	devices    []fleet.StewardResult
	unknownIDs int
	// selector is the expression that named the devices, empty when their ids did.
	selector string
	started  time.Time
	// origin adds to an audit record where the question came from. It may be nil.
	origin func(*audit.AuditEventBuilder)
}

// kind returns the fact kind of the question. A raw query is live and has a name of its
// own, which is in no registry.
func (q fleetQuestion) kind() (stewardosquery.FactKind, error) {
	if q.raw != nil {
		return stewardosquery.FactKind{Name: stewardosquery.RawKind, Source: stewardosquery.FactLive}, nil
	}
	return stewardosquery.LookupFactKind(q.question.Kind)
}

// kindName is the name of the kind of the question: that of the registry, or RawKind.
func (q fleetQuestion) kindName() string {
	if q.raw != nil {
		return stewardosquery.RawKind
	}
	return q.question.Kind
}

// allowedBy reports whether the grant for a tenant lets the asker ask its devices.
func (q fleetQuestion) allowedBy(grant stewardosquery.Grant) bool {
	if q.raw != nil {
		return len(grant.RawTables) > 0
	}
	return slices.Contains(grant.FactKinds, q.question.Kind)
}

func (q fleetQuestion) notAllowed() error {
	if q.raw != nil {
		return errRawNotAllowed
	}
	return errQuestionKindNotAllowed
}

// preparedQuestion is a question that has all it needs before its audit record.
type preparedQuestion struct {
	// devices are those to ask. checks has the query of each, in the same order.
	devices []fleet.StewardResult
	checks  []stewardosquery.QueryCheck
	// stored are those whose facts are read from the store.
	stored []fleet.StewardResult
	// asks and reads say whether the question has a live and a stored part.
	asks, reads bool
	// refused are the entries of the devices for which the check refuses a raw query.
	refused []stewardosquery.DeviceAnswer
	// query is the checked raw query, nil for a question over a fact kind.
	query *osquerymodule.CheckedQuery
	// release gives the place back. It is never nil.
	release func()
}

// answerFleetQuestion answers a question. It refuses the devices of a tenant where
// the roles of the asker do not allow it, stores the audit records, and only
// then reads stored facts or asks devices. release is never nil on success: the
// caller calls it when it no longer holds the answer. The errors are those above,
// an *osquery.UnaskableValueError, a refusal of the query check, or an internal one. The
// devices count towards the alarm on unusual use, also those of a question that is refused.
func (s *Server) answerFleetQuestion(ctx context.Context, q fleetQuestion) (answered *stewardosquery.FleetAnswer, release func(), _ error) {
	kind, err := q.kind()
	if err != nil {
		return nil, nil, err
	}
	s.countForQuestionAlarm(ctx, q.asker, measureDevices, len(q.devices))
	source := questionSource(kind, q.devices)
	answer := &stewardosquery.FleetAnswer{
		Kind: kind.Name, Source: source, AskedAt: q.started.UTC(),
		Devices: make([]stewardosquery.DeviceAnswer, 0, len(q.devices)),
	}
	for _, column := range kind.Columns {
		answer.Columns = append(answer.Columns, column.Name)
	}

	allowed, refused, grants, err := s.allowedDevices(ctx, q, kind)
	if err != nil {
		return nil, nil, err
	}
	// In the order of the answer: a stored question that reaches its budget always cuts
	// the same devices.
	slices.SortFunc(allowed, func(a, b fleet.StewardResult) int {
		return cmp.Or(cmp.Compare(a.Hostname, b.Hostname), cmp.Compare(a.ID, b.ID))
	})
	prepared, err := s.prepareQuestion(q, kind, allowed, grants)
	if err != nil {
		return nil, nil, err
	}
	answer.Devices = append(append(answer.Devices, refused...), prepared.refused...)
	defer func() {
		if answered == nil { // an error or a panic: the caller has no place to give back
			prepared.release()
		}
	}()

	if err := s.auditFleetQuestion(ctx, q, source, prepared.query, slices.Concat(refused, prepared.refused)); err != nil {
		s.logger.Error("Question refused: the audit record could not be stored",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, nil, errQuestionNotAudited
	}

	work, cancel := context.WithDeadlineCause(ctx, q.started.Add(questionTime), stewardosquery.ErrQuestionTimeLimit)
	defer cancel()
	answer.Devices = append(answer.Devices, s.runQuestion(work, prepared, q.question, kind)...)
	stewardosquery.SortDevices(answer.Devices)
	answer.Notes = stewardosquery.Notes(kind, answer.Devices)
	if q.raw != nil {
		answer.Columns = stewardosquery.ColumnsOf(answer.Devices)
	}
	answer.Summary = stewardosquery.Summarize(answer.Devices, q.unknownIDs)
	return answer, prepared.release, nil
}

// allowedDevices parts the devices of a question into those the asker may ask it of and
// the entries of the others. grants has what the asker may ask of each tenant of the
// devices, or of its own tenant when there is no device. It returns the notAllowed error
// of the question when it refuses every device, or there is none and the asker may not
// ask the question in its own tenant.
func (s *Server) allowedDevices(ctx context.Context, q fleetQuestion, kind stewardosquery.FactKind) (
	allowed []fleet.StewardResult, refused []stewardosquery.DeviceAnswer, grants map[string]stewardosquery.Grant, _ error) {
	if len(q.devices) == 0 {
		grants = s.tenantGrants(ctx, q.asker, []fleet.StewardResult{{TenantID: q.asker.tenantID}})
		if !q.allowedBy(grants[q.asker.tenantID]) {
			return nil, nil, nil, q.notAllowed()
		}
		return nil, nil, grants, nil
	}
	grants = s.tenantGrants(ctx, q.asker, q.devices)
	for _, device := range q.devices {
		if q.allowedBy(grants[device.TenantID]) {
			allowed = append(allowed, device)
			continue
		}
		platform, _ := stewardBinaryPlatform(device)
		refused = append(refused, newRefusedAnswer(device, kind.SourceOn(platform), q.notAllowed()))
	}
	if len(allowed) == 0 {
		return nil, nil, nil, q.notAllowed()
	}
	return allowed, refused, grants, nil
}

// questionSource is where the answer to a question over the kind comes from: stored or
// live when all its devices have that source, else mixed. Without a device it is the
// source of the kind.
func questionSource(kind stewardosquery.FactKind, devices []fleet.StewardResult) stewardosquery.FactSource {
	source := kind.Source
	for i, device := range devices {
		platform, _ := stewardBinaryPlatform(device)
		switch on := kind.SourceOn(platform); {
		case i == 0:
			source = on
		case on != source:
			return stewardosquery.FactMixed
		}
	}
	return source
}

// partQuestion parts the devices of a question into those to ask and those whose facts
// are read from the store. Without a device it has neither part.
func partQuestion(kind stewardosquery.FactKind, devices []fleet.StewardResult) *preparedQuestion {
	prepared := &preparedQuestion{}
	for _, device := range devices {
		platform, _ := stewardBinaryPlatform(device)
		if kind.SourceOn(platform) == stewardosquery.FactStored {
			prepared.stored = append(prepared.stored, device)
		} else {
			prepared.devices = append(prepared.devices, device)
		}
	}
	prepared.reads = len(prepared.stored) > 0
	prepared.asks = len(prepared.devices) > 0
	return prepared
}

// prepareQuestion does what must be done for a question before its audit record: the
// source of each of its parts is there, a place for live and one for stored questions is
// taken as the parts need them, for a raw query always a live one and one of those for raw queries, and
// the query of each device to ask is checked. On an error it holds no place.
func (s *Server) prepareQuestion(q fleetQuestion, kind stewardosquery.FactKind,
	devices []fleet.StewardResult, grants map[string]stewardosquery.Grant) (*preparedQuestion, error) {
	prepared := partQuestion(kind, devices)
	if prepared.asks && s.osqueryDispatcher == nil || prepared.reads && s.controllerService == nil {
		return nil, errQuestionUnavailable
	}
	release, err := s.takePlaces(q, prepared)
	if err != nil {
		return nil, err
	}
	kept := false
	defer func() {
		if !kept { // an error or a panic
			release()
		}
	}()
	prepared, err = checkQuestion(q, prepared, devices, grants)
	if err != nil {
		return nil, err
	}
	prepared.release, kept = release, true
	return prepared, nil
}

// checkQuestion checks the queries of the devices to ask. A raw query has a live part only.
func checkQuestion(q fleetQuestion, parted *preparedQuestion,
	devices []fleet.StewardResult, grants map[string]stewardosquery.Grant) (*preparedQuestion, error) {
	if q.raw != nil {
		prepared, err := checkRawQuestion(q, devices, grants)
		if err != nil {
			return nil, err
		}
		prepared.asks = true
		return prepared, nil
	}
	if !parted.asks {
		return parted, nil
	}
	var err error
	parted.checks, err = checkKindQuestion(q.question, parted.devices)
	return parted, err
}

// takeQuestionPlaces takes a live place, a stored place or both, all or none. release
// gives them back.
func (s *Server) takeQuestionPlaces(live, stored bool) (release func(), ok bool) {
	releaseLive, releaseStored := func() {}, func() {}
	if live {
		if releaseLive, ok = takeQuestionPlace(&s.osqueryQuestions, maxLiveOsqueryQuestions); !ok {
			return nil, false
		}
	}
	if stored {
		if releaseStored, ok = takeQuestionPlace(&s.storedQuestions, maxStoredQuestions); !ok {
			releaseLive()
			return nil, false
		}
	}
	return func() {
		releaseStored()
		releaseLive()
	}, true
}

// runQuestion asks and reads the devices of a prepared question. The stored part, which
// is short, is read first, and the live devices are asked with what it leaves. They share
// one time limit, that of ctx, and one budget for their rows, so the rows that the budget
// cuts from the stored part do not depend on the live devices. The entries of the live
// part come first.
func (s *Server) runQuestion(ctx context.Context, prepared *preparedQuestion,
	question stewardosquery.Question, kind stewardosquery.FactKind) []stewardosquery.DeviceAnswer {
	budget := question.NewBudget()
	var read []stewardosquery.DeviceAnswer
	if prepared.reads {
		read = s.readStoredQuestion(ctx, prepared.stored, question, kind, budget)
	}
	if !prepared.asks {
		return read
	}
	return append(s.askLiveQuestion(ctx, prepared.devices, prepared.checks, question, budget), read...)
}

// takePlaces takes the places of a question, all or none. The error is
// errOwnRawQueriesRunning when the account itself runs all the raw queries that it may, else
// errQuestionBusy.
func (s *Server) takePlaces(q fleetQuestion, prepared *preparedQuestion) (release func(), err error) {
	if q.raw != nil {
		return s.takeRawPlaces(q.asker.accountID)
	}
	release, ok := s.takeQuestionPlaces(prepared.asks, prepared.reads)
	if !ok {
		return nil, errQuestionBusy
	}
	return release, nil
}

// takeRawPlaces takes one of the few places for raw queries and one of the live places,
// both or none. release gives both back.
func (s *Server) takeRawPlaces(accountID string) (release func(), err error) {
	releaseRaw, err := s.rawQuestions.Take(accountID)
	if errors.Is(err, stewardosquery.ErrRawPlacesOfAccountTaken) {
		return nil, errOwnRawQueriesRunning
	}
	if err != nil {
		return nil, errQuestionBusy
	}
	releaseLive, ok := takeQuestionPlace(&s.osqueryQuestions, maxLiveOsqueryQuestions)
	if !ok {
		releaseRaw()
		return nil, errQuestionBusy
	}
	return func() {
		releaseLive()
		releaseRaw()
	}, nil
}

// checkKindQuestion checks the live query of a question over a fact kind for each device.
func checkKindQuestion(question stewardosquery.Question, devices []fleet.StewardResult) ([]stewardosquery.QueryCheck, error) {
	checks := checkOsqueryPlatforms(devices, question.LiveQuery)
	for _, check := range checks {
		var unaskable *stewardosquery.UnaskableValueError
		if errors.As(check.Err, &unaskable) {
			return nil, unaskable
		}
	}
	return checks, nil
}

// checkRawQuestion checks a raw query for each device, with the tables that the asker may
// read raw in the tenant of that device. Without a device it checks with the tables of
// the asker's own tenant. A device for which the query could not be checked is not refused:
// its check has the error. The error of checkRawQuestion is that of CheckRaw.
func checkRawQuestion(q fleetQuestion, devices []fleet.StewardResult, grants map[string]stewardosquery.Grant) (*preparedQuestion, error) {
	tables := make(map[string]stewardosquery.RawTableList, len(grants))
	for tenantID, grant := range grants {
		tables[tenantID] = stewardosquery.NewRawTableList(grant.RawTables)
	}
	targets := make([]stewardosquery.RawTarget, 0, max(1, len(devices)))
	for _, device := range devices {
		platform, _ := stewardBinaryPlatform(device)
		targets = append(targets, stewardosquery.RawTarget{Platform: platform, Tables: tables[device.TenantID]})
	}
	if len(devices) == 0 {
		targets = append(targets, stewardosquery.RawTarget{Tables: tables[q.asker.tenantID]})
	}
	checks, query, err := stewardosquery.CheckRaw(*q.raw, targets)
	if err != nil {
		return nil, err
	}
	return splitRawDevices(devices, checks, query), nil
}

// splitRawDevices parts the devices of a checked raw query: those that the query check
// refuses it for get their answer now, the others keep their check.
func splitRawDevices(devices []fleet.StewardResult, checks []stewardosquery.QueryCheck, query *osquerymodule.CheckedQuery) *preparedQuestion {
	prepared := &preparedQuestion{query: query}
	for i, device := range devices {
		if err := checks[i].Err; errors.Is(err, osquerymodule.ErrQueryRefused) {
			prepared.refused = append(prepared.refused, newRefusedAnswer(device, stewardosquery.FactLive, err))
			continue
		}
		prepared.devices = append(prepared.devices, device)
		prepared.checks = append(prepared.checks, checks[i])
	}
	return prepared
}

// tenantGrants decides once for each tenant of the devices what the asker may ask there.
// A tenant that cannot be decided grants nothing.
func (s *Server) tenantGrants(ctx context.Context, asker *queryAsker, devices []fleet.StewardResult) map[string]stewardosquery.Grant {
	grants := make(map[string]stewardosquery.Grant)
	for _, device := range devices {
		if _, done := grants[device.TenantID]; done {
			continue
		}
		grant, err := s.queryGrant(ctx, asker, device.TenantID)
		if err != nil {
			s.logger.Warn("Failed to decide what may be asked of a tenant",
				"asker_type", askerType(asker.workflow), "asker_id", logging.SanitizeLogValue(asker.accountID),
				"tenant_id", logging.SanitizeLogValue(device.TenantID),
				"error", logging.SanitizeLogValue(err.Error()))
			grant = stewardosquery.Grant{}
		}
		grants[device.TenantID] = grant
	}
	return grants
}

// questionDetails returns the details of an audit record that say what was asked. raw is
// the checked raw query, nil for a question over a fact kind. Its text there is the one
// that a device gets, so white space that the check drops takes no room in the record.
func questionDetails(q fleetQuestion, source stewardosquery.FactSource, raw *osquerymodule.CheckedQuery) (resource string, details map[string]any) {
	details = map[string]any{"kind": q.kindName(), "source": string(source)}
	if raw != nil {
		text := stewardosquery.AuditText(raw.SQL())
		details["query"], details["query_redacted"] = text.Parts, text.Redacted
		details["tables"] = raw.Tables()
		return rawQueryResource, details
	}
	filters := make([]map[string]string, 0, len(q.question.Filters))
	for _, filter := range q.question.Filters {
		filters = append(filters, map[string]string{
			"column": logging.SanitizeLogValue(filter.Column),
			"op":     logging.SanitizeLogValue(string(filter.Op)),
			"value":  logging.SanitizeLogValue(filter.Value),
		})
	}
	details["filters"] = filters
	return "fact_kind", details
}

// auditFleetQuestion stores the records of a question: in the tenant of the asker, and in
// each other tenant that has a device in it. Together the records of a tenant name all its
// devices, those in refused apart. It stops at the first record that is not stored.
func (s *Server) auditFleetQuestion(ctx context.Context, q fleetQuestion, source stewardosquery.FactSource,
	raw *osquerymodule.CheckedQuery, refused []stewardosquery.DeviceAnswer) error {
	if s.auditManager == nil {
		return errors.New("no audit manager")
	}
	resource, asked := questionDetails(q, source, raw)
	auditCtx, cancel := detachedAuditContext(ctx) // one time limit for all records
	defer cancel()
	for _, targets := range questionTargetsByTenant(q, refused) {
		event := audit.NewEventBuilder().
			Tenant(targets.tenantID).
			Type(business.AuditEventSystemAccess).
			Action(fleetQuestionAction).
			User(q.asker.accountID, q.actorType).
			Resource(resource, q.kindName(), "").
			Result(targets.result()).
			Severity(business.AuditSeverityHigh).
			Details(asked).
			Details(targets.details())
		if q.unknownIDs > 0 && targets.tenantID == q.asker.tenantID {
			event.Detail("unknown_ids", q.unknownIDs)
		}
		// The selector can name other tenants, so only the tenant of the asker has it.
		if q.selector != "" && targets.tenantID == q.asker.tenantID {
			event.Detail("selector", logging.SanitizeLogValue(q.selector))
		}
		if q.origin != nil {
			q.origin(event)
		}
		if err := s.auditManager.RecordEventDurable(auditCtx, event); err != nil {
			return err
		}
	}
	return nil
}

// questionTargets are devices of one tenant for one audit record of a question.
type questionTargets struct {
	tenantID string
	// asked and refused are the ids of this record. The counts are those of all records of
	// the tenant, and part is the number of this one, from 1.
	asked, refused           []string
	askedCount, refusedCount int
	part, parts              int
}

// result says denied when the question has devices of the tenant and all are refused.
func (t questionTargets) result() business.AuditResult {
	if t.askedCount == 0 && t.refusedCount > 0 {
		return business.AuditResultDenied
	}
	return business.AuditResultSuccess
}

func (t questionTargets) details() map[string]any {
	return map[string]any{
		"device_count": t.askedCount, "device_ids": t.asked,
		"refused_count": t.refusedCount, "refused_device_ids": t.refused,
		"record": t.part, "records": t.parts,
	}
}

// questionTargetsByTenant parts the devices of a question into audit records, those of the
// tenant of the asker first. That tenant has a record also without a device.
func questionTargetsByTenant(q fleetQuestion, refused []stewardosquery.DeviceAnswer) []questionTargets {
	isRefused := make(map[string]bool, len(refused))
	for _, entry := range refused {
		isRefused[entry.DeviceID] = true
	}
	asked, notAsked := map[string][]string{q.asker.tenantID: nil}, map[string][]string{}
	for _, device := range q.devices {
		ids := asked
		if isRefused[device.ID] {
			ids = notAsked
		}
		ids[device.TenantID] = append(ids[device.TenantID], logging.SanitizeLogValue(device.ID))
	}
	tenants := slices.Collect(maps.Keys(asked))
	for tenantID := range notAsked {
		if _, known := asked[tenantID]; !known {
			tenants = append(tenants, tenantID)
		}
	}
	slices.Sort(tenants)
	records := tenantRecords(q.asker.tenantID, asked[q.asker.tenantID], notAsked[q.asker.tenantID])
	for _, tenantID := range tenants {
		if tenantID == q.asker.tenantID {
			continue
		}
		records = append(records, tenantRecords(tenantID, asked[tenantID], notAsked[tenantID])...)
	}
	return records
}

// tenantRecords parts the devices of one tenant into records of at most maxAuditDeviceIDs.
func tenantRecords(tenantID string, asked, refused []string) []questionTargets {
	total := len(asked) + len(refused)
	parts := max(1, (total+maxAuditDeviceIDs-1)/maxAuditDeviceIDs)
	records := make([]questionTargets, parts)
	for i := range records {
		from, to := i*maxAuditDeviceIDs, min(total, (i+1)*maxAuditDeviceIDs)
		within := func(ids []string, offset int) []string {
			start, end := min(max(from-offset, 0), len(ids)), min(max(to-offset, 0), len(ids))
			return append([]string{}, ids[start:end]...)
		}
		records[i] = questionTargets{
			tenantID: tenantID, asked: within(asked, 0), refused: within(refused, len(asked)),
			askedCount: len(asked), refusedCount: len(refused), part: i + 1, parts: parts,
		}
	}
	return records
}

func newDeviceAnswer(device fleet.StewardResult, source stewardosquery.FactSource) stewardosquery.DeviceAnswer {
	return stewardosquery.DeviceAnswer{
		DeviceID: device.ID, Hostname: device.Hostname, TenantID: device.TenantID,
		Source: source, LastSeen: osqueryLastSeen(device.LastHeartbeat),
	}
}

// newRefusedAnswer is the entry of a device that is not asked because of err. Its text
// goes to the caller.
func newRefusedAnswer(device fleet.StewardResult, source stewardosquery.FactSource, err error) stewardosquery.DeviceAnswer {
	entry := newDeviceAnswer(device, source)
	entry.Outcome, entry.Reason = stewardosquery.DeviceRefused, logging.SanitizeLogValue(err.Error())
	return entry
}

// askLiveQuestion asks the devices and records the live-query metrics.
func (s *Server) askLiveQuestion(ctx context.Context, devices []fleet.StewardResult,
	checks []stewardosquery.QueryCheck, question stewardosquery.Question, budget *stewardosquery.Budget) []stewardosquery.DeviceAnswer {
	entries := make([]stewardosquery.DeviceAnswer, len(devices))
	dispatchStart := time.Now()
	s.askStewards(ctx, devices, checks, budget, func(i int, answer *stewardosquery.Answer, err error) {
		entries[i] = newDeviceAnswer(devices[i], stewardosquery.FactLive)
		entries[i].SetLive(question, answer, err, time.Now())
	})
	var ok int
	for _, entry := range entries {
		if entry.Outcome == stewardosquery.DeviceAnswered || entry.Outcome == stewardosquery.DevicePartial {
			ok++
		}
	}
	s.recordOsqueryCounts(time.Since(dispatchStart), ok, len(entries)-ok)
	return entries
}

// readStoredQuestion reads what the controller has stored about the devices, one batch
// after the other. It contacts no steward. The devices of a batch that is not read when
// ctx ends have failed.
func (s *Server) readStoredQuestion(ctx context.Context, devices []fleet.StewardResult,
	question stewardosquery.Question, kind stewardosquery.FactKind, budget *stewardosquery.Budget) []stewardosquery.DeviceAnswer {
	entries := make([]stewardosquery.DeviceAnswer, 0, len(devices))
	for batch := range slices.Chunk(devices, storedReadBatch) {
		sources, unreadable, err := s.storedSources(ctx, batch, kind)
		if err != nil && ctx.Err() == nil {
			s.logger.Error("Stored facts of a question could not be read",
				"kind", logging.SanitizeLogValue(kind.Name), "devices", len(batch), "error", logging.SanitizeLogValue(err.Error()))
			err = stewardosquery.ErrStoredUnreadable
		} else if err != nil {
			err = context.Cause(ctx)
		}
		for _, device := range batch {
			entry := newDeviceAnswer(device, stewardosquery.FactStored)
			switch {
			case err != nil:
				entry.SetFailed(err)
			case unreadable[device.ID]:
				entry.SetFailed(stewardosquery.ErrStoredUnreadable)
			default:
				entry.SetStored(question, sources[device.ID], budget)
			}
			entries = append(entries, entry)
		}
	}
	return entries
}

// storedSources returns what the controller has stored of the devices for a kind, and
// those whose record cannot be read.
func (s *Server) storedSources(ctx context.Context, devices []fleet.StewardResult, kind stewardosquery.FactKind) (
	map[string]*stewardosquery.StoredSource, map[string]bool, error) {
	ids := make([]string, len(devices))
	for i, device := range devices {
		ids[i] = device.ID
	}
	sources := make(map[string]*stewardosquery.StoredSource, len(ids))
	unreadable := make(map[string]bool)
	if kind.Name == "custom_properties" {
		tagged, err := s.controllerService.StoredTagsOf(ctx, ids)
		if err != nil {
			return nil, nil, err
		}
		if s.controllerService.TagStore() != nil {
			// A device without an entry has no custom property.
			for _, id := range ids {
				sources[id] = &stewardosquery.StoredSource{Tags: []string{}}
			}
		}
		for id, entry := range tagged {
			unreadable[id] = entry.Unreadable
			sources[id] = &stewardosquery.StoredSource{Tags: entry.Tags, TagsChangedAt: entry.ChangedAt}
		}
		return sources, unreadable, nil
	}
	stored, err := s.controllerService.StoredDNAOf(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	for id, record := range stored {
		unreadable[id] = record.Unreadable
		sources[id] = &stewardosquery.StoredSource{DNA: record.DNA, StoredAt: record.StoredAt}
	}
	return sources, unreadable, nil
}

// handleFleetQuery handles POST /api/v1/query: a question over a fact kind.
func (s *Server) handleFleetQuery(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	target, question, ok := s.decodeFleetQuery(w, r)
	if ok {
		s.serveFleetQuestion(w, r, target, fleetQuestion{question: question, started: started})
	}
}

// handleFleetRawQuery handles POST /api/v1/query/raw: a raw query.
func (s *Server) handleFleetRawQuery(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	var req fleetRawQueryRequest
	if !s.decodeQuestionBody(w, r, &req) {
		return
	}
	target := questionTarget{fleetRawQueryRoute, req.Selector, req.Devices}
	if s.checkQuestionTarget(w, target) {
		s.serveFleetQuestion(w, r, target, fleetQuestion{raw: &req.SQL, started: started})
	}
}

// serveFleetQuestion answers the question of a request whose body is read. Each step
// refuses before the next runs: the asker, its limit, the devices, what its roles allow,
// the audit record. It fills in what q does not have yet.
func (s *Server) serveFleetQuestion(w http.ResponseWriter, r *http.Request, target questionTarget, q fleetQuestion) {
	principal, ok := s.askingPrincipal(w, r)
	if !ok {
		return
	}
	q.actorType = principalAuditUserType(principal)
	q.asker, ok = s.queryAskerFor(w, r)
	if !ok || !s.admitQuestion(w, r, q.asker) {
		return
	}
	q.devices, q.unknownIDs, ok = s.fleetQueryDevices(w, r, target)
	if !ok {
		return
	}
	q.selector = target.selector
	q.origin = func(event *audit.AuditEventBuilder) {
		event.Request(s.getRequestID(r), r.Method, r.URL.Path, extractSourceIP(r, s.trustedProxies), r.Header.Get("User-Agent"))
	}
	answer, release, err := s.answerFleetQuestion(r.Context(), q)
	if err != nil {
		s.writeFleetQueryError(w, err)
		return
	}
	defer release() // after the response is written: until then its rows are in memory
	s.writeSuccessResponse(w, answer)
}

func (s *Server) writeFleetQueryError(w http.ResponseWriter, err error) {
	var unaskable *stewardosquery.UnaskableValueError
	switch {
	case errors.As(err, &unaskable):
		s.writeErrorResponse(w, http.StatusBadRequest, unaskable.Error(), "INVALID_QUESTION")
	case errors.Is(err, osquerymodule.ErrQueryRefused):
		s.writeErrorResponse(w, http.StatusBadRequest, logging.SanitizeLogValue(err.Error()), "QUERY_REFUSED")
	case errors.Is(err, osquerymodule.ErrCheckFailed): // only a raw query ends here
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"The query could not be checked, try again", "QUERY_NOT_CHECKED")
	case errors.Is(err, errRawNotAllowed):
		s.writeErrorResponse(w, http.StatusForbidden,
			"Your roles do not allow raw queries for these devices", "RAW_NOT_ALLOWED")
	case errors.Is(err, errQuestionKindNotAllowed):
		s.writeErrorResponse(w, http.StatusForbidden,
			"Your roles do not allow this kind of question for these devices", "KIND_NOT_ALLOWED")
	case errors.Is(err, errOwnRawQueriesRunning):
		s.writeErrorResponse(w, http.StatusServiceUnavailable, fmt.Sprintf(
			"You already have %d raw queries running on this controller, the most for one account; wait until one of them has ended, then try again",
			stewardosquery.MaxRawPlacesOfAccount), "QUERY_BUSY")
	case errors.Is(err, errQuestionBusy):
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Too many questions are running on this controller, try again in a few seconds", "QUERY_BUSY")
	case errors.Is(err, errQuestionNotAudited):
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"The question could not be recorded, so nothing was asked", "AUDIT_UNAVAILABLE")
	case errors.Is(err, errQuestionUnavailable):
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"This kind of question is not available on this controller", "SERVICE_UNAVAILABLE")
	default:
		s.logger.Error("Question about the fleet failed", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to answer the question", "INTERNAL_ERROR")
	}
}

// decodeQuestionBody reads the body, one JSON object with known fields, into req. On
// false the response has been written.
func (s *Server) decodeQuestionBody(w http.ResponseWriter, r *http.Request, req any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, fleetQueryMaxBody))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(req)
	if err == nil {
		if _, more := decoder.Token(); !errors.Is(more, io.EOF) {
			err = errors.New("data after the request")
		}
	}
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Invalid request body: it must be one JSON object of at most 1 MiB with known fields", "INVALID_JSON")
	}
	return err == nil
}

// checkQuestionTarget checks what a request says about its devices. On false the
// response has been written.
func (s *Server) checkQuestionTarget(w http.ResponseWriter, target questionTarget) bool {
	message := questionTargetRefusal(target)
	if message == "" {
		return true
	}
	s.writeErrorResponse(w, http.StatusBadRequest, message, "INVALID_TARGET")
	return false
}

// questionTargetRefusal says why the targets of a question are not valid, and is empty
// when they are.
func questionTargetRefusal(target questionTarget) string {
	switch {
	case (target.selector == "") == (len(target.devices) == 0):
		return "Give either selector or devices"
	case len(target.devices) > maxQuestionDevices:
		return fmt.Sprintf("devices names at most %d devices", maxQuestionDevices)
	}
	return ""
}

// decodeFleetQuery reads the body and checks the question. On false the response has
// been written.
func (s *Server) decodeFleetQuery(w http.ResponseWriter, r *http.Request) (questionTarget, stewardosquery.Question, bool) {
	var req fleetQueryRequest
	if !s.decodeQuestionBody(w, r, &req) {
		return questionTarget{}, stewardosquery.Question{}, false
	}
	target := questionTarget{fleetQueryRoute, req.Selector, req.Devices}
	if !s.checkQuestionTarget(w, target) {
		return questionTarget{}, stewardosquery.Question{}, false
	}
	filters := make([]stewardosquery.Filter, len(req.Filters))
	for i, filter := range req.Filters {
		filters[i] = stewardosquery.Filter{Column: filter.Column, Op: stewardosquery.Operator(filter.Op), Value: filter.Value}
	}
	question, err := stewardosquery.NewQuestion(req.Kind, filters)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_QUESTION")
		return questionTarget{}, stewardosquery.Question{}, false
	}
	return target, question, true
}

// fleetQueryDevices returns the devices that the request names and the caller may act
// on, and the number of its ids that named none. On false the response has been written.
func (s *Server) fleetQueryDevices(w http.ResponseWriter, r *http.Request, target questionTarget) ([]fleet.StewardResult, int, bool) {
	ids := slices.Compact(slices.Sorted(slices.Values(target.devices)))
	var filter fleet.Filter
	if len(ids) == 0 {
		var ok bool
		if filter, ok = s.osqueryTargetFilter(w, r, target.selector, target.route); !ok {
			return nil, 0, false
		}
	} else {
		filter.IDs = ids
		sc := selectorScope{bound: callerTenantFilter(r.Context()), actionRoute: target.route}
		if rerr := s.scopeSelector(r, &filter, "", sc); rerr != nil {
			s.writeSelectorResolveError(w, rerr)
			return nil, 0, false
		}
	}
	if s.fleetQuery == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return nil, 0, false
	}
	found, err := s.searchQuestionDevices(r.Context(), filter)
	if err != nil {
		s.logger.Error("Fleet query failed for a question",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve the devices", "INTERNAL_ERROR")
		return nil, 0, false
	}
	s.reportUndecided(w, r, found.Undecided, target.route)
	if !s.authorizeFleetTargets(w, r, found.Stewards, target.route) {
		return nil, 0, false
	}
	return found.Stewards, unknownIDs(ids, found.Stewards), true
}

// searchQuestionDevices returns the reachable devices that the filter matches, and those
// that it could not decide.
func (s *Server) searchQuestionDevices(ctx context.Context, filter fleet.Filter) (fleet.Selection, error) {
	filter.RecordedTenants = true // what a question may ask is decided for each tenant
	found, err := s.fleetQuery.Resolve(ctx, filter)
	if err != nil {
		return fleet.Selection{}, err
	}
	return fleet.Selection{Stewards: fleet.OnlyReachable(found.Stewards), Undecided: fleet.OnlyReachable(found.Undecided)}, nil
}

// unknownIDs returns how many of the ids, those that a question names, are none of devices.
func unknownIDs(ids []string, devices []fleet.StewardResult) int {
	return max(0, len(ids)-len(devices))
}

// A question of a run (osquery.RunAsker): no route, the same way as for a person.

var _ stewardosquery.RunAsker = (*Server)(nil)

// AskForRun answers the question of a workflow run or an agent run. Each step refuses
// before the next runs: the question, the tenant of the run, its query set, the limit of the workflow, the
// devices, what the set allows, the audit record.
func (s *Server) AskForRun(ctx context.Context, run stewardosquery.RunQuestion) (*stewardosquery.FleetAnswer, func(), error) {
	started := time.Now()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	question, err := checkRunQuestion(run)
	if err != nil {
		return nil, nil, err
	}
	asker, err := s.runAsker(ctx, run)
	if err != nil {
		return nil, nil, err
	}
	if admitted, wait := s.countQuestion(ctx, asker); !admitted {
		return nil, nil, &stewardosquery.QueryLimitError{Wait: wait}
	}
	found, unknown, err := s.runDevices(ctx, run)
	if err != nil {
		return nil, nil, err
	}
	answer, release, err := s.answerFleetQuestion(ctx, fleetQuestion{
		asker: asker, actorType: business.AuditUserTypeWorkflow, question: question,
		devices: found.Stewards, unknownIDs: unknown, selector: run.Selector, started: started,
		origin: func(event *audit.AuditEventBuilder) {
			event.Detail("run_id", logging.SanitizeLogValue(run.RunID)).
				Detail("query_set_id", logging.SanitizeLogValue(run.QuerySetID))
		},
	})
	if err != nil {
		return nil, nil, runRefusal(err)
	}
	// A person gets these devices in a header (reportUndecided); a run has no response.
	withoutDNA, withoutTags := undecidedByReason(found.Undecided)
	answer.Notes = append(answer.Notes, stewardosquery.UndecidedNotes(len(withoutDNA), len(withoutTags))...)
	return answer, release, nil
}

// checkRunQuestion checks the ids, that one kind of target is given, and the question.
func checkRunQuestion(run stewardosquery.RunQuestion) (stewardosquery.Question, error) {
	var none stewardosquery.Question
	for _, field := range []struct{ name, value string }{
		{"RunID", run.RunID}, {"WorkflowID", run.WorkflowID}, {"TenantID", run.TenantID}, {"QuerySetID", run.QuerySetID},
	} {
		if field.value == "" {
			return none, fmt.Errorf("%w: %s is required", stewardosquery.ErrInvalidQuestion, field.name)
		}
	}
	if refusal := questionTargetRefusal(questionTarget{selector: run.Selector, devices: run.Devices}); refusal != "" {
		return none, fmt.Errorf("%w: %s", stewardosquery.ErrInvalidQuestion, refusal)
	}
	question, err := stewardosquery.NewQuestion(run.Question.Kind, run.Question.Filters)
	if err != nil {
		return none, fmt.Errorf("%w: %w", stewardosquery.ErrInvalidQuestion, err)
	}
	return question, nil
}

// runAsker returns the asker that the run is: the workflow in its tenant, with the query
// set as it is now and AgentQueryLimit. A run may use a set that a role of its tenant could
// name (roleQuerySet).
func (s *Server) runAsker(ctx context.Context, run stewardosquery.RunQuestion) (*queryAsker, error) {
	if s.rbacManager == nil || s.rbacManager.GetRBACStore() == nil {
		return nil, stewardosquery.ErrQuestionUnavailable
	}
	if err := s.runTenantActive(ctx, run.TenantID); err != nil {
		return nil, err
	}
	set, err := s.roleQuerySet(ctx, s.rbacManager.GetRBACStore(),
		&common.Role{TenantId: run.TenantID, QuerySetId: run.QuerySetID})
	if err != nil {
		return nil, fmt.Errorf("failed to read the query set of the run: %w", err)
	}
	if set == nil {
		return nil, stewardosquery.ErrQuerySetNotAllowed
	}
	reach := stewardosquery.NewReach(run.TenantID, []stewardosquery.RoleReach{
		{TenantID: run.TenantID, Set: set, QueryLimit: business.AgentQueryLimit},
	})
	return &queryAsker{accountID: run.WorkflowID, tenantID: run.TenantID, reach: reach, workflow: true}, nil
}

// runTenantActive refuses the question of a run whose tenant is not active.
func (s *Server) runTenantActive(ctx context.Context, tenantID string) error {
	if s.tenantManager == nil {
		return stewardosquery.ErrQuestionUnavailable
	}
	found, err := s.tenantManager.GetTenant(ctx, tenantID)
	switch {
	case errors.Is(err, tenant.ErrTenantNotFound), err == nil && (found == nil || found.Status != business.TenantStatusActive):
		return stewardosquery.ErrTenantNotActive
	case err != nil:
		return fmt.Errorf("failed to read the tenant of the run: %w", err)
	}
	return nil
}

// runDevices returns the devices of the tenant of the run that its targets name, and the
// number of its ids that named none.
func (s *Server) runDevices(ctx context.Context, run stewardosquery.RunQuestion) (fleet.Selection, int, error) {
	ids := slices.Compact(slices.Sorted(slices.Values(run.Devices)))
	filter := fleet.Filter{IDs: ids}
	if len(ids) == 0 {
		var err error
		if filter, err = s.runSelector(ctx, run.TenantID, run.Selector); err != nil {
			return fleet.Selection{}, 0, err
		}
	}
	filter.TenantID = run.TenantID // exact: never a tenant below it
	if s.fleetQuery == nil {
		return fleet.Selection{}, 0, stewardosquery.ErrQuestionUnavailable
	}
	found, err := s.searchQuestionDevices(ctx, filter)
	if err != nil {
		return fleet.Selection{}, 0, fmt.Errorf("failed to resolve the devices of the run: %w", err)
	}
	return found, unknownIDs(ids, found.Stewards), nil
}

// runSelector parses the selector of a run. A tenant path in it must name the tenant of
// the run.
func (s *Server) runSelector(ctx context.Context, tenantID, expr string) (fleet.Filter, error) {
	filter, path, err := selector.Parse(expr)
	if err != nil {
		return fleet.Filter{}, fmt.Errorf("%w: invalid selector: %w", stewardosquery.ErrInvalidQuestion, err)
	}
	if path == "" {
		return filter, nil
	}
	refused := fmt.Errorf("%w: the selector names another tenant than that of the run", stewardosquery.ErrInvalidQuestion)
	segments := strings.Split(path, "/")
	if slices.ContainsFunc(segments, malformedTenantSegment) {
		return fleet.Filter{}, refused
	}
	named, err := s.resolveSelectorTenant(ctx, segments, tenantID)
	switch {
	case selectorTenantRefused(err) || err == nil && named != tenantID:
		return fleet.Filter{}, refused
	case err != nil:
		return fleet.Filter{}, fmt.Errorf("failed to resolve the tenant of the selector: %w", err)
	}
	return filter, nil
}

// runRefusal turns a refusal of answerFleetQuestion, whose text speaks to a person, into
// the exported error for a run.
func runRefusal(err error) error {
	var unaskable *stewardosquery.UnaskableValueError
	if errors.As(err, &unaskable) {
		return fmt.Errorf("%w: %w", stewardosquery.ErrInvalidQuestion, err)
	}
	for _, refusal := range []struct{ of, as error }{
		{errQuestionKindNotAllowed, stewardosquery.ErrKindNotAllowed},
		{errQuestionBusy, stewardosquery.ErrQuestionBusy},
		{errQuestionNotAudited, stewardosquery.ErrQuestionNotAudited},
		{errQuestionUnavailable, stewardosquery.ErrQuestionUnavailable},
	} {
		if errors.Is(err, refusal.of) {
			return refusal.as
		}
	}
	return err
}

type fleetQueryKinds struct {
	Kinds     []fleetQueryKind          `json:"kinds"`
	Operators []stewardosquery.Operator `json:"operators"`
	// Raw says whether the caller may send a raw query, and RawTables which tables it
	// may name there.
	Raw       bool                      `json:"raw"`
	RawTables []stewardosquery.RawTable `json:"raw_tables"`
}

type fleetQueryKind struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Source      string            `json:"source"`
	Columns     []queryColumnInfo `json:"columns"`
	Platforms   []string          `json:"platforms,omitempty"`
}

// handleFleetQueryKinds handles GET /api/v1/query/kinds: the fact kinds that the
// caller may ask of the devices of its own tenant now, and the tables of its raw queries.
func (s *Server) handleFleetQueryKinds(w http.ResponseWriter, r *http.Request) {
	asker, ok := s.queryAskerFor(w, r)
	if !ok {
		return
	}
	grant, err := s.queryGrant(r.Context(), asker, asker.tenantID)
	if err != nil {
		s.logger.Error("Failed to decide what the account may ask",
			"account_id", logging.SanitizeLogValue(asker.accountID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to read the roles of the account", "STORE_ERROR")
		return
	}
	result := fleetQueryKinds{Kinds: []fleetQueryKind{}, Operators: stewardosquery.Operators(),
		Raw: len(grant.RawTables) > 0, RawTables: stewardosquery.RawTables(grant.RawTables)}
	for _, info := range queryFactKindInfos() {
		if !slices.Contains(grant.FactKinds, info.Name) {
			continue
		}
		kind := fleetQueryKind{Name: info.Name, Description: info.Description, Source: info.Source, Columns: info.Columns}
		if info.Source != string(stewardosquery.FactStored) {
			kind.Platforms = info.Platforms
		}
		result.Kinds = append(result.Kinds, kind)
	}
	s.writeSuccessResponse(w, result)
}
