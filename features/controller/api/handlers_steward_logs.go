// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

// GET /api/v1/stewards/{id}/logs. Everything in a stored entry except its
// steward, its tenant and the time it was received was written by the steward, which may be
// compromised. It is data to show, never an input to a decision.

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

const (
	// stewardLogDefaultWindow is the window of a request without since.
	stewardLogDefaultWindow = 24 * time.Hour

	// stewardLogMaxGaps is the most gaps one answer shows, newest first.
	stewardLogMaxGaps = 1000
)

// stewardLogEvent is the per-event shape returned in the logs response.
type stewardLogEvent struct {
	Timestamp     time.Time         `json:"timestamp"`
	Level         string            `json:"level"`
	Message       string            `json:"message"`
	Component     string            `json:"component,omitempty"`
	Source        string            `json:"source"`
	CorrelationID string            `json:"correlation_id,omitempty"`
	Fields        map[string]string `json:"fields,omitempty"`
}

// stewardLogRecord is one logical event in the logs response. Correlated
// detection+outcome pairs share a CorrelationID and are rolled into one record.
// A detection with no outcome in the query window carries PendingOutcome=true
// (the "monitor fired, convergence never completed" wedge signal from ADR-012 §2).
// A log entry is always a record of its own.
type stewardLogRecord struct {
	CorrelationID  string           `json:"correlation_id,omitempty"`
	Detection      *stewardLogEvent `json:"detection"`
	Outcome        *stewardLogEvent `json:"outcome,omitempty"`
	PendingOutcome bool             `json:"pending_outcome,omitempty"`
}

// stewardLogGap is a span of entries that the endpoint dropped before it could
// send them.
type stewardLogGap struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Count is 0 when it is not known how many of the entries are of this span.
	Count int64 `json:"count"`
}

// stewardLogSourceState says how complete the held log of one source is.
type stewardLogSourceState struct {
	Through *time.Time      `json:"through,omitempty"`
	Gaps    []stewardLogGap `json:"gaps"`
}

// stewardLogCompleteness says how complete the answer is.
type stewardLogCompleteness struct {
	LastSeen    *time.Time `json:"last_seen,omitempty"`
	WindowStart time.Time  `json:"window_start"`
	// RemovedThrough is the time up to which the store's limits removed entries.
	RemovedThrough *time.Time `json:"removed_through,omitempty"`
	// WithheldBefore is set when entries of the window that were written before this
	// time may be withheld: the steward then belonged to a tenant that the caller may
	// not read.
	WithheldBefore *time.Time                        `json:"withheld_before,omitempty"`
	Truncated      bool                              `json:"truncated"`
	Sources        map[string]*stewardLogSourceState `json:"sources"`
}

// stewardLogsResponse is the data of the logs answer.
type stewardLogsResponse struct {
	Events       []stewardLogRecord     `json:"events"`
	Completeness stewardLogCompleteness `json:"completeness"`
}

// handleGetStewardLogs handles GET /api/v1/stewards/{id}/logs.
// Reads the LogStore of the configured storage provider, rolls up correlated
// detection+outcome pairs, and gates on the caller's tenant.
func (s *Server) handleGetStewardLogs(w http.ResponseWriter, r *http.Request) {
	stewardID := mux.Vars(r)["id"]
	stewardIDForLog := logging.SanitizeLogValue(stewardID)

	if stewardID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Steward ID is required", "MISSING_STEWARD_ID")
		return
	}

	now := time.Now()
	params, invalidMsg := parseStewardLogParams(r.URL.Query(), now)
	if invalidMsg != "" {
		s.writeErrorResponse(w, http.StatusBadRequest, invalidMsg, "INVALID_PARAMETER")
		return
	}

	s.logger.Debug("Steward log pull request",
		"steward_id", stewardIDForLog,
		"tail", params.tail,
		"module", logging.SanitizeLogValue(params.module),
	)

	access, ok := s.authorizeStewardLogRead(w, r, stewardID)
	if !ok {
		return
	}

	store := s.GetStewardLogStore()
	if store == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Log store not configured", "LOG_STORE_UNAVAILABLE")
		return
	}

	response := newStewardLogsResponse(params, now)
	response.Completeness.LastSeen = s.stewardLastSeen(r.Context(), stewardID)
	reader := stewardLogReader{ctx: r.Context(), store: store, stewardID: stewardID, params: params, access: access}
	if err := reader.read(&response, now); err != nil {
		s.logger.Error("Failed to query steward log store",
			"steward_id", stewardIDForLog,
			"error", logging.SanitizeLogValue(err.Error()),
		)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to query steward log", "QUERY_ERROR")
		return
	}

	s.writeSuccessResponse(w, response)
}

// stewardLogAccess is what a caller may read of the log of one steward.
type stewardLogAccess struct {
	// tenants are those of the steward, now and before, that the caller may read.
	// It is never empty: an empty filter of the store means every tenant.
	tenants []string
	// withheldBefore is set when the caller may not read every tenant that the steward
	// has had: entries from before this time may belong to one of those.
	withheldBefore time.Time
}

// authorizeStewardLogRead gates on the caller's tenant and says which entries the
// caller may read. An entry stays with the tenant the steward had when the entry was
// written, so who reads a steward now does not read what it wrote for another tenant.
// On a refusal the response has been written and ok is false.
//
// Containment resolves through ParentID ancestry, so "msp-ab" never matches "msp-a";
// a root caller subject to the ADR-025 boundary needs a crossing (Issue #4715).
func (s *Server) authorizeStewardLogRead(w http.ResponseWriter, r *http.Request, stewardID string) (access stewardLogAccess, ok bool) {
	const route = "GET /api/v1/stewards/{id}/logs"
	known, ok := s.authorizeStewardReadTenant(w, r, stewardID, route)
	if !ok {
		return access, false
	}
	tenancy, err := s.controllerService.StewardTenancy(r.Context(), stewardID)
	if err != nil {
		s.logger.Error("Failed to read the tenancy of a steward",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()),
		)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to query steward log", "QUERY_ERROR")
		return access, false
	}
	if tenancy.Current == "" {
		tenancy.Current = known
	}
	// The registry of this node may not know of a move yet; the record does.
	if tenancy.Current != known && !s.authorizeRecordRead(w, r, tenancy.Current, route, func() {
		s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
	}) {
		return access, false
	}

	access.tenants = []string{tenancy.Current}
	scope := s.tenantReadScope(r, route)
	readsAll := true
	for _, move := range tenancy.Moves {
		if scope.decide(move.FromTenantID) != tenantAuthAllowed {
			readsAll = false
		} else if !slices.Contains(access.tenants, move.FromTenantID) {
			access.tenants = append(access.tenants, move.FromTenantID)
		}
	}
	if readsAll {
		access.tenants = append(access.tenants, service.UnknownStewardTenant)
	} else {
		access.withheldBefore = tenancy.Moves[len(tenancy.Moves)-1].At.Add(service.StewardMoveMargin)
	}
	return access, true
}

// stewardLastSeen is when the steward was last heard from, read as the steward
// detail route reads it. It is nil for a steward never seen.
func (s *Server) stewardLastSeen(ctx context.Context, stewardID string) *time.Time {
	var seen time.Time
	rec := s.durableStewardRecord(ctx, stewardID)
	if info, ok := s.controllerService.GetStewardInfo(stewardID); ok {
		info.UseRecordedHeartbeat(rec)
		seen = info.LastHeartbeat
	} else if rec != nil {
		seen = recordLastSeen(rec)
	}
	if seen.IsZero() {
		return nil
	}
	return &seen
}

// newStewardLogsResponse is the answer before anything has been read.
func newStewardLogsResponse(params stewardLogParams, now time.Time) stewardLogsResponse {
	response := stewardLogsResponse{
		Events: []stewardLogRecord{},
		Completeness: stewardLogCompleteness{
			WindowStart: params.windowStart(now, time.Time{}),
			Sources:     map[string]*stewardLogSourceState{},
		},
	}
	for _, source := range params.logSources() {
		response.Completeness.Sources[string(source)] = &stewardLogSourceState{Gaps: []stewardLogGap{}}
	}
	return response
}

// stewardLogParams is the validated query of GET /api/v1/stewards/{id}/logs.
type stewardLogParams struct {
	tail    int
	sources []timeseries.LogSource
	levels  []string // empty means all
	module  string
	since   time.Time // zero when absent
	until   time.Time // zero when absent
}

// parseStewardLogParams validates the query parameters. A non-empty message
// names the first invalid parameter and is the 400 INVALID_PARAMETER response
// text.
func parseStewardLogParams(q url.Values, now time.Time) (stewardLogParams, string) {
	var p stewardLogParams
	var ok bool

	if p.tail, ok = parseStewardLogTail(q.Get("tail")); !ok {
		return p, "tail must be an integer between 1 and 1000"
	}
	if p.sources, ok = parseStewardLogSources(q.Get("source")); !ok {
		return p, "source must be a comma list of steward, launcher, events"
	}
	if p.levels, ok = parseStewardLogLevels(q.Get("level")); !ok {
		return p, "level must be a comma list of DEBUG, INFO, WARN, ERROR, FATAL"
	}
	if p.since, ok = parseStewardLogTime(q.Get("since"), now); !ok {
		return p, "since must be a Go duration (e.g. 1h, 30m) or an RFC 3339 time"
	}
	if p.until, ok = parseStewardLogTime(q.Get("until"), now); !ok {
		return p, "until must be a Go duration (e.g. 1h, 30m) or an RFC 3339 time"
	}
	if !p.since.IsZero() && !p.until.IsZero() && p.since.After(p.until) {
		return p, "since must not be later than until"
	}

	// Cap module at 128 characters.
	if p.module = q.Get("module"); len(p.module) > 128 {
		return p, "module parameter exceeds maximum length of 128 characters"
	}

	return p, ""
}

// parseStewardLogTail parses the tail parameter (default 100, max 1000); ok is
// false for a value that is not an integer in 1..1000.
func parseStewardLogTail(tailStr string) (int, bool) {
	if tailStr == "" {
		return 100, true
	}
	v, err := strconv.Atoi(tailStr)
	if err != nil || v < 1 || v > 1000 {
		return 0, false
	}
	return v, true
}

// stewardLogSources are the values of the source parameter.
var stewardLogSources = map[string]timeseries.LogSource{
	"steward":  timeseries.LogSourceSteward,
	"launcher": timeseries.LogSourceLauncher,
	"events":   timeseries.LogSourceEvent,
}

// parseStewardLogSources parses the source parameter; absent means all.
func parseStewardLogSources(value string) ([]timeseries.LogSource, bool) {
	if value == "" {
		value = "steward,launcher,events"
	}
	var sources []timeseries.LogSource
	for _, item := range strings.Split(value, ",") {
		source, ok := stewardLogSources[item]
		if !ok {
			return nil, false
		}
		if !slices.Contains(sources, source) {
			sources = append(sources, source)
		}
	}
	return sources, true
}

// logSources are the requested sources that say how complete they are.
func (p stewardLogParams) logSources() []timeseries.LogSource {
	return slices.DeleteFunc(slices.Clone(p.sources), func(source timeseries.LogSource) bool {
		return source == timeseries.LogSourceEvent
	})
}

// parseStewardLogLevels parses the level parameter; absent means all.
func parseStewardLogLevels(value string) ([]string, bool) {
	if value == "" {
		return nil, true
	}
	levels := strings.Split(value, ",")
	for _, level := range levels {
		switch level {
		case "DEBUG", "INFO", "WARN", "ERROR", "FATAL":
		default:
			return nil, false
		}
	}
	return levels, true
}

// parseStewardLogTime parses since or until: a Go duration before now, or an
// RFC 3339 time. Absent is the zero time.
func parseStewardLogTime(value string, now time.Time) (time.Time, bool) {
	if value == "" {
		return time.Time{}, true
	}
	if d, err := time.ParseDuration(value); err == nil {
		return now.Add(-d), d >= 0
	}
	t, err := time.Parse(time.RFC3339, value)
	return t, err == nil && !t.IsZero()
}

// windowStart is since when given. Otherwise the window is the 24 hours that end
// at until, or now. When neither is given and newest, the newest entry held, is
// older than that, it is the 24 hours that end there, so a steward long offline
// still shows its last log.
func (p stewardLogParams) windowStart(now, newest time.Time) time.Time {
	if !p.since.IsZero() {
		return p.since
	}
	end := now
	if !p.until.IsZero() {
		end = p.until
	} else if !newest.IsZero() && newest.Before(now.Add(-stewardLogDefaultWindow)) {
		end = newest
	}
	return end.Add(-stewardLogDefaultWindow)
}

// stewardLogReader reads the held entries of one steward.
type stewardLogReader struct {
	ctx       context.Context
	store     timeseries.LogStore
	stewardID string
	params    stewardLogParams
	access    stewardLogAccess
}

// read fills response with the matching events and their completeness.
func (rd stewardLogReader) read(response *stewardLogsResponse, now time.Time) error {
	completeness := &response.Completeness
	// How far a log reaches is read before its entries: an entry that arrives in
	// between is shown, never promised.
	if err := rd.readThrough(completeness); err != nil {
		return err
	}
	newest, err := rd.newestHeld()
	if err != nil {
		return err
	}
	completeness.WindowStart = rd.params.windowStart(now, newest)
	if err := rd.readWithheld(completeness); err != nil {
		return err
	}
	if err := rd.readGaps(completeness); err != nil {
		return err
	}

	// One more than asked for tells whether there are older matches.
	entries, err := rd.store.Query(rd.ctx, rd.entryQuery(completeness.WindowStart, rd.params.tail+1))
	if err != nil {
		return err
	}
	if len(entries) > rd.params.tail {
		completeness.Truncated = true
		entries = entries[:rd.params.tail]
	}
	slices.Reverse(entries)
	response.Events = rollupStewardLogsByCorrelationID(entries, func(detected time.Time) bool {
		return rd.params.seesOutcomes() && (completeness.WithheldBefore == nil || detected.After(*completeness.WithheldBefore))
	})
	return rd.readRemoved(completeness)
}

// entryQuery selects the newest limit requested entries of the window.
func (rd stewardLogReader) entryQuery(start time.Time, limit int) timeseries.LogQuery {
	query := timeseries.LogQuery{
		StewardID: rd.stewardID,
		TenantIDs: rd.access.tenants,
		Sources:   rd.params.sources,
		Kinds:     []timeseries.LogKind{timeseries.LogKindEntry},
		Levels:    rd.params.levels,
		Since:     start,
		Until:     rd.params.until,
		Limit:     limit,
	}
	if rd.params.module != "" {
		query.Components = []string{rd.params.module}
	}
	return query
}

// newestHeld is the time of the newest requested entry the controller holds, or
// zero. It is read only when the request leaves the window open.
func (rd stewardLogReader) newestHeld() (time.Time, error) {
	if !rd.params.since.IsZero() || !rd.params.until.IsZero() {
		return time.Time{}, nil
	}
	entries, err := rd.store.Query(rd.ctx, rd.entryQuery(time.Time{}, 1))
	if err != nil || len(entries) == 0 {
		return time.Time{}, err
	}
	return entries[0].Time, nil
}

// readThrough sets how far each requested log reaches. The store has one time for the
// steward, whatever its tenant, so a time from before a withheld part is left out.
func (rd stewardLogReader) readThrough(completeness *stewardLogCompleteness) error {
	status, err := rd.store.Status(rd.ctx, rd.stewardID)
	if err != nil {
		return err
	}
	for _, source := range rd.params.logSources() {
		if through := status[source].Through; through.After(rd.access.withheldBefore) {
			completeness.Sources[string(source)].Through = &through
		} else if !through.IsZero() {
			completeness.WithheldBefore = &rd.access.withheldBefore
		}
	}
	return nil
}

// readWithheld says up to when requested entries of the window may be withheld. An
// entry that nobody can assign to a tenant may also be newer than the last move.
func (rd stewardLogReader) readWithheld(completeness *stewardLogCompleteness) error {
	before := rd.access.withheldBefore
	if before.IsZero() {
		return nil
	}
	query := rd.entryQuery(completeness.WindowStart, 1)
	query.TenantIDs = []string{service.UnknownStewardTenant}
	unassigned, err := rd.store.Query(rd.ctx, query)
	if err != nil {
		return err
	}
	if len(unassigned) > 0 && !unassigned[0].Time.Before(before) {
		before = unassigned[0].Time.Add(time.Millisecond)
	}
	if before.After(completeness.WindowStart) {
		completeness.WithheldBefore = &before
	}
	return nil
}

// readRemoved sets up to when the limits of the store removed entries of a
// requested source. It is read after the entries, so that it covers what was
// removed while they were read.
func (rd stewardLogReader) readRemoved(completeness *stewardLogCompleteness) error {
	status, err := rd.store.Status(rd.ctx, rd.stewardID)
	if err != nil {
		return err
	}
	for _, source := range rd.params.sources {
		if removed := status[source].RemovedThrough; removed.After(rd.access.withheldBefore) &&
			(completeness.RemovedThrough == nil || removed.After(*completeness.RemovedThrough)) {
			completeness.RemovedThrough = &removed
		}
	}
	return nil
}

// readGaps adds the gaps that overlap the window to their sources. A gap is
// stored at its end, so none that overlaps is older than the window.
func (rd stewardLogReader) readGaps(completeness *stewardLogCompleteness) error {
	sources := rd.params.logSources()
	if len(sources) == 0 {
		return nil
	}
	gaps, err := rd.store.Query(rd.ctx, timeseries.LogQuery{
		StewardID: rd.stewardID,
		TenantIDs: rd.access.tenants,
		Sources:   sources,
		Kinds:     []timeseries.LogKind{timeseries.LogKindGap},
		Since:     completeness.WindowStart,
		Limit:     stewardLogMaxGaps + 1,
	})
	if err != nil {
		return err
	}
	if len(gaps) > stewardLogMaxGaps {
		completeness.Truncated = true
		gaps = gaps[:stewardLogMaxGaps]
	}
	for _, e := range gaps {
		state := completeness.Sources[string(e.Source)]
		if gap := parseStewardLogGap(e); state != nil && rd.params.overlapsWindow(gap, completeness.WindowStart) {
			state.Gaps = append(state.Gaps, gap)
		}
	}
	for _, state := range completeness.Sources {
		sort.SliceStable(state.Gaps, func(i, j int) bool { return state.Gaps[i].From.Before(state.Gaps[j].From) })
	}
	return nil
}

// seesOutcomes reports whether the answer holds the outcome of each event it
// shows, when there is one. A level, a component or an until may leave it out.
func (p stewardLogParams) seesOutcomes() bool {
	return len(p.levels) == 0 && p.module == "" && p.until.IsZero()
}

// parseStewardLogGap reads a held gap. The controller wrote its times; one that
// is missing is the time of the gap itself.
func parseStewardLogGap(e timeseries.LogEntry) stewardLogGap {
	at := func(field string) time.Time {
		if t, err := time.Parse(time.RFC3339, e.Fields[field]); err == nil {
			return t
		}
		return e.Time
	}
	count, _ := strconv.ParseInt(e.Fields[logging.StewardLogFieldGapCount], 10, 64)
	return stewardLogGap{From: at(logging.StewardLogFieldGapFrom), To: at(logging.StewardLogFieldGapTo), Count: count}
}

// overlapsWindow reports whether part of gap lies between start and until.
func (p stewardLogParams) overlapsWindow(gap stewardLogGap, start time.Time) bool {
	return !gap.To.Before(start) && (p.until.IsZero() || !gap.From.After(p.until))
}

// rollupStewardLogsByCorrelationID turns entries, ordered oldest first, into
// records in the order of their detection. Log entries, and events without a
// correlation_id, are records of their own. Correlated events are merged into
// one record (detection = earlier timestamp, outcome = later). A detection
// without an outcome is marked PendingOutcome=true, unless seesOutcome is false for its
// time: the outcome may then be held and not shown. An outcome whose detection was cut
// off is a record of its own.
func rollupStewardLogsByCorrelationID(entries []timeseries.LogEntry, seesOutcome func(detected time.Time) bool) []stewardLogRecord {
	records := []stewardLogRecord{}
	paired := make(map[string]int) // correlation_id -> index of its record

	for _, e := range entries {
		if e.CorrelationID == "" || e.Source != timeseries.LogSourceEvent {
			records = append(records, stewardLogRecord{CorrelationID: e.CorrelationID, Detection: stewardEventOf(e)})
			continue
		}
		i, seen := paired[e.CorrelationID]
		if !seen {
			paired[e.CorrelationID] = len(records)
			records = append(records, stewardLogRecord{
				CorrelationID:  e.CorrelationID,
				Detection:      stewardEventOf(e),
				PendingOutcome: seesOutcome(e.Time) && e.Fields["event_kind"] != "outcome",
			})
			continue
		}
		if records[i].Outcome == nil {
			records[i].Outcome = stewardEventOf(e)
			records[i].PendingOutcome = false
		}
	}

	return records
}

// stewardEventOf converts a stored entry to its shape in the answer.
func stewardEventOf(e timeseries.LogEntry) *stewardLogEvent {
	return &stewardLogEvent{
		Timestamp:     e.Time,
		Level:         e.Level,
		Message:       e.Message,
		Component:     e.Component,
		Source:        string(e.Source),
		CorrelationID: e.CorrelationID,
		Fields:        e.Fields,
	}
}
