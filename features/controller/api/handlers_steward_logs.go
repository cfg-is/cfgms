// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

// GET /api/v1/stewards/{id}/logs. Everything in a stored entry except
// steward_id and the tenant was written by the steward, which may be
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

	"github.com/cfgis/cfgms/pkg/logging"
	loggingInterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
)

const (
	// stewardLogDefaultWindow is the window of a request without since.
	stewardLogDefaultWindow = 24 * time.Hour

	// stewardLogWatermarkScan is the number of newest watermarks of a source
	// that are compared; stewardLogGapScan the number of newest gaps read.
	stewardLogWatermarkScan = 100
	stewardLogGapScan       = 1000

	// stewardLogMaxScan is the most entries one request takes from the provider
	// at a time. A steward that repeats one entry cannot make a read grow past it.
	stewardLogMaxScan = 5000

	// stewardLogFlushTimeout bounds the flush before a read.
	stewardLogFlushTimeout = 30 * time.Second

	// stewardLogEventSource is the source of an entry that is not log text.
	stewardLogEventSource = "event"
)

// Times that bound a query that has no lower or upper bound.
var (
	stewardLogEarliest = time.Unix(0, 0).UTC()
	stewardLogLatest   = time.Date(9999, time.December, 31, 0, 0, 0, 0, time.UTC)
)

// stewardLogEvent is the per-event shape returned in the logs response.
type stewardLogEvent struct {
	Timestamp     time.Time              `json:"timestamp"`
	Level         string                 `json:"level"`
	Message       string                 `json:"message"`
	Component     string                 `json:"component,omitempty"`
	Source        string                 `json:"source"`
	CorrelationID string                 `json:"correlation_id,omitempty"`
	Fields        map[string]interface{} `json:"fields,omitempty"`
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
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Count int64     `json:"count"`
}

// stewardLogSourceState says how complete the held log of one source is.
type stewardLogSourceState struct {
	Through *time.Time      `json:"through,omitempty"`
	Gaps    []stewardLogGap `json:"gaps"`
}

// stewardLogCompleteness says how complete the answer is.
type stewardLogCompleteness struct {
	LastSeen    *time.Time                        `json:"last_seen,omitempty"`
	WindowStart time.Time                         `json:"window_start"`
	HeldSince   *time.Time                        `json:"held_since,omitempty"`
	Truncated   bool                              `json:"truncated"`
	Sources     map[string]*stewardLogSourceState `json:"sources"`
}

// stewardLogsResponse is the data of the logs answer.
type stewardLogsResponse struct {
	Events       []stewardLogRecord     `json:"events"`
	Completeness stewardLogCompleteness `json:"completeness"`
}

// handleGetStewardLogs handles GET /api/v1/stewards/{id}/logs.
// Reads from the dedicated steward-event LoggingManager via QueryTimeRange,
// scopes to the path steward by post-filtering on steward_id, rolls up
// correlated detection+outcome pairs, and gates on the caller's tenant.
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

	// Containment resolves through ParentID ancestry, so "msp-ab" never matches "msp-a";
	// a root caller subject to the ADR-025 boundary needs a crossing (Issue #4715).
	if !s.authorizeStewardRead(w, r, stewardID, "GET /api/v1/stewards/{id}/logs") {
		return
	}

	response := newStewardLogsResponse(params, now)
	response.Completeness.LastSeen = s.stewardLastSeen(r.Context(), stewardID)

	s.mu.RLock()
	mgr := s.stewardEventLoggingManager
	s.mu.RUnlock()

	// Without a manager the controller holds nothing.
	if mgr != nil {
		reader := &stewardLogReader{ctx: r.Context(), mgr: mgr, stewardID: stewardID, params: params}
		if err := reader.read(&response, now); err != nil {
			s.logger.Error("Failed to query steward event log",
				"steward_id", stewardIDForLog,
				"error", logging.SanitizeLogValue(err.Error()),
			)
			s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to query event log", "QUERY_ERROR")
			return
		}
	}

	s.writeSuccessResponse(w, response)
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
	for _, source := range params.sources {
		response.Completeness.Sources[source] = &stewardLogSourceState{Gaps: []stewardLogGap{}}
	}
	return response
}

// stewardLogParams is the validated query of GET /api/v1/stewards/{id}/logs.
type stewardLogParams struct {
	tail    int
	sources []string // requested log sources
	events  bool     // entries without log_kind are requested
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
	if p.sources, p.events, ok = parseStewardLogSources(q.Get("source")); !ok {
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

// parseStewardLogSources parses the source parameter; absent means all.
func parseStewardLogSources(value string) (sources []string, events, ok bool) {
	all := []string{logging.StewardLogSourceSteward, logging.StewardLogSourceLauncher}
	if value == "" {
		return all, true, true
	}
	items := strings.Split(value, ",")
	for _, item := range items {
		if item != "events" && !slices.Contains(all, item) {
			return nil, false, false
		}
	}
	for _, source := range all {
		if slices.Contains(items, source) {
			sources = append(sources, source)
		}
	}
	return sources, slices.Contains(items, "events"), true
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
	mgr       *logging.LoggingManager
	stewardID string
	params    stewardLogParams
	logs      *bool // what sendsLogs found, nil before it looked
}

// read fills response with the matching events and their completeness.
func (rd *stewardLogReader) read(response *stewardLogsResponse, now time.Time) error {
	// The manager batches events (Issue #4857): flush so every accepted entry is
	// visible. A failed flush fails the read rather than serve a stale result.
	// The flush writes what other stewards sent too, so it goes on when this
	// request ends.
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(rd.ctx), stewardLogFlushTimeout)
	defer cancel()
	if err := rd.mgr.Flush(flushCtx); err != nil {
		return err
	}

	if heldSince, err := rd.mgr.HeldSince(); err != nil {
		return err
	} else if !heldSince.IsZero() {
		response.Completeness.HeldSince = &heldSince
	}
	if err := rd.readThrough(response.Completeness.Sources); err != nil {
		return err
	}
	newest, err := rd.newestHeld()
	if err != nil {
		return err
	}
	response.Completeness.WindowStart = rd.params.windowStart(now, newest)

	if err := rd.readGaps(&response.Completeness); err != nil {
		return err
	}

	entries, truncated, err := rd.readEntries(response.Completeness.WindowStart)
	if err != nil {
		return err
	}
	response.Completeness.Truncated = response.Completeness.Truncated || truncated
	response.Events = rollupStewardLogsByCorrelationID(entries, len(rd.params.levels) == 0)
	return nil
}

// query returns the newest limit entries that match filters, newest first, and
// the number the provider returned.
func (rd *stewardLogReader) query(filters map[string]interface{}, start, end time.Time, limit int) ([]loggingInterfaces.LogEntry, int, error) {
	filters["steward_id"] = rd.stewardID
	entries, err := rd.mgr.QueryTimeRange(rd.ctx, loggingInterfaces.TimeRangeQuery{
		StartTime: start,
		EndTime:   end,
		Filters:   filters,
		Limit:     limit,
		SortDesc:  true,
	})
	if err != nil {
		return nil, 0, err
	}

	// Defensive post-filter: the shared steward-event manager co-mingles all stewards;
	// the ACL gates endpoint access but does not scope the result set. Only entries
	// whose steward_id field exactly matches the path parameter are returned.
	returned := len(entries)
	own := entries[:0]
	for _, e := range entries {
		if sid, ok := e.Fields["steward_id"].(string); ok && sid == rd.stewardID {
			own = append(own, e)
		}
	}
	return own, returned, nil
}

// newest returns the newest limit entries that match filters. The last days are
// tried first: a steward that is connected has entries there, and the provider
// then reads only its recent files.
func (rd *stewardLogReader) newest(filters map[string]interface{}, limit int) ([]loggingInterfaces.LogEntry, error) {
	entries, _, err := rd.query(filters, time.Now().Add(-stewardLogDefaultWindow), stewardLogLatest, limit)
	if err != nil || len(entries) > 0 {
		return entries, err
	}
	if filters[logging.StewardLogFieldKind] != nil {
		if found, err := rd.sendsLogs(); err != nil || !found {
			return nil, err
		}
	}
	entries, _, err = rd.query(filters, stewardLogEarliest, stewardLogLatest, limit)
	return entries, err
}

// sendsLogs reports whether the controller holds any log frame of the steward. A
// steward that never sent one is so answered with one read of the whole store,
// not one for each source.
func (rd *stewardLogReader) sendsLogs() (bool, error) {
	if rd.logs == nil {
		frames, _, err := rd.query(map[string]interface{}{logging.StewardLogFieldKind: []string{
			logging.StewardLogKindEntry, logging.StewardLogKindWatermark, logging.StewardLogKindGap,
		}}, stewardLogEarliest, stewardLogLatest, 1)
		if err != nil {
			return false, err
		}
		found := len(frames) > 0
		rd.logs = &found
	}
	return *rd.logs, nil
}

// readThrough sets the through time of every requested source: the latest time a
// held watermark claims. A source without a watermark has none, also when some of
// its entries are held, because nothing says that they are all.
func (rd *stewardLogReader) readThrough(sources map[string]*stewardLogSourceState) error {
	for source, state := range sources {
		watermarks, err := rd.newest(map[string]interface{}{
			logging.StewardLogFieldKind:   logging.StewardLogKindWatermark,
			logging.StewardLogFieldSource: source,
		}, stewardLogWatermarkScan)
		if err != nil {
			return err
		}
		for _, e := range watermarks {
			through, ok := stewardLogFieldTime(e, logging.StewardLogFieldThrough)
			if ok && (state.Through == nil || through.After(*state.Through)) {
				state.Through = &through
			}
		}
	}
	return nil
}

// newestHeld is the time of the newest requested entry the controller holds, or
// zero. It is read only when the request leaves the window open.
func (rd *stewardLogReader) newestHeld() (time.Time, error) {
	var newest time.Time
	if !rd.params.since.IsZero() || !rd.params.until.IsZero() {
		return newest, nil
	}
	for _, filters := range rd.params.selections() {
		entries, err := rd.newest(filters, 1)
		if err != nil {
			return newest, err
		}
		if len(entries) > 0 && entries[0].Timestamp.After(newest) {
			newest = entries[0].Timestamp
		}
	}
	return newest, nil
}

// readGaps adds the gaps that overlap the window to their sources. A gap frame is
// dated at the end of its gap, so none that overlaps is older than the window.
func (rd *stewardLogReader) readGaps(completeness *stewardLogCompleteness) error {
	if len(rd.params.sources) == 0 {
		return nil
	}
	gaps, returned, err := rd.query(map[string]interface{}{
		logging.StewardLogFieldKind:   logging.StewardLogKindGap,
		logging.StewardLogFieldSource: slices.Clone(rd.params.sources),
	}, completeness.WindowStart, stewardLogLatest, stewardLogGapScan)
	if err != nil {
		return err
	}
	completeness.Truncated = returned >= stewardLogGapScan

	for _, e := range dedupeStewardLogs(gaps) {
		state := completeness.Sources[stewardLogField(e, logging.StewardLogFieldSource)]
		gap, ok := parseStewardLogGap(e)
		if state != nil && ok && rd.params.overlapsWindow(gap, completeness.WindowStart) {
			state.Gaps = append(state.Gaps, gap)
		}
	}
	for _, state := range completeness.Sources {
		sort.SliceStable(state.Gaps, func(i, j int) bool { return state.Gaps[i].From.Before(state.Gaps[j].From) })
	}
	return nil
}

// parseStewardLogGap reads a held gap frame. An unreadable count is shown as zero.
func parseStewardLogGap(e loggingInterfaces.LogEntry) (stewardLogGap, bool) {
	from, fromOK := stewardLogFieldTime(e, logging.StewardLogFieldGapFrom)
	to, toOK := stewardLogFieldTime(e, logging.StewardLogFieldGapTo)
	count, err := strconv.ParseInt(stewardLogField(e, logging.StewardLogFieldGapCount), 10, 64)
	if err != nil || count < 0 {
		count = 0
	}
	return stewardLogGap{From: from, To: to, Count: count}, fromOK && toOK
}

// overlapsWindow reports whether part of gap lies between start and until.
func (p stewardLogParams) overlapsWindow(gap stewardLogGap, start time.Time) bool {
	return !gap.To.Before(start) && (p.until.IsZero() || !gap.From.After(p.until))
}

// selections are the filters of the requested entries. Log entries and events
// are read apart: watermark and gap frames match neither.
func (p stewardLogParams) selections() []map[string]interface{} {
	var selections []map[string]interface{}
	if len(p.sources) > 0 {
		selections = append(selections, map[string]interface{}{
			logging.StewardLogFieldKind:   logging.StewardLogKindEntry,
			logging.StewardLogFieldSource: slices.Clone(p.sources),
		})
	}
	if p.events {
		// A nil filter value selects entries without the field.
		selections = append(selections, map[string]interface{}{logging.StewardLogFieldKind: nil})
	}
	for _, filters := range selections {
		if len(p.levels) > 0 {
			filters["level"] = p.levels
		}
		if p.module != "" {
			filters["component"] = p.module
		}
	}
	return selections
}

// readEntries returns the newest tail matches, oldest first, and whether older
// matches were cut off.
func (rd *stewardLogReader) readEntries(start time.Time) ([]loggingInterfaces.LogEntry, bool, error) {
	end := rd.params.until
	if end.IsZero() {
		end = stewardLogLatest
	}

	var matches []loggingInterfaces.LogEntry
	truncated := false
	for _, filters := range rd.params.selections() {
		found, cut, err := rd.newestMatches(filters, start, end)
		if err != nil {
			return nil, false, err
		}
		truncated = truncated || cut
		matches = append(matches, found...)
	}

	sortStewardLogs(matches)
	if len(matches) > rd.params.tail {
		truncated = true
		matches = matches[len(matches)-rd.params.tail:]
	}
	return matches, truncated, nil
}

// newestMatches returns at least the newest tail distinct entries that match
// filters, and one more when there is one. Frames sent twice make the provider
// return fewer distinct entries than asked for, so the limit grows until enough
// are found, including every entry that shares the oldest time of the tail, or
// until stewardLogMaxScan: cut then says that older matches may be missing.
func (rd *stewardLogReader) newestMatches(filters map[string]interface{}, start, end time.Time) (matches []loggingInterfaces.LogEntry, cut bool, err error) {
	tail := rd.params.tail
	for limit := tail + 1; ; limit = min(2*limit, stewardLogMaxScan) {
		entries, returned, err := rd.query(filters, start, end, limit)
		if err != nil {
			return nil, false, err
		}
		distinct := dedupeStewardLogs(entries)
		if returned < limit ||
			(len(distinct) > tail && distinct[len(distinct)-1].Timestamp.Before(distinct[tail-1].Timestamp)) {
			return distinct, false, nil
		}
		if limit == stewardLogMaxScan {
			return distinct, true, nil
		}
	}
}

// dedupeStewardLogs keeps one of the log frames that share steward, source,
// epoch and sequence. The caller has already scoped entries to one steward.
// Events carry no such identity and are all kept.
func dedupeStewardLogs(entries []loggingInterfaces.LogEntry) []loggingInterfaces.LogEntry {
	type identity struct{ kind, source, epoch, seq string }
	seen := make(map[identity]bool, len(entries))
	distinct := make([]loggingInterfaces.LogEntry, 0, len(entries))
	for _, e := range entries {
		id := identity{
			kind:   stewardLogField(e, logging.StewardLogFieldKind),
			source: stewardLogField(e, logging.StewardLogFieldSource),
			epoch:  stewardLogField(e, logging.StewardLogFieldEpoch),
			seq:    stewardLogField(e, logging.StewardLogFieldSeq),
		}
		if id.kind != "" && id.epoch != "" && id.seq != "" {
			if seen[id] {
				continue
			}
			seen[id] = true
		}
		distinct = append(distinct, e)
	}
	return distinct
}

// sortStewardLogs orders entries by time, then sequence, oldest first.
func sortStewardLogs(entries []loggingInterfaces.LogEntry) {
	sequence := func(e loggingInterfaces.LogEntry) uint64 {
		n, _ := strconv.ParseUint(stewardLogField(e, logging.StewardLogFieldSeq), 10, 64)
		return n
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if !entries[i].Timestamp.Equal(entries[j].Timestamp) {
			return entries[i].Timestamp.Before(entries[j].Timestamp)
		}
		return sequence(entries[i]) < sequence(entries[j])
	})
}

func stewardLogField(e loggingInterfaces.LogEntry, key string) string {
	value, _ := e.Fields[key].(string)
	return value
}

func stewardLogFieldTime(e loggingInterfaces.LogEntry, key string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, stewardLogField(e, key))
	return t.UTC(), err == nil
}

// rollupStewardLogsByCorrelationID turns entries, ordered oldest first, into
// records in the order of their detection. Log entries, and events without a
// correlation_id, are records of their own. Correlated events are merged into
// one record (detection = earlier timestamp, outcome = later). A detection with
// no paired outcome is marked PendingOutcome=true, unless allLevels is false:
// the outcome may then have been left out by the level filter. An outcome whose
// detection was cut off is a record of its own.
func rollupStewardLogsByCorrelationID(entries []loggingInterfaces.LogEntry, allLevels bool) []stewardLogRecord {
	records := []stewardLogRecord{}
	paired := make(map[string]int) // correlation_id -> index of its record

	for _, e := range entries {
		if e.CorrelationID == "" || stewardLogField(e, logging.StewardLogFieldKind) != "" {
			records = append(records, stewardLogRecord{
				CorrelationID: e.CorrelationID,
				Detection:     logEntryToStewardEvent(e),
			})
			continue
		}
		i, seen := paired[e.CorrelationID]
		if !seen {
			paired[e.CorrelationID] = len(records)
			records = append(records, stewardLogRecord{
				CorrelationID:  e.CorrelationID,
				Detection:      logEntryToStewardEvent(e),
				PendingOutcome: allLevels && stewardLogField(e, "event_kind") != "outcome",
			})
			continue
		}
		if records[i].Outcome == nil {
			records[i].Outcome = logEntryToStewardEvent(e)
			records[i].PendingOutcome = false
		}
	}

	return records
}

// logEntryToStewardEvent converts a LogEntry to the API response event shape.
func logEntryToStewardEvent(e loggingInterfaces.LogEntry) *stewardLogEvent {
	source := stewardLogEventSource
	if stewardLogField(e, logging.StewardLogFieldKind) != "" {
		source = stewardLogField(e, logging.StewardLogFieldSource)
	}
	return &stewardLogEvent{
		Timestamp:     e.Timestamp,
		Level:         e.Level,
		Message:       e.Message,
		Component:     e.Component,
		Source:        source,
		CorrelationID: e.CorrelationID,
		Fields:        e.Fields,
	}
}
