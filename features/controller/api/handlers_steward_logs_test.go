// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/service"
	controllerTransport "github.com/cfgis/cfgms/features/controller/transport"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// stewardLogsFixture is a server whose log store is filled through the real
// LogStream handler and read through the router.
type stewardLogsFixture struct {
	server    *Server
	store     timeseries.LogStore
	apiKey    string
	stewardID string
}

func newStewardLogsFixture(t *testing.T) *stewardLogsFixture {
	t.Helper()
	server := setupTestServer(t)
	return &stewardLogsFixture{
		server: server,
		store:  setTestLogStore(t, server),
		apiKey: NewTestKey(t, server, []string{"steward:read-logs"}),
		stewardID: registerTestSteward(t, server.controllerService, map[string]string{
			"hostname": "log-host", "os": "linux",
		}),
	}
}

// setTestLogStore gives server the log store of a single-node controller.
func setTestLogStore(t *testing.T, server *Server) timeseries.LogStore {
	t.Helper()
	store := pkgtesting.SetupTestStorage(t).GetLogStore()
	require.NotNil(t, store)
	server.SetStewardLogStore(store)
	return store
}

// ingestStewardFrames streams frames as stewardID.
func ingestStewardFrames(t *testing.T, server *Server, stewardID string, frames ...*transportpb.LogEntry) {
	t.Helper()
	h := controllerTransport.NewLogStreamHandler(server.GetStewardLogStore(), server.controllerService, logging.NewNoopLogger(),
		controllerTransport.LogStreamConfig{RateLimitPerSteward: 10000})
	for _, f := range frames {
		f.StewardId = stewardID
	}
	require.NoError(t, h.HandleGRPC(&readbackLogStream{ctx: readbackPeerContext(t, stewardID), entries: frames}))
}

func (f *stewardLogsFixture) ingest(t *testing.T, frames ...*transportpb.LogEntry) {
	t.Helper()
	ingestStewardFrames(t, f.server, f.stewardID, frames...)
}

func (f *stewardLogsFixture) get(t *testing.T, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+f.stewardID+"/logs?"+query, nil)
	req.Header.Set("X-API-Key", f.apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)
	return rec
}

func (f *stewardLogsFixture) read(t *testing.T, query string) stewardLogsResponse {
	t.Helper()
	rec := f.get(t, query)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return decodeData[stewardLogsResponse](t, rec)
}

func logMessages(response stewardLogsResponse) []string {
	out := []string{}
	for _, record := range response.Events {
		out = append(out, record.Detection.Message)
	}
	return out
}

func entryFrame(source string, seq int, at time.Time, message string) *transportpb.LogEntry {
	return &transportpb.LogEntry{
		Level: transportpb.Severity_SEVERITY_INFO, Message: message, Timestamp: timestamppb.New(at),
		Fields: map[string]string{
			logging.StewardLogFieldKind: logging.StewardLogKindEntry, logging.StewardLogFieldSource: source,
			logging.StewardLogFieldEpoch: "e1", logging.StewardLogFieldSeq: fmt.Sprint(seq),
		},
	}
}

func watermarkFrame(source string, seq int, through time.Time) *transportpb.LogEntry {
	frame := entryFrame(source, seq, through, "")
	frame.Fields[logging.StewardLogFieldKind] = logging.StewardLogKindWatermark
	frame.Fields[logging.StewardLogFieldThrough] = through.UTC().Format(time.RFC3339Nano)
	return frame
}

func gapFrame(source string, seq int, from, to time.Time, count int) *transportpb.LogEntry {
	frame := entryFrame(source, seq, to, "")
	frame.Fields[logging.StewardLogFieldKind] = logging.StewardLogKindGap
	frame.Fields[logging.StewardLogFieldGapFrom] = from.UTC().Format(time.RFC3339)
	frame.Fields[logging.StewardLogFieldGapTo] = to.UTC().Format(time.RFC3339)
	frame.Fields[logging.StewardLogFieldGapCount] = fmt.Sprint(count)
	return frame
}

func eventFrame(at time.Time, correlationID, message string) *transportpb.LogEntry {
	return &transportpb.LogEntry{
		Level: transportpb.Severity_SEVERITY_WARNING, Message: message,
		Timestamp: timestamppb.New(at), CorrelationId: correlationID,
	}
}

func TestStewardLogs_IngestToRead(t *testing.T) {
	f := newStewardLogsFixture(t)
	now := time.Now().Add(-time.Minute).Truncate(time.Second)

	frames := []*transportpb.LogEntry{}
	for i := 0; i < 5; i++ {
		frame := entryFrame("steward", i, now.Add(time.Duration(i)*time.Second), fmt.Sprintf("entry-%d", i))
		frame.CorrelationId = "shared"
		frames = append(frames, frame)
	}
	frames = append(frames,
		entryFrame("steward", 0, now, "entry-0"), // sent twice
		entryFrame("launcher", 0, now.Add(10*time.Second), "launcher-line"),
		eventFrame(now.Add(20*time.Second), "pair", "drift"),
		eventFrame(now.Add(21*time.Second), "pair", "fixed"),
		eventFrame(now.Add(22*time.Second), "open", "unfinished"),
		watermarkFrame("steward", 100, now.Add(30*time.Second)),
		gapFrame("steward", 101, now.Add(-time.Hour), now.Add(-30*time.Minute), 17),
		gapFrame("steward", 101, now.Add(-time.Hour), now.Add(-30*time.Minute), 17),
		gapFrame("launcher", 102, now.Add(-100*time.Hour), now.Add(-99*time.Hour), 3),
	)
	f.ingest(t, frames...)

	response := f.read(t, "")
	assert.Equal(t, []string{"entry-0", "entry-1", "entry-2", "entry-3", "entry-4", "launcher-line", "drift", "unfinished"},
		logMessages(response), "five entries of one correlation id are five records, and no watermark or gap is an event")
	for _, record := range response.Events[:5] {
		assert.Equal(t, "steward", record.Detection.Source)
		assert.Equal(t, "shared", record.CorrelationID)
		assert.Nil(t, record.Outcome)
		assert.False(t, record.PendingOutcome)
	}
	assert.Equal(t, "launcher", response.Events[5].Detection.Source)
	assert.Equal(t, "event", response.Events[6].Detection.Source)
	require.NotNil(t, response.Events[6].Outcome)
	assert.Equal(t, "fixed", response.Events[6].Outcome.Message)
	assert.True(t, response.Events[7].PendingOutcome)

	c := response.Completeness
	assert.False(t, c.Truncated)
	require.NotNil(t, c.LastSeen)
	info, ok := f.server.controllerService.GetStewardInfo(f.stewardID)
	require.True(t, ok)
	assert.True(t, info.LastHeartbeat.Equal(*c.LastSeen))
	assert.WithinDuration(t, time.Now().Add(-24*time.Hour), c.WindowStart, time.Minute)
	require.NotNil(t, c.Sources["steward"].Through)
	assert.True(t, c.Sources["steward"].Through.Equal(now.Add(30*time.Second)))
	require.Len(t, c.Sources["steward"].Gaps, 1)
	assert.Equal(t, int64(17), c.Sources["steward"].Gaps[0].Count)
	assert.Empty(t, c.Sources["launcher"].Gaps, "a gap before the window is not reported")
	assert.Nil(t, c.Sources["launcher"].Through, "entries without a watermark do not say how far the log reaches")
	assert.Nil(t, c.RemovedThrough)
}

func TestStewardLogs_TailReturnsNewest(t *testing.T) {
	f := newStewardLogsFixture(t)
	base := time.Now().Add(-time.Hour).Truncate(time.Second)
	for stream := 0; stream < 3; stream++ {
		frames := []*transportpb.LogEntry{}
		for i := 0; i < 5; i++ {
			n := stream*5 + i
			frames = append(frames, entryFrame("steward", n, base.Add(time.Duration(n)*time.Second), fmt.Sprint(n)))
		}
		f.ingest(t, frames...)
	}
	// The newest frame is held many times over.
	copies := []*transportpb.LogEntry{}
	for i := 0; i < 20; i++ {
		copies = append(copies, entryFrame("steward", 14, base.Add(14*time.Second), "14"))
	}
	f.ingest(t, copies...)

	response := f.read(t, "tail=3")
	assert.Equal(t, []string{"12", "13", "14"}, logMessages(response))
	assert.True(t, response.Completeness.Truncated)

	response = f.read(t, "tail=15")
	assert.Len(t, response.Events, 15)
	assert.False(t, response.Completeness.Truncated)
}

func TestStewardLogs_EqualTimesOrderBySequence(t *testing.T) {
	f := newStewardLogsFixture(t)
	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	f.ingest(t, entryFrame("steward", 10, at, "10"), entryFrame("steward", 9, at, "9"), entryFrame("steward", 11, at, "11"))

	assert.Equal(t, []string{"10", "11"}, logMessages(f.read(t, "tail=2")))
}

func TestStewardLogs_Filters(t *testing.T) {
	f := newStewardLogsFixture(t)
	now := time.Now().Truncate(time.Second)
	debug := entryFrame("steward", 1, now.Add(-3*time.Hour), "old-debug")
	debug.Fields[logging.StewardLogFieldLevel] = "DEBUG"
	debug.Fields[logging.StewardLogFieldComponent] = "dna"
	fatal := entryFrame("launcher", 2, now.Add(-2*time.Hour), "launcher-fatal")
	fatal.Fields[logging.StewardLogFieldLevel] = "FATAL"
	f.ingest(t, debug, fatal, eventFrame(now.Add(-time.Hour), "", "warn-event"),
		watermarkFrame("steward", 3, now), watermarkFrame("launcher", 4, now))

	for query, want := range map[string][]string{
		"source=steward":            {"old-debug"},
		"source=launcher":           {"launcher-fatal"},
		"source=events":             {"warn-event"},
		"source=launcher,events":    {"launcher-fatal", "warn-event"},
		"level=DEBUG,FATAL":         {"old-debug", "launcher-fatal"},
		"level=WARN":                {"warn-event"},
		"module=dna":                {"old-debug"},
		"since=150m":                {"launcher-fatal", "warn-event"},
		"since=90m":                 {"warn-event"},
		"until=150m":                {"old-debug"},
		"tail=1&source=launcher":    {"launcher-fatal"},
		"since=4h&until=150m":       {"old-debug"},
		"module=no-such-thing":      {},
		"level=INFO&source=steward": {},
		url.Values{
			"since": {now.Add(-150 * time.Minute).Format(time.RFC3339)},
			"until": {now.Add(-90 * time.Minute).Format(time.RFC3339)},
		}.Encode(): {"launcher-fatal"},
	} {
		assert.Equal(t, want, logMessages(f.read(t, query)), query)
	}

	assert.Empty(t, f.read(t, "source=events").Completeness.Sources)
	sources := f.read(t, "source=launcher").Completeness.Sources
	assert.Len(t, sources, 1)
	assert.Contains(t, sources, "launcher")
}

func TestStewardLogs_LongOfflineStewardShowsItsLastDay(t *testing.T) {
	f := newStewardLogsFixture(t)
	last := time.Now().Add(-10 * 24 * time.Hour).Truncate(time.Second)
	f.ingest(t,
		entryFrame("steward", 1, last.Add(-30*time.Hour), "older"),
		entryFrame("steward", 2, last.Add(-time.Hour), "last-day"),
		gapFrame("steward", 3, last.Add(-3*time.Hour), last.Add(-2*time.Hour), 4),
		watermarkFrame("steward", 4, last),
	)

	response := f.read(t, "")
	assert.Equal(t, []string{"last-day"}, logMessages(response))
	assert.True(t, response.Completeness.WindowStart.Equal(last.Add(-25*time.Hour)), "24 hours up to the newest entry")
	assert.Len(t, response.Completeness.Sources["steward"].Gaps, 1)

	until := last.Add(-10 * time.Hour)
	response = f.read(t, url.Values{"until": {until.Format(time.RFC3339)}}.Encode())
	assert.Equal(t, []string{"older"}, logMessages(response), "until without since is the 24 hours before it")
	assert.True(t, response.Completeness.WindowStart.Equal(until.Add(-24*time.Hour)))

	response = f.read(t, "since=1h")
	assert.Empty(t, response.Events)
	require.NotNil(t, response.Completeness.Sources["steward"].Through)
}

// A steward that reports only events has no watermark. Its last events show too.
func TestStewardLogs_LongOfflineStewardWithOnlyEvents(t *testing.T) {
	f := newStewardLogsFixture(t)
	last := time.Now().Add(-10 * 24 * time.Hour).Truncate(time.Second)
	f.ingest(t, eventFrame(last, "", "last-event"))

	assert.Equal(t, []string{"last-event"}, logMessages(f.read(t, "")))
}

// One log that is recent does not hide how far the other one, older, reaches.
func TestStewardLogs_OldLauncherLogNextToARecentStewardLog(t *testing.T) {
	f := newStewardLogsFixture(t)
	old := time.Now().Add(-5 * 24 * time.Hour).Truncate(time.Second)
	f.ingest(t, entryFrame("launcher", 1, old, "old"), watermarkFrame("launcher", 2, old))
	f.ingest(t, watermarkFrame("steward", 1, time.Now()))

	response := f.read(t, "source=launcher")
	assert.Equal(t, []string{"old"}, logMessages(response))
	response = f.read(t, "since=1h")
	assert.Empty(t, response.Events)
	require.NotNil(t, response.Completeness.Sources["launcher"].Through)
	assert.True(t, response.Completeness.Sources["launcher"].Through.Equal(old))
}

// The answer says up to when the limits of the store removed entries.
func TestStewardLogs_SaysWhenEntriesWereRemoved(t *testing.T) {
	f := newStewardLogsFixture(t)
	limits := timeseries.DefaultLogLimits()
	limits.MaxEntries = 20
	small, err := (&sqlite.SQLiteProvider{}).CreateLogStore(map[string]interface{}{
		"path": ":memory:", timeseries.LogLimitsConfigKey: limits})
	require.NoError(t, err)
	t.Cleanup(func() { _ = small.Close() })
	f.server.SetStewardLogStore(small)
	now := time.Now().UTC().Truncate(time.Second)
	entries := make([]timeseries.LogEntry, limits.MaxEntries+1)
	for i := range entries {
		entries[i] = timeseries.LogEntry{
			TenantID: "test-tenant", Source: timeseries.LogSourceSteward, Kind: timeseries.LogKindEntry,
			Time: now.Add(time.Duration(i-len(entries)) * time.Second), Received: now, Level: "INFO", Message: "line",
		}
	}
	require.NoError(t, small.Append(t.Context(), timeseries.LogBatch{StewardID: f.stewardID, Entries: entries}))

	c := f.read(t, "").Completeness
	require.NotNil(t, c.RemovedThrough)
	assert.False(t, c.RemovedThrough.Before(entries[0].Time))
	assert.Nil(t, f.read(t, "source=launcher,events").Completeness.RemovedThrough, "only the requested sources count")
}

// Every steward shares the store. A request must stay well inside the write
// timeout of the server, also for a steward with nothing in it.
func TestStewardLogs_AnswersFastNextToTheLogsOfOthers(t *testing.T) {
	f := newStewardLogsFixture(t)
	const others, perSteward = 20, 1000
	now := time.Now().UTC()
	entries := make([]timeseries.LogEntry, perSteward)
	for i := range entries {
		entries[i] = timeseries.LogEntry{
			TenantID: "test-tenant", Source: timeseries.LogSourceEvent, Kind: timeseries.LogKindEntry,
			Time: now.Add(-time.Duration(i) * time.Second), Received: now, Level: "INFO", Message: "convergence detection",
			Fields: map[string]string{"event_kind": "detection", "resource_id": "motd"},
		}
	}
	for i := 0; i < others; i++ {
		require.NoError(t, f.store.Append(t.Context(), timeseries.LogBatch{StewardID: fmt.Sprintf("other-%d", i), Entries: entries}))
	}

	start := time.Now()
	response := f.read(t, "")
	took := time.Since(start)

	t.Logf("a request next to %d entries of other stewards took %s", others*perSteward, took)
	assert.Empty(t, response.Events)
	assert.Less(t, took, 3*time.Second, "the server gives up writing an answer after 15 s")
}

func TestStewardLogs_PendingOutcomeIsOnlyClaimedWhenKnown(t *testing.T) {
	f := newStewardLogsFixture(t)
	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	outcome := eventFrame(now, "cut", "outcome without its detection")
	outcome.Fields = map[string]string{"event_kind": "outcome"}
	f.ingest(t, outcome, eventFrame(now.Add(time.Second), "open", "unfinished"))

	response := f.read(t, "")
	require.Len(t, response.Events, 2)
	assert.False(t, response.Events[0].PendingOutcome)
	assert.True(t, response.Events[1].PendingOutcome)

	response = f.read(t, "level=WARN")
	require.Len(t, response.Events, 2)
	assert.False(t, response.Events[1].PendingOutcome, "the level filter may have left the outcome out")

	f.ingest(t, eventFrame(now.Add(-time.Hour), "late", "detection"), eventFrame(now.Add(-10*time.Minute), "late", "its outcome"))
	response = f.read(t, "until=30m")
	assert.Equal(t, []string{"detection"}, logMessages(response))
	assert.False(t, response.Events[0].PendingOutcome, "the outcome is later than until")
	require.NotNil(t, f.read(t, "").Events[0].Outcome)
}

func TestStewardLogs_StewardWithoutLog(t *testing.T) {
	f := newStewardLogsFixture(t)

	rec := f.get(t, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), `"through"`)
	var body struct {
		Data struct {
			Events       []json.RawMessage `json:"events"`
			Completeness struct {
				Sources map[string]map[string]json.RawMessage `json:"sources"`
			} `json:"completeness"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.NotNil(t, body.Data.Events)
	assert.Empty(t, body.Data.Events)
	for _, source := range []string{"steward", "launcher"} {
		assert.JSONEq(t, "[]", string(body.Data.Completeness.Sources[source]["gaps"]), source)
	}
}

func TestStewardLogs_InvalidParameters(t *testing.T) {
	f := newStewardLogsFixture(t)
	for _, query := range []string{
		"tail=0", "tail=1001", "tail=x",
		"source=controller", "source=steward,", "source=event",
		"level=TRACE", "level=info", "level=INFO,",
		"since=yesterday", "since=-1h", "until=tomorrow", "until=-5m", "since=1h&until=2h",
		"module=" + strings.Repeat("m", 129),
	} {
		rec := f.get(t, query)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", query, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "INVALID_PARAMETER", query)
	}
}

func TestStewardLogs_SiblingTenantRefused(t *testing.T) {
	f := newStewardReadFixture(t)
	ingestStewardFrames(t, f.server, f.clientSteward, entryFrame("steward", 1, time.Now(), "client-line"))
	read := func(tenantID string) *httptest.ResponseRecorder {
		key := NewEphemeralTestKey(t, f.server, []string{"steward:read-logs"}, tenantID, 5*time.Minute)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+f.clientSteward+"/logs", nil)
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		f.server.router.ServeHTTP(rec, req)
		return rec
	}

	owner := read(stewardReadClient)
	require.Equal(t, http.StatusOK, owner.Code, owner.Body.String())
	assert.Contains(t, owner.Body.String(), "client-line")
	sibling := read(stewardReadOtherMS)
	assert.Equal(t, http.StatusNotFound, sibling.Code, sibling.Body.String())
	assert.NotContains(t, sibling.Body.String(), "client-line")
}

func TestStewardLogs_RootCallerNeedsCrossing(t *testing.T) {
	f := newStewardReadFixture(t)
	ingestStewardFrames(t, f.server, f.clientSteward, entryFrame("steward", 1, time.Now(), "client-line"))
	path, vars := "/api/v1/stewards/"+f.clientSteward+"/logs", map[string]string{"id": f.clientSteward}
	operator := boundRootOperator("steward-logs-crossing")

	rec := f.get(t, f.server.handleGetStewardLogs, operator, path, vars)
	assertCrossingChallenge(t, rec, stewardReadMSP)
	assert.NotContains(t, rec.Body.String(), "client-line")

	grantCrossing(t, f.server, operator.ID, stewardReadClient)
	rec = f.get(t, f.server.handleGetStewardLogs, operator, path, vars)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"client-line"}, logMessages(decodeData[stewardLogsResponse](t, rec)))
}

// An entry stays with the tenant the steward had when the entry was written, also
// when it arrives after the move.
func TestStewardLogs_EntriesFromBeforeAMoveStayWithTheOldTenant(t *testing.T) {
	server, records, _ := setupMoveStewardServer(t)
	server.controllerService.SetStewardStore(records)
	setTestLogStore(t, server)
	const id = "s-moved-log"
	require.NoError(t, server.controllerService.RegisterSteward(id, "source-tenant", "addr", "registered"))
	seedSteward(t, records, &business.StewardRecord{ID: id, TenantID: "source-tenant", Status: business.StewardStatusRegistered})
	before := time.Now().Add(-10 * time.Minute)

	ingestStewardFrames(t, server, id, entryFrame("steward", 1, before, "before"), eventFrame(before, "", "event before"),
		gapFrame("steward", 2, before.Add(-time.Minute), before, 5))
	require.Equal(t, http.StatusOK, postMoveSteward(server, id, "dest-tenant").Code)
	moved, err := records.GetSteward(t.Context(), id)
	require.NoError(t, err)
	require.Len(t, moved.TenantMoves, 1)
	movedAt := moved.TenantMoves[0].At
	ingestStewardFrames(t, server, id,
		entryFrame("steward", 3, before.Add(time.Minute), "before, late"), eventFrame(before.Add(time.Minute), "", "event before, late"),
		entryFrame("steward", 4, movedAt.Add(time.Second), "near the move"),
		gapFrame("steward", 5, before, movedAt.Add(time.Second), 9))

	rec := readLogsAs(t, server, id, "dest-tenant", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "source-tenant")
	answer := decodeData[stewardLogsResponse](t, rec)
	assert.Empty(t, answer.Events)
	gaps := answer.Completeness.Sources["steward"].Gaps
	require.Len(t, gaps, 1, "the gap from before the move belongs to the old tenant")
	assert.True(t, gaps[0].From.Equal(movedAt), "the new tenant's part of the gap starts at the move")
	assert.Zero(t, gaps[0].Count)
	require.NotNil(t, answer.Completeness.WithheldBefore)
	assert.True(t, movedAt.Add(service.StewardMoveMargin).Equal(*answer.Completeness.WithheldBefore))

	assert.Equal(t, http.StatusNotFound, readLogsAs(t, server, id, "source-tenant", "").Code, "the old tenant has no steward any more")

	// A caller who may read both tenants gets everything.
	all := decodeData[stewardLogsResponse](t, readLogsAs(t, server, id, testRootTenantID, ""))
	assert.Len(t, all.Events, 5)
	assert.Len(t, all.Completeness.Sources["steward"].Gaps, 3)
	assert.Nil(t, all.Completeness.WithheldBefore)
}

// readLogsAs reads the log of a steward with an API key of a tenant.
func readLogsAs(t *testing.T, server *Server, stewardID, tenantID, query string) *httptest.ResponseRecorder {
	t.Helper()
	key := NewEphemeralTestKey(t, server, []string{"steward:read-logs"}, tenantID, 5*time.Minute)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+stewardID+"/logs?"+query, nil)
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

// The steward went from the client to another tenant and back. The client reads its
// two periods and nothing of the one in between.
func TestStewardLogs_MovedAwayAndBack(t *testing.T) {
	f := newStewardReadFixture(t)
	now := time.Now()
	moveRecord(t, f, business.StewardTenantMove{FromTenantID: stewardReadClient, At: now.Add(-3 * time.Hour)},
		business.StewardTenantMove{FromTenantID: stewardReadOtherMS, At: now.Add(-time.Hour)})
	flushed := eventFrame(now.Add(-30*time.Minute), "", "text of a log file")
	flushed.Fields = map[string]string{logging.StewardEventSourceField: logging.StewardEventSourceRepairFlush}
	detection := eventFrame(now.Add(-4*time.Hour), "corr-1", "detected")
	outcome := eventFrame(now.Add(-2*time.Hour), "corr-1", "outcome of the other tenant")
	ingestStewardFrames(t, f.server, f.clientSteward,
		entryFrame("steward", 1, now.Add(-4*time.Hour), "first period"),
		entryFrame("steward", 2, now.Add(-2*time.Hour), "of the other tenant"),
		entryFrame("steward", 3, now.Add(-time.Hour), "at the move"),
		entryFrame("steward", 4, now.Add(-10*time.Minute), "second period"),
		detection, outcome, flushed)

	response := decodeData[stewardLogsResponse](t, readLogsAs(t, f.server, f.clientSteward, stewardReadClient, ""))
	assert.ElementsMatch(t, []string{"first period", "detected", "second period"}, logMessages(response))
	for _, record := range response.Events {
		assert.False(t, record.PendingOutcome, "an outcome that is withheld is not pending")
	}
	require.NotNil(t, response.Completeness.WithheldBefore)
	assert.WithinDuration(t, now.Add(-30*time.Minute), *response.Completeness.WithheldBefore, time.Second,
		"text that nobody can assign to a tenant is withheld, and the answer says so")

	recent := decodeData[stewardLogsResponse](t, readLogsAs(t, f.server, f.clientSteward, stewardReadClient, "since=20m"))
	assert.Equal(t, []string{"second period"}, logMessages(recent))
	assert.Nil(t, recent.Completeness.WithheldBefore, "nothing of this window is withheld")

	all := decodeData[stewardLogsResponse](t, readLogsAs(t, f.server, f.clientSteward, testRootTenantID, ""))
	assert.Subset(t, logMessages(all), []string{"at the move", "of the other tenant", "text of a log file"})
}

// How far the log had arrived, and up to when it was removed, before the steward left
// another tenant is that tenant's. The answer says that something is withheld, also
// when all of it is older than the window.
func TestStewardLogs_TimesFromBeforeAMoveAreLeftOut(t *testing.T) {
	f := newStewardReadFixture(t)
	written := time.Now().Add(-72 * time.Hour)
	ingestStewardFrames(t, f.server, f.clientSteward, entryFrame("steward", 1, written, "old line"), watermarkFrame("steward", 2, written))
	moveRecord(t, f, business.StewardTenantMove{FromTenantID: stewardReadOtherMS, At: time.Now().Add(-48 * time.Hour)})
	operator := boundRootOperator("steward-logs-moved")
	read := func() stewardLogsResponse {
		rec := f.get(t, f.server.handleGetStewardLogs, operator, "/api/v1/stewards/"+f.clientSteward+"/logs", map[string]string{"id": f.clientSteward})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return decodeData[stewardLogsResponse](t, rec)
	}

	// A root caller with a crossing into the present tenant only.
	grantCrossing(t, f.server, operator.ID, stewardReadClient)
	one := read()
	assert.Nil(t, one.Completeness.Sources["steward"].Through)
	require.NotNil(t, one.Completeness.WithheldBefore)

	grantCrossing(t, f.server, operator.ID, stewardReadOtherMS)
	both := read()
	assert.NotNil(t, both.Completeness.Sources["steward"].Through)
}

// This node has not heard of the move yet, the record has.
func TestStewardLogs_StaleRegistryDoesNotKeepTheOldTenantReading(t *testing.T) {
	f := newStewardReadFixture(t)
	ingestStewardFrames(t, f.server, f.clientSteward, entryFrame("steward", 1, time.Now(), "client-line"))
	st, _ := newTestStewardDurableStore(t)
	seedSteward(t, st, &business.StewardRecord{ID: f.clientSteward, TenantID: stewardReadOtherMS, Status: business.StewardStatusActive,
		TenantMoves: []business.StewardTenantMove{{FromTenantID: stewardReadClient, At: time.Now()}}})
	f.server.controllerService.SetStewardStore(st)

	rec := readLogsAs(t, f.server, f.clientSteward, stewardReadClient, "")

	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "client-line")
}

// moveRecord gives the client's steward a record with the given moves.
func moveRecord(t *testing.T, f *stewardReadFixture, moves ...business.StewardTenantMove) {
	t.Helper()
	st, _ := newTestStewardDurableStore(t)
	seedSteward(t, st, &business.StewardRecord{ID: f.clientSteward, TenantID: stewardReadClient, Status: business.StewardStatusActive,
		TenantMoves: []business.StewardTenantMove{move}})
	f.server.controllerService.SetStewardStore(st)
}
