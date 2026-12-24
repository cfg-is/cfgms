// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

func testFrame(message string, fields map[string]string) *transportpb.LogEntry {
	return &transportpb.LogEntry{
		StewardId: "s1",
		Level:     transportpb.Severity_SEVERITY_INFO,
		Message:   message,
		Timestamp: timestamppb.Now(),
		Fields:    fields,
	}
}

func entryFields(seq int, extra ...string) map[string]string {
	fields := map[string]string{
		logging.StewardLogFieldKind:   logging.StewardLogKindEntry,
		logging.StewardLogFieldSource: logging.StewardLogSourceSteward,
		logging.StewardLogFieldEpoch:  "a1b2",
		logging.StewardLogFieldSeq:    fmt.Sprint(seq),
	}
	for i := 0; i+1 < len(extra); i += 2 {
		fields[extra[i]] = extra[i+1]
	}
	return fields
}

func watermark(seq int, through string) *transportpb.LogEntry {
	return testFrame("", entryFields(seq,
		logging.StewardLogFieldKind, logging.StewardLogKindWatermark,
		logging.StewardLogFieldThrough, through))
}

// streamFrames runs one stream of s1 through h and returns the acknowledged count.
func streamFrames(t *testing.T, h *LogStreamHandler, frames ...*transportpb.LogEntry) int64 {
	t.Helper()
	stream := newTestLogStream(peerContextWithCA(t, newTestCA(t), "s1"), frames...)
	require.NoError(t, h.HandleGRPC(stream))
	require.NotNil(t, stream.resp)
	assert.True(t, stream.resp.GetAcknowledged())
	return stream.resp.GetEntriesReceived()
}

func stewardLogStatus(t *testing.T, store timeseries.LogStore) timeseries.LogSourceStatus {
	t.Helper()
	held, err := store.Status(t.Context(), "s1")
	require.NoError(t, err)
	return held[timeseries.LogSourceSteward]
}

func TestLogStreamHandler_LogFrameMapping(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")

	got := streamFrames(t, h,
		testFrame("debug line", entryFields(1,
			logging.StewardLogFieldLevel, "DEBUG",
			logging.StewardLogFieldComponent, "convergence",
			"resource", "motd")),
		testFrame("unknown level", entryFields(2,
			logging.StewardLogFieldLevel, "TRACE",
			logging.StewardLogFieldSource, logging.StewardLogSourceLauncher)),
		testFrame("event", map[string]string{"event_kind": "detection"}),
	)
	assert.Equal(t, int64(3), got)

	byMessage := map[string]timeseries.LogEntry{}
	for _, e := range heldEntries(t, store, "s1") {
		byMessage[e.Message] = e
	}
	debug := byMessage["debug line"]
	assert.Equal(t, "DEBUG", debug.Level)
	assert.Equal(t, "convergence", debug.Component)
	assert.Equal(t, timeseries.LogSourceSteward, debug.Source)
	assert.Equal(t, "tenant-a", debug.TenantID)
	assert.Equal(t, "a1b2", debug.Epoch)
	assert.Equal(t, uint64(1), debug.Seq)
	assert.Equal(t, map[string]string{"resource": "motd"}, debug.Fields, "frame fields are not kept as fields")
	assert.WithinDuration(t, time.Now(), debug.Received, time.Minute)
	other := byMessage["unknown level"]
	assert.Equal(t, "INFO", other.Level, "an unknown log_level falls back to the severity")
	assert.Equal(t, timeseries.LogSourceLauncher, other.Source)
	assert.Equal(t, "launcher", other.Component)
	assert.Equal(t, timeseries.LogSourceEvent, byMessage["event"].Source)
}

// Entries without a readable sequence number are not copies of each other.
func TestLogStreamHandler_FramesWithoutASequenceAreEachAGap(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
	noSeq := func() *transportpb.LogEntry { return testFrame("line", entryFields(0, logging.StewardLogFieldSeq, "")) }

	assert.Equal(t, int64(2), streamFrames(t, h, noSeq(), noSeq()))
	assert.Len(t, heldEntries(t, store, "s1"), 2)
}

// One frame that the store would refuse must not keep its whole batch out.
func TestLogStreamHandler_FrameTheStoreRefusesDoesNotBlockItsBatch(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
	noTime := testFrame("no time", entryFields(2))
	noTime.Timestamp = timestamppb.New(time.Time{})
	noEventTime := testFrame("event without a time", nil)
	noEventTime.Timestamp = timestamppb.New(time.Time{})

	assert.Equal(t, int64(4), streamFrames(t, h,
		testFrame("good", entryFields(1)),
		noTime,
		testFrame("bad", entryFields(3, logging.StewardLogFieldEpoch, strings.Repeat("e", timeseries.MaxLogIDLength+1))),
		noEventTime,
	))
	assert.Len(t, heldEntries(t, store, "s1"), 4)
}

// A frame sent twice is acknowledged twice, so the steward can delete it, and
// stored once.
func TestLogStreamHandler_FrameSentTwiceIsStoredOnce(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")

	assert.Equal(t, int64(2), streamFrames(t, h, testFrame("a", entryFields(1)), testFrame("a", entryFields(1))))
	assert.Equal(t, int64(1), streamFrames(t, h, testFrame("a", entryFields(1))))
	assert.Len(t, heldEntries(t, store, "s1"), 1)
}

// A frame that cannot be read is acknowledged, or the steward would send it for
// ever, and is a gap: the log must not look complete over it.
func TestLogStreamHandler_UnreadableFramesAreGaps(t *testing.T) {
	for name, tc := range map[string]struct {
		fields  []string
		sources []timeseries.LogSource
	}{
		"kind":       {[]string{logging.StewardLogFieldKind, "other"}, []timeseries.LogSource{"steward"}},
		"empty kind": {[]string{logging.StewardLogFieldKind, ""}, []timeseries.LogSource{"steward"}},
		"source":     {[]string{logging.StewardLogFieldSource, "other"}, []timeseries.LogSource{"steward", "launcher"}},
		"sequence":   {[]string{logging.StewardLogFieldSeq, "18446744073709551616"}, []timeseries.LogSource{"steward"}},
		"through": {[]string{logging.StewardLogFieldKind, logging.StewardLogKindWatermark,
			logging.StewardLogFieldThrough, "yesterday"}, []timeseries.LogSource{"steward"}},
		"gap time": {[]string{logging.StewardLogFieldKind, logging.StewardLogKindGap,
			logging.StewardLogFieldGapFrom, time.Now().Format(time.RFC3339),
			logging.StewardLogFieldGapTo, "later"}, []timeseries.LogSource{"steward"}},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestLogStore(t)
			h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
			through := time.Now().Add(-time.Second).UTC().Truncate(time.Second)

			got := streamFrames(t, h, testFrame("secret text", entryFields(1, tc.fields...)), watermark(2, through.Format(time.RFC3339)))

			assert.Equal(t, int64(2), got)
			sources := []timeseries.LogSource{}
			for _, e := range heldEntries(t, store, "s1") {
				assert.Equal(t, timeseries.LogKindGap, e.Kind)
				assert.Equal(t, "1", e.Fields[logging.StewardLogFieldGapCount])
				assert.Empty(t, e.Message)
				sources = append(sources, e.Source)
			}
			assert.ElementsMatch(t, tc.sources, sources)
			assert.True(t, stewardLogStatus(t, store).Through.Equal(through))
		})
	}
}

func TestLogStreamHandler_GapIsStoredAtItsEnd(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
	to := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

	streamFrames(t, h, testFrame("", entryFields(1,
		logging.StewardLogFieldKind, logging.StewardLogKindGap,
		logging.StewardLogFieldGapFrom, to.Add(-time.Hour).Format(time.RFC3339),
		logging.StewardLogFieldGapTo, to.Format(time.RFC3339),
		logging.StewardLogFieldGapCount, "17")))

	entries := heldEntries(t, store, "s1")
	require.Len(t, entries, 1)
	assert.Equal(t, timeseries.LogKindGap, entries[0].Kind)
	assert.True(t, entries[0].Time.Equal(to))
	assert.Equal(t, "17", entries[0].Fields[logging.StewardLogFieldGapCount])
}

func TestLogStreamHandler_WatermarkIsNeverAheadOfTheController(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")

	assert.Equal(t, int64(1), streamFrames(t, h, watermark(1, time.Now().Add(48*time.Hour).Format(time.RFC3339))))

	held := stewardLogStatus(t, store)
	assert.False(t, held.Through.After(time.Now()))
	assert.WithinDuration(t, time.Now(), held.Through, time.Minute)
	assert.Empty(t, heldEntries(t, store, "s1"), "a watermark is not an entry")
}

func TestLogStreamHandler_WatermarkIsReadInUTC(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")

	streamFrames(t, h, watermark(1, "2026-01-02T10:00:00+24:00"))

	assert.Equal(t, time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC), stewardLogStatus(t, store).Through.UTC())
}

func TestLogStreamHandler_EntryFromTheFutureIsStoredAsNow(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
	future := time.Now().Add(48 * time.Hour).UTC()
	entry := testFrame("fast clock", entryFields(1))
	entry.Timestamp = timestamppb.New(future)
	lead := testFrame("small lead", entryFields(2))
	lead.Timestamp = timestamppb.New(time.Now().Add(2 * time.Minute))
	unencodable := testFrame("bad time", entryFields(3))
	unencodable.Timestamp = &timestamppb.Timestamp{Seconds: 1 << 60}

	assert.Equal(t, int64(3), streamFrames(t, h, entry, lead, unencodable))

	for _, e := range heldEntries(t, store, "s1") {
		switch e.Message {
		case "small lead":
			assert.NotContains(t, e.Fields, reportedTimeField)
			assert.True(t, e.Time.After(time.Now()))
		case "fast clock":
			assert.WithinDuration(t, time.Now(), e.Time, time.Minute)
			assert.Equal(t, future.Format(time.RFC3339Nano), e.Fields[reportedTimeField])
		default:
			assert.WithinDuration(t, time.Now(), e.Time, time.Minute)
		}
	}
}

// The times of a steward whose clock is wrong are corrected when it says its clock.
func TestLogStreamHandler_WrongClockIsCorrected(t *testing.T) {
	const ahead = 72 * time.Hour
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
	written := time.Now().Add(-time.Hour).UTC()
	reported := written.Add(ahead)
	sent := []string{logging.StewardLogFieldSent, time.Now().Add(ahead).Format(time.RFC3339Nano)}

	entry := testFrame("entry", entryFields(1, sent...))
	entry.Timestamp = timestamppb.New(reported)
	event := testFrame("event", map[string]string{sent[0]: sent[1]})
	event.Timestamp = timestamppb.New(reported)
	gap := testFrame("", entryFields(2, append(sent,
		logging.StewardLogFieldKind, logging.StewardLogKindGap,
		logging.StewardLogFieldGapFrom, reported.Add(-time.Hour).Format(time.RFC3339Nano),
		logging.StewardLogFieldGapTo, reported.Format(time.RFC3339Nano),
		logging.StewardLogFieldGapCount, "3")...))
	through := testFrame("", entryFields(3, append(sent,
		logging.StewardLogFieldKind, logging.StewardLogKindWatermark,
		logging.StewardLogFieldThrough, reported.Format(time.RFC3339Nano))...))
	streamFrames(t, h, entry, event, gap, through)

	entries := heldEntries(t, store, "s1")
	require.Len(t, entries, 3)
	for _, e := range entries {
		assert.WithinDuration(t, written, e.Time, time.Minute, e.Message)
		assert.NotContains(t, e.Fields, logging.StewardLogFieldSent)
		if e.Kind == timeseries.LogKindEntry {
			assert.Equal(t, reported.Format(time.RFC3339Nano), e.Fields[reportedTimeField])
			continue
		}
		from, to := gapSpan(e)
		assert.Equal(t, time.Hour, to.Sub(from).Round(time.Second))
	}
	assert.WithinDuration(t, written, stewardLogStatus(t, store).Through, time.Minute)
}

func TestClockOffset(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		sent        string
		known, want time.Duration
	}{
		"no clock":           {known: time.Hour, want: 0},
		"unreadable clock":   {sent: "soon", want: 0},
		"on its way":         {sent: now.Add(-10 * time.Second).Format(time.RFC3339Nano), want: 0},
		"behind":             {sent: now.Add(-time.Hour).Format(time.RFC3339Nano), want: -time.Hour},
		"stays with a delay": {sent: now.Add(time.Hour - time.Second).Format(time.RFC3339Nano), known: time.Hour, want: time.Hour},
		"the clock was set":  {sent: now.Format(time.RFC3339Nano), known: time.Hour, want: 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := clockOffset(map[string]string{logging.StewardLogFieldSent: tc.sent}, now, tc.known)
			assert.WithinDuration(t, now.Add(tc.want), now.Add(got), time.Millisecond)
		})
	}
}

// Each tenant learns only of its own part of a gap, and a gap that is sent again adds
// nothing.
func TestAssignTenants_GapOverMoves(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour) // the store refuses what is older than its limit
	at := func(hours int) time.Time { return start.Add(time.Duration(hours) * time.Hour) }
	tenancy := service.StewardTenancy{Current: "tenant-c", Moves: []business.StewardTenantMove{
		{FromTenantID: "tenant-a", At: at(10)}, {FromTenantID: "tenant-b", At: at(20)},
	}}
	gap := gapEntry(timeseries.LogEntry{Source: timeseries.LogSourceSteward, Epoch: "a1b2", Seq: 7, Received: at(31)}, at(5), at(30), 9)

	parts := assignTenants([]timeseries.LogEntry{gap}, tenancy)

	require.Len(t, parts, 3)
	for i, want := range []service.StewardTenure{
		{TenantID: "tenant-a", From: at(5), To: at(10)},
		{TenantID: "tenant-b", From: at(10), To: at(20)},
		{TenantID: "tenant-c", From: at(20), To: at(30)},
	} {
		from, to := gapSpan(parts[i])
		assert.Equal(t, want, service.StewardTenure{TenantID: parts[i].TenantID, From: from, To: to})
		assert.Equal(t, "0", parts[i].Fields[logging.StewardLogFieldGapCount], "its size is not known")
	}
	assert.Equal(t, parts, assignTenants([]timeseries.LogEntry{gap}, tenancy))

	store := newTestLogStore(t)
	for range 2 {
		require.NoError(t, store.Append(t.Context(), timeseries.LogBatch{StewardID: "s1", Entries: parts}))
	}
	assert.Len(t, heldEntries(t, store, "s1"), 3)
}

// What cannot be assigned with certainty belongs to no tenant. A gap has no text and
// is divided at the move.
func TestAssignTenants_AfterAMove(t *testing.T) {
	now := time.Now().UTC()
	movedAt := now.Add(-time.Hour)
	tenancy := service.StewardTenancy{Current: "tenant-b", Moves: []business.StewardTenantMove{
		{FromTenantID: "tenant-a", At: movedAt},
	}}
	at := func(when time.Time) timeseries.LogEntry {
		return timeseries.LogEntry{Kind: timeseries.LogKindEntry, Time: when, Received: now}
	}
	flushed := at(now.Add(-time.Minute))
	flushed.Fields = map[string]string{logging.StewardEventSourceField: logging.StewardEventSourceRepairFlush}
	for name, tc := range map[string]struct {
		entry timeseries.LogEntry
		want  string
	}{
		"long before":             {at(movedAt.Add(-time.Hour)), "tenant-a"},
		"just before":             {at(movedAt.Add(-time.Minute)), service.UnknownStewardTenant},
		"just after":              {at(movedAt.Add(time.Minute)), service.UnknownStewardTenant},
		"long after":              {at(now.Add(-time.Minute)), "tenant-b"},
		"no usable time":          {at(now), service.UnknownStewardTenant},
		"part of a log file":      {flushed, service.UnknownStewardTenant},
		"a gap that ends now":     {gapEntry(at(now), now.Add(-time.Minute), now, 2), "tenant-b"},
		"a gap just after a move": {gapEntry(at(now), movedAt, movedAt.Add(time.Second), 2), "tenant-b"},
	} {
		t.Run(name, func(t *testing.T) {
			assigned := assignTenants([]timeseries.LogEntry{tc.entry}, tenancy)
			require.Len(t, assigned, 1)
			assert.Equal(t, tc.want, assigned[0].TenantID)
			never := assignTenants([]timeseries.LogEntry{tc.entry}, service.StewardTenancy{Current: "tenant-b"})
			assert.Equal(t, "tenant-b", never[0].TenantID, "a steward that never moved has one tenant")
		})
	}
}

// The steward is moved while it sends: the open stream follows.
func TestLogStreamHandler_MoveWhileAStreamIsOpen(t *testing.T) {
	store := newTestLogStore(t)
	records := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, records.RegisterSteward(t.Context(), &business.StewardRecord{ID: "s1", TenantID: "tenant-a", Status: business.StewardStatusActive}))
	cs := service.NewControllerService(logging.NewNoopLogger())
	cs.SetStewardStore(records)
	h := NewLogStreamHandler(store, cs, logging.NewNoopLogger(), DefaultLogStreamConfig())
	in := &logStreamIngest{h: h, peerID: "s1"}
	event := func(message string, at time.Time) *transportpb.LogEntry {
		e := testFrame(message, nil)
		e.Timestamp = timestamppb.New(at)
		return e
	}

	require.NoError(t, in.accept(t.Context(), event("first", time.Now().Add(-time.Hour))))
	require.NoError(t, records.UpdateStewardTenant(t.Context(), "s1", "tenant-a", "tenant-b"))
	require.NoError(t, in.accept(t.Context(), event("near the move", time.Now())))
	require.NoError(t, in.accept(t.Context(), event("late", time.Now().Add(-time.Hour))))

	tenants := map[string]string{}
	for _, e := range heldEntries(t, store, "s1") {
		tenants[e.Message] = e.TenantID
	}
	assert.Equal(t, map[string]string{"first": "tenant-a", "near the move": service.UnknownStewardTenant, "late": "tenant-a"}, tenants)
}

// A field name that only becomes a frame field by cleaning is left out.
func TestLogStreamHandler_ForgedFieldNamesAreDropped(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
	fields := map[string]string{"note": "kept"}
	for _, r := range []string{"\x00", "\n", "\x1b", "\x7f"} {
		fields["log"+r+"kind"] = logging.StewardLogKindWatermark
	}

	streamFrames(t, h, testFrame("event", fields))

	entries := heldEntries(t, store, "s1")
	require.Len(t, entries, 1)
	assert.Equal(t, map[string]string{"note": "kept"}, entries[0].Fields)
}

func TestLogStreamHandler_RedactsAndSanitizesEveryStoredFrame(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")

	streamFrames(t, h,
		testFrame("log password=hunter2\r\nforged", entryFields(7, "password", "hunter2", "note", "a\x1bb")),
		testFrame("event token=hunter2\nforged", map[string]string{"password": "hunter2", "note": "a\x1bb"}),
	)

	entries := heldEntries(t, store, "s1")
	require.Len(t, entries, 2)
	for _, e := range entries {
		assert.NotContains(t, e.Message, "hunter2")
		assert.NotContains(t, e.Message, "\r")
		assert.Equal(t, "[REDACTED]", e.Fields["password"])
		assert.Equal(t, "a_b", e.Fields["note"])
	}
}

// A repair deletes the local data it sent once it is confirmed, so an event of
// its chunk size must be stored whole, line breaks too.
func TestLogStreamHandler_LargeEventIsStoredWhole(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
	line := `{"level":"ERROR","message":"<resource> & \"path\""}` + "\n"
	chunk := strings.Repeat(line, 32*1024/len(line)) + "the end"

	got := streamFrames(t, h, testFrame(chunk, map[string]string{"kind": "local_logs", "note": strings.Repeat("n", 5000)}))

	assert.Equal(t, int64(1), got)
	entries := heldEntries(t, store, "s1")
	require.Len(t, entries, 1)
	assert.Equal(t, chunk, entries[0].Message)
	assert.Len(t, entries[0].Fields["note"], 5000)
}

func TestLogStreamHandler_FrameSizeIsBounded(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1")
	fields := map[string]string{}
	for i := 0; i < 2000; i++ {
		fields[fmt.Sprintf("f%04d", i)] = strings.Repeat("<", 1024)
	}
	event := testFrame(strings.Repeat("é", 100*1024), fields)
	event.CorrelationId = strings.Repeat("c", 5000)

	assert.Equal(t, int64(1), streamFrames(t, h, event))

	entries := heldEntries(t, store, "s1")
	require.Len(t, entries, 1)
	assert.LessOrEqual(t, len(entries[0].Message), maxEventMessageBytes)
	assert.True(t, strings.HasSuffix(entries[0].Message, "[truncated]"))
	assert.Less(t, timeseries.LogEntrySize(entries[0]), int64(maxEventMessageBytes+maxFrameFieldBytes+4096))
}

func TestLogStreamHandler_MoreFramesThanOneBatch(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, LogStreamConfig{RateLimitPerSteward: 100000}, "s1")
	const n = 2*logFrameBatchSize + 1

	frames := make([]*transportpb.LogEntry, n)
	for i := range frames {
		frames[i] = testFrame("line", entryFields(i))
	}

	assert.Equal(t, int64(n), streamFrames(t, h, frames...))
	assert.Len(t, heldEntries(t, store, "s1"), n)
}

func TestLogStreamHandler_RateLimitedLogFrameNotCounted(t *testing.T) {
	store := newTestLogStore(t)
	h := newTestLogStreamHandler(t, store, LogStreamConfig{RateLimitPerSteward: 2}, "s1")
	frames := make([]*transportpb.LogEntry, 20)
	for i := range frames {
		frames[i] = testFrame("line", entryFields(i))
	}

	got := streamFrames(t, h, frames...)

	assert.Equal(t, int64(len(frames)), got+h.GetDropCount("s1"))
	assert.Len(t, heldEntries(t, store, "s1"), int(got))
}

// A watermark says that all before it has arrived, so after a frame that was
// dropped or not stored it is neither stored nor counted.
func TestLogStreamHandler_NoWatermarkAfterAMissedFrame(t *testing.T) {
	const through = "2026-01-02T10:00:00Z"
	t.Run("rate limit", func(t *testing.T) {
		store := newTestLogStore(t)
		h := newTestLogStreamHandler(t, store, LogStreamConfig{RateLimitPerSteward: 1}, "s1")
		stream := newTestLogStream(peerContextWithCA(t, newTestCA(t), "s1"),
			testFrame("a", entryFields(1)), testFrame("b", entryFields(2)), testFrame("c", entryFields(3)), watermark(4, through))
		stream.before = func(pos int) {
			if pos == 3 {
				time.Sleep(1500 * time.Millisecond) // the budget for the watermark
			}
		}

		require.NoError(t, h.HandleGRPC(stream))

		dropped := h.GetDropCount("s1")
		require.Positive(t, dropped)
		require.Less(t, dropped, int64(3), "the watermark itself must pass the rate limit")
		assert.Equal(t, 3-dropped, stream.resp.GetEntriesReceived())
		assert.True(t, stewardLogStatus(t, store).Through.IsZero())
	})
	t.Run("failed write", func(t *testing.T) {
		store := newTestLogStore(t)
		// The steward has no tenant while the first batch is written, so that write fails.
		h := newTestLogStreamHandler(t, store, LogStreamConfig{RateLimitPerSteward: 10000})
		frames := make([]*transportpb.LogEntry, logFrameBatchSize, logFrameBatchSize+1)
		for i := range frames {
			frames[i] = testFrame("line", entryFields(i))
		}
		stream := newTestLogStream(peerContextWithCA(t, newTestCA(t), "s1"), append(frames, watermark(9, through))...)
		stream.before = func(pos int) {
			if pos == logFrameBatchSize {
				require.NoError(t, h.controllerService.RegisterSteward("s1", "tenant-a", "", "active"))
			}
		}

		require.NoError(t, h.HandleGRPC(stream))

		assert.Zero(t, stream.resp.GetEntriesReceived())
		assert.True(t, stewardLogStatus(t, store).Through.IsZero())
		assert.Empty(t, heldEntries(t, store, "s1"))
	})
}

// An open stream holds a bounded amount in memory, also with few large frames.
func TestLogStreamHandler_LargeFramesAreStoredEarly(t *testing.T) {
	store := newTestLogStore(t)
	in := &logStreamIngest{h: newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1"), peerID: "s1"}
	for i := 0; i < 20; i++ {
		require.NoError(t, in.accept(t.Context(), testFrame(strings.Repeat("x", 60*1024), entryFields(i))))
		assert.Less(t, in.held, logFrameBatchBytes)
	}
	assert.NotEmpty(t, heldEntries(t, store, "s1"))
}

// An event is stored as it arrives: its stream may stay open for days.
func TestLogStreamHandler_EventIsStoredWhileTheStreamIsOpen(t *testing.T) {
	store := newTestLogStore(t)
	in := &logStreamIngest{h: newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), "s1"), peerID: "s1"}

	require.NoError(t, in.accept(t.Context(), testFrame("event", nil)))
	assert.Len(t, heldEntries(t, store, "s1"), 1)
}

// What cannot be stored is never confirmed: a log frame is left out of the count,
// an event fails the stream, because its sender does not read the count.
func TestLogStreamHandler_NothingIsConfirmedThatIsNotStored(t *testing.T) {
	closed := newTestLogStore(t)
	require.NoError(t, closed.Close())
	for name, h := range map[string]*LogStreamHandler{
		"store fails":    newTestLogStreamHandler(t, closed, DefaultLogStreamConfig(), "s1"),
		"no store":       newTestLogStreamHandler(t, nil, DefaultLogStreamConfig(), "s1"),
		"unknown tenant": newTestLogStreamHandler(t, newTestLogStore(t), DefaultLogStreamConfig()),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Zero(t, streamFrames(t, h, testFrame("lost", entryFields(1))))

			err := h.HandleGRPC(newTestLogStream(peerContextWithCA(t, newTestCA(t), "s1"), testFrame("lost", nil)))
			assert.Equal(t, codes.Unavailable, status.Code(err))
		})
	}
}

func TestLogStreamHandler_ConcurrentStreamsAllStored(t *testing.T) {
	store := newTestLogStore(t)
	const stewards, frames = 12, 20
	ids := make([]string, stewards)
	for i := range ids {
		ids[i] = fmt.Sprintf("steward-%d", i)
	}
	h := newTestLogStreamHandler(t, store, DefaultLogStreamConfig(), ids...)
	ca := newTestCA(t)
	var wg sync.WaitGroup
	for _, id := range ids {
		entries := make([]*transportpb.LogEntry, frames)
		for j := range entries {
			entries[j] = testFrame("line", entryFields(j))
			entries[j].StewardId = id
		}
		stream := newTestLogStream(peerContextWithCA(t, ca, id), entries...)
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, h.HandleGRPC(stream))
			assert.Equal(t, int64(frames), stream.resp.GetEntriesReceived())
		}()
	}
	wg.Wait()

	for _, id := range ids {
		assert.Len(t, heldEntries(t, store, id), frames)
	}
}
