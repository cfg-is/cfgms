// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/logging"
	loggingInterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
)

func logFrame(stewardID, message string, fields map[string]string) *transportpb.LogEntry {
	return &transportpb.LogEntry{
		StewardId: stewardID,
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

// streamFrames runs one stream through h and returns the acknowledged count.
func streamFrames(t *testing.T, h *LogStreamHandler, stewardID string, frames ...*transportpb.LogEntry) int64 {
	t.Helper()
	stream := newTestLogStream(peerContextWithCA(t, newTestCA(t), stewardID), frames...)
	require.NoError(t, h.HandleGRPC(stream))
	require.NotNil(t, stream.resp)
	assert.True(t, stream.resp.GetAcknowledged())
	return stream.resp.GetEntriesReceived()
}

func TestLogStreamHandler_LogFrameMapping(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())

	got := streamFrames(t, h, "s1",
		logFrame("s1", "debug line", entryFields(1,
			logging.StewardLogFieldLevel, "DEBUG",
			logging.StewardLogFieldComponent, "convergence")),
		logFrame("s1", "unknown level", entryFields(2,
			logging.StewardLogFieldLevel, "TRACE",
			logging.StewardLogFieldSource, logging.StewardLogSourceLauncher)),
	)
	assert.Equal(t, int64(2), got)

	byMessage := map[string]loggingInterfaces.LogEntry{}
	for _, e := range queryAllEntries(t, mgr) {
		byMessage[e.Message] = e
	}
	debug := byMessage["debug line"]
	assert.Equal(t, "DEBUG", debug.Level)
	assert.Equal(t, "convergence", debug.Component)
	assert.Equal(t, "steward", debug.ServiceName)
	assert.Equal(t, "s1", debug.Fields["steward_id"])
	other := byMessage["unknown level"]
	assert.Equal(t, "INFO", other.Level, "an unknown log_level falls back to the severity")
	assert.Equal(t, "launcher", other.ServiceName)
}

func TestLogStreamHandler_UnreadableFramesCountedNotStored(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())

	got := streamFrames(t, h, "s1",
		logFrame("s1", "bad kind", entryFields(1, logging.StewardLogFieldKind, "other")),
		logFrame("s1", "empty kind", entryFields(2, logging.StewardLogFieldKind, "")),
		logFrame("s1", "bad source", entryFields(3, logging.StewardLogFieldSource, "other")),
		logFrame("s1", "bad through", entryFields(4,
			logging.StewardLogFieldKind, logging.StewardLogKindWatermark,
			logging.StewardLogFieldThrough, "yesterday")),
		logFrame("s1", "bad gap", entryFields(5,
			logging.StewardLogFieldKind, logging.StewardLogKindGap,
			logging.StewardLogFieldGapFrom, time.Now().Format(time.RFC3339),
			logging.StewardLogFieldGapTo, "later")),
	)

	assert.Equal(t, int64(5), got, "a frame the steward would resend for ever is acknowledged")
	assert.Empty(t, queryAllEntries(t, mgr))
}

func TestLogStreamHandler_WatermarkClampedAndEmptyMessageFilled(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())

	streamFrames(t, h, "s1", logFrame("s1", "", entryFields(1,
		logging.StewardLogFieldKind, logging.StewardLogKindWatermark,
		logging.StewardLogFieldThrough, time.Now().Add(48*time.Hour).Format(time.RFC3339))))

	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 1)
	through, err := time.Parse(time.RFC3339, entries[0].Fields[logging.StewardLogFieldThrough].(string))
	require.NoError(t, err)
	assert.False(t, through.After(time.Now()))
	assert.WithinDuration(t, time.Now(), through, time.Minute)
	assert.Equal(t, "(no message)", entries[0].Message, "the database provider refuses an empty message")
}

func TestLogStreamHandler_EntryFromTheFutureIsStoredAsNow(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	future := time.Now().Add(48 * time.Hour).UTC()
	entry := logFrame("s1", "fast clock", entryFields(1))
	entry.Timestamp = timestamppb.New(future)
	lead := logFrame("s1", "small lead", entryFields(2))
	lead.Timestamp = timestamppb.New(time.Now().Add(time.Minute))

	streamFrames(t, h, "s1", entry, lead)

	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 2)
	for _, e := range entries {
		if e.Message == "small lead" {
			assert.Nil(t, e.Fields[reportedTimeField])
			assert.True(t, e.Timestamp.After(time.Now()))
			continue
		}
		assert.WithinDuration(t, time.Now(), e.Timestamp, time.Minute)
		assert.Equal(t, future.Format(time.RFC3339Nano), e.Fields[reportedTimeField])
	}
}

// RFC 3339 parsing accepts an offset that cannot be written back.
func TestLogStreamHandler_FrameTimesAreStoredInUTC(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	watermark := func(seq int, through string) *transportpb.LogEntry {
		return logFrame("s1", "", entryFields(seq,
			logging.StewardLogFieldKind, logging.StewardLogKindWatermark, logging.StewardLogFieldThrough, through))
	}

	got := streamFrames(t, h, "s1",
		watermark(1, "2026-01-02T10:00:00+24:00"),
		watermark(2, "9999-12-31T23:59:59-01:00"))

	assert.Equal(t, int64(2), got)
	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 1, "a time outside the years 1 to 9999 is unreadable")
	assert.Equal(t, "2026-01-01T10:00:00Z", entries[0].Fields[logging.StewardLogFieldThrough])
}

// A field name that only becomes a protocol name by cleaning is left out.
func TestLogStreamHandler_ForgedFieldNamesAreDropped(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	fields := map[string]string{"note": "kept"}
	for _, r := range []string{"\x00", "\n", "\x1b", "\x7f"} {
		fields["log"+r+"kind"] = logging.StewardLogKindWatermark
	}

	streamFrames(t, h, "s1", logFrame("s1", "event", fields))

	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 1)
	assert.Equal(t, "kept", entries[0].Fields["note"])
	for name := range entries[0].Fields {
		assert.NotContains(t, name, "log")
	}
}

// The columns of the database provider bound every kind of frame.
func TestLogStreamHandler_EventFitsTheDatabaseColumns(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	event := logFrame("s1", "", nil)
	event.CorrelationId = strings.Repeat("é", 300)

	streamFrames(t, h, "s1", event)

	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 1)
	assert.Equal(t, "(no message)", entries[0].Message)
	assert.LessOrEqual(t, len([]rune(entries[0].CorrelationID)), 255)
}

func TestLogStreamHandler_RedactsAndSanitizesEveryStoredFrame(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	extra := []string{"password", "hunter2", "note", "a\nb"}

	event := map[string]string{"password": "hunter2", "note": "a\nb"}
	streamFrames(t, h, "s1",
		logFrame("s1", "log password=hunter2\r\nforged", entryFields(7, extra...)),
		logFrame("s1", "event token=hunter2\nforged", event),
	)

	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 2)
	for _, e := range entries {
		assert.NotContains(t, e.Message, "hunter2")
		assert.NotContains(t, e.Message, "\r")
		assert.Equal(t, "[REDACTED]", e.Fields["password"])
		assert.Equal(t, "a\nb", e.Fields["note"])
		assert.Equal(t, "s1", e.Fields["steward_id"])
		if e.Fields[logging.StewardLogFieldKind] != nil {
			assert.Equal(t, "a1b2", e.Fields[logging.StewardLogFieldEpoch])
			assert.Equal(t, "7", e.Fields[logging.StewardLogFieldSeq])
			assert.Equal(t, "steward", e.Fields[logging.StewardLogFieldSource])
		}
	}
}

// A repair deletes the local data it sent once it is confirmed, so an event of
// its chunk size must be stored whole, line breaks too.
func TestLogStreamHandler_LargeEventIsStoredWhole(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	line := `{"level":"ERROR","message":"<resource> & \"path\""}` + "\n"
	chunk := strings.Repeat(line, 32*1024/len(line)) + "the end"

	got := streamFrames(t, h, "s1", logFrame("s1", chunk, map[string]string{"kind": "local_logs", "note": strings.Repeat("n", 5000)}))

	assert.Equal(t, int64(1), got)
	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 1)
	assert.Equal(t, chunk, entries[0].Message)
	assert.Len(t, entries[0].Fields["note"], 5000)
}

// The worst text a frame can carry still leaves a line the provider reads.
func TestLogStreamHandler_LargestFrameStaysReadable(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	fields := map[string]string{}
	for i := 0; i < 50; i++ {
		fields[fmt.Sprintf("%02d%s", i, strings.Repeat("<", 1000))] = strings.Repeat("<", 10000)
	}

	got := streamFrames(t, h, "s1",
		logFrame("s1", strings.Repeat("<", 200*1024), fields),
		logFrame("s1", "next", nil))

	assert.Equal(t, int64(2), got)
	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 2)
	for _, e := range entries {
		if e.Message != "next" {
			assert.Len(t, e.Message, maxEventMessageBytes)
			assert.True(t, strings.HasSuffix(e.Message, "[truncated]"))
		}
	}
}

// A frame that the provider could not encode or read back must not spoil the
// batch or the file it shares with other frames.
func TestLogStreamHandler_HostileFrameDoesNotSpoilTheLog(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())

	badTime := logFrame("s1", "bad time", entryFields(1))
	badTime.Timestamp = &timestamppb.Timestamp{Seconds: 1 << 60}
	huge := entryFields(2)
	for i := 0; i < 2000; i++ {
		huge[fmt.Sprintf("f%04d", i)] = strings.Repeat("<", 1024)
	}

	got := streamFrames(t, h, "s1", badTime, logFrame("s1", strings.Repeat("é", 2000), huge))

	assert.Equal(t, int64(2), got)
	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 2, "both frames must be readable")
	for _, e := range entries {
		assert.Equal(t, "steward", e.Fields[logging.StewardLogFieldSource])
	}
}

func TestLogStreamHandler_MoreFramesThanOneBatch(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), LogStreamConfig{RateLimitPerSteward: 100000})
	const n = 2*logFrameBatchSize + 1

	frames := make([]*transportpb.LogEntry, n)
	for i := range frames {
		frames[i] = logFrame("s1", "line", entryFields(i))
	}

	assert.Equal(t, int64(n), streamFrames(t, h, "s1", frames...))
	assert.Len(t, queryAllEntries(t, mgr), n)
}

func TestLogStreamHandler_RateLimitedLogFrameNotCounted(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), LogStreamConfig{RateLimitPerSteward: 2})
	frames := make([]*transportpb.LogEntry, 20)
	for i := range frames {
		frames[i] = logFrame("s1", "line", entryFields(i))
	}

	got := streamFrames(t, h, "s1", frames...)

	assert.Equal(t, int64(len(frames)), got+h.GetDropCount("s1"))
	assert.Len(t, queryAllEntries(t, mgr), int(got))
}

// A watermark says that all before it has arrived, so after a missed frame it is
// neither stored nor counted.
func TestLogStreamHandler_NoWatermarkAfterAMissedFrame(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), LogStreamConfig{RateLimitPerSteward: 100000})
	in := &logStreamIngest{h: h, peerID: "s1", failures: mgr.FlushFailures()}
	watermark := logFrame("s1", "", entryFields(9,
		logging.StewardLogFieldKind, logging.StewardLogKindWatermark,
		logging.StewardLogFieldThrough, time.Now().Format(time.RFC3339)))

	in.accept(t.Context(), logFrame("s1", "held", entryFields(1)))
	in.missed = true // what the rate limit and a failed write do
	in.accept(t.Context(), watermark)

	assert.Equal(t, int64(1), in.finish(t.Context()))
	entries := queryAllEntries(t, mgr)
	require.Len(t, entries, 1)
	assert.Equal(t, "held", entries[0].Message)
}

// An open stream holds a bounded amount in memory, also with few large frames.
func TestLogStreamHandler_LargeFramesAreWrittenEarly(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	in := &logStreamIngest{h: h, peerID: "s1", failures: mgr.FlushFailures()}
	for i := 0; i < 20; i++ {
		in.accept(t.Context(), logFrame("s1", strings.Repeat("x", 60*1024), entryFields(i)))
		assert.Less(t, in.held, logFrameBatchBytes)
		assert.LessOrEqual(t, len(in.batch), 5)
	}
	assert.Equal(t, int64(20), in.finish(t.Context()))
}

func TestLogStreamHandler_FailedWriteNotCounted(t *testing.T) {
	mgr := newTestLoggingManager(t)
	require.NoError(t, mgr.Close())
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())

	assert.Zero(t, streamFrames(t, h, "s1", logFrame("s1", "lost", entryFields(1))))
}

// Streams share the provider's buffer: a flush of somebody else that failed may
// have lost the frames of this one.
func TestLogStreamHandler_FlushFailureOfAnotherCallerNotCounted(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	in := &logStreamIngest{h: h, peerID: "s1", failures: mgr.FlushFailures() - 1} // one failed since the start

	in.accept(t.Context(), logFrame("s1", "maybe lost", entryFields(1)))
	assert.Zero(t, in.finish(t.Context()))
}

func TestLogStreamHandler_NoManagerStoresNoLogFrame(t *testing.T) {
	h := NewLogStreamHandler(nil, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	assert.Zero(t, streamFrames(t, h, "s1", logFrame("s1", "lost", entryFields(1))))
}

func TestLogStreamHandler_ConcurrentStreamsAllDurable(t *testing.T) {
	mgr := newTestLoggingManager(t)
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())
	ca := newTestCA(t)
	const stewards, frames = 12, 20

	streams := make([]*testLogStream, stewards)
	for i := range streams {
		id := fmt.Sprintf("steward-%d", i)
		entries := make([]*transportpb.LogEntry, frames)
		for j := range entries {
			entries[j] = logFrame(id, "line", entryFields(j))
		}
		streams[i] = newTestLogStream(peerContextWithCA(t, ca, id), entries...)
	}
	var wg sync.WaitGroup
	for _, stream := range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, h.HandleGRPC(stream))
		}()
	}
	wg.Wait()

	for _, stream := range streams {
		require.NotNil(t, stream.resp)
		assert.Equal(t, int64(frames), stream.resp.GetEntriesReceived())
	}
	entries, err := mgr.QueryTimeRange(t.Context(), loggingInterfaces.TimeRangeQuery{
		StartTime: time.Unix(0, 0), EndTime: time.Now().Add(time.Hour),
	})
	require.NoError(t, err)
	assert.Len(t, entries, stewards*frames, "acknowledged frames are readable without another flush")
}

// A caller that arrives while a flush runs must wait for a later one, and the
// callers that arrive together share it.
func TestGroupFlush_SharesOnlyAFlushStartedAfterTheCall(t *testing.T) {
	var g groupFlush
	var started atomic.Int32
	release := make(chan struct{})
	flush := func() error {
		if started.Add(1) == 1 {
			<-release
		}
		return nil
	}
	var wg sync.WaitGroup
	call := func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, g.do(flush))
		}()
	}

	call()
	require.Eventually(t, func() bool { return started.Load() == 1 }, 5*time.Second, time.Millisecond)
	call()
	require.Eventually(t, func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.pending != nil
	}, 5*time.Second, time.Millisecond)
	g.mu.Lock()
	next := g.pending
	g.mu.Unlock()
	call()
	select {
	case <-next.done:
		t.Fatal("the next flush must not finish while the first one runs")
	default:
	}
	// Give the third caller time to join the pending round.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	assert.Equal(t, int32(2), started.Load())
}
