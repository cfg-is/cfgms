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
	assert.Equal(t, "watermark", entries[0].Message, "the database provider refuses an empty message")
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
		assert.NotContains(t, e.Message, "\n")
		assert.Equal(t, "[REDACTED]", e.Fields["password"])
		assert.Equal(t, "a_b", e.Fields["note"])
		assert.Equal(t, "s1", e.Fields["steward_id"])
		if e.Fields[logging.StewardLogFieldKind] != nil {
			assert.Equal(t, "a1b2", e.Fields[logging.StewardLogFieldEpoch])
			assert.Equal(t, "7", e.Fields[logging.StewardLogFieldSeq])
			assert.Equal(t, "steward", e.Fields[logging.StewardLogFieldSource])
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

func TestLogStreamHandler_FailedWriteNotCounted(t *testing.T) {
	mgr := newTestLoggingManager(t)
	require.NoError(t, mgr.Close())
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())

	assert.Zero(t, streamFrames(t, h, "s1", logFrame("s1", "lost", entryFields(1))))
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
