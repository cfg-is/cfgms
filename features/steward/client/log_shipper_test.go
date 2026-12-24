// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package client_test

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/pkg/logging"
)

// logCollector is a controller side that keeps what it confirms and nothing else.
type logCollector struct {
	transportpb.UnimplementedStewardTransportServer
	mu       sync.Mutex
	kept     []*transportpb.LogEntry
	mode     string // "", "refuse" (stream error), "short" (confirms one frame fewer)
	attempts int
}

func (c *logCollector) set(mode string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mode = mode
}

func (c *logCollector) LogStream(stream grpc.ClientStreamingServer[transportpb.LogEntry, transportpb.LogStreamResponse]) error {
	var got []*transportpb.LogEntry
	for {
		f, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		got = append(got, f)
	}
	c.mu.Lock()
	c.attempts++
	mode := c.mode
	if mode == "" {
		c.kept = append(c.kept, got...)
	}
	c.mu.Unlock()
	switch mode {
	case "refuse":
		return status.Error(codes.Unavailable, "refused")
	case "short":
		return stream.SendAndClose(&transportpb.LogStreamResponse{EntriesReceived: int64(len(got) - 1), Acknowledged: true})
	}
	return stream.SendAndClose(&transportpb.LogStreamResponse{EntriesReceived: int64(len(got)), Acknowledged: true})
}

func (c *logCollector) tried() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.attempts
}

// of returns the kept frames of one kind.
func (c *logCollector) of(kind string) []*transportpb.LogEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*transportpb.LogEntry
	for _, f := range c.kept {
		if f.GetFields()[logging.StewardLogFieldKind] == kind {
			out = append(out, f)
		}
	}
	return out
}

func messages(frames []*transportpb.LogEntry) []string {
	var out []string
	for _, f := range frames {
		out = append(out, f.GetMessage())
	}
	return out
}

func keepAsIs(e logoutbox.Entry) logoutbox.Entry { return e }

func startShipper(t *testing.T, cfg client.LogShipperConfig, c transportpb.StewardTransportClient) (stop func()) {
	t.Helper()
	cfg.Interval, cfg.Pause = 20*time.Millisecond, 5*time.Millisecond
	if cfg.Redact == nil {
		cfg.Redact = keepAsIs
	}
	s, err := client.NewLogShipper(cfg)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, func() transportpb.StewardTransportClient { return c }, "stw-1", nil)
	}()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

func openStore(t *testing.T, dir string, limits logoutbox.Limits) (*logoutbox.Writer, *logoutbox.Reader) {
	t.Helper()
	w, err := logoutbox.OpenWriter(dir, limits)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	r, err := logoutbox.OpenReader(dir, logoutbox.ReaderOptions{})
	require.NoError(t, err)
	return w, r
}

func appendN(t *testing.T, w logoutbox.Appender, from, to int) []string {
	t.Helper()
	var want []string
	for i := from; i <= to; i++ {
		msg := fmt.Sprintf("entry %04d", i)
		require.NoError(t, w.Append(logoutbox.Entry{Time: time.Now().UTC(), Level: "INFO", Component: "file", Message: msg}))
		want = append(want, msg)
	}
	return want
}

var testLimits = logoutbox.Limits{MaxBytes: 1 << 20, SegmentBytes: 1 << 16}

func TestLogShipper_NothingLostAcrossADisconnect(t *testing.T) {
	srv := &logCollector{}
	c := serveTransport(t, srv)
	dir := t.TempDir()
	w, r := openStore(t, dir, testLimits)

	want := appendN(t, w, 1, 60)
	stop := startShipper(t, client.LogShipperConfig{Sources: []client.LogSource{{Name: "steward", Store: r}}}, c)
	require.Eventually(t, func() bool { return len(srv.of("entry")) == 60 }, 20*time.Second, 10*time.Millisecond)

	// The controller refuses while the steward goes on logging, then the process ends.
	srv.set("refuse")
	want = append(want, appendN(t, w, 61, 200)...)
	before := srv.tried()
	require.Eventually(t, func() bool { return srv.tried() > before }, 20*time.Second, 10*time.Millisecond)
	stop()
	require.NoError(t, w.Close())

	// A new process opens the same store and the controller takes logs again.
	srv.set("")
	w2, r2 := openStore(t, dir, testLimits)
	want = append(want, appendN(t, w2, 201, 210)...)
	startShipper(t, client.LogShipperConfig{Sources: []client.LogSource{{Name: "steward", Store: r2}}}, c)
	require.Eventually(t, func() bool { return len(srv.of("entry")) >= 210 }, 30*time.Second, 10*time.Millisecond)
	assert.Equal(t, want, messages(srv.of("entry")), "every entry, once, in order")
	assert.Empty(t, srv.of("gap"))
}

func TestLogShipper_KeepsWhatWasNotConfirmed(t *testing.T) {
	srv := &logCollector{mode: "short"}
	c := serveTransport(t, srv)
	w, r := openStore(t, t.TempDir(), testLimits)
	appendN(t, w, 1, 3)
	startShipper(t, client.LogShipperConfig{Sources: []client.LogSource{{Name: "steward", Store: r}}}, c)

	require.Eventually(t, func() bool { return srv.tried() >= 1 }, 20*time.Second, 10*time.Millisecond)
	assert.True(t, r.Pending())
	srv.set("")
	require.Eventually(t, func() bool { return len(srv.of("entry")) == 3 }, 20*time.Second, 10*time.Millisecond)
}

func TestLogShipper_FrameCarriesTheEntryRedacted(t *testing.T) {
	srv := &logCollector{}
	c := serveTransport(t, srv)
	w, r := openStore(t, t.TempDir(), testLimits)
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)
	require.NoError(t, w.Append(logoutbox.Entry{
		Time: at, Level: "DEBUG", Component: "service", Message: "start failed: hunter2", CorrelationID: "corr-1",
		// A module cannot pass its own text off as the frame's bookkeeping.
		Fields: map[string]string{"error": "access denied", "log_kind": "watermark", "log_source": "launcher"},
	}))
	startShipper(t, client.LogShipperConfig{
		Sources: []client.LogSource{{Name: "steward", Store: r}},
		Redact: func(e logoutbox.Entry) logoutbox.Entry {
			e.Message = strings.ReplaceAll(e.Message, "hunter2", "[REDACTED]")
			return e
		},
	}, c)
	require.Eventually(t, func() bool { return len(srv.of("entry")) == 1 }, 20*time.Second, 10*time.Millisecond)

	f := srv.of("entry")[0]
	assert.Equal(t, "stw-1", f.GetStewardId())
	assert.Equal(t, "start failed: [REDACTED]", f.GetMessage())
	assert.Equal(t, "corr-1", f.GetCorrelationId())
	assert.True(t, at.Equal(f.GetTimestamp().AsTime()))
	assert.Equal(t, "access denied", f.GetFields()["error"])
	assert.Equal(t, "steward", f.GetFields()["log_source"])
	assert.Equal(t, "DEBUG", f.GetFields()["log_level"])
	assert.Equal(t, "service", f.GetFields()["component"])
	assert.NotEmpty(t, f.GetFields()["log_epoch"])
	assert.Equal(t, "1", f.GetFields()["log_seq"])
}

// A quiet log still says how far it reaches; an absent one says nothing.
func TestLogShipper_Watermark(t *testing.T) {
	srv := &logCollector{}
	c := serveTransport(t, srv)
	_, r := openStore(t, t.TempDir(), testLimits)
	_, launcher := openStore(t, t.TempDir(), testLimits)
	start := time.Now()
	startShipper(t, client.LogShipperConfig{
		MarkInterval: 50 * time.Millisecond,
		Sources: []client.LogSource{
			{Name: "steward", Store: r},
			{Name: "launcher", Store: launcher, Present: func() bool { return false }},
		},
	}, c)
	require.Eventually(t, func() bool { return len(srv.of("watermark")) >= 3 }, 20*time.Second, 10*time.Millisecond)
	seen := map[string]bool{}
	for _, m := range srv.of("watermark") {
		assert.Equal(t, "steward", m.GetFields()["log_source"])
		through, err := time.Parse(time.RFC3339, m.GetFields()["log_through"])
		require.NoError(t, err)
		assert.WithinDuration(t, start, through, 20*time.Second)
		assert.False(t, seen[m.GetFields()["log_seq"]], "each watermark has its own identity")
		seen[m.GetFields()["log_seq"]] = true
	}
}

// While a backlog is being sent, the watermark says how far it got, not "now".
func TestLogShipper_BacklogWatermarkIsTheLastEntrySent(t *testing.T) {
	srv := &logCollector{}
	c := serveTransport(t, srv)
	w, r := openStore(t, t.TempDir(), testLimits)
	base := time.Now().Add(-48 * time.Hour).UTC()
	for i := range 120 {
		require.NoError(t, w.Append(logoutbox.Entry{Time: base.Add(time.Duration(i) * time.Minute), Level: "INFO", Message: "old"}))
	}
	startShipper(t, client.LogShipperConfig{Sources: []client.LogSource{{Name: "steward", Store: r}}}, c)
	require.Eventually(t, func() bool { return len(srv.of("entry")) == 120 && len(srv.of("watermark")) >= 3 }, 20*time.Second, 10*time.Millisecond)

	first, err := time.Parse(time.RFC3339, srv.of("watermark")[0].GetFields()["log_through"])
	require.NoError(t, err)
	assert.True(t, first.Equal(base.Add(48*time.Minute)), "the first batch holds 49 entries; got %s", first)
}

func TestLogShipper_GapIsSent(t *testing.T) {
	srv := &logCollector{}
	c := serveTransport(t, srv)
	w, r := openStore(t, t.TempDir(), logoutbox.Limits{MaxBytes: 16 << 10, SegmentBytes: 4 << 10})
	const total = 400
	appendN(t, w, 1, total)
	startShipper(t, client.LogShipperConfig{Sources: []client.LogSource{{Name: "steward", Store: r}}}, c)
	require.Eventually(t, func() bool { return !r.Pending() }, 30*time.Second, 10*time.Millisecond)

	gaps := srv.of("gap")
	require.Len(t, gaps, 1)
	lost, err := strconv.Atoi(gaps[0].GetFields()["log_gap_count"])
	require.NoError(t, err)
	assert.Positive(t, lost)
	assert.Equal(t, total, lost+len(srv.of("entry")), "what is missing is counted exactly")
	for _, k := range []string{"log_gap_from", "log_gap_to"} {
		_, err := time.Parse(time.RFC3339, gaps[0].GetFields()[k])
		assert.NoError(t, err, k)
	}
}

// Two clients of one process overlap during a reconnect; the log is sent once.
func TestLogShipper_OneClientAtATime(t *testing.T) {
	srv := &logCollector{}
	c := serveTransport(t, srv)
	w, r := openStore(t, t.TempDir(), testLimits)
	s, err := client.NewLogShipper(client.LogShipperConfig{
		Sources: []client.LogSource{{Name: "steward", Store: r}}, Redact: keepAsIs,
		Interval: time.Millisecond, Pause: time.Millisecond,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			s.Run(ctx, func() transportpb.StewardTransportClient { return c }, "stw-1", nil)
		})
	}
	want := appendN(t, w, 1, 150)
	require.Eventually(t, func() bool { return len(srv.of("entry")) >= 150 }, 30*time.Second, 10*time.Millisecond)
	cancel()
	wg.Wait()
	assert.Equal(t, want, messages(srv.of("entry")))
}

func TestNewLogShipper_RefusesToSendWithoutARedactor(t *testing.T) {
	_, err := client.NewLogShipper(client.LogShipperConfig{})
	require.Error(t, err)
}
