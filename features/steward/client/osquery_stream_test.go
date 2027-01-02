// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	"github.com/cfgis/cfgms/pkg/cert"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	dpgrpc "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

// These tests connect real steward clients to a controller over QUIC with mutual
// TLS. The controller side is the real OsqueryHandler, or the raw stream where a
// test needs a controller that breaks the rules.

const liveWait = 60 * time.Second // the machine that runs the tests can be slow

type liveStream = grpc.BidiStreamingServer[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest]

// liveController is the test controller with its live query side.
type liveController struct {
	*reportOnlyController
	handler *stewardosquery.OsqueryHandler
	opened  atomic.Int64 // streams opened so far
	open    atomic.Int64 // streams open now
}

func newLiveController(t *testing.T) *liveController {
	t.Helper()
	ctl := &liveController{reportOnlyController: newReportOnlyController(t), handler: stewardosquery.NewOsqueryHandler(newTestLogger(t))}
	ctl.serve(ctl.handler.HandleGRPC)
	return ctl
}

// serve makes fn the live query side of the controller.
func (c *liveController) serve(fn osqueryServe) {
	counted := osqueryServe(func(stream liveStream) error {
		c.opened.Add(1)
		c.open.Add(1)
		defer c.open.Add(-1)
		return fn(stream)
	})
	c.osquery.Store(&counted)
}

// raw makes the controller hand each open stream to the test and hold it open.
// A value on the returned end channel closes the stream.
func (c *liveController) raw(t *testing.T) (streams chan liveStream, end chan struct{}) {
	t.Helper()
	streams, end = make(chan liveStream, 8), make(chan struct{})
	c.serve(func(stream liveStream) error {
		streams <- stream
		select {
		case <-end:
		case <-stream.Context().Done():
		}
		return nil
	})
	return streams, end
}

// connect returns a connected steward. run is as in newClient.
func (c *liveController) connect(t *testing.T, stewardID string, run osqueryRunFunc) *TransportClient {
	t.Helper()
	client := c.newClient(t, stewardID, run)
	require.NoError(t, client.Connect(context.Background()))
	return client
}

// newClient returns a steward with its own client certificate, not connected yet.
// run replaces the runner; nil keeps the production one.
func (c *liveController) newClient(t *testing.T, stewardID string, run osqueryRunFunc) *TransportClient {
	t.Helper()
	issued, err := c.mgr.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: stewardID, ClientID: stewardID, ValidityDays: 1})
	require.NoError(t, err)
	dir := t.TempDir()
	for name, content := range map[string][]byte{"ca.crt": c.caPEM, "client.crt": issued.CertificatePEM, "client.key": issued.PrivateKeyPEM} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o600))
	}
	client, err := NewTransportClient(&TransportConfig{
		ControllerURL: c.addr, CACertPEM: string(c.caPEM), TLSCertPath: dir, CertStoreDir: privateDir(t),
		HeartbeatInterval: time.Hour, Logger: newTestLogger(t), DataPlaneProvider: dpgrpc.New(),
	})
	require.NoError(t, err)
	client.osqueryRun = run
	// The folders of the tests lie below one that everyone can write to.
	client.osqueryCheckParents = func(string) error { return nil }
	client.SetStewardID(stewardID)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	return client
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, install.EnsureProtectedDir(dir))
	return dir
}

const versionQuery = "SELECT name FROM os_version"

func checked(t *testing.T, sql string, tables ...string) *osquerymodule.CheckedQuery {
	t.Helper()
	q, err := osquerymodule.CheckQuery(runtime.GOOS, tables, sql)
	require.NoError(t, err)
	return q
}

// ask runs a query and asks again while the steward has no stream yet or is busy.
func (c *liveController) ask(stewardID string, q *osquerymodule.CheckedQuery) (*stewardosquery.Answer, error) {
	return c.askWhile(stewardID, q, func(err error) bool {
		return errors.Is(err, stewardosquery.ErrStewardNotConnected) || errors.Is(err, stewardosquery.ErrStewardBusy)
	})
}

// askUntilAnswered asks again after every error. It is for a stream that is being
// replaced, and for a machine that is too slow for the time limits.
func (c *liveController) askUntilAnswered(stewardID string, q *osquerymodule.CheckedQuery) (*stewardosquery.Answer, error) {
	return c.askWhile(stewardID, q, func(error) bool { return true })
}

func (c *liveController) askWhile(stewardID string, q *osquerymodule.CheckedQuery, again func(error) bool) (*stewardosquery.Answer, error) {
	for end := time.Now().Add(liveWait); ; time.Sleep(20 * time.Millisecond) {
		answer, err := c.handler.QuerySteward(context.Background(), stewardID, q, nil, nil)
		if err == nil || !again(err) || time.Now().After(end) {
			return answer, err
		}
	}
}

func oneRow(value string) (*osquerymodule.Result, error) {
	return &osquerymodule.Result{Rows: []map[string]string{{"name": value}}}, nil
}

// rowsIn decodes the rows of an answer on the raw stream.
func rowsIn(t *testing.T, resp *transportpb.OsqueryQueryResponse) [][]string {
	t.Helper()
	table, err := osquerymodule.DecodeTable(resp.GetTableJson(), func(_, _ []string) bool { return true })
	require.NoError(t, err)
	return table.Rows
}

// recordingLogger keeps each line as text, with its level first.
type recordingLogger struct {
	logging.Logger
	mu    sync.Mutex
	lines []string
}

func newRecordingLogger() *recordingLogger { return &recordingLogger{Logger: logging.NewNoopLogger()} }

func (l *recordingLogger) add(level, msg string, kv []interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, level+" "+msg+" "+fmt.Sprintln(kv...))
}

func (l *recordingLogger) Debug(msg string, kv ...interface{}) { l.add("DEBUG", msg, kv) }
func (l *recordingLogger) Info(msg string, kv ...interface{})  { l.add("INFO", msg, kv) }
func (l *recordingLogger) Warn(msg string, kv ...interface{})  { l.add("WARN", msg, kv) }
func (l *recordingLogger) Error(msg string, kv ...interface{}) { l.add("ERROR", msg, kv) }

// with returns the lines that hold text.
func (l *recordingLogger) with(text string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(l.lines), func(line string) bool { return !strings.Contains(line, text) })
}

// stubbornRun returns a runner that goes on after the end of its context until
// release is closed, as a process that hangs in the kernel does.
func stubbornRun() (run osqueryRunFunc, started, release chan struct{}) {
	started, release = make(chan struct{}, 8), make(chan struct{})
	return func(ctx context.Context, _ *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		started <- struct{}{}
		<-release
		return nil, ctx.Err()
	}, started, release
}

// blockingRun returns a runner that reports each start and then waits for release
// or for the end of its context, and the count of runs that were cancelled.
func blockingRun() (run osqueryRunFunc, started, release chan struct{}, cancelled *atomic.Int64) {
	started, release, cancelled = make(chan struct{}, 8), make(chan struct{}), &atomic.Int64{}
	return func(ctx context.Context, _ *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		started <- struct{}{}
		select {
		case <-release:
			return oneRow("released")
		case <-ctx.Done():
			cancelled.Add(1)
			return nil, ctx.Err()
		}
	}, started, release, cancelled
}

func receive[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(liveWait):
		t.Fatalf("timeout: %s", what)
		panic("unreachable")
	}
}

func TestLiveQuery_Answers(t *testing.T) {
	ctl := newLiveController(t)
	for _, id := range []string{"steward-1", "steward-2"} {
		ctl.connect(t, id, func(_ context.Context, q *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
			return oneRow(id + ": " + q.SQL())
		})
	}
	q := checked(t, versionQuery, "os_version")

	t.Run("two stewards at once", func(t *testing.T) {
		for _, id := range []string{"steward-1", "steward-2"} {
			t.Run(id, func(t *testing.T) {
				t.Parallel()
				answer, err := ctl.ask(id, q)
				require.NoError(t, err)
				assert.Equal(t, &stewardosquery.Answer{Columns: []string{"name"}, Rows: [][]string{{id + ": " + q.SQL()}}}, answer)
			})
		}
	})
}

// TestLiveQuery_StewardChecksEverything has a controller that sends what it wants.
// The runner must never start for a refused request.
func TestLiveQuery_StewardChecksEverything(t *testing.T) {
	ctl := newLiveController(t)
	streams, end := ctl.raw(t)
	defer close(end)
	var runs atomic.Int64
	ctl.connect(t, "steward-1", func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		runs.Add(1)
		return oneRow("ran")
	})
	stream := receive(t, "the stream", streams)
	exchange := func(t *testing.T, req *transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
		t.Helper()
		require.NoError(t, stream.Send(req))
		resp, err := stream.Recv()
		require.NoError(t, err)
		assert.Equal(t, "steward-1", resp.GetStewardId())
		assert.Equal(t, req.GetRequestId(), resp.GetRequestId())
		return resp
	}

	tests := []struct {
		name   string
		req    *transportpb.OsqueryQueryRequest
		reason string
	}{
		{"unreviewed table", &transportpb.OsqueryQueryRequest{Sql: "SELECT * FROM no_such_table", Tables: []string{"no_such_table"}}, "was not reviewed"},
		{"closed table", &transportpb.OsqueryQueryRequest{Sql: "SELECT * FROM curl", Tables: []string{"curl"}}, "is closed"},
		{"risky table without an opening", &transportpb.OsqueryQueryRequest{Sql: riskyQuery, Tables: []string{riskyTable}}, "was not opened"},
		{"table missing in tables", &transportpb.OsqueryQueryRequest{Sql: "SELECT name FROM users", Tables: []string{"os_version"}}, "users is not in your set"},
		{"no tables", &transportpb.OsqueryQueryRequest{Sql: versionQuery}, "not in your set"},
		{"not a SELECT", &transportpb.OsqueryQueryRequest{Sql: "DELETE FROM os_version", Tables: []string{"os_version"}}, "query refused"},
		{"shell command", &transportpb.OsqueryQueryRequest{Sql: ".tables", Tables: []string{"os_version"}}, "query refused"},
		{"empty", &transportpb.OsqueryQueryRequest{}, "query refused"},
		{"another steward", &transportpb.OsqueryQueryRequest{StewardId: "steward-2", Sql: versionQuery, Tables: []string{"os_version"}}, "another steward"},
		{"no request id", &transportpb.OsqueryQueryRequest{RequestId: "-", Sql: versionQuery, Tables: []string{"os_version"}}, "request id"},
		{"long request id", &transportpb.OsqueryQueryRequest{RequestId: strings.Repeat("x", 129), Sql: versionQuery, Tables: []string{"os_version"}}, "request id"},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.req.StewardId == "" {
				tt.req.StewardId = "steward-1"
			}
			switch tt.req.RequestId {
			case "":
				tt.req.RequestId = fmt.Sprintf("r%d", i)
			case "-":
				tt.req.RequestId = ""
			}
			resp := exchange(t, tt.req)
			assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_REFUSED, resp.GetOutcome())
			assert.Contains(t, resp.GetReason(), tt.reason)
			assert.Empty(t, resp.GetTableJson())
		})
	}
	assert.Zero(t, runs.Load(), "a refused query must not start a process")

	resp := exchange(t, &transportpb.OsqueryQueryRequest{StewardId: "steward-1", RequestId: strings.Repeat("x", 128), Sql: versionQuery, Tables: []string{"os_version"}})
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE, resp.GetOutcome(), resp.GetReason())
}

func TestLiveQuery_OneAtATime(t *testing.T) {
	ctl := newLiveController(t)
	run, started, release, _ := blockingRun()
	ctl.connect(t, "steward-1", run)
	q := checked(t, versionQuery, "os_version")

	type result struct {
		answer *stewardosquery.Answer
		err    error
	}
	first := make(chan result, 1)
	go func() {
		for {
			answer, err := ctl.handler.QuerySteward(context.Background(), "steward-1", q, nil, nil)
			if !errors.Is(err, stewardosquery.ErrStewardNotConnected) {
				first <- result{answer, err}
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	receive(t, "the first query", started)

	_, err := ctl.handler.QuerySteward(context.Background(), "steward-1", q, nil, nil)
	assert.ErrorIs(t, err, stewardosquery.ErrStewardBusy)
	release <- struct{}{}
	r := receive(t, "the first answer", first)
	require.NoError(t, r.err)
	assert.Equal(t, "released", r.answer.Rows[0][0])

	// The caller of this query gives up. Its answer, which comes later, must not
	// reach the next caller.
	ctx, cancel := context.WithCancel(context.Background())
	late := make(chan error, 1)
	go func() {
		_, err := ctl.handler.QuerySteward(ctx, "steward-1", q, nil, nil)
		late <- err
	}()
	receive(t, "the late query", started)
	cancel()
	assert.ErrorIs(t, receive(t, "the end of the late caller", late), context.Canceled)
	release <- struct{}{}
	go func() {
		<-started
		release <- struct{}{}
	}()
	answer, err := ctl.ask("steward-1", q)
	require.NoError(t, err)
	assert.Len(t, answer.Rows, 1)
}

// TestLiveQuery_LongAnswerIsPartial reads the answer from the stream itself, so that
// a slow machine does not run into the time limit of QuerySteward. How the
// controller treats a partial answer is a test of its handler.
func TestLiveQuery_LongAnswerIsPartial(t *testing.T) {
	ctl := newLiveController(t)
	streams, end := ctl.raw(t)
	defer close(end)
	value := strings.Repeat("x", 4<<10)
	rows := make([]map[string]string, 2000) // about 8 MiB
	for i := range rows {
		rows[i] = map[string]string{"name": value}
	}
	ctl.connect(t, "steward-1", func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		return &osquerymodule.Result{Rows: rows}, nil
	})
	stream := receive(t, "the stream", streams)
	start := time.Now()
	require.NoError(t, stream.Send(&transportpb.OsqueryQueryRequest{StewardId: "steward-1", RequestId: "r", Sql: versionQuery, Tables: []string{"os_version"}}))
	answers := make(chan *transportpb.OsqueryQueryResponse, 1)
	go func() {
		resp, err := stream.Recv()
		assert.NoError(t, err)
		answers <- resp
	}()
	answer := receive(t, "the answer", answers)
	t.Logf("%d bytes after %s", proto.Size(answer), time.Since(start))
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL, answer.GetOutcome())
	assert.Contains(t, answer.GetReason(), "the device cut the answer: size limit")
	kept := len(rowsIn(t, answer))
	assert.Greater(t, kept, 900)
	assert.Less(t, kept, 1024)
}

// TestLiveQuery_InstalledOsquery uses the production runner: no bundle, then a
// bundle with a binary that is not the pinned one.
func TestLiveQuery_InstalledOsquery(t *testing.T) {
	modules := privateDir(t)
	t.Setenv(install.BundleDirEnvVar, modules)
	ctl := newLiveController(t)
	client := ctl.connect(t, "steward-1", nil)
	q := checked(t, versionQuery, "os_version")

	_, err := ctl.ask("steward-1", q)
	assert.ErrorIs(t, err, stewardosquery.ErrUnavailable)
	assert.ErrorContains(t, err, "not installed")

	installOsquery(t, modules, []byte("not osquery"))
	_, err = ctl.ask("steward-1", q)
	assert.ErrorIs(t, err, stewardosquery.ErrUnavailable)
	assert.ErrorContains(t, err, "did not pass the check")
	assert.NotContains(t, err.Error(), modules, "a local path must not leave the device")

	// The controller is not told which check refused. It was the last one, the pin.
	_, err = osquerymodule.NewLocatedRunner(client.osqueryInstallation).Run(context.Background(), q)
	assert.ErrorIs(t, err, osquerymodule.ErrBinaryRefused)
	assert.ErrorContains(t, err, "not the pinned osquery")
}

// installOsquery installs a bundle with binary as its osquery.
func installOsquery(t *testing.T, modules string, binary []byte) {
	t.Helper()
	name := "cfgms-module-osquery"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	source := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(source, binary, 0o600))
	b, err := bundle.Assemble(bundle.AssembleSpec{
		ManifestPath: filepath.Join("..", "..", "modules", "extended", "osquery", "module.yaml"),
		Binaries:     map[string]bundle.PlatformBinary{runtime.GOOS + "-" + runtime.GOARCH: {FileName: name, SourcePath: source}},
	})
	require.NoError(t, err)
	require.NoError(t, bundle.WriteInstalled(b, filepath.Join(modules, "osquery"), bundle.WriteOptions{}))
}

// TestLiveQuery_StreamComesBack covers a controller that closes the stream and a
// steward that renews its connection.
func TestLiveQuery_StreamComesBack(t *testing.T) {
	// It waits beside the other parallel tests of the package.
	t.Parallel()
	ctl := newLiveController(t)
	streams, end := ctl.raw(t)
	client := ctl.connect(t, "steward-1", func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		return oneRow("back")
	})
	receive(t, "the first stream", streams)
	ctl.serve(ctl.handler.HandleGRPC)
	close(end)
	q := checked(t, versionQuery, "os_version")
	answer, err := ctl.askUntilAnswered("steward-1", q)
	require.NoError(t, err)
	assert.Equal(t, "back", answer.Rows[0][0])

	before := ctl.opened.Load()
	provider, ok := client.controlPlane.(*grpcCP.Provider)
	require.True(t, ok)
	require.NoError(t, provider.Reconnect(context.Background()))
	require.Eventually(t, func() bool { return ctl.opened.Load() > before }, liveWait, 20*time.Millisecond)
	answer, err = ctl.askUntilAnswered("steward-1", q)
	require.NoError(t, err)
	assert.Equal(t, "back", answer.Rows[0][0])
}

// TestLiveQuery_NewStreamWhileTheOldOneIsOpen opens a second stream of the same
// steward, as after a network change that the controller did not notice.
func TestLiveQuery_NewStreamWhileTheOldOneIsOpen(t *testing.T) {
	ctl := newLiveController(t)
	run, started, _, cancelled := blockingRun()
	second := ctl.newClient(t, "steward-1", func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		return oneRow("new")
	})
	ctl.connect(t, "steward-1", run)
	q := checked(t, versionQuery, "os_version")
	require.Eventually(t, func() bool { return ctl.open.Load() == 1 }, liveWait, 20*time.Millisecond)
	first := make(chan error, 1)
	go func() {
		_, err := ctl.ask("steward-1", q)
		first <- err
	}()
	receive(t, "the first query", started)

	require.NoError(t, second.Connect(context.Background()))
	assert.ErrorIs(t, receive(t, "the end of the first query", first), stewardosquery.ErrStewardDisconnected)
	require.Eventually(t, func() bool { return cancelled.Load() == 1 }, liveWait, 20*time.Millisecond,
		"the query of the replaced stream must be stopped")
	_ = second.Disconnect(context.Background())
}

func TestLiveQuery_ReportOnlyEndsTheStream(t *testing.T) {
	ctl := newLiveController(t)
	streams, end := ctl.raw(t)
	defer close(end)
	run, started, _, cancelled := blockingRun()
	client := ctl.connect(t, "steward-1", run)
	stream := receive(t, "the stream", streams)
	require.NoError(t, stream.Send(&transportpb.OsqueryQueryRequest{StewardId: "steward-1", RequestId: "r", Sql: versionQuery, Tables: []string{"os_version"}}))
	receive(t, "the query", started)

	client.EnterReportOnly(ReasonTamperLocked, "test")
	assertNoStreamAnyMore(t, client)
	assert.EqualValues(t, 1, cancelled.Load(), "the running query must be stopped before EnterReportOnly returns")
	receive(t, "the end of the stream", stream.Context().Done())
	_, ok := ctl.reg.Get("steward-1")
	assert.True(t, ok, "the control connection stays open")

	assert.NotContains(t, client.ReportOnlyComponents(), componentOsqueryStream)
}

// assertNoStreamAnyMore proves that the loop of the stream has ended, which
// opens every new stream, and that a late Connect does not start another one.
func assertNoStreamAnyMore(t *testing.T, client *TransportClient) {
	t.Helper()
	s := client.osqueryStream
	select {
	case <-s.done:
	default:
		t.Error("the loop of the live query stream has not ended")
	}
	client.startOsqueryStream()
	assert.Same(t, s, client.osqueryStream, "a new stream was started")
}

// TestLiveQuery_LockdownDoesNotWaitForAQuery proves that everything that locks the
// steward down is done while a query still hangs.
func TestLiveQuery_LockdownDoesNotWaitForAQuery(t *testing.T) {
	ctl := newLiveController(t)
	streams, end := ctl.raw(t)
	defer close(end)
	run, started, release := stubbornRun()
	client := ctl.newClient(t, "steward-1", run)
	log := newRecordingLogger()
	client.logger = log
	require.NoError(t, client.Connect(context.Background()))
	stream := receive(t, "the stream", streams)
	require.NoError(t, stream.Send(&transportpb.OsqueryQueryRequest{StewardId: "steward-1", RequestId: "r", Sql: versionQuery, Tables: []string{"os_version"}}))
	receive(t, "the query", started)

	entered := make(chan struct{})
	go func() {
		client.EnterReportOnly(ReasonTamperLocked, "test")
		close(entered)
	}()
	receive(t, "the end of the stream", stream.Context().Done())
	assert.Eventually(t, func() bool { return len(log.with("Entered report-only mode")) == 1 }, liveWait, 10*time.Millisecond,
		"the last step of the lockdown must not wait for the query")
	select {
	case <-entered:
		t.Error("EnterReportOnly returned while the query was running")
	default:
	}
	close(release)
	receive(t, "the end of EnterReportOnly", entered)
	assertNoStreamAnyMore(t, client)
}

func TestLiveQuery_ReportOnlyLinkOpensNoStream(t *testing.T) {
	ctl := newLiveController(t)
	client := newReportOnlyClient(t, ctl.reportOnlyController, nil)
	assert.Nil(t, client.osqueryStream)
	assert.NotContains(t, client.ReportOnlyComponents(), componentOsqueryStream)
}

func TestLiveQuery_DisconnectStopsTheQuery(t *testing.T) {
	ctl := newLiveController(t)
	run, started, _, cancelled := blockingRun()
	client := ctl.connect(t, "steward-1", run)
	q := checked(t, versionQuery, "os_version")
	failed := make(chan error, 1)
	go func() {
		_, err := ctl.ask("steward-1", q)
		failed <- err
	}()
	receive(t, "the query", started)
	require.NoError(t, client.Disconnect(context.Background()))
	assertNoStreamAnyMore(t, client)
	assert.EqualValues(t, 1, cancelled.Load(), "the running query must be stopped before Disconnect returns")
	// The answer to the stopped query and the end of the stream race.
	err := receive(t, "the end of the query", failed)
	assert.True(t, errors.Is(err, stewardosquery.ErrStewardDisconnected) || errors.Is(err, stewardosquery.ErrQueryFailed), "%v", err)
	require.NoError(t, client.Disconnect(context.Background()), "a second Disconnect must work")
}

// TestLiveQuery_DisconnectWaitsOnlyForItsContext has a query that does not end.
func TestLiveQuery_DisconnectWaitsOnlyForItsContext(t *testing.T) {
	ctl := newLiveController(t)
	run, started, release := stubbornRun()
	client := ctl.connect(t, "steward-1", run)
	q := checked(t, versionQuery, "os_version")
	go func() { _, _ = ctl.ask("steward-1", q) }()
	receive(t, "the query", started)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	disconnected := make(chan struct{})
	go func() {
		_ = client.Disconnect(ctx)
		close(disconnected)
	}()
	receive(t, "the end of Disconnect", disconnected)
	select {
	case <-client.osqueryStream.done:
		t.Error("the query has ended; this test proves nothing")
	default:
	}
	close(release)
	receive(t, "the end of the stream", client.osqueryStream.done)
}

// TestLiveQuery_ConnectTwice calls Connect again on a connected client.
func TestLiveQuery_ConnectTwice(t *testing.T) {
	ctl := newLiveController(t)
	client := ctl.connect(t, "steward-1", func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		return oneRow("one")
	})
	require.Eventually(t, func() bool { return ctl.open.Load() == 1 }, liveWait, 20*time.Millisecond)
	// The data plane refuses a second start, so this Connect fails before it is
	// done. The direct call is what a complete second Connect would do.
	assert.Error(t, client.Connect(context.Background()))
	client.startOsqueryStream()
	_, err := ctl.ask("steward-1", checked(t, versionQuery, "os_version"))
	require.NoError(t, err)
	assert.EqualValues(t, 1, ctl.opened.Load())
}

// TestLiveQuery_PanicIsOneFailedAnswer proves that a panic neither ends the
// steward nor leaves it busy, and that the next good query clears its health reason.
func TestLiveQuery_PanicIsOneFailedAnswer(t *testing.T) {
	ctl := newLiveController(t)
	var runs atomic.Int64
	client := ctl.connect(t, "steward-1", func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		switch runs.Add(1) {
		case 1:
			panic("test panic")
		case 3: // one that the runner recovered on its own goroutine
			return nil, osquerymodule.ErrPanicked
		}
		return oneRow("after")
	})
	q := checked(t, versionQuery, "os_version")
	for range 2 {
		_, err := ctl.ask("steward-1", q)
		assert.ErrorIs(t, err, stewardosquery.ErrQueryFailed)
		assert.NotContains(t, err.Error(), "panic")
		reasons := client.HealthReasons()
		require.Len(t, reasons, 1)
		assert.Equal(t, componentOsqueryStream, reasons[0].Component)
		assert.Equal(t, healthReasonCodePanic, reasons[0].Code)

		answer, err := ctl.ask("steward-1", q)
		require.NoError(t, err)
		assert.Equal(t, "after", answer.Rows[0][0])
		assert.Empty(t, client.HealthReasons())
	}
}

// TestLiveQuery_FloodEndsTheStream sends requests that the steward refuses.
func TestLiveQuery_FloodEndsTheStream(t *testing.T) {
	ctl := newLiveController(t)
	streams, end := ctl.raw(t)
	defer close(end)
	client := ctl.newClient(t, "steward-1", nil)
	log := newRecordingLogger()
	client.logger = log
	require.NoError(t, client.Connect(context.Background()))
	stream := receive(t, "the stream", streams)

	req := &transportpb.OsqueryQueryRequest{StewardId: "steward-2", RequestId: "r"}
	for i := range osqueryRequestsPerMinute {
		require.NoError(t, stream.Send(req))
		_, err := stream.Recv()
		require.NoError(t, err, "request %d", i)
	}
	require.NoError(t, stream.Send(req))
	receive(t, "the end of the stream", stream.Context().Done())
	require.Eventually(t, func() bool { return len(log.with("WARN Closed the live query stream")) == 1 }, liveWait, 10*time.Millisecond)
	assert.Empty(t, log.with("Live query stream failed"), "the flood is logged once")
}

// answersOn returns the answering side of a stream over send.
func answersOn(run osqueryRunFunc, logger logging.Logger, send func(*transportpb.OsqueryQueryResponse) error) *osqueryAnswers {
	s := newOsqueryStream(osqueryStreamConfig{
		stewardID: "steward-1", run: run, logger: logger, onPanic: func(string) {}, onClean: func() {},
	})
	return &osqueryAnswers{s: s, stream: &sendOnlyStream{send: send}}
}

// sendOnlyStream is a client stream of which only Send is used.
type sendOnlyStream struct {
	transportpb.StewardTransport_OsqueryQueryClient
	send func(*transportpb.OsqueryQueryResponse) error
}

func (s *sendOnlyStream) Send(resp *transportpb.OsqueryQueryResponse) error { return s.send(resp) }

func versionRequest(id string) *transportpb.OsqueryQueryRequest {
	return &transportpb.OsqueryQueryRequest{StewardId: "steward-1", RequestId: id, Sql: versionQuery, Tables: []string{"os_version"}}
}

// TestOsqueryAnswers_OneSenderAtATime answers a query and refuses requests at the
// same time. sent has no lock of its own, so that the race detector reports two
// sends at once.
func TestOsqueryAnswers_OneSenderAtATime(t *testing.T) {
	sent := 0
	run, started, release, _ := blockingRun()
	a := answersOn(run, logging.NewNoopLogger(), func(*transportpb.OsqueryQueryResponse) error {
		sent++
		return nil
	})
	a.handle(context.Background(), versionRequest("query"))
	receive(t, "the query", started)
	close(release)
	const refused = 200
	for range refused {
		a.handle(context.Background(), &transportpb.OsqueryQueryRequest{StewardId: "steward-2", RequestId: "r"})
	}
	a.queries.Wait()
	assert.Equal(t, refused+1, sent)
}

// TestOsqueryAnswers_ControllerThatDoesNotRead has sends that block. One answer is
// being sent and one waits; every other request is busy and starts nothing.
func TestOsqueryAnswers_ControllerThatDoesNotRead(t *testing.T) {
	sending, reads := make(chan *transportpb.OsqueryQueryResponse, 8), make(chan struct{})
	ran := make(chan struct{}, 8)
	a := answersOn(func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		ran <- struct{}{}
		return oneRow("x")
	}, logging.NewNoopLogger(), func(resp *transportpb.OsqueryQueryResponse) error {
		sending <- resp
		<-reads
		return nil
	})
	a.handle(context.Background(), versionRequest("1"))
	receive(t, "the first query", ran)
	assert.Equal(t, "1", receive(t, "the first answer", sending).GetRequestId())
	a.handle(context.Background(), versionRequest("2"))
	receive(t, "the second query", ran)
	third := make(chan struct{})
	go func() {
		a.handle(context.Background(), versionRequest("3"))
		close(third)
	}()
	select {
	case resp := <-sending:
		t.Errorf("%s was sent during another send", resp.GetRequestId())
	case <-third:
		t.Error("the receiving side goes on although nobody reads its answers")
	case <-time.After(100 * time.Millisecond):
	}

	close(reads)
	receive(t, "the third request", third)
	a.queries.Wait()
	outcomes := map[string]transportpb.OsqueryOutcome{}
	for len(sending) > 0 {
		resp := <-sending
		outcomes[resp.GetRequestId()] = resp.GetOutcome()
	}
	assert.Equal(t, map[string]transportpb.OsqueryOutcome{
		"2": transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE,
		"3": transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY,
	}, outcomes)
	assert.Empty(t, ran, "the third query must not run")
}

// TestOsqueryAnswers_OneDeadline proves that the time of a request starts with its
// receipt and ends before the controller stops waiting (10 seconds).
func TestOsqueryAnswers_OneDeadline(t *testing.T) {
	answers := make(chan *transportpb.OsqueryQueryResponse, 1)
	deadlines := make(chan time.Time, 1)
	a := answersOn(func(ctx context.Context, _ *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		end, _ := ctx.Deadline()
		deadlines <- end
		<-ctx.Done()
		return nil, fmt.Errorf("query not started: %w", context.Cause(ctx))
	}, logging.NewNoopLogger(), func(resp *transportpb.OsqueryQueryResponse) error {
		answers <- resp
		return nil
	})
	assert.Equal(t, 9*time.Second, a.s.requestTime)
	a.s.requestTime = 50 * time.Millisecond
	before := time.Now()
	a.handle(context.Background(), versionRequest("r"))
	after := time.Now()
	end := receive(t, "the deadline", deadlines)
	assert.False(t, end.Before(before.Add(a.s.requestTime)))
	assert.False(t, end.After(after.Add(a.s.requestTime)))
	resp := receive(t, "the answer", answers)
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED, resp.GetOutcome())
	assert.Equal(t, "the query was stopped by the time limit", resp.GetReason())
}

// TestOsqueryAnswers_Log proves what a log line holds, whatever the request is.
func TestOsqueryAnswers_Log(t *testing.T) {
	log := newRecordingLogger()
	a := answersOn(func(context.Context, *osquerymodule.CheckedQuery) (*osquerymodule.Result, error) {
		return oneRow("private value")
	}, log, func(*transportpb.OsqueryQueryResponse) error { return nil })
	req := versionRequest("r1")
	req.Sql = "SELECT name FROM os_version WHERE name = 'private filter'"
	a.handle(context.Background(), req)
	a.queries.Wait()
	require.Len(t, log.with("r1"), 1)
	assert.Contains(t, log.with("r1")[0], "rows 1 ")
	assert.Empty(t, log.with("private"), "neither the query nor a row belongs in the log")

	tables := make([]string, 100)
	for i := range tables {
		tables[i] = fmt.Sprintf("table_%d_", i)
	}
	a.handle(context.Background(), &transportpb.OsqueryQueryRequest{StewardId: "steward-1", RequestId: strings.Repeat("x", 1000), Tables: tables})
	lines := log.with("table_0_")
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], strings.Repeat("x", maxOsqueryRequestID))
	assert.NotContains(t, lines[0], strings.Repeat("x", maxOsqueryRequestID+1))
	assert.Contains(t, lines[0], "table_7_")
	assert.NotContains(t, lines[0], "table_8_")
	assert.Contains(t, lines[0], "table_count 100 ")
}

func TestOsqueryStream_TidiesOnceAndGoesOn(t *testing.T) {
	log, tidied := newRecordingLogger(), make(chan struct{}, 2)
	asked := make(chan struct{}, 1)
	s := startOsqueryStream(osqueryStreamConfig{
		logger: log,
		cleanUp: func() error {
			tidied <- struct{}{}
			return errors.New("no right to do that")
		},
		clientSource: func() transportpb.StewardTransportClient {
			asked <- struct{}{}
			return nil
		},
	})
	receive(t, "the first attempt to open a stream", asked)
	s.cancel()
	receive(t, "the end of the loop", s.done)
	assert.Len(t, tidied, 1)
	assert.Len(t, log.with("WARN Folders of old live queries were not removed"), 1)
}

func TestOsqueryWorkRoot(t *testing.T) {
	store := filepath.Join("data", "certs")
	assert.Equal(t, filepath.Join(store, "osquery"), osqueryWorkRoot("linux", store))
	assert.Equal(t, filepath.Join(store, "osquery"), osqueryWorkRoot("windows", store))
	assert.Equal(t, "/Library/Application Support/cfgms/osquery", osqueryWorkRoot("darwin", store),
		"a launchd daemon has no HOME, and its data folder is then below /tmp")
}

func TestMinuteBudget(t *testing.T) {
	b := minuteBudget{most: osqueryQueriesPerMinute}
	start := time.Now()
	for i := range osqueryQueriesPerMinute {
		require.True(t, b.take(start.Add(time.Duration(i)*time.Second)))
	}
	assert.False(t, b.take(start.Add(59*time.Second)))
	assert.True(t, b.take(start.Add(60*time.Second)), "the first query is a minute old")
	assert.False(t, b.take(start.Add(60*time.Second)))
}

// TestOsqueryStream_Budget proves that a query over the budget is busy and leaves
// the steward free.
func TestOsqueryStream_Budget(t *testing.T) {
	s := newOsqueryStream(osqueryStreamConfig{stewardID: "steward-1", logger: logging.NewNoopLogger()})
	req := &transportpb.OsqueryQueryRequest{StewardId: "steward-1", RequestId: "r"}
	now := time.Now()
	for range osqueryQueriesPerMinute {
		require.Nil(t, s.admit(req, now))
		s.running.Store(false)
	}
	resp := s.admit(req, now)
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY, resp.GetOutcome())
	assert.Contains(t, resp.GetReason(), "30 queries per minute")
	assert.False(t, s.running.Load())
	assert.Nil(t, s.admit(req, now.Add(time.Minute)))
}

func TestOsqueryStream_BackOff(t *testing.T) {
	log := newRecordingLogger()
	s := newOsqueryStream(osqueryStreamConfig{logger: log})
	s.stableStream = time.Minute
	tooOld := status.Error(codes.Unimplemented, "no")
	assert.Equal(t, time.Minute, emitterBackoff(s.failed(tooOld, 0)))
	assert.Equal(t, time.Minute, emitterBackoff(s.failed(tooOld, 7)))
	assert.Len(t, log.with("INFO"), 1, "an older controller is logged once")
	assert.Equal(t, time.Minute, emitterBackoff(s.failed(errOsqueryFlood, 0)))

	assert.Equal(t, 3, s.failed(io.EOF, 3), "a short stream does not start the back-off again")
	s.lasted = time.Minute
	assert.Equal(t, 0, s.failed(io.EOF, 3))
	assert.Equal(t, 0, s.failed(errors.New("broken"), 3))
}

func TestOsqueryFailure_SaysNoLocalDetail(t *testing.T) {
	secret := errors.New("/var/lib/cfgms/secret")
	tests := []struct {
		err  error
		want transportpb.OsqueryOutcome
	}{
		{osquerymodule.ErrBusy, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY},
		{osquerymodule.ErrStillRunning, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrTimeLimit, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrMemoryLimit, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrTempLimit, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrLimitNotApplied, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrOsqueryFailed, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrPanicked, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrColumns, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrWorkFolder, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
		{osquerymodule.ErrBinaryRefused, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_UNAVAILABLE},
		{osquerymodule.ErrNoVerifiedInstallation, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_UNAVAILABLE},
		{errors.New("something new"), transportpb.OsqueryOutcome_OSQUERY_OUTCOME_FAILED},
	}
	for _, tt := range tests {
		resp := osqueryFailure(fmt.Errorf("%w: %w", tt.err, secret))
		assert.Equal(t, tt.want, resp.GetOutcome(), tt.err)
		assert.NotEmpty(t, resp.GetReason())
		assert.NotContains(t, resp.GetReason(), "/")
	}
	// The check of the work folder wraps the refusal of a folder tree.
	resp := osqueryFailure(fmt.Errorf("%w: %w", osquerymodule.ErrWorkFolder, osquerymodule.ErrBinaryRefused))
	assert.Contains(t, resp.GetReason(), "work folder")
}

func TestOsqueryAnswer_StaysBelowTheReceiveLimit(t *testing.T) {
	rows := make([]map[string]string, osquerymodule.MaxAnswerRows)
	for i := range rows {
		rows[i] = map[string]string{"name": strings.Repeat("x", 2<<10)}
	}
	resp, count, err := osqueryAnswer(&osquerymodule.Result{Rows: rows})
	require.NoError(t, err)
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL, resp.GetOutcome())
	assert.LessOrEqual(t, proto.Size(resp), osquerymodule.MaxAnswerBytes+1024)
	assert.Len(t, rowsIn(t, resp), count)

	resp, count, err = osqueryAnswer(&osquerymodule.Result{Partial: true, PartialReason: "row limit of 5000 rows reached"})
	require.NoError(t, err)
	assert.Zero(t, count)
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL, resp.GetOutcome())
	assert.Equal(t, "the device cut the answer: row limit of 5000 rows reached", resp.GetReason())

	_, _, err = osqueryAnswer(&osquerymodule.Result{Rows: []map[string]string{{"": "no name"}}})
	assert.ErrorIs(t, err, osquerymodule.ErrColumns)
}
