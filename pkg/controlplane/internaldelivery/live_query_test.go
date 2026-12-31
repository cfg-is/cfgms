// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package internaldelivery

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const liveWait = 30 * time.Second

// liveRunner is a role fake for LiveQueryRunner, the seam between this package
// and the holder of the query streams. run gives the outcome of each call.
type liveRunner struct {
	run func(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error)

	mu   sync.Mutex
	seen []liveSeen
}

type liveSeen struct {
	steward, platform, sql, principal string
	tables                            []string
	marked, deadline                  bool
}

func (r *liveRunner) RunLocalLiveQuery(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
	principal, marked := controlplaneInterfaces.OperatorOriginFrom(ctx)
	_, deadline := ctx.Deadline()
	r.mu.Lock()
	r.seen = append(r.seen, liveSeen{
		steward: req.GetStewardId(), platform: req.GetPlatform(), sql: req.GetSql(), tables: req.GetTables(),
		principal: principal, marked: marked, deadline: deadline,
	})
	r.mu.Unlock()
	if r.run != nil {
		return r.run(ctx, req)
	}
	return &transportpb.OsqueryQueryResponse{StewardId: req.GetStewardId(), RequestId: "r-1"}, nil
}

func (r *liveRunner) calls() []liveSeen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]liveSeen(nil), r.seen...)
}

func failingRunner(err error) *liveRunner {
	return &liveRunner{run: func(context.Context, *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
		return nil, err
	}}
}

// startLivePeer serves the real delivery service of node B over real mTLS, behind
// the real PeerAuthorizer, with node-a and node-b as the nodes of the cluster.
func startLivePeer(t *testing.T, ca *peerAuthCA, runner LiveQueryRunner) string {
	t.Helper()
	authorizer := NewPeerAuthorizer(nodesOf("node-a", "node-b"), logging.NewNoopLogger()).WithNodeCA(ca.ca.IsSigningCA)
	handler := NewServer(nil, nil, logging.NewNoopLogger())
	handler.SetPeerAuthorizer(authorizer)
	if runner != nil {
		handler.SetLiveQueryRunner(runner)
	}
	return serveDeliveryHandler(t, ca, handler, grpc.UnaryInterceptor(authorizer.UnaryInterceptor), ServerKeepalive())
}

func serveDeliveryHandler(t *testing.T, ca *peerAuthCA, handler *Server, opts ...grpc.ServerOption) string {
	t.Helper()
	grpcServer := grpc.NewServer(append(opts, grpc.Creds(credentials.NewTLS(ca.serverTLS(t))))...)
	deliverypb.RegisterDeliveryServiceServer(grpcServer, handler)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)
	return lis.Addr().String()
}

// liveSender is the cluster sender of node A, whose routing table names node for steward-1.
func liveSender(t *testing.T, clientTLS *tls.Config, node string, addrs map[string]string) *ClusterAwareSender {
	t.Helper()
	routes := newFlatFileRoutingStore(t)
	if node != "" {
		require.NoError(t, routes.RecordConnection(context.Background(), "steward-1", node))
	}
	local, _ := newConnectedMemoryPair(t, "some-other-steward")
	sender := NewClusterAwareSender(local, "node-a", routes, &fakeNodeResolver{addrs: addrs}, clientTLS, logging.NewNoopLogger())
	t.Cleanup(func() { _ = sender.Close() })
	return sender
}

// peerSender is liveSender with a route to node B at addr, as node A.
func peerSender(t *testing.T, ca *peerAuthCA, addr string) *ClusterAwareSender {
	t.Helper()
	return liveSender(t, ca.nodeTLS(t, "node-a"), "node-b", map[string]string{"node-b": addr})
}

func liveRequest() *deliverypb.RunLiveQueryRequest {
	return &deliverypb.RunLiveQueryRequest{
		StewardId: "steward-1", Platform: "linux", Sql: "SELECT name FROM os_version", Tables: []string{"os_version"},
	}
}

func liveContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), liveWait)
	t.Cleanup(cancel)
	return ctx
}

func TestForwardLiveQuery_ReturnsTheAnswerOfThePeer(t *testing.T) {
	ca := newPeerAuthCA(t)
	runner := &liveRunner{run: func(_ context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
		return &transportpb.OsqueryQueryResponse{
			StewardId: req.GetStewardId(), RequestId: "r-1", Reason: "cut",
			Outcome:   transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL,
			TableJson: []byte("not decoded on the way"),
		}, nil
	}}
	sender := peerSender(t, ca, startLivePeer(t, ca, runner))

	answer, err := sender.ForwardLiveQuery(liveContext(t), liveRequest())
	require.NoError(t, err)
	assert.Equal(t, "steward-1", answer.GetStewardId())
	assert.Equal(t, transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL, answer.GetOutcome())
	assert.Equal(t, "cut", answer.GetReason())
	assert.Equal(t, []byte("not decoded on the way"), answer.GetTableJson())
	assert.Equal(t, []liveSeen{{
		steward: "steward-1", platform: "linux", sql: "SELECT name FROM os_version",
		tables: []string{"os_version"}, deadline: true,
	}}, runner.calls())
}

func TestForwardLiveQuery_OperatorOriginSurvives(t *testing.T) {
	ca := newPeerAuthCA(t)
	runner := &liveRunner{}
	sender := peerSender(t, ca, startLivePeer(t, ca, runner))

	_, err := sender.ForwardLiveQuery(controlplaneInterfaces.WithOperatorOrigin(liveContext(t), "operator-1"), liveRequest())
	require.NoError(t, err)

	calls := runner.calls()
	require.Len(t, calls, 1)
	assert.True(t, calls[0].marked)
	assert.Equal(t, "operator-1", calls[0].principal)
}

// The larger answer is near the largest message a steward may send, and above the
// limit a gRPC client has when none is set.
func TestForwardLiveQuery_TakesTheLargestAnswerOfASteward(t *testing.T) {
	ca := newPeerAuthCA(t)
	rows := []byte(strings.Repeat("x", 8<<20-1024))
	runner := &liveRunner{run: func(_ context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
		return &transportpb.OsqueryQueryResponse{StewardId: req.GetStewardId(), TableJson: rows}, nil
	}}
	sender := peerSender(t, ca, startLivePeer(t, ca, runner))

	answer, err := sender.ForwardLiveQuery(liveContext(t), liveRequest())
	require.NoError(t, err)
	assert.Len(t, answer.GetTableJson(), len(rows))
}

func TestForwardLiveQuery_ErrorsOfThePeerKeepTheirMeaning(t *testing.T) {
	ca := newPeerAuthCA(t)
	detail := errors.New("internal detail")
	for name, tc := range map[string]struct{ from, want error }{
		"not checked":   {ErrQueryNotChecked, ErrQueryNotChecked},
		"not connected": {controlplaneInterfaces.ErrStewardNotConnected, controlplaneInterfaces.ErrStewardNotConnected},
		"locked down":   {controlplaneInterfaces.ErrStewardLockedDown, controlplaneInterfaces.ErrStewardLockedDown},
		"refused":       {ErrQueryRefusedByNode, ErrQueryRefusedByNode},
		"disconnected":  {ErrStewardDisconnected, ErrStewardDisconnected},
		"no answer":     {ErrNoAnswerInTime, ErrNoAnswerInTime},
		"no place":      {ErrTooManyLiveQueries, ErrTooManyLiveQueries},
		"anything else": {detail, ErrPeerUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			sender := peerSender(t, ca, startLivePeer(t, ca, failingRunner(fmt.Errorf("%w: %w", tc.from, detail))))

			answer, err := sender.ForwardLiveQuery(liveContext(t), liveRequest())

			assert.Nil(t, answer)
			require.ErrorIs(t, err, tc.want)
			assert.NotContains(t, err.Error(), "internal detail")
		})
	}
}

func TestForwardLiveQuery_NoRouteIsNotConnected(t *testing.T) {
	ca := newPeerAuthCA(t)
	clientTLS := ca.nodeTLS(t, "node-a")
	for name, sender := range map[string]*ClusterAwareSender{
		"no entry":          liveSender(t, clientTLS, "", nil),
		"entry of this one": liveSender(t, clientTLS, "node-a", nil),
		"no routing":        NewClusterAwareSender(nil, "node-a", nil, nil, nil, nil),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := sender.ForwardLiveQuery(liveContext(t), liveRequest())
			assert.ErrorIs(t, err, controlplaneInterfaces.ErrStewardNotConnected)
		})
	}
}

// failingRoutes is a routing store whose lookup fails.
type failingRoutes struct{ business.RoutingStore }

func (failingRoutes) LookupNode(context.Context, string) (string, bool, error) {
	return "", false, errors.New("store down")
}

func TestForwardLiveQuery_PeerThatCannotBeAsked(t *testing.T) {
	ca := newPeerAuthCA(t)
	clientTLS := ca.nodeTLS(t, "node-a")

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadAddr := closed.Addr().String()
	require.NoError(t, closed.Close())

	runner := &liveRunner{}
	peerAddr := startLivePeer(t, ca, runner)

	for name, sender := range map[string]*ClusterAwareSender{
		"no address":          liveSender(t, clientTLS, "node-b", nil),
		"nothing listens":     liveSender(t, clientTLS, "node-b", map[string]string{"node-b": deadAddr}),
		"peer refuses caller": liveSender(t, ca.nodeTLS(t, "node-x"), "node-b", map[string]string{"node-b": peerAddr}),
		"no runner on peer":   peerSender(t, ca, startLivePeer(t, ca, nil)),
		"routing lookup fails": NewClusterAwareSender(nil, "node-a", failingRoutes{},
			&fakeNodeResolver{}, clientTLS, nil),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := sender.ForwardLiveQuery(liveContext(t), liveRequest())

			require.ErrorIs(t, err, ErrPeerUnreachable)
			assert.NotErrorIs(t, err, controlplaneInterfaces.ErrStewardNotConnected)
			assert.Equal(t, ErrPeerUnreachable.Error(), err.Error(), "no node name or address")
		})
	}
	assert.Empty(t, runner.calls())
}

// Node B has no stream of the steward and the routing table of the cluster names a
// third node: node B answers that it is not connected and asks no other node.
func TestRunLiveQuery_IsNotForwardedASecondTime(t *testing.T) {
	ca := newPeerAuthCA(t)
	third := &liveRunner{}
	thirdAddr := startLivePeer(t, ca, third)
	second := failingRunner(controlplaneInterfaces.ErrStewardNotConnected)
	sender := liveSender(t, ca.nodeTLS(t, "node-a"), "node-b",
		map[string]string{"node-b": startLivePeer(t, ca, second), "node-c": thirdAddr})

	_, err := sender.ForwardLiveQuery(liveContext(t), liveRequest())

	require.ErrorIs(t, err, controlplaneInterfaces.ErrStewardNotConnected)
	assert.Len(t, second.calls(), 1)
	assert.Empty(t, third.calls())
}

func TestForwardLiveQuery_CancelEndsTheQueryOnThePeer(t *testing.T) {
	ca := newPeerAuthCA(t)
	entered, ended := make(chan struct{}), make(chan struct{})
	runner := &liveRunner{run: func(ctx context.Context, _ *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
		close(entered)
		<-ctx.Done()
		close(ended)
		return nil, ctx.Err()
	}}
	sender := peerSender(t, ca, startLivePeer(t, ca, runner))
	ctx, cancel := context.WithCancelCause(liveContext(t))
	gone := errors.New("the caller went away")
	result := startForward(ctx, sender)
	await(t, entered)

	cancel(gone)

	await(t, ended)
	assert.ErrorIs(t, awaitError(t, result), gone)
}

// heldRunner answers a query when release is closed, and says on entered that it runs.
func heldRunner() (runner *liveRunner, entered chan struct{}, release chan struct{}) {
	entered, release = make(chan struct{}, 8), make(chan struct{})
	runner = &liveRunner{run: func(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return &transportpb.OsqueryQueryResponse{StewardId: req.GetStewardId()}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	return runner, entered, release
}

// startForward runs ForwardLiveQuery and returns where its error comes.
func startForward(ctx context.Context, sender *ClusterAwareSender) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := sender.ForwardLiveQuery(ctx, liveRequest())
		done <- err
	}()
	return done
}

func awaitError(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(liveWait):
		t.Fatal("ForwardLiveQuery did not return")
		return nil
	}
}

// A node that takes the call or the connection and never replies is told apart from
// one that says that the steward gave no answer.
func TestForwardLiveQuery_PeerThatNeverReplies(t *testing.T) {
	ca := newPeerAuthCA(t)
	release := make(chan struct{})
	silent := &liveRunner{run: func(context.Context, *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
		<-release
		return nil, ErrNoAnswerInTime
	}}
	silentAddr := startLivePeer(t, ca, silent)
	t.Cleanup(func() { close(release) })
	noTLS, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = noTLS.Close() })

	for name, addr := range map[string]string{"never answers the call": silentAddr, "never answers the handshake": noTLS.Addr().String()} {
		t.Run(name, func(t *testing.T) {
			sender := peerSender(t, ca, addr)
			ctx, cancel := context.WithTimeoutCause(context.Background(), minLiveQueryTime+500*time.Millisecond, errors.New("the time of the query ended"))
			defer cancel()

			assert.ErrorIs(t, awaitError(t, startForward(ctx, sender)), ErrPeerUnreachable)
		})
	}
}

// Without time at the start nobody is asked, so no node is said to be unreachable.
func TestForwardLiveQuery_TimeEndedBeforeTheCall(t *testing.T) {
	over := errors.New("the time of the question ended")
	ctx, cancel := context.WithDeadlineCause(context.Background(), time.Now(), over)
	defer cancel()
	sender := NewClusterAwareSender(nil, "node-a", failingRoutes{}, &fakeNodeResolver{}, nil, nil)

	_, err := sender.ForwardLiveQuery(ctx, liveRequest())

	assert.ErrorIs(t, err, over)
}

func TestLiveQueryPlaces_OfANewNode(t *testing.T) {
	assert.Equal(t, 256, cap(NewClusterAwareSender(nil, "node-a", nil, nil, nil, nil).liveQueryPlaces))
	assert.Equal(t, 128, cap(NewClusterAwareSender(nil, "node-a", nil, nil, nil, nil).livePlacesOf("node-b")))
	assert.Equal(t, 1024, cap(NewServer(nil, nil, nil).liveQueryPlaces))
}

func TestForwardLiveQuery_WaitsForAPlace(t *testing.T) {
	ca := newPeerAuthCA(t)
	runner, entered, release := heldRunner()
	sender := peerSender(t, ca, startLivePeer(t, ca, runner))
	sender.liveQueryPlaces = make(chan struct{}, 1)
	first := startForward(liveContext(t), sender)
	await(t, entered)

	ended, cancel := context.WithDeadline(context.Background(), time.Now())
	defer cancel()
	_, err := sender.waitForLiveQueryPlace(ended, "node-b")
	assert.ErrorIs(t, err, ErrTooManyLiveQueries)
	gone := errors.New("the caller went away")
	left, leave := context.WithCancelCause(context.Background())
	leave(gone)
	_, err = sender.waitForLiveQueryPlace(left, "node-b")
	assert.ErrorIs(t, err, gone)
	assert.Len(t, sender.livePlacesOf("node-b"), 1, "those that left hold no place")
	assert.Len(t, runner.calls(), 1)

	waiting := startForward(liveContext(t), sender)
	close(release)
	assert.NoError(t, awaitError(t, first))
	assert.NoError(t, awaitError(t, waiting), "it gets the place of the first query")
	assert.Empty(t, sender.liveQueryPlaces)
	assert.Empty(t, sender.livePlacesOf("node-b"))
}

// The queries on a node that does not reply use up its places only.
func TestForwardLiveQuery_ASilentNodeLeavesPlacesForTheOthers(t *testing.T) {
	ca := newPeerAuthCA(t)
	silent, entered, release := heldRunner()
	defer close(release)
	routes := newFlatFileRoutingStore(t)
	require.NoError(t, routes.RecordConnection(context.Background(), "steward-1", "node-b"))
	require.NoError(t, routes.RecordConnection(context.Background(), "steward-2", "node-c"))
	sender := NewClusterAwareSender(nil, "node-a", routes, &fakeNodeResolver{addrs: map[string]string{
		"node-b": startLivePeer(t, ca, silent), "node-c": startLivePeer(t, ca, &liveRunner{}),
	}}, ca.nodeTLS(t, "node-a"), logging.NewNoopLogger())
	t.Cleanup(func() { _ = sender.Close() })
	startForward(liveContext(t), sender)
	await(t, entered)
	ofNode := sender.livePlacesOf("node-b")
	for len(ofNode) < cap(ofNode) {
		ofNode <- struct{}{}
	}

	waiting := startForward(liveContext(t), sender)
	other := liveRequest()
	other.StewardId = "steward-2"
	_, err := sender.ForwardLiveQuery(liveContext(t), other)

	assert.NoError(t, err)
	assert.Empty(t, waiting)
	assert.Len(t, silent.calls(), 1)
	assert.Len(t, sender.liveQueryPlaces, 1, "one that waits for its node holds no other place")
}

// A query with too little time left is not sent, also when a place is free. The places are
// not the reason, so the node could not be asked.
func TestForwardLiveQuery_WithTooLittleTimeLeftIsNotSent(t *testing.T) {
	ca := newPeerAuthCA(t)
	runner := &liveRunner{}
	sender := peerSender(t, ca, startLivePeer(t, ca, runner))
	ctx, cancel := context.WithTimeout(context.Background(), minLiveQueryTime-100*time.Millisecond)
	defer cancel()

	assert.ErrorIs(t, awaitError(t, startForward(ctx, sender)), ErrPeerUnreachable)
	assert.Empty(t, runner.calls())
	assert.Empty(t, sender.liveQueryPlaces)
	assert.Empty(t, sender.livePlacesOf("node-b"))
	assert.Equal(t, time.Second, minLiveQueryTime)
}

// The time of a query ends while it waits for a place: the places are the reason.
func TestForwardLiveQuery_TimeEndsDuringTheWaitForAPlace(t *testing.T) {
	ca := newPeerAuthCA(t)
	runner := &liveRunner{}
	sender := peerSender(t, ca, startLivePeer(t, ca, runner))
	sender.liveQueryPlaces = make(chan struct{}) // never a place
	ctx, cancel := context.WithTimeout(context.Background(), minLiveQueryTime+500*time.Millisecond)
	defer cancel()

	assert.ErrorIs(t, awaitError(t, startForward(ctx, sender)), ErrTooManyLiveQueries)
	assert.Empty(t, runner.calls())
	assert.Empty(t, sender.livePlacesOf("node-b"))
}

// shortContext is a context with little time left.
type shortContext struct{ context.Context }

func (shortContext) Deadline() (time.Time, bool) {
	return time.Now().Add(minLiveQueryTime / 2), true
}

// A place that comes when too little time is left is given back.
func TestWaitForLiveQueryPlace_APlaceThatComesTooLate(t *testing.T) {
	sender := NewClusterAwareSender(nil, "node-a", nil, nil, nil, nil)

	_, err := sender.waitForLiveQueryPlace(shortContext{t.Context()}, "node-b")

	assert.ErrorIs(t, err, ErrTooManyLiveQueries)
	assert.Empty(t, sender.liveQueryPlaces)
	assert.Empty(t, sender.livePlacesOf("node-b"))
}

// Queries that fail on the receiving node are logged there once a minute for each node
// that asks.
func TestRunLiveQuery_LogsFailuresOnceAMinuteForEachNode(t *testing.T) {
	ca := newPeerAuthCA(t)
	logger := logging.NewCapturingLogger()
	handler := NewServer(nil, nil, logger)
	clock := &setClock{now: time.Now()}
	handler.callerLog = NewLogPause(clock)
	handler.SetPeerAuthorizer(NewPeerAuthorizer(nodesOf("node-a", "node-c"), nil).WithNodeCA(ca.ca.IsSigningCA))
	handler.SetLiveQueryRunner(failingRunner(errors.New("broken")))
	addr := serveDeliveryHandler(t, ca, handler)
	ask := func(node string, lines int) {
		t.Helper()
		sender := liveSender(t, ca.nodeTLS(t, node), "node-b", map[string]string{"node-b": addr})
		_, err := sender.ForwardLiveQuery(liveContext(t), liveRequest())
		require.ErrorIs(t, err, ErrPeerUnreachable)
		assert.Len(t, logger.WarnEntries, lines)
	}

	ask("node-a", 1)
	ask("node-a", 1)
	ask("node-c", 2)
	clock.now = clock.now.Add(time.Minute + time.Second)
	ask("node-a", 3)
	assert.Equal(t, "node-a", logger.WarnEntries[2]["peer_node_id"])
}

// frozenLink passes bytes between a client and target until freeze is closed. Then it
// passes nothing and keeps the connections open, like a host that is gone.
func frozenLink(t *testing.T, target string, freeze <-chan struct{}) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	pass := func(to, from net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := from.Read(buf)
			select {
			case <-freeze:
				return
			default:
			}
			if err != nil {
				return
			}
			if _, err := to.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			client, err := lis.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				return
			}
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			go pass(server, client)
			go pass(client, server)
		}
	}()
	return lis.Addr().String()
}

// The pings find a node that is gone, long before the time of the query ends.
func TestForwardLiveQuery_PingsFindANodeThatIsGone(t *testing.T) {
	t.Parallel()
	ca := newPeerAuthCA(t)
	runner, entered, release := heldRunner()
	defer close(release)
	freeze := make(chan struct{})
	sender := peerSender(t, ca, frozenLink(t, startLivePeer(t, ca, runner), freeze))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	result := startForward(ctx, sender)
	await(t, entered)

	close(freeze)

	select {
	case err := <-result:
		assert.ErrorIs(t, err, ErrPeerUnreachable)
	case <-time.After(4 * (peerPingTime + peerPingTimeout)):
		t.Fatal("the query waits for a node that is gone")
	}
}

// The product server takes pings that come as often as the client sends them.
func TestServerKeepalive_TakesThePingsOfTheClient(t *testing.T) {
	assert.Less(t, minPeerPingTime, peerPingTime)
}

func TestRunLiveQuery_IsRefusedWithoutAPlace(t *testing.T) {
	ca := newPeerAuthCA(t)
	runner, entered, release := heldRunner()
	authorizer := NewPeerAuthorizer(nodesOf("node-a"), logging.NewNoopLogger()).WithNodeCA(ca.ca.IsSigningCA)
	handler := NewServer(nil, nil, logging.NewNoopLogger())
	handler.SetPeerAuthorizer(authorizer)
	handler.SetLiveQueryRunner(runner)
	handler.liveQueryPlaces = make(chan struct{}, 1)
	sender := peerSender(t, ca, serveDeliveryHandler(t, ca, handler))
	first := startForward(liveContext(t), sender)
	await(t, entered)

	assert.ErrorIs(t, awaitError(t, startForward(liveContext(t), sender)), ErrTooManyLiveQueries)
	assert.Len(t, runner.calls(), 1)

	close(release)
	require.NoError(t, awaitError(t, first))
	require.Eventually(t, func() bool { return len(handler.liveQueryPlaces) == 0 }, liveWait, time.Millisecond)
	assert.NoError(t, awaitError(t, startForward(liveContext(t), sender)))
}

// gRPC itself uses the codes of some answers. Without the text of the answer the
// error is not one of the other node.
func TestLiveQueryErrorOf_NeedsTheCodeAndTheText(t *testing.T) {
	for _, known := range liveQueryStatus {
		assert.Equal(t, known.err, liveQueryErrorOf(status.Error(known.code, known.message)))
		assert.NoError(t, liveQueryErrorOf(status.Error(known.code, "from the transport")))
	}
}

func await(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(liveWait):
		t.Fatal("the event did not happen")
	}
}

// The handler authorizes the caller itself, however the server is mounted. That a
// marked certificate of a node is taken is what every other test here shows.
func TestServer_RunLiveQuery_RefusesCallerThatIsNotAClusterNode(t *testing.T) {
	ca := newPeerAuthCA(t)
	authorizer := NewPeerAuthorizer(nodesOf("node-a"), logging.NewNoopLogger()).WithNodeCA(ca.ca.IsSigningCA)
	for name, tc := range map[string]struct {
		authorizer *PeerAuthorizer
		clientTLS  *tls.Config
	}{
		"steward certificate": {authorizer, ca.clientTLS(t, "node-a", StewardCertOrganization, nil)},
		"no marker":           {authorizer, ca.clientTLS(t, "node-a", "CFGMS", nil)},
		"signing marker":      {authorizer, ca.clientTLS(t, "node-a", "CFGMS", cert.SetPayloadSigningMarker)},
		"unknown name":        {authorizer, ca.nodeTLS(t, "node-x")},
		"no node CA":          {NewPeerAuthorizer(nodesOf("node-a"), nil), ca.nodeTLS(t, "node-a")},
		"no authorizer":       {nil, ca.nodeTLS(t, "node-a")},
	} {
		t.Run(name, func(t *testing.T) {
			runner := &liveRunner{}
			handler := NewServer(nil, nil, logging.NewNoopLogger())
			handler.SetPeerAuthorizer(tc.authorizer)
			handler.SetLiveQueryRunner(runner)
			conn, err := grpc.NewClient(serveDeliveryHandler(t, ca, handler),
				grpc.WithTransportCredentials(credentials.NewTLS(tc.clientTLS)))
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()

			_, err = deliverypb.NewDeliveryServiceClient(conn).RunLiveQuery(liveContext(t), liveRequest())

			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Empty(t, runner.calls())
		})
	}
}

func TestServer_RunLiveQuery_RefusesARequestWithoutSteward(t *testing.T) {
	ca := newPeerAuthCA(t)
	runner := &liveRunner{}
	sender := peerSender(t, ca, startLivePeer(t, ca, runner))
	conn, err := sender.dial(sender.resolver.(*fakeNodeResolver).addrs["node-b"])
	require.NoError(t, err)

	_, err = deliverypb.NewDeliveryServiceClient(conn).RunLiveQuery(liveContext(t), &deliverypb.RunLiveQueryRequest{})

	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, runner.calls())
}

func TestRunLiveQuery_LogsWhoAsked(t *testing.T) {
	ca := newPeerAuthCA(t)
	logger := logging.NewCapturingLogger()
	handler := NewServer(nil, nil, logger)
	handler.SetPeerAuthorizer(NewPeerAuthorizer(nodesOf("node-a"), logger).WithNodeCA(ca.ca.IsSigningCA))
	handler.SetLiveQueryRunner(&liveRunner{})
	sender := peerSender(t, ca, serveDeliveryHandler(t, ca, handler))

	_, err := sender.ForwardLiveQuery(controlplaneInterfaces.WithOperatorOrigin(liveContext(t), "operator\n1"), liveRequest())
	require.NoError(t, err)

	entry, ok := logger.FindInfo("internaldelivery: running a live query for a controller node")
	require.True(t, ok)
	assert.Equal(t, logging.LogEntry{
		"peer_node_id": "node-a", "steward_id": "steward-1", "operator_principal": logging.SanitizeLogValue("operator\n1"),
	}, entry, "and not the SQL")
	assert.NotContains(t, entry["operator_principal"], "\n")
	assert.Len(t, logger.InfoEntries, 1)
}

// setClock is a clock that a test sets.
type setClock struct{ now time.Time }

func (c *setClock) Now() time.Time { return c.now }

func TestForwardLiveQuery_LogsAnUnreachableNodeOnceAMinute(t *testing.T) {
	logger := logging.NewCapturingLogger()
	routes := newFlatFileRoutingStore(t)
	sender := NewClusterAwareSender(nil, "node-a", routes, &fakeNodeResolver{}, nil, logger)
	clock := &setClock{now: time.Now()}
	sender.unreachable = NewLogPause(clock)
	ask := func(node string) {
		t.Helper()
		require.NoError(t, routes.RecordConnection(context.Background(), "steward-1", node))
		_, err := sender.ForwardLiveQuery(liveContext(t), liveRequest())
		require.ErrorIs(t, err, ErrPeerUnreachable)
	}

	ask("node-b")
	ask("node-b")
	assert.Len(t, logger.WarnEntries, 1)
	ask("node-c")
	assert.Len(t, logger.WarnEntries, 2, "another node has its own line")

	clock.now = clock.now.Add(time.Minute + time.Second)
	ask("node-b")
	require.Len(t, logger.WarnEntries, 3)
	assert.Equal(t, "node-b", logger.WarnEntries[2]["peer_node_id"])
}
