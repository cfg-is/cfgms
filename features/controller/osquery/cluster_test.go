// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const clusterWait = 30 * time.Second

// Two controller nodes, a and b, each with its own query handler, joined by the
// real internal delivery service over real mTLS. A steward opens its query stream
// over real mTLS gRPC to the node it is connected to.

type clusterNode struct {
	handler *osquery.OsqueryHandler
	// stewardAddr takes the query streams of stewards.
	stewardAddr string
}

type cluster struct {
	a, b   clusterNode
	routes business.RoutingStore
	// stopB ends the delivery service of node b.
	stopB func()
}

// addrResolver is a role fake for internaldelivery.NodeResolver, the seam that
// parts delivery from cluster membership.
type addrResolver map[string]string

func (r addrResolver) ResolveDeliveryAddr(_ context.Context, nodeID string) (string, bool) {
	addr, ok := r[nodeID]
	return addr, ok
}

// nodesOf is a NodeIDSource with these nodes.
func nodesOf(ids ...string) internaldelivery.NodeIDSource {
	return func(context.Context) ([]string, error) { return ids, nil }
}

func serverTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	ca := newTestCA(t)
	certificate, err := ca.GenerateServerCertificate(&cfgcert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"},
		ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	config, err := cfgcert.CreateServerTLSConfig(certificate.CertificatePEM, certificate.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	return config
}

// clientTLSConfig is the client TLS of a steward (marker nil) or of a node.
func clientTLSConfig(t *testing.T, commonName string, marker func(*x509.Certificate)) *tls.Config {
	t.Helper()
	ca := newTestCA(t)
	certificate, err := ca.GenerateClientCertificate(&cfgcert.ClientCertConfig{
		CommonName: commonName, ValidityDays: 1, KeySize: 2048, TemplateModifier: marker,
	})
	require.NoError(t, err)
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	config, err := cfgcert.CreateClientTLSConfig(certificate.CertificatePEM, certificate.PrivateKeyPEM, caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	return config
}

func serveTLS(t *testing.T, register func(*grpc.Server), opts ...grpc.ServerOption) (string, *grpc.Server) {
	t.Helper()
	server := grpc.NewServer(append(opts, grpc.Creds(credentials.NewTLS(serverTLSConfig(t))))...)
	register(server)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(lis) }()
	t.Cleanup(server.Stop)
	return lis.Addr().String(), server
}

// queryService serves the OsqueryQuery stream with a handler, as the composite
// transport server of the controller does.
type queryService struct {
	transportpb.UnimplementedStewardTransportServer
	handler *osquery.OsqueryHandler
}

func (s queryService) OsqueryQuery(stream grpc.BidiStreamingServer[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest]) error {
	return s.handler.HandleGRPC(stream)
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	c := &cluster{routes: newRoutingStore(t)}
	resolver := addrResolver{}
	logger := logging.NewNoopLogger()
	for _, node := range []struct {
		id   string
		into *clusterNode
	}{{"node-a", &c.a}, {"node-b", &c.b}} {
		// Every node has a forwarder, as in a cluster.
		sender := internaldelivery.NewClusterAwareSender(nil, node.id, c.routes, resolver, clientTLSConfig(t, node.id, cfgcert.SetClusterNodeMarker), logger)
		t.Cleanup(func() { _ = sender.Close() })
		handler := osquery.NewOsqueryHandler(logger).WithForwarder(sender)
		node.into.handler = handler
		node.into.stewardAddr, _ = serveTLS(t, func(s *grpc.Server) {
			transportpb.RegisterStewardTransportServer(s, queryService{handler: handler})
		})

		authorizer := internaldelivery.NewPeerAuthorizer(nodesOf("node-a", "node-b"), logger).WithNodeCA(newTestCA(t).IsSigningCA)
		delivery := internaldelivery.NewServer(nil, nil, logger)
		delivery.SetPeerAuthorizer(authorizer)
		delivery.SetLiveQueryRunner(handler)
		addr, server := serveTLS(t, func(s *grpc.Server) { deliverypb.RegisterDeliveryServiceServer(s, delivery) },
			grpc.UnaryInterceptor(authorizer.UnaryInterceptor))
		resolver[node.id] = addr
		if node.id == "node-b" {
			c.stopB = server.Stop
		}
	}
	return c
}

// testSteward is the steward end of a query stream.
type testSteward struct {
	requests chan *transportpb.OsqueryQueryRequest
	stream   grpc.BidiStreamingClient[transportpb.OsqueryQueryResponse, transportpb.OsqueryQueryRequest]
	// leave closes the connection of the steward.
	leave func()
}

// connect opens a query stream of steward-1 to node and records the route.
func (c *cluster) connect(t *testing.T, node clusterNode, nodeID string) *testSteward {
	t.Helper()
	conn, err := grpc.NewClient(node.stewardAddr, grpc.WithTransportCredentials(credentials.NewTLS(clientTLSConfig(t, "steward-1", nil))))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stream, err := transportpb.NewStewardTransportClient(conn).OsqueryQuery(ctx)
	require.NoError(t, err)

	s := &testSteward{requests: make(chan *transportpb.OsqueryQueryRequest, 4), stream: stream, leave: cancel}
	go func() {
		for {
			req, err := stream.Recv()
			if err != nil {
				return
			}
			s.requests <- req
		}
	}()
	require.Eventually(t, func() bool { return node.handler.Connected("steward-1") }, clusterWait, 5*time.Millisecond)
	require.NoError(t, c.routes.RecordConnection(context.Background(), "steward-1", nodeID))
	return s
}

func (s *testSteward) next(t *testing.T) *transportpb.OsqueryQueryRequest {
	t.Helper()
	select {
	case req := <-s.requests:
		return req
	case <-time.After(clusterWait):
		t.Fatal("no request reached the steward")
		return nil
	}
}

func (s *testSteward) answer(t *testing.T, resp *transportpb.OsqueryQueryResponse) {
	t.Helper()
	require.NoError(t, s.stream.Send(resp))
}

func clusterContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), clusterWait)
	t.Cleanup(cancel)
	return ctx
}

func result(t *testing.T, done <-chan queryResult) queryResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(clusterWait):
		t.Fatal("QuerySteward did not return")
		return queryResult{}
	}
}

func TestCluster_StewardOnTheOtherNodeAnswers(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")

	done := startQuery(clusterContext(t), t, c.a.handler, "steward-1")
	req := steward.next(t)
	assert.Equal(t, testQuery(t).SQL(), req.GetSql())
	assert.Equal(t, []string{"os_version"}, req.GetTables())
	steward.answer(t, complete(req, "a"))

	r := result(t, done)
	require.NoError(t, r.err)
	assert.Equal(t, &osquery.Answer{Columns: []string{"name"}, Rows: [][]string{{"a"}}}, r.answer)
}

func TestCluster_OutcomesOfTheStewardAreThoseOfALocalQuery(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")

	done := startQuery(clusterContext(t), t, c.a.handler, "steward-1")
	req := steward.next(t)
	steward.answer(t, &transportpb.OsqueryQueryResponse{
		StewardId: "steward-1", RequestId: req.GetRequestId(),
		Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY, Reason: "one query at a time",
	})

	r := result(t, done)
	require.ErrorIs(t, r.err, osquery.ErrStewardBusy)
	assert.Contains(t, r.err.Error(), "one query at a time")
}

func TestCluster_TheBudgetOfTheQuestionHolds(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")
	budget := osquery.SpentBudget(osquery.RowBytes([]string{"name"}, []string{"a"}))

	done := startBudgetQuery(clusterContext(t), t, c.a.handler, "steward-1", budget)
	req := steward.next(t)
	resp := complete(req, "a")
	resp.TableJson = tableOf("a", "b")
	steward.answer(t, resp)

	r := result(t, done)
	require.NoError(t, r.err)
	assert.True(t, r.answer.Partial)
	assert.Equal(t, [][]string{{"a"}}, r.answer.Rows)
}

func TestCluster_StewardThatLeavesDuringTheQuery(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")

	done := startQuery(clusterContext(t), t, c.a.handler, "steward-1")
	steward.next(t)
	steward.leave()

	require.ErrorIs(t, result(t, done).err, osquery.ErrStewardDisconnected)
}

func TestCluster_TheTimeLimitOfTheAskingNodeEndsTheQueryOnBoth(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")
	c.a.handler.SetAnswerTimeout(2 * time.Second)

	done := startQuery(clusterContext(t), t, c.a.handler, "steward-1")
	steward.next(t)

	require.ErrorIs(t, result(t, done).err, osquery.ErrNoAnswerInTime)
	require.Eventually(t, func() bool { return c.b.handler.PendingQueries("steward-1") == 0 }, clusterWait, 5*time.Millisecond)
}

func TestCluster_ACallerThatGoesAwayEndsTheQueryOnBoth(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")
	c.b.handler.SetAnswerTimeout(time.Hour)
	c.a.handler.SetAnswerTimeout(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := startQuery(ctx, t, c.a.handler, "steward-1")
	steward.next(t)
	cancel()

	require.ErrorIs(t, result(t, done).err, context.Canceled)
	require.Eventually(t, func() bool { return c.b.handler.PendingQueries("steward-1") == 0 }, clusterWait, 5*time.Millisecond)
}

func TestCluster_NeitherNodeHasTheSteward(t *testing.T) {
	c := newCluster(t)
	ctx := clusterContext(t)

	_, err := c.a.handler.QuerySteward(ctx, "steward-1", testQuery(t), nil, nil)
	require.ErrorIs(t, err, osquery.ErrStewardNotConnected, "without a route")

	// The route is out of date: node b has no stream of the steward.
	require.NoError(t, c.routes.RecordConnection(ctx, "steward-1", "node-b"))
	_, err = c.a.handler.QuerySteward(ctx, "steward-1", testQuery(t), nil, nil)
	require.ErrorIs(t, err, osquery.ErrStewardNotConnected)
}

// Node b has no stream and its route names node a, which has one: node b does not
// ask node a, although it has a forwarder.
func TestCluster_AQueryIsNotForwardedASecondTime(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.a, "node-a")

	_, err := c.b.handler.RunLocalLiveQuery(clusterContext(t), liveRequestOf(testQuery(t)))

	require.ErrorIs(t, err, controlplaneInterfaces.ErrStewardNotConnected)
	assert.Empty(t, steward.requests)
}

func liveRequestOf(q *osquerymodule.CheckedQuery) *deliverypb.RunLiveQueryRequest {
	return &deliverypb.RunLiveQueryRequest{StewardId: "steward-1", Platform: q.Platform(), Sql: q.SQL(), Tables: q.Tables()}
}

func TestCluster_TheHoldingNodeChecksTheQueryAgain(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")
	for name, change := range map[string]func(*deliverypb.RunLiveQueryRequest){
		"table not in the list": func(r *deliverypb.RunLiveQueryRequest) { r.Tables = []string{"uptime"} },
		"not a select":          func(r *deliverypb.RunLiveQueryRequest) { r.Sql = "DELETE FROM os_version" },
		"unknown platform":      func(r *deliverypb.RunLiveQueryRequest) { r.Platform = "" },
	} {
		t.Run(name, func(t *testing.T) {
			req := liveRequestOf(testQuery(t))
			change(req)

			_, err := c.b.handler.RunLocalLiveQuery(clusterContext(t), req)

			require.ErrorIs(t, err, internaldelivery.ErrQueryRefusedByNode)
			assert.Empty(t, steward.requests)
			assert.Zero(t, c.b.handler.PendingQueries("steward-1"))
		})
	}
}

func TestCluster_LockdownOfTheHoldingNode(t *testing.T) {
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, store.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: "steward-1", TenantID: "tenant-a", Hostname: "h", Platform: "linux", Status: business.StewardStatusTampered,
		RegisteredAt: time.Now(), LastSeen: time.Now(),
	}))
	c := newCluster(t)
	c.b.handler.WithLockdown(fleet.NewLockdown(store, logging.NewNoopLogger()))
	steward := c.connect(t, c.b, "node-b")

	_, err := c.a.handler.QuerySteward(clusterContext(t), "steward-1", testQuery(t), nil, nil)
	require.ErrorIs(t, err, controlplaneInterfaces.ErrStewardLockedDown)
	assert.Empty(t, steward.requests)

	// The query of an operator runs, on node b as on the node that is asked.
	ctx := controlplaneInterfaces.WithOperatorOrigin(clusterContext(t), "operator-1")
	done := startQuery(ctx, t, c.a.handler, "steward-1")
	steward.answer(t, complete(steward.next(t), "a"))
	require.NoError(t, result(t, done).err)
}

func TestCluster_AnAnswerInTheNameOfAnotherStewardIsRefused(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger()).WithForwarder(forwardFunc(
		func(context.Context, *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
			return &transportpb.OsqueryQueryResponse{
				StewardId: "steward-2", Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE, TableJson: tableOf("a"),
			}, nil
		}))

	answer, err := h.QuerySteward(clusterContext(t), "steward-1", testQuery(t), nil, nil)

	assert.Nil(t, answer)
	require.ErrorIs(t, err, osquery.ErrMalformedAnswer)
}

// forwardFunc is a role fake for osquery.Forwarder.
type forwardFunc func(context.Context, *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error)

func (f forwardFunc) ForwardLiveQuery(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
	return f(ctx, req)
}

func TestCluster_APeerThatIsDown(t *testing.T) {
	c := newCluster(t)
	c.connect(t, c.b, "node-b")
	c.stopB()

	_, err := c.a.handler.QuerySteward(clusterContext(t), "steward-1", testQuery(t), nil, nil)

	require.ErrorIs(t, err, osquery.ErrPeerUnreachable)
	assert.NotErrorIs(t, err, osquery.ErrStewardNotConnected)
	assert.Equal(t, "osquery: the controller node that holds the connection of the device could not be asked", err.Error())

	var device osquery.DeviceAnswer
	device.SetLive(osquery.Question{}, nil, err, time.Now())
	assert.Equal(t, osquery.DeviceFailed, device.Outcome)
	assert.Equal(t, err.Error(), device.Reason)
}

func TestCluster_NoPlaceForAQueryOnAnotherNode(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger()).WithForwarder(forwardFunc(
		func(context.Context, *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
			return nil, internaldelivery.ErrTooManyLiveQueries
		}))

	_, err := h.QuerySteward(clusterContext(t), "steward-1", testQuery(t), nil, nil)

	require.ErrorIs(t, err, osquery.ErrTooManyForwarded)
	var device osquery.DeviceAnswer
	device.SetLive(osquery.Question{}, nil, err, time.Now())
	assert.Equal(t, osquery.DeviceFailed, device.Outcome)
	assert.Equal(t, "too many live questions to devices of other controller nodes are running", device.Reason)
}

// The holding node checks one query once, whether it runs or is refused.
func TestCluster_TheHoldingNodeChecksOneQueryOnce(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")
	checks := c.b.handler.CountPeerChecks()

	for range 3 {
		done := startQuery(clusterContext(t), t, c.a.handler, "steward-1")
		steward.answer(t, complete(steward.next(t), "a"))
		require.NoError(t, result(t, done).err)
	}
	assert.EqualValues(t, 1, checks.Load())

	refused := liveRequestOf(testQuery(t))
	refused.Sql = "DELETE FROM os_version"
	for range 3 {
		_, err := c.b.handler.RunLocalLiveQuery(clusterContext(t), refused)
		require.ErrorIs(t, err, internaldelivery.ErrQueryRefusedByNode)
	}
	assert.EqualValues(t, 2, checks.Load())

	// The same text for another platform is another query.
	refused.Platform = "windows"
	_, err := c.b.handler.RunLocalLiveQuery(clusterContext(t), refused)
	require.ErrorIs(t, err, internaldelivery.ErrQueryRefusedByNode)
	assert.EqualValues(t, 3, checks.Load())
}

// The holding node says that a steward is silent. Without its own earlier limit the
// error would be that of the ended request.
func TestCluster_TheHoldingNodeEndsItsWaitBeforeTheRequestEnds(t *testing.T) {
	c := newCluster(t)
	c.connect(t, c.b, "node-b")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := c.b.handler.RunLocalLiveQuery(ctx, liveRequestOf(testQuery(t)))

	require.ErrorIs(t, err, internaldelivery.ErrNoAnswerInTime)
}

func TestPeerAnswerLimit(t *testing.T) {
	h := osquery.NewOsqueryHandler(logging.NewNoopLogger())
	assert.Equal(t, 10*time.Second, h.PeerAnswerLimit(context.Background()))
	for name, tc := range map[string]struct{ left, atMost time.Duration }{
		"long request":     {time.Hour, 10 * time.Second},
		"usual request":    {10 * time.Second, 9500 * time.Millisecond},
		"little time left": {800 * time.Millisecond, 400 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tc.left)
			defer cancel()
			assert.LessOrEqual(t, h.PeerAnswerLimit(ctx), tc.atMost)
		})
	}
}

// A check that could not be made is not kept, and says nothing about the query. The log
// has one line a minute for each kind.
func TestCluster_ACheckThatFailedIsMadeAgain(t *testing.T) {
	c := newCluster(t)
	logger := logging.NewCapturingLogger()
	c.b.handler.SetLogger(logger)
	steward := c.connect(t, c.b, "node-b")
	checks := 0
	c.b.handler.SetPeerCheck(func(platform string, tables []string, sql string, opened ...string) (*osquerymodule.CheckedQuery, error) {
		if checks++; checks <= 2 {
			return nil, osquerymodule.ErrCheckFailed
		}
		return osquerymodule.CheckQuery(platform, tables, sql, opened...)
	})

	for range 2 {
		_, err := c.a.handler.QuerySteward(clusterContext(t), "steward-1", testQuery(t), nil, nil)
		require.ErrorIs(t, err, osquerymodule.ErrCheckFailed)
		require.NotErrorIs(t, err, osquerymodule.ErrQueryRefused)
	}
	assert.Empty(t, steward.requests)

	for range 2 {
		done := startQuery(clusterContext(t), t, c.a.handler, "steward-1")
		steward.answer(t, complete(steward.next(t), "a"))
		require.NoError(t, result(t, done).err)
	}
	assert.Equal(t, 3, checks, "the good outcome is kept")

	refused := liveRequestOf(testQuery(t))
	refused.Sql = "DELETE FROM os_version"
	for range 2 {
		_, err := c.b.handler.RunLocalLiveQuery(clusterContext(t), refused)
		require.ErrorIs(t, err, internaldelivery.ErrQueryRefusedByNode)
	}
	assert.Len(t, logger.WarnEntries, 2, "one for the failed checks, one for the refusals")
}

// A request that waits for the check of another one leaves when its time ends.
func TestCluster_ARequestDoesNotWaitLongerThanItsTimeForACheck(t *testing.T) {
	c := newCluster(t)
	c.connect(t, c.b, "node-b")
	entered, release := make(chan struct{}), make(chan struct{})
	c.b.handler.SetPeerCheck(func(string, []string, string, ...string) (*osquerymodule.CheckedQuery, error) {
		close(entered)
		<-release
		return nil, osquerymodule.ErrCheckFailed
	})
	first := make(chan error, 1)
	go func() {
		_, err := c.b.handler.RunLocalLiveQuery(clusterContext(t), liveRequestOf(testQuery(t)))
		first <- err
	}()
	<-entered
	ctx, cancel := context.WithCancel(clusterContext(t))
	cancel()

	_, err := c.b.handler.RunLocalLiveQuery(ctx, liveRequestOf(testQuery(t)))
	require.ErrorIs(t, err, context.Canceled)

	close(release)
	require.ErrorIs(t, <-first, internaldelivery.ErrQueryNotChecked)
}
