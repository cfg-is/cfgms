// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package internaldelivery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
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
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

var relayClusterNodes = []string{"node-a", "node-b", "node-c"}

// eventRecordingCP is a role stand-in for the CommandEventReceiver seam: it
// records the events it is given and answers as a node that does or does not
// track the command. When block is non-nil it holds each call until released.
type eventRecordingCP struct {
	controlplaneInterfaces.ControlPlaneProvider
	tracks  bool
	resolve func(*controlplaneTypes.Event) bool
	entered chan struct{}
	block   chan struct{}

	mu     sync.Mutex
	events []*controlplaneTypes.Event
}

func (p *eventRecordingCP) ReceiveCommandEvent(_ context.Context, event *controlplaneTypes.Event) bool {
	p.mu.Lock()
	p.events = append(p.events, event)
	p.mu.Unlock()
	if p.entered != nil {
		select {
		case p.entered <- struct{}{}:
		default:
		}
	}
	if p.block != nil {
		<-p.block
	}
	if p.resolve != nil {
		return p.resolve(event)
	}
	return p.tracks
}

func (p *eventRecordingCP) received() []*controlplaneTypes.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*controlplaneTypes.Event(nil), p.events...)
}

// rpcLog records the number of events in every ReportCommandEvents RPC a peer
// accepted past its authorization.
type rpcLog struct {
	mu    sync.Mutex
	sizes []int
}

func (l *rpcLog) intercept(ctx context.Context, req interface{}, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	if r, ok := req.(*deliverypb.ReportCommandEventsRequest); ok {
		l.mu.Lock()
		l.sizes = append(l.sizes, len(r.GetEvents()))
		l.mu.Unlock()
	}
	return handler(ctx, req)
}

func (l *rpcLog) batches() []int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]int(nil), l.sizes...)
}

func startEventPeer(t *testing.T, ca *peerAuthCA, cp controlplaneInterfaces.ControlPlaneProvider, withAuthorizer bool) string {
	t.Helper()
	addr, _ := startLoggedEventPeer(t, ca, cp, withAuthorizer)
	return addr
}

func startLoggedEventPeer(t *testing.T, ca *peerAuthCA, cp controlplaneInterfaces.ControlPlaneProvider, withAuthorizer bool) (string, *rpcLog) {
	t.Helper()
	log := &rpcLog{}
	authorizer := NewPeerAuthorizer(func() []string { return relayClusterNodes }, logging.NewNoopLogger())
	handler := NewServer(registry.NewRegistry(), cp, logging.NewNoopLogger())
	if withAuthorizer {
		handler.SetPeerAuthorizer(authorizer)
	}
	grpcServer := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(ca.serverTLS(t))),
		grpc.ChainUnaryInterceptor(authorizer.UnaryInterceptor, log.intercept),
	)
	deliverypb.RegisterDeliveryServiceServer(grpcServer, handler)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)
	return lis.Addr().String(), log
}

// startUnimplementedPeer serves an mTLS delivery service that implements no RPC, as an older node does.
func startUnimplementedPeer(t *testing.T, ca *peerAuthCA) string {
	t.Helper()
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(ca.serverTLS(t))))
	deliverypb.RegisterDeliveryServiceServer(grpcServer, deliverypb.UnimplementedDeliveryServiceServer{})
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)
	return lis.Addr().String()
}

// newRelaySender returns node-c's sender; addrs is what the cluster membership lists.
func newRelaySender(t *testing.T, clientTLS *tls.Config, addrs map[string]string) *ClusterAwareSender {
	t.Helper()
	localCP, _ := newConnectedMemoryPair(t, "unrelated-steward")
	sender := NewClusterAwareSender(localCP, "node-c", nil, &listingNodeResolver{fakeNodeResolver{addrs: addrs}}, clientTLS, logging.NewNoopLogger())
	t.Cleanup(func() { _ = sender.Close() })
	return sender
}

// listingNodeResolver adds the PeerLister seam to fakeNodeResolver.
type listingNodeResolver struct {
	fakeNodeResolver
}

func (r *listingNodeResolver) PeerDeliveryAddrs() map[string]string { return r.addrs }

// releaseOnCleanup closes block at cleanup unless the test already did, so a
// peer handler never outlives the test.
func releaseOnCleanup(t *testing.T, block chan struct{}) {
	t.Cleanup(func() {
		select {
		case <-block:
		default:
			close(block)
		}
	})
}

// awaitEntered waits until a peer handler is holding a call.
func awaitEntered(t *testing.T, entered chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("worker never reached the peer")
	}
}

func completedEvent(stewardID, commandID string) *controlplaneTypes.Event {
	return &controlplaneTypes.Event{Type: controlplaneTypes.EventCommandCompleted, StewardID: stewardID, CommandID: commandID}
}

func TestRelayCommandEvent_ReachesTrackingPeerExactlyOnce(t *testing.T) {
	ca := newPeerAuthCA(t)
	cpA := &eventRecordingCP{tracks: false}
	cpB := &eventRecordingCP{tracks: true}
	addrA := startEventPeer(t, ca, cpA, true)
	addrB := startEventPeer(t, ca, cpB, true)
	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil),
		map[string]string{"node-a": addrA, "node-b": addrB})

	sender.RelayCommandEvent(&controlplaneTypes.Event{Type: controlplaneTypes.EventCommandFailed, StewardID: "s1", CommandID: "c1"})

	require.Eventually(t, func() bool { return len(cpB.received()) == 1 }, 10*time.Second, 10*time.Millisecond)
	got := cpB.received()[0]
	assert.Equal(t, controlplaneTypes.EventCommandFailed, got.Type)
	assert.Equal(t, "s1", got.StewardID)
	assert.Equal(t, "c1", got.CommandID)
	assert.Len(t, cpA.received(), 1, "the peer that sorts first and does not track the command is asked first")
	require.NoError(t, sender.Close())
	assert.Len(t, cpB.received(), 1)
}

func TestRelayCommandEvent_StopsAtFirstResolvingPeer(t *testing.T) {
	ca := newPeerAuthCA(t)
	cpA := &eventRecordingCP{tracks: true}
	cpB := &eventRecordingCP{tracks: true}
	addrA := startEventPeer(t, ca, cpA, true)
	addrB := startEventPeer(t, ca, cpB, true)
	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil),
		map[string]string{"node-a": addrA, "node-b": addrB})

	sender.RelayCommandEvent(completedEvent("s1", "c1"))
	require.Eventually(t, func() bool { return len(cpA.received()) == 1 }, 10*time.Second, 10*time.Millisecond)
	require.NoError(t, sender.Close())
	assert.Empty(t, cpB.received())
}

func TestRelayCommandEvent_SkipsLocalNodeEvenWhenListedWithLiveAddress(t *testing.T) {
	ca := newPeerAuthCA(t)
	cpLocal := &eventRecordingCP{tracks: true}
	cpA := &eventRecordingCP{tracks: false}
	addrLocal, localRPCs := startLoggedEventPeer(t, ca, cpLocal, true)
	addrA := startEventPeer(t, ca, cpA, true)
	// node-c is the sender's own ID and sorts after node-a, so only the skip keeps it out.
	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil),
		map[string]string{"node-a": addrA, "node-c": addrLocal})

	sender.RelayCommandEvent(completedEvent("s1", "c1"))
	require.Eventually(t, func() bool { return len(cpA.received()) == 1 }, 10*time.Second, 10*time.Millisecond)
	require.NoError(t, sender.Close())
	assert.Empty(t, localRPCs.batches())
	assert.Empty(t, cpLocal.received())
}

func TestRelayCommandEvent_UnreachablePeerDoesNotStopRelay(t *testing.T) {
	ca := newPeerAuthCA(t)
	cpD := &eventRecordingCP{tracks: true}
	addrD := startEventPeer(t, ca, cpD, true)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadAddr := lis.Addr().String()
	require.NoError(t, lis.Close())

	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil),
		map[string]string{"node-b": deadAddr, "node-d": addrD})

	sender.RelayCommandEvent(completedEvent("s1", "c1"))
	require.Eventually(t, func() bool { return len(cpD.received()) == 1 }, 10*time.Second, 10*time.Millisecond)
}

func TestRelayCommandEvent_PeerWithoutRPCOrAuthorizationDoesNotStopRelay(t *testing.T) {
	ca := newPeerAuthCA(t)
	// node-a refuses the caller: its authorizer does not know node-c.
	denyingCP := &eventRecordingCP{tracks: true}
	denyAuth := NewPeerAuthorizer(func() []string { return []string{"node-x"} }, logging.NewNoopLogger())
	denyHandler := NewServer(registry.NewRegistry(), denyingCP, logging.NewNoopLogger())
	denyHandler.SetPeerAuthorizer(denyAuth)
	denySrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(ca.serverTLS(t))), grpc.UnaryInterceptor(denyAuth.UnaryInterceptor))
	deliverypb.RegisterDeliveryServiceServer(denySrv, denyHandler)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = denySrv.Serve(lis) }()
	t.Cleanup(denySrv.Stop)

	cpC := &eventRecordingCP{tracks: true}
	addrC := startEventPeer(t, ca, cpC, true)
	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil),
		map[string]string{"node-a": lis.Addr().String(), "node-b": startUnimplementedPeer(t, ca), "node-d": addrC})

	sender.RelayCommandEvent(completedEvent("s1", "c1"))
	require.Eventually(t, func() bool { return len(cpC.received()) == 1 }, 10*time.Second, 10*time.Millisecond)
	assert.Empty(t, denyingCP.received())
}

func TestRelayCommandEvent_BatchesEventsQueuedWhileWorkerIsBusy(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{tracks: true, entered: make(chan struct{}, 1), block: make(chan struct{})}
	releaseOnCleanup(t, cp.block)
	addr, rpcs := startLoggedEventPeer(t, ca, cp, true)
	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil), map[string]string{"node-a": addr})

	sender.RelayCommandEvent(completedEvent("gate", "c0"))
	awaitEntered(t, cp.entered)

	const queuedEvents = eventRelayBatchSize + 189
	for i := 0; i < queuedEvents; i++ {
		sender.RelayCommandEvent(completedEvent(fmt.Sprintf("steward-%d", i), "c1"))
	}
	close(cp.block)

	require.Eventually(t, func() bool { return len(cp.received()) == 1+queuedEvents }, 20*time.Second, 5*time.Millisecond)
	assert.Equal(t, []int{1, eventRelayBatchSize, 189}, rpcs.batches(),
		"the queued events leave in full batches, none larger than the handler accepts")
	seen := map[string]bool{}
	for _, ev := range cp.received() {
		seen[ev.StewardID] = true
	}
	assert.Len(t, seen, 1+queuedEvents, "every event arrived once")
}

func TestRelayCommandEvent_OffersPeersOnlyTheEventsEarlierPeersLeftUnresolved(t *testing.T) {
	// The tail event is never resolved by a. It is queued after a's second RPC, so
	// when b has seen it, b has also seen everything the batch before it was going to get.
	cases := []struct {
		name         string
		resolveA     map[string]bool
		wantBBatches []int
		wantB        []string
	}{
		{"subset", map[string]bool{"gate": true, "c1": true, "c3": true}, []int{2, 1}, []string{"c2", "c4", "tail"}},
		{"all", map[string]bool{"gate": true, "c1": true, "c2": true, "c3": true, "c4": true}, []int{1}, []string{"tail"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca := newPeerAuthCA(t)
			cpA := &eventRecordingCP{
				resolve: func(e *controlplaneTypes.Event) bool { return tc.resolveA[e.CommandID] },
				entered: make(chan struct{}, 1), block: make(chan struct{}),
			}
			releaseOnCleanup(t, cpA.block)
			cpB := &eventRecordingCP{tracks: true}
			addrA, rpcsA := startLoggedEventPeer(t, ca, cpA, true)
			addrB, rpcsB := startLoggedEventPeer(t, ca, cpB, true)
			sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil), map[string]string{"node-a": addrA, "node-b": addrB})

			sender.RelayCommandEvent(completedEvent("s0", "gate"))
			awaitEntered(t, cpA.entered)
			for _, id := range []string{"c1", "c2", "c3", "c4"} {
				sender.RelayCommandEvent(completedEvent("s-"+id, id))
			}
			close(cpA.block)
			require.Eventually(t, func() bool { return len(rpcsA.batches()) == 2 }, 10*time.Second, 5*time.Millisecond)
			sender.RelayCommandEvent(completedEvent("s-tail", "tail"))

			require.Eventually(t, func() bool { return len(cpB.received()) == len(tc.wantB) }, 10*time.Second, 5*time.Millisecond)
			require.NoError(t, sender.Close())
			assert.Equal(t, tc.wantBBatches, rpcsB.batches(), "b is offered only what a left unresolved")
			var got []string
			for _, ev := range cpB.received() {
				got = append(got, ev.CommandID)
			}
			assert.Equal(t, tc.wantB, got)
		})
	}
}

func TestRelayCommandEvent_PeerRateIsBoundedWhateverTheEventRate(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{tracks: false}
	addr, rpcs := startLoggedEventPeer(t, ca, cp, true)
	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil), map[string]string{"node-a": addr})

	const window = 1500 * time.Millisecond
	deadline := time.Now().Add(window)
	for i := 0; time.Now().Before(deadline); i++ {
		sender.RelayCommandEvent(completedEvent("forger", fmt.Sprintf("c%d", i)))
	}

	got := len(rpcs.batches())
	limit := eventRelayBatchBurst + int(window/eventRelayBatchInterval) + 2
	assert.GreaterOrEqual(t, got, 1)
	assert.LessOrEqual(t, got, limit, "peer RPCs in %v", window)
}

func callReport(t *testing.T, addr string, clientTLS *tls.Config, req *deliverypb.ReportCommandEventsRequest) (*deliverypb.ReportCommandEventsResponse, error) {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return deliverypb.NewDeliveryServiceClient(conn).ReportCommandEvents(ctx, req)
}

func reportOf(stewardID, commandID string) *deliverypb.CommandEventReport {
	return &deliverypb.CommandEventReport{
		StewardId: stewardID, CommandId: commandID, EventType: deliverypb.CommandEventType_COMMAND_EVENT_TYPE_COMPLETED,
	}
}

func validReport() *deliverypb.ReportCommandEventsRequest {
	return &deliverypb.ReportCommandEventsRequest{Events: []*deliverypb.CommandEventReport{reportOf("s1", "c1")}}
}

// verifiedPeerContext carries the identity the TLS stack would attach after
// verifying a client certificate the CA signed for commonName.
func verifiedPeerContext(t *testing.T, ca *peerAuthCA, commonName string) context.Context {
	t.Helper()
	issued, err := ca.ca.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: commonName, ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	block, _ := pem.Decode(issued.CertificatePEM)
	require.NotNil(t, block)
	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	info := credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}}
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: info})
}

func newAuthorizedServer(cp controlplaneInterfaces.ControlPlaneProvider) *Server {
	srv := NewServer(registry.NewRegistry(), cp, logging.NewNoopLogger())
	srv.SetPeerAuthorizer(NewPeerAuthorizer(func() []string { return relayClusterNodes }, logging.NewNoopLogger()))
	return srv
}

func TestServer_ReportCommandEvents_RefusesCallerThatIsNotAClusterNode(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{tracks: true}
	addr := startEventPeer(t, ca, cp, true)

	_, err := callReport(t, addr, ca.clientTLS(t, "steward-1", "", nil), validReport())
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Empty(t, cp.received())

	resp, err := callReport(t, addr, ca.clientTLS(t, "node-a", "", nil), validReport())
	require.NoError(t, err)
	assert.Equal(t, []bool{true}, resp.GetResolved())
}

func TestServer_ReportCommandEvents_HandlerAuthorizesWithoutInterceptor(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{tracks: true}
	srv := newAuthorizedServer(cp)

	_, err := srv.ReportCommandEvents(verifiedPeerContext(t, ca, "steward-1"), validReport())
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Empty(t, cp.received())

	resp, err := srv.ReportCommandEvents(verifiedPeerContext(t, ca, "node-a"), validReport())
	require.NoError(t, err)
	assert.Equal(t, []bool{true}, resp.GetResolved())
	assert.Len(t, cp.received(), 1)
}

func TestServer_ReportCommandEvents_WithoutAuthorizerFailsClosed(t *testing.T) {
	cp := &eventRecordingCP{tracks: true}
	srv := NewServer(registry.NewRegistry(), cp, logging.NewNoopLogger())
	_, err := srv.ReportCommandEvents(context.Background(), validReport())
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Empty(t, cp.received())
}

func TestServer_ReportCommandEvents_RejectsInvalidRequestsWholesale(t *testing.T) {
	ca := newPeerAuthCA(t)
	ctx := verifiedPeerContext(t, ca, "node-a")
	completed := deliverypb.CommandEventType_COMMAND_EVENT_TYPE_COMPLETED
	tooMany := &deliverypb.ReportCommandEventsRequest{}
	for i := 0; i <= maxCommandEventsPerReport; i++ {
		tooMany.Events = append(tooMany.Events, reportOf(fmt.Sprintf("s%d", i), "c1"))
	}
	withBad := func(bad *deliverypb.CommandEventReport) *deliverypb.ReportCommandEventsRequest {
		return &deliverypb.ReportCommandEventsRequest{Events: []*deliverypb.CommandEventReport{reportOf("s1", "c1"), bad, reportOf("s2", "c2")}}
	}

	cases := map[string]*deliverypb.ReportCommandEventsRequest{
		"no events":        {},
		"too many events":  tooMany,
		"empty steward":    withBad(&deliverypb.CommandEventReport{CommandId: "c1", EventType: completed}),
		"empty command":    withBad(&deliverypb.CommandEventReport{StewardId: "s1", EventType: completed}),
		"long steward":     withBad(&deliverypb.CommandEventReport{StewardId: strings.Repeat("a", 257), CommandId: "c1", EventType: completed}),
		"long command":     withBad(&deliverypb.CommandEventReport{StewardId: "s1", CommandId: strings.Repeat("a", 257), EventType: completed}),
		"unspecified type": withBad(&deliverypb.CommandEventReport{StewardId: "s1", CommandId: "c1"}),
		"nil event":        {Events: []*deliverypb.CommandEventReport{reportOf("s1", "c1"), nil}},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			cp := &eventRecordingCP{tracks: true}
			_, err := newAuthorizedServer(cp).ReportCommandEvents(ctx, req)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Empty(t, cp.received(), "nothing is passed on from an invalid request")
		})
	}

	t.Run("limit is accepted", func(t *testing.T) {
		cp := &eventRecordingCP{tracks: true}
		req := &deliverypb.ReportCommandEventsRequest{Events: tooMany.Events[:maxCommandEventsPerReport]}
		resp, err := newAuthorizedServer(cp).ReportCommandEvents(ctx, req)
		require.NoError(t, err)
		assert.Len(t, resp.GetResolved(), maxCommandEventsPerReport)
	})
}

func TestServer_ReportCommandEvents_ReportsResolutionPerEventInOrder(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{resolve: func(e *controlplaneTypes.Event) bool { return e.CommandID != "c2" }}
	req := &deliverypb.ReportCommandEventsRequest{Events: []*deliverypb.CommandEventReport{reportOf("s1", "c1"), reportOf("s2", "c2"), reportOf("s3", "c3")}}

	resp, err := newAuthorizedServer(cp).ReportCommandEvents(verifiedPeerContext(t, ca, "node-a"), req)
	require.NoError(t, err)
	assert.Equal(t, []bool{true, false, true}, resp.GetResolved())
	require.Len(t, cp.received(), 3)
	assert.Equal(t, "c3", cp.received()[2].CommandID)
}

func TestServer_ReportCommandEvents_ProviderWithoutReceiverResolvesNothing(t *testing.T) {
	ca := newPeerAuthCA(t)
	localCP, _ := newConnectedMemoryPair(t, "s1")
	req := &deliverypb.ReportCommandEventsRequest{Events: []*deliverypb.CommandEventReport{reportOf("s1", "c1"), reportOf("s2", "c2")}}

	resp, err := newAuthorizedServer(localCP).ReportCommandEvents(verifiedPeerContext(t, ca, "node-a"), req)
	require.NoError(t, err)
	assert.Equal(t, []bool{false, false}, resp.GetResolved())
}

func TestRelayCommandEvent_QueueIsBoundedPerStewardAndInTotal(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{tracks: true, entered: make(chan struct{}, 1), block: make(chan struct{})}
	addr := startEventPeer(t, ca, cp, true)
	releaseOnCleanup(t, cp.block)
	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil), map[string]string{"node-a": addr})

	queued := func() int { return len(sender.relay.queue) }

	// The first event occupies the worker, which then blocks at the peer.
	sender.RelayCommandEvent(completedEvent("noisy", "c0"))
	awaitEntered(t, cp.entered)
	require.Eventually(t, func() bool { return queued() == 0 }, 5*time.Second, time.Millisecond)

	for i := 1; i <= 20; i++ {
		sender.RelayCommandEvent(completedEvent("noisy", fmt.Sprintf("c%d", i)))
	}
	assert.Equal(t, eventRelayMaxPerSteward, queued())

	sender.RelayCommandEvent(completedEvent("quiet", "q1"))
	assert.Equal(t, eventRelayMaxPerSteward+1, queued())

	for i := 0; i < eventRelayQueueSize/eventRelayMaxPerSteward+10; i++ {
		for j := 0; j < eventRelayMaxPerSteward; j++ {
			sender.RelayCommandEvent(completedEvent(fmt.Sprintf("many-%d", i), fmt.Sprintf("c%d", j)))
		}
	}
	assert.Equal(t, eventRelayQueueSize, queued())

	close(cp.block)
	// Draining returns the per-steward allowance.
	require.Eventually(t, func() bool { return queued() == 0 }, 20*time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool {
		sender.relay.mu.Lock()
		defer sender.relay.mu.Unlock()
		return len(sender.relay.perSteward) == 0
	}, 20*time.Second, 5*time.Millisecond)
	noisy := 0
	for _, ev := range cp.received() {
		if ev.StewardID == "noisy" {
			noisy++
		}
	}
	assert.Equal(t, 1+eventRelayMaxPerSteward, noisy, "the first event plus the queued allowance, nothing more")
}

func TestRelayCommandEvent_IgnoredInputs(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{tracks: true}
	addr := startEventPeer(t, ca, cp, true)
	clientTLS := ca.clientTLS(t, "node-c", "", nil)
	addrs := map[string]string{"node-a": addr}

	sender := newRelaySender(t, clientTLS, addrs)
	sender.RelayCommandEvent(nil)
	sender.RelayCommandEvent(&controlplaneTypes.Event{Type: controlplaneTypes.EventConfigApplied, StewardID: "s1", CommandID: "c1"})
	sender.RelayCommandEvent(completedEvent("", "c1"))
	sender.RelayCommandEvent(completedEvent("s1", ""))
	assert.Nil(t, sender.relay.queue, "no worker starts for ignored input")

	sender.RelayCommandEvent(completedEvent(strings.Repeat("s", maxCommandEventIDLen+1), "c1"))
	sender.RelayCommandEvent(completedEvent("s1", strings.Repeat("c", maxCommandEventIDLen+1)))
	assert.Nil(t, sender.relay.queue, "an ID the peer would refuse is not queued")

	localCP, _ := newConnectedMemoryPair(t, "unrelated-steward-2")
	noLister := NewClusterAwareSender(localCP, "node-c", nil, &fakeNodeResolver{addrs: addrs}, clientTLS, logging.NewNoopLogger())
	t.Cleanup(func() { _ = noLister.Close() })
	noLister.RelayCommandEvent(completedEvent("s1", "c1"))
	assert.Nil(t, noLister.relay.queue, "a resolver that cannot list peers disables the relay")

	noResolver := NewClusterAwareSender(localCP, "node-c", nil, nil, clientTLS, logging.NewNoopLogger())
	t.Cleanup(func() { _ = noResolver.Close() })
	noResolver.RelayCommandEvent(completedEvent("s1", "c1"))
	assert.Nil(t, noResolver.relay.queue)
	assert.Empty(t, cp.received())
}

func TestClusterAwareSender_CloseIsIdempotentAndEndsTheRelay(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{tracks: true}
	addr := startEventPeer(t, ca, cp, true)
	clientTLS := ca.clientTLS(t, "node-c", "", nil)
	addrs := map[string]string{"node-a": addr}

	unused := newRelaySender(t, clientTLS, addrs)
	require.NoError(t, unused.Close())
	require.NoError(t, unused.Close())
	_, err := unused.dial(addr)
	assert.Error(t, err, "a closed sender creates no connection nobody closes")

	sender := newRelaySender(t, clientTLS, addrs)
	sender.RelayCommandEvent(completedEvent("s1", "c1"))
	require.Eventually(t, func() bool { return len(cp.received()) == 1 }, 10*time.Second, 10*time.Millisecond)
	require.NoError(t, sender.Close())
	require.NoError(t, sender.Close())
	_, err = sender.dial(addr)
	assert.Error(t, err)
	sender.RelayCommandEvent(completedEvent("s2", "c2"))
	assert.Len(t, cp.received(), 1)
}

func TestClusterAwareSender_CloseCancelsACallHungAtAPeer(t *testing.T) {
	ca := newPeerAuthCA(t)
	cp := &eventRecordingCP{tracks: true, entered: make(chan struct{}, 1), block: make(chan struct{})}
	releaseOnCleanup(t, cp.block)
	addr := startEventPeer(t, ca, cp, true)
	sender := newRelaySender(t, ca.clientTLS(t, "node-c", "", nil), map[string]string{"node-a": addr})

	sender.RelayCommandEvent(completedEvent("s1", "c1"))
	awaitEntered(t, cp.entered)

	start := time.Now()
	require.NoError(t, sender.Close())
	assert.Less(t, time.Since(start), eventRelayStopWait+2*time.Second)
}

func TestClusterAwareSender_CloseDoesNotWaitForeverOnAHungMembershipRead(t *testing.T) {
	ca := newPeerAuthCA(t)
	hung := &hangingLister{entered: make(chan struct{}, 1), release: make(chan struct{})}
	releaseOnCleanup(t, hung.release)
	localCP, _ := newConnectedMemoryPair(t, "unrelated-steward")
	sender := NewClusterAwareSender(localCP, "node-c", nil, hung, ca.clientTLS(t, "node-c", "", nil), logging.NewNoopLogger())

	sender.RelayCommandEvent(completedEvent("s1", "c1"))
	awaitEntered(t, hung.entered)

	start := time.Now()
	require.NoError(t, sender.Close())
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, eventRelayStopWait-time.Second)
	assert.Less(t, elapsed, eventRelayStopWait+2*time.Second)
}

// hangingLister is a PeerLister whose membership read does not return until released.
type hangingLister struct {
	fakeNodeResolver
	entered chan struct{}
	release chan struct{}
}

func (l *hangingLister) PeerDeliveryAddrs() map[string]string {
	select {
	case l.entered <- struct{}{}:
	default:
	}
	<-l.release
	return nil
}
