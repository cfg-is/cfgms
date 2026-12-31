// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/health"
	certpkg "github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

const (
	trackingNodeA      = "node-a"
	trackingNodeB      = "node-b"
	trackingSteward    = "steward-on-b"
	trackingWindowA    = 40 * time.Millisecond
	trackingQuietAfter = 5 * trackingWindowA
)

// trackingNode is one controller node wired the way server.New wires it.
type trackingNode struct {
	server    *memory.Provider
	bus       *memory.Bus
	tracker   *commands.Tracker
	reg       *health.SignalRegistry
	local     controlplaneInterfaces.ControlPlaneProvider
	publisher *commands.Publisher
}

// staticNodeResolver is a role fake for internaldelivery.NodeResolver and
// internaldelivery.PeerLister, seam interfaces that decouple delivery from
// pkg/ha membership, as in that package's tests.
type staticNodeResolver map[string]string

func (r staticNodeResolver) PeerDeliveryAddrs(context.Context) map[string]string { return r }

func (r staticNodeResolver) ResolveDeliveryAddr(_ context.Context, nodeID string) (string, bool) {
	addr, ok := r[nodeID]
	return addr, ok
}

// nodesOf is a NodeIDSource with these nodes.
func nodesOf(ids ...string) internaldelivery.NodeIDSource {
	return func(context.Context) ([]string, error) { return ids, nil }
}

// discardSender stands in for a steward stream in the connection registry; the
// memory provider, not the registry, carries the command to the steward.
type discardSender struct{}

func (discardSender) SendMsg(interface{}) error { return nil }

func newTrackingNode(t *testing.T, window time.Duration, newSender func(local controlplaneInterfaces.ControlPlaneProvider) *internaldelivery.ClusterAwareSender) *trackingNode {
	t.Helper()
	ctx := context.Background()
	bus := memory.NewBus()
	srv := memory.New(memory.ModeServer)
	require.NoError(t, srv.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, srv.Start(ctx))
	t.Cleanup(func() { _ = srv.Stop(context.Background()) })

	tracker := commands.NewTracker(commands.TrackerConfig{Window: window})
	local, _, dispatch := trackCommandDelivery(tracker, srv, newSender)

	reg := health.NewSignalRegistry()
	signals, err := commands.NewSignals(reg)
	require.NoError(t, err)
	pub, err := commands.New(&commands.Config{ControlPlane: dispatch, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	require.NoError(t, pub.Start(ctx))
	t.Cleanup(func() { _ = pub.Stop(context.Background()) })
	pub.SetSignals(signals)

	return &trackingNode{server: srv, bus: bus, tracker: tracker, reg: reg, local: local, publisher: pub}
}

func (n *trackingNode) scrape(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	require.NoError(t, n.reg.WriteText(&sb))
	return sb.String()
}

func (n *trackingNode) eventuallyScrapeContains(t *testing.T, want string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return strings.Contains(n.scrape(t), want+"\n")
	}, 5*time.Second, 5*time.Millisecond, "scrape never contained %q", want)
}

// connectSteward connects a real memory steward client to n and calls onCommand
// with the client for every command it receives.
func (n *trackingNode) connectSteward(t *testing.T, stewardID string, onCommand func(client *memory.Provider, cmd *types.SignedCommand) error) *memory.Provider {
	t.Helper()
	ctx := context.Background()
	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": n.bus, "steward_id": stewardID}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	require.NoError(t, client.SubscribeCommands(ctx, stewardID, controlplaneInterfaces.CommandHandler(
		func(_ context.Context, cmd *types.SignedCommand) error { return onCommand(client, cmd) })))
	return client
}

// connectAnsweringSteward connects a real memory steward client to n that
// answers every command it receives with command_completed.
func (n *trackingNode) connectAnsweringSteward(t *testing.T, stewardID string) {
	t.Helper()
	n.connectSteward(t, stewardID, func(client *memory.Provider, cmd *types.SignedCommand) error {
		return client.PublishEvent(context.Background(), &types.Event{
			ID:        cmd.Command.ID + "-completed",
			Type:      types.EventCommandCompleted,
			StewardID: cmd.Command.StewardID,
			CommandID: cmd.Command.ID,
		})
	})
}

// serveDelivery starts the production internal delivery server over n's tracked
// local provider on a real mTLS gRPC listener and returns its address.
func (n *trackingNode) serveDelivery(t *testing.T, reg registry.Registry, serverTLS *tls.Config) string {
	t.Helper()
	deliveryServer := newInternalDeliveryServer(&config.Config{}, reg, n.local, newClusterMembership(nil, logging.NewNoopLogger()), nil, logging.NewNoopLogger())
	return n.listenDelivery(t, deliveryServer, serverTLS)
}

func (n *trackingNode) listenDelivery(t *testing.T, deliveryServer *internaldelivery.Server, serverTLS *tls.Config, opts ...grpc.ServerOption) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	grpcServer := grpc.NewServer(append([]grpc.ServerOption{grpc.Creds(credentials.NewTLS(serverTLS))}, opts...)...)
	deliverypb.RegisterDeliveryServiceServer(grpcServer, deliveryServer)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)
	return lis.Addr().String()
}

// trackingTLSPair returns the TLS configurations of the delivery server and
// client, from certificates that are generated once per test binary.
func trackingTLSPair(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	pair, err := sharedTrackingTLS()
	require.NoError(t, err)
	return pair.server.Clone(), pair.client.Clone()
}

var sharedTrackingTLS = sync.OnceValues(func() (pair struct{ server, client *tls.Config }, err error) {
	base, err := controllerTemplateBaseDir()
	if err != nil {
		return pair, err
	}
	certConfig := testutil.DefaultCertConfig()
	if certConfig.CertDir, err = os.MkdirTemp(base, "tracking-tls-"); err != nil {
		return pair, err
	}
	if err := testutil.GenerateTestCertificates(certConfig); err != nil {
		return pair, err
	}
	files := map[string][]byte{}
	for _, name := range []string{"ca.crt", "server.crt", "server.key", "client.crt", "client.key"} {
		if files[name], err = os.ReadFile(filepath.Join(certConfig.CertDir, name)); err != nil { // #nosec G304 -- generated above in the test binary's own directory
			return pair, err
		}
	}
	pair.server, err = certpkg.CreateServerTLSConfig(files["server.crt"], files["server.key"], files["ca.crt"], tls.VersionTLS13)
	if err != nil {
		return pair, err
	}
	pair.client, err = certpkg.CreateClientTLSConfig(files["client.crt"], files["client.key"], files["ca.crt"], "cfgms-controller", tls.VersionTLS13)
	return pair, err
})

// newTrackingCluster builds node A (no steward, a cluster sender) and node B
// (the steward, the delivery server). With stewardOnB the routing store names
// node B for the steward and B holds its connection; otherwise neither does.
func newTrackingCluster(t *testing.T, stewardOnB bool) (a, b *trackingNode) {
	t.Helper()
	serverTLS, clientTLS := trackingTLSPair(t)
	routingStore := newFlatFileRoutingStore(t)
	resolver := staticNodeResolver{}

	b = newTrackingNode(t, 0, func(controlplaneInterfaces.ControlPlaneProvider) *internaldelivery.ClusterAwareSender { return nil })
	reg := registry.NewRegistry()
	resolver[trackingNodeB] = b.serveDelivery(t, reg, serverTLS)
	if stewardOnB {
		b.connectAnsweringSteward(t, trackingSteward)
		require.NoError(t, reg.Register(&registry.StewardConnection{StewardID: trackingSteward, Sender: discardSender{}, ConnectedAt: time.Now()}))
		require.NoError(t, routingStore.RecordConnection(context.Background(), trackingSteward, trackingNodeB))
	}

	a = newTrackingNode(t, trackingWindowA, func(local controlplaneInterfaces.ControlPlaneProvider) *internaldelivery.ClusterAwareSender {
		return newTrackingSender(t, trackingNodeA, local, routingStore, resolver, clientTLS)
	})
	return a, b
}

func newTrackingSender(t *testing.T, nodeID string, local controlplaneInterfaces.ControlPlaneProvider, routingStore business.RoutingStore, resolver internaldelivery.NodeResolver, clientTLS *tls.Config) *internaldelivery.ClusterAwareSender {
	t.Helper()
	sender := internaldelivery.NewClusterAwareSender(local, nodeID, routingStore, resolver, clientTLS, logging.NewNoopLogger())
	t.Cleanup(func() { _ = sender.Close() })
	return sender
}

func trackingSendLine(outcome string, n int) string {
	return trackingSendLineFor(types.CommandSyncConfig, outcome, n)
}

func trackingCompletionCount(outcome string, n int) string {
	return trackingCompletionCountFor(types.CommandSyncConfig, outcome, n)
}

func trackingSendLineFor(cmdType types.CommandType, outcome string, n int) string {
	return `cfgms_command_send_total{command_type="` + string(cmdType) + `",outcome="` + outcome + `"} ` + string(rune('0'+n))
}

func trackingCompletionCountFor(cmdType types.CommandType, outcome string, n int) string {
	return `cfgms_command_completion_seconds_count{command_type="` + string(cmdType) + `",outcome="` + outcome + `"} ` + string(rune('0'+n))
}

// assertOriginRecordedNothing waits past node A's tracking window and checks A
// recorded no timeout and no failed send for a command a peer delivered.
func assertOriginRecordedNothing(t *testing.T, a *trackingNode) {
	t.Helper()
	<-time.After(trackingQuietAfter)
	out := a.scrape(t)
	assert.NotContains(t, out, `cfgms_command_completion_seconds_count{command_type="sync_config",outcome="timeout"}`)
	assert.NotContains(t, out, `outcome="send_failed"`)
	assert.Equal(t, 0, a.tracker.InFlight())
}

// TestCommandTrackingClusterCallbackCommand proves a callback command forwarded
// to a peer is recorded as sent and completed on the peer only, while the
// caller's timeout still fires on the origin node.
func TestCommandTrackingClusterCallbackCommand(t *testing.T) {
	a, b := newTrackingCluster(t, true)

	var timedOut atomic.Bool
	_, err := a.publisher.PublishCommandWithCallback(context.Background(), trackingSteward, types.CommandSyncConfig, nil,
		trackingWindowA, nil, func() { timedOut.Store(true) })
	require.NoError(t, err)

	b.eventuallyScrapeContains(t, trackingSendLine(commands.OutcomeSent, 1))
	b.eventuallyScrapeContains(t, trackingCompletionCount(commands.OutcomeCompleted, 1))
	require.Eventually(t, timedOut.Load, 5*time.Second, 5*time.Millisecond, "the origin caller's timeout must still fire")
	assertOriginRecordedNothing(t, a)
}

// TestCommandTrackingClusterCommandWithoutCallerTimeout proves a command without
// a caller timeout forwarded to a peer leaves nothing to expire on the origin.
func TestCommandTrackingClusterCommandWithoutCallerTimeout(t *testing.T) {
	a, b := newTrackingCluster(t, true)

	require.NoError(t, a.publisher.TriggerConfigSyncWithID(context.Background(), "cluster-sync-1", trackingSteward))

	b.eventuallyScrapeContains(t, trackingSendLine(commands.OutcomeSent, 1))
	b.eventuallyScrapeContains(t, trackingCompletionCount(commands.OutcomeCompleted, 1))
	assertOriginRecordedNothing(t, a)
}

// TestCommandTrackingClusterUnreachableSteward proves a send no node can deliver
// is recorded once as send_failed on the origin and nowhere else.
func TestCommandTrackingClusterUnreachableSteward(t *testing.T) {
	a, b := newTrackingCluster(t, false)

	require.Error(t, a.publisher.TriggerConfigSyncWithID(context.Background(), "cluster-sync-2", trackingSteward))

	outA := a.scrape(t)
	assert.Contains(t, outA, trackingSendLine(commands.OutcomeSendFailed, 1)+"\n")
	assert.Equal(t, 1, strings.Count(outA, `outcome="send_failed"`))
	assert.NotContains(t, outA, `outcome="sent"`)
	assert.Equal(t, 0, a.tracker.InFlight())

	<-time.After(trackingQuietAfter)
	outB := b.scrape(t)
	assert.NotContains(t, outB, "cfgms_command_send_total{")
	assert.NotContains(t, outB, "cfgms_command_completion_seconds_count{")
	assert.Equal(t, 0, b.tracker.InFlight())
}
