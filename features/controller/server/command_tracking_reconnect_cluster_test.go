// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/cfgis/cfgms/features/controller/commands"
	certpkg "github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

const (
	trackingNodeC   = "node-c"
	trackingMover   = "steward-moving"
	trackingWindowB = 3 * time.Second
	// trackingWindowSlack is how far past the tracking window the test waits
	// before concluding that no timeout was recorded.
	trackingWindowSlack = 750 * time.Millisecond
)

// trackingMesh is a set of controller nodes that share one routing store, one
// certificate authority and one resolver, and call each other over mTLS gRPC
// with the peer authorizer mounted as features/controller/api/server.go does.
type trackingMesh struct {
	nodeIDs  []string
	store    business.RoutingStore
	resolver staticNodeResolver
	certs    *certpkg.Manager
	serverTL *tls.Config
}

type meshNode struct {
	*trackingNode
	id    string
	conns registry.Registry
}

func newTrackingMesh(t *testing.T, nodeIDs ...string) *trackingMesh {
	t.Helper()
	mgr, err := certpkg.NewManager(&certpkg.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig:    &certpkg.CAConfig{Organization: "Test", Country: "US", ValidityDays: 1, KeySize: 2048},
	})
	require.NoError(t, err)
	serverCert, err := mgr.GenerateServerCertificate(&certpkg.ServerCertConfig{
		CommonName:   "localhost",
		DNSNames:     []string{"localhost"},
		IPAddresses:  []string{"127.0.0.1"},
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)
	caPEM, err := mgr.GetCACertificate()
	require.NoError(t, err)
	serverTLS, err := certpkg.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)

	return &trackingMesh{
		nodeIDs:  nodeIDs,
		store:    newFlatFileRoutingStore(t),
		resolver: staticNodeResolver{},
		certs:    mgr,
		serverTL: serverTLS,
	}
}

// addNode builds a node with a cluster sender whose client certificate carries
// id as its CommonName, and serves its delivery RPCs behind the peer authorizer.
func (m *trackingMesh) addNode(t *testing.T, id string, window time.Duration) *meshNode {
	t.Helper()
	clientTLS := newDeliveryClientTLSConfig(logging.NewNoopLogger(), m.certs, id)
	require.NotNil(t, clientTLS)
	node := newTrackingNode(t, window, func(local controlplaneInterfaces.ControlPlaneProvider) *internaldelivery.ClusterAwareSender {
		return newTrackingSender(t, id, local, m.store, m.resolver, clientTLS)
	})
	conns := registry.NewRegistry()

	authorizer := internaldelivery.NewPeerAuthorizer(func() []string { return m.nodeIDs }, logging.NewNoopLogger())
	deliveryServer := internaldelivery.NewServer(conns, node.local, logging.NewNoopLogger())
	deliveryServer.SetPeerAuthorizer(authorizer)
	m.resolver[id] = node.listenDelivery(t, deliveryServer, m.serverTL, grpc.UnaryInterceptor(authorizer.UnaryInterceptor))

	return &meshNode{trackingNode: node, id: id, conns: conns}
}

// attach records a steward's connection on n in its registry and the routing store.
func (m *trackingMesh) attach(t *testing.T, n *meshNode, stewardID string) {
	t.Helper()
	require.NoError(t, n.conns.Register(&registry.StewardConnection{StewardID: stewardID, Sender: discardSender{}, ConnectedAt: time.Now()}))
	require.NoError(t, m.store.RecordConnection(context.Background(), stewardID, n.id))
}

// movingSteward is a steward that connects to node B and records the commands
// it receives without answering them, then reconnects to node C.
type movingSteward struct {
	mesh     *trackingMesh
	a, b, c  *meshNode
	received chan string
	client   *memory.Provider
}

func newMovingSteward(t *testing.T) *movingSteward {
	t.Helper()
	mesh := newTrackingMesh(t, trackingNodeA, trackingNodeB, trackingNodeC)
	s := &movingSteward{
		mesh:     mesh,
		a:        mesh.addNode(t, trackingNodeA, trackingWindowA),
		b:        mesh.addNode(t, trackingNodeB, trackingWindowB),
		c:        mesh.addNode(t, trackingNodeC, trackingWindowA),
		received: make(chan string, 8),
	}
	s.client = s.b.connectSteward(t, trackingMover, func(_ *memory.Provider, cmd *types.SignedCommand) error {
		s.received <- cmd.Command.ID
		return nil
	})
	mesh.attach(t, s.b, trackingMover)
	return s
}

// reconnectFromA sends a reconnect command with no caller timeout from node A,
// which has no stream for the steward, and waits until B has delivered it.
func (s *movingSteward) reconnectFromA(t *testing.T) (commandID string, sentAt time.Time) {
	t.Helper()
	sentAt = time.Now()
	commandID, err := s.a.publisher.PublishCommand(context.Background(), trackingMover, types.CommandReconnect, nil)
	require.NoError(t, err)
	s.b.eventuallyScrapeContains(t, trackingSendLineFor(types.CommandReconnect, commands.OutcomeSent, 1))
	select {
	case got := <-s.received:
		require.Equal(t, commandID, got)
	case <-time.After(5 * time.Second):
		require.Fail(t, "the steward never received the command on node B")
	}
	return commandID, sentAt
}

// moveToC drops the steward's connection to B and reconnects it to C.
func (s *movingSteward) moveToC(t *testing.T) *memory.Provider {
	t.Helper()
	require.NoError(t, s.client.Stop(context.Background()))
	s.b.conns.Unregister(trackingMover)
	client := s.c.connectSteward(t, trackingMover, func(*memory.Provider, *types.SignedCommand) error { return nil })
	s.mesh.attach(t, s.c, trackingMover)
	return client
}

func publishTerminalEvent(t *testing.T, client *memory.Provider, eventID string, eventType types.EventType, commandID string) {
	t.Helper()
	require.NoError(t, client.PublishEvent(context.Background(), &types.Event{
		ID:        eventID,
		Type:      eventType,
		StewardID: trackingMover,
		CommandID: commandID,
	}))
}

func assertNoCommandSeries(t *testing.T, n *meshNode) {
	t.Helper()
	out := n.scrape(t)
	assert.NotContains(t, out, "cfgms_command_completion_seconds_count{", "node %s", n.id)
	assert.NotContains(t, out, "cfgms_command_send_total{", "node %s", n.id)
	assert.Equal(t, 0, n.tracker.InFlight(), "node %s", n.id)
}

// TestCommandTrackingClusterStewardMovesNodeMidCommand proves a terminal event
// the steward reports to another node after a reconnect resolves the command on
// the node that delivered it, once, with no timeout recorded anywhere.
func TestCommandTrackingClusterStewardMovesNodeMidCommand(t *testing.T) {
	cases := []struct {
		name      string
		eventType types.EventType
		outcome   string
	}{
		{"completed", types.EventCommandCompleted, commands.OutcomeCompleted},
		{"failed", types.EventCommandFailed, commands.OutcomeFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newMovingSteward(t)
			commandID, sentAt := s.reconnectFromA(t)
			clientOnC := s.moveToC(t)

			publishTerminalEvent(t, clientOnC, "first-"+tc.name, tc.eventType, commandID)

			s.b.eventuallyScrapeContains(t, trackingCompletionCountFor(types.CommandReconnect, tc.outcome, 1))
			require.Eventually(t, func() bool { return s.b.tracker.InFlight() == 0 }, 5*time.Second, 5*time.Millisecond)

			publishTerminalEvent(t, clientOnC, "second-"+tc.name, tc.eventType, commandID)

			// B's timeout would fire at the end of its window; only waiting past it
			// can show that none was recorded.
			<-time.After(time.Until(sentAt.Add(trackingWindowB + trackingWindowSlack)))

			outB := s.b.scrape(t)
			assert.Contains(t, outB, trackingCompletionCountFor(types.CommandReconnect, tc.outcome, 1)+"\n")
			assert.Equal(t, 1, strings.Count(outB, "cfgms_command_completion_seconds_count{"))
			assert.NotContains(t, outB, `outcome="timeout"`)
			assert.Equal(t, 0, s.b.tracker.InFlight())
			assertNoCommandSeries(t, s.c)
			assertNoCommandSeries(t, s.a)
		})
	}
}

// TestCommandTrackingClusterUntrackedEventRecordsNothing proves a terminal event
// for a command no node tracks is recorded nowhere, and does not disturb the
// tracked command that follows it through the same relay.
func TestCommandTrackingClusterUntrackedEventRecordsNothing(t *testing.T) {
	s := newMovingSteward(t)
	commandID, _ := s.reconnectFromA(t)
	clientOnC := s.moveToC(t)

	publishTerminalEvent(t, clientOnC, "untracked", types.EventCommandCompleted, "command-no-node-tracks")
	publishTerminalEvent(t, clientOnC, "tracked", types.EventCommandCompleted, commandID)

	// The relay is one FIFO worker, so once the later event is resolved on B the
	// earlier, untracked one has been offered to every peer.
	s.b.eventuallyScrapeContains(t, trackingCompletionCountFor(types.CommandReconnect, commands.OutcomeCompleted, 1))

	assert.Equal(t, 1, strings.Count(s.b.scrape(t), "cfgms_command_completion_seconds_count{"))
	assert.Equal(t, 0, s.b.tracker.InFlight())
	assertNoCommandSeries(t, s.c)
	assertNoCommandSeries(t, s.a)
}
