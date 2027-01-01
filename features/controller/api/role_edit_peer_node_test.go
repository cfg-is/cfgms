// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// Issue #7477: a role edit on any node of a cluster syncs every steward it applies to, also
// the ones that are attached to another node.

const (
	roleEditNodeA = "node-a"
	roleEditNodeB = "node-b"
)

// roleEditCluster is two controller nodes on one shared store. The stewards are attached to
// node A only, and node B, which gets the role edits, sends its commands through the
// cluster sender: a command for a steward of node A goes over mTLS to node A's delivery
// server.
type roleEditCluster struct {
	nodeA, nodeB *Server
	commands     business.CommandStore
	routes       business.RoutingStore
	busB         *memory.Bus
	addresses    peerAddresses
	stopDelivery func() // node A can no longer be reached by node B
	received     chan controlplaneTypes.Command
	apiKey       string
}

// peerAddresses is the NodeResolver of a cluster with these delivery addresses by node ID.
// The production one reads them from the cluster membership of pkg/ha.
type peerAddresses map[string]string

func (a peerAddresses) ResolveDeliveryAddr(_ context.Context, nodeID string) (string, bool) {
	addr, ok := a[nodeID]
	return addr, ok
}

func newRoleEditCluster(t *testing.T) *roleEditCluster {
	t.Helper()
	ctx := context.Background()
	nodeA, nodeB := setupConfigPeerNodes(t)
	c := &roleEditCluster{
		nodeA: nodeA, nodeB: nodeB,
		commands:  pkgtesting.SetupTestStorage(t).GetCommandStore(),
		routes:    newTestFlatFileRoutingStore(t),
		addresses: peerAddresses{},
		received:  make(chan controlplaneTypes.Command, 16),
	}

	certMgr := newTLSTestCertManager(t)
	busA, controlPlaneA := startMemoryControlPlane(t)
	connectionsA := registry.NewRegistry()
	c.addresses[roleEditNodeA] = c.serveDelivery(t, certMgr, internaldelivery.NewServer(connectionsA, controlPlaneA, logging.NewNoopLogger()))

	busB, controlPlaneB := startMemoryControlPlane(t)
	c.busB = busB
	sender := internaldelivery.NewClusterAwareSender(controlPlaneB, roleEditNodeB, c.routes, c.addresses,
		deliveryClientTLS(t, certMgr, roleEditNodeB, "CFGMS"), logging.NewNoopLogger())
	t.Cleanup(func() { _ = sender.Close() })
	publisher, err := commands.New(&commands.Config{ControlPlane: sender, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	nodeB.commandPublisher = publisher
	nodeB.SetCommandStore(c.commands)
	nodeB.SetRoleConfigStore(nodeB.configService.GetConfigStore())
	t.Cleanup(nodeB.configDeliveryWG.Wait)
	c.apiKey = newStrongBearerHeader(t, nodeB, []string{"role:write"}, "client-1")

	// Every steward is connected to node A, so a command that is sent by mistake arrives too.
	for _, steward := range []struct {
		id, tenant, os string
		status         business.StewardStatus
	}{
		{configPeerSteward, "client-1", "linux", business.StewardStatusActive},
		{"steward-other-os", "client-1", "windows", business.StewardStatusActive},
		{"steward-other-tenant", "msp-b", "linux", business.StewardStatusActive},
		{"steward-deregistered", "client-1", "linux", business.StewardStatusDeregistered},
		{"steward-revoked", "client-1", "linux", business.StewardStatusRevoked},
	} {
		if steward.id != configPeerSteward {
			require.NoError(t, nodeA.controllerService.RegisterStewardWithAttributes(steward.id, steward.tenant, "", "active",
				map[string]string{"hostname": steward.id, "os": steward.os}))
			seedSteward(t, nodeA.stewardStore, &business.StewardRecord{ID: steward.id, TenantID: steward.tenant, Status: steward.status})
		}
		c.connect(t, busA, steward.id)
		conn := &registry.StewardConnection{StewardID: steward.id, ConnectionID: "on-a-" + steward.id, Sender: nopSender{}, ConnectedAt: time.Now()}
		require.NoError(t, connectionsA.Register(conn))
		require.NoError(t, nodeA.controllerService.ResetCapabilities(ctx, conn))
		require.NoError(t, c.routes.RecordConnection(ctx, steward.id, roleEditNodeA))
		_, known := nodeB.controllerService.GetStewardInfo(steward.id)
		require.False(t, known, "node B has no registry entry for %s", steward.id)
	}
	return c
}

func startMemoryControlPlane(t *testing.T) (*memory.Bus, *memory.Provider) {
	t.Helper()
	bus := memory.NewBus()
	provider := memory.New(memory.ModeServer)
	require.NoError(t, provider.Initialize(context.Background(), map[string]interface{}{"bus": bus}))
	require.NoError(t, provider.Start(context.Background()))
	t.Cleanup(func() { _ = provider.Stop(context.Background()) })
	return bus, provider
}

// serveDelivery serves node A's delivery server over mTLS behind the peer authorizer, as
// Server.Start does, and returns its address.
func (c *roleEditCluster) serveDelivery(t *testing.T, certMgr *cert.Manager, delivery *internaldelivery.Server) string {
	t.Helper()
	serverCert, err := certMgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 1,
	})
	require.NoError(t, err)
	caPEM, err := certMgr.GetCACertificate()
	require.NoError(t, err)
	serverTLS, err := cert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)

	authorizer := internaldelivery.NewPeerAuthorizer(nodesOf(roleEditNodeA, roleEditNodeB), logging.NewNoopLogger())
	delivery.SetPeerAuthorizer(authorizer)
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)), grpc.UnaryInterceptor(authorizer.UnaryInterceptor))
	deliverypb.RegisterDeliveryServiceServer(grpcServer, delivery)
	listener := bindLoopbackListener(t)
	go func() { _ = grpcServer.Serve(listener) }()
	c.stopDelivery = grpcServer.Stop
	t.Cleanup(grpcServer.Stop)
	return listener.Addr().String()
}

// connect connects stewardID to the node of bus; the commands it receives go to c.received.
func (c *roleEditCluster) connect(t *testing.T, bus *memory.Bus, stewardID string) {
	t.Helper()
	ctx := context.Background()
	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": stewardID}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	require.NoError(t, client.SubscribeCommands(ctx, stewardID, func(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
		c.received <- cmd.Command
		return nil
	}))
}

// editRole creates or replaces the role edited through node B. Its fragment has the resource
// "edited-role".
func (c *roleEditCluster) editRole(t *testing.T, selector string) {
	t.Helper()
	body, err := json.Marshal(createRoleConfigRequest{Name: "edited", Selector: selector, Fragment: configPeerDocument("edited-role")})
	require.NoError(t, err)
	c.roleRequest(t, http.MethodPost, "/api/v1/roles", body, http.StatusCreated)
}

func (c *roleEditCluster) roleRequest(t *testing.T, method, url string, body []byte, want int) {
	t.Helper()
	req := httptest.NewRequest(method, url, bytes.NewReader(body))
	req.Header.Set("Authorization", c.apiKey)
	req.Header.Set("Content-Type", "application/json")
	if method != http.MethodDelete {
		withPresenceTap(t, c.nodeB, req, "role:write")
	}
	rec := serveRequest(c.nodeB, req)
	require.Equal(t, want, rec.Code, rec.Body.String())
}

// requireReceived waits for a config sync of configPeerSteward and returns the ID of its
// delivery record.
func (c *roleEditCluster) requireReceived(t *testing.T) string {
	t.Helper()
	select {
	case cmd := <-c.received:
		require.Equal(t, configPeerSteward, cmd.StewardID)
		require.Equal(t, controlplaneTypes.CommandSyncConfig, cmd.Type)
		return service.DeliveryRowID(cmd.ID)
	case <-time.After(30 * time.Second):
		require.Fail(t, "the steward received no command")
		return ""
	}
}

// requireOnlyRecords asserts that configPeerSteward has n records and no other steward has
// one, and returns them by ID, once the commands of the edits have been sent. The edit
// records a sync before it sends it, so a steward without a record was sent nothing.
func (c *roleEditCluster) requireOnlyRecords(t *testing.T, n int) map[string]*business.CommandRecord {
	t.Helper()
	c.nodeB.configDeliveryWG.Wait()
	for _, id := range []string{"steward-other-os", "steward-other-tenant", "steward-deregistered", "steward-revoked"} {
		require.Empty(t, syncConfigRecords(t, c.commands, id), "%s gets no config sync", id)
	}
	records := make(map[string]*business.CommandRecord)
	for _, rec := range syncConfigRecords(t, c.commands, configPeerSteward) {
		require.Equal(t, "client-1", rec.TenantID)
		records[rec.ID] = rec
	}
	require.Len(t, records, n)
	return records
}

// Each edit of a role on node B, create, replace and delete, records one config sync for the
// steward of node A that the selector matches, and the command reaches it through node A.
func TestRoleEdit_SyncsAStewardOfAnotherNode(t *testing.T) {
	for name, selector := range map[string]string{
		"by reported fact": "os:linux",
		"by tag":           "tag:kiosk",
		"by ID":            "id:" + configPeerSteward,
	} {
		t.Run(name, func(t *testing.T) {
			c := newRoleEditCluster(t)
			edits := []func(){
				func() { c.editRole(t, selector) },
				func() { c.editRole(t, selector) },
				func() { c.editRole(t, "tag:nobody") }, // it matched the replaced selector
				func() { c.editRole(t, selector) },
				func() { c.roleRequest(t, http.MethodDelete, "/api/v1/roles/edited", nil, http.StatusOK) },
			}
			for i, edit := range edits {
				edit()
				if i == 0 {
					effective, err := c.nodeA.configService.GetEffectiveConfiguration(ctxkeys.WithSystem(context.Background()), "client-1", configPeerSteward)
					require.NoError(t, err)
					require.True(t, slices.ContainsFunc(effective.Config.Resources, func(r stewardtypes.ResourceConfig) bool { return r.Name == "edited-role" }),
						"the configuration that the steward fetches from node A has the role")
				}
				rowID := c.requireReceived(t)
				records := c.requireOnlyRecords(t, i+1)
				require.Contains(t, records, rowID)
				assert.Equal(t, business.DeliveryStatusPending, records[rowID].DeliveryStatus)
				assert.Equal(t, business.DeliveryDetailSentAwaitingSteward, records[rowID].DeliveryDetail)
			}
			assert.Empty(t, c.received)

			c.editRole(t, "tag:nobody")
			c.requireOnlyRecords(t, len(edits))
			requireNoEntry(t, c.nodeB)
		})
	}
}

// When node B cannot reach node A, the config sync stays pending in its delivery record. It
// is sent when the steward connects again, here to node B.
func TestRoleEdit_StewardOfAnUnreachableNodeIsSyncedWhenItConnects(t *testing.T) {
	ctx := context.Background()
	c := newRoleEditCluster(t)
	c.stopDelivery()

	c.editRole(t, "os:linux")
	var rowID string
	for id, rec := range c.requireOnlyRecords(t, 1) {
		rowID = id
		assert.Equal(t, business.DeliveryStatusPending, rec.DeliveryStatus)
		assert.Equal(t, business.DeliveryDetailSendFailed, rec.DeliveryDetail)
	}
	require.Empty(t, c.received)

	c.connect(t, c.busB, configPeerSteward)
	drain := service.NewPendingDeliveryDrainHook(c.commands, c.nodeB.stewardStore, c.nodeB.tenantManager, c.nodeB.commandPublisher, logging.NewNoopLogger())
	require.NoError(t, drain.OnConnect(ctxkeys.WithSystem(ctx), configPeerSteward))
	assert.Equal(t, rowID, c.requireReceived(t))
	assert.Equal(t, business.DeliveryDetailSentAwaitingSteward, c.requireOnlyRecords(t, 1)[rowID].DeliveryDetail)
}

// clientLeavesAfterStore is the role store of a request whose client goes away when the role
// has been stored.
type clientLeavesAfterStore struct {
	cfgconfig.ConfigStore
	leave context.CancelFunc
}

func (s clientLeavesAfterStore) StoreConfig(ctx context.Context, entry *cfgconfig.ConfigEntry) error {
	defer s.leave()
	return s.ConfigStore.StoreConfig(ctx, entry)
}

// Node A takes connections and never answers, and the client of the role edit goes away. The
// answer does not wait for the sends, and every matching steward has its delivery record.
func TestRoleEdit_NodeThatNeverAnswersDoesNotLoseARecord(t *testing.T) {
	c := newRoleEditCluster(t)
	c.stopDelivery()
	silent := bindLoopbackListener(t)
	accepted := make(chan net.Conn, 16)
	go func() {
		defer close(accepted)
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	endSilence := sync.OnceFunc(func() {
		_ = silent.Close()
		for conn := range accepted {
			_ = conn.Close()
		}
	})
	t.Cleanup(endSilence)
	c.addresses[roleEditNodeA] = silent.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.nodeB.SetRoleConfigStore(clientLeavesAfterStore{c.nodeB.configService.GetConfigStore(), cancel})
	body := validRolePayload("edited", "platform:linux")
	second := "steward-second"
	seedSteward(t, c.nodeA.stewardStore, &business.StewardRecord{ID: second, TenantID: "client-1", Status: business.StewardStatusActive})
	require.NoError(t, c.nodeA.controllerService.RegisterStewardWithAttributes(second, "client-1", "", "active", map[string]string{"hostname": second, "os": "linux"}))
	require.NoError(t, c.routes.RecordConnection(context.Background(), second, roleEditNodeA))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(body)).WithContext(ctx)
	req.Header.Set("Authorization", c.apiKey)
	req.Header.Set("Content-Type", "application/json")
	withPresenceTap(t, c.nodeB, req, "role:write")
	require.Equal(t, http.StatusCreated, serveRequest(c.nodeB, req).Code)
	require.Error(t, ctx.Err(), "precondition: the client went away during the request")
	for _, id := range []string{configPeerSteward, second} {
		records := syncConfigRecords(t, c.commands, id)
		require.Len(t, records, 1, id)
		assert.Equal(t, business.DeliveryStatusPending, records[0].DeliveryStatus)
		assert.Empty(t, records[0].DeliveryDetail, "the send to %s has not ended when the edit is answered", id)
	}

	endSilence()
	c.requireOnlyRecords(t, 1)
	require.Len(t, syncConfigRecords(t, c.commands, second), 1)
}

// Node B loaded the steward when it started, and the steward has reported another host name
// through node A since. The stored DNA decides, not the one that node B holds.
func TestRoleEdit_NodeWithAnOldEntryOfTheSteward(t *testing.T) {
	c := newRoleEditCluster(t)
	require.NoError(t, c.nodeB.controllerService.LoadFromStorage(ctxkeys.WithSystem(context.Background())))
	_, known := c.nodeB.controllerService.GetStewardInfo(configPeerSteward)
	require.True(t, known, "precondition: node B has a registry entry")
	syncStewardDNA(t, c.nodeA, configPeerSteward, "renamed-host", "config-hash-1")

	c.editRole(t, "name:peer-host") // the host name that node B holds
	c.requireOnlyRecords(t, 0)
	c.editRole(t, "name:renamed-host")
	c.requireReceived(t)
	c.requireOnlyRecords(t, 1)
}

// Node B has no DNA of a steward that is attached to no node, so it does not know whether the
// selector matches it. The skip is logged and the other stewards are synced.
func TestRoleEdit_LogsAStewardItCannotEvaluate(t *testing.T) {
	c := newRoleEditCluster(t)
	logger, ok := c.nodeB.logger.(*logging.CapturingLogger)
	require.True(t, ok)
	seedSteward(t, c.nodeA.stewardStore, &business.StewardRecord{ID: "steward-without-dna", TenantID: "client-1", Status: business.StewardStatusActive})

	c.editRole(t, "os:linux")
	c.requireReceived(t)
	c.requireOnlyRecords(t, 1)
	require.Empty(t, syncConfigRecords(t, c.commands, "steward-without-dna"))
	entry, warned := logger.FindWarn("A role edit sent no config sync to stewards for which its selector could not be evaluated")
	require.True(t, warned)
	assert.Equal(t, 1, entry["stewards"])
	assert.Equal(t, "steward-without-dna", entry["example_steward_id"])
	assert.Contains(t, entry["example_error"], "no DNA attributes are stored")
}
