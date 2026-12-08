// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/initialization"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	stewardcommands "github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/pkg/cert"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ha"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Wiring tests for the script API relay (epic #6621). They build the controller
// with New over a real transport and real storage, connect a client-mode control
// plane provider over QUIC with mTLS, and relay a request the way a steward does,
// so a wiring line removed from server.go fails a named assertion.

const relayWiringExec = "exec-relay-wiring"

// relayWiringConfig is the config of a startable controller with a transport,
// initialized in a fresh data root. The same config is used again for a restart
// on the same data directory.
func relayWiringConfig(t *testing.T) *config.Config {
	t.Helper()
	root := controllerDataRootForTest(t)
	certPath := root + "/certs"
	cfg := &config.Config{
		ListenAddr:      "127.0.0.1:0",
		ExternalURL:     "https://127.0.0.1:0",
		CertPath:        certPath,
		DataDir:         root + "/data",
		AdminBundlePath: root + "/admin.bundle.yaml",
		Storage:         createTestStorageConfig(root, "relay-wiring"),
		Certificate: &config.CertificateConfig{
			EnableCertManagement: true,
			CAPath:               certPath + "/ca",
			Server: &config.ServerCertificateConfig{
				CommonName:   "localhost",
				DNSNames:     []string{"localhost", "127.0.0.1"},
				IPAddresses:  []string{"127.0.0.1", "::1"},
				Organization: "Relay Wiring Test",
			},
		},
		Transport: &config.TransportConfig{ListenAddr: "127.0.0.1:0", UseCertManager: true, MaxConnections: 10},
	}
	_, err := initialization.Run(cfg, logging.NewNoopLogger())
	require.NoError(t, err, "initialization.Run")
	return cfg
}

// relayWiringStart builds and starts a controller from cfg and returns it with a
// stop function that is safe to call twice.
func relayWiringStart(t *testing.T, cfg *config.Config) (*Server, func()) {
	t.Helper()
	return relayWiringStartWith(t, cfg, nil)
}

// relayWiringStartWith is relayWiringStart with a hook that runs on the built
// controller before Start.
func relayWiringStartWith(t *testing.T, cfg *config.Config, beforeStart func(*Server)) (*Server, func()) {
	t.Helper()
	cfg.MetricsListenAddr = "127.0.0.1:0"
	metrics, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	cfg.MetricsListenAddr = metrics.Addr().String()
	srv, err := New(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	srv.httpServer.SetMetricsListener(metrics)
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			assert.NoError(t, srv.Stop())
			_ = metrics.Close()
		}
	}
	t.Cleanup(stop)
	if beforeStart != nil {
		beforeStart(srv)
	}
	require.NoError(t, srv.Start())
	require.NotNil(t, srv.quicListener)
	return srv, stop
}

// fixedRelayTerm is a fencing-term source that always reports one term.
type fixedRelayTerm uint64

func (f fixedRelayTerm) GetTerm() uint64 { return uint64(f) }

// relayWiringStewardHandler is the steward's command handler, built as the
// steward builds it with a verifier over the controller's current command
// signing certificate (the certificate a steward is given at registration).
func relayWiringStewardHandler(t *testing.T, srv *Server, stewardID string) *stewardcommands.Handler {
	t.Helper()
	signing, err := srv.certManager.GetCurrentCertForPurpose(cert.PurposeSigning)
	require.NoError(t, err)
	verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: signing.CertificatePEM})
	require.NoError(t, err)
	h, err := stewardcommands.New(&stewardcommands.Config{
		StewardID: stewardID,
		OnStatus:  func(context.Context, *controlplaneTypes.Event) {},
		Logger:    logging.NewNoopLogger(),
		Verifier:  verifier,
	})
	require.NoError(t, err)
	h.RegisterRelayResponseHandler()
	return h
}

// relayWiringTenant creates the tenant the steward is registered in, so the relay
// principal's tenant and assurance policy resolve.
func relayWiringTenant(t *testing.T, srv *Server) {
	t.Helper()
	require.NoError(t, srv.storageManager.GetTenantStore().CreateTenant(context.Background(),
		&business.TenantData{ID: capWiringTenant, Name: capWiringTenant, Status: business.TenantStatusActive}))
}

// relayWiringCall publishes one relay_request from the connected steward and
// returns the relay_response command the controller sends back.
func relayWiringCall(t *testing.T, st *capWiringSteward, seq int, path string) receivedCommand {
	t.Helper()
	before := len(st.inbox.byType(controlplaneTypes.CommandRelayResponse))
	require.NoError(t, st.provider.PublishEvent(context.Background(), &controlplaneTypes.Event{
		ID: uuid.NewString(), Type: controlplaneTypes.EventRelayRequest, StewardID: st.id, Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": relayWiringExec, "sequence": seq, "method": "GET", "path": path,
			"headers": map[string]interface{}{}, "body": controlplaneTypes.EncodeRelayBody(nil),
		},
	}))
	var got receivedCommand
	require.Eventually(t, func() bool {
		cmds := st.inbox.byType(controlplaneTypes.CommandRelayResponse)
		if len(cmds) <= before {
			return false
		}
		got = cmds[before]
		return true
	}, capWiringWait, capWiringTick, "the controller must answer the relay_request")
	return got
}

// TestRelayWiring_StartedAndServesAGrant proves a started controller has built the
// relay handler, set the dispatcher's grant manager (a dispatched run that needs
// API access gets its grant) and answers a relay_request on the node holding the
// steward's stream, signed and stamped like a dispatcher command.
func TestRelayWiring_StartedAndServesAGrant(t *testing.T) {
	cfg := relayWiringConfig(t)
	srv, _ := relayWiringStart(t, cfg)
	require.NotNil(t, srv.relayHandler, "a controller with a transport and a run manager builds the relay handler")
	require.NotNil(t, srv.runManager)

	relayWiringTenant(t, srv)
	id := capWiringRegister(t, srv)
	st := capWiringConnect(t, srv, id, grpcCP.New(grpcCP.ModeClient, grpcCP.WithStewardCapabilities(grpcCP.LocalCapabilities(id))))

	// The dispatcher creates the run's grant (SetGrantManager) when it dispatches.
	require.NoError(t, srv.executionQueue.QueueExecution(id, &scriptmodule.QueuedExecution{
		ExecutionID: relayWiringExec,
		Shell:       scriptmodule.ShellBash,
		Timeout:     time.Minute,
		Metadata: map[string]interface{}{
			"inline_script_content": "true",
			"required_api_scope":    []string{"steward:list"},
			"tenant_id":             capWiringTenant,
		},
	}))
	srv.jobDispatcher.OnHeartbeat(id)
	require.Eventually(t, func() bool {
		_, err := srv.runManager.LookupGrant(id, relayWiringExec)
		return err == nil
	}, capWiringWait, capWiringTick, "dispatching a run with a required API scope must create its grant (Dispatcher.SetGrantManager)")

	got := relayWiringCall(t, st, 1, "/api/v1/stewards")
	assert.Equal(t, float64(200), got.params["status"], "a permitted read is served")
	_, ok := controlplaneTypes.DecodeRelayBody(got.params["body"])
	assert.True(t, ok, "the body crosses the transport in the relay body form")

	// The relay_response is signed like the dispatcher's execute_script, and the
	// steward's own command handler accepts its signature under the controller's
	// command signing certificate. (The transport strips the signer chain from
	// commands to a steward that is not locked down, so the chain is checked in
	// TestRelayWiring_RelayResponseCarriesTheCommandSignerChain.)
	var dispatched []receivedCommand
	require.Eventually(t, func() bool {
		dispatched = st.inbox.byType(controlplaneTypes.CommandExecuteScript)
		return len(dispatched) > 0
	}, capWiringWait, capWiringTick, "the dispatcher sent the run's execute_script")
	require.NotNil(t, got.signed.Signature, "the relay_response is signed")
	assert.Equal(t, dispatched[0].version, got.version, "the same signing payload version as the dispatcher's command")
	assert.Equal(t, dispatched[0].signed.Signature.KeyFingerprint, got.signed.Signature.KeyFingerprint,
		"signed with the dispatcher's signing key")

	stewardHandler := relayWiringStewardHandler(t, srv, id)
	tampered := *got.signed
	tampered.RawParams = map[string]string{"execution_id": relayWiringExec, "status": "500"}
	assert.ErrorIs(t, stewardHandler.HandleCommand(context.Background(), &tampered), stewardcommands.ErrUnauthenticatedCommand,
		"the steward verifier refuses a relay_response whose params were changed")
	assert.NoError(t, stewardHandler.HandleCommand(context.Background(), got.signed),
		"the steward verifies the relay_response under the controller's command signing certificate")

	denied := relayWiringCall(t, st, 2, "/api/v1/runs")
	assert.Equal(t, float64(403), denied.params["status"], "a route outside the grant is refused")
}

// TestRelayWiring_RelayResponseTakesTheSharedTermSource proves the term seam
// two ways. New fills relaySources.terms with the HA manager's command-term
// source, the one value server.go also gives the dispatcher. And the relay
// handler New builds (newRelayHandler) stamps every relay_response from
// relaySources.terms: the handler is rebuilt by that builder over a source that
// reports term 7, and the response carries 7. A single-node controller's own
// term is 0, so without the injected source a missing SetTermSource would still
// stamp a matching 0.
func TestRelayWiring_RelayResponseTakesTheSharedTermSource(t *testing.T) {
	cfg := relayWiringConfig(t)
	srv, _ := relayWiringStartWith(t, cfg, func(srv *Server) {
		require.NotNil(t, srv.haManager)
		assert.Equal(t, ha.CommandTermSource{Manager: srv.haManager}, srv.relaySources.terms,
			"the relay handler's term source is the HA manager's command-term source")
		srv.relaySources.terms = fixedRelayTerm(7)
		srv.relayHandler = srv.newRelayHandler(srv.runManager)
		require.NotNil(t, srv.relayHandler)
	})
	relayWiringTenant(t, srv)
	id := capWiringRegister(t, srv)
	require.NoError(t, srv.runManager.CreateGrant(id, capWiringTenant, relayWiringExec, []string{"steward:list"}, time.Minute))
	st := capWiringConnect(t, srv, id, grpcCP.New(grpcCP.ModeClient, grpcCP.WithStewardCapabilities(grpcCP.LocalCapabilities(id))))

	got := relayWiringCall(t, st, 1, "/api/v1/stewards")
	assert.Equal(t, float64(200), got.params["status"])
	assert.Equal(t, uint64(7), got.term, "the relay_response is stamped from the relay sources' term source")
}

// TestRelayWiring_RelayResponseCarriesTheCommandSignerChain builds the relay
// handler with the production builder (newRelayHandler) over the relay sources
// New filled, on a memory control plane that delivers commands with their signer
// chain (the QUIC transport sends the chain only to a locked-down steward). The
// relay_response carries the chain of the controller's command signer, the chain
// the dispatcher attaches from the same builder, and the steward's handler
// accepts its signature.
func TestRelayWiring_RelayResponseCarriesTheCommandSignerChain(t *testing.T) {
	srv, _ := relayWiringStart(t, relayWiringConfig(t))
	require.NotNil(t, srv.relaySources.chains, "New hands the relay handler the command signer-chain builder")
	relayWiringTenant(t, srv)
	id := capWiringRegister(t, srv)
	require.NoError(t, srv.runManager.CreateGrant(id, capWiringTenant, relayWiringExec, []string{"steward:list"}, time.Minute))

	ctx := context.Background()
	bus := memory.NewBus()
	cpServer := memory.New(memory.ModeServer)
	require.NoError(t, cpServer.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, cpServer.Start(ctx))
	t.Cleanup(func() { _ = cpServer.Stop(context.Background()) })
	steward := memory.New(memory.ModeClient)
	require.NoError(t, steward.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": id}))
	require.NoError(t, steward.Start(ctx))
	t.Cleanup(func() { _ = steward.Stop(context.Background()) })
	inbox := &capWiringInbox{}
	require.NoError(t, steward.SubscribeCommands(ctx, id, inbox.handle))

	onMemory := &Server{controlPlane: cpServer, jobDispatcher: srv.jobDispatcher, httpServer: srv.httpServer,
		relaySources: srv.relaySources, logger: logging.NewNoopLogger()}
	handler := onMemory.newRelayHandler(srv.runManager)
	require.NotNil(t, handler)
	require.NoError(t, handler.Start(ctx))

	require.NoError(t, steward.PublishEvent(ctx, &controlplaneTypes.Event{
		ID: uuid.NewString(), Type: controlplaneTypes.EventRelayRequest, StewardID: id, Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": relayWiringExec, "sequence": float64(1), "method": "GET", "path": "/api/v1/stewards",
			"headers": map[string]interface{}{}, "body": controlplaneTypes.EncodeRelayBody(nil),
		},
	}))
	var got receivedCommand
	require.Eventually(t, func() bool {
		cmds := inbox.byType(controlplaneTypes.CommandRelayResponse)
		if len(cmds) == 0 {
			return false
		}
		got = cmds[0]
		return true
	}, capWiringWait, capWiringTick)
	assert.Equal(t, float64(200), got.params["status"])

	want, err := srv.relaySources.chains.Build(srv.relaySources.signer)
	require.NoError(t, err)
	require.NotEmpty(t, want)
	assert.Equal(t, want, got.signed.SignerChainPEM, "the relay_response carries the command signer's chain")
	assert.NoError(t, relayWiringStewardHandler(t, srv, id).HandleCommand(ctx, got.signed),
		"the steward verifies the relay_response under the controller's command signing certificate")
}

// TestRelayWiring_SubscribesAgainAfterRestart proves that a controller restarted
// on the same data directory subscribes the relay handler again and still serves
// a grant created before the restart.
func TestRelayWiring_SubscribesAgainAfterRestart(t *testing.T) {
	cfg := relayWiringConfig(t)
	srv, stop := relayWiringStart(t, cfg)
	relayWiringTenant(t, srv)
	id := capWiringRegister(t, srv)
	require.NoError(t, srv.runManager.CreateGrant(id, capWiringTenant, relayWiringExec, []string{"steward:list"}, time.Hour))
	stop()

	srv2, _ := relayWiringStart(t, cfg)
	require.NotNil(t, srv2.relayHandler)
	st := capWiringConnect(t, srv2, id, grpcCP.New(grpcCP.ModeClient, grpcCP.WithStewardCapabilities(grpcCP.LocalCapabilities(id))))
	got := relayWiringCall(t, st, 1, "/api/v1/stewards")
	assert.Equal(t, float64(200), got.params["status"], "a grant created before the restart is served after it")
}

// TestRelayWiring_ClusterGrantCreatedOnOneNodeIsServedOnTheNodeWithTheStream proves
// the cluster property of the relay: the run's grant is written by the node that
// dispatched the run, into the cluster-shared script run store, and the relay
// request is served by the node holding the steward's stream, which reads that
// grant from the same store. Node A creates the grant; node B, which has its own
// storage handle and run manager, serves the request. It needs the PostgreSQL test
// database and skips, with the reason, when that is not reachable. The REST router
// and the permission rule come from a started single-node controller, because the
// grant store is the only part that differs between single-node and cluster.
func TestRelayWiring_ClusterGrantCreatedOnOneNodeIsServedOnTheNodeWithTheStream(t *testing.T) {
	smA := clusterStorageManagerOrSkip(t)
	smB := clusterStorageManagerOrSkip(t)
	nodeA := controllerrun.NewManager(controllerrun.NewSharedRunStore(smA.GetScriptRunStore()), nil)
	nodeB := controllerrun.NewManager(controllerrun.NewSharedRunStore(smB.GetScriptRunStore()), nil)

	srv, _ := relayWiringStart(t, relayWiringConfig(t))
	relayWiringTenant(t, srv)
	id := capWiringRegister(t, srv)
	exec := "exec-cluster-" + uuid.NewString()
	require.NoError(t, nodeA.CreateGrant(id, capWiringTenant, exec, []string{"steward:list"}, time.Hour))

	ctx := context.Background()
	bus := memory.NewBus()
	cpServer := memory.New(memory.ModeServer)
	require.NoError(t, cpServer.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, cpServer.Start(ctx))
	t.Cleanup(func() { _ = cpServer.Stop(context.Background()) })
	steward := memory.New(memory.ModeClient)
	require.NoError(t, steward.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": id}))
	require.NoError(t, steward.Start(ctx))
	t.Cleanup(func() { _ = steward.Stop(context.Background()) })
	inbox := &capWiringInbox{}
	require.NoError(t, steward.SubscribeCommands(ctx, id, inbox.handle))

	handler := api.NewRelayHandler(cpServer, nodeB, srv.httpServer.GetRouter(), nil, logging.NewNoopLogger())
	handler.SetRunPermissionFilter(srv.httpServer)
	require.NoError(t, handler.Start(ctx))

	require.NoError(t, steward.PublishEvent(ctx, &controlplaneTypes.Event{
		ID: uuid.NewString(), Type: controlplaneTypes.EventRelayRequest, StewardID: id, Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": exec, "sequence": float64(1), "method": "GET", "path": "/api/v1/stewards",
			"headers": map[string]interface{}{}, "body": controlplaneTypes.EncodeRelayBody(nil),
		},
	}))
	var got receivedCommand
	require.Eventually(t, func() bool {
		cmds := inbox.byType(controlplaneTypes.CommandRelayResponse)
		if len(cmds) == 0 {
			return false
		}
		got = cmds[0]
		return true
	}, capWiringWait, capWiringTick)
	assert.Equal(t, float64(200), got.params["status"], "node B serves a grant node A created")
}
