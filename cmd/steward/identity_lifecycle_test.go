// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/service"
	controllerTransport "github.com/cfgis/cfgms/features/controller/transport"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	dataplaneGRPC "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration/identity"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// allowAllApproval admits every steward's control channel.
type allowAllApproval struct{}

func (allowAllApproval) IsApproved(context.Context, string) (bool, error) { return true, nil }

// lifecycleHarness is a connected steward against a real gRPC control plane and
// the refresh endpoints of a real CA.
type lifecycleHarness struct {
	controller *readmitTestController
	tc         *client.TransportClient
	ks         identity.KeyStore
	dir        string
	idBefore   []byte

	server   *grpcCP.Provider
	endpoint *testEndpoint
	// heartbeats holds the first heartbeats the controller received.
	heartbeats chan *cpTypes.Heartbeat

	mu         sync.Mutex
	handshakes []string // serial of the client certificate presented on each handshake
}

func (h *lifecycleHarness) presentedSerials() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.handshakes...)
}

func newLifecycleHarness(t *testing.T, initialLifetime, renewedLifetime time.Duration) *lifecycleHarness {
	t.Helper()
	return newLifecycleHarnessMode(t, "issue", time.Second, initialLifetime, renewedLifetime)
}

const lifecycleTenant = "tenant-lifecycle"

// newLifecycleHarnessMode builds the harness with the refresh endpoint answering
// in completeMode and the initial certificate issued initialAge ago. The cert
// store ranks client certificates by NotBefore at one-second resolution, so a
// test that re-issues within a second of setup must give the initial
// certificate an age that keeps it strictly older than the replacement.
func newLifecycleHarnessMode(t *testing.T, completeMode string, initialAge, initialLifetime, renewedLifetime time.Duration) *lifecycleHarness {
	t.Helper()
	h, address, serverCertPEM := newLifecycleServer(t, completeMode, renewedLifetime)
	bundle := lifecycleBundle(t, h.controller, h.ks, address, serverCertPEM, initialAge, initialLifetime)
	h.connect(t, func(ctx context.Context, cancel context.CancelFunc) (*client.TransportClient, error) {
		return connectLifecycle(ctx, cancel, lifecycleConnectBound, bundle, h.dir)
	})
	return h
}

// newLifecycleServer starts the harness's controller: the refresh endpoints, and
// one gRPC server on one QUIC listener that carries the control plane and the
// configuration fetch, as the real controller does. It returns the transport
// address and the server certificate.
func newLifecycleServer(t *testing.T, completeMode string, renewedLifetime time.Duration) (*lifecycleHarness, string, string) {
	t.Helper()
	return newLifecycleServerOn(t, newReadmitTestController(t, completeMode), renewedLifetime)
}

// newLifecycleServerOn is newLifecycleServer for an existing controller. The
// transport trusts client certificates under the CA the controller names now.
func newLifecycleServerOn(t *testing.T, controller *readmitTestController, renewedLifetime time.Duration) (*lifecycleHarness, string, string) {
	t.Helper()
	controller.lifetime = renewedLifetime
	h := &lifecycleHarness{controller: controller, dir: t.TempDir(), ks: newReadmitKeyStore(t),
		heartbeats: make(chan *cpTypes.Heartbeat, 16)}
	h.endpoint = newTestEndpoint(t, h.ks.DeviceID())

	serverCert := controller.serverCert
	serverTLS, err := cert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, []byte(controller.caPEM), tls.VersionTLS13)
	require.NoError(t, err)
	serverTLS.NextProtos = []string{quictransport.ALPNProtocol}
	serverTLS.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) > 0 {
			if leaf, parseErr := x509.ParseCertificate(raw[0]); parseErr == nil {
				h.mu.Lock()
				h.handshakes = append(h.handshakes, leaf.SerialNumber.String())
				h.mu.Unlock()
			}
		}
		return nil
	}
	grpcServer := grpc.NewServer(append([]grpc.ServerOption{
		grpc.Creds(quictransport.TransportCredentials()),
		grpc.ChainStreamInterceptor(h.endpoint.refuseRevoked(controller.certMgr)),
	}, dataplaneGRPC.ServerOptions()...)...)
	listener, err := quictransport.Listen("127.0.0.1:0", serverTLS, nil)
	require.NoError(t, err)

	server := grpcCP.New(grpcCP.ModeServer, grpcCP.WithApprovalChecker(allowAllApproval{}),
		grpcCP.WithRevocationChecker(controller.certMgr), grpcCP.WithRevocationRecheckInterval(50*time.Millisecond))
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode": "server", "addr": "127.0.0.1:0", "tls_config": serverTLS, "registry": registry.NewRegistry(),
		"grpc_server": grpcServer,
	}))
	require.NoError(t, server.Start(context.Background()))
	require.NoError(t, server.SubscribeHeartbeats(context.Background(), func(_ context.Context, hb *cpTypes.Heartbeat) error {
		select {
		case h.heartbeats <- hb:
		default:
		}
		return nil
	}))
	require.NoError(t, server.SubscribeEvents(context.Background(), nil, h.endpoint.recordEvent))
	require.NoError(t, server.SubscribeResponses(context.Background(), h.endpoint.recordResponse))
	transportpb.RegisterStewardTransportServer(grpcServer, &testTransportServer{control: server.ServerHandler(), endpoint: h.endpoint})
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = grpcServer.Serve(listener)
	}()
	t.Cleanup(func() {
		server.ForceStop()
		grpcServer.Stop()
		_ = listener.Close()
		<-served
	})
	h.server = server
	return h, listener.Addr().String(), string(serverCert.CertificatePEM)
}

// connect runs one steward connect against the harness and registers its cleanup.
func (h *lifecycleHarness) connect(t *testing.T, connect func(context.Context, context.CancelFunc) (*client.TransportClient, error)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// The bound cancels the harness context, which also governs the established
	// session, so it is armed only for the connect.
	tc, err := connect(ctx, cancel)
	require.NoError(t, err)
	require.NotNil(t, tc)
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dcancel()
		_ = tc.Disconnect(dctx)
	})
	h.tc = tc
	h.idBefore = readIdentityBytes(t, h.dir)
	require.Eventually(t, tc.ControlStreamConnected, 10*time.Second, 50*time.Millisecond)
}

// testTransportServer serves the control plane through the provider's handler and
// SyncConfig through the controller's ConfigHandler.
type testTransportServer struct {
	transportpb.UnimplementedStewardTransportServer
	control  transportpb.StewardTransportServer
	endpoint *testEndpoint
}

func (s *testTransportServer) Register(ctx context.Context, req *controllerpb.RegisterRequest) (*controllerpb.RegisterResponse, error) {
	return s.control.Register(ctx, req)
}

func (s *testTransportServer) Ping(ctx context.Context, req *transportpb.PingRequest) (*transportpb.PingResponse, error) {
	return s.control.Ping(ctx, req)
}

func (s *testTransportServer) ControlChannel(stream grpc.BidiStreamingServer[transportpb.ControlMessage, transportpb.ControlMessage]) error {
	return s.control.ControlChannel(stream)
}

// SyncDNA serves the full DNA sync with the controller's DNAHandler when the test
// set one.
func (s *testTransportServer) SyncDNA(stream grpc.ClientStreamingServer[transportpb.DNAChunk, transportpb.DNASyncResponse]) error {
	if h := s.endpoint.dnaHandler.Load(); h != nil {
		return h.HandleGRPC(stream)
	}
	return s.UnimplementedStewardTransportServer.SyncDNA(stream)
}

// SyncConfig records the client certificate of the fetch and answers it with the
// controller's ConfigHandler.
func (s *testTransportServer) SyncConfig(req *transportpb.ConfigSyncRequest, stream grpc.ServerStreamingServer[transportpb.ConfigChunk]) error {
	serial, err := peerSerial(stream.Context())
	if err != nil {
		return status.Error(codes.Unauthenticated, "mTLS certificate required")
	}
	if s.endpoint.refusePulls.Load() {
		return controlplaneInterfaces.NewLockedDownError()
	}
	if s.endpoint.takeUnanswered() {
		<-stream.Context().Done()
		return stream.Context().Err()
	}
	signer := s.endpoint.recordFetch(serial)
	return controllerTransport.NewConfigHandler(s.endpoint.configSvc, logging.NewNoopLogger(), signer).
		WithControllerService(s.endpoint.controllerSvc).HandleGRPC(stream.Context(), req, stream)
}

// LogStream holds its stream open without an answer while silentLogs is set, as when
// the controller's log store stalls. Otherwise the endpoint takes no logs.
func (s *testTransportServer) LogStream(stream grpc.ClientStreamingServer[transportpb.LogEntry, transportpb.LogStreamResponse]) error {
	if !s.endpoint.silentLogs.Load() {
		return s.UnimplementedStewardTransportServer.LogStream(stream)
	}
	s.endpoint.silentStreams.Add(1)
	<-stream.Context().Done()
	return stream.Context().Err()
}

func peerSerial(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", errors.New("no peer")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return "", errors.New("no peer certificate")
	}
	return info.State.PeerCertificates[0].SerialNumber.String(), nil
}

// testEndpoint is what the harness controller saw and what it serves.
type testEndpoint struct {
	stewardID     string // the common name of the steward's client certificate
	controllerSvc *service.ControllerService
	configSvc     *service.ConfigurationServiceV2
	refusePulls   atomic.Bool // SyncConfig answers with the typed lockdown refusal
	silentLogs    atomic.Bool // LogStream holds its stream open and answers nothing
	silentStreams atomic.Int64
	dnaHandler    atomic.Pointer[controllerTransport.DNAHandler]

	mu        sync.Mutex
	signer    signature.Signer // nil until a configuration is assigned
	fetches   []string         // client certificate serial of each admitted SyncConfig
	leaveOpen int              // how many of the next SyncConfig calls get no answer and no record
	refused   []string         // serial of each stream refused as revoked
	events    []*cpTypes.Event
	responses []*cpTypes.Response
}

// newTestEndpoint is an endpoint with the controller's configuration service on
// real storage, where stewardID is registered and has no configuration.
func newTestEndpoint(t *testing.T, stewardID string) *testEndpoint {
	t.Helper()
	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctxkeys.WithSystem(context.Background()),
		&business.TenantData{ID: lifecycleTenant, Name: lifecycleTenant, Status: business.TenantStatusActive}))
	ctrl := service.NewControllerService(logger)
	require.NoError(t, ctrl.RegisterSteward(stewardID, lifecycleTenant, "localhost:4433", "connected"))
	return &testEndpoint{stewardID: stewardID, controllerSvc: ctrl, configSvc: service.NewConfigurationServiceV2(logger, sm, ctrl)}
}

// refuseRevoked refuses a stream on a revoked client certificate. It is a reduced
// copy of the controller's newStreamRevocationInterceptor in
// features/controller/server/stream_revocation.go, which is not exported: it
// checks at admission only and records the refused serial.
func (e *testEndpoint) refuseRevoked(certMgr *cert.Manager) grpc.StreamServerInterceptor {
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info.FullMethod == transportpb.StewardTransport_ControlChannel_FullMethodName {
			return handler(srv, ss) // the control plane provider checks it
		}
		serial, err := peerSerial(ss.Context())
		if err != nil {
			return status.Error(codes.Unauthenticated, "failed to read peer certificate")
		}
		revoked, err := certMgr.IsRevoked(serial)
		if err != nil {
			return status.Error(codes.Unavailable, "certificate revocation service unavailable")
		}
		if revoked {
			e.mu.Lock()
			e.refused = append(e.refused, serial)
			e.mu.Unlock()
			return status.Error(codes.PermissionDenied, "client certificate revoked")
		}
		return handler(srv, ss)
	}
}

// serveConfig assigns the steward a configuration without resources, served
// signed by signer from now on. It returns the version the controller gives it.
func (e *testEndpoint) serveConfig(t *testing.T, signer signature.Signer) string {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	require.NoError(t, e.configSvc.SetConfiguration(ctx, lifecycleTenant, e.stewardID, &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{
			ID:      e.stewardID,
			Logging: stewardtypes.LoggingConfig{Level: "info"},
			ErrorHandling: stewardtypes.ErrorHandlingConfig{
				ModuleLoadFailure:  stewardtypes.ActionContinue,
				ResourceFailure:    stewardtypes.ActionWarn,
				ConfigurationError: stewardtypes.ActionFail,
			},
		},
	}))
	resp, err := e.configSvc.GetConfiguration(ctx, &controllerpb.ConfigRequest{StewardId: e.stewardID})
	require.NoError(t, err)
	require.NotEmpty(t, resp.GetVersion())
	e.mu.Lock()
	defer e.mu.Unlock()
	e.signer = signer
	return resp.GetVersion()
}

// recordFetch records an admitted fetch and returns the signer to serve it with.
func (e *testEndpoint) recordFetch(serial string) signature.Signer {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fetches = append(e.fetches, serial)
	return e.signer
}

// leaveNextUnanswered makes the next SyncConfig call never answer.
func (e *testEndpoint) leaveNextUnanswered() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.leaveOpen = 1
}

// takeUnanswered reports whether this SyncConfig call must not be answered.
func (e *testEndpoint) takeUnanswered() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.leaveOpen == 0 {
		return false
	}
	e.leaveOpen--
	return true
}

func (e *testEndpoint) unansweredLeft() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.leaveOpen
}

func (e *testEndpoint) fetchSerials() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.fetches...)
}

func (e *testEndpoint) refusedSerials() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.refused...)
}

func (e *testEndpoint) recordEvent(_ context.Context, event *cpTypes.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, event)
	return nil
}

func (e *testEndpoint) recordResponse(_ context.Context, resp *cpTypes.Response) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.responses = append(e.responses, resp)
	return nil
}

// appliedVersions lists the config versions the steward reported as applied
// without an error.
func (e *testEndpoint) appliedVersions() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var versions []string
	for _, ev := range e.events {
		if ev.Type == cpTypes.EventConfigApplied && ev.Details["status"] == "OK" {
			versions = append(versions, fmt.Sprint(ev.Details["config_version"]))
		}
	}
	return versions
}

// commandOutcome is "completed", the steward's refusal reason, or "" when the
// steward has reported neither.
func (e *testEndpoint) commandOutcome(commandID string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.responses {
		if r.CommandID == commandID && !r.Success {
			return r.Message
		}
	}
	for _, ev := range e.events {
		if ev.CommandID == commandID && ev.Type == cpTypes.EventCommandCompleted {
			return "completed"
		}
	}
	return ""
}

// lifecycleConnectBound leaves room for one slow dial attempt under -race on a
// loaded runner and stays well under the package test timeout.
const lifecycleConnectBound = 60 * time.Second

// lifecycleBundle is the approved registration the harness connects with: a
// client certificate for the device key's identity, issued initialAge ago by
// the controller's CA, pointing at transportAddress.
func lifecycleBundle(t *testing.T, controller *readmitTestController, ks identity.KeyStore, transportAddress, serverCertPEM string,
	initialAge, initialLifetime time.Duration) approvedRegistration {
	t.Helper()
	deviceID := ks.DeviceID()
	initial := issueStewardCert(t, controller.certMgr, &cert.ClientCertConfig{
		CommonName: deviceID, ClientID: deviceID, ValidityDays: 30,
		TemplateModifier: func(tpl *x509.Certificate) {
			tpl.NotBefore = time.Now().Add(-initialAge)
			tpl.NotAfter = time.Now().Add(initialLifetime)
		},
	})
	bundle := approvedRegistration{
		StewardID:        "steward-lifecycle",
		TenantID:         lifecycleTenant,
		TransportAddress: transportAddress,
		ClientCert:       string(initial.CertificatePEM),
		ClientKey:        string(initial.PrivateKeyPEM),
		CACert:           controller.caPEM,
		ServerCert:       serverCertPEM,
	}
	enrichApprovedWithDeviceIdentity(&bundle, ks)
	return bundle
}

// errConnectBoundExceeded marks a connect that connectWithin had to cancel.
var errConnectBoundExceeded = errors.New("connect did not finish within its bound")

// diagnosticHandshakeBound limits the one diagnostic dial made after a connect
// exceeded its bound.
const diagnosticHandshakeBound = 10 * time.Second

// connectWithin runs connect and calls cancel when it has not returned within
// bound. cancel must end the context connect dials under; the initial dial
// then gives up and returns the error of the attempt it was in, which is
// wrapped here. A client that arrives after the bound is disconnected and refused.
func connectWithin(bound time.Duration, cancel context.CancelFunc, connect func() (*client.TransportClient, error)) (*client.TransportClient, error) {
	timer := time.AfterFunc(bound, cancel)
	tc, err := connect()
	if timer.Stop() {
		return tc, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w (%s): %w", errConnectBoundExceeded, bound, err)
	}
	if tc != nil {
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dcancel()
		_ = tc.Disconnect(dctx)
	}
	return nil, fmt.Errorf("%w (%s): the connect returned a client after its context was cancelled", errConnectBoundExceeded, bound)
}

// connectLifecycle connects a steward with bundle under ctx, bounded by bound.
// A cancel that lands inside a dial attempt reports only the cancellation, so
// when the bound fires the error also carries the result of one separate
// handshake with the bundle's certificates to the bundle's address.
func connectLifecycle(ctx context.Context, cancel context.CancelFunc, bound time.Duration, bundle approvedRegistration, dir string) (*client.TransportClient, error) {
	tc, err := connectWithin(bound, cancel, func() (*client.TransportClient, error) {
		return connectWithApprovedRegistration(ctx, bundle, dir, "tok", "", trustSourceCompileBaked, "", "",
			stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))
	})
	if !errors.Is(err, errConnectBoundExceeded) {
		return tc, err
	}
	diag := "succeeded"
	if hsErr := diagnosticHandshake(bundle); hsErr != nil {
		diag = "failed: " + hsErr.Error()
	}
	return nil, fmt.Errorf("%w; diagnostic handshake (one separate dial, not a client attempt) %s", err, diag)
}

// diagnosticHandshake makes one QUIC handshake with the bundle's client
// certificate and CA to the bundle's transport address.
func diagnosticHandshake(bundle approvedRegistration) error {
	tlsCfg, err := cert.CreateClientTLSConfig([]byte(bundle.ClientCert), []byte(bundle.ClientKey), []byte(bundle.CACert), "", tls.VersionTLS13)
	if err != nil {
		return err
	}
	tlsCfg.NextProtos = []string{quictransport.ALPNProtocol}
	ctx, cancel := context.WithTimeout(context.Background(), diagnosticHandshakeBound)
	defer cancel()
	conn, err := quictransport.Dial(ctx, bundle.TransportAddress, tlsCfg, nil)
	if err != nil {
		return fmt.Errorf("QUIC handshake to %s within %s: %w", bundle.TransportAddress, diagnosticHandshakeBound, err)
	}
	return conn.Close()
}

// TestLifecycleHarness_UnreachableControllerFailsWithinBound: the harness
// connect against an address with nothing listening ends at its bound with the
// connect error instead of retrying until the package timeout.
func TestLifecycleHarness_UnreachableControllerFailsWithinBound(t *testing.T) {
	controller := newReadmitTestController(t, "issue")
	ks := newReadmitKeyStore(t)
	serverCert := controller.serverCert
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	deadAddr := pc.LocalAddr().String()
	require.NoError(t, pc.Close())

	bundle := lifecycleBundle(t, controller, ks, deadAddr, string(serverCert.CertificatePEM), time.Second, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := t.TempDir()

	type result struct {
		tc  *client.TransportClient
		err error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		tc, err := connectLifecycle(ctx, cancel, 3*time.Second, bundle, dir)
		done <- result{tc, err}
	}()

	select {
	case r := <-done:
		elapsed := time.Since(start)
		t.Logf("bounded connect returned after %s: %v", elapsed, r.err)
		require.Error(t, r.err)
		assert.GreaterOrEqual(t, elapsed, 3*time.Second, "the bound, not an early dial error, ended the connect")
		assert.ErrorIs(t, ctx.Err(), context.Canceled, "the bound cancels the connect's context")
		assert.ErrorIs(t, r.err, errConnectBoundExceeded)
		assert.Contains(t, r.err.Error(), "failed to connect to controller")
		assert.Contains(t, r.err.Error(), "diagnostic handshake (one separate dial, not a client attempt) failed: QUIC handshake to "+deadAddr)
		assert.Nil(t, r.tc, "no client is returned")
	case <-time.After(30 * time.Second):
		t.Fatal("the bounded connect did not return within 30s")
	}
}

func readIdentityBytes(t *testing.T, dir string) []byte {
	t.Helper()
	f := &storedIdentityFixture{certStoreDir: dir}
	return f.identityBytes(t)
}

func (h *lifecycleHarness) lifecycle(t *testing.T) *identityLifecycle {
	t.Helper()
	return &identityLifecycle{
		tc:            h.tc,
		ks:            h.ks,
		certStoreDir:  h.dir,
		controllerURL: h.controller.server.URL,
		trustSrc:      trustSourceCompileBaked,
		logger:        logging.NewLogger("error"),
		mu:            &sync.Mutex{},
		tick:          50 * time.Millisecond,
		interval:      100 * time.Millisecond,
		jitter:        50 * time.Millisecond,
		renewWindow:   func(lifetime time.Duration) time.Duration { return lifetime / 2 },
	}
}

// The harness renews in the second half of a certificate's life. These are how far
// the watcher's clock runs ahead to put a certificate of one hour inside that
// window, or past its end. A renewed certificate of three hours is not due at
// either offset.
const (
	lifecycleInWindow = 40 * time.Minute
	lifecycleExpired  = time.Hour + time.Minute
)

// newDueLifecycle is a harness connected with a client certificate of one hour,
// and a watcher whose clock runs that far ahead. The certificate is due for
// the watcher only: a slow connect cannot outlive it, and no test waits for it to
// age. A test that builds its own watcher gives it the same clock.
func newDueLifecycle(t *testing.T, ahead time.Duration) (*lifecycleHarness, *identityLifecycle) {
	t.Helper()
	h := newLifecycleHarnessMode(t, "issue", time.Minute, time.Hour, 3*time.Hour)
	lc := h.lifecycle(t)
	lc.now = func() time.Time { return time.Now().Add(ahead) }
	return h, lc
}

// newestClientSerial is the serial of the client certificate the next handshake presents.
func (h *lifecycleHarness) newestClientSerial(t *testing.T) string {
	t.Helper()
	return h.newestClientCert(t).SerialNumber.String()
}

func (h *lifecycleHarness) newestClientCert(t *testing.T) *x509.Certificate {
	t.Helper()
	tlsCert, err := h.tc.CertManager().GetClientCertificate(context.Background())
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	require.NoError(t, err)
	return leaf
}

func reasonCodes(tc *client.TransportClient) []string {
	var codes []string
	for _, r := range tc.HealthReasons() {
		codes = append(codes, r.Code)
	}
	return codes
}

// TestIdentityLifecycle_RenewsInWindowWithoutRestart: the watcher renews a
// certificate inside its renewal window and the SAME client re-dials with the
// new one — no new client, no restart.
func TestIdentityLifecycle_RenewsInWindowWithoutRestart(t *testing.T) {
	h, lc := newDueLifecycle(t, lifecycleInWindow)
	original := h.newestClientSerial(t)
	tcBefore := h.tc
	// Nothing is due at the first check, so a later one has to find the certificate
	// in its window. Only Run's goroutine calls renewWindow.
	window, checks := lc.renewWindow, 0
	lc.renewWindow = func(lifetime time.Duration) time.Duration {
		if checks++; checks == 1 {
			return 0
		}
		return window(lifetime)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { lc.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	require.Eventually(t, func() bool { return h.newestClientSerial(t) != original }, 20*time.Second, 100*time.Millisecond,
		"the client certificate is replaced inside the renewal window")
	renewed := h.newestClientSerial(t)
	require.Eventually(t, func() bool {
		s := h.presentedSerials()
		return len(s) > 1 && s[len(s)-1] == renewed && h.tc.ControlStreamConnected()
	}, 20*time.Second, 100*time.Millisecond, "the control stream is re-established presenting the new certificate")
	assert.Same(t, tcBefore, lc.tc, "renewal reuses the same TransportClient")
	assert.Empty(t, reasonCodes(h.tc))
}

// TestIdentityLifecycle_ExpiredCertificateRenewsThroughProof: a certificate that
// has lapsed by the watcher's clock is replaced through the device-key proof flow in-process.
func TestIdentityLifecycle_ExpiredCertificateRenewsThroughProof(t *testing.T) {
	h, lc := newDueLifecycle(t, lifecycleExpired)
	original := h.newestClientSerial(t)
	require.False(t, h.newestClientCert(t).NotAfter.After(lc.clock()), "the client certificate has expired by the watcher's clock")

	require.True(t, lc.checkOnce(context.Background()))

	assert.NotEqual(t, original, h.newestClientSerial(t))
	assert.Equal(t, 1, h.controller.completes)
	renewed := h.newestClientSerial(t)
	require.Eventually(t, func() bool {
		s := h.presentedSerials()
		return s[len(s)-1] == renewed && h.tc.ControlStreamConnected()
	}, 20*time.Second, 100*time.Millisecond)
}

// TestIdentityLifecycle_FailureReportsAndClears: an unreachable refresh endpoint
// surfaces client_cert.renewal_failed and a later success clears it.
func TestIdentityLifecycle_FailureReportsAndClears(t *testing.T) {
	h, lc := newDueLifecycle(t, lifecycleInWindow)
	original := h.newestClientSerial(t)
	h.controller.failComplete.Store(true)

	require.False(t, lc.checkOnce(context.Background()))
	assert.Equal(t, []string{clientCertReasonRenewalFailed}, reasonCodes(h.tc))
	assert.Equal(t, original, h.newestClientSerial(t), "a failed renewal keeps the current credential")

	h.controller.failComplete.Store(false)
	require.True(t, lc.checkOnce(context.Background()))
	assert.Empty(t, reasonCodes(h.tc))
	assert.NotEqual(t, original, h.newestClientSerial(t))
}

// TestIdentityLifecycle_DeviceKeyUnusable: without a usable device key no
// renewal is attempted, the reason is set and the hook runs exactly once.
func TestIdentityLifecycle_DeviceKeyUnusable(t *testing.T) {
	h, due := newDueLifecycle(t, lifecycleInWindow)

	missing, err := identity.NewFileKeyStoreForTesting(t.TempDir()) // GenerateOrLoad never ran: no key
	require.NoError(t, err)
	for name, ks := range map[string]identity.KeyStore{"nil": nil, "missing": missing} {
		t.Run(name, func(t *testing.T) {
			var calls int
			lc := h.lifecycle(t)
			lc.now = due.now
			lc.ks = ks
			lc.onDeviceKeyUnusable = func() { calls++ }
			before := h.controller.completes

			require.False(t, lc.checkOnce(context.Background()))
			require.False(t, lc.checkOnce(context.Background()))

			assert.Equal(t, []string{clientCertReasonDeviceKeyUnusable}, reasonCodes(h.tc))
			assert.Equal(t, 1, calls, "the hook runs exactly once")
			assert.Equal(t, before, h.controller.completes, "no renewal is attempted with a weaker credential")
			h.tc.ClearHealthReason(clientCertReasonComponent)
		})
	}
}

// TestIdentityLifecycle_FreshMTLSKeyEveryRenewal: each renewal's CSR carries a new
// mTLS public key while the device identity key is unchanged.
func TestIdentityLifecycle_FreshMTLSKeyEveryRenewal(t *testing.T) {
	h := newLifecycleHarness(t, time.Hour, time.Hour)
	pubBefore := h.ks.PublicKey()
	id, err := loadIdentity(h.dir)
	require.NoError(t, err)

	for range 2 {
		_, err = renewIntoCertStore(context.Background(), id, h.ks, h.tc.CertManager(), h.dir, h.controller.server.URL,
			trustSourceCompileBaked, "", logging.NewLogger("error"))
		require.NoError(t, err)
	}

	require.Len(t, h.controller.csrKeys, 2)
	assert.NotEqual(t, h.controller.csrKeys[0], h.controller.csrKeys[1], "a fresh mTLS key per renewal")
	assert.Equal(t, pubBefore, h.ks.PublicKey(), "the identity key is not rotated")
	assert.Equal(t, h.idBefore, readIdentityBytes(t, h.dir), "renewal leaves the stored identity untouched")
}

// TestIdentityLifecycle_CertificateOnlyResponseKeepsStoredIdentity: a tampered
// steward's renewal returns the certificate alone; the stored CA, server
// certificate and transport address stay, and the next dial presents the new
// certificate.
func TestIdentityLifecycle_CertificateOnlyResponseKeepsStoredIdentity(t *testing.T) {
	h, lc := newDueLifecycle(t, lifecycleInWindow)
	h.controller.certOnly = true
	original := h.newestClientSerial(t)

	id, err := loadIdentity(h.dir)
	require.NoError(t, err)
	cred, err := requestRefreshedCredential(context.Background(), id, h.ks, h.dir, h.controller.server.URL,
		trustSourceCompileBaked, "", logging.NewLogger("error"))
	require.NoError(t, err)
	assert.Equal(t, id.CACertPEM, cred.bundle.CACert, "an absent CA keeps the stored CA")
	assert.Equal(t, id.ServerCertPEM, cred.bundle.ServerCert)
	assert.Equal(t, id.TransportAddress, cred.bundle.TransportAddress)

	require.True(t, lc.checkOnce(context.Background()))
	assert.Equal(t, h.idBefore, readIdentityBytes(t, h.dir), "CA, server certificate and transport address are kept")
	renewed := h.newestClientSerial(t)
	assert.NotEqual(t, original, renewed)
	require.Eventually(t, func() bool {
		s := h.presentedSerials()
		return s[len(s)-1] == renewed && h.tc.ControlStreamConnected()
	}, 20*time.Second, 100*time.Millisecond, "the new certificate is used on the next dial")
}

// TestIdentityLifecycle_ScheduledRenewalKeepsSigningCertificates: a renewal
// inside the window replaces the client certificate only, also when the response
// carries a newer signing certificate, and fetches no configuration.
func TestIdentityLifecycle_ScheduledRenewalKeepsSigningCertificates(t *testing.T) {
	h, certs := newSigningHarness(t, "issue")
	h.controller.setSigningCert(certs.current.pem())
	original := h.newestClientSerial(t)
	fetches := len(h.endpoint.fetchSerials())

	lc := h.lifecycle(t)
	// The certificate stays valid for the whole test; the window alone makes it due.
	lc.renewWindow = func(lifetime time.Duration) time.Duration { return 2 * lifetime }
	require.True(t, lc.checkOnce(context.Background()))

	renewed := h.newestClientSerial(t)
	require.NotEqual(t, original, renewed, "the client certificate is replaced")
	require.Eventually(t, func() bool {
		s := h.presentedSerials()
		return s[len(s)-1] == renewed && h.tc.ControlStreamConnected()
	}, 20*time.Second, 50*time.Millisecond)
	assert.Equal(t, string(h.idBefore), string(readIdentityBytes(t, h.dir)), "the stored identity is untouched")
	require.Never(t, func() bool { return len(h.endpoint.fetchSerials()) != fetches },
		2*time.Second, 50*time.Millisecond, "a renewal starts no configuration fetch")
	assert.Equal(t, "completed", h.sendAdvertise(t, certs.old2, h.storedIdentity(t).TransportAddress),
		"the old signing certificate is still trusted")
}

func TestDefaultRenewWindow(t *testing.T) {
	assert.Equal(t, 7*24*time.Hour, defaultRenewWindow(10*24*time.Hour), "short lifetimes use the 7 day floor")
	assert.Equal(t, 25*24*time.Hour, defaultRenewWindow(100*24*time.Hour), "long lifetimes use 25%")
}

// TestIdentityLifecycle_DisconnectEndsSlowCollection: Disconnect of a client
// from the approved-registration connect path ends the slow software collection
// its collector is running, and releases WaitForBackground.
func TestIdentityLifecycle_DisconnectEndsSlowCollection(t *testing.T) {
	g := installGatedHostDNACollector(t)
	h := newLifecycleHarness(t, time.Hour, time.Hour)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, h.tc.RefreshCurrentDNA(ctx))
	receiveWithin(t, g.started, 30*time.Second, "RefreshCurrentDNA must start a slow software collection")
	collectors := g.collectors()
	require.Len(t, collectors, 1)

	require.NoError(t, h.tc.Disconnect(ctx))
	receiveWithin(t, g.ended, 30*time.Second, "Disconnect must end the slow software collection")

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer waitCancel()
	collectors[0].WaitForBackground(waitCtx)
	require.NoError(t, waitCtx.Err(), "a cancelled first run must still release WaitForBackground")
	assert.True(t, collectors[0].SlowCollectedAt().IsZero(), "a cancelled run keeps no result")
	assert.Zero(t, g.live.Load())
	assert.Zero(t, g.opened.Load(), "the gate was never opened")
}
