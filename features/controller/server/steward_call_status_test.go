// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	"google.golang.org/protobuf/types/known/emptypb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/cert/bundle"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
)

// Status check of steward calls on a started controller: the
// controller is built by the production wiring and the steward calls it over QUIC
// with a certificate the controller issues.

// stewardDataCall is one call a steward makes besides ControlChannel and Register.
type stewardDataCall struct {
	name string
	// want and message are what the handler itself answers to the empty call.
	want    codes.Code
	message string
	// call makes the call and returns the status it ends with.
	call func(ctx context.Context, c transportpb.StewardTransportClient) error
}

// endOfClientStream closes a client-streaming call and returns its status.
func endOfClientStream[Res any](s interface{ CloseAndRecv() (Res, error) }, err error) error {
	if err != nil {
		return err
	}
	_, err = s.CloseAndRecv()
	return err
}

// endOfBidiStream closes the send side and returns the first receive result.
func endOfBidiStream[Res any](s interface {
	CloseSend() error
	Recv() (Res, error)
}, err error) error {
	if err != nil {
		return err
	}
	if err := s.CloseSend(); err != nil {
		return err
	}
	_, err = s.Recv()
	return err
}

// firstOfServerStream returns the first receive result of a server-streaming call.
func firstOfServerStream[Res any](s interface{ Recv() (Res, error) }, err error) error {
	if err != nil {
		return err
	}
	_, err = s.Recv()
	return err
}

var stewardDataCalls = []stewardDataCall{
	{"BulkTransfer", codes.Unknown, "EOF", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return endOfBidiStream(c.BulkTransfer(ctx))
	}},
	{"FetchModuleBundle", codes.NotFound, "module bundle not found", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return firstOfServerStream(c.FetchModuleBundle(ctx, &transportpb.FetchModuleBundleRequest{}))
	}},
	{"IssueInitialCredential", codes.PermissionDenied, "credential request refused", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		_, err := c.IssueInitialCredential(ctx, &transportpb.IssueInitialCredentialRequest{})
		return err
	}},
	{"LogStream", codes.OK, "", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return endOfClientStream(c.LogStream(ctx))
	}},
	{"OsqueryQuery", codes.Unknown, "EOF", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return endOfBidiStream(c.OsqueryQuery(ctx))
	}},
	{"Ping", codes.OK, "", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		_, err := c.Ping(ctx, &transportpb.PingRequest{})
		return err
	}},
	{"SyncConfig", codes.PermissionDenied, "steward ID mismatch", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return firstOfServerStream(c.SyncConfig(ctx, &transportpb.ConfigSyncRequest{}))
	}},
	{"SyncDNA", codes.OK, "", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return endOfClientStream(c.SyncDNA(ctx))
	}},
	{"TaskStream", codes.Unimplemented, "method TaskStream not implemented", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return endOfBidiStream(c.TaskStream(ctx))
	}},
	{"TelemetryStream", codes.Unknown, "EOF", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return endOfBidiStream(c.TelemetryStream(ctx))
	}},
	{"Terminal", codes.Unknown, "EOF", func(ctx context.Context, c transportpb.StewardTransportClient) error {
		return endOfBidiStream(c.Terminal(ctx))
	}},
}

const notAdmittedMessage = "steward not admitted"

// dialStewardData dials srv over QUIC as steward id, with a certificate srv
// issues, and returns the client and the certificate's serial. It returns after one
// Ping has been answered, so later calls run on an established connection.
func dialStewardData(t *testing.T, srv *Server, id string) (transportpb.StewardTransportClient, string) {
	t.Helper()
	caPEM, err := srv.certManager.GetCACertificate()
	require.NoError(t, err)
	cc, err := srv.certManager.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: id, Organization: "CFGMS steward status test", ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	tlsCfg, err := cert.CreateClientTLSConfig(cc.CertificatePEM, cc.PrivateKeyPEM, caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	tlsCfg.NextProtos = []string{quictransport.ALPNProtocol}

	conn, err := grpc.NewClient(
		quictransport.DialTarget(srv.quicListener.Addr().String()),
		grpc.WithContextDialer(quictransport.NewDialer(tlsCfg, nil)),
		grpc.WithTransportCredentials(quictransport.TransportCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := transportpb.NewStewardTransportClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), capWiringWait)
	defer cancel()
	_, err = client.Ping(ctx, &transportpb.PingRequest{}, grpc.WaitForReady(true))
	require.NotEqual(t, notAdmittedMessage, status.Convert(err).Message(), "an admitted steward")
	require.NotEqual(t, codes.DeadlineExceeded, status.Code(err), "the connection must be established: %v", err)
	return client, cc.SerialNumber
}

// requireDataCallsAdmitted requires that every data call reaches its handler: the
// answer is the one of the handler.
func requireDataCallsAdmitted(t *testing.T, client transportpb.StewardTransportClient) {
	t.Helper()
	for _, dc := range stewardDataCalls {
		t.Run("admitted "+dc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), capWiringWait)
			defer cancel()
			err := dc.call(ctx, client)
			assert.Equal(t, dc.want, status.Code(err), "%v", err)
			assert.Equal(t, dc.message, status.Convert(err).Message())
		})
	}
}

// requireDataCallsRefused requires PermissionDenied from every data call.
func requireDataCallsRefused(t *testing.T, client transportpb.StewardTransportClient) {
	t.Helper()
	for _, dc := range stewardDataCalls {
		t.Run("refused "+dc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), capWiringWait)
			defer cancel()
			err := dc.call(ctx, client)
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
			assert.Equal(t, notAdmittedMessage, status.Convert(err).Message())
		})
	}
}

// createTenantUnderRoot records tenantID as a child of a new root tenant through
// srv's tenant manager; a controller built for these tests has no tenant yet.
func createTenantUnderRoot(t *testing.T, srv *Server, tenantID string) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	_, err := srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: "root", Name: "root"})
	require.NoError(t, err)
	_, err = srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: tenantID, Name: tenantID, ParentID: "root"})
	require.NoError(t, err)
}

// decommissionSteward sends DELETE /api/v1/stewards/{id} through srv's router as
// the administrator of the system admin bundle that controller initialization
// issued.
func decommissionSteward(t *testing.T, srv *Server, id string) {
	t.Helper()
	// The administrator is bound to a root-scope account, so the steward's tenant
	// must be in the tree under the root tenant and carry a crossing grant
	// (ADR-025).
	createTenantUnderRoot(t, srv, capWiringTenant)
	seedFleetCrossingGrants(context.Background(), srv.storageManager, logging.NewNoopLogger(), []string{capWiringTenant})
	b, err := bundle.Read(srv.cfg.AdminBundlePath)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(b.CertPEM))
	require.NotNil(t, block)
	admin, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/stewards/"+id, nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{admin}}
	rec := httptest.NewRecorder()
	srv.httpServer.GetRouter().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	stored, err := srv.storageManager.GetStewardStore().GetSteward(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, business.StewardStatusDeregistered, stored.Status)
}

// startSecondNode builds and starts a second controller on the storage and the
// certificate directory of first. Its open control channels are re-checked every
// interval.
func startSecondNode(t *testing.T, first *Server, interval time.Duration) *Server {
	t.Helper()
	metricsListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = metricsListener.Close() })
	cfg := *first.cfg
	transport := *first.cfg.Transport
	cfg.Transport = &transport
	cfg.MetricsListenAddr = metricsListener.Addr().String()
	// The nodes share the secrets of the first one: its signing key belongs to the
	// shared certificate directory.
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(first.cfg.DataDir, secretsDirName))
	cfg.DataDir = filepath.Join(filepath.Dir(first.cfg.DataDir), "data-second-node")

	srv, err := newOnSeededDatabases(t, &cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	srv.httpServer.SetMetricsListener(metricsListener)
	t.Cleanup(func() { assert.NoError(t, srv.Stop()) })
	provider, ok := srv.controlPlane.(*grpcCP.Provider)
	require.True(t, ok)
	// Production wiring keeps the 30s default; the option is applied before Start.
	grpcCP.WithRevocationRecheckInterval(interval)(provider)
	useOwnDataPlaneProvider(srv)
	require.NoError(t, srv.Start())
	return srv
}

// connectRejectable is capWiringConnect with a channel that receives the status
// the controller refuses the steward's identity with.
func connectRejectable(t *testing.T, srv *Server, id string) <-chan error {
	t.Helper()
	rejected := make(chan error, 1)
	capWiringConnect(t, srv, id, grpcCP.New(grpcCP.ModeClient, grpcCP.WithOnIdentityRejected(func(cause error) {
		select {
		case rejected <- cause:
		default:
		}
	})))
	return rejected
}

func TestStewardCalls_StatusCheckWithRouteChange(t *testing.T) {
	t.Parallel()
	srv := capWiringStart(t)
	id := capWiringRegister(t, srv)
	client, _ := dialStewardData(t, srv, id)
	requireDataCallsAdmitted(t, client)

	decommissionSteward(t, srv, id)

	requireDataCallsRefused(t, client)
}

// The status is written to the record only.
func TestStewardCalls_StatusCheckWithRecordChange(t *testing.T) {
	t.Parallel()
	srv := capWiringStart(t)
	id := capWiringRegister(t, srv)
	client, serial := dialStewardData(t, srv, id)
	requireDataCallsAdmitted(t, client)

	require.NoError(t, srv.storageManager.GetStewardStore().UpdateStewardStatus(
		context.Background(), id, business.StewardStatusRevoked))
	revoked, err := srv.certManager.IsRevoked(serial)
	require.NoError(t, err)
	require.False(t, revoked)

	requireDataCallsRefused(t, client)
}

// Open streams with a repeated status check. The streams send nothing, so that each
// handler waits in Recv.
func TestStewardCalls_StatusCheckOnOpenStreams(t *testing.T) {
	t.Parallel()
	const recheck = 100 * time.Millisecond
	srv := serverstartCharBuild(t, logging.NewNoopLogger(), true)
	srv.streamRevocationRecheckInterval = recheck
	require.NoError(t, srv.Start())
	id := capWiringRegister(t, srv)
	client, _ := dialStewardData(t, srv, id)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type stream interface{ RecvMsg(m any) error }
	type ended struct {
		name string
		err  error
	}
	ends := make(chan ended, len(stewardDataCalls))
	hold := func(name string, s stream, err error) {
		require.NoError(t, err, name)
		go func() { ends <- ended{name, s.RecvMsg(&emptypb.Empty{})} }()
	}
	bulk, err := client.BulkTransfer(ctx)
	hold("BulkTransfer", bulk, err)
	logs, err := client.LogStream(ctx)
	hold("LogStream", logs, err)
	query, err := client.OsqueryQuery(ctx)
	hold("OsqueryQuery", query, err)
	dna, err := client.SyncDNA(ctx)
	hold("SyncDNA", dna, err)
	telemetry, err := client.TelemetryStream(ctx)
	hold("TelemetryStream", telemetry, err)
	term, err := client.Terminal(ctx)
	hold("Terminal", term, err)

	select {
	case e := <-ends:
		t.Fatalf("%s ended before the status change: %v", e.name, e.err)
	case <-time.After(5 * recheck):
	}

	decommissionSteward(t, srv, id)

	deadline := time.After(capWiringWait)
	for range 6 {
		select {
		case e := <-ends:
			assert.Equal(t, codes.PermissionDenied, status.Code(e.err), "%s: %v", e.name, e.err)
			assert.Equal(t, notAdmittedMessage, status.Convert(e.err).Message(), e.name)
		case <-deadline:
			t.Fatal("a stream was still open")
		}
	}

	// The handlers of the ended calls return too.
	returned := make(chan struct{})
	go func() { srv.callGate.handlers.Wait(); close(returned) }()
	select {
	case <-returned:
	case <-deadline:
		t.Fatal("a stream handler still runs")
	}
}

// A stream handler that runs on after its call has ended. Stop returns after it.
func TestStewardCalls_StopWaitsForStreamHandlers(t *testing.T) {
	t.Parallel()
	srv := capWiringStart(t)
	id := capWiringRegister(t, srv)
	issued, err := srv.certManager.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: id, Organization: "CFGMS steward status test", ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	block, _ := pem.Decode(issued.CertificatePEM)
	require.NotNil(t, block)
	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	callCtx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}},
	}})

	// The call runs through the interceptor and the gate of the started controller.
	entered := make(chan struct{})
	release := make(chan struct{})
	releaseHandler := sync.OnceFunc(func() { close(release) })
	defer releaseHandler() // the Stop of the test's cleanup waits for the handler too
	var handlerReturned atomic.Bool
	callEnded := make(chan error, 1)
	go func() {
		intercept := newStreamRevocationInterceptor(srv.callGate, capWiringTick, nil)
		callEnded <- intercept(nil, &fakeCtxStream{ctx: callCtx}, &grpc.StreamServerInfo{FullMethod: revocationTestMethod},
			func(interface{}, grpc.ServerStream) error {
				close(entered)
				<-release
				handlerReturned.Store(true)
				return nil
			})
	}()
	select {
	case <-entered:
	case err := <-callEnded:
		t.Fatalf("the call ended before its handler ran: %v", err)
	case <-time.After(capWiringWait):
		t.Fatal("the handler did not start")
	}

	require.NoError(t, srv.storageManager.GetStewardStore().UpdateStewardStatus(
		context.Background(), id, business.StewardStatusRevoked))
	select {
	case err := <-callEnded:
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	case <-time.After(capWiringWait):
		t.Fatal("the call did not end")
	}

	stopped := make(chan error, 1)
	go func() { stopped <- srv.Stop() }()
	// Accept returns once the gRPC server has closed the listener; the wait for the
	// handlers comes after that.
	_, err = srv.quicListener.Accept()
	require.Error(t, err)
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned while a stream handler ran: %v", err)
	case <-time.After(3 * time.Second):
	}

	releaseHandler()
	select {
	case err := <-stopped:
		require.NoError(t, err)
		assert.True(t, handlerReturned.Load())
	case <-time.After(capWiringWait):
		t.Fatal("Stop did not return after the handler")
	}
}

// The wait is shorter than the 30s re-check, and the message is the one of the route.
func TestStewardCalls_ControlChannelOnRouteChange(t *testing.T) {
	t.Parallel()
	srv := capWiringStart(t)
	id := capWiringRegister(t, srv)
	rejected := connectRejectable(t, srv, id)

	decommissionSteward(t, srv, id)

	select {
	case cause := <-rejected:
		assert.Equal(t, codes.PermissionDenied, status.Code(cause), "%v", cause)
		assert.Equal(t, "steward deregistered", status.Convert(cause).Message())
	case <-time.After(15 * time.Second):
		t.Fatal("the control channel was not closed by the route")
	}
	_, ok := srv.connRegistry.Get(id)
	assert.False(t, ok)
}

// Two started controllers read one steward store: node A changes the status, node B
// serves the steward.
func TestStewardCalls_StatusCheckOnTwoNodes(t *testing.T) {
	nodeA := capWiringStart(t)
	nodeB := startSecondNode(t, nodeA, 100*time.Millisecond)
	id := capWiringRegister(t, nodeA)
	_, err := nodeB.storageManager.GetStewardStore().GetSteward(context.Background(), id)
	require.NoError(t, err, "node B reads the record node A wrote")

	client, _ := dialStewardData(t, nodeB, id)
	rejected := connectRejectable(t, nodeB, id)
	_, onA := nodeA.connRegistry.Get(id)
	require.False(t, onA, "node A holds no control channel of this steward")

	decommissionSteward(t, nodeA, id)

	ctx, cancel := context.WithTimeout(context.Background(), capWiringWait)
	defer cancel()
	err = firstOfServerStream(client.SyncConfig(ctx, &transportpb.ConfigSyncRequest{}))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	assert.Equal(t, notAdmittedMessage, status.Convert(err).Message())

	select {
	case cause := <-rejected:
		assert.Equal(t, codes.PermissionDenied, status.Code(cause), "%v", cause)
	case <-time.After(capWiringWait):
		t.Fatal("node B did not close the control channel")
	}
	require.Eventually(t, func() bool { _, ok := nodeB.connRegistry.Get(id); return !ok },
		capWiringWait, capWiringTick)
}

// The gate of a controller without a certificate manager.
func TestStewardCalls_StatusCheckWithoutCertificateManager(t *testing.T) {
	storage := pkgtesting.SetupTestStorage(t)
	admitStewardRecord(t, storage.GetStewardStore(), "steward-status", business.StewardStatusDeregistered)
	srv := &Server{storageManager: storage, logger: logging.NewNoopLogger()}

	gate := srv.stewardCallGate()

	assert.Nil(t, gate.revocation)
	err := gate.check(context.Background(), stewardCall{stewardID: "steward-status", serial: "1", method: "SyncConfig"})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	assert.Len(t, srv.stewardCallServerOptions(), 2, "one interceptor for unary calls and one for streams")
}
