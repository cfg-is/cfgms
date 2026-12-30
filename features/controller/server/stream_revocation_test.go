// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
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
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/cert"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const revocationTestMethod = "/cfgms.test.StreamRevocation/Hold"

// errChecker returns a lookup error for every serial. A real cert.Manager has
// no way to fail a lookup on demand, and this one case only needs the
// interceptor's reaction to an error, so a minimal checker is used here.
type errChecker struct{}

func (errChecker) IsRevoked(string) (bool, error) { return false, errors.New("store unavailable") }

type revocationTestEnv struct {
	mgr       *cert.Manager
	addr      string
	clientTLS func(t *testing.T) *tls.Config
	handlerCh chan error // receives the handler's return once its context ends
	// admittedCh receives one signal each time a stream enters the Hold handler,
	// which runs only after the interceptor has passed the admission check and
	// started the re-check watcher. A stream refused at admission never signals.
	admittedCh chan struct{}
	// releaseCh lets one Hold handler return without an error.
	releaseCh chan struct{}
	osquery   *stewardosquery.OsqueryHandler // the live query side of the server
	// store is the steward store the gate reads. It holds an admitted record for
	// "steward-test".
	store business.StewardStore
}

// admitStewardRecord writes a steward record with the given status to store.
func admitStewardRecord(t *testing.T, store business.StewardStore, id string, state business.StewardStatus) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	require.NoError(t, store.RegisterSteward(ctx, &business.StewardRecord{
		ID: id, TenantID: "tenant-stream-gate", Status: business.StewardStatusRegistered,
		RegisteredAt: now, LastSeen: now,
	}))
	if state != business.StewardStatusRegistered {
		require.NoError(t, store.UpdateStewardStatus(ctx, id, state))
	}
}

// startRevocationServer runs a TCP gRPC server with mTLS from a real
// cert.Manager and the interceptors under test. The "Hold" stream handler
// blocks until its (possibly interceptor-wrapped) context is done. A nil checker
// means the certificate manager.
func startRevocationServer(t *testing.T, checker streamRevocationChecker, interval time.Duration, observer ...revokedPeerObserver) *revocationTestEnv {
	t.Helper()
	return startGateServer(t, interval, func(g *stewardCallGate) {
		if checker != nil {
			g.revocation = checker
		}
	}, observer...)
}

// startGateServer is startRevocationServer with a gate that configure may change.
// The default gate checks certificate serials with the certificate manager and
// steward status in a real steward store.
func startGateServer(t *testing.T, interval time.Duration, configure func(*stewardCallGate), observer ...revokedPeerObserver) *revocationTestEnv {
	t.Helper()
	certRoot := t.TempDir()
	PreInitControllerForTest(t, certRoot, filepath.Join(certRoot, "ca"))
	mgr, err := cert.NewManager(&cert.ManagerConfig{StoragePath: certRoot, LoadExistingCA: true})
	require.NoError(t, err)

	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	admitStewardRecord(t, store, "steward-test", business.StewardStatusActive)

	srvCert, err := mgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"},
		Organization: "Test", ValidityDays: 30,
	})
	require.NoError(t, err)
	tlsCert, err := tls.X509KeyPair(srvCert.CertificatePEM, srvCert.PrivateKeyPEM)
	require.NoError(t, err)
	caPEM, err := mgr.GetCACertificate()
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))

	env := &revocationTestEnv{mgr: mgr, store: store, handlerCh: make(chan error, 1), admittedCh: make(chan struct{}, 8), releaseCh: make(chan struct{})}
	logger := logging.NewLogger("debug")
	gate := &stewardCallGate{revocation: mgr, approval: grpcCP.NewStewardStoreApprovalChecker(store), logger: logger}
	configure(gate)
	env.osquery = stewardosquery.NewOsqueryHandler(logger)
	composite := newCompositeTransportServer(newRecordingHandler(), logger)
	composite.SetOsqueryHandler(env.osquery)
	var obs revokedPeerObserver
	if len(observer) > 0 {
		obs = observer[0]
	}
	s := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{tlsCert}, ClientCAs: pool,
			ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13,
		})),
		grpc.ChainUnaryInterceptor(newUnaryRevocationInterceptor(gate)),
		grpc.ChainStreamInterceptor(newStreamRevocationInterceptor(gate, interval, obs)),
		grpc.UnknownServiceHandler(func(_ interface{}, ss grpc.ServerStream) error {
			select {
			case env.admittedCh <- struct{}{}:
			default:
			}
			select {
			case <-ss.Context().Done():
				env.handlerCh <- ss.Context().Err()
				return ss.Context().Err()
			case <-env.releaseCh:
				return nil
			}
		}),
	)
	transportpb.RegisterStewardTransportServer(s, composite)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)

	env.addr = lis.Addr().String()
	env.clientTLS = func(t *testing.T) *tls.Config {
		return &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	}
	return env
}

// dial issues a fresh client certificate and returns a connection that uses it.
func (e *revocationTestEnv) dial(t *testing.T, revokeFirst bool) (serial string, conn *grpc.ClientConn) {
	t.Helper()
	return e.dialAs(t, "steward-test", revokeFirst)
}

// dialAs is dial for the steward named stewardID.
func (e *revocationTestEnv) dialAs(t *testing.T, stewardID string, revokeFirst bool) (serial string, conn *grpc.ClientConn) {
	t.Helper()
	c, err := e.mgr.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: stewardID, Organization: "Test", ValidityDays: 30,
	})
	require.NoError(t, err)
	if revokeFirst {
		require.NoError(t, e.mgr.Revoke(c.SerialNumber))
	}
	pair, err := tls.X509KeyPair(c.CertificatePEM, c.PrivateKeyPEM)
	require.NoError(t, err)
	cfg := e.clientTLS(t)
	cfg.Certificates = []tls.Certificate{pair}

	conn, err = grpc.NewClient(e.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return c.SerialNumber, conn
}

// openStream opens the Hold stream with a fresh client certificate.
// The returned error is the first RecvMsg result, which carries the
// admission refusal when the interceptor rejects the stream.
func (e *revocationTestEnv) openStream(t *testing.T, ctx context.Context, revokeFirst bool) (serial string, recv func() error) {
	t.Helper()
	serial, conn := e.dial(t, revokeFirst)
	cs, err := conn.NewStream(ctx, &grpc.StreamDesc{StreamName: "Hold", ServerStreams: true, ClientStreams: true}, revocationTestMethod)
	require.NoError(t, err)
	return serial, func() error {
		var out emptypb.Empty
		return cs.RecvMsg(&out)
	}
}

func TestStreamRevocation_RevokedCertRefusedAtAdmission(t *testing.T) {
	t.Parallel()
	env := startRevocationServer(t, nil, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, recv := env.openStream(t, ctx, true)
	assert.Equal(t, codes.PermissionDenied, status.Code(recv()))
}

func TestStreamRevocation_ValidCertCancelledAfterRevocation(t *testing.T) {
	env := startRevocationServer(t, nil, 25*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serial, recv := env.openStream(t, ctx, false)
	got := make(chan error, 1)
	go func() { got <- recv() }()

	// Revoke only once the server has admitted the stream; a revoke that lands
	// before admission is refused at the admission check and never reaches the
	// re-check this test is about.
	select {
	case <-env.admittedCh:
	case err := <-got:
		t.Fatalf("stream ended before admission: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("stream was not admitted")
	}

	require.NoError(t, env.mgr.Revoke(serial))
	select {
	case herr := <-env.handlerCh:
		assert.ErrorIs(t, herr, context.Canceled, "handler context must be cancelled by the interceptor")
	case <-time.After(5 * time.Second):
		t.Fatal("stream was not cancelled after revocation")
	}
	select {
	case err := <-got:
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	case <-time.After(5 * time.Second):
		t.Fatal("client did not observe stream termination")
	}
}

// TestStreamRevocation_LiveQueryStreamEnds has a revoked steward that keeps its
// OsqueryQuery stream open. The interceptor ends only the context of the stream, not
// Recv, so the real handler must watch it.
func TestStreamRevocation_LiveQueryStreamEnds(t *testing.T) {
	env := startRevocationServer(t, nil, 25*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	serial, conn := env.dial(t, false)
	stream, err := transportpb.NewStewardTransportClient(conn).OsqueryQuery(ctx)
	require.NoError(t, err)
	q, err := osquerymodule.CheckQuery("linux", []string{"os_version"}, "SELECT name FROM os_version")
	require.NoError(t, err)

	// The request on the stream proves that the handler holds it.
	asked := make(chan error, 1)
	go func() {
		for {
			_, err := env.osquery.QuerySteward(ctx, "steward-test", q, nil, nil)
			if !errors.Is(err, stewardosquery.ErrStewardNotConnected) {
				asked <- err
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	_, err = stream.Recv()
	require.NoError(t, err)

	require.NoError(t, env.mgr.Revoke(serial))
	_, err = stream.Recv() // the client never closes the stream
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	assert.ErrorIs(t, <-asked, stewardosquery.ErrStewardDisconnected)
	_, err = env.osquery.QuerySteward(ctx, "steward-test", q, nil, nil)
	assert.ErrorIs(t, err, stewardosquery.ErrStewardNotConnected)
}

func TestStreamRevocation_LookupErrorRefusedAtAdmission(t *testing.T) {
	t.Parallel()
	env := startRevocationServer(t, errChecker{}, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, recv := env.openStream(t, ctx, false)
	assert.Equal(t, codes.Unavailable, status.Code(recv()))
}

func TestStreamRevocation_NoPeerCertificateUnauthenticated(t *testing.T) {
	gate := &stewardCallGate{revocation: errChecker{}, logger: logging.NewLogger("debug")}
	interceptor := newStreamRevocationInterceptor(gate, time.Hour, nil)
	err := interceptor(nil, &fakeCtxStream{ctx: context.Background()}, &grpc.StreamServerInfo{FullMethod: revocationTestMethod},
		func(interface{}, grpc.ServerStream) error { t.Fatal("handler must not run"); return nil })
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

// fakeCtxStream is a bare ServerStream carrying only a context, used for the
// no-peer case that a TLS listener never produces.
type fakeCtxStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeCtxStream) Context() context.Context { return f.ctx }

// recordingRevokedObserver records the revoked serials it is told about.
type recordingRevokedObserver struct {
	mu   sync.Mutex
	seen []string
}

func (r *recordingRevokedObserver) ObserveRevokedPeer(_ context.Context, stewardID, serial string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, stewardID+"|"+serial)
}

func (r *recordingRevokedObserver) observed() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

// TestStreamRevocation_ObserverToldOfRevokedAdmissionOnly checks the repair guard
// hook: a stream refused as revoked at admission is reported with the steward ID
// and serial, an admitted stream is not, and a stream closed by the periodic
// re-check is not an admission attempt.
func TestStreamRevocation_ObserverToldOfRevokedAdmissionOnly(t *testing.T) {
	obs := &recordingRevokedObserver{}
	env := startRevocationServer(t, nil, 25*time.Millisecond, obs)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serial, recv := env.openStream(t, ctx, true)
	assert.Equal(t, codes.PermissionDenied, status.Code(recv()))
	assert.Equal(t, []string{"steward-test|" + serial}, obs.observed())

	openSerial, openRecv := env.openStream(t, ctx, false)
	got := make(chan error, 1)
	go func() { got <- openRecv() }()
	// Revoke only once the server has admitted this stream; otherwise the revoke
	// can land before admission and be reported to the observer as a refusal.
	select {
	case <-env.admittedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("stream was not admitted")
	}
	require.NoError(t, env.mgr.Revoke(openSerial))
	select {
	case err := <-got:
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	case <-time.After(5 * time.Second):
		t.Fatal("stream was not closed after revocation")
	}
	assert.Equal(t, []string{"steward-test|" + serial}, obs.observed(), "a re-check close is not reported")
}

// gateStore is the real steward store with a GetSteward that can be made to fail
// and that counts its reads, so a test can wait for a number of re-checks.
type gateStore struct {
	business.StewardStore
	fail        atomic.Bool
	reads       atomic.Int64
	failedReads atomic.Int64
}

func (s *gateStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	s.reads.Add(1)
	if s.fail.Load() {
		s.failedReads.Add(1)
		return nil, errors.New("steward store unavailable")
	}
	return s.StewardStore.GetSteward(ctx, id)
}

// startSwitchableGateServer runs a gate server whose status check reads through a
// gateStore over the env's real steward store.
func startSwitchableGateServer(t *testing.T, interval time.Duration) (*revocationTestEnv, *gateStore) {
	t.Helper()
	wrapped := &gateStore{}
	env := startGateServer(t, interval, func(g *stewardCallGate) {
		g.approval = grpcCP.NewStewardStoreApprovalChecker(wrapped)
	})
	wrapped.StewardStore = env.store
	return env, wrapped
}

// streamAndPing makes one stream call and one unary call as stewardID. An admitted
// stream reaches the Hold handler and reports nil; a refused one reports its status.
// Ping returns what the unary call reports.
func (e *revocationTestEnv) streamAndPing(t *testing.T, stewardID string) (stream, ping error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, conn := e.dialAs(t, stewardID, false)

	_, ping = transportpb.NewStewardTransportClient(conn).Ping(ctx, &transportpb.PingRequest{})

	streamCtx, endStream := context.WithCancel(ctx)
	defer endStream()
	cs, err := conn.NewStream(streamCtx, &grpc.StreamDesc{StreamName: "Hold", ServerStreams: true, ClientStreams: true}, revocationTestMethod)
	require.NoError(t, err)
	got := make(chan error, 1)
	go func() {
		var out emptypb.Empty
		got <- cs.RecvMsg(&out)
	}()
	select {
	case <-e.admittedCh:
		endStream()
		require.Error(t, <-got)
		select {
		case err := <-e.handlerCh:
			require.Error(t, err)
		case <-ctx.Done():
			t.Fatal("handler did not end")
		}
		return nil, ping
	case stream = <-got:
		return stream, ping
	case <-ctx.Done():
		t.Fatal("stream was neither admitted nor refused")
		return nil, ping
	}
}

// TestStreamRevocation_StatusTable compares the answer of a stream call and of a unary
// call with the control channel's admission function, for every lifecycle state and for a
// steward with no record.
func TestStreamRevocation_StatusTable(t *testing.T) {
	t.Parallel()
	env := startRevocationServer(t, nil, time.Hour)
	approval := grpcCP.NewStewardStoreApprovalChecker(env.store)

	admittedStates := map[business.StewardStatus]bool{
		business.StewardStatusRegistered: true,
		business.StewardStatusActive:     true,
		business.StewardStatusLost:       true,
		business.StewardStatusTampered:   true,
	}
	states := []business.StewardStatus{
		business.StewardStatusRegistered,
		business.StewardStatusActive,
		business.StewardStatusLost,
		business.StewardStatusTampered,
		business.StewardStatusArchived,
		business.StewardStatusDormant,
		business.StewardStatusDeregistered,
		business.StewardStatusRevoked,
		"", // no record
	}
	for _, state := range states {
		name, id := string(state), "steward-state-"+string(state)
		if state == "" {
			name, id = "no record", "steward-without-record"
		} else {
			admitStewardRecord(t, env.store, id, state)
			rec, err := env.store.GetSteward(context.Background(), id)
			require.NoError(t, err)
			require.Equal(t, state, rec.Status)
		}
		t.Run(name, func(t *testing.T) {
			want, err := approval.IsApproved(context.Background(), id)
			require.NoError(t, err)
			require.Equal(t, admittedStates[state], want, "admitted states of the control channel")

			stream, ping := env.streamAndPing(t, id)
			if want {
				assert.NoError(t, stream)
				assert.NoError(t, ping)
				return
			}
			assert.Equal(t, codes.PermissionDenied, status.Code(stream), "%v", stream)
			assert.Equal(t, codes.PermissionDenied, status.Code(ping), "%v", ping)
		})
	}
}

func TestStreamRevocation_StatusLookupError(t *testing.T) {
	t.Parallel()
	env, store := startSwitchableGateServer(t, time.Hour)
	store.fail.Store(true)

	stream, ping := env.streamAndPing(t, "steward-test")
	assert.Equal(t, codes.Unavailable, status.Code(stream), "%v", stream)
	assert.Equal(t, codes.Unavailable, status.Code(ping), "%v", ping)
}

// openHeldStream opens the Hold stream and returns once the server has admitted
// it, with the channel that receives the stream's end.
func (e *revocationTestEnv) openHeldStream(t *testing.T) <-chan error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	_, recv := e.openStream(t, ctx, false)
	got := make(chan error, 1)
	go func() { got <- recv() }()
	select {
	case <-e.admittedCh:
	case err := <-got:
		t.Fatalf("stream ended before admission: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("stream was not admitted")
	}
	return got
}

func requireStreamEndsNotAdmitted(t *testing.T, got <-chan error) {
	t.Helper()
	select {
	case err := <-got:
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		assert.Equal(t, "steward not admitted", status.Convert(err).Message())
	case <-time.After(30 * time.Second):
		t.Fatal("stream did not end")
	}
}

// requireStreamStaysOpen waits until counter has grown by three, so that at least
// two whole re-checks have been decided, and requires the stream to be open still.
func requireStreamStaysOpen(t *testing.T, got <-chan error, counter *atomic.Int64) {
	t.Helper()
	from := counter.Load()
	require.Eventually(t, func() bool { return counter.Load() >= from+3 }, 30*time.Second, 5*time.Millisecond,
		"the open stream must be checked again")
	select {
	case err := <-got:
		t.Fatalf("stream ended: %v", err)
	default:
	}
}

func TestStreamRevocation_OpenStreamStatusChange(t *testing.T) {
	t.Parallel()
	env := startRevocationServer(t, nil, 25*time.Millisecond)
	got := env.openHeldStream(t)

	require.NoError(t, env.store.DeregisterSteward(context.Background(), "steward-test"))
	requireStreamEndsNotAdmitted(t, got)
}

func TestStreamRevocation_OpenStreamAdmittedStatusChange(t *testing.T) {
	t.Parallel()
	env, store := startSwitchableGateServer(t, 25*time.Millisecond)
	got := env.openHeldStream(t)

	require.NoError(t, env.store.UpdateStewardStatus(context.Background(), "steward-test", business.StewardStatusTampered))
	requireStreamStaysOpen(t, got, &store.reads)
}

func TestStreamRevocation_OpenStreamStatusLookupError(t *testing.T) {
	t.Parallel()
	env, store := startSwitchableGateServer(t, 25*time.Millisecond)
	got := env.openHeldStream(t)

	store.fail.Store(true)
	require.NoError(t, env.store.DeregisterSteward(context.Background(), "steward-test"))
	requireStreamStaysOpen(t, got, &store.failedReads)

	store.fail.Store(false)
	requireStreamEndsNotAdmitted(t, got)
}

// slowApproval admits at once until slow is set. From then on a check waits for the end
// of its context, as a lookup does in a store that does not answer.
type slowApproval struct {
	slow    atomic.Bool
	waiting chan struct{}
}

func (a *slowApproval) IsApproved(ctx context.Context, _ string) (bool, error) {
	if !a.slow.Load() {
		return true, nil
	}
	a.waiting <- struct{}{}
	<-ctx.Done()
	return false, ctx.Err()
}

// TestStreamRevocation_HandlerResultDuringCheck: a call ends with its handler's result
// at once, also while a repeated check waits for the steward store.
func TestStreamRevocation_HandlerResultDuringCheck(t *testing.T) {
	t.Parallel()
	approval := &slowApproval{waiting: make(chan struct{})}
	env := startGateServer(t, 25*time.Millisecond, func(g *stewardCallGate) { g.approval = approval })
	got := env.openHeldStream(t)

	approval.slow.Store(true)
	select {
	case <-approval.waiting:
	case <-time.After(30 * time.Second):
		t.Fatal("the open stream was not checked again")
	}
	released := time.Now()
	env.releaseCh <- struct{}{}

	assert.ErrorIs(t, <-got, io.EOF, "the handler ended without an error")
	assert.Less(t, time.Since(released), statusCheckTimeout/2, "the call must not wait for the check")
}

// TestStreamRevocation_StatusCheckWithoutRevocationChecker covers a gate without a
// certificate check.
func TestStreamRevocation_StatusCheckWithoutRevocationChecker(t *testing.T) {
	t.Parallel()
	env := startGateServer(t, 25*time.Millisecond, func(g *stewardCallGate) { g.revocation = nil })
	admitStewardRecord(t, env.store, "steward-status", business.StewardStatusDeregistered)

	stream, ping := env.streamAndPing(t, "steward-status")
	assert.Equal(t, codes.PermissionDenied, status.Code(stream), "%v", stream)
	assert.Equal(t, codes.PermissionDenied, status.Code(ping), "%v", ping)

	got := env.openHeldStream(t)
	require.NoError(t, env.store.DeregisterSteward(context.Background(), "steward-test"))
	requireStreamEndsNotAdmitted(t, got)
}

// failingAfter is a certificate check that cannot be read once fail is set.
type failingAfter struct{ fail atomic.Bool }

func (c *failingAfter) IsRevoked(string) (bool, error) {
	if c.fail.Load() {
		return false, errors.New("store unavailable")
	}
	return false, nil
}

// TestStreamRevocation_CertificateLookupError covers the status check beside a
// certificate check that cannot be read.
func TestStreamRevocation_CertificateLookupError(t *testing.T) {
	t.Parallel()
	certificates := &failingAfter{}
	env := startRevocationServer(t, certificates, 25*time.Millisecond)
	got := env.openHeldStream(t)

	certificates.fail.Store(true)
	stream, _ := env.streamAndPing(t, "steward-test")
	assert.Equal(t, codes.Unavailable, status.Code(stream), "%v", stream)

	require.NoError(t, env.store.DeregisterSteward(context.Background(), "steward-test"))
	requireStreamEndsNotAdmitted(t, got)
	stream, ping := env.streamAndPing(t, "steward-test")
	assert.Equal(t, codes.PermissionDenied, status.Code(stream), "%v", stream)
	assert.Equal(t, codes.PermissionDenied, status.Code(ping), "%v", ping)
}
