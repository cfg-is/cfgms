// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"sync"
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
	"github.com/cfgis/cfgms/pkg/logging"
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
	osquery    *stewardosquery.OsqueryHandler // the live query side of the server
}

// startRevocationServer runs a TCP gRPC server with mTLS from a real
// cert.Manager and the interceptor under test. The "Hold" stream handler
// blocks until its (possibly interceptor-wrapped) context is done.
func startRevocationServer(t *testing.T, checker streamRevocationChecker, interval time.Duration, observer ...revokedPeerObserver) *revocationTestEnv {
	t.Helper()
	certRoot := t.TempDir()
	PreInitControllerForTest(t, certRoot, filepath.Join(certRoot, "ca"))
	mgr, err := cert.NewManager(&cert.ManagerConfig{StoragePath: certRoot, LoadExistingCA: true})
	require.NoError(t, err)
	if checker == nil {
		checker = mgr
	}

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

	env := &revocationTestEnv{mgr: mgr, handlerCh: make(chan error, 1), admittedCh: make(chan struct{}, 8)}
	logger := logging.NewLogger("debug")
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
		grpc.ChainStreamInterceptor(newStreamRevocationInterceptor(checker, logger, interval, obs)),
		grpc.UnknownServiceHandler(func(_ interface{}, ss grpc.ServerStream) error {
			select {
			case env.admittedCh <- struct{}{}:
			default:
			}
			<-ss.Context().Done()
			env.handlerCh <- ss.Context().Err()
			return ss.Context().Err()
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
	c, err := e.mgr.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: "steward-test", Organization: "Test", ValidityDays: 30,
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
			_, err := env.osquery.QuerySteward(ctx, "steward-test", q, nil)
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
	_, err = env.osquery.QuerySteward(ctx, "steward-test", q, nil)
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
	interceptor := newStreamRevocationInterceptor(errChecker{}, logging.NewLogger("debug"), time.Hour, nil)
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
