// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/dna"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	dataplaneInterfaces "github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// storedIdentityFixture is a steward with a stored identity enrolled against a
// real controller CA: identity record + client certificate in a cert store under
// a temporary directory that registerAndConnect resolves as its cert store.
type storedIdentityFixture struct {
	certStoreDir string
	controller   *cert.Manager
	caPEM        string
	stewardID    string
}

func newStoredIdentityFixture(t *testing.T, transportAddress string) *storedIdentityFixture {
	t.Helper()
	controller, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig:    &cert.CAConfig{Organization: "CFGMS Reconnect Test CA", Country: "US", ValidityDays: 30},
	})
	require.NoError(t, err)
	caPEM, err := controller.GetCACertificate()
	require.NoError(t, err)

	f := &storedIdentityFixture{
		certStoreDir: t.TempDir(),
		controller:   controller,
		caPEM:        string(caPEM),
		stewardID:    "steward-reconnect-test",
	}
	clientCert, err := controller.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: f.stewardID, ClientID: f.stewardID, ValidityDays: 30,
	})
	require.NoError(t, err)
	require.NotNil(t, buildClientCertManagerAtPath(f.certStoreDir, string(clientCert.CertificatePEM),
		string(clientCert.PrivateKeyPEM), "", logging.NewLogger("error")))

	serverCert := f.serverCert(t)
	require.NoError(t, saveIdentity(f.certStoreDir, StewardIdentity{
		StewardID:        f.stewardID,
		TenantID:         "tenant-reconnect",
		TransportAddress: transportAddress,
		CACertPEM:        f.caPEM,
		ServerCertPEM:    string(serverCert.CertificatePEM),
	}))

	prev := certStoreDirResolver
	certStoreDirResolver = func() string { return f.certStoreDir }
	t.Cleanup(func() { certStoreDirResolver = prev })
	return f
}

func (f *storedIdentityFixture) serverCert(t *testing.T) *cert.Certificate {
	t.Helper()
	c, err := f.controller.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 30,
	})
	require.NoError(t, err)
	return c
}

func (f *storedIdentityFixture) identityBytes(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.certStoreDir, identityFileName))
	require.NoError(t, err)
	return b
}

// registrationCounter is an HTTPS controller API that counts every request and
// refuses them all; a non-zero count means the steward attempted registration.
func registrationCounter(t *testing.T) (*httptest.Server, string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "registration refused by test", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.TLS.Certificates[0].Certificate[0]}))
	return srv, caPEM, &hits
}

// unusedUDPAddr returns a loopback UDP address with nothing listening on it.
func unusedUDPAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := conn.LocalAddr().String()
	require.NoError(t, conn.Close())
	return addr
}

// shortAdmissionWindow shortens only the admission window for the test. A test
// controller that admits a steward sends nothing on connect, so the steward waits
// the whole window before it counts as admitted.
func shortAdmissionWindow(t *testing.T) {
	t.Helper()
	prev := storedIdentityAdmissionWindow
	storedIdentityAdmissionWindow = time.Second
	t.Cleanup(func() { storedIdentityAdmissionWindow = prev })
}

// fastReconnectTimings shortens the stored-identity connect budget and admission
// window for the test. An address that cannot be reached fails fast through
// refusedQUICAddr, so a budget of this size is spent on retries, not on one
// handshake that has to time out.
func fastReconnectTimings(t *testing.T) {
	t.Helper()
	shortAdmissionWindow(t)
	prev := storedIdentityConnectBudget
	storedIdentityConnectBudget = 1500 * time.Millisecond
	t.Cleanup(func() { storedIdentityConnectBudget = prev })
}

// refusedQUICAddr returns the address of a real QUIC listener that refuses every
// handshake at once (it speaks no ALPN protocol the steward offers). A dial to it
// fails in milliseconds on every platform, where a dial to a UDP port with
// nothing behind it waits out the 30 s QUIC handshake timeout (the OS gives no
// reliable "port closed" signal for UDP, notably on Windows).
func (f *storedIdentityFixture) refusedQUICAddr(t *testing.T) string {
	t.Helper()
	serverCert := f.serverCert(t)
	tlsCert, err := tls.X509KeyPair(serverCert.CertificatePEM, serverCert.PrivateKeyPEM)
	require.NoError(t, err)
	ln, err := quicgo.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"cfgms-test-refused-alpn"},
		MinVersion:   tls.VersionTLS13,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

// setTransportAddress rewrites the stored identity's transport address.
func (f *storedIdentityFixture) setTransportAddress(t *testing.T, addr string) {
	t.Helper()
	id, err := loadIdentity(f.certStoreDir)
	require.NoError(t, err)
	id.TransportAddress = addr
	require.NoError(t, saveIdentity(f.certStoreDir, *id))
}

// pointAtRefusingController starts a real gRPC control plane, trusted by the
// fixture's CA, whose approval check refuses every steward — the controller's
// answer to an unknown, deregistered or revoked steward — and points the stored
// identity's transport address at it.
func (f *storedIdentityFixture) pointAtRefusingController(t *testing.T) {
	t.Helper()
	serverCert := f.serverCert(t)
	serverTLS, err := cert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, []byte(f.caPEM), tls.VersionTLS13)
	require.NoError(t, err)
	serverTLS.NextProtos = []string{quictransport.ALPNProtocol}

	server := grpcCP.New(grpcCP.ModeServer, grpcCP.WithApprovalChecker(denyAllApproval{}))
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": serverTLS,
		"registry":   registry.NewRegistry(),
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)

	id, err := loadIdentity(f.certStoreDir)
	require.NoError(t, err)
	id.TransportAddress = server.ListenAddr()
	require.NoError(t, saveIdentity(f.certStoreDir, *id))
}

// denyAllApproval refuses every steward's control channel, as the controller does
// for an unknown, deregistered or revoked steward.
type denyAllApproval struct{}

func (denyAllApproval) IsApproved(context.Context, string) (bool, error) { return false, nil }

// TestRegisterAndConnect_UnreachableControlPlane_KeepsStoredIdentity guards Issue
// #4532: a controller whose HTTPS API is up while its control plane is unreachable
// must not make a healthy steward register — no registration request, identity
// untouched, and an error the connect loop retries.
func TestRegisterAndConnect_UnreachableControlPlane_KeepsStoredIdentity(t *testing.T) {
	f := newStoredIdentityFixture(t, unusedUDPAddr(t))
	before := f.identityBytes(t)
	srv, httpsCAPEM, hits := registrationCounter(t)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	tc, err := registerAndConnect(ctx, "one-time-token", srv.URL, trustSourceInstallPinned, httpsCAPEM, nil, false, logging.NewLogger("error"))

	assert.Nil(t, tc)
	require.ErrorIs(t, err, errStoredIdentityUnreachable)
	assert.NotErrorIs(t, err, controlplaneInterfaces.ErrIdentityRejected)
	assert.Zero(t, hits.Load(), "an unreachable control plane must never trigger a registration attempt")
	assert.Equal(t, before, f.identityBytes(t), "the stored identity must be retained")
}

// TestRegisterAndConnect_ControllerRejectsIdentity_FallsBackToRegistration guards
// the stranded-steward case Issue #4532 exists for: a controller that refuses the
// stored identity (here, the control channel's approval check) never leaves the
// steward stuck. With no device key to re-admit with, it registers with its token;
// with one, it re-admits (TestRegisterAndConnect_RejectedStoredIdentityReadmitsWithDeviceKey).
func TestRegisterAndConnect_ControllerRejectsIdentity_FallsBackToRegistration(t *testing.T) {
	f := newStoredIdentityFixture(t, "placeholder")
	f.pointAtRefusingController(t)

	srv, httpsCAPEM, hits := registrationCounter(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tc, err := registerAndConnect(ctx, "one-time-token", srv.URL, trustSourceInstallPinned, httpsCAPEM, nil, false, logging.NewLogger("error"))

	assert.Nil(t, tc)
	require.Error(t, err, "the test controller refuses registration too")
	assert.NotErrorIs(t, err, errStoredIdentityUnreachable)
	assert.Positive(t, hits.Load(), "a rejected stored identity must fall back to registration")
}

// recordingApproval admits every steward and records the IDs whose control
// channel reached the server.
type recordingApproval struct {
	mu  sync.Mutex
	ids []string
}

func (r *recordingApproval) IsApproved(_ context.Context, stewardID string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = append(r.ids, stewardID)
	return true, nil
}

func (r *recordingApproval) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ids...)
}

// startAcceptingController starts a real gRPC control plane, trusted by the
// fixture's CA, that admits every steward, and returns its transport address
// and the record of stewards that reached it. It does not touch the stored identity.
func (f *storedIdentityFixture) startAcceptingController(t *testing.T) (string, *recordingApproval) {
	t.Helper()
	serverCert := f.serverCert(t)
	serverTLS, err := cert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, []byte(f.caPEM), tls.VersionTLS13)
	require.NoError(t, err)
	serverTLS.NextProtos = []string{quictransport.ALPNProtocol}

	approval := &recordingApproval{}
	server := grpcCP.New(grpcCP.ModeServer, grpcCP.WithApprovalChecker(approval))
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": serverTLS,
		"registry":   registry.NewRegistry(),
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)
	return server.ListenAddr(), approval
}

// releaseReconnected disconnects a client returned by tryReconnectWithStoredIdentity
// and releases the process-global data plane provider for the next test.
func releaseReconnected(t *testing.T, tc *client.TransportClient) {
	t.Helper()
	t.Cleanup(func() {
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tc.Disconnect(dctx)
		_ = dataplaneInterfaces.GetProvider("grpc").Stop(dctx)
	})
}

func reconnectStored(t *testing.T, f *storedIdentityFixture) (*client.TransportClient, error) {
	t.Helper()
	return tryReconnectWithStoredIdentity(context.Background(), f.certStoreDir, "one-time-token", "",
		trustSourceInstallPinned, stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))
}

// TestStoredIdentityReconnect_DialsAdvertisedAddress guards Issue #6255: an
// address persisted through the shared advertise callback is the one the next
// stored-identity reconnect dials, with the stored steward ID.
func TestStoredIdentityReconnect_DialsAdvertisedAddress(t *testing.T) {
	fastReconnectTimings(t)
	f := newStoredIdentityFixture(t, "placeholder")
	require.NoError(t, persistAdvertisedTransportAddress(f.certStoreDir, f.refusedQUICAddr(t)))
	liveAddr, approval := f.startAcceptingController(t)

	require.NoError(t, persistAdvertisedTransportAddress(f.certStoreDir, liveAddr))

	tc, err := reconnectStored(t, f)
	require.NoError(t, err)
	require.NotNil(t, tc)
	releaseReconnected(t, tc)

	assert.Equal(t, f.stewardID, tc.GetStewardID())
	assert.Contains(t, approval.seen(), f.stewardID, "the connection reached the server at the advertised address")
}

// TestStoredIdentityReconnect_FallsBackToPreviousAddress guards Issue #6255: an
// advertised address that cannot be reached never strands the steward — the
// previous address is tried before the caller falls back to re-admission.
func TestStoredIdentityReconnect_FallsBackToPreviousAddress(t *testing.T) {
	fastReconnectTimings(t)

	t.Run("previous address reachable", func(t *testing.T) {
		f := newStoredIdentityFixture(t, "placeholder")
		f.setTransportAddress(t, f.refusedQUICAddr(t))
		liveAddr, approval := f.startAcceptingController(t)
		id, err := loadIdentity(f.certStoreDir)
		require.NoError(t, err)
		id.PreviousTransportAddress = liveAddr
		require.NoError(t, saveIdentity(f.certStoreDir, *id))
		before := f.identityBytes(t)

		tc, err := reconnectStored(t, f)
		require.NoError(t, err)
		require.NotNil(t, tc)
		releaseReconnected(t, tc)

		assert.Equal(t, f.stewardID, tc.GetStewardID())
		assert.Contains(t, approval.seen(), f.stewardID)
		assert.Equal(t, before, f.identityBytes(t), "the stored pair is left as is")
	})

	t.Run("both addresses unreachable", func(t *testing.T) {
		f := newStoredIdentityFixture(t, "placeholder")
		f.setTransportAddress(t, f.refusedQUICAddr(t))
		id, err := loadIdentity(f.certStoreDir)
		require.NoError(t, err)
		id.PreviousTransportAddress = f.refusedQUICAddr(t)
		require.NoError(t, saveIdentity(f.certStoreDir, *id))
		before := f.identityBytes(t)

		tc, err := reconnectStored(t, f)
		assert.Nil(t, tc)
		require.ErrorIs(t, err, errStoredIdentityUnreachable)
		assert.NotErrorIs(t, err, controlplaneInterfaces.ErrIdentityRejected)
		assert.Equal(t, before, f.identityBytes(t), "the stored identity must be retained")
	})

	t.Run("rejected identity does not fall back", func(t *testing.T) {
		f := newStoredIdentityFixture(t, "placeholder")
		f.pointAtRefusingController(t)
		liveAddr, approval := f.startAcceptingController(t)
		id, err := loadIdentity(f.certStoreDir)
		require.NoError(t, err)
		id.PreviousTransportAddress = liveAddr
		require.NoError(t, saveIdentity(f.certStoreDir, *id))

		tc, err := reconnectStored(t, f)
		assert.Nil(t, tc)
		require.Error(t, err)
		assert.NotErrorIs(t, err, errStoredIdentityUnreachable)
		assert.Empty(t, approval.seen(), "a controller that refused the identity is not bypassed through the previous address")
	})
}

// TestStoredIdentityReconnect_NoRegistrationOnFallback: the fallback connects
// without any registration or re-admission request.
func TestStoredIdentityReconnect_NoRegistrationOnFallback(t *testing.T) {
	fastReconnectTimings(t)

	f := newStoredIdentityFixture(t, "placeholder")
	f.setTransportAddress(t, f.refusedQUICAddr(t))
	liveAddr, _ := f.startAcceptingController(t)
	id, err := loadIdentity(f.certStoreDir)
	require.NoError(t, err)
	id.PreviousTransportAddress = liveAddr
	require.NoError(t, saveIdentity(f.certStoreDir, *id))
	srv, httpsCAPEM, hits := registrationCounter(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tc, err := registerAndConnect(ctx, "one-time-token", srv.URL, trustSourceInstallPinned, httpsCAPEM, nil, false, logging.NewLogger("error"))
	require.NoError(t, err)
	require.NotNil(t, tc)
	releaseReconnected(t, tc)

	assert.Equal(t, f.stewardID, tc.GetStewardID())
	assert.Zero(t, hits.Load(), "the previous-address fallback must not register or re-admit")
}

func TestStoredIdentityReconnect_FetchesRevocationManifestFromControllerURL(t *testing.T) {
	shortAdmissionWindow(t)
	unsetHTTPSEnv(t)
	f := newStoredIdentityFixture(t, "placeholder")
	liveAddr, _ := f.startAcceptingController(t)
	f.setTransportAddress(t, liveAddr)
	url, gets := manifestServer(t, f.controller)

	tc, err := tryReconnectWithStoredIdentity(context.Background(), f.certStoreDir, "one-time-token", url,
		trustSourceInstallPinned, stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))
	require.NoError(t, err)
	require.NotNil(t, tc)
	releaseReconnected(t, tc)

	requireManifestFetched(t, gets)
}

// receiveWithin fails the test with msg when nothing arrives on ch within bound.
func receiveWithin(t *testing.T, ch <-chan struct{}, bound time.Duration, msg string) {
	t.Helper()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("%s (waited %s)", msg, bound)
	}
}

// TestStoredIdentityReconnect_DisconnectEndsSlowCollection: three successive
// stored-identity connects in one process each start a slow software collection
// that never finishes by itself; Disconnect ends it before the next connect, so
// at most one run is ever alive. One connect succeeds through the previous
// address: the failed first dial is disconnected by the dialer and must not stop
// the collector the fallback dial then uses.
func TestStoredIdentityReconnect_DisconnectEndsSlowCollection(t *testing.T) {
	fastReconnectTimings(t)
	g := installGatedHostDNACollector(t)
	f := newStoredIdentityFixture(t, "placeholder")
	liveAddr, _ := f.startAcceptingController(t)
	refused := f.refusedQUICAddr(t)
	t.Cleanup(func() {
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = dataplaneInterfaces.GetProvider("grpc").Stop(dctx)
	})

	const bound = 30 * time.Second
	for i, viaFallback := range []bool{false, true, false} {
		id, err := loadIdentity(f.certStoreDir)
		require.NoError(t, err)
		id.TransportAddress, id.PreviousTransportAddress = liveAddr, ""
		if viaFallback {
			id.TransportAddress, id.PreviousTransportAddress = refused, liveAddr
		}
		require.NoError(t, saveIdentity(f.certStoreDir, *id))

		tc, err := reconnectStored(t, f)
		require.NoError(t, err, "connect %d", i+1)
		require.NotNil(t, tc)
		receiveWithin(t, g.started, bound, "the connect must start a slow software collection")
		assert.Len(t, g.collectors(), i+1, "each connect builds its own collector")

		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		require.NoError(t, tc.Disconnect(dctx), "connect %d", i+1)
		receiveWithin(t, g.ended, bound, "Disconnect must end the slow software collection")
		require.Zero(t, g.live.Load(), "no slow run may outlive its connection")
		require.NoError(t, dataplaneInterfaces.GetProvider("grpc").Stop(dctx))
		cancel()
	}

	assert.LessOrEqual(t, g.maxLive.Load(), int32(1), "at most one slow run is alive at a time")
	assert.Zero(t, g.opened.Load(), "the gate was never opened")
	seen := map[*dna.Collector]bool{}
	for _, c := range g.collectors() {
		assert.False(t, seen[c], "collectors must be distinct")
		seen[c] = true
	}
	assert.Len(t, seen, 3)
}
