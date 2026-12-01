// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

type recordingConflictObserver struct {
	mu        sync.Mutex
	conflicts []IdentityConflict
}

func (r *recordingConflictObserver) ObserveIdentityConflict(_ context.Context, c IdentityConflict) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conflicts = append(r.conflicts, c)
}

func (r *recordingConflictObserver) snapshot() []IdentityConflict {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]IdentityConflict(nil), r.conflicts...)
}

// startWildcardServer listens dual-stack so a client can reach it from two
// distinct loopback source addresses that exist on every OS: IPv4 127.0.0.1 and
// IPv6 ::1. (127.0.0.2 is not routable by default on macOS or Windows.)
//
// A test that calls it must not call t.Parallel(). The package's parallel tests
// bind 127.0.0.1:0 (startServer), and on macOS such a bind can share the port of
// an IPv6 dual-stack wildcard listener, so the IPv4 dial of a wildcard test can
// reach another test's server. The port sharing is inferred from a failure on
// the macOS CI leg; it was not reproduced on a macOS host.
//
// The IPv4 dial of such a test goes through startWildcardClient or
// quicStreamDialer, so that reaching a server of another CA is a failed test
// that names the issuer that server presented, not a run to the test binary's
// timeout.
func (e *revocationEnv) startWildcardServer(t *testing.T, opts ...option) (*Provider, registry.Registry, string) {
	t.Helper()
	reg := registry.NewRegistry()
	server := New(ModeServer, append([]option{WithApprovalChecker(approveAll{})}, opts...)...)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode": "server", "addr": "[::]:0", "tls_config": e.serverTLS, "registry": reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)
	_, port, err := net.SplitHostPort(server.ListenAddr())
	require.NoError(t, err)
	_, err = strconv.Atoi(port)
	require.NoError(t, err)
	return server, reg, port
}

// sharedClientTLS issues one client certificate and returns its config and serial.
func (e *revocationEnv) sharedClientTLS(t *testing.T, stewardID string) (*tls.Config, string) {
	t.Helper()
	cc, err := e.mgr.GenerateClientCertificate(&cfgcert.ClientCertConfig{CommonName: stewardID, ValidityDays: 1})
	require.NoError(t, err)
	block, _ := pem.Decode(cc.CertificatePEM)
	require.NotNil(t, block)
	parsed, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	cfg, err := cfgcert.CreateClientTLSConfig(cc.CertificatePEM, cc.PrivateKeyPEM, e.caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	cfg.NextProtos = []string{quictransport.ALPNProtocol}
	return cfg, parsed.SerialNumber.String()
}

// quicStreamConn adapts a QUIC stream to net.Conn so grpc can run over a
// connection bound to a chosen source address.
type quicStreamConn struct {
	*quicgo.Stream
	conn *quicgo.Conn
}

func (c *quicStreamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *quicStreamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// withPresentedIssuer adds the issuer of the certificate the server presented
// to a TLS verification error. x509 names no CA when that issuer is not in the
// client's pool, which is what reaching another env's server looks like: each
// revocationEnv CA has its own name.
func withPresentedIssuer(err error) error {
	var verification *tls.CertificateVerificationError
	if !errors.As(err, &verification) || len(verification.UnverifiedCertificates) == 0 {
		return err
	}
	issuer := verification.UnverifiedCertificates[0].Issuer.String()
	return fmt.Errorf("%w (server presented a certificate issued by %q)", err, issuer)
}

func quicStreamDialer(udp *net.UDPConn, remote *net.UDPAddr, tlsCfg *tls.Config) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		qc, err := quicgo.Dial(ctx, udp, remote, tlsCfg, &quicgo.Config{KeepAlivePeriod: time.Second})
		if err != nil {
			return nil, withPresentedIssuer(err)
		}
		st, err := qc.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		return &quicStreamConn{Stream: st, conn: qc}, nil
	}
}

func TestQUICStreamDialer_CrossConnectionNamesPresentedIssuer(t *testing.T) {
	t.Parallel()
	own, other := newRevocationEnv(t), newRevocationEnv(t)
	server, _ := other.startServer(t)
	tlsCfg, _ := own.sharedClientTLS(t, "steward-cross")
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	remote, err := net.ResolveUDPAddr("udp", server.ListenAddr())
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = quicStreamDialer(udp, remote, tlsCfg)(ctx, "")

	var verification *tls.CertificateVerificationError
	require.ErrorAs(t, err, &verification)
	assert.Contains(t, err.Error(), other.caSubject(t).CommonName)
	assert.NotContains(t, err.Error(), own.caSubject(t).CommonName)
}

// wildcardConnectBudget is the initial connect budget of a wildcard test's
// provider client. Without one, a client that reaches a server it cannot verify
// retries, logging nothing, until the test binary times out.
const wildcardConnectBudget = 10 * time.Second

// startWildcardClient starts a real provider client for the IPv4 dial of a
// wildcard test. Its initial connect stops retrying once budget has passed (an
// attempt that is under way is not cut short), and a failed start is returned
// with the result of one more handshake with addr added to its text: when that
// server belongs to another CA, the text names the issuer it presented. The
// second handshake only adds text; the returned error is still the one from
// Start, and a failed start is never turned into a started client.
func startWildcardClient(t *testing.T, addr string, tlsCfg *tls.Config, stewardID string, budget time.Duration) (*Provider, error) {
	t.Helper()
	client, err := startConfiguredClient(t, addr, tlsCfg, stewardID, map[string]interface{}{
		"initial_connect_timeout": budget,
	})
	if err == nil {
		return client, nil
	}
	if probeErr := probeHandshake(addr, tlsCfg); probeErr != nil {
		return client, fmt.Errorf("%w; one more handshake with %s failed: %v", err, addr, probeErr)
	}
	return client, fmt.Errorf("%w; one more handshake with %s verified the server certificate", err, addr)
}

// probeHandshake makes a single QUIC handshake with addr, from a socket bound to
// the IP of addr (a loopback address in these tests, so the source is the one
// the provider client used). It returns nil when the handshake completed, else
// why it did not, with the issuer of the presented certificate added to a
// verification failure. It waits at most wildcardConnectBudget.
func probeHandshake(addr string, tlsCfg *tls.Config) error {
	remote, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: remote.IP})
	if err != nil {
		return err
	}
	defer func() { _ = udp.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), wildcardConnectBudget)
	defer cancel()
	conn, err := quicgo.Dial(ctx, udp, remote, tlsCfg, &quicgo.Config{})
	if err != nil {
		return withPresentedIssuer(err)
	}
	_ = conn.CloseWithError(0, "")
	return nil
}

func TestStartWildcardClient_CrossConnectionGivesUpAndNamesPresentedIssuer(t *testing.T) {
	t.Parallel()
	own, other := newRevocationEnv(t), newRevocationEnv(t)
	server, _ := other.startServer(t)
	tlsCfg, _ := own.sharedClientTLS(t, "steward-cross-provider")
	const budget = 2 * time.Second

	started := time.Now()
	_, err := startWildcardClient(t, server.ListenAddr(), tlsCfg, "steward-cross-provider", budget)
	elapsed := time.Since(started)

	require.Error(t, err, "a client must not start against a server of another CA")
	assert.Contains(t, err.Error(), fmt.Sprintf("initial connect gave up after %s", budget))
	assert.Less(t, elapsed, 30*time.Second, "the budget, not the test binary timeout, must end the connect")
	assert.Contains(t, err.Error(), other.caSubject(t).CommonName)
	assert.NotContains(t, err.Error(), own.caSubject(t).CommonName)
}

// openControlChannelFrom opens a real ControlChannel stream whose UDP source
// address is srcIP, so the server observes a distinct peer host. The kernel
// would otherwise pick 127.0.0.1 for every loopback destination.
func openControlChannelFrom(t *testing.T, srcIP, serverAddr string, tlsCfg *tls.Config) {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(srcIP)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	remote, err := net.ResolveUDPAddr("udp", serverAddr)
	require.NoError(t, err)

	cc, err := grpc.NewClient(quictransport.DialTarget(serverAddr),
		grpc.WithContextDialer(quicStreamDialer(udp, remote, tlsCfg)),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stream, err := transportpb.NewStewardTransportClient(cc).ControlChannel(ctx)
	require.NoError(t, err)
	// Send a heartbeat so the stream is definitely flushed to the server.
	_ = stream.Send(&transportpb.ControlMessage{Payload: &transportpb.ControlMessage_Heartbeat{Heartbeat: &transportpb.Heartbeat{}}})
}

func TestControlChannel_DuplicateIdentityDifferentPeer_ReportsConflict(t *testing.T) {
	env := newRevocationEnv(t)
	obs := &recordingConflictObserver{}
	_, reg, port := env.startWildcardServer(t, WithRevocationChecker(env.mgr), WithIdentityConflictObserver(obs))
	tlsCfg, serial := env.sharedClientTLS(t, "steward-dup")

	_, err := startWildcardClient(t, "127.0.0.1:"+port, tlsCfg, "steward-dup", wildcardConnectBudget)
	require.NoError(t, err)
	require.Eventually(t, func() bool { _, ok := reg.Get("steward-dup"); return ok },
		5*time.Second, 10*time.Millisecond)
	assert.Empty(t, obs.snapshot(), "first connection is not a conflict")

	openControlChannelFrom(t, "::1", "[::1]:"+port, tlsCfg)
	require.Eventually(t, func() bool { return len(obs.snapshot()) >= 1 },
		5*time.Second, 10*time.Millisecond)

	got := obs.snapshot()
	require.Len(t, got, 1)
	c := got[0]
	assert.Equal(t, "steward-dup", c.StewardID)
	assert.Equal(t, "127.0.0.1", addrHost(c.ExistingAddr))
	assert.Equal(t, "::1", addrHost(c.NewAddr))
	assert.Equal(t, serial, c.ExistingSerial)
	assert.Equal(t, serial, c.NewSerial)
	assert.False(t, c.DetectedAt.IsZero())
}

func TestControlChannel_SameHostReconnect_NoConflict(t *testing.T) {
	env := newRevocationEnv(t)
	obs := &recordingConflictObserver{}
	_, reg, port := env.startWildcardServer(t, WithRevocationChecker(env.mgr), WithIdentityConflictObserver(obs))
	tlsCfg, _ := env.sharedClientTLS(t, "steward-restart")

	_, err := startWildcardClient(t, "127.0.0.1:"+port, tlsCfg, "steward-restart", wildcardConnectBudget)
	require.NoError(t, err)
	var first *registry.StewardConnection
	require.Eventually(t, func() bool { c, ok := reg.Get("steward-restart"); first = c; return ok },
		5*time.Second, 10*time.Millisecond)

	// Second stream from the same host (different source port) while the first is live.
	_, err = startWildcardClient(t, "127.0.0.1:"+port, tlsCfg, "steward-restart", wildcardConnectBudget)
	require.NoError(t, err)
	require.Eventually(t, func() bool { c, ok := reg.Get("steward-restart"); return ok && c != first },
		5*time.Second, 10*time.Millisecond, "new stream must still replace the stale one")

	assert.Empty(t, obs.snapshot(), "same-host reconnect is not a conflict")
}

func TestControlChannel_RevokedPeerNeverReportsConflict(t *testing.T) {
	env := newRevocationEnv(t)
	obs := &recordingConflictObserver{}
	_, reg, port := env.startWildcardServer(t, WithRevocationChecker(env.mgr), WithIdentityConflictObserver(obs))
	okCfg, _ := env.sharedClientTLS(t, "steward-rv")
	revCfg, revSerial := env.sharedClientTLS(t, "steward-rv")

	_, err := startWildcardClient(t, "127.0.0.1:"+port, okCfg, "steward-rv", wildcardConnectBudget)
	require.NoError(t, err)
	require.Eventually(t, func() bool { _, ok := reg.Get("steward-rv"); return ok },
		5*time.Second, 10*time.Millisecond)

	require.NoError(t, env.mgr.Revoke(revSerial))
	openControlChannelFrom(t, "::1", "[::1]:"+port, revCfg)
	time.Sleep(500 * time.Millisecond)
	assert.Empty(t, obs.snapshot(), "a revoked serial is refused before conflict detection")
}
