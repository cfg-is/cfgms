// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

const testConnectAddress = "controller.example.com:4433"

// socketErrorFromQUIC is a socket error in the form quic-go returns it: an
// internal transport error that holds the text only.
func socketErrorFromQUIC(errno error) error {
	op := &net.OpError{Op: "write", Net: "udp4", Err: os.NewSyscallError("sendmsg", errno)}
	return &quicgo.TransportError{ErrorCode: quicgo.InternalError, ErrorMessage: op.Error()}
}

func TestClassifyConnectFailure(t *testing.T) {
	alert := func(n int, remote bool) error {
		return &quicgo.TransportError{ErrorCode: quicgo.TransportErrorCode(0x100 + n), Remote: remote}
	}
	cases := []struct {
		name    string
		err     error
		address string
		want    string
	}{
		{"unspecified IPv4", context.DeadlineExceeded, "0.0.0.0:4433", types.ReasonCodeConnectionAddressUnusable},
		{"unspecified IPv6", context.DeadlineExceeded, "[::]:4433", types.ReasonCodeConnectionAddressUnusable},
		{"no port", context.DeadlineExceeded, "controller.example.com", types.ReasonCodeConnectionAddressUnusable},
		{"empty port", context.DeadlineExceeded, "controller.example.com:", types.ReasonCodeConnectionAddressUnusable},
		{"no host", context.DeadlineExceeded, ":4433", types.ReasonCodeConnectionAddressUnusable},
		{"port out of range", context.DeadlineExceeded, "controller.example.com:70000", types.ReasonCodeConnectionAddressUnusable},
		{"passthrough target", context.DeadlineExceeded, "passthrough:///" + testConnectAddress, types.ReasonCodeConnectionNoAnswer},
		{"name lookup", &net.DNSError{Err: "no such host"}, testConnectAddress, types.ReasonCodeConnectionNameLookupFailed},
		{"name lookup timeout", &net.DNSError{Err: "timeout", IsTimeout: true}, testConnectAddress, types.ReasonCodeConnectionNameLookupFailed},
		{"deadline", fmt.Errorf("dial: %w", context.DeadlineExceeded), testConnectAddress, types.ReasonCodeConnectionNoAnswer},
		{"handshake timeout", &quicgo.HandshakeTimeoutError{}, testConnectAddress, types.ReasonCodeConnectionNoAnswer},
		{"idle timeout", &quicgo.IdleTimeoutError{}, testConnectAddress, types.ReasonCodeConnectionNoAnswer},
		{"unknown authority", x509.UnknownAuthorityError{}, testConnectAddress, types.ReasonCodeConnectionCertificateUntrusted},
		{"certificate name", x509.HostnameError{Certificate: &x509.Certificate{}}, testConnectAddress, types.ReasonCodeConnectionCertificateName},
		{"certificate expired", x509.CertificateInvalidError{Reason: x509.Expired}, testConnectAddress, types.ReasonCodeConnectionCertificateExpired},
		{"certificate otherwise invalid", x509.CertificateInvalidError{Reason: x509.NotAuthorizedToSign}, testConnectAddress, types.ReasonCodeConnectionFailed},
		{"remote bad certificate", alert(42, true), testConnectAddress, types.ReasonCodeConnectionCertificateRefused},
		{"remote unknown authority", alert(48, true), testConnectAddress, types.ReasonCodeConnectionCertificateRefused},
		{"remote certificate required", alert(116, true), testConnectAddress, types.ReasonCodeConnectionCertificateRefused},
		{"remote alert about something else", alert(40, true), testConnectAddress, types.ReasonCodeConnectionFailed},
		{"local bad certificate alert", alert(42, false), testConnectAddress, types.ReasonCodeConnectionFailed},
		{"unauthenticated", status.Error(codes.Unauthenticated, "x"), testConnectAddress, types.ReasonCodeConnectionIdentityRefused},
		{"permission denied, wrapped", fmt.Errorf("open: %w", status.Error(codes.PermissionDenied, "x")), testConnectAddress, types.ReasonCodeConnectionIdentityRefused},
		{"unavailable status", status.Error(codes.Unavailable, "x"), testConnectAddress, types.ReasonCodeConnectionFailed},
		{"a remote error that names a socket error", &quicgo.TransportError{Remote: true, ErrorCode: quicgo.InternalError, ErrorMessage: "x: " + refusedErrnos[0].Error()}, testConnectAddress, types.ReasonCodeConnectionFailed},
		{"anything else", errors.New("something else"), testConnectAddress, types.ReasonCodeConnectionFailed},
	}
	for _, class := range []struct {
		code   string
		errnos []error
	}{
		{types.ReasonCodeConnectionRefused, refusedErrnos},
		{types.ReasonCodeConnectionNetworkUnreachable, unreachableErrnos},
		{types.ReasonCodeConnectionBlockedOnDevice, blockedErrnos},
	} {
		for _, errno := range class.errnos {
			typed := &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", errno)}
			cases = append(cases, []struct {
				name    string
				err     error
				address string
				want    string
			}{
				{"typed " + errno.Error(), typed, testConnectAddress, class.code},
				{"from QUIC " + errno.Error(), socketErrorFromQUIC(errno), testConnectAddress, class.code},
			}...)
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, classifyConnectFailure(tc.err, tc.address))
		})
	}
}

// connectFailures collects what WithOnConnectFailure was told.
type connectFailures struct {
	mu   sync.Mutex
	list []string
}

func (f *connectFailures) add(code, address string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list = append(f.list, code+" "+address)
}

func (f *connectFailures) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.list...)
}

func (f *connectFailures) wait(t *testing.T, n int) []string {
	t.Helper()
	require.Eventually(t, func() bool { return len(f.all()) >= n }, 60*time.Second, 10*time.Millisecond,
		"connect failures: %v", f.all())
	return f.all()
}

// startReportingClient starts a client against addr in the background. The client
// is stopped when the test ends.
func startReportingClient(t *testing.T, addr string, clientTLS *tls.Config, opts ...option) (*Provider, *connectFailures) {
	t.Helper()
	failures := &connectFailures{}
	client := New(ModeClient, append([]option{
		WithOnConnectFailure(failures.add),
		withBackoff(&backoff{initial: 50 * time.Millisecond, max: 200 * time.Millisecond, multiplier: 2}),
		// Ends an unanswered dial before gRPC's own connect timeout.
		withQUICConfig(&quicgo.Config{HandshakeIdleTimeout: 2 * time.Second, MaxIdleTimeout: 3 * time.Second, KeepAlivePeriod: 200 * time.Millisecond}),
	}, opts...)...)
	require.NoError(t, client.Initialize(context.Background(), map[string]interface{}{
		"mode": "client", "addr": addr, "tls_config": clientTLS, "steward_id": "steward-report",
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Start(context.Background())
	}()
	t.Cleanup(func() {
		_ = client.Stop(context.Background())
		<-done
	})
	// Start sets the context that Stop cancels.
	require.Eventually(t, func() bool {
		client.mu.RLock()
		defer client.mu.RUnlock()
		return client.cancel != nil
	}, 30*time.Second, time.Millisecond)
	return client, failures
}

// silentAddr returns the address of a UDP socket that never answers.
func silentAddr(t *testing.T) string {
	t.Helper()
	conn, addr := holdUnusedUDPAddr(t)
	t.Cleanup(func() { _ = conn.Close() })
	return addr
}

// serverWithCertificate starts a server whose certificate is issued as config
// says. Its TLS config is built by hand: the helper refuses an expired one.
func serverWithCertificate(t *testing.T, tc *testCA, config *cfgcert.ServerCertConfig) string {
	t.Helper()
	issued, err := tc.ca.GenerateServerCertificate(config)
	require.NoError(t, err)
	pair, err := tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
	require.NoError(t, err)
	serverTLS := tc.serverTLSConfig(t)
	serverTLS.Certificates = []tls.Certificate{pair}
	serverTLS.GetCertificate = nil
	return startAdmissionServer(t, serverTLS, nil)
}

func TestOnConnectFailure_RealDials(t *testing.T) {
	ca, otherCA := newTestCA(t), newTestCA(t)
	clientTLS := ca.clientTLSConfig(t, "steward-report")
	foreignClientTLS := otherCA.clientTLSConfig(t, "steward-report")
	foreignClientTLS.RootCAs = clientTLS.RootCAs

	silent := silentAddr(t)
	_, silentPort, err := net.SplitHostPort(silent)
	require.NoError(t, err)

	cases := []struct {
		name      string
		address   func(t *testing.T) string
		clientTLS *tls.Config
		want      string
	}{
		{"never answers", func(*testing.T) string { return silent }, clientTLS, types.ReasonCodeConnectionNoAnswer},
		{"unspecified address", func(*testing.T) string { return "0.0.0.0:" + silentPort }, clientTLS, types.ReasonCodeConnectionAddressUnusable},
		{"name that does not resolve", func(*testing.T) string { return "controller.invalid:4433" }, clientTLS, types.ReasonCodeConnectionNameLookupFailed},
		{"server from another CA", func(t *testing.T) string {
			return startAdmissionServer(t, otherCA.serverTLSConfig(t), nil)
		}, clientTLS, types.ReasonCodeConnectionCertificateUntrusted},
		{"server certificate for another name", func(t *testing.T) string {
			// The client verifies the name localhost, which this certificate lacks.
			return serverWithCertificate(t, ca, &cfgcert.ServerCertConfig{
				CommonName: "other.example", DNSNames: []string{"other.example"}, ValidityDays: 1, KeySize: 2048})
		}, clientTLS, types.ReasonCodeConnectionCertificateName},
		{"expired server certificate", func(t *testing.T) string {
			return serverWithCertificate(t, ca, &cfgcert.ServerCertConfig{
				CommonName: "localhost", DNSNames: []string{"localhost"}, ValidityDays: -1, KeySize: 2048})
		}, clientTLS, types.ReasonCodeConnectionCertificateExpired},
		{"server refuses the client certificate", func(t *testing.T) string {
			return startAdmissionServer(t, ca.serverTLSConfig(t), nil)
		}, foreignClientTLS, types.ReasonCodeConnectionCertificateRefused},
		{"server refuses the identity", func(t *testing.T) string {
			return startAdmissionServer(t, ca.serverTLSConfig(t), rejectAll{})
		}, clientTLS, types.ReasonCodeConnectionIdentityRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := tc.address(t)
			_, failures := startReportingClient(t, addr, tc.clientTLS)
			assert.Equal(t, tc.want+" "+addr, failures.wait(t, 1)[0])
		})
	}
}

// A dial that the caller's context ends is a failure to answer.
func TestClassifyConnectFailure_DialEndedByItsContext(t *testing.T) {
	_, clientTLS := newTestTLSConfigs(t, "steward-report")
	addr := silentAddr(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := quictransport.Dial(ctx, addr, clientTLS, nil)
	require.Error(t, err)
	t.Logf("%T: %v", err, err)
	assert.Equal(t, types.ReasonCodeConnectionNoAnswer, classifyConnectFailure(err, addr))
}

func TestOnConnectFailure_ReconnectLoop(t *testing.T) {
	ca := newTestCA(t)
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode": "server", "addr": "127.0.0.1:0", "tls_config": ca.serverTLSConfig(t), "registry": registry.NewRegistry(),
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)

	// Start is called here and not in the background: the address changes below,
	// after Start has returned.
	failures := &connectFailures{}
	client := newTestClient(t, server.ListenAddr(), ca.clientTLSConfig(t, "steward-report"), "steward-report")
	WithOnConnectFailure(failures.add)(client)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	assert.Empty(t, failures.all(), "a connection that succeeds reports nothing")

	opened, silent := client.addr, silentAddr(t)
	SetAddrUnderSendMu(client, silent)
	server.ForceStop()

	got := failures.wait(t, 3)
	assert.Equal(t, types.ReasonCodeConnectionFailed+" "+opened, got[0],
		"the server ended the stream before it sent anything")
	for _, failure := range got[1:] {
		assert.Equal(t, types.ReasonCodeConnectionNoAnswer+" "+silent, failure)
	}

	require.NoError(t, client.Stop(context.Background()))
	count := len(failures.all())
	time.Sleep(3 * time.Second)
	assert.Len(t, failures.all(), count, "nothing is reported after Stop")
}

func TestOnConnectFailure_NotForADialThatStopEnds(t *testing.T) {
	_, clientTLS := newTestTLSConfigs(t, "steward-report")
	client, failures := startReportingClient(t, silentAddr(t), clientTLS)
	require.Eventually(t, func() bool {
		client.sendMu.Lock()
		defer client.sendMu.Unlock()
		return len(client.dials) == 1
	}, 30*time.Second, time.Millisecond)

	require.NoError(t, client.Stop(context.Background()))
	time.Sleep(3 * time.Second)
	assert.Empty(t, failures.all())
}

// A refusal of the identity after a fresh registration (no admission window)
// reaches the callback.
func TestOnConnectFailure_IdentityRefusedWithAndWithoutAdmissionWindow(t *testing.T) {
	for name, window := range map[string]time.Duration{"fresh registration": 0, "stored identity": 30 * time.Second} {
		t.Run(name, func(t *testing.T) {
			serverTLS, clientTLS := newTestTLSConfigs(t, "steward-report")
			addr := startAdmissionServer(t, serverTLS, rejectAll{})
			_, failures := startReportingClient(t, addr, clientTLS,
				func(p *Provider) { p.admissionWindow = window })
			assert.Equal(t, types.ReasonCodeConnectionIdentityRefused+" "+addr, failures.wait(t, 1)[0])
		})
	}
}

func TestReportRefusedStream(t *testing.T) {
	refusal := status.Error(codes.PermissionDenied, "not approved")
	for name, tc := range map[string]struct {
		received bool
		err      error
		want     []string
	}{
		"refusal on the first receive": {false, refusal, []string{types.ReasonCodeConnectionIdentityRefused + " " + testConnectAddress}},
		"refusal after a message":      {true, refusal, nil},
		"end before any message":       {false, status.Error(codes.Unavailable, "approval check failed"), []string{types.ReasonCodeConnectionFailed + " " + testConnectAddress}},
		"loss after a message":         {true, status.Error(codes.Unavailable, "transport is closing"), nil},
	} {
		t.Run(name, func(t *testing.T) {
			failures := &connectFailures{}
			p := New(ModeClient, WithOnConnectFailure(failures.add))
			p.ctx = context.Background()
			p.reportRefusedStream(&dialAttempt{addr: testConnectAddress}, tc.received, tc.err)
			assert.Equal(t, tc.want, failures.all())
		})
	}
}
