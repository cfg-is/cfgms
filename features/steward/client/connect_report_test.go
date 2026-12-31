// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
)

const reportStewardID = "steward-connect-report"

// receivedReport is one request the report server got.
type receivedReport struct {
	clientCN string
	method   string
	path     string
	body     connectReport
	at       time.Time
}

// reportServer is an HTTPS controller endpoint that verifies a client
// certificate of its CA when one is given.
type reportServer struct {
	url     string
	certDir string
	ca      *cert.CA
	caPEM   []byte

	mu       sync.Mutex
	status   int
	answer   string
	location string
	got      []receivedReport
}

const (
	answerRecorded    = `{"data":{"recorded":true}}`
	answerNotRecorded = `{"data":{"recorded":false}}`
)

func newReportCA(t *testing.T) (*cert.CA, []byte) {
	t.Helper()
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "CFGMS Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	return ca, caPEM
}

func reportServerPair(t *testing.T, ca *cert.CA) tls.Certificate {
	t.Helper()
	issued, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	pair, err := tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
	require.NoError(t, err)
	return pair
}

func newReportServer(t *testing.T) *reportServer {
	t.Helper()
	ca, caPEM := newReportCA(t)
	s := &reportServer{ca: ca, caPEM: caPEM, certDir: t.TempDir(), status: http.StatusOK, answer: answerRecorded}

	issued, err := ca.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: reportStewardID, ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	for name, data := range map[string][]byte{"ca.crt": caPEM, "client.crt": issued.CertificatePEM, "client.key": issued.PrivateKeyPEM} {
		require.NoError(t, os.WriteFile(filepath.Join(s.certDir, name), data, 0o600))
	}

	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{reportServerPair(t, ca)},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

func (s *reportServer) serve(w http.ResponseWriter, r *http.Request) {
	got := receivedReport{method: r.Method, path: r.URL.Path, at: time.Now()}
	if len(r.TLS.PeerCertificates) > 0 {
		got.clientCN = r.TLS.PeerCertificates[0].Subject.CommonName
	}
	if err := json.NewDecoder(r.Body).Decode(&got.body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.got = append(s.got, got)
	status, answer := s.status, s.answer
	if s.location != "" {
		w.Header().Set("Location", s.location)
	}
	s.mu.Unlock()
	w.WriteHeader(status)
	_, _ = io.WriteString(w, answer)
}

func (s *reportServer) respond(status int, answer string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.answer = status, answer
}

func (s *reportServer) redirect(to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.location = http.StatusTemporaryRedirect, to
}

func (s *reportServer) reports() []receivedReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]receivedReport(nil), s.got...)
}

func (s *reportServer) wait(t *testing.T, n int) []receivedReport {
	t.Helper()
	require.Eventually(t, func() bool { return len(s.reports()) >= n }, 60*time.Second, 10*time.Millisecond)
	return s.reports()
}

// client returns a steward client that holds the certificate the server's CA
// issued, with the report interval shortened.
func (s *reportServer) client(t *testing.T, baseURL string, interval time.Duration) (*TransportClient, *recordingLogger) {
	t.Helper()
	logger := newRecordingLogger()
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL: "127.0.0.1:1", ControllerHTTPSBaseURL: baseURL, TLSCertPath: s.certDir, Logger: logger})
	require.NoError(t, err)
	c.connectReports.interval = interval
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c, logger
}

func ended(r *connectReporter) bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// connectInBackground connects c to a controller it cannot reach. The test ends
// the client, and with it the connect, when it is over.
func connectInBackground(t *testing.T, c *TransportClient) {
	t.Helper()
	c.SetStewardID(reportStewardID)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The connect fails when the client is disconnected.
		if err := c.Connect(context.Background()); err != nil {
			t.Logf("connect ended: %v", err)
		}
	}()
	t.Cleanup(func() {
		// Disconnect stops the provider only when Connect has created it.
		require.Eventually(t, func() bool {
			_ = c.Disconnect(context.Background())
			select {
			case <-done:
				return true
			default:
				return false
			}
		}, 60*time.Second, 100*time.Millisecond)
	})
}

// The steward's own connection to an address that never answers is reported to
// the controller over HTTPS with the steward's certificate.
func TestConnectReport_AddressThatNeverAnswers(t *testing.T) {
	s := newReportServer(t)
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })

	c, err := NewTransportClient(&TransportConfig{
		ControllerURL: silent.LocalAddr().String(), ControllerHTTPSBaseURL: s.url,
		TLSCertPath: s.certDir, Logger: newTestLogger(t)})
	require.NoError(t, err)
	connectInBackground(t, c)

	got := s.wait(t, 1)[0]
	assert.Equal(t, http.MethodPost, got.method)
	assert.Equal(t, "/api/v1/public/steward-connection-report", got.path)
	assert.Equal(t, reportStewardID, got.clientCN)
	assert.Equal(t, connectReport{Code: cpTypes.ReasonCodeConnectionNoAnswer, Address: silent.LocalAddr().String()}, got.body)
}

func TestConnectReport_ReportOnlyLink(t *testing.T) {
	s := newReportServer(t)
	otherCA, _ := newReportCA(t)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{reportServerPair(t, otherCA)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    x509.NewCertPool(),
		NextProtos:   []string{quictransport.ALPNProtocol},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := quictransport.Listen("127.0.0.1:0", serverTLS, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	c, err := NewTransportClient(&TransportConfig{
		ReportOnly: true, ControllerURL: ln.Addr().String(), ControllerHTTPSBaseURL: s.url,
		TLSCertPath: s.certDir, Logger: newTestLogger(t)})
	require.NoError(t, err)
	connectInBackground(t, c)

	got := s.wait(t, 1)[0]
	assert.Equal(t, reportStewardID, got.clientCN)
	assert.Equal(t, cpTypes.ReasonCodeConnectionCertificateUntrusted, got.body.Code)
}

func TestConnectReport_ControllerEndsReporting(t *testing.T) {
	s := newReportServer(t)
	s.respond(http.StatusOK, answerNotRecorded)
	c, _ := s.client(t, s.url, time.Millisecond)

	c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")
	require.Eventually(t, func() bool { return ended(c.connectReports) }, 60*time.Second, 10*time.Millisecond)

	c.connectReports.report(cpTypes.ReasonCodeConnectionFailed, "controller.example.com:4433")
	assert.Nil(t, c.connectReports.take(), "no more reports from this client")
	assert.Len(t, s.reports(), 1)
}

// A controller that refuses the caller, or has no such route, is asked again only after
// a longer pause; other failures wait for the interval.
func TestConnectReport_PauseAfterARefusal(t *testing.T) {
	s := newReportServer(t)
	c, _ := s.client(t, s.url, time.Millisecond)
	for status, want := range map[int]time.Duration{
		http.StatusForbidden:           time.Hour,
		http.StatusNotFound:            10 * time.Minute,
		http.StatusTooManyRequests:     time.Millisecond,
		http.StatusInternalServerError: time.Millisecond,
	} {
		s.respond(status, "")
		pause, end := c.connectReports.deliver(connectReport{Code: cpTypes.ReasonCodeConnectionNoAnswer})
		assert.Equal(t, want, pause, "status %d", status)
		assert.False(t, end, "status %d", status)
	}
}

// A steward whose identity was refused disconnects right after the failed attempt; its
// report still reaches the controller.
func TestConnectReport_SentWhenDisconnectFollowsAtOnce(t *testing.T) {
	s := newReportServer(t)
	c, _ := s.client(t, s.url, time.Hour)

	c.connectReports.report(cpTypes.ReasonCodeConnectionIdentityRefused, "controller.example.com:4433")
	require.NoError(t, c.Disconnect(context.Background()))

	assert.True(t, ended(c.connectReports))
	got := s.reports()
	require.Len(t, got, 1)
	assert.Equal(t, cpTypes.ReasonCodeConnectionIdentityRefused, got[0].body.Code)
}

func TestConnectReport_RedirectIsNotFollowed(t *testing.T) {
	target := newReportServer(t)
	s := newReportServer(t)
	s.redirect(target.url)
	c, _ := s.client(t, s.url, time.Millisecond)

	_, end, err := c.connectReports.send(s.url+connectReportPath, connectReport{Code: cpTypes.ReasonCodeConnectionNoAnswer})
	assert.ErrorContains(t, err, "status 307")
	assert.False(t, end)
	assert.Empty(t, target.reports())
}

// A report the controller could not take is dropped: the next failure sends a
// new one, and a warning is logged when the outcome changes.
func TestConnectReport_FailedReportIsDropped(t *testing.T) {
	s := newReportServer(t)
	c, logger := s.client(t, s.url, time.Millisecond)
	warnings := func() []string { return logger.with("could not report the connection failure") }

	sent := 0
	send := func(status int, answer string) {
		s.respond(status, answer)
		c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")
		sent++
		s.wait(t, sent)
	}
	send(http.StatusServiceUnavailable, "")
	send(http.StatusServiceUnavailable, "")
	send(http.StatusTooManyRequests, "")
	send(http.StatusOK, "not json")
	send(http.StatusOK, `{"data":{}}`)
	send(http.StatusOK, answerRecorded)
	send(http.StatusServiceUnavailable, "")
	// One more, so that the last outcome is logged.
	send(http.StatusOK, answerRecorded)

	// 503 once, 429, the unreadable answers once, and 503 again after a success.
	assert.Len(t, warnings(), 4, "%v", warnings())
}

func TestConnectReport_OnePerIntervalAndTheLatestWins(t *testing.T) {
	s := newReportServer(t)
	const interval = 3 * time.Second
	c, _ := s.client(t, s.url, interval)

	c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "first:1")
	first := s.wait(t, 1)[0]
	assert.Equal(t, "first:1", first.body.Address)

	c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "second:1")
	c.connectReports.report(cpTypes.ReasonCodeConnectionRefused, "third:1")
	got := s.wait(t, 2)
	// The interval is counted between the starts of two requests. The arrival
	// times differ by that and by the change in the time a request takes to arrive.
	assert.GreaterOrEqual(t, got[1].at.Sub(first.at), interval-time.Second)
	assert.Equal(t, connectReport{Code: cpTypes.ReasonCodeConnectionRefused, Address: "third:1"}, got[1].body)

	time.Sleep(interval + time.Second)
	assert.Len(t, s.reports(), 2)
}

func TestConnectReport_DisconnectEndsTheReporter(t *testing.T) {
	s := newReportServer(t)
	c, logger := s.client(t, s.url, time.Hour)

	c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")
	s.wait(t, 1)
	// This one waits for the interval, which Disconnect cuts short.
	c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")

	require.NoError(t, c.Disconnect(context.Background()))
	assert.True(t, ended(c.connectReports))
	c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")
	assert.Len(t, s.reports(), 1)
	assert.Empty(t, logger.with("could not report"))
}

// A controller that accepts the connection and never answers does not hold up the
// caller of report, and Disconnect ends the report after its grace.
func TestConnectReport_ControllerThatDoesNotAnswer(t *testing.T) {
	s := newReportServer(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	c, _ := s.client(t, "https://"+listener.Addr().String(), time.Millisecond)
	c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")
	select {
	case conn := <-accepted:
		t.Cleanup(func() { _ = conn.Close() })
	case <-time.After(30 * time.Second):
		t.Fatal("no report connection")
	}
	c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Disconnect(context.Background())
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Disconnect waits for the report")
	}
	assert.True(t, ended(c.connectReports))
}

func TestConnectReport_NothingIsSentWithoutAnHTTPSBase(t *testing.T) {
	s := newReportServer(t)
	for name, base := range map[string]string{"none": "", "http": "http://127.0.0.1:1"} {
		t.Run(name, func(t *testing.T) {
			c, logger := s.client(t, base, time.Millisecond)
			c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")
			require.Eventually(t, func() bool { return ended(c.connectReports) }, 60*time.Second, 10*time.Millisecond)
			c.connectReports.report(cpTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")
			assert.Len(t, logger.with("connection failures are not reported"), 1)
		})
	}
	assert.Empty(t, s.reports())
}
