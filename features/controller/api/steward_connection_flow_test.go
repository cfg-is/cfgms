// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api_test

// A steward that registered and cannot open its control connection, shown by the
// controller from the steward's own report until it connects. Real: a whole controller
// (features/controller/server) with flatfile and SQLite storage and certificates made
// at test time, a steward TransportClient registered over HTTPS, its gRPC-over-QUIC
// connect attempts and HTTPS reports, and GET /api/v1/stewards[/{id}] read over HTTPS
// with the admin bundle that controller --init wrote. The only fault is in the network
// (a UDP relay that drops datagrams) or in the controller's own configuration.
// Runs in the features/controller/api test binary (Linux and Windows).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	controllerConfig "github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/server"
	stewardregistration "github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	// connectionFlowLimit bounds each wait. The first report of an unanswered port
	// takes about 20 s (the connect timeout of one attempt) and the next attempt
	// follows after a backoff.
	connectionFlowLimit = 2 * time.Minute

	connectionFlowTenant    = "connection-flow"
	connectionFlowComponent = "control_connection"
)

// connectionFlowAPI reads one controller's steward routes as its first administrator.
type connectionFlowAPI struct {
	base string
	http *http.Client
}

// newConnectionFlowAPI reads the controller at base with the admin bundle at bundlePath.
func newConnectionFlowAPI(t *testing.T, base, bundlePath string) connectionFlowAPI {
	t.Helper()
	b, err := bundle.Read(bundlePath)
	require.NoError(t, err)
	pair, err := tls.X509KeyPair([]byte(b.CertPEM), []byte(b.KeyPEM))
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(b.CAPEM)))
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      roots,
		Certificates: []tls.Certificate{pair},
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return connectionFlowAPI{base: base, http: &http.Client{Transport: transport, Timeout: connectionFlowLimit}}
}

func (a connectionFlowAPI) get(t *testing.T, path string, data any) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, a.base+path, nil)
	require.NoError(t, err)
	resp, err := a.http.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode, path)
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&struct {
		Data any `json:"data"`
	}{Data: data}))
}

// steward returns stewardID as the list and the detail route show it.
func (a connectionFlowAPI) steward(t *testing.T, stewardID string) map[string]controllerapi.StewardInfo {
	t.Helper()
	var detail controllerapi.StewardInfo
	a.get(t, "/api/v1/stewards/"+stewardID, &detail)
	var rows []controllerapi.StewardInfo
	a.get(t, "/api/v1/stewards", &rows)
	for _, row := range rows {
		if row.ID == stewardID {
			return map[string]controllerapi.StewardInfo{"list": row, "detail": detail}
		}
	}
	require.Failf(t, "steward not listed", "%s", stewardID)
	return nil
}

// waitSteward polls until both routes show a steward that satisfies cond.
func (a connectionFlowAPI) waitSteward(t *testing.T, stewardID, what string, cond func(controllerapi.StewardInfo) bool) map[string]controllerapi.StewardInfo {
	t.Helper()
	deadline := time.Now().Add(connectionFlowLimit)
	for {
		shown := a.steward(t, stewardID)
		if cond(shown["list"]) && cond(shown["detail"]) {
			return shown
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %s; last shown: %+v", what, connectionFlowLimit, shown)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// controlReasons returns the health reasons of the control connection.
func controlReasons(info controllerapi.StewardInfo) []controllerapi.HealthReasonInfo {
	var out []controllerapi.HealthReasonInfo
	for _, reason := range info.HealthReasons {
		if reason.Component == connectionFlowComponent {
			out = append(out, reason)
		}
	}
	return out
}

func reportedCode(code string) func(controllerapi.StewardInfo) bool {
	return func(info controllerapi.StewardInfo) bool {
		reasons := controlReasons(info)
		return len(reasons) == 1 && reasons[0].Code == code
	}
}

// assertNotYetReported proves the registered steward is shown as never connected with no
// report from it.
func (a connectionFlowAPI) assertNotYetReported(t *testing.T, stewardID string) {
	t.Helper()
	for route, got := range a.steward(t, stewardID) {
		assert.Equal(t, "registered", got.Status, route)
		reasons := controlReasons(got)
		if assert.Len(t, reasons, 1, route) {
			assert.Equal(t, "connection.unknown", reasons[0].Code, route)
		}
		if assert.NotNil(t, got.NeverConnected, route) {
			assert.False(t, got.NeverConnected.RegisteredAt.IsZero(), route)
			assert.GreaterOrEqual(t, got.NeverConnected.WaitingSeconds, int64(0), route)
			assert.Nil(t, got.NeverConnected.LastAttemptAt, route)
		}
	}
}

// waitReported waits for the report of code and checks what both routes show of it:
// the message names address and the attempt is not older than since.
func (a connectionFlowAPI) waitReported(t *testing.T, stewardID, code, address string, since time.Time) map[string]controllerapi.StewardInfo {
	t.Helper()
	shown := a.waitSteward(t, stewardID, "the report of "+code, reportedCode(code))
	for route, got := range shown {
		assert.Equal(t, "registered", got.Status, route)
		assert.Contains(t, controlReasons(got)[0].Message, address, route)
		require.NotNil(t, got.NeverConnected, route)
		require.NotNil(t, got.NeverConnected.LastAttemptAt, route)
		assert.False(t, got.NeverConnected.LastAttemptAt.Before(since), "%s: %s is before %s", route, got.NeverConnected.LastAttemptAt, since)
		assert.False(t, got.NeverConnected.LastAttemptAt.After(time.Now()), route)
	}
	return shown
}

// waitConnected waits until nothing of the never-connected state is shown and the
// durable record no longer waits for the steward's first connection.
func (a connectionFlowAPI) waitConnected(t *testing.T, stewardID string, driver *controllerapi.LauncherRolloutDriver) {
	t.Helper()
	shown := a.waitSteward(t, stewardID, "the end of the never-connected state", func(info controllerapi.StewardInfo) bool {
		_, durable := driver.StewardStatuses(stewardID)
		return info.NeverConnected == nil && len(controlReasons(info)) == 0 && durable == "active"
	})
	for route, got := range shown {
		assert.Equal(t, "active", got.Status, route)
	}
	assert.True(t, driver.StewardConnected(stewardID))
}

// connectingSteward is a steward whose Connect runs in the background, as the steward
// process's does: it retries until it succeeds or the steward stops.
type connectingSteward struct {
	// result receives the return of Connect.
	result chan error
	// stop ends Connect and the client; it is safe to call again.
	stop func()
}

func startConnecting(t *testing.T, base, transportAddr string, reg *stewardregistration.RegistrationResponse) connectingSteward {
	t.Helper()
	c := newFlowStewardClient(t, base, transportAddr, reg)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		result <- c.Connect(ctx)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-ended
			disconnectCtx, done := context.WithTimeout(context.Background(), connectionFlowLimit)
			defer done()
			_ = c.Disconnect(disconnectCtx)
		})
	}
	t.Cleanup(stop)
	return connectingSteward{result: result, stop: stop}
}

func (s connectingSteward) waitConnect(t *testing.T) {
	t.Helper()
	select {
	case err := <-s.result:
		require.NoError(t, err, "steward Connect")
	case <-time.After(connectionFlowLimit):
		t.Fatalf("steward Connect did not return within %s", connectionFlowLimit)
	}
}

// startConnectionFlow starts a controller with a tenant and registers a steward in it.
// The returned configuration is the running controller's.
func startConnectionFlow(t *testing.T, adjust ...func(*controllerConfig.Config)) (*flowController, *controllerConfig.Config, connectionFlowAPI, *stewardregistration.RegistrationResponse) {
	t.Helper()
	var cfg *controllerConfig.Config
	ctrl := startFlowControllerLogged(t, logging.NewNoopLogger(), flowAnyHTTPPort,
		append(adjust, func(c *controllerConfig.Config) { cfg = c })...)
	ctrl.createTenant(t, connectionFlowTenant)
	return ctrl, cfg, newConnectionFlowAPI(t, ctrl.base, cfg.AdminBundlePath), ctrl.registerFlowSteward(t, connectionFlowTenant)
}

// startSecondNode builds another controller on the durable storage and CA of the one
// cfg configures, serves its HTTPS API and returns it. Its transport is not started: the
// transport providers are one per process, and no steward connects to this node.
func startSecondNode(t *testing.T, cfg *controllerConfig.Config) connectionFlowAPI {
	t.Helper()
	second := *cfg
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	second.ListenAddr = free.Addr().String()
	require.NoError(t, free.Close())
	metrics, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = metrics.Close() })
	second.MetricsListenAddr = metrics.Addr().String()

	node, err := server.New(&second, logging.NewNoopLogger())
	require.NoError(t, err, "second controller server.New")
	t.Cleanup(func() { _ = node.Stop() })
	node.GetAPIServer().SetMetricsListener(metrics)
	// Start returns with the listener bound; node.Stop stops it.
	require.NoError(t, node.GetAPIServer().Start(), "second controller API Start")
	return newConnectionFlowAPI(t, "https://"+second.ListenAddr, cfg.AdminBundlePath)
}

// A firewall drops the transport port while HTTPS works, and is then corrected.
func TestStewardConnectionFlow_PortDoesNotAnswer(t *testing.T) {
	t.Parallel()
	ctrl, cfg, admin, reg := startConnectionFlow(t)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	relay := startFlowRelay(t, reg.TransportAddress)
	relay.dropAll(true)
	admin.assertNotYetReported(t, reg.StewardID)

	started := time.Now()
	steward := startConnecting(t, ctrl.base, relay.addr(), reg)
	shown := admin.waitReported(t, reg.StewardID, "connection.no_answer", relay.addr(), started)

	// A node that the steward never talked to shows the same from the durable record.
	// The steward keeps failing and reporting, so both are read until they agree on
	// the last attempt.
	second := startSecondNode(t, cfg)
	deadline := time.Now().Add(connectionFlowLimit)
	for {
		first, other := admin.steward(t, reg.StewardID), second.steward(t, reg.StewardID)
		if reportedCode("connection.no_answer")(other["detail"]) && other["detail"].NeverConnected != nil &&
			other["detail"].NeverConnected.LastAttemptAt != nil &&
			other["detail"].NeverConnected.LastAttemptAt.Equal(*first["detail"].NeverConnected.LastAttemptAt) {
			for _, route := range []string{"list", "detail"} {
				assert.Equal(t, controlReasons(shown[route]), controlReasons(other[route]), route)
				require.NotNil(t, other[route].NeverConnected, route)
				require.NotNil(t, other[route].NeverConnected.LastAttemptAt, route)
			}
			break
		}
		require.False(t, time.Now().After(deadline), "the second node did not show the first node's state: %+v", other)
		time.Sleep(100 * time.Millisecond)
	}

	relay.dropAll(false)
	steward.waitConnect(t)
	admin.waitConnected(t, reg.StewardID, driver)
}

// The controller advertises a name that does not resolve. The same identity connects
// once it dials the right address.
func TestStewardConnectionFlow_WrongAdvertisedAddress(t *testing.T) {
	t.Parallel()
	var port string
	ctrl, _, admin, reg := startConnectionFlow(t, func(cfg *controllerConfig.Config) {
		var err error
		_, port, err = net.SplitHostPort(cfg.Transport.ListenAddr)
		require.NoError(t, err)
		// The external address is advertised for a wildcard bind only.
		cfg.Transport.ListenAddr = net.JoinHostPort("0.0.0.0", port)
		cfg.Transport.ExternalAddress = "controller.invalid"
	})
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	require.Equal(t, "controller.invalid:"+port, reg.TransportAddress, "the registration response carries the advertised address")
	admin.assertNotYetReported(t, reg.StewardID)

	started := time.Now()
	wrong := startConnecting(t, ctrl.base, reg.TransportAddress, reg)
	admin.waitReported(t, reg.StewardID, "connection.name_lookup_failed", reg.TransportAddress, started)
	wrong.stop()

	right := startConnecting(t, ctrl.base, net.JoinHostPort("127.0.0.1", port), reg)
	right.waitConnect(t)
	admin.waitConnected(t, reg.StewardID, driver)
}
