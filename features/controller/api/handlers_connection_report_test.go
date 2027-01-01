// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const connectionReportRoute = "/api/v1/public/steward-connection-report"

type connectionReportFixture struct {
	server  *Server
	certMgr *cert.Manager
	store   business.StewardStore
}

func newConnectionReportFixture(t *testing.T) connectionReportFixture {
	t.Helper()
	server, certMgr := setupCertTestServer(t)
	seedTenantTree(t, server)
	return connectionReportFixture{server: server, certMgr: certMgr, store: wireSharedStewardStore(t, server)}
}

// clientCertificate issues a steward's client certificate and returns it with its serial.
func clientCertificate(t *testing.T, certMgr *cert.Manager, stewardID string) (*x509.Certificate, string) {
	t.Helper()
	issued := issueTestClientCert(t, certMgr, &cert.ClientCertConfig{
		CommonName:   stewardID,
		Organization: "Test CFGMS",
		ClientID:     stewardID,
		ValidityDays: 365,
	})
	parsed, err := cert.ParseCertificateFromPEM(issued.CertificatePEM)
	require.NoError(t, err)
	return parsed, issued.SerialNumber
}

// postConnectionReport posts body with peer as the TLS client certificate; nil sends none.
func postConnectionReport(server *Server, peer *x509.Certificate, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, connectionReportRoute, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if peer != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}
	}
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

func assertRecorded(t *testing.T, rec *httptest.ResponseRecorder, want bool) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data struct {
			Recorded *bool `json:"recorded"`
		} `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.NotNil(t, resp.Data.Recorded)
	assert.Equal(t, want, *resp.Data.Recorded)
}

func storedReasons(t *testing.T, st business.StewardStore, id string) []business.HealthReasonRecord {
	t.Helper()
	rec, err := st.GetSteward(context.Background(), id)
	require.NoError(t, err)
	return rec.HealthReasons
}

// assertReportedOnEveryRoute checks that each route shows the stored failure and nothing else.
func assertReportedOnEveryRoute(t *testing.T, server *Server, st business.StewardStore, key, id string) {
	t.Helper()
	reasons := storedReasons(t, st, id)
	require.Len(t, reasons, 1)
	want := []HealthReasonInfo{{Component: "control_connection", Code: reasons[0].Code, Message: reasons[0].Message}}

	shown := stewardOnEveryRoute(t, server, key, id)
	require.Len(t, shown, 5, "every route lists the steward")
	for route, got := range shown {
		assert.Equal(t, want, got.HealthReasons, route)
		if !assert.NotNil(t, got.NeverConnected, route) || !assert.NotNil(t, got.NeverConnected.LastAttemptAt, route) {
			continue
		}
		assert.True(t, reasons[0].At.Equal(*got.NeverConnected.LastAttemptAt), route)
	}
}

func TestStewardConnectionReport_RecordedAndShown(t *testing.T) {
	t.Parallel()
	for name, attached := range map[string]bool{"registry entry": true, "peer node": false} {
		t.Run(name, func(t *testing.T) {
			f := newConnectionReportFixture(t)
			seedRegisteredSteward(t, f.server, f.store, "cr-one", "msp-a", attached)
			peer, _ := clientCertificate(t, f.certMgr, "cr-one")

			assertRecorded(t, postConnectionReport(f.server, peer,
				`{"code":"connection.no_answer","address":"controller.acme-corp.test:4433"}`), true)

			reasons := storedReasons(t, f.store, "cr-one")
			require.Len(t, reasons, 1)
			assert.Equal(t, "connection.no_answer", reasons[0].Code)
			assert.Contains(t, reasons[0].Message, "controller.acme-corp.test:4433")
			assertReportedOnEveryRoute(t, f.server, f.store, stewardReaderKey(t, f.server, "msp-a"), "cr-one")

			other := stewardReaderKey(t, f.server, "msp-b")
			assert.Empty(t, stewardOnEveryRoute(t, f.server, other, "cr-one"))
		})
	}
}

func TestStewardConnectionReport_SubjectIsTheCertificate(t *testing.T) {
	t.Parallel()
	f := newConnectionReportFixture(t)
	seedRegisteredSteward(t, f.server, f.store, "cr-caller", "msp-a", true)
	seedRegisteredSteward(t, f.server, f.store, "cr-victim", "msp-b", true)
	peer, _ := clientCertificate(t, f.certMgr, "cr-caller")

	assertRecorded(t, postConnectionReport(f.server, peer,
		`{"code":"connection.refused","steward_id":"cr-victim","id":"cr-victim","tenant_id":"msp-b"}`), true)

	assert.Len(t, storedReasons(t, f.store, "cr-caller"), 1)
	assert.Empty(t, storedReasons(t, f.store, "cr-victim"))
}

func TestStewardConnectionReport_CallerRefused(t *testing.T) {
	t.Parallel()
	f := newConnectionReportFixture(t)
	const body = `{"code":"connection.no_answer"}`

	assert.Equal(t, http.StatusForbidden, postConnectionReport(f.server, nil, body).Code, "no certificate")

	unknown, _ := clientCertificate(t, f.certMgr, "cr-unknown")
	assert.Equal(t, http.StatusForbidden, postConnectionReport(f.server, unknown, body).Code, "never registered")

	seedRegisteredSteward(t, f.server, f.store, "cr-revoked", "msp-a", true)
	revoked, serial := clientCertificate(t, f.certMgr, "cr-revoked")
	require.NoError(t, f.certMgr.Revoke(serial))
	assert.Equal(t, http.StatusForbidden, postConnectionReport(f.server, revoked, body).Code, "revoked certificate")
	assert.Empty(t, storedReasons(t, f.store, "cr-revoked"))

	seedRegisteredSteward(t, f.server, f.store, "cr-gone", "msp-a", true)
	require.NoError(t, f.store.UpdateStewardStatus(context.Background(), "cr-gone", business.StewardStatusDeregistered))
	gone, _ := clientCertificate(t, f.certMgr, "cr-gone")
	assert.Equal(t, http.StatusForbidden, postConnectionReport(f.server, gone, body).Code, "deregistered")
	assert.Empty(t, storedReasons(t, f.store, "cr-gone"))

	// An operator certificate whose account name equals a steward ID is no steward.
	seedRegisteredSteward(t, f.server, f.store, "cr-named", "msp-a", true)
	for name, marker := range map[string]asn1.ObjectIdentifier{
		"admin":           cert.AdminMarkerOID,
		"payload signing": cert.PayloadSigningMarkerOID,
	} {
		operator, _ := clientCertificate(t, f.certMgr, "cr-named")
		operator.Extensions = append(operator.Extensions, pkix.Extension{Id: marker})
		assert.Equal(t, http.StatusForbidden, postConnectionReport(f.server, operator, body).Code, name)
	}
	assert.Empty(t, storedReasons(t, f.store, "cr-named"))
}

func TestStewardConnectionReport_Unavailable(t *testing.T) {
	t.Parallel()
	f := newConnectionReportFixture(t)
	seedRegisteredSteward(t, f.server, f.store, "cr-unavailable", "msp-a", true)
	peer, _ := clientCertificate(t, f.certMgr, "cr-unavailable")

	f.server.certManager = nil
	assert.Equal(t, http.StatusServiceUnavailable, postConnectionReport(f.server, peer, `{"code":"connection.no_answer"}`).Code,
		"without a certificate manager the certificate's revocation is unknown")
	f.server.controllerService = nil
	assert.Equal(t, http.StatusServiceUnavailable, postConnectionReport(f.server, peer, `{"code":"connection.no_answer"}`).Code)
	assert.Empty(t, storedReasons(t, f.store, "cr-unavailable"))
}

// A fault of the controller is not answered with 403, after which a steward sends no report
// for an hour. The other routes with the same authentication refuse the steward as before.
func TestStewardConnectionReport_ControllerFault(t *testing.T) {
	t.Parallel()
	for name, inject := range map[string]func(t *testing.T, f connectionReportFixture){
		"unreadable revocation list": func(t *testing.T, f connectionReportFixture) {
			// A directory in place of the file cannot be read on any platform.
			path := filepath.Join(f.certMgr.GetStoragePath(), "revocation.json")
			require.NoError(t, os.RemoveAll(path))
			require.NoError(t, os.Mkdir(path, 0o700))
		},
		"unreadable steward record": func(t *testing.T, f connectionReportFixture) {
			require.NoError(t, f.store.Close())
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newConnectionReportFixture(t)
			seedRegisteredSteward(t, f.server, f.store, "cr-fault", "msp-a", true)
			peer, _ := clientCertificate(t, f.certMgr, "cr-fault")
			inject(t, f)

			rec := postConnectionReport(f.server, peer, `{"code":"connection.no_answer"}`)
			assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "Steward certificate could not be checked")
			assert.NotContains(t, rec.Body.String(), "read steward record")
			assert.NotContains(t, rec.Body.String(), "check certificate revocation")
			for _, route := range []string{
				"/api/v1/public/steward-revocation-manifest",
				"/api/v1/public/steward-binaries-authenticated/v1.0.0/linux/amd64",
			} {
				req := httptest.NewRequest(http.MethodGet, route, nil)
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}
				assert.Equal(t, http.StatusForbidden, serveRequest(f.server, req).Code, route)
			}
		})
	}
}

func TestStewardConnectionReport_InvalidBody(t *testing.T) {
	t.Parallel()
	f := newConnectionReportFixture(t)
	seedRegisteredSteward(t, f.server, f.store, "cr-bad", "msp-a", true)
	peer, _ := clientCertificate(t, f.certMgr, "cr-bad")

	for name, body := range map[string]string{
		"empty":     "",
		"not json":  "code=connection.no_answer",
		"array":     `["connection.no_answer"]`,
		"null":      "null",
		"no code":   `{"address":"host:1"}`,
		"code type": `{"code":1}`,
		"trailing":  `{"code":"connection.no_answer"}{}`,
		"oversized": `{"code":"connection.no_answer","address":"` + strings.Repeat("a", 5000) + `"}`,
	} {
		assert.Equal(t, http.StatusBadRequest, postConnectionReport(f.server, peer, body).Code, name)
	}
	assert.Empty(t, storedReasons(t, f.store, "cr-bad"))
}

func TestStewardConnectionReport_HostileInputNeverShown(t *testing.T) {
	t.Parallel()
	f := newConnectionReportFixture(t)
	key := stewardReaderKey(t, f.server, "msp-a")
	long := strings.Repeat("Z", 3000)

	for id, report := range map[string]map[string]string{
		"cr-script":  {"code": "<script>alert(1)</script>", "address": "<script>alert(2)</script>"},
		"cr-control": {"code": "bad\r\ncode\x00", "address": "host\r\nforged:1"},
		"cr-long":    {"code": long, "address": long},
	} {
		seedRegisteredSteward(t, f.server, f.store, id, "msp-a", true)
		peer, _ := clientCertificate(t, f.certMgr, id)
		body, err := json.Marshal(report)
		require.NoError(t, err)
		require.Less(t, len(body), 7000)
		if id == "cr-long" {
			// Within the body limit and past the address limit.
			body, err = json.Marshal(map[string]string{"code": long[:2000], "address": long[:2000]})
			require.NoError(t, err)
		}
		assertRecorded(t, postConnectionReport(f.server, peer, string(body)), true)

		for route, got := range stewardOnEveryRoute(t, f.server, key, id) {
			answer, err := json.Marshal(got.HealthReasons)
			require.NoError(t, err)
			assert.Equal(t, []HealthReasonInfo{{
				Component: "control_connection",
				Code:      "connection.failed",
				Message:   "The connection to the controller failed. Check the network between the device and the controller.",
			}}, got.HealthReasons, "%s on %s: %s", id, route, answer)
		}
	}
}

func TestStewardConnectionReport_TooSoonOnEveryNode(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	certMgr := newTestCertManager(t)
	storage := pkgtesting.SetupTestStorage(t)
	first := newCertTestServer(t, storage, certMgr, dataDir)
	seedTenantTree(t, first)
	st := wireSharedStewardStore(t, first)
	second := newCertTestServer(t, storage, certMgr, dataDir)
	second.SetStewardStore(st)
	second.controllerService.SetStewardStore(st)

	seedRegisteredSteward(t, first, st, "cr-fast", "msp-a", true)
	peer, _ := clientCertificate(t, certMgr, "cr-fast")
	const body = `{"code":"connection.no_answer"}`
	assertRecorded(t, postConnectionReport(first, peer, body), true)

	for name, node := range map[string]*Server{"same node": first, "other node": second} {
		rec := postConnectionReport(node, peer, body)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code, name)
		assert.Equal(t, "10", rec.Header().Get("Retry-After"), name)
	}

	reasons := storedReasons(t, st, "cr-fast")
	require.Len(t, reasons, 1)
	reasons[0].At = time.Now().UTC().Add(-11 * time.Second)
	require.NoError(t, st.SetHealthReasons(context.Background(), "cr-fast", reasons))
	assertRecorded(t, postConnectionReport(second, peer, `{"code":"connection.refused"}`), true)
	assert.Equal(t, "connection.refused", storedReasons(t, st, "cr-fast")[0].Code)
}

func TestStewardConnectionReport_ConnectedStewardUnchanged(t *testing.T) {
	t.Parallel()
	f := newConnectionReportFixture(t)
	ctx := context.Background()
	seedRegisteredSteward(t, f.server, f.store, "cr-heard", "msp-a", true)
	require.NoError(t, f.store.UpdateHeartbeat(ctx, "cr-heard", ""))
	before, err := f.store.GetSteward(ctx, "cr-heard")
	require.NoError(t, err)
	peer, _ := clientCertificate(t, f.certMgr, "cr-heard")

	assertRecorded(t, postConnectionReport(f.server, peer, `{"code":"connection.no_answer"}`), false)

	after, err := f.store.GetSteward(ctx, "cr-heard")
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

// A failure that is still stored after the steward connected is shown on no route.
func TestStewardConnectionReport_HiddenAfterConnect(t *testing.T) {
	t.Parallel()
	for name, connect := range map[string]func(t *testing.T, f connectionReportFixture){
		"heartbeat recorded": func(t *testing.T, f connectionReportFixture) {
			require.NoError(t, f.store.UpdateHeartbeat(context.Background(), "cr-later", ""))
		},
		// The connect on this node writes the heartbeat.
		"connected on this node": func(t *testing.T, f connectionReportFixture) {
			f.server.controllerService.EnsureSteward("cr-later", "", "active")
		},
		"first healthy heartbeat": func(t *testing.T, f connectionReportFixture) {
			require.NoError(t, f.store.UpdateHeartbeat(context.Background(), "cr-later", ""))
			f.server.controllerService.RecordHealthReasons("cr-later", nil)
			assert.Empty(t, storedReasons(t, f.store, "cr-later"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newConnectionReportFixture(t)
			seedRegisteredSteward(t, f.server, f.store, "cr-later", "msp-a", true)
			key := stewardReaderKey(t, f.server, "msp-a")
			peer, _ := clientCertificate(t, f.certMgr, "cr-later")
			assertRecorded(t, postConnectionReport(f.server, peer, `{"code":"connection.no_answer"}`), true)
			assertReportedOnEveryRoute(t, f.server, f.store, key, "cr-later")

			connect(t, f)

			shown := stewardOnEveryRoute(t, f.server, key, "cr-later")
			require.Len(t, shown, 5)
			for route, got := range shown {
				assert.Nil(t, got.NeverConnected, route)
				assert.Empty(t, got.HealthReasons, route)
			}
		})
	}
}

// Fleet health reads the record: it counts a reported failure only while the steward has
// never connected.
func TestStewardConnectionReport_FleetHealthCodes(t *testing.T) {
	t.Parallel()
	f := newConnectionReportFixture(t)
	ctx := context.Background()
	seedRegisteredSteward(t, f.server, f.store, "cr-count", "msp-a", true)
	peer, _ := clientCertificate(t, f.certMgr, "cr-count")
	assertRecorded(t, postConnectionReport(f.server, peer, `{"code":"connection.no_answer"}`), true)
	assert.Contains(t, f.server.healthReasonCodesByID(ctx)["cr-count"], "connection.no_answer")

	require.NoError(t, f.store.UpdateHeartbeat(ctx, "cr-count", ""))
	assert.NotContains(t, f.server.healthReasonCodesByID(ctx), "cr-count")
}
