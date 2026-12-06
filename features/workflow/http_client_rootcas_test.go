// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// unrelatedCAPEM generates a self-signed CA certificate at test time that is not the
// httptest server's (every httptest TLS server shares one built-in certificate).
func unrelatedCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unrelated-test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func testServerCAPEM(srv *httptest.Server) []byte { return certPEM(srv) }

func certPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func TestHTTPClient_RootCAsKeepVerificationOn(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	req := &HTTPConfig{URL: srv.URL, Method: "GET", ExpectedStatus: []int{200}}

	resp, err := NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: certPEM(srv)}).ExecuteRequest(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// A trust anchor that is not the server's certificate refuses it.
	_, err = NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: unrelatedCAPEM(t)}).ExecuteRequest(context.Background(), req)
	assert.Error(t, err)
	// PEM that cannot be loaded refuses every TLS connection; it never falls back to system roots.
	_, err = NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: []byte("not pem")}).ExecuteRequest(context.Background(), req)
	assert.Error(t, err)
	// The system roots do not hold it either.
	_, err = NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true}).ExecuteRequest(context.Background(), req)
	assert.Error(t, err)
}

func TestWithHTTPClient_ReplacesClientAndIgnoresNil(t *testing.T) {
	custom := NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true})
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithHTTPClient(custom))
	defer e.Shutdown()
	assert.Same(t, custom, e.httpClient)

	d := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithHTTPClient(nil))
	defer d.Shutdown()
	assert.NotNil(t, d.httpClient)
	assert.False(t, d.httpClient.config.AllowPrivateNetworks, "the default client still refuses private networks")
}
