// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// bindingLeaf makes a self-signed certificate that covers the given DNS names and IP
// addresses, generated at test time. It stands for the public API certificate the
// server validates at Start.
func bindingLeaf(t *testing.T, dnsNames []string, ips ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "binding-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     dnsNames,
	}
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return leaf
}

// getAt sends the device's GET of path under the given Host with a fresh proof made for
// exactly that host, as a client that dialled that name would.
func (d *device) getAt(t *testing.T, host, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
	authorized(r, dpop.AuthScheme, d.token, proofFor(t, d.key, r, d.token, d.env.clock.Now()))
	rec := d.env.serve(r)
	if next := rec.Header().Get("X-Session-Token"); rec.Code == http.StatusOK && next != "" {
		d.token = next
	}
	return rec
}

func unknownTokenRefusal(t *testing.T, e *bindingEnv) *httptest.ResponseRecorder {
	t.Helper()
	return e.serve(authorized(bindingRequest(http.MethodGet, "/a"), dpop.AuthScheme, randomSessionToken(t), ""))
}

// TestSessionProof_HostMustBeANameTheControllerAnswersTo: the Host header is the
// client's choice, so a proof whose URL matches it proves nothing unless the host is a
// name of this controller. A host that relays a user's token and proofs under its own
// name is refused; the certificate's names and the external_url host are accepted.
func TestSessionProof_HostMustBeANameTheControllerAnswersTo(t *testing.T) {
	e := newBindingEnv(t)
	e.srv.publicAPILeaf = bindingLeaf(t, []string{"alt.example"}, "192.0.2.10", "2001:db8::1")
	owner := e.newDevice(t, elliptic.P256())

	t.Run("a proof relayed under a foreign host is refused like an unknown token", func(t *testing.T) {
		// The proof is valid in every other respect: right key, right token, and its
		// URL equals the request's Host, method and path.
		got := owner.getAt(t, "relay.example", "/a")
		requireGenericRefusal(t, got, unknownTokenRefusal(t, e), "Host relay.example is not a name of this controller")
		assert.Equal(t, http.StatusOK, owner.get(t, "/a").Code, "the session is untouched")
	})

	t.Run("a session is not issued for a proof under a foreign host", func(t *testing.T) {
		before, err := e.mgr.List(t.Context())
		require.NoError(t, err)
		key := newBindingKey(t, elliptic.P256())
		rec := postSession(e.srv, func(r *http.Request) {
			r.Host = "relay.example"
			r.Header.Set(dpop.HeaderName, proofForURL(t, key, http.MethodPost, "http://relay.example/api/v1/sessions", "", e.clock.Now()))
		})
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), codeInvalidProof)
		after, err := e.mgr.List(t.Context())
		require.NoError(t, err)
		assert.Len(t, after, len(before), "no session was created")
	})

	for _, host := range []string{
		"alt.example",        // a DNS name of the certificate
		"ALT.example:9443",   // letter case and port do not matter
		"192.0.2.10:8080",    // an IP address of the certificate
		"[2001:db8::1]:8080", // an IPv6 address of the certificate
		"localhost:9999",     // the external_url host, on another port
		bindingHost,          // the external_url host and port
	} {
		t.Run("accepted under "+host, func(t *testing.T) {
			assert.Equal(t, http.StatusOK, owner.getAt(t, host, "/a").Code)
		})
	}

	t.Run("a proof made for one name of the controller is refused under another", func(t *testing.T) {
		// Both hosts are names of this controller, so only the host of "htu" differs.
		p := proofFor(t, owner.key, bindingRequest(http.MethodGet, "/a"), owner.token, e.clock.Now())
		other := httptest.NewRequest(http.MethodGet, "http://alt.example/a", nil)
		got := e.serve(authorized(other, dpop.AuthScheme, owner.token, p))
		requireGenericRefusal(t, got, unknownTokenRefusal(t, e), "a proof for "+bindingHost+" sent with Host alt.example")
	})
}

// TestAnswersTo covers the rule alone, including a server that knows no name at all.
func TestAnswersTo(t *testing.T) {
	srv := setupTestServer(t)
	leaf := bindingLeaf(t, []string{"alt.example", "*.wild.example"}, "192.0.2.10")

	cases := []struct {
		name     string
		leaf     *x509.Certificate
		external string
		host     string
		want     bool
	}{
		{"external_url host", nil, "https://ctl.example:8443", "ctl.example", true},
		{"external_url host, other port", nil, "https://ctl.example:8443", "ctl.example:1", true},
		{"external_url host, other case", nil, "https://ctl.example:8443", "CTL.Example:8443", true},
		{"another host", nil, "https://ctl.example:8443", "relay.example:8443", false},
		{"a host that only starts with the name", nil, "https://ctl.example:8443", "ctl.example.relay.example", false},
		{"certificate name", leaf, "https://ctl.example:8443", "alt.example:8443", true},
		{"certificate wildcard", leaf, "https://ctl.example:8443", "a.wild.example", true},
		{"certificate IP address", leaf, "https://ctl.example:8443", "192.0.2.10", true},
		{"IP address not in the certificate", leaf, "https://ctl.example:8443", "192.0.2.11:8443", false},
		{"empty host", leaf, "https://ctl.example:8443", "", false},
		{"only a port", leaf, "https://ctl.example:8443", ":8443", false},
		{"no certificate and no external_url", nil, "", "localhost:8080", false},
		{"unparsable external_url", nil, "://", "localhost", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv.publicAPILeaf = tc.leaf
			srv.cfg.ExternalURL = tc.external
			assert.Equal(t, tc.want, srv.answersTo(tc.host))
		})
	}
}

// TestAnswersTo_UsesTheCertificateValidatedAtStart: the certificate the server checks
// against external_url before it listens is the one that decides which hosts a proof
// may name. A certificate that fails that check is not kept.
func TestAnswersTo_UsesTheCertificateValidatedAtStart(t *testing.T) {
	srv := setupTestServer(t)
	srv.cfg.Certificate.EnableCertManagement = true
	srv.certManager = newTLSTestCertManager(t)
	tlsConfig, err := srv.setupTLS()
	require.NoError(t, err)

	srv.cfg.ExternalURL = "https://wrong-host.example:8080"
	require.Error(t, srv.validatePublicAPITLSConfig(tlsConfig))
	assert.Nil(t, srv.publicAPILeaf, "a certificate that does not match external_url is not kept")

	srv.cfg.ExternalURL = "https://localhost:8080"
	require.NoError(t, srv.validatePublicAPITLSConfig(tlsConfig))
	require.NotNil(t, srv.publicAPILeaf)

	// With external_url cleared, only the certificate can vouch for a host.
	srv.cfg.ExternalURL = ""
	for _, name := range srv.publicAPILeaf.DNSNames {
		assert.True(t, srv.answersTo(name+":8080"), "certificate name %q", name)
	}
	assert.NotEmpty(t, srv.publicAPILeaf.DNSNames)
	assert.False(t, srv.answersTo("relay.example:8080"))
}
