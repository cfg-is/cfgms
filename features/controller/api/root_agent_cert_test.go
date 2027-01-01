// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
)

// flaggedAgent is a server with a real certificate manager and one flagged root-scope
// account that holds no certificate yet.
type flaggedAgent struct {
	server *Server
	acct   *account
}

func newFlaggedAgent(t *testing.T, username string) flaggedAgent {
	t.Helper()
	server := setupTestServer(t)
	server.certManager = newTestCertManager(t)
	return flaggedAgent{server: server, acct: storeRootAccount(t, server, username, true)}
}

// mintAdminCert issues an admin-marked certificate from the server's certificate manager.
func (f flaggedAgent) mintAdminCert(t *testing.T, commonName string) *x509.Certificate {
	t.Helper()
	issued := issueTestClientCert(t, f.server.certManager, &cert.ClientCertConfig{
		CommonName: commonName, ClientID: commonName, ValidityDays: 1, TemplateModifier: cert.SetAdminMarker,
	})
	block, _ := pem.Decode(issued.CertificatePEM)
	require.NotNil(t, block)
	parsed, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return parsed
}

// bindNewCert mints an admin-marked certificate and binds it through the bind route.
func (f flaggedAgent) bindNewCert(t *testing.T, commonName string) *x509.Certificate {
	t.Helper()
	c := f.mintAdminCert(t, commonName)
	rec := bindCertReq(t, f.server, strongPrincipal(), f.acct.Username, BindCertRequest{Serial: c.SerialNumber.String()})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	dropAccountCache(f.server)
	return c
}

func (f flaggedAgent) serve(method, path string, peer *x509.Certificate, body []byte) *httptest.ResponseRecorder {
	req := requestWithTLSCert(method, path, peer)
	if body != nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)
	return rec
}

func (f flaggedAgent) boundSerials(t *testing.T) []string {
	t.Helper()
	acct, err := f.server.getAccount(context.Background(), f.acct.Username)
	require.NoError(t, err)
	require.NotNil(t, acct)
	serials := make([]string, 0, len(acct.CertBindings))
	for _, b := range acct.CertBindings {
		serials = append(serials, b.Serial)
	}
	return serials
}

// TestRootAgentCertificate_CannotBindOrRotateItsOwn verifies a root agent presenting its
// own certificate is refused on the bind and rotate routes and its bindings stay as they were.
func TestRootAgentCertificate_CannotBindOrRotateItsOwn(t *testing.T) {
	t.Parallel()
	f := newFlaggedAgent(t, "agent-own-cert")
	peer := f.bindNewCert(t, "agent-own-cert")
	bound := f.boundSerials(t)
	require.Equal(t, []string{peer.SerialNumber.String()}, bound)
	spare := f.mintAdminCert(t, "agent-own-cert-spare")
	body, err := json.Marshal(BindCertRequest{Serial: spare.SerialNumber.String()})
	require.NoError(t, err)

	base := "/api/v1/accounts/" + f.acct.Username + "/certs/"
	for name, path := range map[string]string{
		"bind":   base + "bind",
		"rotate": base + "rotate/" + peer.SerialNumber.String(),
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.serve(http.MethodPost, path, peer, body)
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, rec.Body.Bytes()))
			assert.Equal(t, bound, f.boundSerials(t), "a refused request leaves the binding state unchanged")
			revoked, err := f.server.certManager.IsRevoked(peer.SerialNumber.String())
			require.NoError(t, err)
			assert.False(t, revoked)
		})
	}
}

// assertRootAgentCertificate checks that peer resolves to a RootAgent principal without
// ImplicitAdmin, that an allowlisted read succeeds and that an account list is refused.
func assertRootAgentCertificate(t *testing.T, f flaggedAgent, peer *x509.Certificate) {
	t.Helper()
	p := f.server.extractAdminPrincipal(requestWithTLSCert(http.MethodGet, "/api/v1/test", peer))
	require.NotNil(t, p)
	assert.True(t, p.RootAgent)
	assert.False(t, p.ImplicitAdmin)
	assert.Equal(t, f.acct.ID, p.ID)
	assert.Equal(t, peer.SerialNumber.String(), p.CertSerial)

	rec := f.serve(http.MethodGet, "/api/v1/tenants", peer, nil)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = f.serve(http.MethodGet, "/api/v1/accounts", peer, nil)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
}

// TestRootAgentCertificate_EveryPathResolvesToRootAgent verifies that a certificate put
// in place for a flagged account by each of the four paths is a limited root agent.
func TestRootAgentCertificate_EveryPathResolvesToRootAgent(t *testing.T) {
	t.Parallel()
	t.Run("bind route", func(t *testing.T) {
		f := newFlaggedAgent(t, "path-bind")
		assertRootAgentCertificate(t, f, f.bindNewCert(t, "path-bind"))
	})

	t.Run("rotate route", func(t *testing.T) {
		f := newFlaggedAgent(t, "path-rotate")
		old := f.bindNewCert(t, "path-rotate-old")
		replacement := f.mintAdminCert(t, "path-rotate-new")
		rec := rotateCertReq(t, f.server, strongPrincipal(), f.acct.Username, old.SerialNumber.String(),
			RotateCertRequest{Serial: replacement.SerialNumber.String()})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		dropAccountCache(f.server)

		assertRootAgentCertificate(t, f, replacement)
		assert.Nil(t, f.server.extractAdminPrincipal(requestWithTLSCert(http.MethodGet, "/api/v1/test", old)),
			"the rotated-out certificate no longer resolves")
	})

	t.Run("renewal", func(t *testing.T) {
		f := newFlaggedAgent(t, "path-renew")
		presented := withNotAfter(f.bindNewCert(t, "path-renew"), time.Now().UTC().Add(10*24*time.Hour))
		rec, _ := renewCredential(t, f.server, presented)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		renewed := parseCertPEM(t, decodeRenewResponse(t, rec).CertificatePEM)
		dropAccountCache(f.server)

		assertRootAgentCertificate(t, f, renewed)
	})

	t.Run("credential request collect", func(t *testing.T) {
		f := newFlaggedAgent(t, "path-collect")
		lodged := lodgeTestCredentialRequest(t, f.server, testRootTenantID)
		approve := approveCredentialRequest(t, f.server, implicitAdminPrincipal("path-collect-approver"), lodged.RequestID,
			ApproveCredentialRequestBody{Fingerprint: lodged.PublicKeyFingerprint, AccountID: f.acct.ID, GrantAdminMarker: true})
		require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())
		collect := collectCredentialRequest(t, f.server, lodged.RequestID, lodged.CollectSecret)
		require.Equal(t, http.StatusOK, collect.Code, collect.Body.String())
		collected := parseCertPEM(t, decodeCollectResponse(t, collect).CertificatePEM)
		dropAccountCache(f.server)

		assertRootAgentCertificate(t, f, collected)
	})
}

// TestRootAgentCertificate_PresenceGatedPermissionNeedsPresence verifies the certificate
// does not stand in for a presence tap on an allowlisted, presence-gated permission.
func TestRootAgentCertificate_PresenceGatedPermissionNeedsPresence(t *testing.T) {
	t.Parallel()
	f := newFlaggedAgent(t, "agent-presence")
	peer := f.bindNewCert(t, "agent-presence")

	rec := f.serve(http.MethodPost, "/api/v1/accounts", peer,
		[]byte(`{"username":"agent-presence-new","tenant_id":"`+testRootTenantID+`"}`))
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `permission="account:create"`)
	created, err := f.server.getAccount(context.Background(), "agent-presence-new")
	require.NoError(t, err)
	assert.Nil(t, created)
}
