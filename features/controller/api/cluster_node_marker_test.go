// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/registration"
)

// markedCSR returns a request that carries every CFGMS marker extension.
func markedCSR(t *testing.T) string {
	t.Helper()
	var template x509.Certificate
	cert.SetClusterNodeMarker(&template)
	cert.SetAdminMarker(&template)
	cert.SetPayloadSigningMarker(&template)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "node-a"}, ExtraExtensions: template.ExtraExtensions,
	}, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func assertNoMarker(t *testing.T, certificatePEM string) {
	t.Helper()
	leaf := parseCertPEM(t, certificatePEM)
	assert.False(t, cert.HasClusterNodeMarker(leaf))
	assert.False(t, cert.HasAdminMarker(leaf))
	assert.False(t, cert.HasPayloadSigningMarker(leaf))
}

// The certificate that a route signs for a request holds no marker of the request.
func TestSignedRequests_TakeNoMarkerFromTheRequest(t *testing.T) {
	t.Parallel()
	t.Run("registration of a steward", func(t *testing.T) {
		tokens := newTestRegistrationStore(t)
		server, _ := newHandleRegisterServer(t, tokens, newTestCertManager(t))
		server.SetApprovalHook(&AlwaysApproveHook{})
		require.NoError(t, tokens.SaveToken(context.Background(), &registration.Token{
			Token: "cfgms_reg_marked_csr", TenantID: "test-tenant", ControllerURL: "grpc://controller:7443",
		}))

		rec := postRegisterWithBody(server, RegistrationRequest{
			Token: "cfgms_reg_marked_csr", DeviceID: testValidDeviceID, IdentityKeyPub: testValidIdentityKeyPub, CSRPEM: markedCSR(t),
		})

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp RegistrationResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assertNoMarker(t, resp.ClientCert)
	})

	t.Run("credential request of an operator", func(t *testing.T) {
		server := setupCollectTestServer(t)
		minted := mintTestEnrolmentToken(t, server, "marked-csr-tenant")
		rec := lodgeCredentialRequest(t, server, minted.Token, LodgeCredentialRequestBody{CSRPEM: markedCSR(t)})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		lodged := decodeLodgeResponse(t, rec)
		account := createApprovalTestAccount(t, server, "marked-csr-owner", "marked-csr-tenant")
		rec = approveCredentialRequest(t, server, implicitAdminPrincipal("marked-csr-approver"), lodged.RequestID,
			ApproveCredentialRequestBody{Fingerprint: lodged.PublicKeyFingerprint, AccountID: account.ID})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		rec = collectCredentialRequest(t, server, lodged.RequestID, lodged.CollectSecret)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assertNoMarker(t, decodeCollectResponse(t, rec).CertificatePEM)
	})
}
