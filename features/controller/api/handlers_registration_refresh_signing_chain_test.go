// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/pkg/cert"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	previousIntermediateCN = "Test CFGMS Intermediate 1"
	currentIntermediateCN  = "Test CFGMS Intermediate 2"
)

var testSigningCertConfig = &cert.SigningCertConfig{CommonName: "cfgms-config-signer", ValidityDays: 1095, KeySize: 2048}

// newRotatedIntermediateCertManager returns the cert manager of a controller
// whose intermediate CA was rotated under one root, and that root. The previous
// intermediate issued the signing certificate; the returned manager runs on the
// current intermediate over the same certificate storage, as a controller
// restarted with new CA material does.
func newRotatedIntermediateCertManager(t *testing.T) (mgr *cert.Manager, rootPEM string) {
	t.Helper()
	root, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig: &cert.CAConfig{
			Organization: "Test CFGMS Root", Country: "US", ValidityDays: 3650,
			PathLength: 1, PathLengthSet: true,
		},
	})
	require.NoError(t, err)
	rootCert, err := root.GetCACertificate()
	require.NoError(t, err)

	storagePath := t.TempDir()
	for _, commonName := range []string{previousIntermediateCN, currentIntermediateCN} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		intermediate, err := root.SignSubordinateCA(&key.PublicKey, &cert.SubordinateCAConfig{
			CommonName: commonName, Organization: "Test CFGMS", ValidityDays: 3650, PathLength: 0,
		})
		require.NoError(t, err)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		mgr, err = cert.NewManagerFromCAMaterial(&cert.ManagerConfig{StoragePath: storagePath}, intermediate.CertificatePEM, keyPEM, rootCert)
		require.NoError(t, err)
		// Every controller start does this; only the first one issues a certificate.
		require.NoError(t, mgr.EnsureSigningCertificate(testSigningCertConfig))
	}
	return mgr, string(rootCert)
}

// claimApprovedRefresh takes a steward of the given status through queue,
// operator approval and claim, and returns the body of the claimed response.
func claimApprovedRefresh(t *testing.T, mgr *cert.Manager, status business.StewardStatus) []byte {
	t.Helper()
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, mgr)
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-signing-chain", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: status, IdentityKeyPub: []byte(pub),
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "require_approval"})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	queued := postComplete(f.server, testDeviceID, buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil))
	require.Equal(t, http.StatusAccepted, queued.Code, queued.Body.String())
	var q RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(queued.Body.Bytes(), &q))

	approve := httptest.NewRecorder()
	f.server.router.ServeHTTP(approve, makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+q.PendingID+"/approve", nil))
	require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())

	claimed := postClaim(t, f.server, testDeviceID, testTenantID, q.PendingID, priv)
	require.Equal(t, http.StatusOK, claimed.Code, claimed.Body.String())
	return claimed.Body.Bytes()
}

// decodeSigningChain decodes a claimed response, checks what holds for every
// controller (no private key, server_cert is the leaf of signing_cert alone) and
// returns it with the certificates of signing_cert.
func decodeSigningChain(t *testing.T, body []byte) (RefreshCompleteResponse, []*x509.Certificate) {
	t.Helper()
	assert.NotContains(t, string(body), "PRIVATE KEY")
	var resp RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(body, &resp))

	signing, err := cert.ParseCertificateChainFromPEM([]byte(resp.SigningCert))
	require.NoError(t, err)
	server, err := cert.ParseCertificateChainFromPEM([]byte(resp.ServerCert))
	require.NoError(t, err)
	require.NotEmpty(t, signing)
	require.Len(t, server, 1, "server_cert is one certificate")
	assert.True(t, server[0].Equal(signing[0]), "server_cert is the leaf of signing_cert")
	return resp, signing
}

// TestRefreshSigningChain_AfterIntermediateRotation: the signing certificate was
// issued by the previous intermediate and the client certificate by the current
// one, so the steward can verify the signing certificate only with the chain
// that signing_cert carries.
func TestRefreshSigningChain_AfterIntermediateRotation(t *testing.T) {
	t.Parallel()
	mgr, rootPEM := newRotatedIntermediateCertManager(t)
	current, err := mgr.GetCurrentCertForPurpose(cert.PurposeSigning)
	require.NoError(t, err)

	resp, signing := decodeSigningChain(t, claimApprovedRefresh(t, mgr, business.StewardStatusActive))

	require.Equal(t, previousIntermediateCN, signing[0].Issuer.CommonName, "precondition: signing certificate of the previous intermediate")
	require.Equal(t, currentIntermediateCN, parseCertPEM(t, resp.ClientCert).Issuer.CommonName, "precondition: client certificate of the current intermediate")
	require.Equal(t, rootPEM, resp.CACert, "the pinned CA is the root")

	leaf, err := client.CheckedSigningCertificate(resp.SigningCert+"\n"+resp.IssuerChain, resp.CACert)
	require.NoError(t, err, "the steward must accept the signing certificate")
	assert.Equal(t, string(current.CertificatePEM), leaf)
	assert.Len(t, signing, 2, "signing_cert is the leaf and the previous intermediate, without the root")

	_, err = client.CheckedSigningCertificate(resp.ServerCert+"\n"+resp.IssuerChain, resp.CACert)
	require.ErrorContains(t, err, "does not chain to the pinned controller CA",
		"the client certificate's issuer chain does not verify the signing certificate")
}

func TestRefreshSigningChain_WithoutIntermediateIsLeafOnly(t *testing.T) {
	t.Parallel()
	mgr := newTestCertManager(t)
	require.NoError(t, mgr.EnsureSigningCertificate(testSigningCertConfig))

	resp, signing := decodeSigningChain(t, claimApprovedRefresh(t, mgr, business.StewardStatusActive))

	require.Len(t, signing, 1, "the root issued the signing certificate, so there is no chain to send")
	leaf, err := client.CheckedSigningCertificate(resp.SigningCert+"\n"+resp.IssuerChain, resp.CACert)
	require.NoError(t, err)
	assert.Equal(t, resp.ServerCert, leaf)
}

func TestRefreshSigningChain_TamperedStewardGetsNoSigningMaterial(t *testing.T) {
	t.Parallel()
	mgr, _ := newRotatedIntermediateCertManager(t)

	var fields map[string]string
	require.NoError(t, json.Unmarshal(claimApprovedRefresh(t, mgr, business.StewardStatusTampered), &fields))

	assert.Equal(t, currentIntermediateCN, parseCertPEM(t, fields["client_cert"]).Issuer.CommonName)
	for _, absent := range []string{"signing_cert", "server_cert", "ca_cert"} {
		assert.NotContains(t, fields, absent)
	}
}
