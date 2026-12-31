// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func clusterNodeTestCA(t *testing.T) *CA {
	t.Helper()
	config := &CAConfig{Organization: "Test CA", Country: "US", ValidityDays: 1, KeySize: 2048}
	ca, err := NewCA(config)
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(config))
	return ca
}

func TestClusterNodeMarker_IsReadFromAnIssuedCertificate(t *testing.T) {
	ca := clusterNodeTestCA(t)
	for name, tc := range map[string]struct {
		modifier func(*x509.Certificate)
		want     bool
	}{
		"cluster node marker":    {SetClusterNodeMarker, true},
		"no marker":              {nil, false},
		"admin marker":           {SetAdminMarker, false},
		"root scope marker":      {SetRootScopeMarker, false},
		"payload signing marker": {SetPayloadSigningMarker, false},
	} {
		t.Run(name, func(t *testing.T) {
			issued, err := ca.GenerateClientCertificate(&ClientCertConfig{
				CommonName: "node-a", ValidityDays: 1, KeySize: 2048, TemplateModifier: tc.modifier,
			})
			require.NoError(t, err)
			leaf, err := ParseCertificateFromPEM(issued.CertificatePEM)
			require.NoError(t, err)

			assert.Equal(t, tc.want, HasClusterNodeMarker(leaf))
			if tc.want {
				assert.False(t, HasAdminMarker(leaf))
				assert.False(t, HasRootScopeMarker(leaf))
				assert.False(t, HasPayloadSigningMarker(leaf))
			}
		})
	}
}

func TestSetClusterNodeMarker_KeepsOtherExtensions(t *testing.T) {
	other := asn1.ObjectIdentifier{1, 2, 3, 4}
	template := &x509.Certificate{ExtraExtensions: []pkix.Extension{{Id: other, Value: []byte{0}}}}

	SetClusterNodeMarker(template)

	require.Len(t, template.ExtraExtensions, 2)
	assert.True(t, template.ExtraExtensions[0].Id.Equal(other))
	assert.False(t, template.ExtraExtensions[1].Critical)
}

// A certificate signed for a request holds the extensions of the CA's own template
// only: those of the request are not copied.
func TestClusterNodeMarker_IsNotTakenFromARequest(t *testing.T) {
	ca := clusterNodeTestCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "node-a"},
		ExtraExtensions: []pkix.Extension{{Id: ClusterNodeMarkerOID, Value: []byte{0x01, 0x01, 0xff}}},
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	require.True(t, HasClusterNodeMarker(&x509.Certificate{Extensions: csr.Extensions}), "the request carries the marker")

	issued, err := ca.SignClientCertificateRequest(csr.PublicKey, &ClientCertConfig{CommonName: "node-a", ValidityDays: 1})
	require.NoError(t, err)
	leaf, err := ParseCertificateFromPEM(issued.CertificatePEM)
	require.NoError(t, err)

	assert.False(t, HasClusterNodeMarker(leaf))
}

// A renewed certificate is made from the name and the organization of the old one:
// the node makes a new marked certificate itself at each start.
func TestClusterNodeMarker_IsNotKeptByRenewal(t *testing.T) {
	manager, err := NewManager(&ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig:    &CAConfig{Organization: "Test CA", Country: "US", ValidityDays: 1, KeySize: 2048},
	})
	require.NoError(t, err)
	issued, err := manager.GenerateClientCertificate(&ClientCertConfig{
		CommonName: "node-a", ValidityDays: 1, KeySize: 2048, TemplateModifier: SetClusterNodeMarker,
	})
	require.NoError(t, err)

	renewed, err := manager.RenewCertificate(issued.SerialNumber, nil)
	require.NoError(t, err)
	leaf, err := ParseCertificateFromPEM(renewed.CertificatePEM)
	require.NoError(t, err)

	assert.Equal(t, "node-a", leaf.Subject.CommonName)
	assert.False(t, HasClusterNodeMarker(leaf))
}

func TestManager_GenerateUnstoredClientCertificate(t *testing.T) {
	storage := t.TempDir()
	manager, err := NewManager(&ManagerConfig{StoragePath: storage, CAConfig: &CAConfig{
		Organization: "Test CA", Country: "US", ValidityDays: 1, KeySize: 2048,
	}})
	require.NoError(t, err)
	before, err := manager.ListCertificates()
	require.NoError(t, err)

	issued, err := manager.GenerateUnstoredClientCertificate(&ClientCertConfig{CommonName: "node-a", ValidityDays: 1, KeySize: 2048})

	require.NoError(t, err)
	assert.NotEmpty(t, issued.PrivateKeyPEM)
	after, err := manager.ListCertificates()
	require.NoError(t, err)
	assert.Equal(t, before, after)
	_, err = manager.GetCertificate(issued.SerialNumber)
	assert.Error(t, err)
}

func TestIsSigningCA(t *testing.T) {
	ca, other := clusterNodeTestCA(t), clusterNodeTestCA(t)
	leaf, err := ca.GenerateClientCertificate(&ClientCertConfig{CommonName: "node-a", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	parsed, err := ParseCertificateFromPEM(leaf.CertificatePEM)
	require.NoError(t, err)

	assert.True(t, ca.IsSigningCA(ca.certificate))
	assert.False(t, ca.IsSigningCA(other.certificate), "the same name with another key")
	assert.False(t, ca.IsSigningCA(parsed))
	assert.False(t, ca.IsSigningCA(nil))
	assert.False(t, (*Manager)(nil).IsSigningCA(ca.certificate))
}
