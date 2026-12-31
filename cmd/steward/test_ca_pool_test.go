// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/pkg/cert"
)

// pooledCA is a CA generated once in this test process, with one server
// certificate for localhost that it issued. One test at a time holds it.
type pooledCA struct {
	held            bool
	certPEM, keyPEM []byte
	server          *cert.Certificate
}

var caPool struct {
	sync.Mutex
	cas []*pooledCA
}

// seedPooledCA writes a CA that no other live fixture holds into storagePath, as
// the CA of an earlier run, and returns that CA's server certificate. Only the CA files
// are written: ListCertificates of a manager on this store has no record of the CA,
// which a first run would have added. The CA goes back to the pool when the test ends.
func seedPooledCA(t *testing.T, storagePath string) *cert.Certificate {
	t.Helper()
	caPool.Lock()
	defer caPool.Unlock()
	var ca *pooledCA
	for _, c := range caPool.cas {
		if !c.held {
			ca = c
			break
		}
	}
	if ca == nil {
		ca = generatePooledCA(t)
		caPool.cas = append(caPool.cas, ca)
	}
	ca.held = true
	t.Cleanup(func() {
		caPool.Lock()
		defer caPool.Unlock()
		ca.held = false
	})

	require.NoError(t, os.MkdirAll(filepath.Join(storagePath, "ca"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(storagePath, "ca", "ca.crt"), ca.certPEM, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(storagePath, "ca", "ca.key"), ca.keyPEM, 0o600))
	server := *ca.server
	return &server
}

// newPooledCA returns a certificate manager of its own on a pooled CA, and that
// CA's server certificate.
func newPooledCA(t *testing.T) (*cert.Manager, *cert.Certificate) {
	t.Helper()
	dir := t.TempDir()
	server := seedPooledCA(t, dir)
	mgr, err := cert.NewManager(&cert.ManagerConfig{StoragePath: dir, LoadExistingCA: true})
	require.NoError(t, err)
	return mgr, server
}

func generatePooledCA(t *testing.T) *pooledCA {
	t.Helper()
	dir := t.TempDir()
	mgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: dir,
		CAConfig:    &cert.CAConfig{Organization: "CFGMS Steward Test CA", Country: "US", ValidityDays: 30, PathLength: 1, PathLengthSet: true},
	})
	require.NoError(t, err)
	ca := &pooledCA{}
	ca.certPEM, err = os.ReadFile(filepath.Join(dir, "ca", "ca.crt")) // #nosec G304 -- test-owned directory
	require.NoError(t, err)
	ca.keyPEM, err = os.ReadFile(filepath.Join(dir, "ca", "ca.key")) // #nosec G304 -- test-owned directory
	require.NoError(t, err)
	ca.server, err = mgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 30,
	})
	require.NoError(t, err)
	return ca
}

// issueStewardCert issues a client certificate the way a controller does: over
// the ECDSA P-256 key the steward makes at registration.
func issueStewardCert(t *testing.T, mgr *cert.Manager, config *cert.ClientCertConfig) *cert.Certificate {
	t.Helper()
	key, err := registration.GenerateStewardKeypair()
	require.NoError(t, err)
	issued, err := mgr.SignClientCertificateRequest(&key.PublicKey, config)
	require.NoError(t, err)
	keyPEM, err := registration.EncodeECDSAPrivateKeyPEM(key)
	require.NoError(t, err)
	issued.PrivateKeyPEM = []byte(keyPEM)
	return issued
}

func poolSize() int {
	caPool.Lock()
	defer caPool.Unlock()
	return len(caPool.cas)
}

func caCertOf(t *testing.T, mgr *cert.Manager) string {
	t.Helper()
	caPEM, err := mgr.GetCACertificate()
	require.NoError(t, err)
	return string(caPEM)
}

// verifyClientCert checks clientCert against mgr's CA as a TLS server does.
func verifyClientCert(t *testing.T, mgr *cert.Manager, clientCert *cert.Certificate) error {
	t.Helper()
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(caCertOf(t, mgr))))
	leaf, err := cert.ParseCertificateFromPEM(clientCert.CertificatePEM)
	require.NoError(t, err)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

func TestPooledCA_LiveFixturesNeverShareACA(t *testing.T) {
	first, _ := newPooledCA(t)
	second, _ := newPooledCA(t)
	assert.NotEqual(t, caCertOf(t, first), caCertOf(t, second))

	clientCert := issueStewardCert(t, first, &cert.ClientCertConfig{CommonName: "steward-pool", ClientID: "steward-pool", ValidityDays: 1})
	require.NoError(t, verifyClientCert(t, first, clientCert))
	var unknown x509.UnknownAuthorityError
	require.ErrorAs(t, verifyClientCert(t, second, clientCert), &unknown)
}

func TestPooledCA_ReusedCACarriesNoState(t *testing.T) {
	var heldCA, revoked string
	require.True(t, t.Run("holder", func(t *testing.T) {
		mgr, _ := newPooledCA(t)
		heldCA = caCertOf(t, mgr)
		revoked = issueStewardCert(t, mgr, &cert.ClientCertConfig{CommonName: "steward-pool", ClientID: "steward-pool", ValidityDays: 1}).SerialNumber
		require.NoError(t, mgr.Revoke(revoked))
		isRevoked, err := mgr.IsRevoked(revoked)
		require.NoError(t, err)
		require.True(t, isRevoked)
		issued, err := mgr.ListCertificates()
		require.NoError(t, err)
		require.Len(t, issued, 1)
	}))
	size := poolSize()

	next, _ := newPooledCA(t)
	assert.Equal(t, heldCA, caCertOf(t, next))
	assert.Equal(t, size, poolSize(), "the CA is reused, not generated")
	isRevoked, err := next.IsRevoked(revoked)
	require.NoError(t, err)
	assert.False(t, isRevoked)
	issued, err := next.ListCertificates()
	require.NoError(t, err)
	assert.Empty(t, issued)
}
