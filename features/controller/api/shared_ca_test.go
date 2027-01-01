// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cfgis/cfgms/pkg/cert"
)

// sharedTestCACertPEM and sharedTestCAKeyPEM hold one real, RSA-backed CA identity,
// generated once per test process by buildSharedTestCA. A test that needs *a* working
// CA as scaffolding installs it into its own storage path with seedSharedTestCA, and
// its cert.Manager loads it through the production LoadExistingCA path. The CA identity
// is shared, and the signing certificate where a test seeds it
// (ensureSharedSigningCertificate); what the Manager issues and revokes is private to
// the test.
var (
	sharedTestCACertPEM []byte
	sharedTestCAKeyPEM  []byte
)

// buildSharedTestCA generates the process-wide shared test CA into a throwaway
// directory, captures its PEM bytes, and returns a cleanup func that removes the
// directory. TestMain calls it before any test runs.
func buildSharedTestCA() (func(), error) {
	dir, err := os.MkdirTemp("", "cfgms-api-shared-ca-")
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }

	ca, err := cert.NewCA(&cert.CAConfig{
		Organization: "Test CFGMS",
		Country:      "US",
		ValidityDays: 365,
		StoragePath:  dir,
	})
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := ca.Initialize(nil); err != nil {
		cleanup()
		return nil, err
	}

	certPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt")) // #nosec G304 -- fixed template path this process just wrote
	if err != nil {
		cleanup()
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "ca.key")) // #nosec G304 -- fixed template path this process just wrote
	if err != nil {
		cleanup()
		return nil, err
	}

	sharedTestCACertPEM = certPEM
	sharedTestCAKeyPEM = keyPEM

	return cleanup, nil
}

// sharedSigningCertificate makes, on first use, the config-signing certificate
// (RSA-2048, issued by the shared test CA) that the tests of this process share.
var sharedSigningCertificate = sync.OnceValues(func() (*cert.Certificate, error) {
	dir, err := os.MkdirTemp("", "cfgms-api-shared-signer-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), sharedTestCACertPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), sharedTestCAKeyPEM, 0o600); err != nil {
		return nil, err
	}
	ca, err := cert.NewCA(&cert.CAConfig{StoragePath: dir})
	if err != nil {
		return nil, err
	}
	if err := ca.LoadCA(dir); err != nil {
		return nil, err
	}
	return ca.GenerateSigningCertificate(&cert.SigningCertConfig{
		CommonName:   "cfgms-config-signer",
		ValidityDays: 1095,
		KeySize:      2048,
	})
})

// seedSharedTestCA installs the shared test CA into storagePath/ca/, the layout
// cert.Manager's LoadExistingCA option expects. Call before cert.NewManager(&cert.ManagerConfig{
// StoragePath: storagePath, LoadExistingCA: true}).
func seedSharedTestCA(t *testing.T, storagePath string) {
	t.Helper()
	caDir := filepath.Join(storagePath, "ca")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		t.Fatalf("seedSharedTestCA: mkdir %s: %v", caDir, err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.crt"), sharedTestCACertPEM, 0o600); err != nil {
		t.Fatalf("seedSharedTestCA: write ca.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.key"), sharedTestCAKeyPEM, 0o600); err != nil {
		t.Fatalf("seedSharedTestCA: write ca.key: %v", err)
	}
}

// ensureSharedSigningCertificate imports the shared config-signing certificate into
// certMgr through the production ImportCertificate path and then calls
// EnsureSigningCertificate(nil), which generates no key when the store already has a
// config-signing record. Use it only where a test needs *a* signing certificate as
// scaffolding, never in a test that asserts there is none.
func ensureSharedSigningCertificate(t *testing.T, certMgr *cert.Manager) {
	t.Helper()
	signing, err := sharedSigningCertificate()
	if err != nil {
		t.Fatalf("ensureSharedSigningCertificate: generate: %v", err)
	}
	if _, err := certMgr.ImportCertificate(signing.CertificatePEM, signing.PrivateKeyPEM, cert.CertificateTypeConfigSigning); err != nil {
		t.Fatalf("ensureSharedSigningCertificate: import: %v", err)
	}
	if err := certMgr.EnsureSigningCertificate(nil); err != nil {
		t.Fatalf("ensureSharedSigningCertificate: %v", err)
	}
}

// newSharedTestCertManager returns a cert.Manager backed by the process-wide shared
// test CA (see sharedTestCACertPEM), rooted at a fresh t.TempDir(). Loading a CA
// generates no CA key; issuing, revoking and rotating a config-signing certificate are
// the Manager's own.
func newSharedTestCertManager(t *testing.T) *cert.Manager {
	t.Helper()
	return newSharedTestCertManagerAt(t, t.TempDir())
}

// newSharedTestCertManagerAt is newSharedTestCertManager for a caller-owned storage
// path (tests that need to reach into the cert store directory, e.g. to inject a
// storage fault).
func newSharedTestCertManagerAt(t *testing.T, storagePath string) *cert.Manager {
	t.Helper()
	seedSharedTestCA(t, storagePath)
	mgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath:    storagePath,
		LoadExistingCA: true,
	})
	if err != nil {
		t.Fatalf("newSharedTestCertManagerAt: %v", err)
	}
	return mgr
}
