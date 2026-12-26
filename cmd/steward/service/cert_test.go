// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generateTestCACert creates a self-signed CA cert for testing.
// Returns the PEM-encoded cert string and its SHA-256 fingerprint as lowercase hex.
func generateTestCACert(t *testing.T) (certPEM, fingerprint string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"CFGMS Test CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	hash := sha256.Sum256(cert.Raw)
	fingerprint = hex.EncodeToString(hash[:])
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	return
}

func TestVerifyCACertFingerprintMatch(t *testing.T) {
	certPEM, fingerprint := generateTestCACert(t)
	require.NoError(t, verifyCACertFingerprint(certPEM, fingerprint))
}

func TestVerifyCACertFingerprintMatchCaseInsensitive(t *testing.T) {
	certPEM, fingerprint := generateTestCACert(t)
	require.NoError(t, verifyCACertFingerprint(certPEM, strings.ToUpper(fingerprint)))
}

func TestVerifyCACertFingerprintMismatch(t *testing.T) {
	certPEM, _ := generateTestCACert(t)
	err := verifyCACertFingerprint(certPEM, "deadbeef")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fingerprint mismatch")
	assert.Contains(t, err.Error(), "deadbeef")
}

func TestVerifyCACertFingerprintInvalidPEM(t *testing.T) {
	err := verifyCACertFingerprint("not-valid-pem", "deadbeef")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decode CA certificate PEM")
}

func TestWriteCACertMode(t *testing.T) {
	dir := t.TempDir()
	destPath := filepath.Join(dir, "etc", "cfgms", "controller-ca.crt")
	certPEM, _ := generateTestCACert(t)

	require.NoError(t, writeCACert(certPEM, destPath))

	info, err := os.Stat(destPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0444), info.Mode().Perm())
}

func TestWriteCACertContent(t *testing.T) {
	dir := t.TempDir()
	destPath := filepath.Join(dir, "controller-ca.crt")
	certPEM, _ := generateTestCACert(t)

	require.NoError(t, writeCACert(certPEM, destPath))

	got, err := os.ReadFile(destPath)
	require.NoError(t, err)
	assert.Equal(t, certPEM, string(got))
}

func TestWriteCACertReplacesAnExistingFile(t *testing.T) {
	destPath := filepath.Join(t.TempDir(), "controller-ca.crt")
	first, _ := generateTestCACert(t)
	second, _ := generateTestCACert(t)

	require.NoError(t, writeCACert(first, destPath))
	require.NoError(t, writeCACert(second, destPath))
	requireOnlyCACert(t, destPath, second)
}

// requireOnlyCACert checks that path holds certPEM, is read-only and is the only
// file in its directory.
func requireOnlyCACert(t *testing.T, path, certPEM string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, certPEM, string(got))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0444), info.Mode().Perm())
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, entries, 1, "no temporary file may stay")
}

func TestWriteCACertCreatesParentDirs(t *testing.T) {
	dir := t.TempDir()
	destPath := filepath.Join(dir, "deeply", "nested", "dir", "controller-ca.crt")
	certPEM, _ := generateTestCACert(t)

	require.NoError(t, writeCACert(certPEM, destPath))

	_, err := os.Stat(destPath)
	require.NoError(t, err)
}

func TestVerifyCACertFingerprintRejectsExtraCertificate(t *testing.T) {
	certPEM, fingerprint := generateTestCACert(t)
	extraPEM, _ := generateTestCACert(t)
	combined := certPEM + extraPEM

	assert.Error(t, verifyCACertFingerprint(combined, fingerprint))

	destPath := filepath.Join(t.TempDir(), "ca.pem")
	assert.Error(t, writeCACert(combined, destPath))
	_, err := os.Stat(destPath)
	assert.True(t, os.IsNotExist(err), "nothing may be written for a multi-block input")
}

func TestVerifyCACertFingerprintRejectsTrailingData(t *testing.T) {
	certPEM, fingerprint := generateTestCACert(t)
	assert.Error(t, verifyCACertFingerprint(certPEM+"trailing garbage\n", fingerprint))
	assert.Error(t, verifyCACertFingerprint("leading garbage\n"+certPEM, fingerprint))
	assert.NoError(t, verifyCACertFingerprint(certPEM+"\n  \n", fingerprint))
}

func TestWriteCACertWritesReencodedCertificate(t *testing.T) {
	certPEM, _ := generateTestCACert(t)
	destPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, writeCACert(certPEM+"\n\n", destPath))
	got, err := os.ReadFile(destPath)
	require.NoError(t, err)
	assert.Equal(t, certPEM, string(got))
}

// TestVerifyPinnedCACert: the fingerprint is checked only when both the CA
// and the expected fingerprint are given.
func TestVerifyPinnedCACert(t *testing.T) {
	certPEM, fingerprint := generateTestCACert(t)
	require.NoError(t, verifyPinnedCACert(certPEM, fingerprint))
	require.Error(t, verifyPinnedCACert(certPEM, strings.Repeat("0", 64)))
	require.NoError(t, verifyPinnedCACert("", fingerprint), "no CA: nothing to pin")
	require.NoError(t, verifyPinnedCACert(certPEM, ""), "no fingerprint: nothing to pin")
}

// TestWriteCACertIfSet writes a given CA and writes nothing for an empty one.
func TestWriteCACertIfSet(t *testing.T) {
	certPEM, _ := generateTestCACert(t)
	dest := filepath.Join(t.TempDir(), "etc", "controller-ca.crt")
	require.NoError(t, writeCACertIfSet("", dest))
	_, err := os.Stat(dest)
	require.True(t, os.IsNotExist(err), "an empty CA writes no file")
	require.NoError(t, writeCACertIfSet(certPEM, dest))
	_, err = os.Stat(dest)
	require.NoError(t, err)
	require.Error(t, writeCACertIfSet("not a certificate", filepath.Join(t.TempDir(), "ca.crt")))
}
