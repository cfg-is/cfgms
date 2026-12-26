// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package service

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// parseSingleCACert accepts exactly one CERTIFICATE PEM block with no other
// non-whitespace data before or after it, so the fingerprint covers everything
// that is later written to the trust anchor path.
func parseSingleCACert(caCertPEM string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(caCertPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to decode CA certificate PEM")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("CA PEM block must be of type CERTIFICATE")
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("CA certificate PEM must contain exactly one certificate and no trailing data")
	}
	if prefix := strings.TrimSpace(caCertPEM[:strings.Index(caCertPEM, "-----BEGIN")]); prefix != "" {
		return nil, fmt.Errorf("CA certificate PEM must not contain data before the certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CA certificate: %w", err)
	}
	return cert, nil
}

// CanonicalCAPEM validates caCertPEM with the single-certificate rule and
// returns the PEM re-encoding of the verified DER together with its SHA-256 hex
// fingerprint. Callers must persist and trust the returned PEM, never the raw
// input, so that the fingerprint covers every byte that is trusted.
func CanonicalCAPEM(caCertPEM string) (canonicalPEM, fingerprint string, err error) {
	cert, err := parseSingleCACert(caCertPEM)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), hex.EncodeToString(sum[:]), nil
}

// verifyCACertFingerprint checks that the SHA-256 fingerprint of caCertPEM matches
// expectedFingerprint (case-insensitive hex). Returns an error if the PEM cannot
// be parsed or the fingerprints do not match.
func verifyCACertFingerprint(caCertPEM, expectedFingerprint string) error {
	cert, err := parseSingleCACert(caCertPEM)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(cert.Raw)
	actual := hex.EncodeToString(hash[:])
	if !strings.EqualFold(actual, expectedFingerprint) {
		return fmt.Errorf(
			"CA fingerprint mismatch: expected %s, got %s — verify the fingerprint from controller --init output before trusting this CA",
			expectedFingerprint, actual)
	}
	return nil
}

// verifyPinnedCACert checks the fingerprint when both a CA cert and an
// expected fingerprint were given; with either missing there is nothing to pin.
func verifyPinnedCACert(caCertPEM, expectedFingerprint string) error {
	if caCertPEM == "" || expectedFingerprint == "" {
		return nil
	}
	return verifyCACertFingerprint(caCertPEM, expectedFingerprint)
}

// writeCACertIfSet writes caCertPEM to destPath when it is non-empty, before
// the service is registered so the service finds it on first start.
func writeCACertIfSet(caCertPEM, destPath string) error {
	if caCertPEM == "" {
		return nil
	}
	fmt.Printf("Writing CA cert to %s...\n", destPath)
	if err := writeCACert(caCertPEM, destPath); err != nil {
		return fmt.Errorf("failed to write CA cert: %w", err)
	}
	return nil
}

// writeCACert writes caCertPEM to destPath with mode 0444, creating any missing
// parent directories. ADR-013 §3: the pinned CA is public material; 0444 (immutable
// to non-root) makes it tamper-evident without hiding it.
func writeCACert(caCertPEM, destPath string) error {
	cert, err := parseSingleCACert(caCertPEM)
	if err != nil {
		return err
	}
	cleanPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	// #nosec G301 -- the service account must traverse /etc/cfgms to read the
	// public CA certificate; no private key is stored by this helper.
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
		return fmt.Errorf("failed to create CA cert directory: %w", err)
	}
	return ReplaceCACertFile(destPath, cleanPEM)
}

// ReplaceCACertFile puts certPEM at path with mode 0444. It writes a temporary file
// in the same directory and renames it over path, so a write that fails leaves the
// present file as it is.
func ReplaceCACertFile(path string, certPEM []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary CA cert file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	_, writeErr := tmp.Write(certPEM)
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("write temporary CA cert file: %w", err)
	}
	// #nosec G302 -- CA cert is public material; 0444 per ADR-013 §3
	if err := os.Chmod(tmp.Name(), 0444); err != nil {
		return fmt.Errorf("set CA cert file mode: %w", err)
	}
	if err := renameOverReadOnly(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace CA cert file: %w", err)
	}
	return nil
}

// renameOverReadOnly renames src over dst, which may be read-only, and leaves dst
// read-only. Windows does not rename over a read-only file, so there the attribute
// of dst is cleared for the rename; a rename that fails gives dst its mode back.
func renameOverReadOnly(src, dst string) error {
	replace := func() error { return atomicfile.AtomicReplace(src, dst) }
	if runtime.GOOS != "windows" {
		return replace()
	}
	present, err := os.Stat(dst)
	if errors.Is(err, os.ErrNotExist) {
		return atomicfile.RetryOnSharingViolation(replace)
	}
	if err != nil {
		return err
	}
	// #nosec G302 -- on Windows this only clears the read-only attribute
	if err := os.Chmod(dst, 0644); err != nil {
		return err
	}
	if err := atomicfile.RetryOnSharingViolation(replace); err != nil {
		return errors.Join(err, os.Chmod(dst, present.Mode().Perm()))
	}
	return os.Chmod(dst, 0444) // #nosec G302 -- CA cert is public material
}
