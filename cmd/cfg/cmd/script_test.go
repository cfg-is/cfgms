// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Test key generation helpers
// ---------------------------------------------------------------------------

func testGenRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

func testGenECDSAKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	return key
}

func writePrivKeyPEM(t *testing.T, dir string, key crypto.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	return path
}

func writePubKeyPEM(t *testing.T, dir string, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	path := filepath.Join(dir, "pub.pem")
	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return path
}

func writeScriptFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write script file: %v", err)
	}
	return path
}

// ---------------------------------------------------------------------------
// Sign + Verify round-trip tests
// ---------------------------------------------------------------------------

func TestSignVerifyRoundTrip_RSA_SHA256(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	if err := signScript(scriptPath, keyPath, "rsa-sha256"); err != nil {
		t.Fatalf("signScript: %v", err)
	}

	sigPath := scriptPath + ".sig"
	if _, err := os.Stat(sigPath); err != nil {
		t.Fatalf("expected .sig file to exist: %v", err)
	}

	if err := verifyScript(scriptPath, pubPath, "rsa-sha256"); err != nil {
		t.Errorf("verifyScript: expected valid, got: %v", err)
	}
}

func TestSignVerifyRoundTrip_RSA_SHA512(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "deploy.sh", "#!/bin/sh\n./deploy.sh\n")

	if err := signScript(scriptPath, keyPath, "rsa-sha512"); err != nil {
		t.Fatalf("signScript: %v", err)
	}
	if err := verifyScript(scriptPath, pubPath, "rsa-sha512"); err != nil {
		t.Errorf("verifyScript: expected valid, got: %v", err)
	}
}

func TestSignVerifyRoundTrip_RSA_SHA384(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "test.sh", "#!/bin/bash\ndate\n")

	if err := signScript(scriptPath, keyPath, "rsa-sha384"); err != nil {
		t.Fatalf("signScript: %v", err)
	}
	if err := verifyScript(scriptPath, pubPath, "rsa-sha384"); err != nil {
		t.Errorf("verifyScript: expected valid, got: %v", err)
	}
}

func TestSignVerifyRoundTrip_ECDSA_SHA256(t *testing.T) {
	dir := t.TempDir()
	key := testGenECDSAKey(t, elliptic.P256())
	keyPath := writePrivKeyPEM(t, dir, key)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho ecdsa\n")

	if err := signScript(scriptPath, keyPath, "ecdsa-sha256"); err != nil {
		t.Fatalf("signScript: %v", err)
	}
	if err := verifyScript(scriptPath, pubPath, "ecdsa-sha256"); err != nil {
		t.Errorf("verifyScript: expected valid, got: %v", err)
	}
}

func TestSignVerifyRoundTrip_ECDSA_SHA384(t *testing.T) {
	dir := t.TempDir()
	key := testGenECDSAKey(t, elliptic.P384())
	keyPath := writePrivKeyPEM(t, dir, key)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho p384\n")

	if err := signScript(scriptPath, keyPath, "ecdsa-sha384"); err != nil {
		t.Fatalf("signScript: %v", err)
	}
	if err := verifyScript(scriptPath, pubPath, "ecdsa-sha384"); err != nil {
		t.Errorf("verifyScript: expected valid, got: %v", err)
	}
}

func TestSignVerifyRoundTrip_ECDSA_SHA512(t *testing.T) {
	dir := t.TempDir()
	key := testGenECDSAKey(t, elliptic.P521())
	keyPath := writePrivKeyPEM(t, dir, key)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho p521\n")

	if err := signScript(scriptPath, keyPath, "ecdsa-sha512"); err != nil {
		t.Fatalf("signScript: %v", err)
	}
	if err := verifyScript(scriptPath, pubPath, "ecdsa-sha512"); err != nil {
		t.Errorf("verifyScript: expected valid, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Tamper detection
// ---------------------------------------------------------------------------

func TestVerify_TamperedContent_Rejected(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	if err := signScript(scriptPath, keyPath, "rsa-sha256"); err != nil {
		t.Fatalf("signScript: %v", err)
	}

	// Tamper with the script after signing
	if err := os.WriteFile(scriptPath, []byte("#!/bin/bash\nrm -rf /\n"), 0600); err != nil {
		t.Fatalf("tamper script: %v", err)
	}

	err := verifyScript(scriptPath, pubPath, "rsa-sha256")
	if err == nil {
		t.Error("expected tampered content to fail verification, but it passed")
	}
}

// ---------------------------------------------------------------------------
// Missing signature file
// ---------------------------------------------------------------------------

func TestVerify_MissingSignatureFile(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")
	// Do not create .sig file

	err := verifyScript(scriptPath, pubPath, "rsa-sha256")
	if err == nil {
		t.Error("expected error for missing .sig file, but got nil")
	}
	if !errors.Is(err, errNoSignatureFound) {
		t.Errorf("expected errNoSignatureFound, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Wrong key (key mismatch)
// ---------------------------------------------------------------------------

func TestVerify_WrongPublicKey_Rejected(t *testing.T) {
	dir := t.TempDir()
	signingKey := testGenRSAKey(t)
	wrongKey := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, signingKey)
	wrongPubPath := writePubKeyPEM(t, dir, &wrongKey.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	if err := signScript(scriptPath, keyPath, "rsa-sha256"); err != nil {
		t.Fatalf("signScript: %v", err)
	}

	err := verifyScript(scriptPath, wrongPubPath, "rsa-sha256")
	if err == nil {
		t.Error("expected wrong key to fail verification, but it passed")
	}
}

// ---------------------------------------------------------------------------
// Invalid inputs
// ---------------------------------------------------------------------------

func TestSign_MissingScriptFile(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)

	err := signScript(filepath.Join(dir, "nonexistent.sh"), keyPath, "rsa-sha256")
	if err == nil {
		t.Error("expected error for missing script file")
	}
}

func TestSign_InvalidPrivateKey(t *testing.T) {
	dir := t.TempDir()
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")
	badKeyPath := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badKeyPath, []byte("not-a-pem"), 0600); err != nil {
		t.Fatalf("write bad key: %v", err)
	}

	err := signScript(scriptPath, badKeyPath, "rsa-sha256")
	if err == nil {
		t.Error("expected error for invalid private key")
	}
}

func TestSign_UnsupportedAlgorithm(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	err := signScript(scriptPath, keyPath, "md5-rsa")
	if err == nil {
		t.Error("expected error for unsupported algorithm")
	}
}

func TestVerify_InvalidPublicKey(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	if err := signScript(scriptPath, keyPath, "rsa-sha256"); err != nil {
		t.Fatalf("signScript: %v", err)
	}

	badPubPath := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPubPath, []byte("not-a-pem"), 0600); err != nil {
		t.Fatalf("write bad pubkey: %v", err)
	}

	err := verifyScript(scriptPath, badPubPath, "rsa-sha256")
	if err == nil {
		t.Error("expected error for invalid public key")
	}
}

func TestVerify_KeyTypeMismatch(t *testing.T) {
	dir := t.TempDir()
	rsaKey := testGenRSAKey(t)
	ecKey := testGenECDSAKey(t, elliptic.P256())
	keyPath := writePrivKeyPEM(t, dir, rsaKey)
	ecPubPath := writePubKeyPEM(t, dir, &ecKey.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	// Sign with RSA
	if err := signScript(scriptPath, keyPath, "rsa-sha256"); err != nil {
		t.Fatalf("signScript: %v", err)
	}

	// Verify with ECDSA key + RSA algorithm — should fail
	err := verifyScript(scriptPath, ecPubPath, "rsa-sha256")
	if err == nil {
		t.Error("expected key type mismatch to fail, but it passed")
	}
}

// ---------------------------------------------------------------------------
// runScriptVerify handler tests (cobra-layer validation)
// ---------------------------------------------------------------------------

func TestRunScriptSign_MissingKey_ReturnsError(t *testing.T) {
	dir := t.TempDir()
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	origKey := scriptSignKey
	origAlgo := scriptSignAlgorithm
	t.Cleanup(func() {
		scriptSignKey = origKey
		scriptSignAlgorithm = origAlgo
	})
	scriptSignKey = ""
	scriptSignAlgorithm = "rsa-sha256"

	err := runScriptSign(scriptSignCmd, []string{scriptPath})
	if err == nil {
		t.Error("expected error when --key is missing for non-Authenticode path")
	}
}

func TestRunScriptVerify_MissingPubkey_ReturnsError(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	if err := signScript(scriptPath, keyPath, "rsa-sha256"); err != nil {
		t.Fatalf("signScript: %v", err)
	}

	// Simulate runScriptVerify with empty pubkey
	origPubKey := scriptVerifyPubKey
	origAlgo := scriptVerifyAlgorithm
	t.Cleanup(func() {
		scriptVerifyPubKey = origPubKey
		scriptVerifyAlgorithm = origAlgo
	})
	scriptVerifyPubKey = ""
	scriptVerifyAlgorithm = "rsa-sha256"

	err := runScriptVerify(scriptVerifyCmd, []string{scriptPath})
	if err == nil {
		t.Error("expected error when --pubkey is missing")
	}
}

func TestRunScriptVerify_ValidSignature_ReturnsNil(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	if err := signScript(scriptPath, keyPath, "rsa-sha256"); err != nil {
		t.Fatalf("signScript: %v", err)
	}

	origPubKey := scriptVerifyPubKey
	origAlgo := scriptVerifyAlgorithm
	t.Cleanup(func() {
		scriptVerifyPubKey = origPubKey
		scriptVerifyAlgorithm = origAlgo
	})
	scriptVerifyPubKey = pubPath
	scriptVerifyAlgorithm = "rsa-sha256"

	if err := runScriptVerify(scriptVerifyCmd, []string{scriptPath}); err != nil {
		t.Errorf("runScriptVerify: expected nil, got: %v", err)
	}
}

func TestRunScriptVerify_NoSignatureFile_ReturnsError(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)
	scriptPath := writeScriptFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	origPubKey := scriptVerifyPubKey
	origAlgo := scriptVerifyAlgorithm
	t.Cleanup(func() {
		scriptVerifyPubKey = origPubKey
		scriptVerifyAlgorithm = origAlgo
	})
	scriptVerifyPubKey = pubPath
	scriptVerifyAlgorithm = "rsa-sha256"

	err := runScriptVerify(scriptVerifyCmd, []string{scriptPath})
	if err == nil {
		t.Error("expected error for missing .sig file")
	}
}

// ---------------------------------------------------------------------------
// signDigest unsupported algorithm branch
// ---------------------------------------------------------------------------

func TestSignDigest_UnsupportedAlgorithm_ReturnsError(t *testing.T) {
	key := testGenRSAKey(t)
	digest := []byte("fake digest bytes")
	_, err := signDigest(digest, key, "des-cbc")
	if err == nil {
		t.Error("expected error for unsupported algorithm in signDigest")
	}
}

// ---------------------------------------------------------------------------
// verifySigBytes unsupported algorithm branch
// ---------------------------------------------------------------------------

func TestVerifySigBytes_UnsupportedAlgorithm_ReturnsError(t *testing.T) {
	key := testGenRSAKey(t)
	digest := []byte("fake digest bytes")
	sigBytes := []byte("fake sig bytes")
	err := verifySigBytes(digest, sigBytes, &key.PublicKey, "des-cbc")
	if err == nil {
		t.Error("expected error for unsupported algorithm in verifySigBytes")
	}
}

// ---------------------------------------------------------------------------
// verifyRSASig unsupported RSA algorithm branch
// ---------------------------------------------------------------------------

func TestVerifyRSASig_UnsupportedAlgorithm_ReturnsError(t *testing.T) {
	key := testGenRSAKey(t)
	digest := []byte("fake digest bytes")
	sigBytes := []byte("fake sig bytes")
	err := verifyRSASig(&key.PublicKey, digest, sigBytes, "rsa-md5")
	if err == nil {
		t.Error("expected error for unsupported RSA algorithm in verifyRSASig")
	}
}

// ---------------------------------------------------------------------------
// signRSADigest unsupported RSA algorithm branch
// ---------------------------------------------------------------------------

func TestSignRSADigest_UnsupportedAlgorithm_ReturnsError(t *testing.T) {
	key := testGenRSAKey(t)
	digest := []byte("fake digest bytes")
	_, err := signRSADigest(key, digest, "rsa-md5")
	if err == nil {
		t.Error("expected error for unsupported RSA algorithm in signRSADigest")
	}
}

// ---------------------------------------------------------------------------
// isPowerShellExt helper
// ---------------------------------------------------------------------------

func TestIsPowerShellExt(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"script.ps1", true},
		{"module.psm1", true},
		{"manifest.psd1", true},
		{"script.sh", false},
		{"script.py", false},
		{"script.PS1", true}, // case-insensitive
	}
	for _, tt := range tests {
		got := isPowerShellExt(tt.path)
		if got != tt.want {
			t.Errorf("isPowerShellExt(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

// ---------------------------------------------------------------------------
// hashContent helper
// ---------------------------------------------------------------------------

func TestHashContent_RSA_SHA256(t *testing.T) {
	content := []byte("hello world")
	h, err := hashContent(content, "rsa-sha256")
	if err != nil {
		t.Fatalf("hashContent: %v", err)
	}
	expected := sha256.Sum256(content)
	if string(h) != string(expected[:]) {
		t.Error("rsa-sha256 hash mismatch")
	}
}

func TestHashContent_ECDSA_SHA384(t *testing.T) {
	content := []byte("hello world")
	h, err := hashContent(content, "ecdsa-sha384")
	if err != nil {
		t.Fatalf("hashContent: %v", err)
	}
	expected := sha512.Sum384(content)
	if string(h) != string(expected[:]) {
		t.Error("ecdsa-sha384 hash mismatch")
	}
}

func TestHashContent_UnsupportedAlgorithm(t *testing.T) {
	_, err := hashContent([]byte("content"), "des-sha1")
	if err == nil {
		t.Error("expected error for unsupported algorithm")
	}
}

// ---------------------------------------------------------------------------
// loadPrivateKey helper
// ---------------------------------------------------------------------------

func TestLoadPrivateKey_RSA(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	keyPath := writePrivKeyPEM(t, dir, key)

	priv, err := loadPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("loadPrivateKey: %v", err)
	}
	if _, ok := priv.(*rsa.PrivateKey); !ok {
		t.Errorf("expected *rsa.PrivateKey, got %T", priv)
	}
}

func TestLoadPrivateKey_ECDSA(t *testing.T) {
	dir := t.TempDir()
	key := testGenECDSAKey(t, elliptic.P256())
	keyPath := writePrivKeyPEM(t, dir, key)

	priv, err := loadPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("loadPrivateKey: %v", err)
	}
	if _, ok := priv.(*ecdsa.PrivateKey); !ok {
		t.Errorf("expected *ecdsa.PrivateKey, got %T", priv)
	}
}

func TestLoadPrivateKey_NoPEMBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(path, []byte("not pem content"), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	_, err := loadPrivateKey(path)
	if err == nil {
		t.Error("expected error for non-PEM content")
	}
}

// ---------------------------------------------------------------------------
// loadPublicKey helper
// ---------------------------------------------------------------------------

func TestLoadPublicKey_RSA(t *testing.T) {
	dir := t.TempDir()
	key := testGenRSAKey(t)
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)

	pub, err := loadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("loadPublicKey: %v", err)
	}
	if _, ok := pub.(*rsa.PublicKey); !ok {
		t.Errorf("expected *rsa.PublicKey, got %T", pub)
	}
}

func TestLoadPublicKey_ECDSA(t *testing.T) {
	dir := t.TempDir()
	key := testGenECDSAKey(t, elliptic.P256())
	pubPath := writePubKeyPEM(t, dir, &key.PublicKey)

	pub, err := loadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("loadPublicKey: %v", err)
	}
	if _, ok := pub.(*ecdsa.PublicKey); !ok {
		t.Errorf("expected *ecdsa.PublicKey, got %T", pub)
	}
}

func TestLoadPublicKey_NoPEMBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(path, []byte("not pem content"), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	_, err := loadPublicKey(path)
	if err == nil {
		t.Error("expected error for non-PEM content in loadPublicKey")
	}
}

// ---------------------------------------------------------------------------
// authenticodeCommand (security-critical: path must reach PowerShell as data)
// ---------------------------------------------------------------------------

func TestAuthenticodeCommand_PathIsDataNotCode(t *testing.T) {
	path := "C:\\Users\\o\u2019brien\u2018x\u201a\u201b'; Remove-Item -Recurse C:\\ #$(calc).ps1"
	for _, op := range []string{authenticodeOpSign, authenticodeOpVerify} {
		cmd := authenticodeCommand(op, path)
		for _, arg := range cmd.Args {
			if strings.Contains(arg, path) || strings.Contains(arg, "\u2019") {
				t.Errorf("op %s: argument contains caller path: %q", op, arg)
			}
		}
		script := cmd.Args[len(cmd.Args)-1]
		if !strings.Contains(script, "-LiteralPath") {
			t.Errorf("op %s: script must use -LiteralPath: %s", op, script)
		}
		found := false
		for _, e := range cmd.Env {
			if e == authenticodePathEnv+"="+path {
				found = true
			}
		}
		if !found {
			t.Errorf("op %s: path not carried in %s environment variable", op, authenticodePathEnv)
		}
	}
}

func TestAuthenticodeCommand_ScriptIndependentOfPath(t *testing.T) {
	for _, op := range []string{authenticodeOpSign, authenticodeOpVerify} {
		a := authenticodeCommand(op, "a.ps1")
		b := authenticodeCommand(op, "b\u2019.ps1")
		if a.Args[len(a.Args)-1] != b.Args[len(b.Args)-1] {
			t.Errorf("op %s: script text varies with path", op)
		}
	}
}

// ---------------------------------------------------------------------------
// Script library command tests (Issue #1670)
// ---------------------------------------------------------------------------

// TestScriptList_OutputsScriptIDsInTabularForm is a REQUIRED acceptance test.
// It verifies that `cfg script list` outputs script IDs from the git repository in tabular form.
func TestScriptList_OutputsScriptIDsInTabularForm(t *testing.T) {
	scripts := []map[string]interface{}{
		{"id": "backup-all", "name": "Backup All"},
		{"id": "health-check", "name": "Health Check"},
	}

	var requestPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": scripts})
	}))
	defer server.Close()

	origURL := scriptLibURL
	origInsecure := scriptLibTLSInsecure
	t.Cleanup(func() {
		scriptLibURL = origURL
		scriptLibTLSInsecure = origInsecure
	})
	scriptLibURL = server.URL
	scriptLibTLSInsecure = true

	output := captureStdout(t, func() {
		err := runScriptList(scriptListCmd, []string{})
		if err != nil {
			t.Fatalf("runScriptList: %v", err)
		}
	})

	if requestPath != "/api/v1/scripts" {
		t.Errorf("expected request to /api/v1/scripts, got %s", requestPath)
	}
	if !containsStr(output, "backup-all") {
		t.Errorf("expected output to contain 'backup-all', got:\n%s", output)
	}
	if !containsStr(output, "health-check") {
		t.Errorf("expected output to contain 'health-check', got:\n%s", output)
	}
	// Verify tabular header is present.
	if !containsStr(output, "ID") || !containsStr(output, "NAME") {
		t.Errorf("expected tabular header in output, got:\n%s", output)
	}
}

// TestScriptList_EmptyReturnsMessage verifies that an empty script list prints a user-friendly message.
func TestScriptList_EmptyReturnsMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": []interface{}{}})
	}))
	defer server.Close()

	origURL := scriptLibURL
	origInsecure := scriptLibTLSInsecure
	t.Cleanup(func() {
		scriptLibURL = origURL
		scriptLibTLSInsecure = origInsecure
	})
	scriptLibURL = server.URL
	scriptLibTLSInsecure = true

	output := captureStdout(t, func() {
		err := runScriptList(scriptListCmd, []string{})
		if err != nil {
			t.Fatalf("runScriptList: %v", err)
		}
	})

	if !containsStr(output, "No scripts found") {
		t.Errorf("expected 'No scripts found' message, got:\n%s", output)
	}
}

// TestScriptList_ServerErrorReturnsError verifies that a non-OK response propagates as an error.
func TestScriptList_ServerErrorReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
	}))
	defer server.Close()

	origURL := scriptLibURL
	origInsecure := scriptLibTLSInsecure
	t.Cleanup(func() {
		scriptLibURL = origURL
		scriptLibTLSInsecure = origInsecure
	})
	scriptLibURL = server.URL
	scriptLibTLSInsecure = true

	err := runScriptList(scriptListCmd, []string{})
	if err == nil {
		t.Error("expected error for non-OK response, got nil")
	}
}

// TestScriptShow_PrintsScriptDetails verifies that runScriptShow prints the script JSON.
func TestScriptShow_PrintsScriptDetails(t *testing.T) {
	var capturedPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"metadata": map[string]interface{}{"id": "backup-all", "name": "Backup All"},
				"content":  "#!/bin/bash\necho backup\n",
			},
		})
	}))
	defer server.Close()

	origURL := scriptLibURL
	origInsecure := scriptLibTLSInsecure
	t.Cleanup(func() {
		scriptLibURL = origURL
		scriptLibTLSInsecure = origInsecure
	})
	scriptLibURL = server.URL
	scriptLibTLSInsecure = true

	output := captureStdout(t, func() {
		err := runScriptShow(scriptShowCmd, []string{"backup-all"})
		if err != nil {
			t.Fatalf("runScriptShow: %v", err)
		}
	})

	if capturedPath != "/api/v1/scripts/backup-all" {
		t.Errorf("expected path /api/v1/scripts/backup-all, got %s", capturedPath)
	}
	if !containsStr(output, "backup-all") {
		t.Errorf("expected output to contain script ID, got:\n%s", output)
	}
}

// TestScriptSetPrivilege_InvalidParamBinding verifies that malformed --param-binding returns an error.
func TestScriptSetPrivilege_InvalidParamBinding(t *testing.T) {
	origBindings := scriptPrivilegeBindings
	t.Cleanup(func() { scriptPrivilegeBindings = origBindings })
	scriptPrivilegeBindings = []string{"bad-format"}

	err := runScriptSetPrivilege(scriptSetPrivilegeCmd, []string{"some-script"})
	if err == nil {
		t.Error("expected error for invalid --param-binding, got nil")
	}
}

// containsStr is a helper that checks whether substr appears in s.
func containsStr(s, substr string) bool {
	return strings.Contains(s, substr)
}

// TestScriptLibCmds_ServerNameFlagRegistered verifies that --server-name is
// registered on every script library subcommand alongside --tls-insecure (Issue #3174).
func TestScriptLibCmds_ServerNameFlagRegistered(t *testing.T) {
	for _, cmd := range []*cobra.Command{scriptListCmd, scriptShowCmd, scriptSetPrivilegeCmd} {
		if cmd.Flags().Lookup("server-name") == nil {
			t.Errorf("--server-name flag must be registered on script %s", cmd.Name())
		}
	}
}

// useCountingScriptLib points the script library commands at a server that counts the
// requests it gets and answers each with one script.
func useCountingScriptLib(t *testing.T) (requests *atomic.Int32, paths chan string) {
	t.Helper()
	requests, paths = &atomic.Int32{}, make(chan string, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		paths <- r.Method + " " + r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"metadata": map[string]any{"id": "ok-id"}}})
	}))
	t.Cleanup(server.Close)
	origURL, origInsecure := scriptLibURL, scriptLibTLSInsecure
	t.Cleanup(func() { scriptLibURL, scriptLibTLSInsecure = origURL, origInsecure })
	scriptLibURL, scriptLibTLSInsecure = server.URL, true
	return requests, paths
}

// script show and set-privilege check <id> in their Args, which cobra runs before RunE,
// so no request is made for a value that is not a script id.
func TestScriptIDCommands_BadIDRefusedBeforeAnyRequest(t *testing.T) {
	ciReportOnFailure(t)
	for _, sub := range []string{"show", "set-privilege"} {
		for _, id := range []string{"../x", "..", "a\\b", "con.txt"} {
			t.Run(sub+"/"+id, func(t *testing.T) {
				ciReportOnFailure(t)
				requests, _ := useCountingScriptLib(t)

				err := executeScriptCommand(t, "script", sub, id)

				assertRefusedNothingSent(t, err, "<id>", "must be a script id", id)
				assert.Zero(t, requests.Load(), "nothing is sent")
			})
		}
	}
}

// The Args check still takes exactly one <id>, and an id that passes it is sent.
func TestScriptShow_ArgsTakeOneCheckedID(t *testing.T) {
	ciReportOnFailure(t)
	requests, paths := useCountingScriptLib(t)

	err := executeScriptCommand(t, "script", "show")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "accepts 1 arg(s)")
	require.Error(t, executeScriptCommand(t, "script", "show", "a", "b"))
	assert.Zero(t, requests.Load())

	require.NoError(t, executeScriptCommand(t, "script", "show", "a..b"))
	assert.Equal(t, int32(1), requests.Load())
	assert.Equal(t, "GET /api/v1/scripts/a..b", <-paths)
}
