// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setCredentialRequestSigningCertFlags wires the module-level flags for a test run,
// authenticated via a generated admin mTLS bundle (mirrors setRoleFlags in role_test.go —
// Issue #3688 removed API-key auth from the cfg CLI). The credential store is pointed
// at a temp directory so the encrypted signing key never lands in the real user config
// directory. Returns a cleanup func.
func setCredentialRequestSigningCertFlags(t *testing.T, url string) func() {
	t.Helper()
	bundleFilePath := filepath.Join(t.TempDir(), "admin.bundle.yaml")
	generateTestBundleFile(t, bundleFilePath, "https://placeholder.local:9443")
	credDir := t.TempDir()
	ownByCurrentUser(t, credDir)
	overrideCredentialsDir(t, credDir)
	// The certificate is always written to the credential's default path under the
	// user config dir, so that dir is a temp dir too: no test writes the real one.
	configDir := t.TempDir()
	origConfigDir := userConfigDirFn
	userConfigDirFn = func() (string, error) { return configDir, nil }
	t.Cleanup(func() { userConfigDirFn = origConfigDir })
	// No session: the key is stored under the legacy name and the developer's real OS
	// keychain is never read.
	overrideSessionStore(t, nil)
	origSelector := signingCredentialSelector
	signingCredentialSelector = ""
	t.Cleanup(func() { signingCredentialSelector = origSelector })

	origURL := credentialRequestSigningCertAPIURL
	origInsecure := credentialRequestSigningCertTLSInsecure
	origBundlePath := bundlePath
	origNoBundle := noBundle
	credentialRequestSigningCertAPIURL = url
	credentialRequestSigningCertTLSInsecure = true
	bundlePath = bundleFilePath
	noBundle = false
	return func() {
		credentialRequestSigningCertAPIURL = origURL
		credentialRequestSigningCertTLSInsecure = origInsecure
		bundlePath = origBundlePath
		noBundle = origNoBundle
	}
}

// setSigningCertOutputFlags points --key-out/--cert-out/--export-plaintext-key at a
// temp directory and restores them on cleanup.
func setSigningCertOutputFlags(t *testing.T, keyOut, certOut string, exportPlain bool) {
	t.Helper()
	origKeyOut := credentialRequestSigningCertKeyOut
	origCertOut := credentialRequestSigningCertCertOut
	origExport := credentialRequestSigningCertExportPlain
	credentialRequestSigningCertKeyOut = keyOut
	credentialRequestSigningCertCertOut = certOut
	credentialRequestSigningCertExportPlain = exportPlain
	t.Cleanup(func() {
		credentialRequestSigningCertKeyOut = origKeyOut
		credentialRequestSigningCertCertOut = origCertOut
		credentialRequestSigningCertExportPlain = origExport
	})
}

// TestCredentialRequestSigningCertCmd_HappyPath is a [REQUIRED TEST]: it captures the
// exact bytes sent over the wire and asserts the request body contains only the
// public key — no private key material crosses the wire in either direction.
func TestCredentialRequestSigningCertCmd_HappyPath(t *testing.T) {
	var capturedBody []byte
	certPEM := "-----BEGIN CERTIFICATE-----\nZmFrZS1jZXJ0LWJvZHk=\n-----END CERTIFICATE-----\n"
	caPEM := "-----BEGIN CERTIFICATE-----\nZmFrZS1jYS1ib2R5\n-----END CERTIFICATE-----\n"
	expiresAt := time.Now().Add(365 * 24 * time.Hour).UTC()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/api/v1/signing-credential/request", r.URL.Path)
		var err error
		capturedBody, err = io.ReadAll(r.Body)
		require.NoError(t, err)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"certificate_pem":    certPEM,
				"ca_certificate_pem": caPEM,
				"serial_number":      "1234567890",
				"expires_at":         expiresAt.Format(time.RFC3339),
			},
		})
	}))
	defer srv.Close()

	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	defer cleanup()

	tmpDir := t.TempDir()
	keyOut := filepath.Join(tmpDir, "signing-key.pem")
	certOut := filepath.Join(tmpDir, "signing-cert.pem")
	setSigningCertOutputFlags(t, "", certOut, false)

	output := captureStdout(t, func() {
		err := runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil)
		require.NoError(t, err)
	})

	// --- [REQUIRED TEST] wire format contains only the public key ---
	require.NotEmpty(t, capturedBody)
	var wireReq map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(capturedBody, &wireReq))
	assert.Len(t, wireReq, 1, "request body must carry exactly one field")
	pubKeyRaw, hasPublicKey := wireReq["public_key_pem"]
	require.True(t, hasPublicKey, "request body must carry public_key_pem")
	assert.False(t, strings.Contains(string(capturedBody), "PRIVATE KEY"),
		"request body must never contain a PEM private-key block")

	var pubKeyPEM string
	require.NoError(t, json.Unmarshal(pubKeyRaw, &pubKeyPEM))
	block, _ := pem.Decode([]byte(pubKeyPEM))
	require.NotNil(t, block, "public_key_pem must be a valid PEM block")
	assert.Equal(t, "PUBLIC KEY", block.Type)
	sentPub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	ecdsaSentPub, ok := sentPub.(*ecdsa.PublicKey)
	require.True(t, ok, "public_key_pem must decode to an ECDSA public key")

	// --- private key: encrypted at rest in the credential store, no cleartext file ---
	_, statErr := os.Stat(keyOut)
	assert.True(t, os.IsNotExist(statErr),
		"no cleartext private key file may be written without --export-plaintext-key")

	credDir, err := credentialsDirFn()
	require.NoError(t, err)
	encPath := filepath.Join(credDir, signingCredentialName+".enc")
	rawEnc, err := os.ReadFile(encPath)
	require.NoError(t, err, "signing key must be persisted as an encrypted credential")
	assert.False(t, bytes.Contains(rawEnc, []byte("-----BEGIN")),
		"stored signing key must not contain a plaintext PEM header")
	assert.False(t, bytes.Contains(rawEnc, []byte("PRIVATE KEY")),
		"stored signing key must not contain a plaintext PEM private-key label")

	store, err := newCredentialStore()
	require.NoError(t, err)
	storedKeyPEM, err := store.Load(context.Background(), signingCredentialName)
	require.NoError(t, err)
	keyBlock, _ := pem.Decode(storedKeyPEM)
	require.NotNil(t, keyBlock)
	assert.Equal(t, "PRIVATE KEY", keyBlock.Type)
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	require.NoError(t, err)
	ecdsaPriv, ok := parsedKey.(*ecdsa.PrivateKey)
	require.True(t, ok, "stored key must be ECDSA")
	assert.True(t, ecdsaPriv.PublicKey.Equal(ecdsaSentPub),
		"stored private key's public half must equal the public key that was transmitted")

	encInfo, err := os.Stat(encPath)
	require.NoError(t, err)
	// POSIX permission bits are not meaningful on Windows (ACL-based); only
	// assert the mode where the underlying filesystem honors 0600.
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0600), encInfo.Mode().Perm(), "stored credential must be mode 0600")
	}

	// --- cert written with the server's response, at the default path and the --cert-out copy ---
	certBytes, err := os.ReadFile(certOut)
	require.NoError(t, err)
	assert.Equal(t, certPEM, string(certBytes))
	ref, err := newSigningCredentialRef(signingCredentialName, "")
	require.NoError(t, err)
	defaultBytes, err := os.ReadFile(ref.CertPath)
	require.NoError(t, err)
	assert.Equal(t, certPEM, string(defaultBytes))

	assert.Contains(t, output, "1234567890")
	assert.Contains(t, output, signingCredentialName)
	assert.Contains(t, output, certOut)
}

// TestCredentialRequestSigningCertCmd_PlaintextExportRequiresOptIn asserts --key-out
// alone is refused: the cleartext export is opt-in, and the refusal happens before any
// key is generated or any request is made.
func TestCredentialRequestSigningCertCmd_PlaintextExportRequiresOptIn(t *testing.T) {
	var requested bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requested = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	defer cleanup()

	tmpDir := t.TempDir()
	keyOut := filepath.Join(tmpDir, "signing-key.pem")
	setSigningCertOutputFlags(t, keyOut, filepath.Join(tmpDir, "signing-cert.pem"), false)

	err := runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--export-plaintext-key")
	assert.False(t, requested, "no certificate may be requested when the flags are refused")

	_, statErr := os.Stat(keyOut)
	assert.True(t, os.IsNotExist(statErr), "no key file may be written when the flags are refused")
}

// TestCredentialRequestSigningCertCmd_PlaintextExportOptIn asserts that the explicit
// opt-in exports the same key that was stored encrypted, at mode 0600, and that the
// encrypted copy is written regardless.
func TestCredentialRequestSigningCertCmd_PlaintextExportOptIn(t *testing.T) {
	certPEM := "-----BEGIN CERTIFICATE-----\nZmFrZS1jZXJ0LWJvZHk=\n-----END CERTIFICATE-----\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"certificate_pem": certPEM,
				"serial_number":   "42",
				"expires_at":      time.Now().Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339),
			},
		})
	}))
	defer srv.Close()

	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	defer cleanup()

	tmpDir := t.TempDir()
	keyOut := filepath.Join(tmpDir, "signing-key.pem")
	setSigningCertOutputFlags(t, keyOut, filepath.Join(tmpDir, "signing-cert.pem"), true)

	output := captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})
	assert.Contains(t, output, "WARNING")

	exported, err := os.ReadFile(keyOut)
	require.NoError(t, err)
	block, _ := pem.Decode(exported)
	require.NotNil(t, block)
	assert.Equal(t, "PRIVATE KEY", block.Type)

	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(keyOut)
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0600), info.Mode().Perm(), "exported key file must be mode 0600")
	}

	store, err := newCredentialStore()
	require.NoError(t, err)
	stored, err := store.Load(context.Background(), signingCredentialName)
	require.NoError(t, err)
	assert.Equal(t, string(stored), string(exported),
		"exported key must be the same key held encrypted in the credential store")
}

func TestCredentialRequestSigningCertCmd_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"FORBIDDEN","message":"strong assurance required"}}`))
	}))
	defer srv.Close()

	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	defer cleanup()

	tmpDir := t.TempDir()
	setSigningCertOutputFlags(t, "", filepath.Join(tmpDir, "signing-cert.pem"), false)

	err := runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "strong assurance required")

	// No credential material must be persisted on failure.
	_, statErr := os.Stat(credentialRequestSigningCertCertOut)
	assert.True(t, os.IsNotExist(statErr))
	ref, err := newSigningCredentialRef(signingCredentialName, "")
	require.NoError(t, err)
	_, statErr = os.Stat(ref.CertPath)
	assert.True(t, os.IsNotExist(statErr), "no certificate may be written at the default path on failure")
	credDir, err := credentialsDirFn()
	require.NoError(t, err)
	_, statErr = os.Stat(filepath.Join(credDir, signingCredentialName+".enc"))
	assert.True(t, os.IsNotExist(statErr))
}

func TestCredentialRequestSigningCertCmd_NoCredential(t *testing.T) {
	// Temp config dir and an empty session store: the developer's real session and
	// certificate are never reached.
	newSigningTestEnv(t)
	credDir := t.TempDir()
	ownByCurrentUser(t, credDir)
	overrideCredentialsDir(t, credDir)
	origURL := credentialRequestSigningCertAPIURL
	origBundlePath := bundlePath
	origNoBundle := noBundle
	credentialRequestSigningCertAPIURL = ""
	bundlePath = ""
	noBundle = true // force no-credential path
	defer func() {
		credentialRequestSigningCertAPIURL = origURL
		bundlePath = origBundlePath
		noBundle = origNoBundle
	}()

	tmpDir := t.TempDir()
	setSigningCertOutputFlags(t, "", filepath.Join(tmpDir, "signing-cert.pem"), false)

	err := runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no credential found")
}

func TestResolveSigningCredentialOutputPaths_Defaults(t *testing.T) {
	tmpDir := t.TempDir()
	origFn := userConfigDirFn
	userConfigDirFn = func() (string, error) { return tmpDir, nil }
	defer func() { userConfigDirFn = origFn }()

	setSigningCertOutputFlags(t, "", "", false)

	ref, err := newSigningCredentialRef(signingCredentialName, "")
	require.NoError(t, err)
	keyPath, certCopyPath, err := resolveSigningCredentialOutputPaths(ref)
	require.NoError(t, err)
	assert.Empty(t, keyPath, "no cleartext key path may be defaulted without the export opt-in")
	assert.Empty(t, certCopyPath, "without --cert-out the certificate is written to its default path only")
	assert.Equal(t, filepath.Join(tmpDir, "cfgms", "signing-cert.pem"), ref.CertPath)
}

// TestResolveSigningCredentialOutputPaths_CertOutAtDefaultPath proves a --cert-out that
// names the default path adds no second write.
func TestResolveSigningCredentialOutputPaths_CertOutAtDefaultPath(t *testing.T) {
	tmpDir := t.TempDir()
	origFn := userConfigDirFn
	userConfigDirFn = func() (string, error) { return tmpDir, nil }
	defer func() { userConfigDirFn = origFn }()

	ref, err := newSigningCredentialRef(signingCredentialName, "")
	require.NoError(t, err)
	sep := string(filepath.Separator)
	setSigningCertOutputFlags(t, "", filepath.Join(tmpDir, "cfgms")+sep+"."+sep+"signing-cert.pem", false)

	_, certCopyPath, err := resolveSigningCredentialOutputPaths(ref)
	require.NoError(t, err)
	assert.Empty(t, certCopyPath)
}

// TestResolveSigningCredentialOutputPaths_ExportDefaults covers --export-plaintext-key
// with no --key-out: the export falls back to the documented default path.
func TestResolveSigningCredentialOutputPaths_ExportDefaults(t *testing.T) {
	tmpDir := t.TempDir()
	origFn := userConfigDirFn
	userConfigDirFn = func() (string, error) { return tmpDir, nil }
	defer func() { userConfigDirFn = origFn }()

	setSigningCertOutputFlags(t, "", "", true)

	ref, err := newSigningCredentialRef("signing-key.conn-a", "conn-a")
	require.NoError(t, err)
	keyPath, certCopyPath, err := resolveSigningCredentialOutputPaths(ref)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(tmpDir, "cfgms", "signing-key.conn-a.pem"), keyPath)
	assert.Empty(t, certCopyPath)
}

func TestResolveSigningCredentialOutputPaths_ExplicitFlags(t *testing.T) {
	setSigningCertOutputFlags(t, "/tmp/explicit-key.pem", "/tmp/explicit-cert.pem", true)

	keyPath, certCopyPath, err := resolveSigningCredentialOutputPaths(signingCredentialRef{KeyName: signingCredentialName})
	require.NoError(t, err)
	assert.Equal(t, "/tmp/explicit-key.pem", keyPath)
	assert.Equal(t, "/tmp/explicit-cert.pem", certCopyPath)
}

// TestResolveSigningCredentialOutputPaths_KeyOutWithoutOptIn asserts --key-out is
// rejected rather than silently honored: writing a cleartext key requires the opt-in.
func TestResolveSigningCredentialOutputPaths_KeyOutWithoutOptIn(t *testing.T) {
	setSigningCertOutputFlags(t, "/tmp/explicit-key.pem", "/tmp/explicit-cert.pem", false)

	_, _, err := resolveSigningCredentialOutputPaths(signingCredentialRef{KeyName: signingCredentialName})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--export-plaintext-key")
}

func TestResolveSigningCredentialRef_Order(t *testing.T) {
	env := newSigningTestEnv(t)

	// No session, no selector: the legacy name and legacy certificate path.
	ref, err := resolveSigningCredentialRef()
	require.NoError(t, err)
	assert.Equal(t, signingCredentialName, ref.KeyName)
	assert.Equal(t, filepath.Join(env.configDir, "cfgms", "signing-cert.pem"), ref.CertPath)
	assert.Empty(t, ref.Connection)

	// Live session: derived from the active connection.
	env.connect(t, "conn-a")
	ref, err = resolveSigningCredentialRef()
	require.NoError(t, err)
	assert.Equal(t, "signing-key.conn-a", ref.KeyName)
	assert.Equal(t, filepath.Join(env.configDir, "cfgms", "signing-cert.conn-a.pem"), ref.CertPath)
	assert.Equal(t, "conn-a", ref.Connection)

	// Explicit selector wins over the session.
	signingCredentialSelector = "ops-laptop"
	ref, err = resolveSigningCredentialRef()
	require.NoError(t, err)
	assert.Equal(t, "ops-laptop", ref.KeyName)
	assert.Equal(t, filepath.Join(env.configDir, "cfgms", "signing-cert.ops-laptop.pem"), ref.CertPath)

	// A connection name that is not a valid credential filename is refused.
	signingCredentialSelector = ""
	env.connect(t, "a/b")
	_, err = resolveSigningCredentialRef()
	require.Error(t, err)
}

// TestCredentialRequestSigningCertCmd_StoresUnderSelector proves the key lands under
// the selected name, that a signing command selecting the same name can use it, and
// that the command prints the selector to use.
func TestCredentialRequestSigningCertCmd_StoresUnderSelector(t *testing.T) {
	var pubPEM string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body signingCredentialRequestBody
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		pubPEM = body.PublicKeyPEM
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
			"certificate_pem": "unused", "serial_number": "7",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		}})
	}))
	defer srv.Close()

	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	defer cleanup()
	env := newSigningTestEnv(t)
	overrideCredentialsDir(t, filepath.Join(t.TempDir(), "credentials"))
	setSigningCertOutputFlags(t, "", "", false)
	signingCredentialSelector = "ops-laptop"

	output := captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})
	assert.Contains(t, output, "--signing-credential ops-laptop")

	store, err := newCredentialStore()
	require.NoError(t, err)
	keyPEM, err := store.Load(context.Background(), "ops-laptop")
	require.NoError(t, err)
	priv, err := parsePrivKeyFromPEM(string(keyPEM))
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(pubPEM))
	require.NotNil(t, block)
	sentPub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	assert.True(t, priv.(*ecdsa.PrivateKey).PublicKey.Equal(sentPub))

	_, statErr := os.Stat(filepath.Join(env.configDir, "cfgms", "signing-cert.ops-laptop.pem"))
	assert.NoError(t, statErr, "certificate must land at the selector's default path")
}

// TestCredentialRequestSigningCertCmd_DefaultsToActiveConnection proves that with a
// live session the key is stored as signing-key.<connection>.
func TestCredentialRequestSigningCertCmd_DefaultsToActiveConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
			"certificate_pem": "unused", "serial_number": "8",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		}})
	}))
	defer srv.Close()

	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	defer cleanup()
	env := newSigningTestEnv(t)
	overrideCredentialsDir(t, filepath.Join(t.TempDir(), "credentials"))
	setSigningCertOutputFlags(t, "", "", false)
	env.connect(t, "conn-a")

	output := captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})
	assert.Contains(t, output, "--signing-credential signing-key.conn-a")

	store, err := newCredentialStore()
	require.NoError(t, err)
	_, err = store.Load(context.Background(), "signing-key.conn-a")
	require.NoError(t, err, "key must be stored under the active connection's derived name")
	_, err = store.Load(context.Background(), signingCredentialName)
	assert.Error(t, err, "the legacy name must not be written when a session is active")
	_, statErr := os.Stat(filepath.Join(env.configDir, "cfgms", "signing-cert.conn-a.pem"))
	assert.NoError(t, statErr)
}

// TestCredentialRequestSigningCertCmd_SessionStepUpNamesBundle proves a stored session
// that gets the controller's step-up challenge fails with an error naming --bundle,
// without a presence ceremony, a stored key or a certificate file.
func TestCredentialRequestSigningCertCmd_SessionStepUpNamesBundle(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	var authHeaders []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("WWW-Authenticate", `CFGMS-StepUp realm="cfgms", required="strong"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"step_up_required","required_assurance":"strong"}`))
	}))
	defer srv.Close()

	origSelection := authenticatorSelection
	origURL := credentialRequestSigningCertAPIURL
	origInsecure := credentialRequestSigningCertTLSInsecure
	origServerName := credentialRequestSigningCertServerName
	origFlow, origTerminal := presenceBrowserFlowFn, isTerminalFn
	t.Cleanup(func() {
		authenticatorSelection = origSelection
		credentialRequestSigningCertAPIURL = origURL
		credentialRequestSigningCertTLSInsecure = origInsecure
		credentialRequestSigningCertServerName = origServerName
		presenceBrowserFlowFn, isTerminalFn = origFlow, origTerminal
	})
	authenticatorSelection = ""
	credentialRequestSigningCertAPIURL = ""
	credentialRequestSigningCertTLSInsecure = false
	credentialRequestSigningCertServerName = ""
	t.Setenv(authenticatorEnvVar, "")
	t.Setenv("CFGMS_API_URL", "")
	t.Setenv("CFGMS_TLS_INSECURE", "")

	isolateBundleLookup(t)
	env := newSigningTestEnv(t)
	configDir, err := userConfigDirFn()
	require.NoError(t, err)
	require.Equal(t, env.configDir, configDir)
	setSigningCertOutputFlags(t, "", "", false)

	bindTestSession(t, &sessionRecord{
		Token:          "session-token-xyz",
		SessionID:      "sess",
		ControllerURL:  srv.URL,
		ConnectionName: "conn-a",
		AbsoluteExpiry: time.Now().Add(time.Hour),
	})

	flowCalls := 0
	isTerminalFn = func() bool { return false }
	presenceBrowserFlowFn = func(_ *APIClient, _, _ string, _ []byte, _ string) (string, error) {
		flowCalls++
		return "unexpected-token", nil
	}

	err = runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, errSigningCertNeedsBundle)
	assert.Contains(t, err.Error(), "--bundle")

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"POST /api/v1/signing-credential/request"}, requests)
	assert.Equal(t, []string{"DPoP session-token-xyz"}, authHeaders)
	assert.Equal(t, 0, flowCalls)

	store, err := newCredentialStore()
	require.NoError(t, err)
	_, err = store.Load(context.Background(), "signing-key.conn-a")
	assert.Error(t, err)
	_, err = store.Load(context.Background(), signingCredentialName)
	assert.Error(t, err)

	_, statErr := os.Stat(filepath.Join(configDir, "cfgms", "signing-cert.conn-a.pem"))
	assert.True(t, os.IsNotExist(statErr))
}

// TestCredentialRequestSigningCertCmd_BundlePresenceStillRelays proves a bundle client
// still answers a presence="required" challenge with the relay and replays the request
// with the presence token.
func TestCredentialRequestSigningCertCmd_BundlePresenceStillRelays(t *testing.T) {
	var mu sync.Mutex
	var tokens, authHeaders []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/signing-credential/request" {
			http.NotFound(w, r)
			return
		}
		token := r.Header.Get("X-Presence-Token")
		mu.Lock()
		tokens = append(tokens, token)
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if token == "" {
			w.Header().Set("WWW-Authenticate", `CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="signing-credential:request"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"step_up_required","required_assurance":"strong","presence_required":true}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"certificate_pem": "-----BEGIN CERTIFICATE-----\nZmFrZS1jZXJ0LWJvZHk=\n-----END CERTIFICATE-----\n",
				"serial_number":   "1234567890",
				"expires_at":      time.Now().Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339),
			},
		})
	}))
	defer srv.Close()

	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	defer cleanup()
	certOut := filepath.Join(t.TempDir(), "signing-cert.pem")
	setSigningCertOutputFlags(t, "", certOut, false)

	origFlow, origTerminal := presenceBrowserFlowFn, isTerminalFn
	t.Cleanup(func() { presenceBrowserFlowFn, isTerminalFn = origFlow, origTerminal })
	isTerminalFn = func() bool { return false }
	var permissions []string
	presenceBrowserFlowFn = func(_ *APIClient, _, _ string, _ []byte, permission string) (string, error) {
		permissions = append(permissions, permission)
		return "presence-token-fixed", nil
	}

	_ = captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})

	assert.Equal(t, []string{"signing-credential:request"}, permissions)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"", "presence-token-fixed"}, tokens)
	assert.Equal(t, []string{"", ""}, authHeaders, "the bundle client sends no bearer session token")
	_, statErr := os.Stat(certOut)
	assert.NoError(t, statErr)
}

// TestCredentialRequestSigningCertCmd_HelpNamesBundle proves the help text names
// --bundle and no longer promises that an active session is enough.
func TestCredentialRequestSigningCertCmd_HelpNamesBundle(t *testing.T) {
	assert.Contains(t, credentialRequestSigningCertCmd.Long, "--bundle")
	assert.NotContains(t, credentialRequestSigningCertCmd.Long, "or active session")
}

func TestResolveSigningCredentialRef_StoreErrorTextIsEscaped(t *testing.T) {
	origSelector := signingCredentialSelector
	signingCredentialSelector = ""
	t.Cleanup(func() { signingCredentialSelector = origSelector })
	fault := errors.New(storeFaultText)
	store := newFaultingSessionStore()
	store.getErr = fault
	overrideSessionStore(t, store)

	_, err := resolveSigningCredentialRef()
	assertStoreTextEscaped(t, err, fault)
}

// issueTestSigningCertPEM issues a certificate for publicKeyPEM from a fresh test issuer,
// as the controller's issuance endpoint does, so the result pairs with the caller's key.
func issueTestSigningCertPEM(publicKeyPEM string) (string, time.Time, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return "", time.Time{}, errors.New("invalid public key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", time.Time{}, err
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now()
	issuer := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test signing issuer"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "test operator"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, pub, issuerKey)
	if err != nil {
		return "", time.Time{}, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), leaf.NotAfter, nil
}

// newIssuingSigningCertServer serves the signing-credential request endpoint with a real
// certificate for the posted public key and records the last certificate it issued.
func newIssuingSigningCertServer(t *testing.T) (*httptest.Server, func() string) {
	t.Helper()
	var mu sync.Mutex
	var lastCert string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body signingCredentialRequestBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		certPEM, notAfter, err := issueTestSigningCertPEM(body.PublicKeyPEM)
		if err != nil {
			http.Error(w, "issuance failed", http.StatusBadRequest)
			return
		}
		mu.Lock()
		lastCert = certPEM
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"certificate_pem": certPEM,
			"serial_number":   "42",
			"expires_at":      notAfter.UTC().Format(time.RFC3339),
		}})
	}))
	t.Cleanup(srv.Close)
	return srv, func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastCert
	}
}

// runRequestSigningCertForConnection runs request-signing-cert against an issuing test
// server with a live session for conn-a and the given --cert-out, and returns the
// output and the certificate the server issued.
func runRequestSigningCertForConnection(t *testing.T, certOut string) (string, string) {
	t.Helper()
	srv, issuedCert := newIssuingSigningCertServer(t)
	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	t.Cleanup(cleanup)
	env := newSigningTestEnv(t)
	env.connect(t, "conn-a")
	setSigningCertOutputFlags(t, "", certOut, false)

	output := captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})
	require.NotEmpty(t, issuedCert())
	return output, issuedCert()
}

// TestCredentialRequestSigningCertCmd_CertOutStillLoadsForSigning is a [REQUIRED TEST]:
// a credential issued with a --cert-out outside the config directory is loaded by the
// signing commands with no further step, and both files hold the issued certificate.
func TestCredentialRequestSigningCertCmd_CertOutStillLoadsForSigning(t *testing.T) {
	certOut := filepath.Join(t.TempDir(), "elsewhere", "operator-signing-cert.pem")
	output, issuedCert := runRequestSigningCertForConnection(t, certOut)

	_, certPEM, err := loadSigningCredential()
	require.NoError(t, err, "a signing command selecting the same credential must load it")
	assert.Equal(t, issuedCert, string(certPEM))

	copyPEM, err := os.ReadFile(certOut) // #nosec G304 -- test temp path
	require.NoError(t, err)
	assert.Equal(t, issuedCert, string(copyPEM))

	ref, err := newSigningCredentialRef("signing-key.conn-a", "conn-a")
	require.NoError(t, err)
	assert.Contains(t, output, "Certificate: "+ref.CertPath)
	assert.Contains(t, output, certOut)
	assert.Contains(t, output, `It is chosen automatically while connection "conn-a" is active.`)
}

// TestCredentialRequestSigningCertCmd_OutputStatesRosterDelay is a [REQUIRED TEST]: the
// success output says stewards accept the certificate within 5 minutes.
func TestCredentialRequestSigningCertCmd_OutputStatesRosterDelay(t *testing.T) {
	output, _ := runRequestSigningCertForConnection(t, "")
	assert.Contains(t, output, "after their next signer roster refresh, up to 5 minutes from now")
}

// TestCredentialRequestSigningCertCmd_SigningCertEnvNamesOtherFile is a [REQUIRED TEST]:
// with CFGMS_SIGNING_CERT naming a file the command did not write, the output names that
// file and does not claim the new certificate is used automatically.
func TestCredentialRequestSigningCertCmd_SigningCertEnvNamesOtherFile(t *testing.T) {
	otherCert := filepath.Join(t.TempDir(), "pinned-signing-cert.pem")
	srv, _ := newIssuingSigningCertServer(t)
	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	t.Cleanup(cleanup)
	env := newSigningTestEnv(t)
	env.connect(t, "conn-a")
	setSigningCertOutputFlags(t, "", filepath.Join(t.TempDir(), "copy.pem"), false)
	t.Setenv("CFGMS_SIGNING_CERT", otherCert)

	output := captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})
	assert.Contains(t, output, "CFGMS_SIGNING_CERT is set: signing commands read the certificate from "+otherCert)
	assert.Contains(t, output, "will not use this certificate until CFGMS_SIGNING_CERT is unset or that file is updated")
	assert.NotContains(t, output, "chosen automatically")
	assert.Contains(t, output, "up to 5 minutes from now")
}

// TestCredentialRequestSigningCertCmd_SigningCertEnvAtCertOut proves no warning is
// printed when CFGMS_SIGNING_CERT names the --cert-out copy the command just wrote.
func TestCredentialRequestSigningCertCmd_SigningCertEnvAtCertOut(t *testing.T) {
	certOut := filepath.Join(t.TempDir(), "copy.pem")
	srv, issuedCert := newIssuingSigningCertServer(t)
	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	t.Cleanup(cleanup)
	env := newSigningTestEnv(t)
	env.connect(t, "conn-a")
	setSigningCertOutputFlags(t, "", certOut, false)
	t.Setenv("CFGMS_SIGNING_CERT", certOut)

	output := captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})
	assert.NotContains(t, output, "CFGMS_SIGNING_CERT is set")
	assert.Contains(t, output, "chosen automatically")

	_, certPEM, err := loadSigningCredential()
	require.NoError(t, err)
	assert.Equal(t, issuedCert(), string(certPEM))
}

// TestCredentialRequestSigningCertCmd_HelpStatesCertOutAndRosterDelay proves the help
// says the certificate is always written to its default path, --cert-out writes a copy,
// and stewards accept a new certificate within 5 minutes.
func TestCredentialRequestSigningCertCmd_HelpStatesCertOutAndRosterDelay(t *testing.T) {
	long := strings.Join(strings.Fields(credentialRequestSigningCertCmd.Long), " ")
	assert.Contains(t, long, "always written to the credential's default path")
	assert.Contains(t, long, "--cert-out <path> writes an extra copy")
	assert.Contains(t, long, "after their next signer roster refresh, up to 5 minutes after it is issued")

	flag := credentialRequestSigningCertCmd.Flags().Lookup("cert-out")
	require.NotNil(t, flag)
	assert.Contains(t, flag.Usage, "also write a copy")
	assert.Contains(t, flag.Usage, "always written to its default path")
}

// TestCredentialRequestSigningCertCmd_CertOutCopyFailureKeepsCredential proves a --cert-out
// copy that cannot be written still leaves a usable credential at the default path, and
// the output and the error say so.
func TestCredentialRequestSigningCertCmd_CertOutCopyFailureKeepsCredential(t *testing.T) {
	// A directory cannot be written as a file, so the copy fails after the default write.
	certOut := t.TempDir()
	srv, issuedCert := newIssuingSigningCertServer(t)
	cleanup := setCredentialRequestSigningCertFlags(t, srv.URL)
	t.Cleanup(cleanup)
	env := newSigningTestEnv(t)
	env.connect(t, "conn-a")
	setSigningCertOutputFlags(t, "", certOut, false)

	var runErr error
	output := captureStdout(t, func() {
		runErr = runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil)
	})
	require.Error(t, runErr)
	ref, err := newSigningCredentialRef("signing-key.conn-a", "conn-a")
	require.NoError(t, err)
	assert.Contains(t, runErr.Error(), "certificate written to "+ref.CertPath)
	assert.Contains(t, runErr.Error(), "--cert-out copy failed")

	assert.Contains(t, output, "serial: 42")
	assert.Contains(t, output, "Certificate: "+ref.CertPath)
	assert.NotContains(t, output, "Certificate copy")
	assert.Contains(t, output, "up to 5 minutes from now")

	_, certPEM, err := loadSigningCredential()
	require.NoError(t, err)
	assert.Equal(t, issuedCert(), string(certPEM))
}

// TestSameFilePath covers the comparison that decides whether --cert-out and
// CFGMS_SIGNING_CERT name the default certificate file.
func TestSameFilePath(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0600))
	link := filepath.Join(dir, "link.pem")
	require.NoError(t, os.Link(file, link))
	other := filepath.Join(dir, "other.pem")
	require.NoError(t, os.WriteFile(other, []byte("x"), 0600))
	sep := string(filepath.Separator)

	assert.True(t, sameFilePath(file, link), "a second name of the same file")
	assert.False(t, sameFilePath(file, other))
	assert.True(t, sameFilePath(filepath.Join(dir, "missing.pem"), dir+sep+"."+sep+"missing.pem"),
		"names of a file that does not exist are compared once cleaned")
	assert.False(t, sameFilePath(filepath.Join(dir, "missing.pem"), file))
}
