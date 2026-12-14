// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"text/tabwriter"
	"time"

	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeRunAPIResponse encodes a standard { "data": ..., "timestamp": ... } response.
func writeRunAPIResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"data":      data,
		"timestamp": time.Now().UTC(),
	})
}

// generateTestBundleWithRSA writes an admin bundle file containing a fresh RSA
// private key and a self-signed certificate to dir, then returns the file path.
func generateTestBundleWithRSA(t *testing.T, dir string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-operator"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	b := &certbundle.Bundle{
		KeyPEM:  keyPEM,
		CertPEM: certPEM,
		CAPEM:   certPEM,
	}
	p := dir + "/admin.bundle.yaml"
	require.NoError(t, certbundle.Write(p, b))
	return p
}

// generateTestSigningCredential creates a payload-signing ECDSA keypair and
// self-signed certificate, stores the private key in the credential store under
// signingCredentialName, and writes the certificate PEM to CFGMS_SIGNING_CERT — all
// under a fresh t.TempDir() so nothing touches the real user config directory. This is
// signCommandContent's credential source since Issue #3696 switched client-side
// payload signing from the admin bundle to the zero-custody CSR-issued credential; the
// steward-side dispatch tests only exercise transport/business logic and don't care
// about chain-of-trust, so a self-signed cert (unlike sigTestOperatorCert in
// features/steward/commands) is sufficient here.
func generateTestSigningCredential(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	ownByCurrentUser(t, dir)
	overrideCredentialsDir(t, dir)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-signing-credential"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	credStore, err := newCredentialStore()
	require.NoError(t, err)
	require.NoError(t, credStore.Store(context.Background(), signingCredentialName, keyPEM))

	certPath := filepath.Join(dir, "signing-cert.pem")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0600))
	t.Setenv("CFGMS_SIGNING_CERT", certPath)
}

// saveStewardRunGlobals captures the current values of all run-command flag variables
// and all global function variables that affect bundle resolution, then restores them
// via t.Cleanup so tests cannot pollute each other's state. It also provisions a test
// payload-signing credential (Issue #3696) so run-command/exec tests that reach
// signCommandContent find one — harmless for tests (e.g. run-script) that never sign.
func saveStewardRunGlobals(t *testing.T) {
	t.Helper()
	generateTestSigningCredential(t)
	// No active session: signing resolves the legacy signing-key credential and never
	// reads the developer's real OS keychain.
	overrideSessionStore(t, nil)
	origSelector := signingCredentialSelector
	signingCredentialSelector = ""
	t.Cleanup(func() { signingCredentialSelector = origSelector })
	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origTarget := stewardRunTarget
	origScript := stewardRunScript
	origVersion := stewardRunVersion
	origParams := stewardRunParams
	origWait := stewardRunWait
	origSkipOffline := stewardRunSkipOffline
	origRunTenant := stewardRunTenant
	origWaitTimeout := stewardRunWaitTimeout
	origShell := stewardRunShell
	origDevice := stewardRunResultDevice
	origPollInterval := runWaitPollInterval
	origBP := bundlePath
	origNoBundle := noBundle
	origUserConfigDir := userConfigDirFn
	origSystemBundle := systemBundlePathFn
	// exec vars
	origExecCmd := stewardExecCommand
	origExecShell := stewardExecShell
	origExecTimeout := stewardExecTimeout
	origExecDispatchMargin := stewardExecDispatchMargin
	origExecJSON := stewardExecJSONOutput
	// confirm gate and JSON output vars
	origYes := stewardYes
	origScriptJSON := stewardRunScriptJSONOutput
	origCommandJSON := stewardRunCommandJSONOutput
	// Every run-script test names an exact version unless it clears it on purpose.
	stewardRunVersion = "1.0.0"
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardRunTarget = origTarget
		stewardRunScript = origScript
		stewardRunVersion = origVersion
		stewardRunParams = origParams
		stewardRunWait = origWait
		stewardRunSkipOffline = origSkipOffline
		stewardRunTenant = origRunTenant
		stewardRunWaitTimeout = origWaitTimeout
		stewardRunShell = origShell
		stewardRunResultDevice = origDevice
		runWaitPollInterval = origPollInterval
		bundlePath = origBP
		noBundle = origNoBundle
		userConfigDirFn = origUserConfigDir
		systemBundlePathFn = origSystemBundle
		stewardExecCommand = origExecCmd
		stewardExecShell = origExecShell
		stewardExecTimeout = origExecTimeout
		stewardExecDispatchMargin = origExecDispatchMargin
		stewardExecJSONOutput = origExecJSON
		stewardYes = origYes
		stewardRunScriptJSONOutput = origScriptJSON
		stewardRunCommandJSONOutput = origCommandJSON
	})
}

// ---------------------------------------------------------------------------
// run-script tests
// ---------------------------------------------------------------------------

func TestStewardRunScript_AsyncReturnsRunID(t *testing.T) {
	var requestPath, requestMethod string
	var requestBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve":
			// Single match — confirm gate is a no-op.
			writeRunAPIResponse(w, []map[string]interface{}{{"id": "s1", "status": "online"}})
		default:
			requestPath = r.URL.Path
			requestMethod = r.Method
			requestBody, _ = io.ReadAll(r.Body)
			writeRunAPIResponse(w, map[string]string{"run_id": "run-abc123"})
		}
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunTarget = "os:linux"
	stewardRunVersion = "1.2.0"
	stewardRunWait = false

	output := captureStdout(t, func() {
		err := runRunScript(stewardRunScriptCmd, []string{})
		require.NoError(t, err)
	})

	assert.Equal(t, http.MethodPost, requestMethod)
	assert.Equal(t, "/api/v1/runs/script", requestPath)
	assert.Contains(t, output, "run-abc123")

	// Verify request body fields
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(requestBody, &body))
	assert.Equal(t, "my-script", body["script_id"])
	assert.Equal(t, "os:linux", body["target"])
	assert.Equal(t, "1.2.0", body["script_version"])
}

// [REQUIRED TEST] a run-script without --version fails before any request: the
// controller never sees the call, so no version can be resolved to latest.
func TestStewardRunScript_MissingVersionFailsBeforeAnyRequest(t *testing.T) {
	for name, version := range map[string]string{"empty": "", "whitespace": "  \t"} {
		t.Run(name, func(t *testing.T) {
			var requests int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&requests, 1)
				writeRunAPIResponse(w, map[string]string{"run_id": "run-should-not-exist"})
			}))
			defer server.Close()

			saveStewardRunGlobals(t)
			stewardURL = server.URL
			stewardTLSInsecure = true
			stewardRunScript = "my-script"
			stewardRunTarget = "os:linux"
			stewardRunVersion = version

			err := runRunScript(stewardRunScriptCmd, []string{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--version")
			assert.Zero(t, atomic.LoadInt32(&requests), "no request may be made without --version")
		})
	}
}

func TestStewardRunScript_TenantFlagSentAsEscapedQuery(t *testing.T) {
	var rawQuery string
	var query map[string][]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		query = r.URL.Query()
		writeRunAPIResponse(w, map[string]string{"run_id": "run-tenant"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunTenant = "msp a&x=1"

	_ = captureStdout(t, func() {
		require.NoError(t, runRunScript(stewardRunScriptCmd, []string{}))
	})

	assert.Equal(t, "tenant=msp+a%26x%3D1", rawQuery)
	assert.Equal(t, []string{"msp a&x=1"}, query["tenant"])
	assert.Len(t, query, 1, "the tenant is the only query parameter")
}

func TestStewardRunScript_NoTenantFlagSendsNoQuery(t *testing.T) {
	var rawQuery string
	var requestBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		requestBody, _ = io.ReadAll(r.Body)
		writeRunAPIResponse(w, map[string]string{"run_id": "run-no-tenant"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"

	_ = captureStdout(t, func() {
		require.NoError(t, runRunScript(stewardRunScriptCmd, []string{}))
	})

	assert.Empty(t, rawQuery)
	assert.NotContains(t, string(requestBody), "tenant")
}

func TestStewardRunScript_TenantFlagRegistered(t *testing.T) {
	flag := stewardRunScriptCmd.Flags().Lookup("tenant")
	require.NotNil(t, flag)
	assert.Equal(t, "Tenant to run in (root-scoped callers)", flag.Usage)
}

func TestStewardRunScript_NonOKStatusReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid selector"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"

	err := runRunScript(stewardRunScriptCmd, []string{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "400")
}

func TestStewardRunScript_SkipOfflineIncludedInBody(t *testing.T) {
	var requestBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestBody, _ = io.ReadAll(r.Body)
		writeRunAPIResponse(w, map[string]string{"run_id": "run-skip-offline"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunSkipOffline = true

	_ = captureStdout(t, func() {
		require.NoError(t, runRunScript(stewardRunScriptCmd, []string{}))
	})

	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(requestBody, &body))
	assert.Equal(t, true, body["skip_offline"])
}

func TestStewardRunScript_ParamsIncludedInBody(t *testing.T) {
	var requestBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestBody, _ = io.ReadAll(r.Body)
		writeRunAPIResponse(w, map[string]string{"run_id": "run-params"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunParams = []string{"env=prod", "region=us-east-1"}

	_ = captureStdout(t, func() {
		require.NoError(t, runRunScript(stewardRunScriptCmd, []string{}))
	})

	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(requestBody, &body))
	params, ok := body["params"].(map[string]interface{})
	require.True(t, ok, "params must be a JSON object")
	assert.Equal(t, "prod", params["env"])
	assert.Equal(t, "us-east-1", params["region"])
}

func TestStewardRunScript_InvalidParamReturnsError(t *testing.T) {
	saveStewardRunGlobals(t)
	stewardRunParams = []string{"no-equals-sign"}

	err := runRunScript(stewardRunScriptCmd, []string{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no-equals-sign")
}

// ---------------------------------------------------------------------------
// [REQUIRED TEST] run-command — base64-encodes content + includes signature block
// ---------------------------------------------------------------------------

func TestStewardRunCommand_SignsAndBase64Encodes(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	var capturedBody []byte
	var capturedPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve":
			// Single match — confirm gate is a no-op.
			writeRunAPIResponse(w, []map[string]interface{}{{"id": "s1", "status": "online"}})
		default:
			capturedPath = r.URL.Path
			capturedBody, _ = io.ReadAll(r.Body)
			writeRunAPIResponse(w, map[string]string{"run_id": "cmd-run-id"})
		}
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardRunShell = "bash"
	stewardRunTarget = "os:linux"

	output := captureStdout(t, func() {
		err := runRunCommand(stewardRunCommandCmd, []string{"echo hello"})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/runs/command", capturedPath)
	assert.Contains(t, output, "cmd-run-id")

	// Parse the captured request body and verify it
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(capturedBody, &body))

	// content must be base64-encoded
	contentB64, ok := body["content"].(string)
	require.True(t, ok, "content field must be present and a string")
	decoded, err := base64.StdEncoding.DecodeString(contentB64)
	require.NoError(t, err, "content must be valid base64")
	assert.Equal(t, "echo hello", string(decoded))

	// signature block must be present with all required fields. The signature comes
	// from the payload-signing credential (Issue #3696) generateTestSigningCredential
	// provisions inside saveStewardRunGlobals — an ECDSA key — not from the RSA admin
	// bundle above, which now authenticates only the API connection.
	sigRaw, ok := body["signature"]
	require.True(t, ok, "signature block must be present in request body")
	sigMap, ok := sigRaw.(map[string]interface{})
	require.True(t, ok, "signature must be a JSON object")
	assert.Equal(t, "ecdsa-sha256", sigMap["algorithm"], "algorithm must be ecdsa-sha256 for the payload-signing credential's ECDSA key")
	assert.NotEmpty(t, sigMap["value"], "signature value must not be empty")
	assert.NotEmpty(t, sigMap["public_key"], "public_key must not be empty")

	// signature value must be valid base64
	sigVal, _ := sigMap["value"].(string)
	_, err = base64.StdEncoding.DecodeString(sigVal)
	require.NoError(t, err, "signature value must be valid base64")
}

func TestStewardRunCommand_FailsWithoutBundleKey(t *testing.T) {
	saveStewardRunGlobals(t)

	// Redirect bundle lookup to an empty temp dir (no bundle file)
	emptyDir := t.TempDir()
	bundlePath = ""
	userConfigDirFn = func() (string, error) { return emptyDir, nil }
	systemBundlePathFn = func() string { return emptyDir + "/nonexistent.bundle.yaml" }
	noBundle = false
	stewardRunShell = "bash"

	err := runRunCommand(stewardRunCommandCmd, []string{"echo hello"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bundle")
}

// TestStewardRunCommand_FailsWhenBundleHasNoKey verifies that a bundle without a
// private key fails run-command. Since Issue #3694, target resolution (a real API
// call requiring a working mTLS client) happens before signing, so the bundle's
// missing key now surfaces as a client-construction failure (X509 key pair load)
// rather than the deeper "no private key" signing error the pre-#3694 ordering
// produced — both are the same underlying defect (no usable signing key in the
// bundle), just detected at a different layer.
func TestStewardRunCommand_FailsWhenBundleHasNoKey(t *testing.T) {
	dir := t.TempDir()

	// Write bundle without a private key
	b := &certbundle.Bundle{
		CertPEM: "cert-placeholder",
		CAPEM:   "ca-placeholder",
		// KeyPEM intentionally empty
	}
	bundleFile := dir + "/admin.bundle.yaml"
	require.NoError(t, certbundle.Write(bundleFile, b))

	saveStewardRunGlobals(t)
	bundlePath = bundleFile
	stewardRunShell = "bash"

	err := runRunCommand(stewardRunCommandCmd, []string{"echo hello"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate", "must fail cleanly on a bundle with no usable key material")
}

func TestStewardRunCommand_ReadsFileWhenArgIsFilePath(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	scriptFile := dir + "/script.sh"
	require.NoError(t, writeFileContent(scriptFile, "#!/bin/bash\necho from-file"))

	var capturedBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve" {
			// Broadcast (no --target) resolves "all" for the operator envelope's
			// target list (Issue #3694).
			writeRunAPIResponse(w, []map[string]interface{}{{"id": "s1", "status": "online"}})
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		writeRunAPIResponse(w, map[string]string{"run_id": "file-run-id"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardRunShell = "bash"

	_ = captureStdout(t, func() {
		require.NoError(t, runRunCommand(stewardRunCommandCmd, []string{scriptFile}))
	})

	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(capturedBody, &body))
	contentB64, _ := body["content"].(string)
	decoded, err := base64.StdEncoding.DecodeString(contentB64)
	require.NoError(t, err)
	assert.Equal(t, "#!/bin/bash\necho from-file", string(decoded))
}

// writeFileContent is a test helper that writes content to path.
func writeFileContent(path, content string) error {
	return os.WriteFile(path, []byte(content), 0600)
}

// ---------------------------------------------------------------------------
// run-status tests
// ---------------------------------------------------------------------------

func TestStewardRunStatus_PrintsStatusAndCounts(t *testing.T) {
	var requestPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		writeRunAPIResponse(w, map[string]interface{}{
			"run_id":         "run-status-id",
			"status":         "running",
			"job_count":      3,
			"completed_jobs": 1,
			"failed_jobs":    0,
		})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		err := runRunStatus(stewardRunStatusCmd, []string{"run-status-id"})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/runs/run-status-id", requestPath)
	assert.Contains(t, output, "running")
	assert.Contains(t, output, "3")
	assert.Contains(t, output, "1")
}

func TestStewardRunStatus_PrintsScriptVersionAndHash(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRunAPIResponse(w, map[string]interface{}{
			"run_id":                   "run-status-id",
			"status":                   "completed",
			"job_count":                1,
			"completed_jobs":           1,
			"failed_jobs":              0,
			"script_version":           "v3",
			"script_hash":              "9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f",
			"script_version_requested": "",
		})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		require.NoError(t, runRunStatus(stewardRunStatusCmd, []string{"run-status-id"}))
	})

	assert.Contains(t, output, "Version:   v3\n")
	assert.Contains(t, output, "Hash:      9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f\n")
}

func TestStewardRunStatus_WithoutScriptVersionPrintsNoVersionLines(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRunAPIResponse(w, map[string]interface{}{
			"run_id":         "run-status-id",
			"status":         "running",
			"job_count":      3,
			"completed_jobs": 1,
			"failed_jobs":    0,
		})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		require.NoError(t, runRunStatus(stewardRunStatusCmd, []string{"run-status-id"}))
	})

	assert.Equal(t, "Run ID:    run-status-id\nStatus:    running\nJobs:      3 total, 1 completed, 0 failed\n", output)
}

func TestStewardRunStatus_NotFoundReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runRunStatus(stewardRunStatusCmd, []string{"nonexistent-run"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nonexistent-run")
}

func TestStewardRunStatus_NonOKStatusReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runRunStatus(stewardRunStatusCmd, []string{"some-run-id"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "500")
}

// ---------------------------------------------------------------------------
// run-result tests
// ---------------------------------------------------------------------------

func TestStewardRunResult_PrintsJobInfo(t *testing.T) {
	var requestPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		writeRunAPIResponse(w, []map[string]interface{}{
			{
				"job_id":       "job-001",
				"run_id":       "run-result-id",
				"device_id":    "device-alpha",
				"execution_id": "exec-111",
				"status":       "completed",
			},
			{
				"job_id":    "job-002",
				"run_id":    "run-result-id",
				"device_id": "device-beta",
				"status":    "pending",
			},
		})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunResultDevice = ""

	output := captureStdout(t, func() {
		err := runRunResult(stewardRunResultCmd, []string{"run-result-id"})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/runs/run-result-id/jobs", requestPath)
	assert.Contains(t, output, "device-alpha")
	assert.Contains(t, output, "device-beta")
	assert.Contains(t, output, "completed")
	assert.Contains(t, output, "pending")
}

func TestStewardRunResult_DeviceFilterShowsOnlyMatchingJobs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRunAPIResponse(w, []map[string]interface{}{
			{"job_id": "job-001", "device_id": "device-alpha", "status": "completed"},
			{"job_id": "job-002", "device_id": "device-beta", "status": "running"},
		})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunResultDevice = "device-alpha"

	output := captureStdout(t, func() {
		err := runRunResult(stewardRunResultCmd, []string{"run-result-id"})
		require.NoError(t, err)
	})

	assert.Contains(t, output, "device-alpha")
	assert.NotContains(t, output, "device-beta")
}

func TestStewardRunResult_PrintsVersionAndHashColumns(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRunAPIResponse(w, []map[string]interface{}{
			{"job_id": "job-001", "device_id": "device-alpha", "status": "completed", "script_version": "1.2.0", "script_hash": "1a3c5e7f9b0d2f4a6c8e0a2c4e6f8b1d3f5a7c9e1b3d5f7a9c0e2a4c6e8f0b2d"},
			{"job_id": "job-002", "device_id": "device-beta", "status": "pending"},
			{"job_id": "job-003", "device_id": "device-gamma", "status": "completed", "script_version": "1.1.0", "script_hash": "2b4d6f8a0c1e3a5b7d9f1c3e5a7b9d0f2a4c6e8b0d1f3a5c7e9a1c3e5b7d9f0a"},
		})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunResultDevice = ""

	output := captureStdout(t, func() {
		require.NoError(t, runRunResult(stewardRunResultCmd, []string{"run-result-id"}))
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 5)
	assert.Equal(t, []string{"DEVICE", "STATUS", "JOB", "ID", "EXECUTION", "ID", "VERSION", "HASH"}, strings.Fields(lines[0]))
	assert.Equal(t, []string{"device-alpha", "completed", "job-001", "1.2.0", "1a3c5e7f9b0d2f4a6c8e0a2c4e6f8b1d3f5a7c9e1b3d5f7a9c0e2a4c6e8f0b2d"}, strings.Fields(lines[2]))
	assert.Equal(t, []string{"device-beta", "pending", "job-002", "-", "-"}, strings.Fields(lines[3]))
	assert.Equal(t, []string{"device-gamma", "completed", "job-003", "1.1.0", "2b4d6f8a0c1e3a5b7d9f1c3e5a7b9d0f2a4c6e8b0d1f3a5c7e9a1c3e5b7d9f0a"}, strings.Fields(lines[4]))
}

func TestStewardRunResult_WithoutVersionsPrintsNoVersionColumns(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRunAPIResponse(w, []map[string]interface{}{
			{"job_id": "job-001", "device_id": "device-alpha", "execution_id": "exec-111", "status": "completed"},
		})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunResultDevice = ""

	output := captureStdout(t, func() {
		require.NoError(t, runRunResult(stewardRunResultCmd, []string{"run-result-id"}))
	})

	var legacy bytes.Buffer
	w := tabwriter.NewWriter(&legacy, 0, 0, 2, ' ', 0)
	_, err := fmt.Fprint(w, "DEVICE\tSTATUS\tJOB ID\tEXECUTION ID\n"+
		"------\t------\t------\t------------\n"+
		"device-alpha\tcompleted\tjob-001\texec-111\n")
	require.NoError(t, err)
	require.NoError(t, w.Flush())
	assert.Equal(t, legacy.String(), output, "a job list without versions prints the table as before")
}

func TestStewardRunResult_ResultColumnPrefersResultDetail(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "execution_id": "exec-111", "status": "failed", "result_code": "unsupported", "result_detail": "steward too old: it does not support this action"},
		{"job_id": "job-002", "device_id": "device-beta", "execution_id": "exec-222", "status": "failed", "result_code": "future_code", "result_detail": "controller words"},
		{"job_id": "job-003", "device_id": "device-gamma", "execution_id": "exec-333", "status": "failed", "result_code": "refused"},
		{"job_id": "job-004", "device_id": "device-delta", "execution_id": "exec-444", "status": "completed"},
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 6)
	assert.Equal(t, []string{"DEVICE", "STATUS", "JOB", "ID", "EXECUTION", "ID", "RESULT"}, strings.Fields(lines[0]))
	want := map[string]string{
		"device-alpha": "steward too old: it does not support this action",
		"device-beta":  "controller words",
		"device-gamma": "refused: locked down",
		"device-delta": "-",
	}
	for _, line := range lines[2:] {
		device := strings.Fields(line)[0]
		suffix, ok := want[device]
		require.True(t, ok, "unexpected row %q", line)
		assert.True(t, strings.HasSuffix(strings.TrimRight(line, " "), suffix), "%s row %q does not end with %q", device, line, suffix)
		delete(want, device)
	}
	assert.Empty(t, want, "every job prints one row")
	assert.NotContains(t, output, "unrecognised", "the controller's sentence replaces the CLI words for a code it does not know")
	assert.NotContains(t, output, "DETAIL")
}

func TestStewardRunResult_ResultDetailHasNoControlCharacters(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "execution_id": "exec-111", "status": "expired", "result_detail": "expired\x1b[31m\tnot run\n"},
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 3, "a newline in the detail does not start a new table line")
	assert.Equal(t, []string{"DEVICE", "STATUS", "JOB", "ID", "EXECUTION", "ID", "RESULT"}, strings.Fields(lines[0]))
	assert.NotContains(t, output, "\x1b")
	assert.NotContains(t, output, "\t")
	assert.Contains(t, output, "expired?[31m?not run?")
}

func TestStewardRunResult_PrintsVersionHashAndResultDetail(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "execution_id": "exec-111", "status": "failed", "script_version": "1.2.0", "script_hash": "1a3c5e7f9b0d2f4a6c8e0a2c4e6f8b1d3f5a7c9e1b3d5f7a9c0e2a4c6e8f0b2d", "result_detail": "sent, no result reported"},
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 3)
	assert.Equal(t, []string{"DEVICE", "STATUS", "JOB", "ID", "EXECUTION", "ID", "VERSION", "HASH", "RESULT"}, strings.Fields(lines[0]))
	assert.True(t, strings.HasSuffix(strings.TrimRight(lines[2], " "), "sent, no result reported"), lines[2])
	assert.Contains(t, lines[2], "1.2.0")
}

func TestStewardRunResult_DeviceFilterDecidesResultColumn(t *testing.T) {
	jobs := []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "execution_id": "exec-111", "status": "completed"},
		{"job_id": "job-002", "device_id": "device-beta", "execution_id": "exec-222", "status": "expired", "result_detail": "expired, not run"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRunAPIResponse(w, jobs)
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunResultDevice = "device-alpha"

	output := captureStdout(t, func() {
		require.NoError(t, runRunResult(stewardRunResultCmd, []string{"run-result-id"}))
	})

	assert.NotContains(t, output, "RESULT", "a filtered-out job's detail adds no column")
	assert.NotContains(t, output, "expired, not run")
	assert.Contains(t, output, "device-alpha")
}

func TestStewardRunResult_HelpDescribesResultColumn(t *testing.T) {
	assert.Contains(t, stewardRunResultCmd.Long, "The RESULT column shows the controller's text")
	assert.Contains(t, stewardRunResultCmd.Long, "else the CLI's words for the result code")
}

func TestStewardRunResult_NotFoundReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runRunResult(stewardRunResultCmd, []string{"missing-run"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing-run")
}

// ---------------------------------------------------------------------------
// run-cancel tests
// ---------------------------------------------------------------------------

func TestStewardRunCancel_CallsDeleteAndPrintsConfirmation(t *testing.T) {
	var requestPath, requestMethod string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		requestMethod = r.Method
		writeRunAPIResponse(w, map[string]bool{"cancelled": true})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		err := runRunCancel(stewardRunCancelCmd, []string{"cancel-run-id"})
		require.NoError(t, err)
	})

	assert.Equal(t, http.MethodDelete, requestMethod)
	assert.Equal(t, "/api/v1/runs/cancel-run-id", requestPath)
	assert.Contains(t, output, "cancel-run-id")
}

func TestStewardRunCancel_NotFoundReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runRunCancel(stewardRunCancelCmd, []string{"ghost-run"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ghost-run")
}

func TestStewardRunCancel_AlreadyTerminalReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "already terminal"})
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runRunCancel(stewardRunCancelCmd, []string{"done-run"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "done-run")
}

// ---------------------------------------------------------------------------
// [REQUIRED TEST] --wait — exits 0 and prints completion summary on second poll
// ---------------------------------------------------------------------------

func TestStewardRunWait_CompletesOnSecondPoll(t *testing.T) {
	var pollCount int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/runs/script":
			writeRunAPIResponse(w, map[string]string{"run_id": "wait-run-id"})
		case r.Method == http.MethodGet:
			n := atomic.AddInt32(&pollCount, 1)
			status := "running"
			completed := 0
			if n >= 2 {
				status = "completed"
				completed = 2
			}
			writeRunAPIResponse(w, map[string]interface{}{
				"run_id":         "wait-run-id",
				"status":         status,
				"job_count":      2,
				"completed_jobs": completed,
				"failed_jobs":    0,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunWait = true
	stewardRunWaitTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond // fast for testing

	output := captureStdout(t, func() {
		err := runRunScript(stewardRunScriptCmd, []string{})
		require.NoError(t, err)
	})

	assert.Contains(t, output, "completed", "output must contain completion status")
	assert.GreaterOrEqual(t, atomic.LoadInt32(&pollCount), int32(2), "must poll at least twice")
}

func TestStewardRunWait_TimesOutAndReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			writeRunAPIResponse(w, map[string]string{"run_id": "timeout-run"})
		default:
			writeRunAPIResponse(w, map[string]interface{}{
				"run_id":         "timeout-run",
				"status":         "running",
				"job_count":      1,
				"completed_jobs": 0,
				"failed_jobs":    0,
			})
		}
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunWait = true
	stewardRunWaitTimeout = 10 * time.Millisecond
	runWaitPollInterval = time.Millisecond

	_ = captureStdout(t, func() {
		err := runRunScript(stewardRunScriptCmd, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "timed out")
	})
}

// ---------------------------------------------------------------------------
// Flag registration tests
// ---------------------------------------------------------------------------

func TestStewardRunCommandsRegistered(t *testing.T) {
	names := map[string]bool{}
	for _, cmd := range stewardCmd.Commands() {
		names[cmd.Name()] = true
	}
	for _, want := range []string{"run-script", "run-command", "run-status", "run-result", "run-cancel"} {
		assert.True(t, names[want], "stewardCmd must have %q subcommand", want)
	}
}

func TestStewardRunScript_FlagsRegistered(t *testing.T) {
	for _, flag := range []string{"target", "script", "version", "param", "wait", "skip-offline", "wait-timeout", "json"} {
		assert.NotNil(t, stewardRunScriptCmd.Flags().Lookup(flag), "run-script must have --%s flag", flag)
	}
}

func TestStewardRunCommand_FlagsRegistered(t *testing.T) {
	for _, flag := range []string{"target", "shell", "param", "wait", "skip-offline", "wait-timeout", "json"} {
		assert.NotNil(t, stewardRunCommandCmd.Flags().Lookup(flag), "run-command must have --%s flag", flag)
	}
}

func TestStewardRunResult_FlagsRegistered(t *testing.T) {
	assert.NotNil(t, stewardRunResultCmd.Flags().Lookup("device"), "run-result must have --device flag")
}

// ---------------------------------------------------------------------------
// [REQUIRED TEST] exec — single-steward dispatch and output display
// ---------------------------------------------------------------------------

// TestRunCommandSingle_SubmitsCommandAndDisplaysOutput verifies that:
//   - POST /api/v1/runs/command is called with the raw selector (no id: prepend)
//   - The job output is printed after the run reaches terminal state.
func TestRunCommandSingle_SubmitsCommandAndDisplaysOutput(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	var capturedBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve":
			writeRunAPIResponse(w, []map[string]interface{}{
				{"id": "target-steward-id", "status": "online"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/runs/command":
			capturedBody, _ = io.ReadAll(r.Body)
			writeRunAPIResponse(w, map[string]string{"run_id": "exec-run-id"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/runs/exec-run-id":
			writeRunAPIResponse(w, map[string]interface{}{
				"run_id":         "exec-run-id",
				"status":         "completed",
				"job_count":      1,
				"completed_jobs": 1,
				"failed_jobs":    0,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/runs/exec-run-id/jobs":
			writeRunAPIResponse(w, []map[string]interface{}{
				{
					"job_id":    "job-001",
					"run_id":    "exec-run-id",
					"device_id": "target-steward-id",
					"status":    "completed",
					"output":    "hello from steward\n",
					"exit_code": 0,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardExecCommand = "echo hello"
	stewardExecShell = "bash"
	stewardExecTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond

	output := captureStdout(t, func() {
		err := runRunCommandSingle(stewardExecCmd, []string{"target-steward-id"})
		require.NoError(t, err)
	})

	// target must be the raw selector — no id: prepend (regression: issue #2257).
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(capturedBody, &body))
	assert.Equal(t, "target-steward-id", body["target"], "target must be the raw selector, not id:<steward-id>")

	// Verify output is displayed
	assert.Contains(t, output, "exec-run-id")
	assert.Contains(t, output, "hello from steward")
}

// TestRunCommandSingle_TimeoutError verifies that exec returns an error when the
// wait timeout elapses before the run reaches a terminal state.
func TestRunCommandSingle_TimeoutError(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve":
			writeRunAPIResponse(w, []map[string]interface{}{
				{"id": "some-steward-id", "status": "online"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/runs/command":
			writeRunAPIResponse(w, map[string]string{"run_id": "timeout-exec-run"})
		default:
			// Always return running status for the wait-poll loop.
			writeRunAPIResponse(w, map[string]interface{}{
				"run_id":         "timeout-exec-run",
				"status":         "running",
				"job_count":      1,
				"completed_jobs": 0,
				"failed_jobs":    0,
			})
		}
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardExecCommand = "sleep 999"
	stewardExecShell = "bash"
	stewardExecTimeout = 10 * time.Millisecond
	// The CLI waits execution timeout plus the dispatch margin; shrink the margin
	// so the wait deadline elapses within the test.
	stewardExecDispatchMargin = 10 * time.Millisecond
	runWaitPollInterval = time.Millisecond

	_ = captureStdout(t, func() {
		err := runRunCommandSingle(stewardExecCmd, []string{"some-steward-id"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "timed out")
	})
}

func TestStewardExecCommandRegistered(t *testing.T) {
	names := map[string]bool{}
	for _, cmd := range stewardCmd.Commands() {
		names[cmd.Name()] = true
	}
	assert.True(t, names["exec"], "stewardCmd must have 'exec' subcommand")
}

func TestStewardExecFlagsRegistered(t *testing.T) {
	for _, flag := range []string{"command", "shell", "timeout", "json"} {
		assert.NotNil(t, stewardExecCmd.Flags().Lookup(flag), "exec must have --%s flag", flag)
	}
}

// ---------------------------------------------------------------------------
// [REQUIRED TEST] confirm-gate wiring — run-script
// ---------------------------------------------------------------------------

// newRunScriptResolveServer creates a minimal test server that handles
// POST /api/v1/fleet/resolve → resolveMatches and POST /api/v1/runs/script →
// {"run_id": runID}. Requests to other paths return 404.
func newRunScriptResolveServer(t *testing.T, runID string, resolveMatches []map[string]interface{}) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve":
			writeRunAPIResponse(w, resolveMatches)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/runs/script":
			writeRunAPIResponse(w, map[string]string{"run_id": runID})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// TestRunScript_ConfirmGate_SingleMatchNoPrompt verifies that a selector
// resolving to exactly one steward proceeds without requiring --yes.
func TestRunScript_ConfirmGate_SingleMatchNoPrompt(t *testing.T) {
	srv := newRunScriptResolveServer(t, "run-single",
		[]map[string]interface{}{{"id": "s1", "status": "online"}},
	)
	defer srv.Close()

	saveStewardRunGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunTarget = "id:s1"
	stewardYes = false // single match → no prompt required

	_ = captureStdout(t, func() {
		err := runRunScript(stewardRunScriptCmd, []string{})
		require.NoError(t, err)
	})
}

// TestRunScript_ConfirmGate_MultiMatchNonTTYRequiresYes verifies that a selector
// resolving to more than one steward is blocked when --yes is not set and stdin
// is not an interactive TTY (which is always true in test environments).
func TestRunScript_ConfirmGate_MultiMatchNonTTYRequiresYes(t *testing.T) {
	srv := newRunScriptResolveServer(t, "run-multi",
		[]map[string]interface{}{
			{"id": "s1", "status": "online"},
			{"id": "s2", "status": "online"},
		},
	)
	defer srv.Close()

	saveStewardRunGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunTarget = "os:linux"
	stewardYes = false

	err := runRunScript(stewardRunScriptCmd, []string{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "yes")
}

// TestRunScript_JSONOutput_KeyedBySteward verifies that --json produces a
// keyed-by-steward array (story 4 schema) with the run_id in each payload.
func TestRunScript_JSONOutput_KeyedBySteward(t *testing.T) {
	srv := newRunScriptResolveServer(t, "run-json-id",
		[]map[string]interface{}{
			{"id": "s1", "dna": map[string]interface{}{"hostname": "host-one"}},
			{"id": "s2", "dna": map[string]interface{}{"hostname": "host-two"}},
		},
	)
	defer srv.Close()

	saveStewardRunGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	stewardRunScript = "my-script"
	stewardRunTarget = "os:linux"
	stewardYes = true
	stewardRunScriptJSONOutput = true

	output := captureStdout(t, func() {
		err := runRunScript(stewardRunScriptCmd, []string{})
		require.NoError(t, err)
	})

	var entries []map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(output), &entries), "output must be valid JSON")
	require.Len(t, entries, 2, "must have one entry per resolved steward")

	keys := make(map[string]bool)
	for _, e := range entries {
		key, ok := e["key"].(string)
		require.True(t, ok, "each entry must have a string 'key' field")
		keys[key] = true
		assert.True(t, e["success"].(bool), "each entry must be success=true")
		payload, ok := e["payload"].(map[string]interface{})
		require.True(t, ok, "each entry must have a payload object")
		assert.Equal(t, "run-json-id", payload["run_id"], "payload must contain run_id")
	}
	assert.True(t, keys["host-one#s1"], "output must contain key 'host-one#s1'")
	assert.True(t, keys["host-two#s2"], "output must contain key 'host-two#s2'")
}

// ---------------------------------------------------------------------------
// [REQUIRED TEST] confirm-gate wiring — run-command
// ---------------------------------------------------------------------------

// newRunCommandResolveServer creates a minimal test server for run-command confirm-gate tests.
func newRunCommandResolveServer(t *testing.T, runID string, resolveMatches []map[string]interface{}, capturedBody *[]byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve":
			writeRunAPIResponse(w, resolveMatches)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/runs/command":
			if capturedBody != nil {
				*capturedBody, _ = io.ReadAll(r.Body)
			}
			writeRunAPIResponse(w, map[string]string{"run_id": runID})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// TestRunCommand_ConfirmGate_SingleMatchNoPrompt verifies that a single-match
// target proceeds without --yes.
func TestRunCommand_ConfirmGate_SingleMatchNoPrompt(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	srv := newRunCommandResolveServer(t, "cmd-single",
		[]map[string]interface{}{{"id": "s1", "status": "online"}},
		nil,
	)
	defer srv.Close()

	saveStewardRunGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardRunShell = "bash"
	stewardRunTarget = "id:s1"
	stewardYes = false

	_ = captureStdout(t, func() {
		err := runRunCommand(stewardRunCommandCmd, []string{"echo hello"})
		require.NoError(t, err)
	})
}

// TestRunCommand_ConfirmGate_MultiMatchNonTTYRequiresYes verifies that a multi-
// match target is blocked without --yes in a non-interactive context.
func TestRunCommand_ConfirmGate_MultiMatchNonTTYRequiresYes(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	srv := newRunCommandResolveServer(t, "cmd-multi",
		[]map[string]interface{}{
			{"id": "s1", "status": "online"},
			{"id": "s2", "status": "online"},
		},
		nil,
	)
	defer srv.Close()

	saveStewardRunGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardRunShell = "bash"
	stewardRunTarget = "os:linux"
	stewardYes = false

	err := runRunCommand(stewardRunCommandCmd, []string{"echo hello"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "yes")
}

// TestRunCommand_JSONOutput_KeyedBySteward verifies that --json output from
// run-command is a keyed-by-steward array with the run_id in each payload.
// ---------------------------------------------------------------------------
// Issue #3694 — operator envelope nonce generation.
// ---------------------------------------------------------------------------

// TestGenerateOperatorNonce_UniqueAcrossCalls is a sanity companion to the
// implementation-level check above: many consecutive calls never collide.
func TestGenerateOperatorNonce_UniqueAcrossCalls(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		nonce, err := generateOperatorNonce()
		require.NoError(t, err)
		require.False(t, seen[nonce], "nonce %q repeated", nonce)
		seen[nonce] = true
	}
}

func TestRunCommand_JSONOutput_KeyedBySteward(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	srv := newRunCommandResolveServer(t, "cmd-json-id",
		[]map[string]interface{}{
			{"id": "s1", "dna": map[string]interface{}{"hostname": "host-one"}},
			{"id": "s2", "dna": map[string]interface{}{"hostname": "host-two"}},
		},
		nil,
	)
	defer srv.Close()

	saveStewardRunGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardRunShell = "bash"
	stewardRunTarget = "os:linux"
	stewardYes = true
	stewardRunCommandJSONOutput = true

	output := captureStdout(t, func() {
		err := runRunCommand(stewardRunCommandCmd, []string{"echo hello"})
		require.NoError(t, err)
	})

	var entries []map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(output), &entries), "output must be valid JSON")
	require.Len(t, entries, 2, "must have one entry per resolved steward")

	keys := make(map[string]bool)
	for _, e := range entries {
		key, ok := e["key"].(string)
		require.True(t, ok, "each entry must have a string 'key' field")
		keys[key] = true
		assert.True(t, e["success"].(bool), "each entry must be success=true")
		payload, ok := e["payload"].(map[string]interface{})
		require.True(t, ok, "each entry must have a payload object")
		assert.Equal(t, "cmd-json-id", payload["run_id"], "payload must contain run_id")
	}
	assert.True(t, keys["host-one#s1"], "output must contain key 'host-one#s1'")
	assert.True(t, keys["host-two#s2"], "output must contain key 'host-two#s2'")
}

// ---------------------------------------------------------------------------
// per-connection signing credential selection
// ---------------------------------------------------------------------------

// signingTestEnv isolates the credential store and the user config directory (the
// default certificate location) in temp directories, with no session, no authenticator
// selected and no CFGMS_SIGNING_CERT override.
type signingTestEnv struct {
	configDir string
	sessions  *testSessionStore
}

func newSigningTestEnv(t *testing.T) *signingTestEnv {
	t.Helper()
	configDir := t.TempDir()
	origConfigDir := userConfigDirFn
	userConfigDirFn = func() (string, error) { return configDir, nil }
	t.Cleanup(func() { userConfigDirFn = origConfigDir })
	overrideCredentialsDir(t, filepath.Join(configDir, "cfgms", "credentials"))
	t.Setenv("CFGMS_SIGNING_CERT", "")

	origSelector := signingCredentialSelector
	signingCredentialSelector = ""
	t.Cleanup(func() { signingCredentialSelector = origSelector })

	// An authenticator takes the place of the session in the resolution order.
	origAuthenticator := authenticatorSelection
	authenticatorSelection = ""
	t.Cleanup(func() { authenticatorSelection = origAuthenticator })
	t.Setenv(authenticatorEnvVar, "")

	sessions := newTestSessionStore()
	overrideSessionStore(t, sessions)
	return &signingTestEnv{configDir: configDir, sessions: sessions}
}

// connect records an active session for the named connection.
func (e *signingTestEnv) connect(t *testing.T, connection string) {
	t.Helper()
	require.NoError(t, storeSessionToken(&sessionRecord{
		Token:          "tok",
		SessionID:      "sess",
		ControllerURL:  "https://controller.invalid",
		ConnectionName: connection,
		AbsoluteExpiry: time.Now().Add(time.Hour),
	}))
}

// issue stores a fresh ECDSA key under keyName through the real credential store and
// writes a self-signed certificate for it to certPath (the default location of
// keyName when empty). Returns the key.
func (e *signingTestEnv) issue(t *testing.T, keyName, certPath string) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	store, err := newCredentialStore()
	require.NoError(t, err)
	require.NoError(t, store.Store(context.Background(), keyName, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	if certPath == "" {
		ref, err := newSigningCredentialRef(keyName, "")
		require.NoError(t, err)
		certPath = ref.CertPath
	}
	writeSelfSignedCert(t, certPath, priv)
	return priv
}

// writeSelfSignedCert writes a certificate carrying priv's public key to path.
func writeSelfSignedCert(t *testing.T, path string, priv *ecdsa.PrivateKey) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-signing-credential"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0600))
}

// requireSignedBy asserts sig verifies over content against the public key of the
// certificate it carries, and that this public key is want's.
func requireSignedBy(t *testing.T, sig *commandSignature, content []byte, want *ecdsa.PrivateKey) {
	t.Helper()
	require.NotNil(t, sig)
	assert.Equal(t, "ecdsa-sha256", sig.Algorithm)
	block, _ := pem.Decode([]byte(sig.PublicKey))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, pub.Equal(&want.PublicKey), "signature must carry the selected credential's certificate")
	raw, err := base64.StdEncoding.DecodeString(sig.Value)
	require.NoError(t, err)
	digest := sha256.Sum256(content)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], raw), "signature must verify against the certificate public key")
}

func TestSignCommandContent_PerConnectionCredentials(t *testing.T) {
	env := newSigningTestEnv(t)
	keyA := env.issue(t, "signing-key.conn-a", "")
	keyB := env.issue(t, "signing-key.conn-b", "")
	content := []byte("echo hi")

	env.connect(t, "conn-a")
	sig, err := signCommandContent(content)
	require.NoError(t, err)
	requireSignedBy(t, sig, content, keyA)

	env.connect(t, "conn-b")
	sig, err = signCommandContent(content)
	require.NoError(t, err)
	requireSignedBy(t, sig, content, keyB)

	// An explicit selector overrides the active connection's default.
	signingCredentialSelector = "signing-key.conn-a"
	sig, err = signCommandContent(content)
	require.NoError(t, err)
	requireSignedBy(t, sig, content, keyA)

	// A free-form selector stores and loads under its own name, with signing-cert.<name>.pem.
	keyCustom := env.issue(t, "ops-laptop", "")
	signingCredentialSelector = "ops-laptop"
	sig, err = signCommandContent(content)
	require.NoError(t, err)
	requireSignedBy(t, sig, content, keyCustom)
	_, statErr := os.Stat(filepath.Join(env.configDir, "cfgms", "signing-cert.ops-laptop.pem"))
	require.NoError(t, statErr)
}

func TestSignCommandContent_MissingCredentialNeverFallsBack(t *testing.T) {
	env := newSigningTestEnv(t)
	env.issue(t, "signing-key.conn-a", "")
	env.connect(t, "conn-b")

	// Derived name for the active connection is absent although conn-a has a credential.
	sig, err := signCommandContent([]byte("echo hi"))
	require.Error(t, err)
	assert.Nil(t, sig, "no signature may be produced with another connection's key")
	assert.Contains(t, err.Error(), "signing-key.conn-b")
	assert.Contains(t, err.Error(), "cfg credential request-signing-cert")

	// An explicit selector that is absent names the selector and the creating command.
	signingCredentialSelector = "missing-cred"
	sig, err = signCommandContent([]byte("echo hi"))
	require.Error(t, err)
	assert.Nil(t, sig)
	assert.Contains(t, err.Error(), "--signing-credential missing-cred")
	assert.Contains(t, err.Error(), "cfg credential request-signing-cert")
}

func TestSignCommandContent_MissingCertificateIsAnError(t *testing.T) {
	env := newSigningTestEnv(t)
	env.issue(t, "signing-key.conn-a", "")
	require.NoError(t, os.Remove(filepath.Join(env.configDir, "cfgms", "signing-cert.conn-a.pem")))
	env.connect(t, "conn-a")

	sig, err := signCommandContent([]byte("echo hi"))
	require.Error(t, err)
	assert.Nil(t, sig)
	assert.Contains(t, err.Error(), "signing-cert.conn-a.pem")
	assert.Contains(t, err.Error(), "cfg credential request-signing-cert")
}

func TestSignCommandContent_LegacyCredential(t *testing.T) {
	env := newSigningTestEnv(t)
	legacy := env.issue(t, signingCredentialName, "")
	content := []byte("echo hi")

	// No session: the legacy credential signs, with the legacy certificate path.
	_, statErr := os.Stat(filepath.Join(env.configDir, "cfgms", "signing-cert.pem"))
	require.NoError(t, statErr)
	sig, err := signCommandContent(content)
	require.NoError(t, err)
	requireSignedBy(t, sig, content, legacy)

	// Session, no selector: the legacy credential is not silently used.
	env.connect(t, "conn-a")
	sig, err = signCommandContent(content)
	require.Error(t, err)
	assert.Nil(t, sig)
	assert.Contains(t, err.Error(), "--signing-credential signing-key")
	assert.Contains(t, err.Error(), "cfg credential request-signing-cert")

	// Session, explicit legacy selector: it signs.
	signingCredentialSelector = signingCredentialName
	sig, err = signCommandContent(content)
	require.NoError(t, err)
	requireSignedBy(t, sig, content, legacy)
}

func TestSignCommandContent_CertificateKeyMismatchRefused(t *testing.T) {
	env := newSigningTestEnv(t)
	env.issue(t, "signing-key.conn-a", "")
	other := env.issue(t, "signing-key.conn-b", "")
	env.connect(t, "conn-a")

	// The default certificate file holds another account's certificate.
	writeSelfSignedCert(t, filepath.Join(env.configDir, "cfgms", "signing-cert.conn-a.pem"), other)
	sig, err := signCommandContent([]byte("echo hi"))
	require.Error(t, err)
	assert.Nil(t, sig)
	assert.Contains(t, err.Error(), "does not match")

	// So does a CFGMS_SIGNING_CERT override pointing at another account's certificate.
	env.issue(t, "signing-key.conn-a", "") // restore a matching default certificate
	override := filepath.Join(t.TempDir(), "other.pem")
	writeSelfSignedCert(t, override, other)
	t.Setenv("CFGMS_SIGNING_CERT", override)
	sig, err = signCommandContent([]byte("echo hi"))
	require.Error(t, err)
	assert.Nil(t, sig)
	assert.Contains(t, err.Error(), "does not match")
}

func TestSignCommandContent_InvalidSelectorRefused(t *testing.T) {
	newSigningTestEnv(t)
	signingCredentialSelector = "../escape"
	sig, err := signCommandContent([]byte("echo hi"))
	require.Error(t, err)
	assert.Nil(t, sig)
	assert.Contains(t, err.Error(), "invalid signing credential name")
}

func TestSigningCertFileName(t *testing.T) {
	assert.Equal(t, "signing-cert.pem", signingCertFileName("signing-key"))
	assert.Equal(t, "signing-cert.conn-a.pem", signingCertFileName("signing-key.conn-a"))
	assert.Equal(t, "signing-cert.ops.pem", signingCertFileName("ops"))
}

func TestSigningCredentialFlag_RegisteredOnSigningCommands(t *testing.T) {
	for _, c := range []*cobra.Command{stewardExecCmd, stewardRunCommandCmd, stewardServiceCmd, stewardProcessCmd, credentialRequestSigningCertCmd} {
		assert.NotNil(t, c.Flags().Lookup("signing-credential"), "%s must accept --signing-credential", c.Name())
	}
	assert.Nil(t, credentialRequestSigningCertCmd.Flags().Lookup("credential-name"), "--credential-name was removed")
}
