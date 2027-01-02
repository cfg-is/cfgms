// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cmd implements the CLI commands for cfg
package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureStdout replaces os.Stdout with a pipe, calls fn, and returns the captured output.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	r, w, err := os.Pipe()
	require.NoError(t, err)

	// Read while fn writes: a pipe holds 64 KB, and a longer output would block fn.
	type captured struct {
		data []byte
		err  error
	}
	done := make(chan captured, 1)
	go func() {
		data, err := io.ReadAll(r)
		done <- captured{data, err}
	}()

	orig := os.Stdout
	os.Stdout = w
	func() {
		defer func() { os.Stdout = orig }()
		fn()
	}()

	require.NoError(t, w.Close())
	got := <-done
	require.NoError(t, got.err)
	return string(got.data)
}

// newTokenServer creates an httptest server that serves canned token API responses.
func newTokenServer(t *testing.T) *httptest.Server {
	t.Helper()

	expiresAt := "2026-06-01T00:00:00Z"
	token := APITokenResponse{
		Token:         "abc123testtoken",
		TenantID:      "test-tenant",
		ControllerURL: "controller.example.com:4433",
		Group:         "production",
		CreatedAt:     "2026-05-01T00:00:00Z",
		ExpiresAt:     &expiresAt,
		Revoked:       false,
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/v1/registration/tokens":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(token)
		case r.Method == "GET" && r.URL.Path == "/api/v1/registration/tokens":
			resp := APITokenListResponse{
				Tokens: []APITokenResponse{token},
				Total:  1,
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/rotate"):
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(token)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/api/v1/registration/tokens/"):
			_ = json.NewEncoder(w).Encode(token)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// withTokenTestBundle points bundle discovery at a generated admin mTLS bundle for
// controllerURL, restoring bundlePath/noBundle on cleanup. The test servers in this
// file don't assert on the credential value — only that getAPIClient can resolve one,
// since API-key auth was removed from the cfg CLI (Issue #3688).
func withTokenTestBundle(t *testing.T, controllerURL string) {
	t.Helper()
	bundleFilePath := filepath.Join(t.TempDir(), "admin.bundle.yaml")
	generateTestBundleFile(t, bundleFilePath, controllerURL)

	origBundlePath := bundlePath
	origNoBundle := noBundle
	t.Cleanup(func() {
		bundlePath = origBundlePath
		noBundle = origNoBundle
	})
	bundlePath = bundleFilePath
	noBundle = false
}

func TestRunTokenCreate_JSONOutput(t *testing.T) {
	server := newTokenServer(t)
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	// Save and restore package-level flag vars
	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origControllerURL := tokenControllerURL
	origGroup := tokenGroup
	origExpiresIn := tokenExpiresIn
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenControllerURL = origControllerURL
		tokenGroup = origGroup
		tokenExpiresIn = origExpiresIn
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = "test-tenant"
	tokenControllerURL = "controller.example.com:4433"
	tokenGroup = ""
	tokenExpiresIn = ""
	tokenJSONOutput = true

	output := captureStdout(t, func() {
		err := runTokenCreate(tokenCreateCmd, nil)
		require.NoError(t, err)
	})

	// Output must be valid JSON parseable as APITokenResponse
	var parsed APITokenResponse
	require.NoError(t, json.Unmarshal([]byte(output), &parsed), "output must be valid JSON")

	assert.Equal(t, "abc123testtoken", parsed.Token)
	assert.Equal(t, "test-tenant", parsed.TenantID)
	assert.Equal(t, "controller.example.com:4433", parsed.ControllerURL)

	// No human-readable text on stdout
	assert.NotContains(t, output, "Registration Token:")
	assert.NotContains(t, output, "Deployment Examples:")
}

func TestRunTokenCreate_TextOutput(t *testing.T) {
	server := newTokenServer(t)
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origControllerURL := tokenControllerURL
	origGroup := tokenGroup
	origExpiresIn := tokenExpiresIn
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenControllerURL = origControllerURL
		tokenGroup = origGroup
		tokenExpiresIn = origExpiresIn
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = "test-tenant"
	tokenControllerURL = "controller.example.com:4433"
	tokenGroup = ""
	tokenExpiresIn = ""
	tokenJSONOutput = false

	output := captureStdout(t, func() {
		err := runTokenCreate(tokenCreateCmd, nil)
		require.NoError(t, err)
	})

	// Human-readable output must be present
	assert.Contains(t, output, "Registration Token:")
	assert.Contains(t, output, "abc123testtoken")
	assert.Contains(t, output, "Deployment Examples:")

	// The token is shown once (the labelled line); examples use file-based forms
	assert.Equal(t, 1, strings.Count(output, "abc123testtoken"), "token must appear exactly once")
	assert.Contains(t, output, "--regtoken-file")
	assert.Contains(t, output, "REGTOKEN_FILE=")
	assert.NotContains(t, output, "--regtoken=")

	// Each example passes the controller CA certificate, because a steward verifies the
	// controller against it at the first contact. The install examples also pass its
	// fingerprint; the foreground run has no flag for one.
	msi := outputLine(t, output, "msiexec ")
	assert.Contains(t, msi, "CA_CERT_PATH=")
	assert.Contains(t, msi, "CA_FINGERPRINT=")
	install := outputLine(t, output, "cfgms-steward install ")
	assert.Contains(t, install, "--controller-url https://")
	assert.Contains(t, install, "--controller-ca ")
	assert.Contains(t, install, "--fingerprint ")
	direct := outputLine(t, output, "./cfgms-steward --regtoken-file")
	assert.Contains(t, direct, "CFGMS_HTTP_CA_CERT_PATH=")
	assert.Contains(t, direct, "--controller-url https://")
	assert.Contains(t, install, "sudo ")
	needs := outputLine(t, output, "Linux/macOS (")
	assert.Contains(t, needs, "cfgms-steward-launcher in the same directory as cfgms-steward")
	assert.Contains(t, needs, "OS user cfgms")
	assert.Contains(t, outputLine(t, output, "Windows MSI ("), "-ControllerURL")

	// Must not be bare JSON
	assert.False(t, json.Valid([]byte(strings.TrimSpace(output))), "text output must not be valid JSON")
}

// outputLine returns the one line of output that contains substr.
func outputLine(t *testing.T, output, substr string) string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, substr) {
			found = append(found, line)
		}
	}
	require.Len(t, found, 1, "output must have one line with %q", substr)
	return found[0]
}

func TestRunTokenCreate_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal server error"}`))
	}))
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origControllerURL := tokenControllerURL
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenControllerURL = origControllerURL
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = "test-tenant"
	tokenControllerURL = "controller.example.com:4433"
	tokenJSONOutput = false

	err := runTokenCreate(tokenCreateCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to create token")
}

func TestRunTokenRotate_JSONOutput(t *testing.T) {
	server := newTokenServer(t)
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origGroup := tokenGroup
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenGroup = origGroup
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = "test-tenant"
	tokenGroup = "production"
	tokenJSONOutput = true

	output := captureStdout(t, func() {
		err := runTokenRotate(tokenRotateCmd, nil)
		require.NoError(t, err)
	})

	// Output must be valid JSON parseable as APITokenResponse
	var parsed APITokenResponse
	require.NoError(t, json.Unmarshal([]byte(output), &parsed), "output must be valid JSON")

	assert.Equal(t, "abc123testtoken", parsed.Token)
	assert.Equal(t, "test-tenant", parsed.TenantID)
	assert.Equal(t, "controller.example.com:4433", parsed.ControllerURL)

	// No human-readable text on stdout
	assert.NotContains(t, output, "Token rotated successfully")
	assert.NotContains(t, output, "New Registration Token:")
}

func TestRunTokenRotate_TextOutput(t *testing.T) {
	server := newTokenServer(t)
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origGroup := tokenGroup
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenGroup = origGroup
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = "test-tenant"
	tokenGroup = ""
	tokenJSONOutput = false

	output := captureStdout(t, func() {
		err := runTokenRotate(tokenRotateCmd, nil)
		require.NoError(t, err)
	})

	// Human-readable output must be present
	assert.Contains(t, output, "Token rotated successfully")
	assert.Contains(t, output, "New Registration Token:")
	assert.Contains(t, output, "abc123testtoken")

	// Must not be bare JSON
	assert.False(t, json.Valid([]byte(strings.TrimSpace(output))), "text output must not be valid JSON")
}

func TestRunTokenRotate_NoActiveTokens(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no active tokens found for the specified tenant/group"}`))
	}))
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origGroup := tokenGroup
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenGroup = origGroup
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = "test-tenant"
	tokenGroup = ""
	tokenJSONOutput = false

	err := runTokenRotate(tokenRotateCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to rotate token")
}

func TestRunTokenList_JSONOutput(t *testing.T) {
	server := newTokenServer(t)
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = ""
	tokenJSONOutput = true

	output := captureStdout(t, func() {
		err := runTokenList(tokenListCmd, nil)
		require.NoError(t, err)
	})

	// Output must be valid JSON parseable as APITokenListResponse
	var parsed APITokenListResponse
	require.NoError(t, json.Unmarshal([]byte(output), &parsed), "output must be valid JSON")

	assert.Equal(t, 1, parsed.Total)
	require.Len(t, parsed.Tokens, 1)
	assert.Equal(t, "abc123testtoken", parsed.Tokens[0].Token)

	// No human-readable text on stdout
	assert.NotContains(t, output, "Found")
	assert.NotContains(t, output, "token(s):")
}

func TestRunTokenList_TextOutput(t *testing.T) {
	server := newTokenServer(t)
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = ""
	tokenJSONOutput = false

	output := captureStdout(t, func() {
		err := runTokenList(tokenListCmd, nil)
		require.NoError(t, err)
	})

	// Human-readable output must be present
	assert.Contains(t, output, "Found 1 token(s):")
	assert.Contains(t, output, "abc123testtoken")
}

func TestRunTokenList_JSONOutput_EmptyList(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := APITokenListResponse{Tokens: []APITokenResponse{}, Total: 0}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = ""
	tokenJSONOutput = true

	output := captureStdout(t, func() {
		err := runTokenList(tokenListCmd, nil)
		require.NoError(t, err)
	})

	// Even with zero tokens, JSON path must emit valid JSON
	var parsed APITokenListResponse
	require.NoError(t, json.Unmarshal([]byte(output), &parsed), "output must be valid JSON")
	assert.Equal(t, 0, parsed.Total)
}

func TestRunTokenList_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"service unavailable"}`))
	}))
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origTenantID := tokenTenantID
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenTenantID = origTenantID
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenTenantID = ""
	tokenJSONOutput = false

	err := runTokenList(tokenListCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to list tokens")
}

func TestRunTokenGet_TextOutput(t *testing.T) {
	server := newTokenServer(t)
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenJSONOutput = false

	output := captureStdout(t, func() {
		err := runTokenGet(tokenGetCmd, []string{"abc123testtoken"})
		require.NoError(t, err)
	})

	assert.Contains(t, output, "Token: abc123testtoken")
	assert.Contains(t, output, "Tenant ID:")
	assert.Contains(t, output, "test-tenant")
	assert.Contains(t, output, "Controller URL:")
	assert.Contains(t, output, "controller.example.com:4433")
	assert.Contains(t, output, "Status:")

	// Must not be bare JSON
	assert.False(t, json.Valid([]byte(strings.TrimSpace(output))), "text output must not be valid JSON")
}

func TestRunTokenGet_JSONOutput(t *testing.T) {
	server := newTokenServer(t)
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenJSONOutput = true

	output := captureStdout(t, func() {
		err := runTokenGet(tokenGetCmd, []string{"abc123testtoken"})
		require.NoError(t, err)
	})

	// Output must be valid JSON parseable as APITokenResponse
	var parsed APITokenResponse
	require.NoError(t, json.Unmarshal([]byte(output), &parsed), "output must be valid JSON")

	assert.Equal(t, "abc123testtoken", parsed.Token)
	assert.Equal(t, "test-tenant", parsed.TenantID)
	assert.Equal(t, "controller.example.com:4433", parsed.ControllerURL)

	// No human-readable text on stdout
	assert.NotContains(t, output, "Token:")
	assert.NotContains(t, output, "Tenant ID:")
}

func TestRunTokenGet_NotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"token not found"}`))
	}))
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenJSONOutput = false

	err := runTokenGet(tokenGetCmd, []string{"nonexistenttoken"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to get token nonexistenttoken")
}

func TestRunTokenGet_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal server error"}`))
	}))
	defer server.Close()
	withTokenTestBundle(t, server.URL)

	origAPIURL := tokenAPIURL
	origTLSInsecure := tokenTLSInsecure
	origJSON := tokenJSONOutput
	t.Cleanup(func() {
		tokenAPIURL = origAPIURL
		tokenTLSInsecure = origTLSInsecure
		tokenJSONOutput = origJSON
	})

	tokenAPIURL = server.URL
	tokenTLSInsecure = true
	tokenJSONOutput = false

	err := runTokenGet(tokenGetCmd, []string{"sometesttoken"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to get token sometesttoken")
	assert.Contains(t, err.Error(), "internal server error")
}

// generateTestBundleFile writes a real admin bundle with valid mTLS certs to path.
// controllerURL is stored as the bundle's ControllerURL so tests can distinguish bundles.
// buildTestAdminBundle generates a real mTLS cert chain and returns it as an admin
// bundle. Pure (no *testing.T) so it can also be used from TestMain.
func buildTestAdminBundle(controllerURL string) (*certbundle.Bundle, error) {
	// Generate CA key and self-signed cert
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertDER})

	// Generate client key and cert signed by the CA
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	clientKeyBytes, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		return nil, err
	}
	clientKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyBytes})

	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, err
	}

	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-admin"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientCertDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	clientCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCertDER})

	return &certbundle.Bundle{
		CertPEM:       string(clientCertPEM),
		KeyPEM:        string(clientKeyPEM),
		CAPEM:         string(caCertPEM),
		ControllerURL: controllerURL,
		AuditSubject:  "admin:test-admin",
	}, nil
}

// generateTestBundleFile writes a real admin bundle with valid mTLS certs to path.
// controllerURL is stored as the bundle's ControllerURL so tests can distinguish bundles.
func generateTestBundleFile(t *testing.T, path, controllerURL string) {
	t.Helper()
	b, err := buildTestAdminBundle(controllerURL)
	require.NoError(t, err)
	require.NoError(t, certbundle.Write(path, b))
}

// generateSystemTestBundleFile writes the bundle into an admin-only directory so the
// Windows system-path owner/DACL check accepts it; EnsureAdminOnlyDir is a no-op elsewhere.
func generateSystemTestBundleFile(t *testing.T, path, controllerURL string) {
	t.Helper()
	require.NoError(t, security.EnsureAdminOnlyDir(filepath.Dir(path)))
	generateTestBundleFile(t, path, controllerURL)
}

func TestGetAPIClient_BundlePrecedence(t *testing.T) {
	tmpDir := t.TempDir()

	bundleFlag := filepath.Join(tmpDir, "flag.bundle.yaml")
	bundleEnvVar := filepath.Join(tmpDir, "env.bundle.yaml")
	bundleUserConfig := filepath.Join(tmpDir, "userconfig", "cfgms", "admin.bundle.yaml")
	bundleSystem := filepath.Join(tmpDir, "system", "admin.bundle.yaml")

	generateTestBundleFile(t, bundleFlag, "https://flag-bundle.local:9443")
	generateTestBundleFile(t, bundleEnvVar, "https://env-bundle.local:9443")
	generateTestBundleFile(t, bundleUserConfig, "https://userconfig-bundle.local:9443")
	generateSystemTestBundleFile(t, bundleSystem, "https://system-bundle.local:9443")

	// Override injectable path functions so tests don't touch real system paths
	origUserConfigDirFn := userConfigDirFn
	origSystemBundlePathFn := systemBundlePathFn
	t.Cleanup(func() {
		userConfigDirFn = origUserConfigDirFn
		systemBundlePathFn = origSystemBundlePathFn
	})
	userConfigDirFn = func() (string, error) { return filepath.Join(tmpDir, "userconfig"), nil }
	systemBundlePathFn = func() string { return bundleSystem }

	// Save and restore package-level flag vars
	origBundlePath := bundlePath
	origNoBundle := noBundle
	origTokenAPIURL := tokenAPIURL
	t.Cleanup(func() {
		bundlePath = origBundlePath
		noBundle = origNoBundle
		tokenAPIURL = origTokenAPIURL
	})
	noBundle = false
	tokenAPIURL = "" // let bundle supply the URL

	t.Run("explicit --bundle flag beats CFGMS_ADMIN_BUNDLE", func(t *testing.T) {
		t.Setenv("CFGMS_ADMIN_BUNDLE", bundleEnvVar)
		bundlePath = bundleFlag

		client, err := getAPIClient()
		require.NoError(t, err)
		assert.Equal(t, "https://flag-bundle.local:9443", client.baseURL)
	})

	t.Run("CFGMS_ADMIN_BUNDLE beats user config dir", func(t *testing.T) {
		t.Setenv("CFGMS_ADMIN_BUNDLE", bundleEnvVar)
		bundlePath = ""

		client, err := getAPIClient()
		require.NoError(t, err)
		assert.Equal(t, "https://env-bundle.local:9443", client.baseURL)
	})

	t.Run("user config dir beats system path", func(t *testing.T) {
		origEnv, wasSet := os.LookupEnv("CFGMS_ADMIN_BUNDLE")
		require.NoError(t, os.Unsetenv("CFGMS_ADMIN_BUNDLE"))
		t.Cleanup(func() {
			if wasSet {
				require.NoError(t, os.Setenv("CFGMS_ADMIN_BUNDLE", origEnv))
			} else {
				require.NoError(t, os.Unsetenv("CFGMS_ADMIN_BUNDLE"))
			}
		})
		bundlePath = ""

		client, err := getAPIClient()
		require.NoError(t, err)
		assert.Equal(t, "https://userconfig-bundle.local:9443", client.baseURL)
	})

	t.Run("system path used when no higher priority path exists", func(t *testing.T) {
		origEnv, wasSet := os.LookupEnv("CFGMS_ADMIN_BUNDLE")
		require.NoError(t, os.Unsetenv("CFGMS_ADMIN_BUNDLE"))
		t.Cleanup(func() {
			if wasSet {
				require.NoError(t, os.Setenv("CFGMS_ADMIN_BUNDLE", origEnv))
			} else {
				require.NoError(t, os.Unsetenv("CFGMS_ADMIN_BUNDLE"))
			}
		})
		bundlePath = ""
		// Override user config dir to a non-existent path so only system path remains
		userConfigDirFn = func() (string, error) { return filepath.Join(tmpDir, "no-such-userconfig"), nil }
		t.Cleanup(func() {
			userConfigDirFn = func() (string, error) { return filepath.Join(tmpDir, "userconfig"), nil }
		})

		client, err := getAPIClient()
		require.NoError(t, err)
		assert.Equal(t, "https://system-bundle.local:9443", client.baseURL)
	})
}

func TestGetAPIClient_NoBundleFlag(t *testing.T) {
	tmpDir := t.TempDir()

	// Create bundles at every candidate path --no-bundle may be combined with, so they'd
	// be found without it. --bundle is not one of them: together with --no-bundle it is
	// refused (TestResolveBundleClient_BundleFlagWithNoBundleRefused).
	bundleEnvPath := filepath.Join(tmpDir, "env.bundle.yaml")
	bundleUserConfigPath := filepath.Join(tmpDir, "userconfig", "cfgms", "admin.bundle.yaml")
	bundleSystemPath := filepath.Join(tmpDir, "system", "admin.bundle.yaml")

	generateTestBundleFile(t, bundleEnvPath, "https://env-bundle.local:9443")
	generateTestBundleFile(t, bundleUserConfigPath, "https://userconfig-bundle.local:9443")
	generateSystemTestBundleFile(t, bundleSystemPath, "https://system-bundle.local:9443")

	origUserConfigDirFn := userConfigDirFn
	origSystemBundlePathFn := systemBundlePathFn
	origBundlePath := bundlePath
	origNoBundle := noBundle
	origTokenAPIURL := tokenAPIURL
	t.Cleanup(func() {
		userConfigDirFn = origUserConfigDirFn
		systemBundlePathFn = origSystemBundlePathFn
		bundlePath = origBundlePath
		noBundle = origNoBundle
		tokenAPIURL = origTokenAPIURL
	})

	userConfigDirFn = func() (string, error) { return filepath.Join(tmpDir, "userconfig"), nil }
	systemBundlePathFn = func() string { return bundleSystemPath }
	t.Setenv("CFGMS_ADMIN_BUNDLE", bundleEnvPath)

	bundlePath = ""
	noBundle = true // explicit opt-out
	tokenAPIURL = "https://api-key-controller.local:9080"

	// --no-bundle opts out and there's no active session: getAPIClient must fail
	// naming the required credential, not silently fall back to an API key
	// (Issue #3688).
	client, err := getAPIClient()
	require.Error(t, err)
	assert.Nil(t, client)
	assert.ErrorIs(t, err, errNoCredential)
}

func TestGetAPIClient_EmptyBundleEnvVar(t *testing.T) {
	tmpDir := t.TempDir()

	// Create bundles at all candidate paths (env var empty should opt out)
	bundleEnvPath := filepath.Join(tmpDir, "env.bundle.yaml")
	bundleUserConfigPath := filepath.Join(tmpDir, "userconfig", "cfgms", "admin.bundle.yaml")
	bundleSystemPath := filepath.Join(tmpDir, "system", "admin.bundle.yaml")

	generateTestBundleFile(t, bundleEnvPath, "https://env-bundle.local:9443")
	generateTestBundleFile(t, bundleUserConfigPath, "https://userconfig-bundle.local:9443")
	generateSystemTestBundleFile(t, bundleSystemPath, "https://system-bundle.local:9443")

	origUserConfigDirFn := userConfigDirFn
	origSystemBundlePathFn := systemBundlePathFn
	origBundlePath := bundlePath
	origNoBundle := noBundle
	origTokenAPIURL := tokenAPIURL
	t.Cleanup(func() {
		userConfigDirFn = origUserConfigDirFn
		systemBundlePathFn = origSystemBundlePathFn
		bundlePath = origBundlePath
		noBundle = origNoBundle
		tokenAPIURL = origTokenAPIURL
	})

	userConfigDirFn = func() (string, error) { return filepath.Join(tmpDir, "userconfig"), nil }
	systemBundlePathFn = func() string { return bundleSystemPath }

	// CFGMS_ADMIN_BUNDLE="" (explicitly set to empty) opts out of bundle discovery
	t.Setenv("CFGMS_ADMIN_BUNDLE", "")

	bundlePath = ""
	noBundle = false
	tokenAPIURL = "https://api-key-controller.local:9080"

	// Empty env var is explicit opt-out and there's no active session:
	// getAPIClient must fail naming the required credential (Issue #3688).
	client, err := getAPIClient()
	require.Error(t, err)
	assert.Nil(t, client)
	assert.ErrorIs(t, err, errNoCredential)
}

// TestGetAPIClient_BundleAbsent_FailsWithNoCredential proves the API-key downgrade
// path is gone: with no bundle discoverable anywhere and no active session,
// getAPIClient must fail naming the required credential instead of silently
// falling back to an API key (Issue #3688).
func TestGetAPIClient_BundleAbsent_FailsWithNoCredential(t *testing.T) {
	tmpDir := t.TempDir()

	origUserConfigDirFn := userConfigDirFn
	origSystemBundlePathFn := systemBundlePathFn
	origBundlePath := bundlePath
	origNoBundle := noBundle
	origTokenAPIURL := tokenAPIURL
	t.Cleanup(func() {
		userConfigDirFn = origUserConfigDirFn
		systemBundlePathFn = origSystemBundlePathFn
		bundlePath = origBundlePath
		noBundle = origNoBundle
		tokenAPIURL = origTokenAPIURL
	})

	// Point all candidates to non-existent paths inside tmpDir
	userConfigDirFn = func() (string, error) { return filepath.Join(tmpDir, "userconfig"), nil }
	systemBundlePathFn = func() string { return filepath.Join(tmpDir, "system", "admin.bundle.yaml") }

	// Ensure env var is not set
	origEnv, wasSet := os.LookupEnv("CFGMS_ADMIN_BUNDLE")
	require.NoError(t, os.Unsetenv("CFGMS_ADMIN_BUNDLE"))
	t.Cleanup(func() {
		if wasSet {
			require.NoError(t, os.Setenv("CFGMS_ADMIN_BUNDLE", origEnv))
		} else {
			require.NoError(t, os.Unsetenv("CFGMS_ADMIN_BUNDLE"))
		}
	})

	bundlePath = ""
	noBundle = false
	tokenAPIURL = "https://fallback-controller.local:9080"

	client, err := getAPIClient()
	require.Error(t, err)
	assert.Nil(t, client)
	assert.ErrorIs(t, err, errNoCredential)
}

// TestTokenCreateHelp_StatesDefaultExpiry ties the `cfg token create` help to
// the server default lifetime so the two cannot drift apart silently.
func TestTokenCreateHelp_StatesDefaultExpiry(t *testing.T) {
	// The help says "15 minutes" literally; if the server default changes this
	// fails until the help text is updated.
	require.Equal(t, 15*time.Minute, registration.DefaultTokenTTL,
		"server default token lifetime changed: update the cfg token help text")

	long := strings.ToLower(tokenCreateCmd.Long)
	assert.NotContains(t, long, "never expires")
	assert.Contains(t, tokenCreateCmd.Long, "15 minutes")
	assert.Contains(t, tokenCreateCmd.Long, "--expires=30d")

	flag := tokenCreateCmd.Flags().Lookup("expires")
	require.NotNil(t, flag)
	assert.Contains(t, flag.Usage, "15 minutes")

	parent := strings.ToLower(tokenCmd.Long)
	assert.NotContains(t, parent, "time-limited (optional)")
	assert.NotContains(t, parent, "never expires")
	assert.Contains(t, tokenCmd.Long, "15 minutes")
}
