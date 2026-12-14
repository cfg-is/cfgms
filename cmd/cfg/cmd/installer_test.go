// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstallerDownloadURL(t *testing.T) {
	t.Run("constructs correct URL for darwin arm64", func(t *testing.T) {
		origURL := installerAPIURL
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerAPIURL = origURL
			installerPlatform = origPlatform
			installerArch = origArch
		})

		installerAPIURL = "https://ctrl.example.com:9080"
		installerPlatform = "darwin"
		installerArch = "arm64"

		output := captureStdout(t, func() {
			err := runInstallerDownloadURL(installerDownloadURLCmd, []string{})
			require.NoError(t, err)
		})

		assert.Equal(t, "https://ctrl.example.com:9080/api/v1/installer/download/darwin/arm64\n", output)
	})

	t.Run("constructs correct URL for windows amd64", func(t *testing.T) {
		origURL := installerAPIURL
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerAPIURL = origURL
			installerPlatform = origPlatform
			installerArch = origArch
		})

		installerAPIURL = "https://controller.myorg.com"
		installerPlatform = "windows"
		installerArch = "amd64"

		output := captureStdout(t, func() {
			err := runInstallerDownloadURL(installerDownloadURLCmd, []string{})
			require.NoError(t, err)
		})

		assert.Equal(t, "https://controller.myorg.com/api/v1/installer/download/windows/amd64\n", output)
	})

	t.Run("rejects unknown platform", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
		})

		installerPlatform = "haiku"
		installerArch = "amd64"

		err := runInstallerDownloadURL(installerDownloadURLCmd, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown platform")
		assert.Contains(t, err.Error(), "haiku")
	})

	t.Run("rejects unknown arch", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
		})

		installerPlatform = "linux"
		installerArch = "mips64"

		err := runInstallerDownloadURL(installerDownloadURLCmd, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown arch")
		assert.Contains(t, err.Error(), "mips64")
	})

	t.Run("uses env var for controller URL when flag not set", func(t *testing.T) {
		origURL := installerAPIURL
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerAPIURL = origURL
			installerPlatform = origPlatform
			installerArch = origArch
			require.NoError(t, os.Unsetenv("CFGMS_API_URL"))
		})

		installerAPIURL = ""
		installerPlatform = "linux"
		installerArch = "amd64"
		require.NoError(t, os.Setenv("CFGMS_API_URL", "https://env.controller.com"))

		output := captureStdout(t, func() {
			err := runInstallerDownloadURL(installerDownloadURLCmd, []string{})
			require.NoError(t, err)
		})

		assert.Equal(t, "https://env.controller.com/api/v1/installer/download/linux/amd64\n", output)
	})
}

// TestInstallerDownloadURLMethod tests the APIClient.InstallerDownloadURL helper directly.
func TestInstallerDownloadURLMethod(t *testing.T) {
	t.Run("returns correct URL from base URL", func(t *testing.T) {
		client := &APIClient{baseURL: "https://ctrl.example.com:9080"}
		got := client.InstallerDownloadURL("linux", "amd64")
		assert.Equal(t, "https://ctrl.example.com:9080/api/v1/installer/download/linux/amd64", got)
	})

	t.Run("strips trailing slash from base URL", func(t *testing.T) {
		client := &APIClient{baseURL: "https://ctrl.example.com/"}
		got := client.InstallerDownloadURL("darwin", "arm64")
		assert.Equal(t, "https://ctrl.example.com/api/v1/installer/download/darwin/arm64", got)
	})
}

// setUploadVersion points --version at v for the test and restores it afterwards.
func setUploadVersion(t *testing.T, v string) {
	t.Helper()
	orig := uploadVersion
	t.Cleanup(func() { uploadVersion = orig })
	uploadVersion = v
}

func TestInstallerUpload(t *testing.T) {
	setUploadVersion(t, "v1.0.0")
	t.Run("rejects unknown platform before HTTP call", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
		})

		installerPlatform = "freebsd"
		installerArch = "amd64"

		f, err := os.CreateTemp(t.TempDir(), "installer-*.exe")
		require.NoError(t, err)
		_, _ = f.WriteString("fake installer content")
		require.NoError(t, f.Close())

		callCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			callCount++
		}))
		defer server.Close()

		origURL := installerAPIURL
		t.Cleanup(func() { installerAPIURL = origURL })
		installerAPIURL = server.URL

		err = runInstallerUpload(installerUploadCmd, []string{f.Name()})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown platform")
		assert.Equal(t, 0, callCount, "HTTP call must not be made for invalid platform")
	})

	t.Run("rejects unknown arch before HTTP call", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
		})

		installerPlatform = "windows"
		installerArch = "riscv64"

		f, err := os.CreateTemp(t.TempDir(), "installer-*.exe")
		require.NoError(t, err)
		_, _ = f.WriteString("fake installer content")
		require.NoError(t, f.Close())

		callCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			callCount++
		}))
		defer server.Close()

		origURL := installerAPIURL
		t.Cleanup(func() { installerAPIURL = origURL })
		installerAPIURL = server.URL

		err = runInstallerUpload(installerUploadCmd, []string{f.Name()})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown arch")
		assert.Equal(t, 0, callCount, "HTTP call must not be made for invalid arch")
	})

	t.Run("rejects missing file", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
		})

		installerPlatform = "linux"
		installerArch = "amd64"

		err := runInstallerUpload(installerUploadCmd, []string{"/nonexistent/path/installer.bin"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not found")
	})

	t.Run("rejects empty file", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
		})

		installerPlatform = "linux"
		installerArch = "amd64"

		emptyFile := filepath.Join(t.TempDir(), "empty.bin")
		require.NoError(t, os.WriteFile(emptyFile, []byte{}, 0600))

		err := runInstallerUpload(installerUploadCmd, []string{emptyFile})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty")
	})

	t.Run("streams file and prints confirmation on success", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		origURL := installerAPIURL
		origNoBundle := noBundle
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
			installerAPIURL = origURL
			noBundle = origNoBundle
		})

		installerPlatform = "windows"
		installerArch = "amd64"
		setUploadSignature(t, "c2lnLWZyb20tc2lnbmVy")

		fileContent := strings.Repeat("x", 1024)
		f, err := os.CreateTemp(t.TempDir(), "installer-*.exe")
		require.NoError(t, err)
		_, _ = f.WriteString(fileContent)
		require.NoError(t, f.Close())

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "PUT", r.Method)
			assert.Equal(t, "/api/v1/installer/artifacts/windows/amd64", r.URL.Path)
			assert.Equal(t, "application/octet-stream", r.Header.Get("Content-Type"))
			assert.Equal(t, "c2lnLWZyb20tc2lnbmVy", r.URL.Query().Get("signature"),
				"the signature file's content must be sent as the signature query parameter")

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"platform": "windows",
					"arch":     "amd64",
					"size":     int64(len(fileContent)),
					"checksum": "sha256:abc123def456",
				},
				"timestamp": "2026-05-28T00:00:00Z",
			})
		}))
		defer server.Close()

		installerAPIURL = server.URL

		output := captureStdout(t, func() {
			err := runInstallerUpload(installerUploadCmd, []string{f.Name()})
			require.NoError(t, err)
		})

		assert.Contains(t, output, "windows/amd64")
		assert.Contains(t, output, "1024")
		assert.Contains(t, output, "abc123def456")
	})

	t.Run("returns error on server failure", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		origURL := installerAPIURL
		origNoBundle := noBundle
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
			installerAPIURL = origURL
			noBundle = origNoBundle
		})

		installerPlatform = "linux"
		installerArch = "amd64"
		setUploadSignature(t, "c2lnLWZyb20tc2lnbmVy")

		f, err := os.CreateTemp(t.TempDir(), "installer-*.bin")
		require.NoError(t, err)
		_, _ = f.WriteString("content")
		require.NoError(t, f.Close())

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": "storage backend unavailable",
			})
		}))
		defer server.Close()

		installerAPIURL = server.URL

		err = runInstallerUpload(installerUploadCmd, []string{f.Name()})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "storage backend unavailable")
	})

	t.Run("verifies correct request path for darwin arm64", func(t *testing.T) {
		origPlatform := installerPlatform
		origArch := installerArch
		origURL := installerAPIURL
		origNoBundle := noBundle
		t.Cleanup(func() {
			installerPlatform = origPlatform
			installerArch = origArch
			installerAPIURL = origURL
			noBundle = origNoBundle
		})

		installerPlatform = "darwin"
		installerArch = "arm64"
		setUploadSignature(t, "c2lnLWZyb20tc2lnbmVy")

		dir := t.TempDir()
		installerPath := filepath.Join(dir, "cfgms-steward-darwin-arm64.pkg")
		require.NoError(t, os.WriteFile(installerPath, []byte("pkg content"), 0600))

		var receivedPath string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			receivedPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"platform": "darwin",
					"arch":     "arm64",
					"size":     int64(11),
					"checksum": "sha256:deadbeef",
				},
				"timestamp": "2026-05-28T00:00:00Z",
			})
		}))
		defer server.Close()

		installerAPIURL = server.URL

		output := captureStdout(t, func() {
			err := runInstallerUpload(installerUploadCmd, []string{installerPath})
			require.NoError(t, err)
		})

		assert.Equal(t, "/api/v1/installer/artifacts/darwin/arm64", receivedPath)
		assert.Contains(t, output, "darwin/arm64")
	})
}

// setUploadSignature writes sig (plus the trailing newline the signer prints) to a
// temp file and points --signature at it for the test.
func setUploadSignature(t *testing.T, sig string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "installer.sig")
	require.NoError(t, os.WriteFile(path, []byte(sig+"\n"), 0600))
	orig := uploadSignature
	t.Cleanup(func() { uploadSignature = orig })
	uploadSignature = path
	return path
}

func TestInstallerUpload_Signature(t *testing.T) {
	setUploadVersion(t, "v1.0.0")
	setup := func(t *testing.T, handler http.HandlerFunc) {
		t.Helper()
		origPlatform, origArch, origURL := installerPlatform, installerArch, installerAPIURL
		t.Cleanup(func() {
			installerPlatform, installerArch, installerAPIURL = origPlatform, origArch, origURL
		})
		installerPlatform, installerArch = "linux", "amd64"
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		installerAPIURL = server.URL
	}
	installerFile := func(t *testing.T) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "installer.bin")
		require.NoError(t, os.WriteFile(p, []byte("installer"), 0600))
		return p
	}

	t.Run("missing signature file fails before any request", func(t *testing.T) {
		calls := 0
		setup(t, func(w http.ResponseWriter, r *http.Request) { calls++ })
		orig := uploadSignature
		t.Cleanup(func() { uploadSignature = orig })
		uploadSignature = filepath.Join(t.TempDir(), "absent.sig")

		err := runInstallerUpload(installerUploadCmd, []string{installerFile(t)})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "signature file not found")
		assert.Equal(t, 0, calls, "no request may reach the server")
	})

	t.Run("empty signature file fails before any request", func(t *testing.T) {
		calls := 0
		setup(t, func(w http.ResponseWriter, r *http.Request) { calls++ })
		setUploadSignature(t, "")

		err := runInstallerUpload(installerUploadCmd, []string{installerFile(t)})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty")
		assert.Equal(t, 0, calls)
	})

	t.Run("server refusal is reported with its message", func(t *testing.T) {
		setup(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			// The controller's real error envelope: {"error":{"code","message"}}.
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]string{
					"code":    "SIGNATURE_VERIFICATION_FAILED",
					"message": "Signature verification failed",
				},
			})
		})
		setUploadSignature(t, "YmFkLXNpZw")

		err := runInstallerUpload(installerUploadCmd, []string{installerFile(t)})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "Signature verification failed")
		assert.Contains(t, err.Error(), "SIGNATURE_VERIFICATION_FAILED")
	})
}

func TestInstallerUpload_Version(t *testing.T) {
	setup := func(t *testing.T, handler http.HandlerFunc) string {
		t.Helper()
		origPlatform, origArch, origURL := installerPlatform, installerArch, installerAPIURL
		t.Cleanup(func() {
			installerPlatform, installerArch, installerAPIURL = origPlatform, origArch, origURL
		})
		installerPlatform, installerArch = "linux", "amd64"
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		installerAPIURL = server.URL
		p := filepath.Join(t.TempDir(), "installer.bin")
		require.NoError(t, os.WriteFile(p, []byte("installer"), 0600))
		return p
	}

	for _, bad := range []string{"", "latest", "1.2", "v1.2.3+build"} {
		t.Run("rejects "+bad+" before any request", func(t *testing.T) {
			calls := 0
			file := setup(t, func(w http.ResponseWriter, r *http.Request) { calls++ })
			setUploadSignature(t, "c2ln")
			setUploadVersion(t, bad)

			err := runInstallerUpload(installerUploadCmd, []string{file})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--version")
			assert.Equal(t, 0, calls, "no request may reach the server")
		})
	}

	t.Run("sends the version query parameter", func(t *testing.T) {
		var gotVersion, gotSig string
		file := setup(t, func(w http.ResponseWriter, r *http.Request) {
			gotVersion = r.URL.Query().Get("version")
			gotSig = r.URL.Query().Get("signature")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{"platform": "linux", "arch": "amd64", "size": 9, "checksum": "abc"},
			})
		})
		setUploadSignature(t, "c2ln")
		setUploadVersion(t, "v0.9.41")

		require.NoError(t, runInstallerUpload(installerUploadCmd, []string{file}))
		assert.Equal(t, "v0.9.41", gotVersion)
		assert.Equal(t, "c2ln", gotSig)
	})
}

// ---- Publish subcommand tests ----

// TestPublishCLI_RequiresPlatformAndArch verifies that cfg installer publish returns a usage
// error before making any HTTP call when --platform or --arch is absent.
func TestPublishCLI_RequiresPlatformAndArch(t *testing.T) {
	// resetPublishFlags restores package-level flag vars after each sub-test.
	resetPublishFlags := func(t *testing.T) {
		t.Helper()
		t.Cleanup(func() {
			publishKind = ""
			publishVersion = ""
			installerPlatform = ""
			installerArch = ""
			publishBinary = ""
			publishSignature = ""
			publishForce = false
			installerAPIURL = ""
			noBundle = false
		})
	}

	t.Run("rejects missing platform", func(t *testing.T) {
		resetPublishFlags(t)
		noBundle = true
		publishKind = "steward"
		publishVersion = "v1.0.0"
		installerPlatform = "" // omitted
		installerArch = "amd64"
		publishBinary = "somefile"
		publishSignature = "somefile.sig"

		err := runInstallerPublish(installerPublishCmd, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown platform")
	})

	t.Run("rejects missing arch", func(t *testing.T) {
		resetPublishFlags(t)
		noBundle = true
		publishKind = "steward"
		publishVersion = "v1.0.0"
		installerPlatform = "linux"
		installerArch = "" // omitted
		publishBinary = "somefile"
		publishSignature = "somefile.sig"

		err := runInstallerPublish(installerPublishCmd, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown arch")
	})

	t.Run("rejects unknown kind", func(t *testing.T) {
		resetPublishFlags(t)
		noBundle = true
		publishKind = "outpost" // invalid kind
		publishVersion = "v1.0.0"
		installerPlatform = "linux"
		installerArch = "amd64"

		err := runInstallerPublish(installerPublishCmd, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--kind")
	})

	t.Run("rejects missing binary file", func(t *testing.T) {
		resetPublishFlags(t)
		noBundle = true
		publishKind = "steward"
		publishVersion = "v1.0.0"
		installerPlatform = "linux"
		installerArch = "amd64"
		publishBinary = "/nonexistent/path/binary"
		publishSignature = "somefile.sig"

		err := runInstallerPublish(installerPublishCmd, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "binary file not found")
	})
}

// TestPublishCLI_SuccessfulPublish verifies that a valid publish call sends the correct request
// and prints the expected output.
func TestPublishCLI_SuccessfulPublish(t *testing.T) {
	// Generate a real Ed25519 key pair for signing.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_ = pub

	binaryContent := []byte("cfgms-steward-test-binary")

	// Create temporary binary and signature files.
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "cfgms-steward")
	require.NoError(t, os.WriteFile(binaryPath, binaryContent, 0600))

	// Sign: Ed25519 over the SHA-256 hex of the binary content.
	sum := sha256.Sum256(binaryContent)
	hash := hex.EncodeToString(sum[:])
	sig := ed25519.Sign(priv, []byte(hash))
	sigPath := filepath.Join(dir, "cfgms-steward.sig")
	require.NoError(t, os.WriteFile(sigPath, sig, 0600))

	// Save and restore flag state.
	origKind := publishKind
	origVersion := publishVersion
	origPlatform := installerPlatform
	origArch := installerArch
	origBinary := publishBinary
	origSig := publishSignature
	origURL := installerAPIURL
	origNoBundle := noBundle
	t.Cleanup(func() {
		publishKind = origKind
		publishVersion = origVersion
		installerPlatform = origPlatform
		installerArch = origArch
		publishBinary = origBinary
		publishSignature = origSig
		installerAPIURL = origURL
		noBundle = origNoBundle
	})

	publishKind = "steward"
	publishVersion = "v1.2.3"
	installerPlatform = "linux"
	installerArch = "amd64"
	publishBinary = binaryPath
	publishSignature = sigPath

	var receivedPath string
	var receivedSigHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedSigHeader = r.URL.Query().Get("signature")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"version":          "v1.2.3",
				"platform":         "linux",
				"arch":             "amd64",
				"size":             int64(len(binaryContent)),
				"sha256":           "sha256:abc123",
				"published_by":     "admin@example.com",
				"publisher":        "cfgms",
				"signature_digest": "deadbeef",
			},
		})
	}))
	defer server.Close()
	installerAPIURL = server.URL

	output := captureStdout(t, func() {
		err := runInstallerPublish(installerPublishCmd, []string{})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/installer/steward-binaries/v1.2.3/linux/amd64", receivedPath)
	assert.NotEmpty(t, receivedSigHeader, "signature query param must be sent")
	// Verify the signature is valid URL-safe base64 (no padding).
	_, decErr := base64.RawURLEncoding.DecodeString(receivedSigHeader)
	assert.NoError(t, decErr, "signature must be valid URL-safe base64")

	assert.Contains(t, output, "v1.2.3")
	assert.Contains(t, output, "linux/amd64")
	assert.Contains(t, output, "admin@example.com")
}

// TestPublishCLI_DuplicateReturns409 verifies that a 409 response from the server
// results in an error returned to the caller (no silent swallow).
func TestPublishCLI_DuplicateReturns409(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "cfgms-steward")
	require.NoError(t, os.WriteFile(binaryPath, []byte("content"), 0600))
	sigPath := filepath.Join(dir, "cfgms-steward.sig")
	require.NoError(t, os.WriteFile(sigPath, bytes.Repeat([]byte{0}, 64), 0600))

	origKind := publishKind
	origVersion := publishVersion
	origPlatform := installerPlatform
	origArch := installerArch
	origBinary := publishBinary
	origSig := publishSignature
	origURL := installerAPIURL
	origNoBundle := noBundle
	t.Cleanup(func() {
		publishKind = origKind
		publishVersion = origVersion
		installerPlatform = origPlatform
		installerArch = origArch
		publishBinary = origBinary
		publishSignature = origSig
		installerAPIURL = origURL
		noBundle = origNoBundle
	})

	publishKind = "steward"
	publishVersion = "v1.0.0"
	installerPlatform = "linux"
	installerArch = "amd64"
	publishBinary = binaryPath
	publishSignature = sigPath

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error":   "DUPLICATE_BINARY",
			"message": "Steward binary already exists; use --force to overwrite",
		})
	}))
	defer server.Close()
	installerAPIURL = server.URL

	err := runInstallerPublish(installerPublishCmd, []string{})
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "409") || strings.Contains(err.Error(), "DUPLICATE") || strings.Contains(err.Error(), "Conflict"),
		"expected 409/conflict in error: %v", err)
}

// resetApproveFlags restores the package-level flag vars the approve subcommand uses.
func resetApproveFlags(t *testing.T) {
	t.Helper()
	origNoBundle := noBundle
	t.Cleanup(func() {
		approveKind = ""
		approveVersion = ""
		approveBinary = ""
		approveSHA256 = ""
		installerPlatform = ""
		installerArch = ""
		installerAPIURL = ""
		noBundle = origNoBundle
	})
}

// TestApproveCLI_SendsSHA256OfFile: --binary sends the SHA-256 of the file to the
// approve route and prints the approval.
func TestApproveCLI_SendsSHA256OfFile(t *testing.T) {
	resetApproveFlags(t)
	content := []byte("cfgms-steward-approve-binary")
	binaryPath := filepath.Join(t.TempDir(), "cfgms-steward")
	require.NoError(t, os.WriteFile(binaryPath, content, 0600))
	sum := sha256.Sum256(content)
	want := hex.EncodeToString(sum[:])

	var gotMethod, gotPath string
	var gotBody map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
			"version": "v1.2.3", "platform": "linux", "arch": "amd64", "sha256": want,
			"approved_by": "alice", "approved_at": "2026-11-11T10:00:00Z", "created": true,
		}})
	}))
	defer server.Close()

	approveKind, approveVersion = "steward", "v1.2.3"
	installerPlatform, installerArch = "linux", "amd64"
	approveBinary = binaryPath
	installerAPIURL = server.URL

	output := captureStdout(t, func() {
		require.NoError(t, runInstallerApprove(installerApproveCmd, nil))
	})
	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/api/v1/installer/steward-binaries/v1.2.3/linux/amd64/approve", gotPath)
	assert.Equal(t, map[string]string{"sha256": want}, gotBody)
	assert.Contains(t, output, "Approved steward binary v1.2.3 linux/amd64")
	assert.Contains(t, output, want)
	assert.Contains(t, output, "alice")
}

// TestApproveCLI_SHA256FlagAndAlreadyApproved: --sha256 is sent as given (lowercased,
// "sha256:" prefix dropped) and an idempotent repeat is reported as already approved.
func TestApproveCLI_SHA256FlagAndAlreadyApproved(t *testing.T) {
	resetApproveFlags(t)
	want := strings.Repeat("ab", 32)
	var gotBody map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
			"version": "v1.0.0", "platform": "windows", "arch": "arm64", "sha256": want,
			"approved_by": "first-approver", "approved_at": "2026-01-01T00:00:00Z", "created": false,
		}})
	}))
	defer server.Close()

	approveKind, approveVersion = "steward", "v1.0.0"
	installerPlatform, installerArch = "windows", "arm64"
	approveSHA256 = "sha256:" + strings.ToUpper(want)
	installerAPIURL = server.URL

	output := captureStdout(t, func() {
		require.NoError(t, runInstallerApprove(installerApproveCmd, nil))
	})
	assert.Equal(t, want, gotBody["sha256"])
	assert.Contains(t, output, "Already approved")
	assert.Contains(t, output, "first-approver")
}

func TestApproveCLI_ValidatesFlags(t *testing.T) {
	good := strings.Repeat("0", 64)
	missing := filepath.Join(t.TempDir(), "nope")
	empty := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(empty, nil, 0600))
	for name, tc := range map[string]struct {
		kind, platform, arch, binary, sha, wantErr string
	}{
		"kind":          {"outpost", "linux", "amd64", "", good, "--kind"},
		"platform":      {"steward", "plan9", "amd64", "", good, "unknown platform"},
		"arch":          {"steward", "linux", "mips", "", good, "unknown arch"},
		"neither":       {"steward", "linux", "amd64", "", "", "one of --binary or --sha256"},
		"both":          {"steward", "linux", "amd64", empty, good, "not both"},
		"short sha":     {"steward", "linux", "amd64", "", "abcd", "64-character"},
		"non hex sha":   {"steward", "linux", "amd64", "", strings.Repeat("z", 64), "64-character"},
		"missing file":  {"steward", "linux", "amd64", missing, "", "binary file not found"},
		"empty file":    {"steward", "linux", "amd64", empty, "", "empty"},
		"directory arg": {"steward", "linux", "amd64", t.TempDir(), "", "cannot read binary file"},
	} {
		t.Run(name, func(t *testing.T) {
			resetApproveFlags(t)
			approveKind, approveVersion = tc.kind, "v1.0.0"
			installerPlatform, installerArch = tc.platform, tc.arch
			approveBinary, approveSHA256 = tc.binary, tc.sha
			err := runInstallerApprove(installerApproveCmd, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// TestApproveCLI_ServerRefusalIsAnError: a hash mismatch (409) or a missing blob (404)
// is returned to the caller, never swallowed.
func TestApproveCLI_ServerRefusalIsAnError(t *testing.T) {
	for _, status := range []int{http.StatusConflict, http.StatusNotFound, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			resetApproveFlags(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]string{"code": "HASH_MISMATCH", "message": "sha256 does not match the stored binary"},
				})
			}))
			defer server.Close()
			approveKind, approveVersion = "steward", "v1.0.0"
			installerPlatform, installerArch = "linux", "amd64"
			approveSHA256 = strings.Repeat("1", 64)
			installerAPIURL = server.URL
			assert.Error(t, runInstallerApprove(installerApproveCmd, nil))
		})
	}
}

func TestApproveCLI_RegisteredUnderInstaller(t *testing.T) {
	cmd, _, err := installerCmd.Find([]string{"approve"})
	require.NoError(t, err)
	assert.Same(t, installerApproveCmd, cmd)
	for _, flag := range []string{"kind", "version", "platform", "arch", "binary", "sha256"} {
		assert.NotNil(t, installerApproveCmd.Flags().Lookup(flag), "--%s", flag)
	}
}

// TestPublishCLI_LauncherKindUsesLauncherRoute: --kind launcher publishes to the
// launcher route, never the steward-binary route, and names the kind in the output.
func TestPublishCLI_LauncherKindUsesLauncherRoute(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "cfgms-steward-launcher")
	require.NoError(t, os.WriteFile(binaryPath, []byte("launcher content"), 0600))
	sigPath := filepath.Join(dir, "cfgms-steward-launcher.sig")
	require.NoError(t, os.WriteFile(sigPath, bytes.Repeat([]byte{1}, 64), 0600))

	origKind, origVersion, origPlatform, origArch := publishKind, publishVersion, installerPlatform, installerArch
	origBinary, origSig, origURL, origNoBundle := publishBinary, publishSignature, installerAPIURL, noBundle
	t.Cleanup(func() {
		publishKind, publishVersion, installerPlatform, installerArch = origKind, origVersion, origPlatform, origArch
		publishBinary, publishSignature, installerAPIURL, noBundle = origBinary, origSig, origURL, origNoBundle
	})
	publishKind, publishVersion, installerPlatform, installerArch = "launcher", "v1.2.3", "darwin", "arm64"
	publishBinary, publishSignature = binaryPath, sigPath

	var receivedPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
			"version": "v1.2.3", "platform": "darwin", "arch": "arm64", "size": 16,
			"sha256": "abc123", "published_by": "admin@example.com", "publisher": "cfgms",
		}})
	}))
	defer server.Close()
	installerAPIURL = server.URL

	output := captureStdout(t, func() {
		require.NoError(t, runInstallerPublish(installerPublishCmd, []string{}))
	})
	assert.Equal(t, "/api/v1/installer/launchers/v1.2.3/darwin/arm64", receivedPath)
	assert.Contains(t, output, "Published launcher v1.2.3 darwin/arm64")
}

// TestPublishCLI_VersionSegmentIsEscaped: the version is sent as one escaped path
// segment. "+" is legal in a segment and stays literal (never read as a space);
// "/" and " " are percent-encoded so the version cannot split into extra segments,
// and the server decodes each back to the version that was given.
func TestPublishCLI_VersionSegmentIsEscaped(t *testing.T) {
	tests := []struct {
		version     string
		escapedPath string
	}{
		{version: "v1.0.0+build", escapedPath: "/api/v1/installer/steward-binaries/v1.0.0+build/linux/amd64"},
		{version: "v1.0.0/rc 1", escapedPath: "/api/v1/installer/steward-binaries/v1.0.0%2Frc%201/linux/amd64"},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			dir := t.TempDir()
			binaryPath := filepath.Join(dir, "cfgms-steward")
			require.NoError(t, os.WriteFile(binaryPath, []byte("steward content"), 0600))
			sigPath := filepath.Join(dir, "cfgms-steward.sig")
			require.NoError(t, os.WriteFile(sigPath, bytes.Repeat([]byte{2}, 64), 0600))

			origKind, origVersion, origPlatform, origArch := publishKind, publishVersion, installerPlatform, installerArch
			origBinary, origSig, origURL, origNoBundle := publishBinary, publishSignature, installerAPIURL, noBundle
			t.Cleanup(func() {
				publishKind, publishVersion, installerPlatform, installerArch = origKind, origVersion, origPlatform, origArch
				publishBinary, publishSignature, installerAPIURL, noBundle = origBinary, origSig, origURL, origNoBundle
			})
			publishKind, publishVersion, installerPlatform, installerArch = "steward", tt.version, "linux", "amd64"
			publishBinary, publishSignature = binaryPath, sigPath

			var escapedPath, decodedPath string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				escapedPath = r.URL.EscapedPath()
				decodedPath = r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
					"version": tt.version, "platform": "linux", "arch": "amd64", "size": 15,
					"sha256": "abc123", "published_by": "admin@example.com", "publisher": "cfgms",
				}})
			}))
			defer server.Close()
			installerAPIURL = server.URL

			captureStdout(t, func() {
				require.NoError(t, runInstallerPublish(installerPublishCmd, []string{}))
			})
			assert.Equal(t, tt.escapedPath, escapedPath)
			assert.Equal(t, "/api/v1/installer/steward-binaries/"+tt.version+"/linux/amd64", decodedPath)
		})
	}
}

// TestApproveCLI_LauncherKindUsesLauncherRoute: --kind launcher approves on the
// launcher route and says so.
func TestApproveCLI_LauncherKindUsesLauncherRoute(t *testing.T) {
	resetApproveFlags(t)
	want := strings.Repeat("cd", 32)
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
			"version": "v1.2.3", "platform": "windows", "arch": "amd64", "sha256": want,
			"approved_by": "alice", "approved_at": "2026-12-13T10:00:00Z", "created": true,
		}})
	}))
	defer server.Close()

	approveKind, approveVersion = "launcher", "v1.2.3"
	installerPlatform, installerArch = "windows", "amd64"
	approveSHA256 = want
	installerAPIURL = server.URL

	output := captureStdout(t, func() {
		require.NoError(t, runInstallerApprove(installerApproveCmd, nil))
	})
	assert.Equal(t, "/api/v1/installer/launchers/v1.2.3/windows/amd64/approve", gotPath)
	assert.Contains(t, output, "Approved launcher v1.2.3 windows/amd64")
}

// TestInstallerCLI_UnknownKindRefused: a kind other than steward or launcher is
// refused before any request.
func TestInstallerCLI_UnknownKindRefused(t *testing.T) {
	resetApproveFlags(t)
	approveKind, approveVersion = "installer", "v1.2.3"
	installerPlatform, installerArch = "linux", "amd64"
	approveSHA256 = strings.Repeat("ab", 32)
	err := runInstallerApprove(installerApproveCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"launcher"`)

	origKind := publishKind
	t.Cleanup(func() { publishKind = origKind })
	publishKind = "module"
	err = runInstallerPublish(installerPublishCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"steward" or "launcher"`)
}
