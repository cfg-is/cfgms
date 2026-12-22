// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/controller/health"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetControllerClient_TLSInsecureFlagWired(t *testing.T) {
	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})

	healthURL = "https://controller.example.com"
	controllerTLSInsecure = true

	client, err := getControllerClient()
	require.NoError(t, err)
	require.NotNil(t, client)

	transport := client.httpClient.Transport.(*http.Transport)
	assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func TestGetControllerClient_TLSInsecureEnvWired(t *testing.T) {
	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})
	t.Setenv("CFGMS_TLS_INSECURE", "true")

	healthURL = "https://controller.example.com"
	controllerTLSInsecure = false

	client, err := getControllerClient()
	require.NoError(t, err)
	require.NotNil(t, client)

	transport := client.httpClient.Transport.(*http.Transport)
	assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func TestControllerCmd_TLSFlagsRegistered(t *testing.T) {
	assert.NotNil(t, controllerCmd.PersistentFlags().Lookup("tls-insecure"), "--tls-insecure flag must be registered on controllerCmd")
}

func TestGetControllerClient_BundleFound_UsesMTLS(t *testing.T) {
	tmpDir := t.TempDir()
	bundleFilePath := filepath.Join(tmpDir, "admin.bundle.yaml")
	generateTestBundleFile(t, bundleFilePath, "https://bundle-controller.local:9443")

	origUserConfigDirFn := userConfigDirFn
	origSystemBundlePathFn := systemBundlePathFn
	origBundlePath := bundlePath
	origNoBundle := noBundle
	origHealthURL := healthURL
	t.Cleanup(func() {
		userConfigDirFn = origUserConfigDirFn
		systemBundlePathFn = origSystemBundlePathFn
		bundlePath = origBundlePath
		noBundle = origNoBundle
		healthURL = origHealthURL
	})
	userConfigDirFn = func() (string, error) { return filepath.Join(tmpDir, "no-userconfig"), nil }
	systemBundlePathFn = func() string { return filepath.Join(tmpDir, "no-system.bundle.yaml") }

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

	bundlePath = bundleFilePath
	noBundle = false
	healthURL = "https://flag-url.local:9443" // --url flag takes precedence over bundle URL

	client, err := getControllerClient()
	require.NoError(t, err)
	require.NotNil(t, client)

	// Bundle was used: client must have mTLS certificates loaded
	transport := client.httpClient.Transport.(*http.Transport)
	assert.NotEmpty(t, transport.TLSClientConfig.Certificates)
	// URL comes from the flag (not the bundle), since healthURL was set
	assert.Equal(t, "https://flag-url.local:9443", client.baseURL)
}

// TestGetControllerClient_NoBundleFlag_FailsWithNoCredential proves the
// API-key downgrade path is gone: --no-bundle opts out of bundle discovery,
// and with no active session either, getControllerClient must fail naming
// the required credential instead of silently falling back to an API key
// (Issue #3688).
func TestGetControllerClient_NoBundleFlag_FailsWithNoCredential(t *testing.T) {
	tmpDir := t.TempDir()
	bundleFilePath := filepath.Join(tmpDir, "admin.bundle.yaml")
	generateTestBundleFile(t, bundleFilePath, "https://bundle-controller.local:9443")

	origUserConfigDirFn := userConfigDirFn
	origSystemBundlePathFn := systemBundlePathFn
	origBundlePath := bundlePath
	origNoBundle := noBundle
	origHealthURL := healthURL
	t.Cleanup(func() {
		userConfigDirFn = origUserConfigDirFn
		systemBundlePathFn = origSystemBundlePathFn
		bundlePath = origBundlePath
		noBundle = origNoBundle
		healthURL = origHealthURL
	})
	userConfigDirFn = func() (string, error) { return filepath.Join(tmpDir, "no-userconfig"), nil }
	systemBundlePathFn = func() string { return filepath.Join(tmpDir, "no-system.bundle.yaml") }
	t.Setenv("CFGMS_ADMIN_BUNDLE", bundleFilePath)

	// The bundle is named by the variable only: --bundle together with --no-bundle is
	// refused (TestResolveBundleClient_BundleFlagWithNoBundleRefused).
	bundlePath = ""
	noBundle = true // explicit opt-out
	healthURL = "https://api-key-controller.local:9080"

	client, err := getControllerClient()
	require.Error(t, err)
	assert.Nil(t, client)
	assert.ErrorIs(t, err, errNoCredential)
}

func newControllerHealthServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(controllerHealthHandler())
}

// controllerHealthHandler answers the controller health routes cfg controller status
// and metrics read, and 404 to any other path.
func controllerHealthHandler() http.HandlerFunc {
	now := time.Now().UTC()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/health/detailed":
			resp := map[string]interface{}{
				"status":         "healthy",
				"timestamp":      now.Format(time.RFC3339),
				"uptime_seconds": int64(3600),
				"components":     map[string]interface{}{},
				"alerts":         []interface{}{},
			}
			_ = json.NewEncoder(w).Encode(resp)
		case "/api/v1/health/metrics":
			resp := map[string]interface{}{
				"timestamp": now.Format(time.RFC3339),
				"transport": map[string]interface{}{
					"connected_stewards": 5,
					"stream_errors":      int64(0),
					"messages_sent":      int64(100),
					"messages_received":  int64(100),
					"avg_latency_ns":     int64(1000),
					"collected_at":       now.Format(time.RFC3339),
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func TestRunControllerStatus_TextOutput(t *testing.T) {
	server := newControllerHealthServer(t)
	defer server.Close()

	origURL := healthURL
	origFormat := healthFormat
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		healthFormat = origFormat
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	healthFormat = "text"
	controllerTLSInsecure = true

	output := captureStdout(t, func() {
		err := runControllerStatus(controllerStatusCmd, nil)
		require.NoError(t, err)
	})

	assert.Contains(t, output, "Controller Health Status")
	assert.Contains(t, output, "HEALTHY")
}

func TestRunControllerStatus_JSONOutput(t *testing.T) {
	server := newControllerHealthServer(t)
	defer server.Close()

	origURL := healthURL
	origFormat := healthFormat
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		healthFormat = origFormat
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	healthFormat = "json"
	controllerTLSInsecure = true

	output := captureStdout(t, func() {
		err := runControllerStatus(controllerStatusCmd, nil)
		require.NoError(t, err)
	})

	assert.True(t, json.Valid([]byte(output)), "output must be valid JSON")
}

func TestRunControllerStatus_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("service unavailable"))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	controllerTLSInsecure = true

	err := runControllerStatus(controllerStatusCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "API request failed")
}

func TestRunControllerMetrics_TextOutput(t *testing.T) {
	server := newControllerHealthServer(t)
	defer server.Close()

	origURL := healthURL
	origFormat := healthFormat
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		healthFormat = origFormat
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	healthFormat = "text"
	controllerTLSInsecure = true

	output := captureStdout(t, func() {
		err := runControllerMetrics(controllerMetricsCmd, nil)
		require.NoError(t, err)
	})

	assert.Contains(t, output, "Controller Metrics")
	assert.Contains(t, output, "Transport")
}

// Metrics live on the private metrics listener (#3156, Issue #4208), so
// CFGMS_METRICS_URL is honoured ahead of CFGMS_API_URL when --url is absent.
func TestRunControllerMetrics_MetricsURLEnvWinsOverAPIURL(t *testing.T) {
	server := newControllerHealthServer(t)
	defer server.Close()

	origURL := healthURL
	origFormat := healthFormat
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		healthFormat = origFormat
		controllerTLSInsecure = origInsecure
	})

	healthURL = ""
	healthFormat = "text"
	controllerTLSInsecure = true
	t.Setenv("CFGMS_API_URL", "https://public-api.invalid:1")
	t.Setenv("CFGMS_METRICS_URL", server.URL)

	output := captureStdout(t, func() {
		err := runControllerMetrics(controllerMetricsCmd, nil)
		require.NoError(t, err)
	})
	assert.Contains(t, output, "Controller Metrics")
}

// A 404 means the command reached the public API listener, which does not
// serve metrics: say where they are rather than echoing a router 404.
func TestRunControllerMetrics_NotFoundPointsAtPrivateListener(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})
	healthURL = server.URL
	controllerTLSInsecure = true

	err := runControllerMetrics(controllerMetricsCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "metrics_listen_addr")
}

func TestRunControllerMetrics_JSONOutput(t *testing.T) {
	server := newControllerHealthServer(t)
	defer server.Close()

	origURL := healthURL
	origFormat := healthFormat
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		healthFormat = origFormat
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	healthFormat = "json"
	controllerTLSInsecure = true

	output := captureStdout(t, func() {
		err := runControllerMetrics(controllerMetricsCmd, nil)
		require.NoError(t, err)
	})

	assert.True(t, json.Valid([]byte(output)), "output must be valid JSON")
}

func TestRunControllerMetrics_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal error"))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	controllerTLSInsecure = true

	err := runControllerMetrics(controllerMetricsCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "API request failed")
}

// newSystemMemoryServer serves /api/v1/health/metrics and
// /api/v1/health/detailed with a system section in the wire shape the
// controller's health handler produces. memoryUnavailable selects the shape the
// controller sends when it cannot read host memory statistics: memory values
// are 0 placeholders flagged by memory_unavailable, and the system component
// details carry memory_unavailable instead of memory_percent.
func newSystemMemoryServer(t *testing.T, memoryUnavailable bool) *httptest.Server {
	t.Helper()

	now := time.Now().UTC().Format(time.RFC3339)
	system := map[string]interface{}{
		"cpu_percent":           12.5,
		"memory_used_bytes":     int64(3 << 30),
		"memory_percent":        37.5,
		"heap_bytes":            int64(1 << 20),
		"rss_bytes":             int64(2 << 20),
		"goroutine_count":       int64(42),
		"open_file_descriptors": int64(10),
		"collected_at":          now,
	}
	details := map[string]interface{}{
		"cpu_percent":    12.5,
		"memory_percent": 37.5,
		"goroutines":     int64(42),
		"heap_bytes":     int64(1 << 20),
	}
	message := "System resources healthy"
	if memoryUnavailable {
		system["memory_used_bytes"] = int64(0)
		system["memory_percent"] = 0.0
		system["memory_unavailable"] = true
		delete(details, "memory_percent")
		details["memory_unavailable"] = true
		message = "System resources healthy (host memory unavailable)"
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/health/metrics":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"timestamp": now, "system": system})
		case "/api/v1/health/detailed":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":         "healthy",
				"timestamp":      now,
				"uptime_seconds": int64(60),
				"components": map[string]interface{}{
					"system": map[string]interface{}{
						"name":       "System Resources",
						"status":     "healthy",
						"message":    message,
						"last_check": now,
						"details":    details,
					},
				},
				"alerts": []interface{}{},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// useControllerServer points the controller commands at server with the given
// output format and restores the previous settings when the test ends.
func useControllerServer(t *testing.T, server *httptest.Server, format string) {
	t.Helper()
	origURL := healthURL
	origFormat := healthFormat
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		healthFormat = origFormat
		controllerTLSInsecure = origInsecure
	})
	healthURL = server.URL
	healthFormat = format
	controllerTLSInsecure = true
}

func TestRunControllerMetrics_MemoryUnavailableText(t *testing.T) {
	server := newSystemMemoryServer(t, true)
	defer server.Close()
	useControllerServer(t, server, "text")

	output := captureStdout(t, func() {
		require.NoError(t, runControllerMetrics(controllerMetricsCmd, nil))
	})

	assert.Contains(t, output, "Memory Usage:           unavailable (host memory statistics could not be read)")
	assert.NotContains(t, output, "Memory Usage:           0.0%")
	assert.Contains(t, output, "CPU Usage:              12.5%")
}

func TestRunControllerMetrics_MemoryUnavailableJSON(t *testing.T) {
	server := newSystemMemoryServer(t, true)
	defer server.Close()
	useControllerServer(t, server, "json")

	output := captureStdout(t, func() {
		require.NoError(t, runControllerMetrics(controllerMetricsCmd, nil))
	})

	var decoded struct {
		System map[string]interface{} `json:"system"`
	}
	require.NoError(t, json.Unmarshal([]byte(output), &decoded), "output must be valid JSON: %s", output)
	require.NotNil(t, decoded.System)
	assert.Equal(t, true, decoded.System["memory_unavailable"])
	assert.NotContains(t, decoded.System, "memory_percent")
	assert.NotContains(t, decoded.System, "memory_used_bytes")
	assert.Equal(t, 12.5, decoded.System["cpu_percent"])
}

func TestRunControllerMetrics_MemoryAvailable(t *testing.T) {
	server := newSystemMemoryServer(t, false)
	defer server.Close()

	t.Run("text", func(t *testing.T) {
		useControllerServer(t, server, "text")
		output := captureStdout(t, func() {
			require.NoError(t, runControllerMetrics(controllerMetricsCmd, nil))
		})
		assert.Contains(t, output, "Memory Usage:           37.5% (3.0 GB)")
		assert.NotContains(t, output, "unavailable")
	})

	t.Run("json", func(t *testing.T) {
		useControllerServer(t, server, "json")
		output := captureStdout(t, func() {
			require.NoError(t, runControllerMetrics(controllerMetricsCmd, nil))
		})
		var decoded struct {
			System map[string]interface{} `json:"system"`
		}
		require.NoError(t, json.Unmarshal([]byte(output), &decoded), "output must be valid JSON: %s", output)
		assert.Equal(t, 37.5, decoded.System["memory_percent"])
		assert.Equal(t, float64(3<<30), decoded.System["memory_used_bytes"])
		assert.NotContains(t, decoded.System, "memory_unavailable")
	})
}

func TestRunControllerStatus_MemoryUnavailableText(t *testing.T) {
	server := newSystemMemoryServer(t, true)
	defer server.Close()
	useControllerServer(t, server, "text")

	output := captureStdout(t, func() {
		require.NoError(t, runControllerStatus(controllerStatusCmd, nil))
	})

	assert.Contains(t, output, "Memory Unavailable: true")
	assert.NotContains(t, output, "Memory Percent")
	assert.False(t, strings.Contains(output, "0.0%"), "status must not print a 0.0%% memory measurement:\n%s", output)
}

func newSigningCertRotateServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/certificates/signing/rotate" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			OverlapDays int `json:"overlap_days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]interface{}{
			"data": map[string]interface{}{
				"old_serial":        "abc123",
				"new_serial":        "def456",
				"overlap_days":      req.OverlapDays,
				"stewards_notified": 2,
			},
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func TestRunSigningCertRotate_Success(t *testing.T) {
	server := newSigningCertRotateServer(t)
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	origOverlap := signingCertOverlapDays
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
		signingCertOverlapDays = origOverlap
	})

	healthURL = server.URL
	controllerTLSInsecure = true
	signingCertOverlapDays = 30

	output := captureStdout(t, func() {
		err := runSigningCertRotate(signingCertRotateCmd, nil)
		require.NoError(t, err)
	})

	assert.Contains(t, output, "rotated successfully")
	assert.Contains(t, output, "abc123")
	assert.Contains(t, output, "def456")
	assert.Contains(t, output, "30")
	assert.Contains(t, output, "2")
}

func TestRunSigningCertRotate_OverlapDaysFlag(t *testing.T) {
	var receivedOverlap int
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/certificates/signing/rotate", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			OverlapDays int `json:"overlap_days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receivedOverlap = req.OverlapDays
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]interface{}{
			"data": map[string]interface{}{
				"old_serial":        "old",
				"new_serial":        "new",
				"overlap_days":      req.OverlapDays,
				"stewards_notified": 0,
			},
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	capServer := httptest.NewServer(mux)
	defer capServer.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	origOverlap := signingCertOverlapDays
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
		signingCertOverlapDays = origOverlap
	})

	healthURL = capServer.URL
	controllerTLSInsecure = true
	signingCertOverlapDays = 14

	err := runSigningCertRotate(signingCertRotateCmd, nil)
	require.NoError(t, err)
	assert.Equal(t, 14, receivedOverlap, "--overlap-days value must be sent in request body")
}

func TestRunSigningCertRotate_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL","message":"rotation failed"}}`))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	controllerTLSInsecure = true

	err := runSigningCertRotate(signingCertRotateCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotation failed")
}

func TestRunSigningCertRotate_MalformedResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not-valid-json{{"))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	controllerTLSInsecure = true

	err := runSigningCertRotate(signingCertRotateCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse rotation response")
}

func TestRunSigningCertRotate_NegativeOverlapDaysRejected(t *testing.T) {
	origOverlap := signingCertOverlapDays
	t.Cleanup(func() { signingCertOverlapDays = origOverlap })
	signingCertOverlapDays = -1

	// We set no server URL so getControllerClient would fail, but the bounds
	// check should fire first.
	origURL := healthURL
	t.Cleanup(func() { healthURL = origURL })
	healthURL = "https://controller.example.com"

	err := runSigningCertRotate(signingCertRotateCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "overlap-days")
}

func TestSigningCertCmd_SubcommandsRegistered(t *testing.T) {
	var found bool
	for _, sub := range controllerCmd.Commands() {
		if sub.Use == "signing-cert" {
			found = true
			var rotateFound bool
			for _, rsub := range sub.Commands() {
				if rsub.Use == "rotate" {
					rotateFound = true
				}
			}
			assert.True(t, rotateFound, "signing-cert must have a rotate subcommand")
		}
	}
	assert.True(t, found, "controllerCmd must have a signing-cert subcommand")
}

func TestSigningCertRotateCmd_OverlapDaysFlagRegistered(t *testing.T) {
	f := signingCertRotateCmd.Flags().Lookup("overlap-days")
	require.NotNil(t, f, "--overlap-days flag must be registered on signing-cert rotate")
	assert.Equal(t, "30", f.DefValue, "--overlap-days default must be 30")
}

func TestClusterDrainCmd_PostsToDrainEndpoint(t *testing.T) {
	var gotMethod, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"draining"}`))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	controllerTLSInsecure = true

	err := clusterDrainCmd.RunE(clusterDrainCmd, []string{"test-node"})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/api/v1/cluster/nodes/test-node/drain", gotPath)
}

func TestClusterDecommissionCmd_PostsToDecommissionEndpoint(t *testing.T) {
	var gotMethod, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"decommissioned"}`))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})

	healthURL = server.URL
	controllerTLSInsecure = true

	err := clusterDecommissionCmd.RunE(clusterDecommissionCmd, []string{"test-node"})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/api/v1/cluster/nodes/test-node/decommission", gotPath)
}

func TestClusterDrainCmd_HTTP403_ReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})
	healthURL = server.URL
	controllerTLSInsecure = true

	err := clusterDrainCmd.RunE(clusterDrainCmd, []string{"test-node"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mTLS")
}

func TestClusterDecommissionCmd_HTTP403_ReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})
	healthURL = server.URL
	controllerTLSInsecure = true

	err := clusterDecommissionCmd.RunE(clusterDecommissionCmd, []string{"test-node"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mTLS")
}

func TestClusterDecommissionCmd_HTTP409_ReturnsBodyAsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte("node is not in draining state"))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})
	healthURL = server.URL
	controllerTLSInsecure = true

	err := clusterDecommissionCmd.RunE(clusterDecommissionCmd, []string{"test-node"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "draining state")
}

func TestClusterDrainCmd_OtherHTTPError_ReturnsStatusAndBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal server error"))
	}))
	defer server.Close()

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
	})
	healthURL = server.URL
	controllerTLSInsecure = true

	err := clusterDrainCmd.RunE(clusterDrainCmd, []string{"test-node"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "500")
}

func TestClusterCmd_SubcommandsRegistered(t *testing.T) {
	var clusterFound bool
	for _, sub := range controllerCmd.Commands() {
		if sub.Use == "cluster" {
			clusterFound = true
			var drainFound, decommissionFound bool
			for _, csub := range sub.Commands() {
				switch csub.Use {
				case "drain <node-id>":
					drainFound = true
				case "decommission <node-id>":
					decommissionFound = true
				}
			}
			assert.True(t, drainFound, "cluster must have a drain subcommand")
			assert.True(t, decommissionFound, "cluster must have a decommission subcommand")
		}
	}
	assert.True(t, clusterFound, "controllerCmd must have a cluster subcommand")
}

// ---- --url is an optional override (cobra flag validation included) ----------

// runControllerViaRoot runs `cfg controller <args>` through the real root command;
// see runCfgControllerTree.
func runControllerViaRoot(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return runCfgControllerTree(t, append([]string{"controller"}, args...)...)
}

// runCfgControllerTree runs `cfg <args>` through the real root command, so cobra's
// required-flag check runs, and returns what the command printed (to stdout, where
// most controller verbs print, then to the command's output writer, where the
// cluster verbs print) and the error Execute returned. Every flag
// of the cfg controller tree is back at its default with Changed cleared before and
// after the run, and healthURL is restored: the commands are package singletons.
func runCfgControllerTree(t *testing.T, args ...string) (string, error) {
	t.Helper()
	origURL := healthURL
	resetControllerTreeFlags()
	t.Cleanup(func() {
		resetControllerTreeFlags()
		healthURL = origURL
	})
	var cmdOut string
	var err error
	stdout := captureStdout(t, func() {
		cmdOut, err = runWorkflowStored(t, args...)
	})
	return stdout + cmdOut, err
}

// resetControllerTreeFlags puts every flag defined in the cfg controller command tree
// back to its default value with Changed cleared.
func resetControllerTreeFlags() {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.LocalNonPersistentFlags().VisitAll(resetFlagToDefault)
		c.PersistentFlags().VisitAll(resetFlagToDefault)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(controllerCmd)
}

func resetFlagToDefault(f *pflag.Flag) {
	_ = f.Value.Set(f.DefValue)
	f.Changed = false
}

// controllerVerbsHandler answers every route the controller verbs that call the
// controller send: the health routes, the audit list, the signing-cert rotation and
// the cluster drain and decommission of node-1.
func controllerVerbsHandler(t *testing.T) http.HandlerFunc {
	health := controllerHealthHandler()
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/audit/entries":
			writeAuditPage(w, nil, false)
		case "/api/v1/certificates/signing/rotate":
			writeTriggerJSON(t, w, http.StatusOK, map[string]any{"data": map[string]any{
				"old_serial": "01", "new_serial": "02", "overlap_days": 30, "stewards_notified": 0}})
		case "/api/v1/cluster/nodes/node-1/drain":
			writeTriggerJSON(t, w, http.StatusOK, map[string]string{"state": "draining"})
		case "/api/v1/cluster/nodes/node-1/decommission":
			writeTriggerJSON(t, w, http.StatusOK, map[string]string{"state": "decommissioned"})
		default:
			health(w, r)
		}
	}
}

// controllerVerbCases are the cfg controller verbs that call the controller through
// the normal connection, with the one request each sends.
var controllerVerbCases = []struct {
	name string
	args []string
	want []triggerRequest
}{
	{"status", []string{"status"}, []triggerRequest{
		{method: http.MethodGet, path: "/api/v1/health/detailed"}}},
	{"audit list", []string{"audit", "list"}, []triggerRequest{
		{method: http.MethodGet, path: "/api/v1/audit/entries", query: "limit=50&offset=0"}}},
	{"signing-cert rotate", []string{"signing-cert", "rotate"}, []triggerRequest{
		{method: http.MethodPost, path: "/api/v1/certificates/signing/rotate"}}},
	{"cluster drain", []string{"cluster", "drain", "node-1"}, []triggerRequest{
		{method: http.MethodPost, path: "/api/v1/cluster/nodes/node-1/drain"}}},
	{"cluster decommission", []string{"cluster", "decommission", "node-1"}, []triggerRequest{
		{method: http.MethodPost, path: "/api/v1/cluster/nodes/node-1/decommission"}}},
}

// TestControllerCmd_URLFlagOptionalOnEveryVerb walks the whole cfg controller tree,
// the local upgrade verbs included: --url is inherited by every verb, is never
// required, and its usage names CFGMS_API_URL and does not say "required".
func TestControllerCmd_URLFlagOptionalOnEveryVerb(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		t.Run(c.CommandPath(), func(t *testing.T) {
			_ = c.InheritedFlags() // merges the persistent flags of c and its parents into c.Flags()
			f := c.Flags().Lookup("url")
			require.NotNil(t, f, "--url must reach %s", c.CommandPath())
			assert.NotContains(t, f.Annotations, cobra.BashCompOneRequiredFlag, "--url must not be required")
			assert.Equal(t, "Controller API URL (env: CFGMS_API_URL)", f.Usage)
		})
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(controllerCmd)
}

// TestControllerUpgradeStatus_RunsWithoutURL runs a local upgrade verb through the
// root command with no --url: it reads its state file and never asks for a URL.
func TestControllerUpgradeStatus_RunsWithoutURL(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "cutover-state.json")

	out, err := runControllerViaRoot(t, "upgrade", "status", "--state", statePath)
	require.NoError(t, err)
	assert.Contains(t, out, "No upgrade state recorded")
}

// TestControllerStatus_NoURLFlag_UsesBundleController is the bundle case: with no
// --url and no CFGMS_API_URL, the request goes to the bundle's controller URL.
func TestControllerStatus_NoURLFlag_UsesBundleController(t *testing.T) {
	srv := newTriggerServer(t, controllerHealthHandler())
	useDefaultBundleController(t, srv.URL)

	out, err := runControllerViaRoot(t, "status")
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{method: http.MethodGet, path: "/api/v1/health/detailed"}}, srv.requests())
	assert.Contains(t, out, "HEALTHY")
}

// TestControllerStatus_APIURLEnv_WinsOverBundleController: CFGMS_API_URL names the
// controller ahead of the bundle's own URL.
func TestControllerStatus_APIURLEnv_WinsOverBundleController(t *testing.T) {
	bundleSrv := newTriggerServer(t, controllerHealthHandler())
	envSrv := newTriggerServer(t, controllerHealthHandler())
	useDefaultBundleController(t, bundleSrv.URL)
	t.Setenv("CFGMS_API_URL", envSrv.URL)

	out, err := runControllerViaRoot(t, "status")
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{method: http.MethodGet, path: "/api/v1/health/detailed"}}, envSrv.requests())
	assert.Empty(t, bundleSrv.requests(), "the bundle's controller must not be called when CFGMS_API_URL is set")
	assert.Contains(t, out, "HEALTHY")
}

// TestControllerStatus_URLFlag_WinsOverEnvAndBundle: an explicit --url wins over
// CFGMS_API_URL and over the bundle's URL.
func TestControllerStatus_URLFlag_WinsOverEnvAndBundle(t *testing.T) {
	bundleSrv := newTriggerServer(t, controllerHealthHandler())
	envSrv := newTriggerServer(t, controllerHealthHandler())
	flagSrv := newTriggerServer(t, controllerHealthHandler())
	useDefaultBundleController(t, bundleSrv.URL)
	t.Setenv("CFGMS_API_URL", envSrv.URL)

	out, err := runControllerViaRoot(t, "status", "--url", flagSrv.URL)
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{method: http.MethodGet, path: "/api/v1/health/detailed"}}, flagSrv.requests())
	assert.Empty(t, envSrv.requests(), "CFGMS_API_URL must not be used when --url is given")
	assert.Empty(t, bundleSrv.requests(), "the bundle's controller must not be called when --url is given")
	assert.Contains(t, out, "HEALTHY")
}

// TestControllerVerbs_NoURLFlag_UseStoredSession runs every verb that calls the
// controller with no --url, no CFGMS_API_URL and no bundle: each request goes to the
// stored session's controller with the session's token and proof.
func TestControllerVerbs_NoURLFlag_UseStoredSession(t *testing.T) {
	for _, tc := range controllerVerbCases {
		t.Run(tc.name, func(t *testing.T) {
			srv, accepted := useStoredSessionController(t, controllerVerbsHandler(t))

			_, err := runControllerViaRoot(t, tc.args...)
			require.NoError(t, err)

			assert.Equal(t, tc.want, srv.requests())
			assert.Equal(t, tc.want, accepted(), "every request must carry the stored session's token and proof")
		})
	}
}

// TestControllerStatus_NoURLFlag_UsesAuthenticator runs `cfg --authenticator agent-1
// controller status` with no --url, no CFGMS_API_URL and no bundle: the controller and
// the credential come from the authenticator's record.
func TestControllerStatus_NoURLFlag_UsesAuthenticator(t *testing.T) {
	f := useAuthenticatorController(t, "/api/v1/health/detailed", map[string]any{
		"status": "healthy", "timestamp": time.Now().UTC().Format(time.RFC3339),
		"uptime_seconds": 60, "components": map[string]any{}, "alerts": []any{},
	})

	out, err := runCfgControllerTree(t, "--authenticator", f.name, "controller", "status")
	require.NoError(t, err)

	assertServedByAuthenticator(t, f, "/api/v1/health/detailed")
	assert.Contains(t, out, "HEALTHY")
}

// TestControllerVerbs_NoConnection_SharedNoCredentialError: with no connection, no
// bundle and no URL anywhere, every verb that calls the controller, metrics included,
// fails with the shared no-credential error, not with a required-flag error.
func TestControllerVerbs_NoConnection_SharedNoCredentialError(t *testing.T) {
	cases := append([]struct {
		name string
		args []string
		want []triggerRequest
	}{{name: "metrics", args: []string{"metrics"}}}, controllerVerbCases...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useNoControllerSource(t)
			t.Setenv("CFGMS_METRICS_URL", "")

			_, err := runControllerViaRoot(t, tc.args...)
			require.Error(t, err)
			assert.ErrorIs(t, err, errNoCredential)
			assert.NotContains(t, err.Error(), "required flag")
		})
	}
}

// TestControllerMetrics_MetricsURLEnv_WinsOverNormalConnection: with no --url,
// CFGMS_METRICS_URL is used ahead of CFGMS_API_URL and the bundle's URL.
func TestControllerMetrics_MetricsURLEnv_WinsOverNormalConnection(t *testing.T) {
	bundleSrv := newTriggerServer(t, controllerHealthHandler())
	apiSrv := newTriggerServer(t, controllerHealthHandler())
	metricsSrv := newTriggerServer(t, controllerHealthHandler())
	useDefaultBundleController(t, bundleSrv.URL)
	t.Setenv("CFGMS_API_URL", apiSrv.URL)
	t.Setenv("CFGMS_METRICS_URL", metricsSrv.URL)

	out, err := runControllerViaRoot(t, "metrics")
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{method: http.MethodGet, path: "/api/v1/health/metrics"}}, metricsSrv.requests())
	assert.Empty(t, apiSrv.requests(), "CFGMS_API_URL must not be used when CFGMS_METRICS_URL is set")
	assert.Empty(t, bundleSrv.requests(), "the bundle's controller must not be called when CFGMS_METRICS_URL is set")
	assert.Contains(t, out, "Controller Metrics")
}

// TestControllerMetrics_URLFlag_WinsOverMetricsURLEnv: an explicit --url wins over
// CFGMS_METRICS_URL.
func TestControllerMetrics_URLFlag_WinsOverMetricsURLEnv(t *testing.T) {
	envSrv := newTriggerServer(t, controllerHealthHandler())
	flagSrv := newTriggerServer(t, controllerHealthHandler())
	useDefaultBundleController(t, envSrv.URL)
	t.Setenv("CFGMS_METRICS_URL", envSrv.URL)

	_, err := runControllerViaRoot(t, "metrics", "--url", flagSrv.URL)
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{method: http.MethodGet, path: "/api/v1/health/metrics"}}, flagSrv.requests())
	assert.Empty(t, envSrv.requests(), "CFGMS_METRICS_URL must not be used when --url is given")
}

// TestControllerMetrics_NoURL_UsesNormalConnection404NamesBoth: with no --url and no
// CFGMS_METRICS_URL, metrics goes to the normal connection (here the bundle's
// controller); when that is the public listener, its 404 gives the message that
// names --url and CFGMS_METRICS_URL.
func TestControllerMetrics_NoURL_UsesNormalConnection404NamesBoth(t *testing.T) {
	publicSrv := newTriggerServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	useDefaultBundleController(t, publicSrv.URL)
	t.Setenv("CFGMS_METRICS_URL", "")

	_, err := runControllerViaRoot(t, "metrics")
	require.Error(t, err)

	assert.Equal(t, []triggerRequest{{method: http.MethodGet, path: "/api/v1/health/metrics"}}, publicSrv.requests())
	assert.Contains(t, err.Error(), "--url")
	assert.Contains(t, err.Error(), "CFGMS_METRICS_URL")
	assert.Contains(t, err.Error(), "metrics_listen_addr")
}

// TestControllerMetrics_NoMetricsURL_UsesAPIURLEnv: with no --url and no
// CFGMS_METRICS_URL, metrics uses the normal connection, where CFGMS_API_URL names the
// controller ahead of the bundle's URL.
func TestControllerMetrics_NoMetricsURL_UsesAPIURLEnv(t *testing.T) {
	bundleSrv := newTriggerServer(t, controllerHealthHandler())
	apiSrv := newTriggerServer(t, controllerHealthHandler())
	useDefaultBundleController(t, bundleSrv.URL)
	t.Setenv("CFGMS_API_URL", apiSrv.URL)
	t.Setenv("CFGMS_METRICS_URL", "")

	out, err := runControllerViaRoot(t, "metrics")
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{method: http.MethodGet, path: "/api/v1/health/metrics"}}, apiSrv.requests())
	assert.Empty(t, bundleSrv.requests(), "the bundle's controller must not be called when CFGMS_API_URL is set")
	assert.Contains(t, out, "Controller Metrics")
}

// TestControllerStatus_URLFlagWithStoredSessionOnly_NeedsBundle pins what the group
// help says: a named URL is used with the admin bundle, not with the stored session.
// With a stored session and no bundle, --url ends in the shared no-credential error
// and neither the session's controller nor the named one is called.
func TestControllerStatus_URLFlagWithStoredSessionOnly_NeedsBundle(t *testing.T) {
	sessionSrv, _ := useStoredSessionController(t, controllerHealthHandler())
	flagSrv := newTriggerServer(t, controllerHealthHandler())

	_, err := runControllerViaRoot(t, "status", "--url", flagSrv.URL)
	require.Error(t, err)

	assert.ErrorIs(t, err, errNoCredential)
	assert.Empty(t, sessionSrv.requests(), "the stored session must not be used with a named URL")
	assert.Empty(t, flagSrv.requests(), "no credential, so nothing is sent to the named URL")
}

// TestClusterDrain_NoURLFlag_PrintsNewState checks the cluster verbs' own output
// through the root command with the controller from the bundle.
func TestClusterDrain_NoURLFlag_PrintsNewState(t *testing.T) {
	srv := newTriggerServer(t, controllerVerbsHandler(t))
	useDefaultBundleController(t, srv.URL)

	out, err := runControllerViaRoot(t, "cluster", "drain", "node-1")
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{method: http.MethodPost, path: "/api/v1/cluster/nodes/node-1/drain"}}, srv.requests())
	assert.Contains(t, out, "Node node-1 is now draining.")
}

// newSystemFDServer serves GET /api/v1/health/metrics with a system section
// encoded from the controller's own health.SystemMetrics type, so the wire
// shape the command decodes is the one the controller sends.
func newSystemFDServer(t *testing.T, system health.SystemMetrics) *httptest.Server {
	t.Helper()
	now := time.Now().UTC()
	system.CollectedAt = now
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health/metrics" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(health.ControllerMetrics{Timestamp: now, System: &system})
	}))
}

// runControllerMetricsAgainst runs `cfg controller metrics` against server in
// the given output format and returns what it printed.
func runControllerMetricsAgainst(t *testing.T, server *httptest.Server, format string) string {
	t.Helper()
	origURL := healthURL
	origFormat := healthFormat
	origInsecure := controllerTLSInsecure
	t.Cleanup(func() {
		healthURL = origURL
		healthFormat = origFormat
		controllerTLSInsecure = origInsecure
	})
	healthURL = server.URL
	healthFormat = format
	controllerTLSInsecure = true

	return captureStdout(t, func() {
		require.NoError(t, runControllerMetrics(controllerMetricsCmd, nil))
	})
}

func TestRunControllerMetrics_FileDescriptorsUnavailableText(t *testing.T) {
	server := newSystemFDServer(t, health.SystemMetrics{GoroutineCount: 42, OpenFileDescriptorsUnavailable: true})
	defer server.Close()

	output := runControllerMetricsAgainst(t, server, "text")

	assert.Contains(t, output, "Open File Descriptors:  unavailable")
	assert.NotContains(t, output, "Open File Descriptors:  0")
	assert.Contains(t, output, "Goroutines:             42")
}

func TestRunControllerMetrics_FileDescriptorsAvailableText(t *testing.T) {
	server := newSystemFDServer(t, health.SystemMetrics{OpenFileDescriptors: 37})
	defer server.Close()

	output := runControllerMetricsAgainst(t, server, "text")

	assert.Contains(t, output, "Open File Descriptors:  37\n")
	assert.NotContains(t, output, "unavailable")
}

func TestRunControllerMetrics_FileDescriptorsUnavailableJSON(t *testing.T) {
	server := newSystemFDServer(t, health.SystemMetrics{OpenFileDescriptorsUnavailable: true})
	defer server.Close()

	output := runControllerMetricsAgainst(t, server, "json")

	var decoded struct {
		System map[string]json.RawMessage `json:"system"`
	}
	require.NoError(t, json.Unmarshal([]byte(output), &decoded))
	require.NotNil(t, decoded.System)
	assert.JSONEq(t, "true", string(decoded.System["open_file_descriptors_unavailable"]))
}

func TestRunControllerMetrics_FileDescriptorsAvailableJSONOmitsFlag(t *testing.T) {
	server := newSystemFDServer(t, health.SystemMetrics{OpenFileDescriptors: 37})
	defer server.Close()

	output := runControllerMetricsAgainst(t, server, "json")

	var decoded struct {
		System map[string]json.RawMessage `json:"system"`
	}
	require.NoError(t, json.Unmarshal([]byte(output), &decoded))
	require.NotNil(t, decoded.System)
	assert.JSONEq(t, "37", string(decoded.System["open_file_descriptors"]))
	_, present := decoded.System["open_file_descriptors_unavailable"]
	assert.False(t, present, "an available count carries no unavailable flag")
}
