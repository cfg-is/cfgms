// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wrapWithResolve wraps an http.HandlerFunc so that POST /api/v1/fleet/resolve
// returns a single-element fleet containing the given stewardID (with no DNA).
// All other requests are delegated to the wrapped handler. This lets existing
// single-ID tests work correctly now that the commands call resolveOrFailFast
// before issuing per-steward requests.
func wrapWithResolve(t *testing.T, stewardID string, next http.HandlerFunc) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve" {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(struct {
				Data []StewardInfo `json:"data"`
			}{Data: []StewardInfo{{ID: stewardID}}}); err != nil {
				t.Errorf("encode resolve: %v", err)
			}
			return
		}
		next(w, r)
	}
}

// withCompliantReport answers the compliance report that `steward status` reads
// after the steward detail, and leaves every other path to next.
func withCompliantReport(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/compliance/report") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"compliant","resources_not_applied":[]}`))
			return
		}
		next(w, r)
	}
}

func TestStewardList_CallsGetStewardsEndpoint(t *testing.T) {
	now := time.Now().UTC()
	stewards := []map[string]interface{}{
		{"id": "steward-abc", "status": "connected", "last_seen": now.Format(time.RFC3339)},
		{"id": "steward-xyz", "status": "offline", "last_seen": now.Add(-5 * time.Minute).Format(time.RFC3339)},
	}

	var requestPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/api/v1/registration/pending" {
			_ = json.NewEncoder(w).Encode([]interface{}{})
			return
		}
		requestPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data":      stewards,
			"timestamp": now,
		})
	}))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		err := runStewardList(stewardListCmd, []string{})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/stewards", requestPath)
	assert.Contains(t, output, "steward-abc")
	assert.Contains(t, output, "steward-xyz")
}

func TestStewardList_NonOKStatusReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
	}))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runStewardList(stewardListCmd, []string{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "401")
}

func TestStewardList_EmptyList(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data":      []interface{}{},
			"timestamp": time.Now().UTC(),
		})
	}))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		err := runStewardList(stewardListCmd, []string{})
		require.NoError(t, err)
	})

	assert.Contains(t, output, "No stewards registered")
}

// TestAddStewardConnFlags asserts the helper registers --url, --tls-insecure and
// --server-name on every command it is given, bound to the shared steward variables.
func TestAddStewardConnFlags(t *testing.T) {
	origURL, origInsecure, origServerName := stewardURL, stewardTLSInsecure, stewardServerName
	t.Cleanup(func() {
		stewardURL, stewardTLSInsecure, stewardServerName = origURL, origInsecure, origServerName
	})

	first, second := &cobra.Command{Use: "first"}, &cobra.Command{Use: "second"}
	addStewardConnFlags("usage text", first, second)

	for _, c := range []*cobra.Command{first, second} {
		stewardURL, stewardTLSInsecure, stewardServerName = "", false, ""
		url := "https://" + c.Name() + ".example.com"
		require.NoError(t, c.Flags().Parse([]string{"--url", url, "--tls-insecure", "--server-name", c.Name()}))
		assert.Equal(t, url, stewardURL)
		assert.True(t, stewardTLSInsecure)
		assert.Equal(t, c.Name(), stewardServerName)
		assert.Equal(t, "usage text", c.Flags().Lookup("tls-insecure").Usage)
	}
}

// TestStewardVerbs_ConnectionFlags asserts the verbs registered in steward.go carry
// the three connection flags, each with the --tls-insecure help text of its group.
func TestStewardVerbs_ConnectionFlags(t *testing.T) {
	groups := map[string][]*cobra.Command{
		"Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)": {
			stewardListCmd, stewardStatusCmd, stewardDNACmd, stewardModulesCmd,
		},
		stewardTLSInsecureUsage: {
			stewardRunScriptCmd, stewardRunCommandCmd, stewardExecCmd, stewardRunStatusCmd, stewardRunResultCmd,
			stewardRunCancelCmd, stewardLogsCmd, stewardMoveCmd, stewardDecommissionCmd,
		},
	}
	for insecureUsage, cmds := range groups {
		for _, c := range cmds {
			t.Run(c.Name(), func(t *testing.T) {
				url := c.Flags().Lookup("url")
				require.NotNil(t, url, "--url must be registered")
				assert.Equal(t, "Controller API URL", url.Usage)
				insecure := c.Flags().Lookup("tls-insecure")
				require.NotNil(t, insecure, "--tls-insecure must be registered")
				assert.Equal(t, insecureUsage, insecure.Usage)
				assert.Equal(t, "false", insecure.DefValue)
				serverName := c.Flags().Lookup("server-name")
				require.NotNil(t, serverName, "--server-name must be registered")
				assert.Equal(t, "Override TLS server name for certificate verification", serverName.Usage)
			})
		}
	}
}

func TestStewardList_FlagsRegistered(t *testing.T) {
	assert.NotNil(t, stewardListCmd.Flags().Lookup("url"), "--url flag must be registered")
	assert.NotNil(t, stewardListCmd.Flags().Lookup("tls-insecure"), "--tls-insecure flag must be registered")
}

func TestStewardCmd_RegisteredOnRoot(t *testing.T) {
	var found bool
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == "steward" {
			found = true
			break
		}
	}
	assert.True(t, found, "steward command must be registered on rootCmd")
}

func TestStewardStatusCommand(t *testing.T) {
	t.Run("happy path prints labelled fields", func(t *testing.T) {
		now := time.Now().UTC()
		var requestPath string
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"id":               "steward-abc123",
					"status":           "connected",
					"connection_state": "connected",
					"last_seen":        now.Format(time.RFC3339),
					"version":          "1.0.0",
					"tenant_id":        "default",
					"group":            "production",
					"dna": map[string]interface{}{
						"hostname":     "steward-vm-1",
						"os":           "linux",
						"architecture": "amd64",
					},
				},
				"timestamp": now,
			})
		})
		server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
		})
		stewardURL = server.URL
		stewardTLSInsecure = true

		output := captureStdout(t, func() {
			err := runStewardStatus(stewardStatusCmd, []string{"steward-abc123"})
			require.NoError(t, err)
		})

		assert.Equal(t, "/api/v1/stewards/steward-abc123", requestPath)
		assert.Contains(t, output, "steward-abc123")
		assert.Contains(t, output, "connected")
		assert.Contains(t, output, "1.0.0")
		assert.Contains(t, output, "steward-vm-1")
		assert.Contains(t, output, "linux")
		assert.Contains(t, output, "default")
		assert.Contains(t, output, "production")
	})

	t.Run("prints key protection fields, unknown when absent", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data map[string]interface{}
			want []string
		}{
			{"reported", map[string]interface{}{"id": "steward-abc123", "status": "connected",
				"key_protection_level": "tpm", "key_algorithm": "ecdsa-p256"},
				[]string{"key_protection_level: tpm", "key_algorithm:", "ecdsa-p256"}},
			{"old record", map[string]interface{}{"id": "steward-abc123", "status": "connected",
				"key_algorithm": "ed25519"},
				[]string{"key_protection_level: unknown", "ed25519"}},
		} {
			innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": tc.data})
			})
			server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
			origURL, origInsecure := stewardURL, stewardTLSInsecure
			t.Cleanup(func() {
				server.Close()
				stewardURL, stewardTLSInsecure = origURL, origInsecure
			})
			stewardURL = server.URL
			stewardTLSInsecure = true

			output := captureStdout(t, func() {
				require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
			})
			for _, w := range tc.want {
				assert.Contains(t, output, w, tc.name)
			}
		}
	})

	t.Run("prints launcher line forms", func(t *testing.T) {
		for _, tc := range []struct {
			name, want string
			data       map[string]interface{}
		}{
			{"version", "Launcher:         v1.4.0", map[string]interface{}{"id": "steward-abc123", "launcher_version": "v1.4.0", "launcher_sha256": "aabbccddeeff00112233"}},
			{"older", "Launcher:         unknown (older launcher, sha256 aabbccddeeff)", map[string]interface{}{"id": "steward-abc123", "launcher_sha256": "aabbccddeeff00112233"}},
			{"none", "Launcher:         unknown\n", map[string]interface{}{"id": "steward-abc123"}},
		} {
			data := tc.data
			innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": data})
			})
			server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
			origURL, origInsecure := stewardURL, stewardTLSInsecure
			t.Cleanup(func() {
				server.Close()
				stewardURL, stewardTLSInsecure = origURL, origInsecure
			})
			stewardURL = server.URL
			stewardTLSInsecure = true
			output := captureStdout(t, func() {
				require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
			})
			assert.Contains(t, output, tc.want, tc.name)
		}
	})

	t.Run("prints launcher change line forms", func(t *testing.T) {
		for _, tc := range []struct {
			name, want string
			absent     bool
			data       map[string]interface{}
		}{
			{"pending", "Launcher change:  pending (v1.4.0)", false, map[string]interface{}{"id": "steward-abc123", "launcher_change_state": "pending", "launcher_change_version": "v1.4.0"}},
			{"committed", "Launcher change:  committed (v1.4.0)", false, map[string]interface{}{"id": "steward-abc123", "launcher_change_state": "committed", "launcher_change_version": "v1.4.0"}},
			{"rolled back", "Launcher change:  rolled back (v1.4.0)", false, map[string]interface{}{"id": "steward-abc123", "launcher_change_state": "rolled_back", "launcher_change_version": "v1.4.0"}},
			{"no version", "Launcher change:  committed\n", false, map[string]interface{}{"id": "steward-abc123", "launcher_change_state": "committed"}},
			{"none", "Launcher change:", true, map[string]interface{}{"id": "steward-abc123", "launcher_version": "v1.4.0"}},
		} {
			data := tc.data
			innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": data})
			})
			server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
			origURL, origInsecure := stewardURL, stewardTLSInsecure
			t.Cleanup(func() {
				server.Close()
				stewardURL, stewardTLSInsecure = origURL, origInsecure
			})
			stewardURL = server.URL
			stewardTLSInsecure = true
			output := captureStdout(t, func() {
				require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
			})
			if tc.absent {
				assert.NotContains(t, output, tc.want, tc.name)
			} else {
				assert.Contains(t, output, tc.want, tc.name)
			}
		}
	})

	t.Run("json includes launcher change fields", func(t *testing.T) {
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
				"id": "steward-abc123", "launcher_change_state": "rolled_back", "launcher_change_version": "v1.4.0"}})
		})
		server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
		defer server.Close()
		origURL, origInsecure, origJSON := stewardURL, stewardTLSInsecure, stewardStatusJSONOutput
		t.Cleanup(func() {
			stewardURL, stewardTLSInsecure, stewardStatusJSONOutput = origURL, origInsecure, origJSON
		})
		stewardURL, stewardTLSInsecure, stewardStatusJSONOutput = server.URL, true, true

		output := captureStdout(t, func() {
			require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
		})
		assert.Contains(t, output, `"launcher_change_state": "rolled_back"`)
		assert.Contains(t, output, `"launcher_change_version": "v1.4.0"`)
	})

	t.Run("prints launcher target and error line forms", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			want   []string
			absent []string
			data   map[string]interface{}
		}{
			{"failed with declared and reason",
				[]string{"Launcher target:  v1.4.0\n", "Launcher error:   placement of v1.4.0 failed: steward is not launcher-managed\n"}, nil,
				map[string]interface{}{"id": "steward-abc123", "launcher_declared_version": "v1.4.0", "launcher_placement_state": "failed", "launcher_placement_error": "steward is not launcher-managed"}},
			{"failed without declared",
				[]string{"Launcher error:   placement failed: no launcher guard can run\n"}, []string{"Launcher target:"},
				map[string]interface{}{"id": "steward-abc123", "launcher_placement_state": "failed", "launcher_placement_error": "no launcher guard can run"}},
			{"failed without reason",
				[]string{"Launcher target:  v1.4.0\n", "Launcher error:   placement of v1.4.0 failed\n"}, nil,
				map[string]interface{}{"id": "steward-abc123", "launcher_declared_version": "v1.4.0", "launcher_placement_state": "failed"}},
			{"ok",
				[]string{"Launcher target:  v1.4.0\n"}, []string{"Launcher error:"},
				map[string]interface{}{"id": "steward-abc123", "launcher_declared_version": "v1.4.0", "launcher_placement_state": "ok"}},
			{"none",
				nil, []string{"Launcher target:", "Launcher error:"},
				map[string]interface{}{"id": "steward-abc123", "launcher_placement_state": "none"}},
			{"older steward",
				nil, []string{"Launcher target:", "Launcher error:"},
				map[string]interface{}{"id": "steward-abc123", "launcher_version": "v1.4.0"}},
		} {
			data := tc.data
			innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": data})
			})
			server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
			origURL, origInsecure := stewardURL, stewardTLSInsecure
			t.Cleanup(func() {
				server.Close()
				stewardURL, stewardTLSInsecure = origURL, origInsecure
			})
			stewardURL = server.URL
			stewardTLSInsecure = true
			output := captureStdout(t, func() {
				require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
			})
			for _, w := range tc.want {
				assert.Contains(t, output, w, tc.name)
			}
			for _, a := range tc.absent {
				assert.NotContains(t, output, a, tc.name)
			}
			if len(tc.want) == 2 {
				assert.Less(t, strings.Index(output, "Launcher target:"), strings.Index(output, "Launcher error:"), tc.name)
				assert.Less(t, strings.Index(output, "Launcher:"), strings.Index(output, "Launcher target:"), tc.name)
			}
		}
	})

	t.Run("sanitizes a hostile launcher placement reason", func(t *testing.T) {
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
				"id": "steward-abc123", "launcher_declared_version": "v1.4.0\x1b[2J",
				"launcher_placement_state": "failed", "launcher_placement_error": "boom\x1b]0;owned\x07\r\nID: forged"}})
		})
		server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
		origURL, origInsecure := stewardURL, stewardTLSInsecure
		t.Cleanup(func() {
			server.Close()
			stewardURL, stewardTLSInsecure = origURL, origInsecure
		})
		stewardURL, stewardTLSInsecure = server.URL, true
		output := captureStdout(t, func() {
			require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
		})
		assert.NotContains(t, output, "\x1b")
		assert.NotContains(t, output, "\x07")
		assert.NotContains(t, output, "\nID: forged")
		assert.Contains(t, output, "Launcher target:  v1.4.0?[2J\n")
		assert.Contains(t, output, "Launcher error:   placement of v1.4.0?[2J failed: boom?]0;owned???ID: forged\n")
	})

	t.Run("json includes launcher placement fields", func(t *testing.T) {
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
				"id": "steward-abc123", "launcher_declared_version": "v1.4.0",
				"launcher_placement_state": "failed", "launcher_placement_error": "downgrade not authorized"}})
		})
		server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
		defer server.Close()
		origURL, origInsecure, origJSON := stewardURL, stewardTLSInsecure, stewardStatusJSONOutput
		t.Cleanup(func() {
			stewardURL, stewardTLSInsecure, stewardStatusJSONOutput = origURL, origInsecure, origJSON
		})
		stewardURL, stewardTLSInsecure, stewardStatusJSONOutput = server.URL, true, true

		output := captureStdout(t, func() {
			require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
		})
		assert.Contains(t, output, `"launcher_declared_version": "v1.4.0"`)
		assert.Contains(t, output, `"launcher_placement_state": "failed"`)
		assert.Contains(t, output, `"launcher_placement_error": "downgrade not authorized"`)
	})

	t.Run("json includes key protection fields", func(t *testing.T) {
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
				"id": "steward-abc123", "key_protection_level": "tpm", "key_algorithm": "ecdsa-p256"}})
		})
		server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
		defer server.Close()
		origURL, origInsecure, origJSON := stewardURL, stewardTLSInsecure, stewardStatusJSONOutput
		t.Cleanup(func() {
			stewardURL, stewardTLSInsecure, stewardStatusJSONOutput = origURL, origInsecure, origJSON
		})
		stewardURL, stewardTLSInsecure, stewardStatusJSONOutput = server.URL, true, true

		output := captureStdout(t, func() {
			require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
		})
		assert.Contains(t, output, "key_protection_level")
		assert.Contains(t, output, "ecdsa-p256")
	})

	t.Run("missing id argument returns cobra arg error", func(t *testing.T) {
		err := stewardStatusCmd.Args(stewardStatusCmd, []string{})
		require.Error(t, err)
	})

	t.Run("unknown id 404 returns not found error", func(t *testing.T) {
		// Resolve returns the steward, then the status fetch returns 404.
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "steward not found"})
		})
		server := httptest.NewServer(wrapWithResolve(t, "nonexistent-steward-id", withCompliantReport(innerHandler)))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
		})
		stewardURL = server.URL
		stewardTLSInsecure = true

		err := runStewardStatus(stewardStatusCmd, []string{"nonexistent-steward-id"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not found")
		assert.Contains(t, err.Error(), "nonexistent-steward-id")
	})

	t.Run("non-ok non-404 status returns error", func(t *testing.T) {
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
		})
		server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
		})
		stewardURL = server.URL
		stewardTLSInsecure = true

		err := runStewardStatus(stewardStatusCmd, []string{"steward-abc123"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "500")
	})

	t.Run("json flag emits keyed JSON response", func(t *testing.T) {
		now := time.Now().UTC()
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"id":     "steward-abc123",
					"status": "connected",
				},
				"timestamp": now,
			})
		})
		server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(innerHandler)))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		origJSON := stewardStatusJSONOutput
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
			stewardStatusJSONOutput = origJSON
		})
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardStatusJSONOutput = true

		output := captureStdout(t, func() {
			err := runStewardStatus(stewardStatusCmd, []string{"steward-abc123"})
			require.NoError(t, err)
		})

		// --json now emits a keyed-by-steward array (story 4 schema).
		var entries []KeyedOutputEntry
		require.NoError(t, json.Unmarshal([]byte(output), &entries), "output must be a valid JSON array")
		require.Len(t, entries, 1)
		assert.True(t, entries[0].Success)
		assert.Contains(t, output, "steward-abc123")
	})
}

// TestStewardModules_CallsEndpoint verifies that the modules command calls the correct
// API path and prints the 501 unavailability message without erroring.
func TestStewardModules_CallsEndpoint(t *testing.T) {
	var requestPath string
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]string{
				"code":    "MODULES_UNAVAILABLE",
				"message": "steward does not report loaded modules in DNA; ensure steward version supports module DNA attributes",
			},
		})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		err := runStewardModules(stewardModulesCmd, []string{"steward-abc123"})
		require.NoError(t, err, "501 response must not error the command")
	})

	assert.Equal(t, "/api/v1/stewards/steward-abc123/modules", requestPath)
	assert.Contains(t, output, "Module list not available")
}

func TestStewardModules_NotFound(t *testing.T) {
	// Resolve returns the steward; then the modules fetch returns 404.
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]string{"code": "STEWARD_NOT_FOUND", "message": "Steward not found"},
		})
	})
	server := httptest.NewServer(wrapWithResolve(t, "nonexistent-steward", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})
	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runStewardModules(stewardModulesCmd, []string{"nonexistent-steward"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestStewardModules_NonOKStatusReturnsError(t *testing.T) {
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})
	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runStewardModules(stewardModulesCmd, []string{"steward-abc123"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "500")
}

func TestStewardModules_JSONFlag(t *testing.T) {
	now := time.Now().UTC()
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data":      map[string]interface{}{"modules": []map[string]string{{"name": "file"}}},
			"timestamp": now,
		})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origJSON := stewardModulesJSON
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardModulesJSON = origJSON
	})
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardModulesJSON = true

	output := captureStdout(t, func() {
		err := runStewardModules(stewardModulesCmd, []string{"steward-abc123"})
		require.NoError(t, err)
	})

	// --json now emits a keyed-by-steward array (story 4 schema).
	var entries []KeyedOutputEntry
	require.NoError(t, json.Unmarshal([]byte(output), &entries), "output must be a valid JSON array")
	require.Len(t, entries, 1)
	assert.True(t, entries[0].Success)
	assert.Contains(t, output, "file")
}

func TestStewardLogs_JSONFlag(t *testing.T) {
	now := time.Now().UTC()
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"lines": []map[string]string{
				{
					"timestamp": now.Format(time.RFC3339),
					"level":     "info",
					"module":    "file",
					"message":   "convergence-complete",
				},
			},
		})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origJSON := stewardLogsJSON
	origTail := stewardLogsTail
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardLogsJSON = origJSON
		stewardLogsTail = origTail
	})
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardLogsJSON = true
	stewardLogsTail = 100

	output := captureStdout(t, func() {
		err := runStewardLogs(stewardLogsCmd, []string{"steward-abc123"})
		require.NoError(t, err)
	})

	// --json emits a keyed-by-steward array (story 4 schema).
	var entries []KeyedOutputEntry
	require.NoError(t, json.Unmarshal([]byte(output), &entries), "output must be a valid JSON array")
	require.Len(t, entries, 1)
	assert.True(t, entries[0].Success)
	assert.Contains(t, output, "convergence-complete")
}

func TestStewardModules_HappyPath(t *testing.T) {
	now := time.Now().UTC()
	var requestPath string
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"modules": []map[string]string{
					{"name": "file"},
					{"name": "service"},
					{"name": "package"},
				},
			},
			"timestamp": now,
		})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})
	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		err := runStewardModules(stewardModulesCmd, []string{"steward-abc123"})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/stewards/steward-abc123/modules", requestPath)
	assert.Contains(t, output, "NAME")
	assert.Contains(t, output, "file")
	assert.Contains(t, output, "service")
	assert.Contains(t, output, "package")
}

func TestStewardLogs_CallsEndpoint(t *testing.T) {
	var requestPath string
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"code":    "LOGS_UNAVAILABLE",
			"message": "steward log pull not yet supported; collect logs directly from the steward host",
		})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-abc", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origTail := stewardLogsTail
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardLogsTail = origTail
	})
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardLogsTail = 100

	output := captureStdout(t, func() {
		err := runStewardLogs(stewardLogsCmd, []string{"steward-abc"})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/stewards/steward-abc/logs", requestPath)
	assert.Contains(t, output, "not yet available")
}

func TestStewardLogs_HandlesNotImplemented(t *testing.T) {
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": "LOGS_UNAVAILABLE"})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-abc", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origTail := stewardLogsTail
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardLogsTail = origTail
	})
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardLogsTail = 100

	err := runStewardLogs(stewardLogsCmd, []string{"steward-abc"})
	assert.NoError(t, err, "501 response must not return an error")
}

func TestStewardLogs_NotFound(t *testing.T) {
	// Resolve returns the steward; then the logs fetch returns 404.
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]string{"code": "STEWARD_NOT_FOUND", "message": "Steward not found"},
		})
	})
	server := httptest.NewServer(wrapWithResolve(t, "nonexistent-steward", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origTail := stewardLogsTail
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardLogsTail = origTail
	})
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardLogsTail = 100

	err := runStewardLogs(stewardLogsCmd, []string{"nonexistent-steward"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestStewardLogs_NonOKStatusReturnsError(t *testing.T) {
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-abc", innerHandler))
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origTail := stewardLogsTail
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardLogsTail = origTail
	})
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardLogsTail = 100

	err := runStewardLogs(stewardLogsCmd, []string{"steward-abc"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "500")
}

func TestStewardList_UsesBundleClientPattern(t *testing.T) {
	// Verify resolveBundleClient is used by confirming --no-bundle flag is inherited
	// from rootCmd's persistent flags (the same flag resolveBundleClient reads).
	f := rootCmd.PersistentFlags().Lookup("no-bundle")
	assert.NotNil(t, f, "--no-bundle persistent flag must exist on rootCmd for bundle resolution")

	// Confirm steward list is a sub-command of stewardCmd (not directly on root)
	var found bool
	for _, cmd := range stewardCmd.Commands() {
		if cmd.Name() == "list" {
			found = true
			break
		}
	}
	assert.True(t, found, "list must be registered as subcommand of stewardCmd")
}

// ---- steward dna tests ----

// TestStewardDNA_CallsEndpoint verifies that `cfg steward dna <id>` calls
// GET /api/v1/stewards/<id>/dna and that the tabular output contains "Hostname".
func TestStewardDNA_CallsEndpoint(t *testing.T) {
	var requestPath string
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"hostname":     "myhost",
				"os":           "linux",
				"architecture": "amd64",
				"collected_at": "2026-06-09T10:00:00Z",
				"attributes": map[string]string{
					"env": "prod",
				},
			},
			"timestamp": time.Now().UTC(),
		})
	})
	srv := httptest.NewServer(wrapWithResolve(t, "steward-abc", innerHandler))
	defer srv.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origAttr := stewardDNAAttribute
	origJSON := stewardDNAJSONOutput
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardDNAAttribute = origAttr
		stewardDNAJSONOutput = origJSON
	})

	stewardURL = srv.URL
	stewardTLSInsecure = true
	stewardDNAAttribute = ""
	stewardDNAJSONOutput = false

	output := captureStdout(t, func() {
		err := runStewardDNA(stewardDNACmd, []string{"steward-abc"})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/stewards/steward-abc/dna", requestPath)
	assert.Contains(t, output, "Hostname")
	assert.Contains(t, output, "myhost")
}

// TestStewardDNA_AttributeFlag verifies that --attribute appends the query parameter
// and prints only the raw value (no label) for a single-match selector.
func TestStewardDNA_AttributeFlag(t *testing.T) {
	var requestURL string
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURL = r.URL.String()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"value": "linux"})
	})
	srv := httptest.NewServer(wrapWithResolve(t, "steward-xyz", innerHandler))
	defer srv.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origAttr := stewardDNAAttribute
	origJSON := stewardDNAJSONOutput
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardDNAAttribute = origAttr
		stewardDNAJSONOutput = origJSON
	})

	stewardURL = srv.URL
	stewardTLSInsecure = true
	stewardDNAAttribute = "os"
	stewardDNAJSONOutput = false

	output := captureStdout(t, func() {
		err := runStewardDNA(stewardDNACmd, []string{"steward-xyz"})
		require.NoError(t, err)
	})

	assert.Contains(t, requestURL, "attribute=os")
	// Single match with --attribute: plain value (backward compatible).
	assert.Equal(t, "linux\n", output)
}

// TestStewardDNA_AttributeNotFound verifies non-zero exit (error) when the server returns 404.
func TestStewardDNA_AttributeNotFound(t *testing.T) {
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]string{"code": "DNA_ATTRIBUTE_NOT_FOUND", "message": "attribute not found"},
		})
	})
	srv := httptest.NewServer(wrapWithResolve(t, "steward-abc", innerHandler))
	defer srv.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origAttr := stewardDNAAttribute
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardDNAAttribute = origAttr
	})

	stewardURL = srv.URL
	stewardTLSInsecure = true
	stewardDNAAttribute = "nonexistent"

	err := runStewardDNA(stewardDNACmd, []string{"steward-abc"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nonexistent")
}

// TestStewardDNA_JSONOutput verifies that --json emits a keyed-by-steward JSON array
// (story 4 schema) with the raw DNA payload embedded per entry.
func TestStewardDNA_JSONOutput(t *testing.T) {
	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{"hostname": "myhost", "os": "linux"},
		})
	})
	srv := httptest.NewServer(wrapWithResolve(t, "steward-abc", innerHandler))
	defer srv.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origAttr := stewardDNAAttribute
	origJSON := stewardDNAJSONOutput
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardDNAAttribute = origAttr
		stewardDNAJSONOutput = origJSON
	})

	stewardURL = srv.URL
	stewardTLSInsecure = true
	stewardDNAAttribute = ""
	stewardDNAJSONOutput = true

	output := captureStdout(t, func() {
		err := runStewardDNA(stewardDNACmd, []string{"steward-abc"})
		require.NoError(t, err)
	})

	// --json now emits a keyed-by-steward array (story 4 schema).
	var entries []KeyedOutputEntry
	require.NoError(t, json.Unmarshal([]byte(output), &entries), "output must be a valid JSON array")
	require.Len(t, entries, 1)
	assert.True(t, entries[0].Success)
	assert.Contains(t, output, "myhost")
}

// ---- cfg steward move tests (Issue #2342, updated for selector in #2444) ----

// newSingleStewardMoveServer creates a test server serving fleet/resolve (returning
// singleID as the only match) and the move endpoint via the given moveHandler.
func newSingleStewardMoveServer(t *testing.T, singleID string, moveHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve" {
			_ = json.NewEncoder(w).Encode(struct {
				Data []StewardInfo `json:"data"`
			}{Data: []StewardInfo{{ID: singleID}}})
			return
		}
		moveHandler(w, r)
	}))
}

func TestStewardMove_Success(t *testing.T) {
	var requestPath string
	var requestMethod string
	var requestBody map[string]string

	server := newSingleStewardMoveServer(t, "steward-abc", func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		requestMethod = r.Method
		_ = json.NewDecoder(r.Body).Decode(&requestBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"steward_id":      "steward-abc",
				"tenant_id":       "dest-tenant",
				"previous_tenant": "source-tenant",
				"status":          "moved",
			},
		})
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origToTenant := stewardMoveToTenant
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardMoveToTenant = origToTenant
	})

	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardMoveToTenant = "dest-tenant"

	output := captureStdout(t, func() {
		err := runStewardMove(stewardMoveCmd, []string{"steward-abc"})
		require.NoError(t, err)
	})

	assert.Equal(t, "/api/v1/stewards/steward-abc/move", requestPath)
	assert.Equal(t, http.MethodPost, requestMethod)
	assert.Equal(t, "dest-tenant", requestBody["new_tenant_id"])
	assert.Contains(t, output, "moved")
	assert.Contains(t, output, "dest-tenant")
}

func TestStewardMove_NoChange(t *testing.T) {
	server := newSingleStewardMoveServer(t, "steward-abc", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"steward_id":      "steward-abc",
				"tenant_id":       "same-tenant",
				"previous_tenant": "same-tenant",
				"status":          "no_change",
			},
		})
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origToTenant := stewardMoveToTenant
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardMoveToTenant = origToTenant
	})

	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardMoveToTenant = "same-tenant"

	output := captureStdout(t, func() {
		err := runStewardMove(stewardMoveCmd, []string{"steward-abc"})
		require.NoError(t, err)
	})

	assert.Contains(t, output, "no change")
}

func TestStewardMove_Forbidden_ReturnsClearError(t *testing.T) {
	server := newSingleStewardMoveServer(t, "steward-abc", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{
				"code":    "INSUFFICIENT_SCOPE",
				"message": "Insufficient scope to move steward between these tenants",
			},
		})
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origToTenant := stewardMoveToTenant
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardMoveToTenant = origToTenant
	})

	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardMoveToTenant = "other-tenant"

	err := runStewardMove(stewardMoveCmd, []string{"steward-abc"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "move denied")
	assert.Contains(t, err.Error(), "steward-abc")
}

func TestStewardMove_StewardNotFound_Returns404Error(t *testing.T) {
	server := newSingleStewardMoveServer(t, "unknown-steward", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{
				"code":    "STEWARD_NOT_FOUND",
				"message": "Steward not found",
			},
		})
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	origToTenant := stewardMoveToTenant
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
		stewardMoveToTenant = origToTenant
	})

	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardMoveToTenant = "dest-tenant"

	err := runStewardMove(stewardMoveCmd, []string{"unknown-steward"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestStewardMove_FlagsRegistered(t *testing.T) {
	assert.NotNil(t, stewardMoveCmd.Flags().Lookup("url"), "--url flag must be registered")
	assert.NotNil(t, stewardMoveCmd.Flags().Lookup("tls-insecure"), "--tls-insecure flag must be registered")
	assert.NotNil(t, stewardMoveCmd.Flags().Lookup("to-tenant"), "--to-tenant flag must be registered")
	assert.NotNil(t, stewardMoveCmd.Flags().Lookup("json"), "--json flag must be registered")
}

// ---- cfg steward decommission tests (Issue #2408, updated for selector in #2444) ----

// newSingleStewardDecommissionServer creates a test server serving fleet/resolve (returning
// singleID as the only match) and DELETE /api/v1/stewards/{id} via decommHandler.
func newSingleStewardDecommissionServer(t *testing.T, singleID string, decommHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve" {
			_ = json.NewEncoder(w).Encode(struct {
				Data []StewardInfo `json:"data"`
			}{Data: []StewardInfo{{ID: singleID}}})
			return
		}
		decommHandler(w, r)
	}))
}

// TestStewardDecommission_CallsDeleteEndpoint verifies that decommission issues an
// HTTP DELETE to /api/v1/stewards/{id} and reports success on 200.
func TestStewardDecommission_CallsDeleteEndpoint(t *testing.T) {
	var requestPath string
	var requestMethod string

	server := newSingleStewardDecommissionServer(t, "steward-abc123", func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		requestMethod = r.Method
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"id":     "steward-abc123",
				"status": "deregistered",
			},
		})
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		err := runStewardDecommission(stewardDecommissionCmd, []string{"steward-abc123"})
		require.NoError(t, err)
	})

	assert.Equal(t, http.MethodDelete, requestMethod)
	assert.Equal(t, "/api/v1/stewards/steward-abc123", requestPath)
	assert.Contains(t, output, "steward-abc123")
	assert.Contains(t, output, "decommissioned")
}

// TestStewardDecommission_NotFound_ReturnsError verifies a 404 surfaces a clear error.
func TestStewardDecommission_NotFound_ReturnsError(t *testing.T) {
	server := newSingleStewardDecommissionServer(t, "unknown-steward", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{
				"code":    "STEWARD_NOT_FOUND",
				"message": "Steward not found",
			},
		})
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runStewardDecommission(stewardDecommissionCmd, []string{"unknown-steward"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
	assert.Contains(t, err.Error(), "unknown-steward")
}

// TestStewardDecommission_Forbidden_ReturnsMTLSError verifies that a 403 (API-key caller
// rejected at the Tier-3 gate) surfaces an mTLS-specific error.
func TestStewardDecommission_Forbidden_ReturnsMTLSError(t *testing.T) {
	server := newSingleStewardDecommissionServer(t, "steward-abc123", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{
				"code":    "MTLS_REQUIRED",
				"message": "mTLS admin certificate required for this endpoint",
			},
		})
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runStewardDecommission(stewardDecommissionCmd, []string{"steward-abc123"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mTLS")
}

// TestStewardDecommission_ServiceUnavailable_ReturnsRetryError verifies that a 503
// (fleet store unavailable) surfaces a retry-later error.
func TestStewardDecommission_ServiceUnavailable_ReturnsRetryError(t *testing.T) {
	server := newSingleStewardDecommissionServer(t, "steward-abc123", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{
				"code":    "SERVICE_UNAVAILABLE",
				"message": "Fleet store unavailable",
			},
		})
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runStewardDecommission(stewardDecommissionCmd, []string{"steward-abc123"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "retry")
}

// TestStewardDecommission_OtherHTTPError_ReturnsStatusAndBody verifies that an unexpected
// status returns the status and response body.
func TestStewardDecommission_OtherHTTPError_ReturnsStatusAndBody(t *testing.T) {
	server := newSingleStewardDecommissionServer(t, "steward-abc123", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal server error"))
	})
	defer server.Close()

	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})

	stewardURL = server.URL
	stewardTLSInsecure = true

	err := runStewardDecommission(stewardDecommissionCmd, []string{"steward-abc123"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "internal server error")
}

func TestStewardDecommission_FlagsRegistered(t *testing.T) {
	assert.NotNil(t, stewardDecommissionCmd.Flags().Lookup("url"), "--url flag must be registered")
	assert.NotNil(t, stewardDecommissionCmd.Flags().Lookup("tls-insecure"), "--tls-insecure flag must be registered")
	assert.NotNil(t, stewardDecommissionCmd.Flags().Lookup("json"), "--json flag must be registered")
}

// ---- multi-match selector fan-out tests (Issue #2445) ----

// wrapWithMultiResolve wraps an http.HandlerFunc so that POST /api/v1/fleet/resolve
// returns all provided stewards. All other requests are delegated to next.
func wrapWithMultiResolve(t *testing.T, stewards []StewardInfo, next http.HandlerFunc) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve" {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(struct {
				Data []StewardInfo `json:"data"`
			}{Data: stewards}); err != nil {
				t.Errorf("encode resolve: %v", err)
			}
			return
		}
		next(w, r)
	}
}

// stewardIDFromPath extracts the steward ID from URLs of the form
// /api/v1/stewards/{id}[/suffix].
func stewardIDFromPath(path string) string {
	parts := strings.SplitN(path, "/", 6)
	if len(parts) >= 5 {
		return parts[4]
	}
	return ""
}

// TestStewardStatus_MultiMatchFanOut verifies that the status command fans out
// over all stewards matched by a selector and aggregates results.
func TestStewardStatus_MultiMatchFanOut(t *testing.T) {
	twoStewards := []StewardInfo{
		{ID: "sw-aaa", DNA: &StewardInfoDNA{Hostname: "host-a"}},
		{ID: "sw-bbb", DNA: &StewardInfoDNA{Hostname: "host-b"}},
	}

	t.Run("human output is host-prefixed for two-steward match", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{"id": id, "status": "connected"},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, withCompliantReport(inner)))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
		})
		stewardURL = server.URL
		stewardTLSInsecure = true

		output := captureStdout(t, func() {
			err := runStewardStatus(stewardStatusCmd, []string{"os:linux"})
			require.NoError(t, err)
		})

		assert.Contains(t, output, "=== host-a#sw-aaa ===")
		assert.Contains(t, output, "=== host-b#sw-bbb ===")
		assert.Contains(t, output, "sw-aaa")
		assert.Contains(t, output, "sw-bbb")
	})

	t.Run("json output has keyed entry for each matched steward", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{"id": id, "status": "connected"},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, withCompliantReport(inner)))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		origJSON := stewardStatusJSONOutput
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
			stewardStatusJSONOutput = origJSON
		})
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardStatusJSONOutput = true

		output := captureStdout(t, func() {
			err := runStewardStatus(stewardStatusCmd, []string{"os:linux"})
			require.NoError(t, err)
		})

		var entries []KeyedOutputEntry
		require.NoError(t, json.Unmarshal([]byte(output), &entries))
		require.Len(t, entries, 2)
		assert.True(t, entries[0].Success)
		assert.True(t, entries[1].Success)
		keys := []string{entries[0].Key, entries[1].Key}
		assert.Contains(t, keys, "host-a#sw-aaa")
		assert.Contains(t, keys, "host-b#sw-bbb")
	})

	t.Run("partial failure is reported per-steward and exits non-zero", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			if id == "sw-bbb" {
				// Simulate steward going offline between resolve and fetch.
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{"id": id, "status": "connected"},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, withCompliantReport(inner)))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
		})
		stewardURL = server.URL
		stewardTLSInsecure = true

		var err error
		output := captureStdout(t, func() {
			err = runStewardStatus(stewardStatusCmd, []string{"os:linux"})
		})

		require.Error(t, err, "command must exit non-zero when any steward fetch fails")
		// The successful steward's output is still printed.
		assert.Contains(t, output, "sw-aaa")
	})
}

// TestStewardDNA_MultiMatchFanOut verifies that the dna command fans out over
// all matched stewards and aggregates results.
func TestStewardDNA_MultiMatchFanOut(t *testing.T) {
	twoStewards := []StewardInfo{
		{ID: "sw-aaa", DNA: &StewardInfoDNA{Hostname: "host-a"}},
		{ID: "sw-bbb", DNA: &StewardInfoDNA{Hostname: "host-b"}},
	}

	t.Run("human output is host-prefixed for two-steward match", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{"hostname": id + "-host", "os": "linux"},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, inner))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		origAttr := stewardDNAAttribute
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
			stewardDNAAttribute = origAttr
		})
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardDNAAttribute = ""

		output := captureStdout(t, func() {
			err := runStewardDNA(stewardDNACmd, []string{"os:linux"})
			require.NoError(t, err)
		})

		assert.Contains(t, output, "=== host-a#sw-aaa ===")
		assert.Contains(t, output, "=== host-b#sw-bbb ===")
	})

	t.Run("json output has keyed entry for each matched steward", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{"hostname": id + "-host", "os": "linux"},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, inner))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		origJSON := stewardDNAJSONOutput
		origAttr := stewardDNAAttribute
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
			stewardDNAJSONOutput = origJSON
			stewardDNAAttribute = origAttr
		})
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardDNAJSONOutput = true
		stewardDNAAttribute = ""

		output := captureStdout(t, func() {
			err := runStewardDNA(stewardDNACmd, []string{"os:linux"})
			require.NoError(t, err)
		})

		var entries []KeyedOutputEntry
		require.NoError(t, json.Unmarshal([]byte(output), &entries))
		require.Len(t, entries, 2)
		keys := []string{entries[0].Key, entries[1].Key}
		assert.Contains(t, keys, "host-a#sw-aaa")
		assert.Contains(t, keys, "host-b#sw-bbb")
	})

	t.Run("attribute mode returns one keyed value per matched steward", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			// Both return different attribute values for distinctiveness.
			val := "linux"
			if id == "sw-bbb" {
				val = "windows"
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"value": val})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, inner))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		origAttr := stewardDNAAttribute
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
			stewardDNAAttribute = origAttr
		})
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardDNAAttribute = "os"

		output := captureStdout(t, func() {
			err := runStewardDNA(stewardDNACmd, []string{"all"})
			require.NoError(t, err)
		})

		// Multi-match --attribute must prefix each value with the steward key.
		assert.Contains(t, output, "host-a#sw-aaa: linux")
		assert.Contains(t, output, "host-b#sw-bbb: windows")
	})

	t.Run("partial failure exits non-zero", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			if id == "sw-bbb" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{"hostname": "host-a", "os": "linux"},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, inner))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		origAttr := stewardDNAAttribute
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
			stewardDNAAttribute = origAttr
		})
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardDNAAttribute = ""

		err := runStewardDNA(stewardDNACmd, []string{"all"})
		require.Error(t, err, "command must exit non-zero when any steward fetch fails")
	})
}

// TestStewardLogs_MultiMatchFanOut verifies that the logs command fans out over
// all stewards matched by a selector.
func TestStewardLogs_MultiMatchFanOut(t *testing.T) {
	twoStewards := []StewardInfo{
		{ID: "sw-aaa", DNA: &StewardInfoDNA{Hostname: "host-a"}},
		{ID: "sw-bbb", DNA: &StewardInfoDNA{Hostname: "host-b"}},
	}

	t.Run("two stewards fan out and produce host-prefixed output", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"lines": []map[string]string{
					{"timestamp": "2026-01-01T00:00:00Z", "level": "INFO", "module": "core", "message": "ok"},
				},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, inner))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		origTail := stewardLogsTail
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
			stewardLogsTail = origTail
		})
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardLogsTail = 10

		output := captureStdout(t, func() {
			err := runStewardLogs(stewardLogsCmd, []string{"os:linux"})
			require.NoError(t, err)
		})

		assert.Contains(t, output, "=== host-a#sw-aaa ===")
		assert.Contains(t, output, "=== host-b#sw-bbb ===")
	})

	t.Run("partial failure exits non-zero", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			if id == "sw-bbb" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"lines": []interface{}{}})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, inner))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		origTail := stewardLogsTail
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
			stewardLogsTail = origTail
		})
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardLogsTail = 10

		err := runStewardLogs(stewardLogsCmd, []string{"os:linux"})
		require.Error(t, err, "command must exit non-zero when any steward fetch fails")
	})
}

// TestStewardModules_MultiMatchFanOut verifies that the modules command fans out
// over all stewards matched by a selector.
func TestStewardModules_MultiMatchFanOut(t *testing.T) {
	twoStewards := []StewardInfo{
		{ID: "sw-aaa", DNA: &StewardInfoDNA{Hostname: "host-a"}},
		{ID: "sw-bbb", DNA: &StewardInfoDNA{Hostname: "host-b"}},
	}

	t.Run("two stewards fan out and produce host-prefixed output", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"modules": []map[string]string{{"name": "file", "version": "1.0"}},
				},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, inner))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
		})
		stewardURL = server.URL
		stewardTLSInsecure = true

		output := captureStdout(t, func() {
			err := runStewardModules(stewardModulesCmd, []string{"os:linux"})
			require.NoError(t, err)
		})

		assert.Contains(t, output, "=== host-a#sw-aaa ===")
		assert.Contains(t, output, "=== host-b#sw-bbb ===")
		assert.Contains(t, output, "file")
	})

	t.Run("partial failure exits non-zero", func(t *testing.T) {
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := stewardIDFromPath(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			if id == "sw-bbb" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{"modules": []interface{}{}},
			})
		})
		server := httptest.NewServer(wrapWithMultiResolve(t, twoStewards, inner))
		defer server.Close()

		origURL := stewardURL
		origInsecure := stewardTLSInsecure
		t.Cleanup(func() {
			stewardURL = origURL
			stewardTLSInsecure = origInsecure
		})
		stewardURL = server.URL
		stewardTLSInsecure = true

		err := runStewardModules(stewardModulesCmd, []string{"os:linux"})
		require.Error(t, err, "command must exit non-zero when any steward fetch fails")
	})
}

func TestStewardStatus_ClockOffsetLine(t *testing.T) {
	run := func(t *testing.T, data map[string]interface{}) string {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": data})
		})
		server := httptest.NewServer(wrapWithResolve(t, "steward-abc123", withCompliantReport(handler)))
		defer server.Close()
		origURL, origInsecure := stewardURL, stewardTLSInsecure
		t.Cleanup(func() { stewardURL, stewardTLSInsecure = origURL, origInsecure })
		stewardURL = server.URL
		stewardTLSInsecure = true
		return captureStdout(t, func() {
			require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-abc123"}))
		})
	}

	t.Run("prints line when present", func(t *testing.T) {
		out := run(t, map[string]interface{}{"id": "steward-abc123", "status": "active", "clock_offset_ms": -12000})
		assert.Contains(t, out, "Clock Offset:")
		assert.Contains(t, out, "-12s")
	})
	t.Run("omits line when absent", func(t *testing.T) {
		out := run(t, map[string]interface{}{"id": "steward-abc123", "status": "active"})
		assert.NotContains(t, out, "Clock Offset:")
	})
}

func TestStewardList_ShowsReasonsColumn(t *testing.T) {
	now := time.Now().UTC()
	stewards := []map[string]interface{}{
		{"id": "steward-ok", "status": "active", "last_seen": now.Format(time.RFC3339)},
		{"id": "steward-one", "status": "degraded", "last_seen": now.Format(time.RFC3339),
			"health_reasons": []map[string]string{{"component": "disk", "code": "disk.low"}}},
		{"id": "steward-many", "status": "degraded", "last_seen": now.Format(time.RFC3339),
			"health_reasons": []map[string]string{
				{"component": "net", "code": "net.down"},
				{"component": "disk", "code": "disk.low"},
				{"component": "module", "code": "module.failed"},
			}},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/registration/pending" {
			_ = json.NewEncoder(w).Encode([]interface{}{})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": stewards, "timestamp": now})
	}))
	defer server.Close()

	origURL, origInsecure := stewardURL, stewardTLSInsecure
	t.Cleanup(func() { stewardURL, stewardTLSInsecure = origURL, origInsecure })
	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		require.NoError(t, runStewardList(stewardListCmd, []string{}))
	})

	assert.Contains(t, output, "REASONS")
	lines := map[string]string{}
	for _, l := range strings.Split(output, "\n") {
		for _, id := range []string{"steward-ok", "steward-one", "steward-many"} {
			if strings.HasPrefix(l, id+" ") {
				lines[id] = l
			}
		}
	}
	require.Len(t, lines, 3)
	assert.Contains(t, lines["steward-one"], "disk.low")
	assert.NotContains(t, lines["steward-one"], "+")
	assert.Contains(t, lines["steward-many"], "net.down +2")
	assert.NotContains(t, lines["steward-many"], "disk.low")
	assert.NotContains(t, lines["steward-ok"], "disk.low")
}

func TestStewardGet_PrintsEveryReason(t *testing.T) {
	now := time.Now().UTC()
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"id": "steward-r", "status": "degraded", "connection_state": "connected",
				"last_seen": now.Format(time.RFC3339), "version": "1.0.0",
				"health_reasons": []map[string]string{
					{"component": "disk", "code": "disk.low", "message": "free space below 5%"},
					{"component": "module", "code": "module.failed"},
				},
			},
			"timestamp": now,
		})
	})
	server := httptest.NewServer(wrapWithResolve(t, "steward-r", withCompliantReport(inner)))
	defer server.Close()

	origURL, origInsecure := stewardURL, stewardTLSInsecure
	t.Cleanup(func() { stewardURL, stewardTLSInsecure = origURL, origInsecure })
	stewardURL = server.URL
	stewardTLSInsecure = true

	assert.Contains(t, stewardStatusCmd.Aliases, "get", "`cfg steward get` must resolve to the detail command")

	output := captureStdout(t, func() {
		require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-r"}))
	})
	assert.Contains(t, output, "[disk] disk.low: free space below 5%")
	assert.Contains(t, output, "[module] module.failed")

	// JSON output carries the full list.
	origJSON := stewardStatusJSONOutput
	t.Cleanup(func() { stewardStatusJSONOutput = origJSON })
	stewardStatusJSONOutput = true
	jsonOut := captureStdout(t, func() {
		require.NoError(t, runStewardStatus(stewardStatusCmd, []string{"steward-r"}))
	})
	assert.Contains(t, jsonOut, "health_reasons")
	assert.Contains(t, jsonOut, "module.failed")
	assert.Contains(t, jsonOut, "free space below 5%")
}

func TestSanitizeTerminal_StripsControlCharacters(t *testing.T) {
	assert.Equal(t, "a?[31mb?c", sanitizeTerminal("a\x1b[31mb\nc"))
	assert.Equal(t, "a?b?c?d", sanitizeTerminal("a\tb\u202ec\u2066d"), "a tab and the bidirectional controls")
	assert.Equal(t, "disk.low +1", formatReasonsColumn([]stewardHealthReason{{Code: "disk.low"}, {Code: "x"}}))
	assert.NotContains(t, formatReasonsColumn([]stewardHealthReason{{Code: "bad\x1b[2Jcode"}}), "\x1b")
}

// TestStewardList_TamperedFirstWithStatusAndCodes verifies Issue #5652: tampered
// stewards are listed first with their status, other rows keep their order, and a
// tampered steward whose live reasons were replaced shows its last alarm's codes.
func TestStewardList_TamperedFirstWithStatusAndCodes(t *testing.T) {
	now := time.Now().UTC()
	stewards := []map[string]interface{}{
		{"id": "steward-a", "status": "active", "last_seen": now.Format(time.RFC3339)},
		{"id": "steward-b", "status": "tampered", "last_seen": now.Format(time.RFC3339),
			"tamper_codes": []string{"tamper.data_dir", "tamper.ca_mismatch"}},
		{"id": "steward-c", "status": "lost", "last_seen": now.Format(time.RFC3339)},
		{"id": "steward-d", "status": "tampered", "last_seen": now.Format(time.RFC3339),
			"health_reasons": []map[string]string{{"component": "integrity", "code": "tamper.trust_downgrade"}}},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/registration/pending" {
			_ = json.NewEncoder(w).Encode([]interface{}{})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": stewards, "timestamp": now})
	}))
	defer server.Close()

	origURL, origInsecure := stewardURL, stewardTLSInsecure
	t.Cleanup(func() { stewardURL, stewardTLSInsecure = origURL, origInsecure })
	stewardURL = server.URL
	stewardTLSInsecure = true

	output := captureStdout(t, func() {
		require.NoError(t, runStewardList(stewardListCmd, []string{}))
	})

	var order []string
	lines := map[string]string{}
	for _, l := range strings.Split(output, "\n") {
		for _, id := range []string{"steward-a", "steward-b", "steward-c", "steward-d"} {
			if strings.HasPrefix(l, id+" ") {
				order = append(order, id)
				lines[id] = l
			}
		}
	}
	assert.Equal(t, []string{"steward-b", "steward-d", "steward-a", "steward-c"}, order)
	assert.Contains(t, lines["steward-b"], "tampered")
	assert.Contains(t, lines["steward-b"], "tamper.data_dir +1", "codes of the last alarm are shown when no live reason is reported")
	assert.Contains(t, lines["steward-d"], "tamper.trust_downgrade")
}

// runStatusWithReports runs `steward status` against a controller that answers
// each steward's compliance report with the given handler.
func runStatusWithReports(t *testing.T, ids []string, asJSON bool, report http.HandlerFunc) (string, error) {
	t.Helper()
	matches := make([]StewardInfo, 0, len(ids))
	for _, id := range ids {
		matches = append(matches, StewardInfo{ID: id})
	}
	server := httptest.NewServer(wrapWithMultiResolve(t, matches, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/compliance/report") {
			report(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data":      map[string]interface{}{"id": stewardIDFromPath(r.URL.Path), "status": "connected", "group": "production"},
			"timestamp": "2026-01-02T03:04:05Z",
		})
	}))
	t.Cleanup(server.Close)

	origURL, origInsecure, origJSON := stewardURL, stewardTLSInsecure, stewardStatusJSONOutput
	t.Cleanup(func() {
		stewardURL, stewardTLSInsecure, stewardStatusJSONOutput = origURL, origInsecure, origJSON
	})
	stewardURL, stewardTLSInsecure, stewardStatusJSONOutput = server.URL, true, asJSON

	var err error
	output := captureStdout(t, func() {
		err = runStewardStatus(stewardStatusCmd, []string{"os:linux"})
	})
	return output, err
}

func reportBody(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

const unappliedReport = `{"status":"warning","resources_not_applied":[` +
	`{"resource":"web-config","module":"file","reason":"allowed_base_path does not exist"},` +
	`{"resource":"web-service","module":"service","reason":""}]}`

func TestStewardStatus_Compliance(t *testing.T) {
	one := []string{"steward-abc123"}

	t.Run("shows status and each resource not applied", func(t *testing.T) {
		var path string
		out, err := runStatusWithReports(t, one, false, func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			reportBody(http.StatusOK, unappliedReport)(w, r)
		})
		require.NoError(t, err)
		assert.Equal(t, "/api/v1/stewards/steward-abc123/compliance/report", path)
		assert.Contains(t, out, "Group:            production\n"+
			"Compliance:       warning\n"+
			"Resources not applied:\n"+
			"  - web-config [file]: allowed_base_path does not exist\n"+
			"  - web-service [service]\n")
		assert.NotContains(t, out, "more not shown")
	})

	t.Run("omitted count", func(t *testing.T) {
		out, err := runStatusWithReports(t, one, false, reportBody(http.StatusOK,
			`{"status":"critical","resources_not_applied":[{"resource":"a","module":"file","reason":"r"}],"resources_not_applied_omitted":3}`))
		require.NoError(t, err)
		assert.Contains(t, out, "  - a [file]: r\n  (3 more not shown)\n")
	})

	for name, body := range map[string]string{
		"compliant with an empty list":        `{"status":"compliant","resources_not_applied":[]}`,
		"older controller without the fields": `{"status":"compliant"}`,
	} {
		t.Run(name, func(t *testing.T) {
			out, err := runStatusWithReports(t, one, false, reportBody(http.StatusOK, body))
			require.NoError(t, err)
			assert.Contains(t, out, "Compliance:       compliant\n")
			assert.NotContains(t, out, "Resources not applied")
			assert.NotContains(t, out, "more not shown")
		})
	}

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"403", http.StatusForbidden, `{}`, "Compliance:       not permitted (needs steward:read-compliance)\n"},
		{"404", http.StatusNotFound, `{}`, "Compliance:       unavailable (404 Not Found)\n"},
		{"401", http.StatusUnauthorized, `{}`, "Compliance:       unavailable ("},
		{"500", http.StatusInternalServerError, `{}`, "Compliance:       unavailable (500 Internal Server Error)\n"},
		{"503", http.StatusServiceUnavailable, `{}`, "Compliance:       unavailable (503 Service Unavailable)\n"},
		{"bad JSON", http.StatusOK, `{`, "Compliance:       unavailable (invalid response: "},
		{"no status", http.StatusOK, `{}`, "Compliance:       unavailable (invalid response: no status)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runStatusWithReports(t, one, false, reportBody(tc.status, tc.body))
			require.NoError(t, err)
			assert.Contains(t, out, "ID:               steward-abc123\n")
			assert.Contains(t, out, "Group:            production\n")
			assert.Contains(t, out, tc.want)
		})
	}

	t.Run("transport error", func(t *testing.T) {
		out, err := runStatusWithReports(t, one, false, func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		})
		require.NoError(t, err)
		assert.Contains(t, out, "Group:            production\n")
		assert.Contains(t, out, "Compliance:       unavailable (")
		assert.NotContains(t, out, "/compliance/report")
	})

	t.Run("control characters do not reach the output", func(t *testing.T) {
		body := `{"status":"warning\u001b","resources_not_applied":[{"resource":"a\nID: forged","module":"f\u009b","reason":"x\u001b[2J\u0007"}]}`
		for _, asJSON := range []bool{false, true} {
			out, err := runStatusWithReports(t, one, asJSON, reportBody(http.StatusOK, body))
			require.NoError(t, err)
			for _, bad := range []string{"\x1b", "\x07", "\u009b", "\nID: forged", `\u001b`, `\u0007`} {
				assert.NotContains(t, out, bad)
			}
			assert.Contains(t, out, "x?[2J?")
		}
	})

	jsonCompliance := func(t *testing.T, status int, body string) (map[string]json.RawMessage, string) {
		out, err := runStatusWithReports(t, one, true, reportBody(status, body))
		require.NoError(t, err)
		var entries []KeyedOutputEntry
		require.NoError(t, json.Unmarshal([]byte(out), &entries))
		require.Len(t, entries, 1)
		assert.True(t, entries[0].Success)
		var payload map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(entries[0].Payload, &payload))
		assert.Contains(t, string(payload["data"]), "production")
		assert.Contains(t, string(payload["timestamp"]), "2026-01-02T03:04:05Z")
		return payload, string(payload["compliance"])
	}

	t.Run("json carries the list beside data", func(t *testing.T) {
		_, got := jsonCompliance(t, http.StatusOK, unappliedReport)
		assert.JSONEq(t, unappliedReport, got)
	})

	t.Run("a module without a resource and a run without either", func(t *testing.T) {
		out, err := runStatusWithReports(t, one, false, reportBody(http.StatusOK, `{"status":"warning","resources_not_applied":[`+
			`{"resource":"","module":"widget","reason":"could not be installed"},{"resource":"","module":"gadget","reason":""},`+
			`{"resource":"","module":"","reason":"Configuration parsing failed"}]}`))
		require.NoError(t, err)
		assert.Contains(t, out, "Resources not applied:\n  - module widget: could not be installed\n"+
			"  - module gadget\n  - Configuration parsing failed\n")
	})

	t.Run("only a count", func(t *testing.T) {
		out, err := runStatusWithReports(t, one, false, reportBody(http.StatusOK,
			`{"status":"warning","resources_not_applied":[],"resources_not_applied_omitted":2}`))
		require.NoError(t, err)
		assert.Contains(t, out, "Resources not applied: 2 (not shown)\n")
	})

	t.Run("json keeps an empty list and the omitted count", func(t *testing.T) {
		_, got := jsonCompliance(t, http.StatusOK, `{"status":"compliant"}`)
		assert.JSONEq(t, `{"status":"compliant","resources_not_applied":[]}`, got)
		_, got = jsonCompliance(t, http.StatusOK, `{"status":"warning","resources_not_applied":[],"resources_not_applied_omitted":2}`)
		assert.JSONEq(t, `{"status":"warning","resources_not_applied":[],"resources_not_applied_omitted":2}`, got)
	})

	t.Run("json with 403", func(t *testing.T) {
		_, got := jsonCompliance(t, http.StatusForbidden, `{}`)
		assert.JSONEq(t, `{"error":"not permitted"}`, got)
	})

	t.Run("several matches where one has no permission", func(t *testing.T) {
		out, err := runStatusWithReports(t, []string{"sw-aaa", "sw-bbb"}, false, func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "sw-bbb") {
				reportBody(http.StatusForbidden, `{}`)(w, r)
				return
			}
			reportBody(http.StatusOK, unappliedReport)(w, r)
		})
		require.NoError(t, err)
		first, second, found := strings.Cut(out, "ID:               sw-bbb")
		require.True(t, found, out)
		assert.Contains(t, first, "Compliance:       warning\n")
		assert.Contains(t, first, "web-config [file]")
		assert.Contains(t, second, "Compliance:       not permitted")
		assert.NotContains(t, second, "web-config")
	})
}
