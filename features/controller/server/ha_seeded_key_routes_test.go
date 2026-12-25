// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// haSeededKeyRequest sends one request through the real router of srv with the
// given API key and returns the recorded answer. A nil body sends none.
func haSeededKeyRequest(t *testing.T, srv *Server, key, method, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	var payload bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&payload).Encode(body))
	}
	req := httptest.NewRequest(method, path, &payload)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	srv.httpServer.GetRouter().ServeHTTP(rec, req)
	return rec
}

// TestHASeededRegionKey_ReachesSuiteRoutes proves the contract between the
// test-only seeds and test/integration/ha: a controller started with both seed
// variables answers the seeded region key on the HA, workflow and configuration
// push routes. The test creates no tenant itself. A route that the seeds do not
// cover answers 503 or 403 here. The steward routes of the suite are not here:
// they need a connected steward.
func TestHASeededRegionKey_ReachesSuiteRoutes(t *testing.T) {
	const tenant = "test-tenant-integration"

	keyBytes := make([]byte, 16)
	_, err := rand.Read(keyBytes)
	require.NoError(t, err)
	key := "ha-seeded-" + hex.EncodeToString(keyBytes)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", t.TempDir())
	t.Setenv("CFGMS_SEED_TEST_TOKENS", "1")
	t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
	t.Setenv("CFGMS_API_KEY_EAST", key)

	srv := servernewCharNewServer(t, servernewCharConfig(t), &recordingLogger{})
	require.NotNil(t, srv.httpServer)

	t.Run("HA status names the node", func(t *testing.T) {
		rec := haSeededKeyRequest(t, srv, key, http.MethodGet, "/api/v1/ha/status", nil)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		var status struct {
			NodeID string `json:"node_id"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &status))
		assert.NotEmpty(t, status.NodeID)
	})

	for _, path := range []string{"/api/v1/ha/cluster", "/api/v1/ha/leader", "/api/v1/ha/nodes"} {
		t.Run("GET "+path, func(t *testing.T) {
			rec := haSeededKeyRequest(t, srv, key, http.MethodGet, path, nil)
			assert.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		})
	}

	t.Run("workflow create and execute", func(t *testing.T) {
		const workflow = "ha-seeded-key-workflow"
		rec := haSeededKeyRequest(t, srv, key, http.MethodPost, "/api/v1/workflows", map[string]interface{}{
			"name": workflow,
			// The step type the suite sends: a delay needs no module and no
			// permission of its own.
			"steps": []map[string]interface{}{{
				"name":  "wait",
				"type":  "delay",
				"delay": map[string]interface{}{"duration": time.Millisecond},
			}},
		})
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())

		rec = haSeededKeyRequest(t, srv, key, http.MethodPost, "/api/v1/workflows/"+workflow+"/execute", map[string]interface{}{})
		require.Equal(t, http.StatusAccepted, rec.Code, "body: %s", rec.Body.String())
		var execution struct {
			ExecutionID string `json:"execution_id"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &execution))
		assert.NotEmpty(t, execution.ExecutionID)

		rec = haSeededKeyRequest(t, srv, key, http.MethodGet, "/api/v1/workflows/"+workflow+"/executions", nil)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.Contains(t, rec.Body.String(), execution.ExecutionID)
	})

	t.Run("config push", func(t *testing.T) {
		rec := haSeededKeyRequest(t, srv, key, http.MethodPost, "/api/v1/config/push", map[string]interface{}{
			"selector":  "all",
			"config_id": "ha-seeded-key-config",
			"version":   "1.0.0",
			"tenant_id": tenant,
		})
		assert.Equal(t, http.StatusAccepted, rec.Code, "body: %s", rec.Body.String())
	})
}
