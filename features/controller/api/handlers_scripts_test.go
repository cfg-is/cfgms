// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// listScripts sends GET /api/v1/scripts through the same
// requirePermission("script","admin") gate routes_scripts.go registers.
// script:admin requires AssuranceStrong (Issue #3687), so a Machine-assurance
// API-key credential can no longer reach it — tests present a principal directly.
func listScripts(server *Server, principal *Principal) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/scripts", nil)
	req = withPrincipal(req, principal)
	return serveOnRoute(server, http.MethodGet, "/api/v1/scripts", "script", "admin", http.HandlerFunc(server.handleListScripts), req)
}

// getScriptLibraryItem sends GET /api/v1/scripts/{id} through the same
// requirePermission("script","admin") gate routes_scripts.go registers.
func getScriptLibraryItem(server *Server, principal *Principal, id string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/scripts/"+id, nil)
	req = withPrincipal(req, principal)
	return serveOnRoute(server, http.MethodGet, "/api/v1/scripts/{id}", "script", "admin", http.HandlerFunc(server.handleGetScriptLibraryItem), req)
}

// putScriptPrivilege sends PUT /api/v1/scripts/{id}/privilege through the same
// requirePermission("script","admin") gate routes_scripts.go registers.
func putScriptPrivilege(t *testing.T, server *Server, principal *Principal, id, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/api/v1/scripts/"+id+"/privilege", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, principal)
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, principal.ID, req, "script:admin"))
	return serveOnRoute(server, http.MethodPut, "/api/v1/scripts/{id}/privilege", "script", "admin", http.HandlerFunc(server.handlePutScriptPrivilege), req)
}

// newTestScriptTracker opens an in-memory SQLite database and returns a ready
// ExecutionTrackingStore. The database is closed automatically via t.Cleanup.
func newTestScriptTracker(t *testing.T) *script.ExecutionTrackingStore {
	t.Helper()

	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err, "open in-memory sqlite")
	t.Cleanup(func() { _ = db.Close() })

	store := script.NewExecutionTrackingStore(db)
	require.NoError(t, store.Init(context.Background()), "tracker Init must succeed")
	return store
}

// seedExecution writes a completed execution record to the tracker.
func seedExecution(t *testing.T, tracker *script.ExecutionTrackingStore, executionID, deviceID, scriptRef, state string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rec := &script.ExecutionRecord{
		ExecutionID:  executionID,
		DeviceID:     deviceID,
		ScriptRef:    scriptRef,
		Shell:        "bash",
		ExitCode:     0,
		State:        state,
		DurationMs:   1500,
		QueuedAt:     now.Add(-10 * time.Second),
		DispatchedAt: now.Add(-5 * time.Second),
		CompletedAt:  now,
	}
	require.NoError(t, tracker.Record(context.Background(), rec))
}

// setupScriptServer creates a test server with a real script tracker, audit logger,
// and execution monitor wired in.
func setupScriptServer(t *testing.T) (*Server, *script.ExecutionTrackingStore) {
	t.Helper()
	server := setupTestServer(t)
	tracker := newTestScriptTracker(t)
	auditLogger := script.NewAuditLogger(1000)
	monitor := script.NewExecutionMonitor()
	server.SetScriptModule(tracker, auditLogger, monitor)
	return server, tracker
}

// TestHandleListScriptExecutions_Real verifies that the list handler returns actual
// records from the tracker, not hardcoded stub data.
func TestHandleListScriptExecutions_Real(t *testing.T) {
	server, tracker := setupScriptServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	seedExecution(t, tracker, "exec-001", "steward-abc", "scripts/backup.sh", "completed")
	seedExecution(t, tracker, "exec-002", "steward-abc", "scripts/health.sh", "completed")
	seedExecution(t, tracker, "exec-003", "steward-xyz", "scripts/other.sh", "completed")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-abc/scripts/executions", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	items, ok := resp.Data.([]interface{})
	require.True(t, ok, "expected array in response data")
	assert.Len(t, items, 2, "should return only the two records for steward-abc")

	// Verify the returned records are the real ones and not the old hardcoded stub.
	ids := make([]string, 0, len(items))
	for _, item := range items {
		m := item.(map[string]interface{})
		ids = append(ids, m["id"].(string))
		// Confirm steward_id matches the queried steward.
		assert.Equal(t, "steward-abc", m["steward_id"].(string))
		// The old stub always used "example-exec-1" as the ID.
		assert.NotEqual(t, "example-exec-1", m["id"].(string))
	}
	assert.Contains(t, ids, "exec-001")
	assert.Contains(t, ids, "exec-002")
}

// TestHandleListScriptExecutions_Pagination verifies limit and offset work correctly.
func TestHandleListScriptExecutions_Pagination(t *testing.T) {
	server, tracker := setupScriptServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	for i := 0; i < 5; i++ {
		seedExecution(t, tracker, "exec-pag-00"+string(rune('0'+i)), "steward-pag", "scripts/s.sh", "completed")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-pag/scripts/executions?limit=2&offset=1", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	items, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Len(t, items, 2, "limit=2 should return exactly 2 records after skipping offset=1")
}

// TestHandleListScriptExecutions_StatusFilter verifies the status query parameter is applied.
func TestHandleListScriptExecutions_StatusFilter(t *testing.T) {
	server, tracker := setupScriptServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	seedExecution(t, tracker, "exec-done", "steward-flt", "scripts/s.sh", "completed")
	seedExecution(t, tracker, "exec-fail", "steward-flt", "scripts/f.sh", "failed")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-flt/scripts/executions?status=failed", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	items, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Len(t, items, 1)
	assert.Equal(t, "exec-fail", items[0].(map[string]interface{})["id"])
}

// TestHandleListScriptExecutions_ServiceUnavailable verifies 503 when no tracker is wired.
func TestHandleListScriptExecutions_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-1/scripts/executions", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleGetScriptExecution_Found verifies the single-execution handler returns the
// correct record when the execution ID exists.
func TestHandleGetScriptExecution_Found(t *testing.T) {
	server, tracker := setupScriptServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	seedExecution(t, tracker, "exec-target", "steward-1", "scripts/deploy.sh", "completed")
	seedExecution(t, tracker, "exec-other", "steward-1", "scripts/other.sh", "failed")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-1/scripts/executions/exec-target", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	item, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "exec-target", item["id"])
	assert.Equal(t, "steward-1", item["steward_id"])
	assert.Equal(t, "scripts/deploy.sh", item["resource_id"])
}

// TestHandleGetScriptExecution_NotFound verifies 404 for a non-existent execution ID.
func TestHandleGetScriptExecution_NotFound(t *testing.T) {
	server, tracker := setupScriptServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	seedExecution(t, tracker, "exec-exists", "steward-1", "scripts/s.sh", "completed")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-1/scripts/executions/does-not-exist", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestHandleGetScriptExecution_ServiceUnavailable verifies 503 when no tracker is wired.
func TestHandleGetScriptExecution_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-1/scripts/executions/exec-1", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleGetScriptMetrics_Real verifies the metrics handler returns aggregated data
// from the real AuditLogger, not hardcoded stubs.
func TestHandleGetScriptMetrics_Real(t *testing.T) {
	server, _ := setupScriptServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	// Seed audit logger with known records so we can assert non-stub output.
	cfg := &script.ScriptConfig{
		Shell:         script.ShellBash,
		Content:       "echo hello",
		Timeout:       30 * time.Second,
		SigningPolicy: script.SigningPolicyNone,
	}
	result := &script.ExecutionResult{
		ExitCode:  0,
		Stdout:    "hello",
		Duration:  500 * time.Millisecond,
		StartTime: time.Now().Add(-1 * time.Second),
		EndTime:   time.Now(),
	}
	rec := script.CreateAuditRecord("steward-metrics", "scripts/test.sh", cfg, result, nil, false)
	require.NoError(t, server.scriptAuditLogger.LogExecution(context.Background(), rec))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-metrics/scripts/metrics", nil)
	req.Header.Set("X-API-Key", apiKey)
	rw := httptest.NewRecorder()
	server.router.ServeHTTP(rw, req)

	require.Equal(t, http.StatusOK, rw.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &resp))

	m, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)

	assert.Equal(t, "steward-metrics", m["steward_id"])

	// Old stub always returned total_executions=42; a real result with 1 record returns 1.
	totalRaw, ok := m["total_executions"]
	require.True(t, ok)
	total := int(totalRaw.(float64))
	assert.Equal(t, 1, total, "should reflect the single seeded record, not the old stub value of 42")
}

// TestHandleGetScriptMetrics_ServiceUnavailable verifies 503 when no audit logger is wired.
func TestHandleGetScriptMetrics_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-1/scripts/metrics", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleGetScriptStatus_Real verifies the status handler uses real tracker data.
func TestHandleGetScriptStatus_Real(t *testing.T) {
	server, tracker := setupScriptServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	seedExecution(t, tracker, "exec-last", "steward-status", "scripts/health.sh", "completed")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-status/scripts/status", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	m, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "steward-status", m["steward_id"])
	assert.Equal(t, "enabled", m["script_capability"])

	// last_execution must reflect the real seeded record.
	lastRaw, ok := m["last_execution"]
	require.True(t, ok, "last_execution must be present")
	last, ok := lastRaw.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "exec-last", last["execution_id"])
	assert.Equal(t, "scripts/health.sh", last["resource_id"])
}

// TestHandleGetScriptStatus_NoRecords verifies the status handler returns nil last_execution
// when the tracker has no records for the steward.
func TestHandleGetScriptStatus_NoRecords(t *testing.T) {
	server, _ := setupScriptServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-empty/scripts/status", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	m, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Nil(t, m["last_execution"], "last_execution should be nil when no records exist")
}

// TestHandleGetScriptStatus_ServiceUnavailable verifies 503 when no tracker is wired.
func TestHandleGetScriptStatus_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/steward-1/scripts/status", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// ---------------------------------------------------------------------------
// Script library handler tests (Issue #1670)
// ---------------------------------------------------------------------------

// setupScriptLibraryServer creates a test server with a real script repository and privilege store.
func setupScriptLibraryServer(t *testing.T) (*Server, *script.GitScriptRepository) {
	t.Helper()
	server := setupTestServer(t)

	sm := pkgtesting.SetupTestStorage(t)
	repo, err := script.NewGitScriptRepository(sm.GetConfigStore(), "test-tenant", false)
	require.NoError(t, err)

	server.SetScriptRepository(repo)
	server.SetPrivilegeStore(sm.GetConfigStore())

	return server, repo
}

// seedLibraryScript inserts a script into the repository.
func seedLibraryScript(t *testing.T, repo *script.GitScriptRepository, id, name string) {
	t.Helper()
	vs := &script.VersionedScript{
		Metadata: &script.ScriptMetadata{
			ID:       id,
			Name:     name,
			Version:  &script.Version{Major: 1, Minor: 0, Patch: 0},
			Shell:    script.ShellBash,
			Platform: []string{"linux"},
		},
		Content: "#!/bin/bash\necho " + name + "\n",
	}
	require.NoError(t, repo.Create(vs))
}

// TestHandleListScripts_ReturnsSeededScripts verifies GET /api/v1/scripts returns scripts from the repo.
func TestHandleListScripts_ReturnsSeededScripts(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	seedLibraryScript(t, repo, "backup-all", "Backup All")
	seedLibraryScript(t, repo, "health-check", "Health Check")

	rec := listScripts(server, principal)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	items, ok := resp.Data.([]interface{})
	require.True(t, ok, "expected array in data")
	assert.Len(t, items, 2)

	ids := make([]string, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		require.True(t, ok)
		ids = append(ids, m["id"].(string))
	}
	assert.Contains(t, ids, "backup-all")
	assert.Contains(t, ids, "health-check")
}

// TestHandleListScripts_ServiceUnavailable verifies 503 when no repo is wired.
func TestHandleListScripts_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	rec := listScripts(server, principal)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleGetScriptLibraryItem_Found verifies GET /api/v1/scripts/{id} returns a real script.
func TestHandleGetScriptLibraryItem_Found(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	seedLibraryScript(t, repo, "deploy-agent", "Deploy Agent")

	rec := getScriptLibraryItem(server, principal, "deploy-agent")

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	m, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	meta, ok := m["metadata"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "deploy-agent", meta["id"])
}

// TestHandleGetScriptLibraryItem_NotFound verifies 404 for an unknown script ID.
func TestHandleGetScriptLibraryItem_NotFound(t *testing.T) {
	server, _ := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	rec := getScriptLibraryItem(server, principal, "does-not-exist")

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// assertScriptLibraryUnavailable checks that rec is the library's generic 503 and that
// its body carries none of the leaked strings.
func assertScriptLibraryUnavailable(t *testing.T, rec *httptest.ResponseRecorder, leaked ...string) {
	t.Helper()
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "SERVICE_UNAVAILABLE", resp.Error.Code)
	assert.Equal(t, "Script library not available", resp.Error.Message)
	for _, s := range leaked {
		assert.NotContains(t, rec.Body.String(), s)
	}
}

// failingTenantScriptLibraryServer wires a tenant script library over a real store
// whose "scripts" namespace reads all fail.
func failingTenantScriptLibraryServer(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	library, err := script.NewTenantScriptRepository(namespaceFailStore{
		ConfigStore: pkgtesting.SetupTestStorage(t).GetConfigStore(),
		namespace:   "scripts",
	})
	require.NoError(t, err)
	server.SetScriptRepository(library)
	return server
}

// TestHandleGetScriptLibraryItem_LibraryReadFails_ServiceUnavailable: a library whose
// store read fails is not a missing script. The route answers the library's generic
// 503 and the body carries nothing of the store's error.
func TestHandleGetScriptLibraryItem_LibraryReadFails_ServiceUnavailable(t *testing.T) {
	server := failingTenantScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "tenant-a")

	rec := getScriptLibraryItem(server, principal, "deploy")
	assertScriptLibraryUnavailable(t, rec, "backend unavailable", "tenant-a", "scripts/")
}

// TestHandleGetScriptLibraryItem_DamagedRecordIs503_MissingIs404: over a real store, a
// latest record that does not parse and one that fails its integrity check are the
// library's 503 with no stored content or error text in the body; a script the same
// library does not hold is a 404.
func TestHandleGetScriptLibraryItem_DamagedRecordIs503_MissingIs404(t *testing.T) {
	server, repo, store := setupTenantScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "tenant-a")
	seedTenantLibraryScript(t, repo, "tenant-a", "deploy", "Deploy")
	seedTenantLibraryScript(t, repo, "tenant-a", "parse-broken", "SECRET-PARSE-BODY")
	seedTenantLibraryScript(t, repo, "tenant-a", "hash-broken", "SECRET-HASH-BODY")
	damageStoredRunScript(t, store, "tenant-a", "parse-broken", "latest", func([]byte) []byte {
		return []byte("DAMAGED-PARSE-MARKER: [unterminated\n  - {")
	})
	damageStoredRunScript(t, store, "tenant-a", "hash-broken", "latest", func(b []byte) []byte {
		return bytes.ReplaceAll(b, []byte("SECRET-HASH-BODY"), []byte("DAMAGED-HASH-MARKER"))
	})

	for _, id := range []string{"parse-broken", "hash-broken"} {
		t.Run("503 "+id, func(t *testing.T) {
			rec := getScriptLibraryItem(server, principal, id)
			assertScriptLibraryUnavailable(t, rec, "DAMAGED", "SECRET", "tenant-a", "integrity", "hash mismatch",
				"parse", "yaml", "scripts/", "unterminated")
		})
	}

	t.Run("404 unknown script", func(t *testing.T) {
		rec := getScriptLibraryItem(server, principal, "nope")
		assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		assert.Equal(t, "NOT_FOUND", codeOf(t, rec))
	})

	t.Run("200 intact script", func(t *testing.T) {
		rec := getScriptLibraryItem(server, principal, "deploy")
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})
}

// TestHandleGetScriptLibraryItem_IDStoreCannotNameIsNotFound: an id the config store
// cannot name is a missing script, never a library failure. Over a library whose
// every read fails, each answers 404 NOT_FOUND, so the store was never asked. This
// tests the handler's own check: on the full router, request validation already
// refuses an id holding ':' or '?' with 400, while a device name such as CON reaches
// the handler.
func TestHandleGetScriptLibraryItem_IDStoreCannotNameIsNotFound(t *testing.T) {
	server := failingTenantScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "tenant-a")

	for name, path := range map[string]string{
		"device name": "CON",
		"colon":       "a%3Ab",
		"question":    "a%3Fb",
	} {
		t.Run(name, func(t *testing.T) {
			rec := getScriptLibraryItem(server, principal, path)
			assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, "NOT_FOUND", codeOf(t, rec))
		})
	}
}

// The per-script API scope is gone (Issue #6900): what a version may do is its
// permission list. A body that still names required_api_scope is refused, never
// silently ignored, and nothing is stored.
func TestHandlePutScriptPrivilege_RemovedScopeFieldRefused(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin", "steward:read-scripts"}, "test-tenant")
	seedLibraryScript(t, repo, "priv-test", "Priv Test")

	rec := putScriptPrivilege(t, server, principal, "priv-test", `{"required_api_scope": ["steward:read-scripts"]}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	_, err := server.loadPrivilegeMetadata(context.Background(), "test-tenant", "priv-test")
	assert.True(t, configMissing(err), "nothing is stored: %v", err)
}

// TestHandlePutScriptPrivilege_DNAPathWithoutReadDNAReturns403 is a REQUIRED acceptance test.
// A ParamPlatformBindings entry pointing to a DNA key path without steward:read-dna returns 403.
func TestHandlePutScriptPrivilege_DNAPathWithoutReadDNAReturns403(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	// Caller has script:admin but NOT steward:read-dna.
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	seedLibraryScript(t, repo, "dna-priv-test", "DNA Priv Test")

	body := `{"param_platform_bindings": {"os_version": "OS.Version"}}`
	rec := putScriptPrivilege(t, server, principal, "dna-priv-test", body)

	assert.Equal(t, http.StatusForbidden, rec.Code, "must return 403 when binding DNA paths without steward:read-dna")
}

// TestHandlePutScriptPrivilege_AllowedWithEmptyBody verifies a successful privilege update.
func TestHandlePutScriptPrivilege_AllowedWithEmptyBody(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	seedLibraryScript(t, repo, "ok-priv", "OK Priv")

	rec := putScriptPrivilege(t, server, principal, "ok-priv", `{}`)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	m, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "ok-priv", m["script_id"])
}

// TestHandlePutScriptPrivilege_DNAPathAllowedWithReadDNA verifies DNA binding when caller has steward:read-dna.
func TestHandlePutScriptPrivilege_DNAPathAllowedWithReadDNA(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	principal := runPrincipal("admin-caller", []string{"script:admin", "steward:read-dna"}, "test-tenant")

	seedLibraryScript(t, repo, "dna-ok", "DNA OK")

	body := `{"param_platform_bindings": {"os_version": "OS.Version"}}`
	rec := putScriptPrivilege(t, server, principal, "dna-ok", body)

	require.Equal(t, http.StatusOK, rec.Code)
}

// TestHandlePutScriptPrivilege_TenantIsolation verifies that privilege metadata is tenant-scoped.
func TestHandlePutScriptPrivilege_TenantIsolation(t *testing.T) {
	server, repo := setupScriptLibraryServer(t)
	// Principals for different tenants.
	principalA := runPrincipal("admin-tenant-a", []string{"script:admin"}, "tenant-a")
	principalB := runPrincipal("admin-tenant-b", []string{"script:admin"}, "tenant-b")

	seedLibraryScript(t, repo, "shared-id", "Shared Script")

	// Tenant A sets privilege (no required scopes so no scope ceiling issue).
	recA := putScriptPrivilege(t, server, principalA, "shared-id", `{}`)
	require.Equal(t, http.StatusOK, recA.Code)

	// Tenant B sets privilege with different data.
	recB := putScriptPrivilege(t, server, principalB, "shared-id", `{"param_platform_bindings": {}}`)
	require.Equal(t, http.StatusOK, recB.Code)
}

// TestHandlePutScriptPrivilege_ServiceUnavailable verifies 503 when privilege store is not wired.
func TestHandlePutScriptPrivilege_ServiceUnavailable(t *testing.T) {
	server := setupTestServer(t)
	// Wire repo but not privilege store.
	sm := pkgtesting.SetupTestStorage(t)
	repo, err := script.NewGitScriptRepository(sm.GetConfigStore(), "test-tenant", false)
	require.NoError(t, err)
	server.SetScriptRepository(repo)

	principal := runPrincipal("admin-caller", []string{"script:admin"}, "test-tenant")

	rec := putScriptPrivilege(t, server, principal, "any-id", `{}`)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestScriptStewardRoutes_CrossTenant_NotFound covers the four remaining
// authorizeStewardScopeLenient gates in this file (executions list, single
// execution, metrics, status) alongside the retry gate above: a test-tenant caller
// must not read tenant-b's script history, and the refusal must not disclose that
// the steward — or its execution record — exists.
func TestScriptStewardRoutes_CrossTenant_NotFound(t *testing.T) {
	server, tracker := setupScriptServer(t)
	stewardID := registerStewardInTenant(t, server.controllerService, "tenant-b",
		map[string]string{"hostname": "scripts-cross-tenant-host", "os": "linux"})
	seedExecution(t, tracker, "exec-cross-tenant", stewardID, "scripts/tenant-b-only.sh", "completed")

	// NewTestKey is scoped to "test-tenant", not "tenant-b".
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	routes := map[string]string{
		"executions": "/api/v1/stewards/" + stewardID + "/scripts/executions",
		"execution":  "/api/v1/stewards/" + stewardID + "/scripts/executions/exec-cross-tenant",
		"metrics":    "/api/v1/stewards/" + stewardID + "/scripts/metrics",
		"status":     "/api/v1/stewards/" + stewardID + "/scripts/status",
	}

	for name, path := range routes {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("X-API-Key", apiKey)
			rec := httptest.NewRecorder()
			server.router.ServeHTTP(rec, req)

			require.Equal(t, http.StatusNotFound, rec.Code,
				"%s must refuse an out-of-scope caller: %s", path, rec.Body.String())
			var errResp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
			require.NotNil(t, errResp.Error)
			assert.Equal(t, "STEWARD_NOT_FOUND", errResp.Error.Code,
				"the cross-tenant answer must be indistinguishable from a genuine miss")
			assert.NotContains(t, rec.Body.String(), "tenant-b-only.sh",
				"no execution detail may leak in the refusal")
		})
	}
}

// TestScriptStewardRoutes_OwningTenant_Returns200 is the over-denial control for the
// gates exercised above: the steward's own tenant still reads its script history.
func TestScriptStewardRoutes_OwningTenant_Returns200(t *testing.T) {
	server, tracker := setupScriptServer(t)
	stewardID := registerStewardInTenant(t, server.controllerService, "test-tenant",
		map[string]string{"hostname": "scripts-same-tenant-host", "os": "linux"})
	seedExecution(t, tracker, "exec-same-tenant", stewardID, "scripts/owned.sh", "completed")

	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	for name, path := range map[string]string{
		"executions": "/api/v1/stewards/" + stewardID + "/scripts/executions",
		"execution":  "/api/v1/stewards/" + stewardID + "/scripts/executions/exec-same-tenant",
		"metrics":    "/api/v1/stewards/" + stewardID + "/scripts/metrics",
		"status":     "/api/v1/stewards/" + stewardID + "/scripts/status",
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("X-API-Key", apiKey)
			rec := httptest.NewRecorder()
			server.router.ServeHTTP(rec, req)

			require.Equal(t, http.StatusOK, rec.Code,
				"%s must not deny the owning tenant: %s", path, rec.Body.String())
		})
	}
}

// ---------------------------------------------------------------------------
// Tenant-scoped script library (Issue #5422)
// ---------------------------------------------------------------------------

// setupTenantScriptLibraryServer wires the per-tenant library exactly as
// controller startup does.
func setupTenantScriptLibraryServer(t *testing.T) (*Server, *script.TenantScriptRepository, cfgconfig.ConfigStore) {
	t.Helper()
	server := setupTestServer(t)
	sm := pkgtesting.SetupTestStorage(t)
	repo, err := script.NewTenantScriptRepository(sm.GetConfigStore())
	require.NoError(t, err)
	server.SetScriptRepository(repo)
	server.SetPrivilegeStore(sm.GetConfigStore())
	return server, repo, sm.GetConfigStore()
}

func seedTenantLibraryScript(t *testing.T, repo *script.TenantScriptRepository, tenantID, id, name string) {
	t.Helper()
	gr, err := repo.ForTenant(tenantID)
	require.NoError(t, err)
	seedLibraryScript(t, gr, id, name)
}

func scriptIDs(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	items, ok := resp.Data.([]interface{})
	require.True(t, ok, "expected array in data")
	ids := make([]string, 0, len(items))
	for _, item := range items {
		ids = append(ids, item.(map[string]interface{})["id"].(string))
	}
	return ids
}

func TestScriptLibrary_TenantScoped_ListAndGet(t *testing.T) {
	server, repo, _ := setupTenantScriptLibraryServer(t)
	seedTenantLibraryScript(t, repo, "tenant-a", "a-only", "A Only")
	principalA := runPrincipal("admin-a", []string{"script:admin"}, "tenant-a")
	principalB := runPrincipal("admin-b", []string{"script:admin"}, "tenant-b")

	recA := listScripts(server, principalA)
	require.Equal(t, http.StatusOK, recA.Code, "a wired library must not 503")
	assert.Equal(t, []string{"a-only"}, scriptIDs(t, recA))

	recB := listScripts(server, principalB)
	require.Equal(t, http.StatusOK, recB.Code)
	assert.Empty(t, scriptIDs(t, recB), "tenant B must not see tenant A's script")

	assert.Equal(t, http.StatusOK, getScriptLibraryItem(server, principalA, "a-only").Code)
	assert.Equal(t, http.StatusNotFound, getScriptLibraryItem(server, principalB, "a-only").Code)
}

func TestScriptLibrary_EmptyTenantRefused(t *testing.T) {
	server, repo, _ := setupTenantScriptLibraryServer(t)
	seedTenantLibraryScript(t, repo, "tenant-a", "a-only", "A Only")
	principal := runPrincipal("admin", []string{"script:admin"}, "")

	noTenant := func(req *http.Request) *http.Request {
		return req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantID, ""))
	}
	serve := func(method, pattern, path string, h http.HandlerFunc, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = noTenant(withPrincipal(req, principal))
		if method == http.MethodPut {
			req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, principal.ID, req, "script:admin"))
		}
		return serveOnRoute(server, method, pattern, "script", "admin", h, req)
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"list": serve(http.MethodGet, "/api/v1/scripts", "/api/v1/scripts", server.handleListScripts, ""),
		"get":  serve(http.MethodGet, "/api/v1/scripts/{id}", "/api/v1/scripts/a-only", server.handleGetScriptLibraryItem, ""),
		"put": serve(http.MethodPut, "/api/v1/scripts/{id}/privilege", "/api/v1/scripts/a-only/privilege",
			server.handlePutScriptPrivilege, `{}`),
	} {
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		assert.Contains(t, rec.Body.String(), "TENANT_REQUIRED", name)
	}
}

func TestScriptLibrary_PrivilegePersists(t *testing.T) {
	server, repo, store := setupTenantScriptLibraryServer(t)
	seedTenantLibraryScript(t, repo, "tenant-a", "priv-script", "Priv")
	principal := runPrincipal("admin-a", []string{"script:admin", "steward:read-dna"}, "tenant-a")

	rec := putScriptPrivilege(t, server, principal, "priv-script", `{"param_platform_bindings": {"os_version": "OS.Version"}}`)
	require.Equal(t, http.StatusOK, rec.Code)

	entry, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: "tenant-a", Namespace: "script-privilege", Name: "priv-script",
	})
	require.NoError(t, err, "privilege metadata must persist under the caller's tenant")
	var meta ScriptPrivilegeMetadata
	require.NoError(t, json.Unmarshal(entry.Data, &meta))
	assert.Equal(t, map[string]string{"os_version": "OS.Version"}, meta.ParamPlatformBindings)
	assert.Equal(t, "priv-script", meta.ScriptID)
}
