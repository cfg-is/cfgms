// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	_ "github.com/cfgis/cfgms/pkg/logging/providers/file" // registers the "file" provider used by TestAPIHandler_SanitizesTriggerIDInLogFile
)

// passThroughGate registers a route with no permission gate: these tests exercise the
// handlers, and the controller wires the real gates (features/controller/api).
func passThroughGate(_ string, h http.Handler) http.Handler { return h }

// testTenantID is the tenant every request in this file is authenticated as. This
// test router carries no auth middleware (Issue #4326), so withTestTenant injects the
// tenant directly onto the request context to simulate what production middleware sets.
const testTenantID = "test-tenant"

// withTestTenant returns req with ctxkeys.TenantID set to testTenantID.
func withTestTenant(req *http.Request) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantID, testTenantID))
}

// newTestTriggerRouter wires handler onto a /triggers-prefixed subrouter, matching
// how server.go registers it: api.PathPrefix("/triggers").Subrouter().
func newTestTriggerRouter(handler *APIHandler) *mux.Router {
	router := mux.NewRouter()
	sub := router.PathPrefix("/triggers").Subrouter()
	handler.RegisterGatedRoutes(sub, passThroughGate)
	return router
}

// newRealTriggerManager builds a fully-wired TriggerManagerImpl backed by real
// CFGMS test components (in-memory storage provider + workflow trigger). CFGMS
// mandates real-component testing, so the API handler is exercised against the
// genuine manager rather than a mock of the TriggerManager interface.
func newRealTriggerManager() *TriggerManagerImpl {
	return NewControllerTriggerManager(NewTestStorageProvider(), NewTestWorkflowTrigger())
}

// newRealTriggerManagerWithWorkflow is like newRealTriggerManager but also returns
// the underlying TestWorkflowTrigger so tests can drive workflow-execution outcomes.
func newRealTriggerManagerWithWorkflow() (*TriggerManagerImpl, *TestWorkflowTrigger) {
	wf := NewTestWorkflowTrigger()
	return NewControllerTriggerManager(NewTestStorageProvider(), wf), wf
}

// seedTrigger creates a trigger through the real manager path (validation,
// handler registration, storage persistence), authenticated as testTenantID to
// match withTestTenant's requests (Issue #4326: CreateTrigger now requires and
// takes its tenant from the authenticated context).
func seedTrigger(t *testing.T, mgr *TriggerManagerImpl, trigger *Trigger) {
	t.Helper()
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, testTenantID)
	require.NoError(t, mgr.CreateTrigger(ctx, trigger))
}

func TestAPIHandler_NewAPIHandler(t *testing.T) {
	mgr := newRealTriggerManager()

	handler := NewAPIHandler(mgr)

	assert.NotNil(t, handler)
	assert.Equal(t, mgr, handler.triggerManager)
	assert.NotNil(t, handler.logger)
}

func TestAPIHandler_RegisterGatedRoutes(t *testing.T) {
	handler := NewAPIHandler(newRealTriggerManager())
	router := newTestTriggerRouter(handler)

	// Test that routes are registered by attempting to match them
	tests := []struct {
		method string
		path   string
	}{
		{"POST", "/triggers"},
		{"GET", "/triggers"},
		{"GET", "/triggers/test-id"},
		{"PUT", "/triggers/test-id"},
		{"DELETE", "/triggers/test-id"},
		{"POST", "/triggers/test-id/enable"},
		{"POST", "/triggers/test-id/disable"},
		{"POST", "/triggers/test-id/execute"},
		{"GET", "/triggers/test-id/executions"},
		{"GET", "/triggers/health"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s %s", tt.method, tt.path), func(t *testing.T) {
			req, _ := http.NewRequest(tt.method, tt.path, nil)
			var match mux.RouteMatch
			matched := router.Match(req, &match)
			assert.True(t, matched, "Route should be registered")
		})
	}
}

func TestAPIHandler_HandleCreateTrigger(t *testing.T) {
	tests := []struct {
		name           string
		requestBody    interface{}
		expectedStatus int
		expectedError  string
	}{
		{
			name: "successful trigger creation",
			requestBody: Trigger{
				ID:           "test-1",
				Name:         "Test Trigger",
				Type:         TriggerTypeSchedule,
				WorkflowName: "test-workflow",
				Schedule: &ScheduleConfig{
					CronExpression: "0 2 * * *",
					Enabled:        true,
				},
			},
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "invalid JSON payload",
			requestBody:    "invalid json",
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid JSON payload",
		},
		{
			// A schedule trigger with no schedule is refused, and the caller is told why.
			name: "trigger validation failure",
			requestBody: Trigger{
				ID:           "test-2",
				Name:         "Test Trigger",
				Type:         TriggerTypeSchedule,
				WorkflowName: "test-workflow",
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "the schedule cannot run: the trigger has no schedule",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := NewAPIHandler(newRealTriggerManager())
			router := newTestTriggerRouter(handler)

			var body bytes.Buffer
			if str, ok := tt.requestBody.(string); ok {
				body.WriteString(str)
			} else {
				_ = json.NewEncoder(&body).Encode(tt.requestBody)
			}

			req, err := http.NewRequest("POST", "/triggers", &body)
			require.NoError(t, err)
			req = withTestTenant(req)
			req.Header.Set("Content-Type", "application/json")

			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)

			assert.Equal(t, tt.expectedStatus, rr.Code)

			if tt.expectedError != "" {
				var errorResponse map[string]interface{}
				err := json.Unmarshal(rr.Body.Bytes(), &errorResponse)
				require.NoError(t, err)
				assert.Contains(t, errorResponse["error"], tt.expectedError)
			} else {
				var trigger Trigger
				err := json.Unmarshal(rr.Body.Bytes(), &trigger)
				require.NoError(t, err)
				assert.NotEmpty(t, trigger.ID)
			}
		})
	}
}

func TestAPIHandler_HandleListTriggers(t *testing.T) {
	// seedListTriggers populates a real manager with one schedule and one manual
	// trigger so list/filter behaviour is exercised against real manager state.
	seedListTriggers := func(t *testing.T, mgr *TriggerManagerImpl) {
		t.Helper()
		seedTrigger(t, mgr, &Trigger{
			ID:           "trigger-1",
			Name:         "Test Trigger 1",
			Type:         TriggerTypeSchedule,
			WorkflowName: "workflow-1",
			Schedule:     &ScheduleConfig{CronExpression: "0 2 * * *", Enabled: true},
		})
		seedTrigger(t, mgr, &Trigger{
			ID:           "trigger-2",
			Name:         "Test Trigger 2",
			Type:         TriggerTypeManual,
			WorkflowName: "workflow-2",
		})
	}

	tests := []struct {
		name           string
		queryParams    string
		expectedStatus int
		expectedCount  int
		expectedError  string
	}{
		{
			name:           "list all triggers",
			queryParams:    "",
			expectedStatus: http.StatusOK,
			expectedCount:  2,
		},
		{
			name:           "list with type filter",
			queryParams:    "?type=schedule",
			expectedStatus: http.StatusOK,
			expectedCount:  1,
		},
		{
			name:           "list with limit",
			queryParams:    "?limit=1",
			expectedStatus: http.StatusOK,
			expectedCount:  1,
		},
		{
			name:           "invalid query parameter",
			queryParams:    "?limit=invalid",
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid query parameters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newRealTriggerManager()
			seedListTriggers(t, mgr)
			handler := NewAPIHandler(mgr)
			router := newTestTriggerRouter(handler)

			req, err := http.NewRequest("GET", "/triggers"+tt.queryParams, nil)
			require.NoError(t, err)
			req = withTestTenant(req)

			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)

			assert.Equal(t, tt.expectedStatus, rr.Code)

			if tt.expectedError != "" {
				var errorResponse map[string]interface{}
				err := json.Unmarshal(rr.Body.Bytes(), &errorResponse)
				require.NoError(t, err)
				assert.Contains(t, errorResponse["error"], tt.expectedError)
			} else {
				var response map[string]interface{}
				err := json.Unmarshal(rr.Body.Bytes(), &response)
				require.NoError(t, err)
				assert.Equal(t, float64(tt.expectedCount), response["count"])
			}
		})
	}
}

// TestAPIHandler_SanitizesTriggerIDInLogFile covers the log-injection finding
// at api.go:80 (Issue #4087): "Trigger created successfully via API" logs
// trigger.ID, and CreateTrigger (manager.go:219-220) only generates a fresh
// ID `if trigger.ID == ""`, so a client-supplied, non-empty id in the POST
// body survives unchanged through to that log call.
//
// APIHandler.logger is a concrete *logging.ModuleLogger with no injectable
// interface, and NewAPIHandler takes no logger parameter, so — following
// #4086's debug_api_test.go pattern rather than constructor-injecting a
// fake — this points the global logging manager at a real file provider and
// reads back the written JSON line.
//
// Honesty note, matching the same one recorded on
// TestHTTPWebhookHandler_SanitizesRemoteAddrAndUserAgentInLogFile in
// webhook_test.go: trigger.ID is a plain Go `string` field
// (features/workflow/trigger/types.go:60), and every field value passed
// through a *logging.ModuleLogger's *Ctx methods already runs through
// pkg/logging's own sanitizeValueRecursive regardless of whether the call
// site wraps it — verified directly by temporarily reverting the api.go:80
// wrap and re-running this exact scenario, which still produced a sanitized
// value in the log file, not the raw control-character id. So this test
// cannot fail on revert of the call-site wrap alone (the same limitation
// #4086 documented for this package's execution_id/error-shaped fields); the
// wrap remains required for `make lint-log-injection` (a static check with
// no knowledge of this runtime sanitization) and as defense-in-depth. What
// this test DOES verify, genuinely: the trigger_id field reaches the log
// file sanitized end-to-end.
func TestAPIHandler_SanitizesTriggerIDInLogFile(t *testing.T) {
	tmpDir := captureAPILog(t)

	handler := NewAPIHandler(newRealTriggerManager())
	router := newTestTriggerRouter(handler)

	const controlTriggerID = "trigger\x07evil"

	var body bytes.Buffer
	require.NoError(t, json.NewEncoder(&body).Encode(Trigger{
		ID:           controlTriggerID,
		Name:         "Test Trigger",
		Type:         TriggerTypeManual,
		WorkflowName: "test-workflow",
	}))

	req, err := http.NewRequest(http.MethodPost, "/triggers", &body)
	require.NoError(t, err)
	req = withTestTenant(req)
	req.Header.Set("Content-Type", "application/json")

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	require.Equal(t, http.StatusCreated, rr.Code)

	require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))

	entries := readAPILogEntries(t, tmpDir)
	found := false
	for _, e := range entries {
		if e["message"] != "Trigger created successfully via API" {
			continue
		}
		fields, _ := e["fields"].(map[string]interface{})
		triggerID, _ := fields["trigger_id"].(string)
		found = true

		if strings.Contains(triggerID, controlTriggerID) || strings.ContainsAny(triggerID, "\x07") {
			t.Fatalf("log entry contains the raw control-character trigger_id: %q", triggerID)
		}
		require.Equal(t, logging.SanitizeLogValue(controlTriggerID), triggerID)
	}
	require.True(t, found, "expected a 'Trigger created successfully via API' log entry")
}

// captureAPILog points the process-wide logging manager at a file provider and returns the
// directory it writes to, for the rest of the test. A handler takes its logger when it is
// made, so make it after this call. A test that uses it cannot run t.Parallel().
func captureAPILog(t *testing.T) string {
	t.Helper()
	if manager := logging.GetGlobalLoggingManager(); manager != nil {
		_ = manager.Close()
	}
	logging.InitializeGlobalLoggerFactory("", "")

	tmpDir := t.TempDir()
	loggingConfig := &logging.LoggingConfig{
		Provider:      "file",
		Level:         "DEBUG",
		ServiceName:   "test-service",
		Component:     "workflow-trigger-api",
		AsyncWrites:   false,
		BatchSize:     1,
		FlushInterval: time.Second,
		Config: map[string]interface{}{
			"directory":        tmpDir,
			"file_prefix":      "test",
			"max_file_size":    1024 * 1024,
			"max_files":        5,
			"compress_rotated": false,
		},
	}
	require.NoError(t, logging.InitializeGlobalLogging(loggingConfig))
	logging.InitializeGlobalLoggerFactory("test-service", "workflow-trigger-api")

	t.Cleanup(func() {
		if manager := logging.GetGlobalLoggingManager(); manager != nil {
			_ = manager.Close()
		}
		logging.InitializeGlobalLoggerFactory("", "")
	})

	return tmpDir
}

// readAPILogEntries reads every JSON-lines log file under dir and decodes
// each line into a generic map for field-level assertions.
func readAPILogEntries(t *testing.T, dir string) []map[string]interface{} {
	t.Helper()
	files, err := os.ReadDir(dir)
	require.NoError(t, err)

	var entries []map[string]interface{}
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		file, err := os.Open(filepath.Join(dir, f.Name()))
		require.NoError(t, err)
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(strings.TrimSpace(string(line))) == 0 {
				continue
			}
			var entry map[string]interface{}
			require.NoError(t, json.Unmarshal(line, &entry))
			entries = append(entries, entry)
		}
		require.NoError(t, scanner.Err())
		require.NoError(t, file.Close())
	}
	return entries
}

func TestAPIHandler_HandleGetTrigger(t *testing.T) {
	tests := []struct {
		name           string
		triggerID      string
		expectedStatus int
		expectedError  string
	}{
		{
			name:           "get existing trigger",
			triggerID:      "test-1",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "get non-existent trigger",
			triggerID:      "non-existent",
			expectedStatus: http.StatusNotFound,
			expectedError:  "Trigger not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newRealTriggerManager()
			seedTrigger(t, mgr, &Trigger{
				ID:           "test-1",
				Name:         "Test Trigger",
				Type:         TriggerTypeManual,
				WorkflowName: "test-workflow",
			})
			handler := NewAPIHandler(mgr)
			router := newTestTriggerRouter(handler)

			req, err := http.NewRequest("GET", "/triggers/"+tt.triggerID, nil)
			require.NoError(t, err)
			req = withTestTenant(req)

			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)

			assert.Equal(t, tt.expectedStatus, rr.Code)

			if tt.expectedError != "" {
				var errorResponse map[string]interface{}
				err := json.Unmarshal(rr.Body.Bytes(), &errorResponse)
				require.NoError(t, err)
				assert.Contains(t, errorResponse["error"], tt.expectedError)
			} else {
				var trigger Trigger
				err := json.Unmarshal(rr.Body.Bytes(), &trigger)
				require.NoError(t, err)
				assert.Equal(t, "test-1", trigger.ID)
			}
		})
	}
}

func TestAPIHandler_HandleUpdateTrigger(t *testing.T) {
	tests := []struct {
		name           string
		triggerID      string
		requestBody    interface{}
		expectedStatus int
		expectedError  string
	}{
		{
			name:      "successful update",
			triggerID: "test-1",
			requestBody: Trigger{
				ID:           "test-1",
				Name:         "Updated Test Trigger",
				Type:         TriggerTypeManual,
				WorkflowName: "updated-workflow",
			},
			expectedStatus: http.StatusOK,
		},
		{
			name:           "invalid JSON payload",
			triggerID:      "test-1",
			requestBody:    "invalid json",
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid JSON payload",
		},
		{
			name:      "update non-existent trigger",
			triggerID: "non-existent",
			requestBody: Trigger{
				Name:         "Ghost",
				Type:         TriggerTypeManual,
				WorkflowName: "ghost-workflow",
			},
			expectedStatus: http.StatusNotFound,
			expectedError:  "Trigger not found",
		},
		{
			// Updating a trigger to a schedule trigger with no schedule is refused,
			// and the caller is told why.
			name:      "update validation failure",
			triggerID: "test-1",
			requestBody: Trigger{
				ID:           "test-1",
				Name:         "Bad Update",
				Type:         TriggerTypeSchedule,
				WorkflowName: "test-workflow",
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "the schedule cannot run: the trigger has no schedule",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newRealTriggerManager()
			seedTrigger(t, mgr, &Trigger{
				ID:           "test-1",
				Name:         "Test Trigger",
				Type:         TriggerTypeManual,
				WorkflowName: "test-workflow",
			})
			handler := NewAPIHandler(mgr)
			router := newTestTriggerRouter(handler)

			var body bytes.Buffer
			if str, ok := tt.requestBody.(string); ok {
				body.WriteString(str)
			} else {
				_ = json.NewEncoder(&body).Encode(tt.requestBody)
			}

			req, err := http.NewRequest("PUT", "/triggers/"+tt.triggerID, &body)
			require.NoError(t, err)
			req = withTestTenant(req)
			req.Header.Set("Content-Type", "application/json")

			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)

			assert.Equal(t, tt.expectedStatus, rr.Code)

			if tt.expectedError != "" {
				var errorResponse map[string]interface{}
				err := json.Unmarshal(rr.Body.Bytes(), &errorResponse)
				require.NoError(t, err)
				assert.Contains(t, errorResponse["error"], tt.expectedError)
			}
		})
	}
}

func TestAPIHandler_HandleDeleteTrigger(t *testing.T) {
	tests := []struct {
		name           string
		triggerID      string
		expectedStatus int
		expectedError  string
	}{
		{
			name:           "successful deletion",
			triggerID:      "test-1",
			expectedStatus: http.StatusNoContent,
		},
		{
			name:           "delete non-existent trigger",
			triggerID:      "non-existent",
			expectedStatus: http.StatusNotFound,
			expectedError:  "Trigger not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newRealTriggerManager()
			seedTrigger(t, mgr, &Trigger{
				ID:           "test-1",
				Name:         "Test Trigger",
				Type:         TriggerTypeManual,
				WorkflowName: "test-workflow",
			})
			handler := NewAPIHandler(mgr)
			router := newTestTriggerRouter(handler)

			req, err := http.NewRequest("DELETE", "/triggers/"+tt.triggerID, nil)
			require.NoError(t, err)
			req = withTestTenant(req)

			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)

			assert.Equal(t, tt.expectedStatus, rr.Code)

			if tt.expectedError != "" {
				var errorResponse map[string]interface{}
				err := json.Unmarshal(rr.Body.Bytes(), &errorResponse)
				require.NoError(t, err)
				assert.Contains(t, errorResponse["error"], tt.expectedError)
			}
		})
	}
}

// TestAPIHandler_DeleteAnswersNoBody goes through a real HTTP server, which refuses a body
// with 204 where a response recorder takes one: the answer is empty and nothing is logged as
// an error.
func TestAPIHandler_DeleteAnswersNoBody(t *testing.T) {
	logDir := captureAPILog(t)
	mgr := newRealTriggerManager()
	seedTrigger(t, mgr, &Trigger{ID: "test-1", Name: "Test Trigger", Type: TriggerTypeManual, WorkflowName: "test-workflow"})
	router := newTestTriggerRouter(NewAPIHandler(mgr))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router.ServeHTTP(w, withTestTenant(r))
	}))
	defer server.Close()

	req, err := http.NewRequest(http.MethodDelete, server.URL+"/triggers/test-1", nil)
	require.NoError(t, err)
	resp, err := server.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.Empty(t, body)
	assert.NotContains(t, resp.Header, "Content-Type")

	server.Close() // waits for the handler, which logs after it answered
	require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))
	deleted := 0
	for _, entry := range readAPILogEntries(t, logDir) {
		assert.NotEqual(t, "ERROR", entry["level"], "%v", entry)
		if entry["message"] == "Trigger deleted successfully via API" {
			deleted++
		}
	}
	assert.Equal(t, 1, deleted)
}

func TestAPIHandler_HandleEnableDisableTrigger(t *testing.T) {
	tests := []struct {
		name                  string
		endpoint              string
		triggerID             string
		seededStatus          TriggerStatus
		expectedStatus        int
		expectedError         string
		expectedTriggerStatus string
	}{
		{
			name:                  "enable trigger success",
			endpoint:              "enable",
			triggerID:             "test-1",
			seededStatus:          TriggerStatusInactive,
			expectedStatus:        http.StatusOK,
			expectedTriggerStatus: "active",
		},
		{
			name:                  "disable trigger success",
			endpoint:              "disable",
			triggerID:             "test-1",
			seededStatus:          TriggerStatusActive,
			expectedStatus:        http.StatusOK,
			expectedTriggerStatus: "inactive",
		},
		{
			name:           "enable non-existent trigger",
			endpoint:       "enable",
			triggerID:      "non-existent",
			seededStatus:   TriggerStatusActive,
			expectedStatus: http.StatusNotFound,
			expectedError:  "Trigger not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newRealTriggerManager()
			seedTrigger(t, mgr, &Trigger{
				ID:           "test-1",
				Name:         "Test Trigger",
				Type:         TriggerTypeManual,
				Status:       tt.seededStatus,
				WorkflowName: "test-workflow",
			})
			handler := NewAPIHandler(mgr)
			router := newTestTriggerRouter(handler)

			url := fmt.Sprintf("/triggers/%s/%s", tt.triggerID, tt.endpoint)
			req, err := http.NewRequest("POST", url, nil)
			require.NoError(t, err)
			req = withTestTenant(req)

			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)

			assert.Equal(t, tt.expectedStatus, rr.Code)

			if tt.expectedError != "" {
				var errorResponse map[string]interface{}
				err := json.Unmarshal(rr.Body.Bytes(), &errorResponse)
				require.NoError(t, err)
				assert.Contains(t, errorResponse["error"], tt.expectedError)
			} else {
				var response map[string]interface{}
				err := json.Unmarshal(rr.Body.Bytes(), &response)
				require.NoError(t, err)
				assert.Equal(t, tt.expectedTriggerStatus, response["status"])
			}
		})
	}
}

func TestAPIHandler_HandleExecuteTrigger(t *testing.T) {
	t.Run("successful execution", func(t *testing.T) {
		mgr := newRealTriggerManager()
		seedTrigger(t, mgr, &Trigger{
			ID:           "test-1",
			Name:         "Test Trigger",
			Type:         TriggerTypeManual,
			Status:       TriggerStatusActive,
			WorkflowName: "test-workflow",
		})
		handler := NewAPIHandler(mgr)
		router := newTestTriggerRouter(handler)

		body := mustJSON(t, map[string]interface{}{"manual_execution": true, "user_id": "user-123"})
		req, err := http.NewRequest("POST", "/triggers/test-1/execute", bytes.NewReader(body))
		require.NoError(t, err)
		req = withTestTenant(req)
		req.Header.Set("Content-Type", "application/json")

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)

		var execution TriggerExecution
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &execution))
		assert.Equal(t, "test-1", execution.TriggerID)
		assert.Equal(t, TriggerExecutionStatusSuccess, execution.Status)
		assert.NotEmpty(t, execution.WorkflowExecutionID)
	})

	t.Run("execution with empty data", func(t *testing.T) {
		mgr := newRealTriggerManager()
		seedTrigger(t, mgr, &Trigger{
			ID:           "test-1",
			Name:         "Test Trigger",
			Type:         TriggerTypeManual,
			Status:       TriggerStatusActive,
			WorkflowName: "test-workflow",
		})
		handler := NewAPIHandler(mgr)
		router := newTestTriggerRouter(handler)

		body := mustJSON(t, map[string]interface{}{})
		req, err := http.NewRequest("POST", "/triggers/test-1/execute", bytes.NewReader(body))
		require.NoError(t, err)
		req = withTestTenant(req)
		req.Header.Set("Content-Type", "application/json")

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		var execution TriggerExecution
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &execution))
		assert.Equal(t, "test-1", execution.TriggerID)
	})

	t.Run("a run signature is refused and nothing runs", func(t *testing.T) {
		// Epic #6900: a person's run signature belongs only to that person's own run
		// now of a library script; a trigger's run never carries one.
		mgr := newRealTriggerManager()
		seedTrigger(t, mgr, &Trigger{
			ID: "test-1", Name: "Test Trigger", Type: TriggerTypeManual, Status: TriggerStatusActive, WorkflowName: "test-workflow",
		})
		router := newTestTriggerRouter(NewAPIHandler(mgr))

		body := mustJSON(t, map[string]interface{}{"run_signature": map[string]interface{}{"nonce": "n-1"}})
		req, err := http.NewRequest("POST", "/triggers/test-1/execute", bytes.NewReader(body))
		require.NoError(t, err)
		req = withTestTenant(req)
		req.Header.Set("Content-Type", "application/json")

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusForbidden, rr.Code)
		var errorResponse map[string]interface{}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errorResponse))
		assert.Equal(t, "RUN_SIGNATURE_NOT_ALLOWED", errorResponse["code"])
		executions, err := mgr.GetTriggerExecutions(withTestTenant(req).Context(), "test-1", 10)
		require.NoError(t, err)
		assert.Empty(t, executions, "nothing ran")
	})

	t.Run("execute non-existent trigger", func(t *testing.T) {
		handler := NewAPIHandler(newRealTriggerManager())
		router := newTestTriggerRouter(handler)

		body := mustJSON(t, map[string]interface{}{"test": "data"})
		req, err := http.NewRequest("POST", "/triggers/non-existent/execute", bytes.NewReader(body))
		require.NoError(t, err)
		req = withTestTenant(req)
		req.Header.Set("Content-Type", "application/json")

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusNotFound, rr.Code)
		var errorResponse map[string]interface{}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errorResponse))
		assert.Contains(t, errorResponse["error"], "Trigger not found")
	})

	t.Run("workflow failure returns failed execution", func(t *testing.T) {
		// A workflow-execution failure is not an API error: the manager records
		// the failed execution and returns 200 with a failed status. This is the
		// real manager contract, verified with the real TestWorkflowTrigger.
		mgr, wf := newRealTriggerManagerWithWorkflow()
		seedTrigger(t, mgr, &Trigger{
			ID:           "test-1",
			Name:         "Test Trigger",
			Type:         TriggerTypeManual,
			Status:       TriggerStatusActive,
			WorkflowName: "failing-workflow",
		})
		wf.SetFailNext(true)

		handler := NewAPIHandler(mgr)
		router := newTestTriggerRouter(handler)

		body := mustJSON(t, map[string]interface{}{"test": "data"})
		req, err := http.NewRequest("POST", "/triggers/test-1/execute", bytes.NewReader(body))
		require.NoError(t, err)
		req = withTestTenant(req)
		req.Header.Set("Content-Type", "application/json")

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		var execution TriggerExecution
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &execution))
		assert.Equal(t, TriggerExecutionStatusFailed, execution.Status)
		assert.NotEmpty(t, execution.Error)
	})
}

func TestAPIHandler_HandleGetTriggerExecutions(t *testing.T) {
	t.Run("get executions success", func(t *testing.T) {
		mgr := newRealTriggerManager()
		seedTrigger(t, mgr, &Trigger{
			ID:           "test-1",
			Name:         "Test Trigger",
			Type:         TriggerTypeManual,
			Status:       TriggerStatusActive,
			WorkflowName: "test-workflow",
		})
		require.NoError(t, mgr.RecordTriggerFire(context.Background(), "test-1", FireRecord{At: time.Now().UTC().Add(1 * time.Second), Outcome: FireOutcomeStarted, Kind: "manual", Runs: []FireRun{{Tenant: testTenantID, ExecutionID: "run-1"}}}, nil))

		handler := NewAPIHandler(mgr)
		router := newTestTriggerRouter(handler)

		req, err := http.NewRequest("GET", "/triggers/test-1/executions", nil)
		require.NoError(t, err)
		req = withTestTenant(req)

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		var response map[string]interface{}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		assert.Equal(t, float64(1), response["count"])
	})

	t.Run("get executions with limit", func(t *testing.T) {
		mgr := newRealTriggerManager()
		seedTrigger(t, mgr, &Trigger{
			ID:           "test-1",
			Name:         "Test Trigger",
			Type:         TriggerTypeManual,
			Status:       TriggerStatusActive,
			WorkflowName: "test-workflow",
		})
		require.NoError(t, mgr.RecordTriggerFire(context.Background(), "test-1", FireRecord{At: time.Now().UTC().Add(1 * time.Second), Outcome: FireOutcomeStarted, Kind: "manual", Runs: []FireRun{{Tenant: testTenantID, ExecutionID: "run-1"}}}, nil))
		require.NoError(t, mgr.RecordTriggerFire(context.Background(), "test-1", FireRecord{At: time.Now().UTC().Add(2 * time.Second), Outcome: FireOutcomeStarted, Kind: "manual", Runs: []FireRun{{Tenant: testTenantID, ExecutionID: "run-2"}}}, nil))

		handler := NewAPIHandler(mgr)
		router := newTestTriggerRouter(handler)

		req, err := http.NewRequest("GET", "/triggers/test-1/executions?limit=1", nil)
		require.NoError(t, err)
		req = withTestTenant(req)

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		var response map[string]interface{}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		assert.Equal(t, float64(1), response["count"])
	})

	t.Run("invalid limit parameter", func(t *testing.T) {
		mgr := newRealTriggerManager()
		seedTrigger(t, mgr, &Trigger{
			ID:           "test-1",
			Name:         "Test Trigger",
			Type:         TriggerTypeManual,
			Status:       TriggerStatusActive,
			WorkflowName: "test-workflow",
		})
		handler := NewAPIHandler(mgr)
		router := newTestTriggerRouter(handler)

		req, err := http.NewRequest("GET", "/triggers/test-1/executions?limit=invalid", nil)
		require.NoError(t, err)
		req = withTestTenant(req)

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code)
		var errorResponse map[string]interface{}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errorResponse))
		assert.Contains(t, errorResponse["error"], "Invalid limit parameter")
	})

	t.Run("executions for non-existent trigger", func(t *testing.T) {
		handler := NewAPIHandler(newRealTriggerManager())
		router := newTestTriggerRouter(handler)

		req, err := http.NewRequest("GET", "/triggers/non-existent/executions", nil)
		require.NoError(t, err)
		req = withTestTenant(req)

		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusNotFound, rr.Code)
		var errorResponse map[string]interface{}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errorResponse))
		assert.Contains(t, errorResponse["error"], "Trigger not found")
	})
}

func TestAPIHandler_HandleHealthCheck(t *testing.T) {
	handler := NewAPIHandler(newRealTriggerManager())
	router := newTestTriggerRouter(handler)

	req, err := http.NewRequest("GET", "/triggers/health", nil)
	require.NoError(t, err)
	req = withTestTenant(req)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))

	var response map[string]interface{}
	err = json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)

	assert.Equal(t, "healthy", response["status"])
	assert.NotEmpty(t, response["timestamp"])
}

func TestAPIHandler_ParseFilterFromQuery(t *testing.T) {
	handler := NewAPIHandler(newRealTriggerManager())

	tests := []struct {
		name           string
		queryParams    string
		expectedFilter *TriggerFilter
		expectError    bool
		errorMsg       string
	}{
		{
			name:           "empty query",
			queryParams:    "",
			expectedFilter: &TriggerFilter{},
			expectError:    false,
		},
		{
			name:        "type filter",
			queryParams: "type=webhook",
			expectedFilter: &TriggerFilter{
				Type: TriggerTypeWebhook,
			},
			expectError: false,
		},
		{
			name:        "status filter",
			queryParams: "status=active",
			expectedFilter: &TriggerFilter{
				Status: TriggerStatusActive,
			},
			expectError: false,
		},
		{
			name:        "tenant filter",
			queryParams: "tenant_id=tenant-123",
			expectedFilter: &TriggerFilter{
				TenantID: "tenant-123",
			},
			expectError: false,
		},
		{
			name:        "limit filter",
			queryParams: "limit=10",
			expectedFilter: &TriggerFilter{
				Limit: 10,
			},
			expectError: false,
		},
		{
			name:        "offset filter",
			queryParams: "offset=5",
			expectedFilter: &TriggerFilter{
				Offset: 5,
			},
			expectError: false,
		},
		{
			name:        "tags filter",
			queryParams: "tags=security,monitoring",
			expectedFilter: &TriggerFilter{
				Tags: []string{"security", "monitoring"},
			},
			expectError: false,
		},
		{
			name:        "multiple filters",
			queryParams: "type=schedule&status=active&limit=5",
			expectedFilter: &TriggerFilter{
				Type:   TriggerTypeSchedule,
				Status: TriggerStatusActive,
				Limit:  5,
			},
			expectError: false,
		},
		{
			name:        "invalid limit",
			queryParams: "limit=invalid",
			expectError: true,
			errorMsg:    "invalid limit parameter",
		},
		{
			name:        "invalid offset",
			queryParams: "offset=invalid",
			expectError: true,
			errorMsg:    "invalid offset parameter",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", "/triggers?"+tt.queryParams, nil)
			require.NoError(t, err)
			req = withTestTenant(req)

			filter, err := handler.parseFilterFromQuery(req)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.expectedFilter.Type, filter.Type)
				assert.Equal(t, tt.expectedFilter.Status, filter.Status)
				assert.Equal(t, tt.expectedFilter.TenantID, filter.TenantID)
				assert.Equal(t, tt.expectedFilter.Limit, filter.Limit)
				assert.Equal(t, tt.expectedFilter.Offset, filter.Offset)
				assert.Equal(t, tt.expectedFilter.Tags, filter.Tags)
			}
		})
	}
}

// TestAPIHandler_HandleListTriggers_EmptyReturnsArrayNotNull verifies that when the trigger
// manager holds no triggers for a tenant, the API serializes the list as [] rather than null.
// A nil slice marshals as JSON null, which crashes client-side .map() calls.
// The fix is in TriggerManagerImpl.ListTriggers (source level), not in the handler.
func TestAPIHandler_HandleListTriggers_EmptyReturnsArrayNotNull(t *testing.T) {
	// Use a real TriggerManagerImpl with no triggers seeded — this is what exercises the
	// source-level fix in manager.go. If the fix is absent, ListTriggers returns a nil
	// slice and the JSON will contain "triggers": null.
	mgr := NewControllerTriggerManager(nil, nil)
	handler := NewAPIHandler(mgr)
	router := newTestTriggerRouter(handler)

	req, err := http.NewRequest("GET", "/triggers", nil)
	require.NoError(t, err)
	req = withTestTenant(req)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)

	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
	assert.Equal(t, json.RawMessage("[]"), raw["triggers"], "empty trigger list must be [] not null")
}

func TestAPIHandler_SendErrorResponse(t *testing.T) {
	handler := NewAPIHandler(newRealTriggerManager())

	tests := []struct {
		name           string
		statusCode     int
		message        string
		err            error
		expectedStatus int
		expectedError  string
	}{
		{
			name:           "bad request error",
			statusCode:     http.StatusBadRequest,
			message:        "Invalid input",
			err:            fmt.Errorf("validation failed"),
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid input",
		},
		{
			name:           "internal server error",
			statusCode:     http.StatusInternalServerError,
			message:        "Internal error",
			err:            fmt.Errorf("database connection failed"),
			expectedStatus: http.StatusInternalServerError,
			expectedError:  "Internal error",
		},
		{
			name:           "not found error",
			statusCode:     http.StatusNotFound,
			message:        "Resource not found",
			err:            fmt.Errorf("trigger not found"),
			expectedStatus: http.StatusNotFound,
			expectedError:  "Resource not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr := httptest.NewRecorder()

			handler.sendErrorResponse(rr, tt.statusCode, tt.message, tt.err)

			assert.Equal(t, tt.expectedStatus, rr.Code)
			assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))

			var errorResponse map[string]interface{}
			err := json.Unmarshal(rr.Body.Bytes(), &errorResponse)
			require.NoError(t, err)

			assert.Contains(t, errorResponse["error"], tt.expectedError)
			assert.NotEmpty(t, errorResponse["timestamp"])
		})
	}
}

// mustJSON marshals v to JSON, failing the test on error.
func mustJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// TestAPIHandler_TriggerResponsesCarryNoFireHistory: PUT, POST and GET answer without
// recent_fires even when the stored trigger holds a history and the body sent one.
func TestAPIHandler_TriggerResponsesCarryNoFireHistory(t *testing.T) {
	mgr := newRealTriggerManager()
	router := newTestTriggerRouter(NewAPIHandler(mgr))
	send := func(method, path, body string) map[string]interface{} {
		req, err := http.NewRequest(method, path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, withTestTenant(req))
		require.Contains(t, []int{http.StatusOK, http.StatusCreated}, rr.Code, rr.Body.String())
		assert.NotContains(t, rr.Body.String(), "recent_fires", method+" "+path)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
		return out
	}
	forged := `"recent_fires":[{"at":"2030-01-01T00:00:00Z","outcome":"started"}]`
	send("POST", "/triggers", `{"id":"h-1","name":"h","type":"manual","workflow_name":"wf",`+forged+`}`)
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "h-1", FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Runs: []FireRun{{Tenant: testTenantID, ExecutionID: "x"}}}, nil))
	send("PUT", "/triggers/h-1", `{"id":"h-1","name":"h2","type":"manual","workflow_name":"wf",`+forged+`}`)
	send("GET", "/triggers/h-1", "")
	send("GET", "/triggers", "")
	got, err := mgr.GetTriggerExecutions(context.WithValue(context.Background(), ctxkeys.TenantID, testTenantID), "h-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "x", got[0].WorkflowExecutionID)
}

// The log line about an execution body that does not decode has nothing of the body, which
// is the input of the run. A run now with no body has no input, which is no reason to log.
func TestAPIHandler_LogsNoExecutionInput(t *testing.T) {
	for name, tc := range map[string]struct {
		body   string
		logged bool
	}{
		"not JSON":   {`{"n":48215577e999}`, true},
		"cut short":  {`{"n":48215577`, true},
		"empty":      {"", false},
		"only space": {" \n", false},
		"an object":  {`{"n":48215577}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			logDir := captureAPILog(t)
			router := newTestTriggerRouter(NewAPIHandler(newRealTriggerManager()))
			req := withTestTenant(httptest.NewRequest(http.MethodPost, "/triggers/test-id/execute", strings.NewReader(tc.body)))
			answer := httptest.NewRecorder()
			router.ServeHTTP(answer, req)
			assert.Equal(t, http.StatusNotFound, answer.Code, "the body did not stop the request")

			require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))
			logged := false
			for _, entry := range readAPILogEntries(t, logDir) {
				logged = logged || entry["message"] == "Failed to decode execution data"
				assert.NotContains(t, fmt.Sprint(entry), "48215577")
			}
			assert.Equal(t, tc.logged, logged)
		})
	}
}
