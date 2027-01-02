// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	cpmemory "github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// controlPlaneFixture wires a real in-process control plane for server-wiring tests:
// a cpmemory.Provider in server mode (handed to the command publisher) plus one
// client-mode provider per steward, connected over a shared bus. Commands travel
// the same routing path a gRPC steward would take — server-side addressing,
// per-steward delivery, connection state — so a delivery observed here proves the
// command actually reached that steward rather than merely being handed to a fake.
type controlPlaneFixture struct {
	server *cpmemory.Provider

	// delivered receives the steward ID of every steward that received a command.
	delivered chan string
}

// newControlPlaneFixture starts a server-mode provider and a connected client for
// each steward ID, each recording received commands on the returned fixture.
func newControlPlaneFixture(t *testing.T, stewardIDs ...string) *controlPlaneFixture {
	t.Helper()
	ctx := context.Background()

	bus := cpmemory.NewBus()
	server := cpmemory.New(cpmemory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, server.Stop(stopCtx))
	})

	fx := &controlPlaneFixture{
		server:    server,
		delivered: make(chan string, len(stewardIDs)+1),
	}

	for _, id := range stewardIDs {
		id := id
		client := cpmemory.New(cpmemory.ModeClient)
		require.NoError(t, client.Initialize(ctx, map[string]interface{}{
			"bus":        bus,
			"steward_id": id,
		}))
		require.NoError(t, client.Start(ctx))
		require.NoError(t, client.SubscribeCommands(ctx, id, func(_ context.Context, _ *cpTypes.SignedCommand) error {
			select {
			case fx.delivered <- id:
			default:
			}
			return nil
		}))
		t.Cleanup(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, client.Stop(stopCtx))
		})
	}

	return fx
}

func setupTestServer(t *testing.T) *Server {
	return buildTestServer(t, true)
}

// setupTestServerWithoutRootTenant builds the setupTestServer server with an
// empty tenant store, so no root tenant resolves.
func setupTestServerWithoutRootTenant(t *testing.T) *Server {
	return buildTestServer(t, false)
}

func buildTestServer(t *testing.T, seedRoot bool) *Server {
	return buildTestServerWithConfig(t, seedRoot, nil)
}

// buildTestServerWithConfig is buildTestServer with mutate applied to the default
// configuration, when non-nil, before the server is built.
func buildTestServerWithConfig(t *testing.T, seedRoot bool, mutate func(*config.Config)) *Server {
	// Create test configuration
	cfg := testConfig(t)
	cfg.ExternalURL = "https://localhost:8080"   // Required; DefaultConfig leaves this empty
	cfg.Certificate.EnableCertManagement = false // Disable for testing
	if mutate != nil {
		mutate(cfg)
	}

	// Create test logger
	logger := logging.NewNoopLogger()

	// Initialize RBAC system with git storage
	storageManager := pkgtesting.SetupTestStorage(t)

	rbacManager := rbac.NewManagerWithStorage(
		storageManager.GetAuditStore(),
		storageManager.GetRBACStore(),
	)
	err := rbacManager.Initialize(context.Background())
	require.NoError(t, err)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rbacManager.Close(closeCtx)
	})

	// Initialize tenant management with durable storage (git-backed)
	tenantStore := tenant.NewStorageAdapter(storageManager.GetTenantStore())
	tenantManager := tenant.NewManager(tenantStore, rbacManager)
	if seedRoot {
		seedTestRootTenant(t, tenantManager)
	}
	testTenantStores.Store(tenantManager, tenantStore)

	// Create services
	controllerService := service.NewControllerService(logger)
	configService := service.NewConfigurationServiceV2(logger, storageManager, controllerService)
	rbacService := service.NewRBACService(rbacManager)

	// Create audit manager backed by the SQLite audit store
	auditMgr, err := audit.NewManager(storageManager.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })

	// Create REST API server
	server, err := New(
		cfg,
		logger,
		controllerService,
		configService,
		nil, // No cert provisioning for basic tests
		rbacService,
		nil, // No cert manager for basic tests
		tenantManager,
		rbacManager,
		nil,      // No system monitor for basic tests
		nil,      // No HA manager for basic tests
		nil,      // No registration token store for basic tests
		"",       // No signer cert serial for basic tests
		nil,      // No health collector for basic tests
		auditMgr, // Issue #775: registration audit events
		nil,      // No command publisher for basic tests
		nil,      // No push store for basic tests
		nil,      // No blob store for basic tests
		nil,      // Issue #4208: health alert manager
		nil,      // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	recordStorage(t, server, storageManager)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(closeCtx); err != nil {
			t.Errorf("server.Close: %v", err)
		}
	})

	return server
}

// setupRouteTestServer creates a lightweight test server for route-walking and
// route-dispatch tests that do not exercise permission checks.
//
// It deliberately skips rbacManager.Initialize() — loading the 32 default
// permissions plus default roles into SQLite adds latency that is irrelevant
// for tests that only verify routing. Under -race on a 2-vCPU CI runner those
// SQLite writes are the bottleneck (same wall that Issue #2591 documented for
// argon2id). Route tests require only that:
//
//	a) routes are registered (happens in setupRouter(), not Initialize), and
//	b) requirePermission returns 401 for unauthenticated requests, which it
//	   does as long as s.rbacService != nil — no permissions need to be loaded.
func setupRouteTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := testConfig(t)
	cfg.Certificate.EnableCertManagement = false
	logger := logging.NewNoopLogger()

	storageManager := pkgtesting.SetupTestStorage(t)

	rbacManager := rbac.NewManagerWithStorage(
		storageManager.GetAuditStore(),
		storageManager.GetRBACStore(),
	)
	// Do NOT call rbacManager.Initialize() here — route tests don't need
	// default permissions loaded; they only need a non-nil rbacManager so
	// requirePermission short-circuits with 401 (no principal in context).
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rbacManager.Close(closeCtx)
	})

	tenantStore := tenant.NewStorageAdapter(storageManager.GetTenantStore())
	tenantManager := tenant.NewManager(tenantStore, rbacManager)
	seedTestRootTenant(t, tenantManager)
	testTenantStores.Store(tenantManager, tenantStore)

	controllerService := service.NewControllerService(logger)
	configService := service.NewConfigurationServiceV2(logger, storageManager, controllerService)
	rbacService := service.NewRBACService(rbacManager)

	auditMgr, err := audit.NewManager(storageManager.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })

	server, err := New(
		cfg,
		logger,
		controllerService,
		configService,
		nil, // No cert provisioning for route tests
		rbacService,
		nil, // No cert manager for route tests
		tenantManager,
		rbacManager,
		nil, // No system monitor
		nil, // No HA manager
		nil, // No registration token store
		"",  // No signer cert serial
		nil, // No health collector
		auditMgr,
		nil, // No command publisher
		nil, // No push store
		nil, // No blob store
		nil, // Issue #4208: health alert manager
		nil, // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	recordStorage(t, server, storageManager)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(closeCtx); err != nil {
			t.Errorf("server.Close: %v", err)
		}
	})

	return server
}

// NewEphemeralTestKey creates a short-lived API key for test scenarios
func NewEphemeralTestKey(t *testing.T, server *Server, permissions []string, tenantID string, ttl time.Duration) string {
	t.Helper()

	// Generate ephemeral test key
	apiKey, err := server.generateEphemeralKey(
		"Test Key "+time.Now().Format("15:04:05.999"),
		permissions,
		ttl,
		tenantID,
	)
	require.NoError(t, err, "Failed to generate ephemeral test key")

	t.Cleanup(func() {
		// Clean up the key when test ends
		server.mu.Lock()
		delete(server.keyCache, apiKey.Key)
		server.mu.Unlock()
	})

	return apiKey.Key
}

// NewTestKey creates a 5-minute ephemeral API key for standard test scenarios
func NewTestKey(t *testing.T, server *Server, permissions []string) string {
	t.Helper()
	return NewEphemeralTestKey(t, server, permissions, "test-tenant", 5*time.Minute)
}

// NewJITTestKey creates a 1-hour ephemeral API key for JIT test scenarios
func NewJITTestKey(t *testing.T, server *Server, permissions []string) string {
	t.Helper()
	return NewEphemeralTestKey(t, server, permissions, "test-tenant", 1*time.Hour)
}

func TestHealthEndpoint(t *testing.T) {
	server := setupTestServer(t)

	// Create request
	req := httptest.NewRequest("GET", "/api/v1/health", nil)
	rec := httptest.NewRecorder()

	// Execute request
	server.router.ServeHTTP(rec, req)

	// Check response
	assert.Equal(t, http.StatusOK, rec.Code)

	var response APIResponse
	err := json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	// Check health status
	healthData, ok := response.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "healthy", healthData["status"])
	assert.NotContains(t, healthData, "services", "unauthenticated health must disclose status only")
	assert.NotContains(t, healthData, "version")
}

func TestAPIKeyAuthentication(t *testing.T) {
	server := setupTestServer(t)

	// Use ephemeral key for valid authentication tests (more secure)
	validAPIKey := NewTestKey(t, server, []string{"steward:list"})

	tests := []struct {
		name           string
		headers        map[string]string
		expectedStatus int
	}{
		{
			name:           "Valid API key in X-API-Key header",
			headers:        map[string]string{"X-API-Key": validAPIKey},
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Valid API key in Authorization header",
			headers:        map[string]string{"Authorization": "Bearer " + validAPIKey},
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Missing API key",
			headers:        map[string]string{},
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:           "Invalid API key",
			headers:        map[string]string{"X-API-Key": "invalid-key"},
			expectedStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/v1/stewards", nil)
			for key, value := range tt.headers {
				req.Header.Set(key, value)
			}
			rec := httptest.NewRecorder()

			server.router.ServeHTTP(rec, req)

			assert.Equal(t, tt.expectedStatus, rec.Code)
		})
	}
}

func TestListStewards(t *testing.T) {
	server := setupTestServer(t)

	// Use ephemeral key for steward list operations (more secure)
	stewardAPIKey := NewTestKey(t, server, []string{"steward:list"})

	t.Run("empty list", func(t *testing.T) {
		// Create request with authentication
		req := httptest.NewRequest("GET", "/api/v1/stewards", nil)
		req.Header.Set("X-API-Key", stewardAPIKey)
		rec := httptest.NewRecorder()

		// Execute request
		server.router.ServeHTTP(rec, req)

		// Check response
		assert.Equal(t, http.StatusOK, rec.Code)

		var response APIResponse
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		require.NoError(t, err)

		// Should return empty list initially
		stewards, ok := response.Data.([]interface{})
		require.True(t, ok)
		assert.Len(t, stewards, 0)
	})

	t.Run("list format validation", func(t *testing.T) {
		// Test that the endpoint returns proper format even with empty data
		req := httptest.NewRequest("GET", "/api/v1/stewards", nil)
		req.Header.Set("X-API-Key", stewardAPIKey)
		rec := httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Header().Get("Content-Type"), "application/json")

		// Validate response structure
		var response APIResponse
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		require.NoError(t, err)
		assert.NotNil(t, response.Data)
		assert.NotEmpty(t, response.Timestamp)
	})
}

func TestAPIKeyManagement(t *testing.T) {
	server := setupTestServer(t)

	// POST /api/v1/api-keys is Tier-3 (mTLS-only): use admin cert.
	createReq := APIKeyCreateRequest{
		Name:        "Test Key",
		Permissions: []string{"steward:read"},
		TenantID:    "test-tenant",
	}

	reqBody, err := json.Marshal(createReq)
	require.NoError(t, err)

	req := makeAdminRequestWithPresence(t, server, "POST", "/api/v1/api-keys", bytes.NewReader(reqBody), "api-key:create")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusCreated, rec.Code)

	var response APIResponse
	err = json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	// Check created key data
	keyData, ok := response.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "Test Key", keyData["name"])
	assert.Contains(t, keyData, "key") // Should include the actual key on creation
	assert.Contains(t, keyData, "id")

	// Test listing API keys (GET /api/v1/api-keys is Tier-1)
	listKey := NewTestKey(t, server, []string{"api-key:list"})
	req = httptest.NewRequest("GET", "/api/v1/api-keys", nil)
	req.Header.Set("X-API-Key", listKey)
	rec = httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	err = json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	// Should return list with at least the created key
	keys, ok := response.Data.([]interface{})
	require.True(t, ok)
	assert.GreaterOrEqual(t, len(keys), 1)
}

func TestCORSHeaders(t *testing.T) {
	t.Setenv("CFGMS_ALLOWED_ORIGINS", "https://app.example.com")
	server := setupTestServer(t)

	// H-AUTH-3: Test CORS with allowed origin (security audit finding)
	t.Run("allowed origin returns correct CORS headers", func(t *testing.T) {
		req := httptest.NewRequest("OPTIONS", "/api/v1/health", nil)
		req.Header.Set("Origin", "https://app.example.com")
		rec := httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "https://app.example.com", rec.Header().Get("Access-Control-Allow-Origin"))
		assert.Contains(t, rec.Header().Get("Access-Control-Allow-Methods"), "GET")
		assert.Contains(t, rec.Header().Get("Access-Control-Allow-Headers"), "X-API-Key")
		assert.Equal(t, "X-Total-Count, X-Stewards-Undecided, X-Stewards-Undecided-Tags",
			rec.Header().Get("Access-Control-Expose-Headers"))
	})

	// H-AUTH-3: Test CORS with disallowed origin (security audit finding)
	t.Run("disallowed origin is rejected", func(t *testing.T) {
		req := httptest.NewRequest("OPTIONS", "/api/v1/health", nil)
		req.Header.Set("Origin", "https://evil.com")
		rec := httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Methods"))
	})

	// H-AUTH-3: Test request without origin header
	t.Run("request without origin header", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/health", nil)
		// No Origin header
		rec := httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
	})
}

func corsPreflight(server *Server, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("OPTIONS", "/api/v1/health", nil)
	req.Header.Set("Origin", origin)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

func TestCORSDefaultsToSameOrigin(t *testing.T) {
	t.Setenv("CFGMS_ALLOWED_ORIGINS", "")
	t.Setenv("CFGMS_ALLOW_DEV_CORS_ORIGINS", "")
	server := setupTestServer(t)

	for _, origin := range []string{"http://localhost:3000", "http://localhost:3001", "http://localhost:9080", "https://evil.com"} {
		rec := corsPreflight(server, origin)
		assert.Equal(t, http.StatusForbidden, rec.Code, origin)
		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"), origin)
	}
}

func TestCORSConfiguredOriginsTrimmedAndExact(t *testing.T) {
	t.Setenv("CFGMS_ALLOWED_ORIGINS", " https://app.example.com , ")
	t.Setenv("CFGMS_ALLOW_DEV_CORS_ORIGINS", "")
	server := setupTestServer(t)

	rec := corsPreflight(server, "https://app.example.com")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "https://app.example.com", rec.Header().Get("Access-Control-Allow-Origin"))

	rec = corsPreflight(server, "https://app.example.com.evil.com")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
}

func TestCORSDevOptIn(t *testing.T) {
	t.Run("http localhost entry ignored without opt-in", func(t *testing.T) {
		t.Setenv("CFGMS_ALLOWED_ORIGINS", "http://localhost:3000,https://app.example.com")
		t.Setenv("CFGMS_ALLOW_DEV_CORS_ORIGINS", "")
		server := setupTestServer(t)

		rec := corsPreflight(server, "http://localhost:3000")
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
		assert.Equal(t, "https://app.example.com", corsPreflight(server, "https://app.example.com").Header().Get("Access-Control-Allow-Origin"))
	})

	t.Run("http localhost entry allowed with opt-in", func(t *testing.T) {
		t.Setenv("CFGMS_ALLOWED_ORIGINS", "http://localhost:3000, http://127.0.0.1:3001,http://[::1]:3002,http://evil.example.com")
		t.Setenv("CFGMS_ALLOW_DEV_CORS_ORIGINS", "true")
		server := setupTestServer(t)

		for _, o := range []string{"http://localhost:3000", "http://127.0.0.1:3001", "http://[::1]:3002"} {
			rec := corsPreflight(server, o)
			assert.Equal(t, http.StatusOK, rec.Code, o)
			assert.Equal(t, o, rec.Header().Get("Access-Control-Allow-Origin"), o)
		}
		rec := corsPreflight(server, "http://evil.example.com")
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
	})
}

func TestConfigurationValidation(t *testing.T) {
	server := setupTestServer(t)

	// Use ephemeral key for configuration validation (more secure)
	configAPIKey := NewTestKey(t, server, []string{"steward:validate-config"})

	// Test configuration validation
	validationReq := ConfigValidationRequest{
		Config: map[string]interface{}{
			"test_module": map[string]interface{}{
				"setting1": "value1",
				"setting2": 42,
			},
		},
		Version: "1.0.0",
	}

	reqBody, err := json.Marshal(validationReq)
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/stewards/test-steward/config/validate", bytes.NewReader(reqBody))
	req.Header.Set("X-API-Key", configAPIKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	// Should return validation result
	assert.Equal(t, http.StatusOK, rec.Code)

	var response APIResponse
	err = json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	// Check validation result structure
	validationData, ok := response.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Contains(t, validationData, "valid")
}

func TestErrorResponses(t *testing.T) {
	server := setupTestServer(t)

	// Test invalid JSON on POST /api/v1/api-keys (Tier-3: use admin cert to reach the handler).
	req := makeAdminRequestWithPresence(t, server, "POST", "/api/v1/api-keys", bytes.NewReader([]byte("invalid json")), "api-key:create")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)

	var errorResponse ErrorResponse
	err := json.Unmarshal(rec.Body.Bytes(), &errorResponse)
	require.NoError(t, err)
	assert.Equal(t, "INVALID_JSON", errorResponse.Error.Code)

	// Test not found on a Tier-1 endpoint (API key sufficient).
	stewardReadKey := NewTestKey(t, server, []string{"steward:read"})
	req = httptest.NewRequest("GET", "/api/v1/stewards/nonexistent", nil)
	req.Header.Set("X-API-Key", stewardReadKey)
	rec = httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestPermissionDenial specifically tests that insufficient permissions are correctly denied
func TestPermissionDenial(t *testing.T) {
	server := setupTestServer(t)

	tests := []struct {
		name           string
		endpoint       string
		method         string
		permissions    []string
		expectedStatus int
		expectedCode   string
		body           []byte
	}{
		{
			name:           "Insufficient permissions for steward list",
			endpoint:       "/api/v1/stewards",
			method:         "GET",
			permissions:    []string{"api-key:read"}, // Wrong permission
			expectedStatus: http.StatusForbidden,
			expectedCode:   "INSUFFICIENT_PERMISSIONS",
		},
		{
			// POST /api/v1/api-keys requires AssuranceStrong: API keys get INSUFFICIENT_PERMISSIONS
			// because they are Machine-assurance (Issue #2780 replaces MTLS_REQUIRED gate).
			name:           "API key cannot access strong-assurance endpoint (api-key creation)",
			endpoint:       "/api/v1/api-keys",
			method:         "POST",
			permissions:    []string{"steward:list"},
			expectedStatus: http.StatusForbidden,
			expectedCode:   "INSUFFICIENT_PERMISSIONS",
			body:           []byte(`{"name":"Test","permissions":["test"],"tenant_id":"test"}`),
		},
		{
			name:           "Insufficient permissions for config validation",
			endpoint:       "/api/v1/stewards/test/config/validate",
			method:         "POST",
			permissions:    []string{"steward:list"}, // Wrong permission
			expectedStatus: http.StatusForbidden,
			expectedCode:   "INSUFFICIENT_PERMISSIONS",
			body:           []byte(`{"config":{},"version":"1.0.0"}`),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			insufficientKey := NewTestKey(t, server, tt.permissions)

			var req *http.Request
			if tt.body != nil {
				req = httptest.NewRequest(tt.method, tt.endpoint, bytes.NewReader(tt.body))
				req.Header.Set("Content-Type", "application/json")
			} else {
				req = httptest.NewRequest(tt.method, tt.endpoint, nil)
			}
			req.Header.Set("X-API-Key", insufficientKey)
			rec := httptest.NewRecorder()

			server.router.ServeHTTP(rec, req)

			assert.Equal(t, tt.expectedStatus, rec.Code, "Should be denied for insufficient permissions")

			if rec.Code == http.StatusForbidden {
				var errorResponse ErrorResponse
				err := json.Unmarshal(rec.Body.Bytes(), &errorResponse)
				require.NoError(t, err)
				assert.Equal(t, tt.expectedCode, errorResponse.Error.Code)
			}
		})
	}
}

// TestActualAPIFunctionality tests that APIs work correctly with proper permissions (not just permission failures)
func TestActualAPIFunctionality(t *testing.T) {
	server := setupTestServer(t)

	t.Run("API Key CRUD operations work with proper permissions", func(t *testing.T) {
		// POST/DELETE /api/v1/api-keys are Tier-3 (mTLS-only): use admin cert.
		// GET /api/v1/api-keys and GET /api/v1/api-keys/{id} are Tier-1: API key suffices.
		// Issue #4334: handleGetAPIKey now enforces tenant containment, so the reader
		// key must share the created key's tenant — a cross-tenant read is exactly the
		// gap this story closes and must return 404, not the key's details.
		listReadKey := NewEphemeralTestKey(t, server, []string{"api-key:list", "api-key:read"}, "func-test-tenant", 5*time.Minute)

		// 1. Create a new API key (Tier-3: admin cert required).
		createReq := APIKeyCreateRequest{
			Name:        "Functional Test Key",
			Permissions: []string{"steward:list"},
			TenantID:    "func-test-tenant",
		}

		reqBody, err := json.Marshal(createReq)
		require.NoError(t, err)

		req := makeAdminRequestWithPresence(t, server, "POST", "/api/v1/api-keys", bytes.NewReader(reqBody), "api-key:create")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code, "API key creation should succeed with admin cert")

		var createResponse APIResponse
		err = json.Unmarshal(rec.Body.Bytes(), &createResponse)
		require.NoError(t, err)

		keyData, ok := createResponse.Data.(map[string]interface{})
		require.True(t, ok)
		createdKeyID := keyData["id"].(string)
		actualKey := keyData["key"].(string)

		// 2. Verify the created key actually works for its intended purpose.
		req = httptest.NewRequest("GET", "/api/v1/stewards", nil)
		req.Header.Set("X-API-Key", actualKey)
		rec = httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "New API key should work for steward:list")

		// 3. List API keys should include the created key (Tier-1).
		req = httptest.NewRequest("GET", "/api/v1/api-keys", nil)
		req.Header.Set("X-API-Key", listReadKey)
		rec = httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code, "Listing API keys should work")
		var listResponse APIResponse
		err = json.Unmarshal(rec.Body.Bytes(), &listResponse)
		require.NoError(t, err)

		keys, ok := listResponse.Data.([]interface{})
		require.True(t, ok)
		assert.GreaterOrEqual(t, len(keys), 1, "Should have at least one key")

		// 4. Get specific API key by ID (Tier-1).
		req = httptest.NewRequest("GET", "/api/v1/api-keys/"+createdKeyID, nil)
		req.Header.Set("X-API-Key", listReadKey)
		rec = httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code, "Get API key by ID should work")
		var getResponse APIResponse
		err = json.Unmarshal(rec.Body.Bytes(), &getResponse)
		require.NoError(t, err)

		keyDetails, ok := getResponse.Data.(map[string]interface{})
		require.True(t, ok)
		assert.Equal(t, "Functional Test Key", keyDetails["name"])

		// 5. Delete the API key (Tier-3: admin cert required).
		req = makeAdminRequest(t, "DELETE", "/api/v1/api-keys/"+createdKeyID, nil)
		rec = httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code, "API key deletion should work with admin cert")

		// 6. Verify deleted key no longer works.
		req = httptest.NewRequest("GET", "/api/v1/stewards", nil)
		req.Header.Set("X-API-Key", actualKey)
		rec = httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Deleted API key should no longer work")
	})

	t.Run("Configuration validation works with proper permissions", func(t *testing.T) {
		configKey := NewTestKey(t, server, []string{"steward:validate-config"})

		validationReq := ConfigValidationRequest{
			Config: map[string]interface{}{
				"file": map[string]interface{}{
					"path":    "/tmp/test.txt",
					"content": "test content",
					"mode":    "0644",
				},
			},
			Version: "1.0.0",
		}

		reqBody, err := json.Marshal(validationReq)
		require.NoError(t, err)

		req := httptest.NewRequest("POST", "/api/v1/stewards/test-steward/config/validate", bytes.NewReader(reqBody))
		req.Header.Set("X-API-Key", configKey)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()

		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code, "Config validation should work with proper permissions")

		var response APIResponse
		err = json.Unmarshal(rec.Body.Bytes(), &response)
		require.NoError(t, err)

		validationData, ok := response.Data.(map[string]interface{})
		require.True(t, ok)
		assert.Contains(t, validationData, "valid", "Validation response should contain 'valid' field")
	})

	t.Run("Cross-permission functionality isolation", func(t *testing.T) {
		// Create key with only steward:list permission
		stewardKey := NewTestKey(t, server, []string{"steward:list"})

		// Should work for steward endpoints
		req := httptest.NewRequest("GET", "/api/v1/stewards", nil)
		req.Header.Set("X-API-Key", stewardKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "Steward key should work for steward endpoints")

		// Should be denied for API key endpoints (different permission)
		req = httptest.NewRequest("GET", "/api/v1/api-keys", nil)
		req.Header.Set("X-API-Key", stewardKey)
		rec = httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, "Steward key should be denied for API key endpoints")
	})
}

func TestResponseFormat(t *testing.T) {
	server := setupTestServer(t)

	// Test health endpoint response format
	req := httptest.NewRequest("GET", "/api/v1/health", nil)
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var response APIResponse
	err := json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	// Check response structure
	assert.NotNil(t, response.Data)
	assert.False(t, response.Timestamp.IsZero())
}

func TestAPIKeyExpiration(t *testing.T) {
	server := setupTestServer(t)

	// Create an expired API key
	expiredTime := time.Now().Add(-1 * time.Hour)
	expiredKey := &APIKey{
		ID:          "expired-key",
		Key:         "expired-test-key",
		Name:        "Expired Key",
		Permissions: []string{"test"},
		CreatedAt:   time.Now().Add(-2 * time.Hour),
		ExpiresAt:   &expiredTime,
		TenantID:    "test",
	}

	server.mu.Lock()
	server.keyCache[expiredKey.Key] = expiredKey
	server.mu.Unlock()

	// Try to use expired key
	req := httptest.NewRequest("GET", "/api/v1/stewards", nil)
	req.Header.Set("X-API-Key", expiredKey.Key)
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	var errorResponse ErrorResponse
	err := json.Unmarshal(rec.Body.Bytes(), &errorResponse)
	require.NoError(t, err)
	assert.Equal(t, "EXPIRED_API_KEY", errorResponse.Error.Code)
}

func TestEphemeralAPIKeys(t *testing.T) {
	server := setupTestServer(t)

	t.Run("create ephemeral key with TTL", func(t *testing.T) {
		permissions := []string{"steward:list"} // Correct permission for /api/v1/stewards endpoint

		// Create ephemeral key with 1 minute TTL
		ephemeralKey := NewEphemeralTestKey(t, server, permissions, "test-tenant", 1*time.Minute)

		// Verify key works immediately
		req := httptest.NewRequest("GET", "/api/v1/stewards", nil)
		req.Header.Set("X-API-Key", ephemeralKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "Ephemeral key should work immediately")

		// Verify key has expiration set
		server.mu.RLock()
		keyInfo, exists := server.keyCache[ephemeralKey]
		server.mu.RUnlock()

		require.True(t, exists, "Ephemeral key should exist")
		require.NotNil(t, keyInfo.ExpiresAt, "Ephemeral key should have expiration")
		assert.True(t, keyInfo.ExpiresAt.After(time.Now()), "Key should not be expired yet")
		assert.True(t, keyInfo.ExpiresAt.Before(time.Now().Add(2*time.Minute)), "Key should expire within TTL")
	})

	t.Run("test key convenience function", func(t *testing.T) {
		permissions := []string{"api-key:list"} // Correct permission for /api/v1/api-keys endpoint

		// Use convenience function for 5-minute test key
		testKey := NewTestKey(t, server, permissions)

		// Verify it works
		req := httptest.NewRequest("GET", "/api/v1/api-keys", nil)
		req.Header.Set("X-API-Key", testKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "Test key should work")
	})

	t.Run("JIT key convenience function", func(t *testing.T) {
		permissions := []string{"steward:read"}

		// Use convenience function for 1-hour JIT key
		jitKey := NewJITTestKey(t, server, permissions)

		// Verify key has 1-hour TTL
		server.mu.RLock()
		keyInfo, exists := server.keyCache[jitKey]
		server.mu.RUnlock()

		require.True(t, exists, "JIT key should exist")
		require.NotNil(t, keyInfo.ExpiresAt, "JIT key should have expiration")

		// Should expire in approximately 1 hour (within 10 seconds tolerance for CI)
		expectedExpiry := time.Now().Add(1 * time.Hour)
		assert.WithinDuration(t, expectedExpiry, *keyInfo.ExpiresAt, 10*time.Second)

		// Verify the JIT key actually grants access to an authorized endpoint
		req := httptest.NewRequest("GET", "/api/v1/stewards/test-steward-id", nil)
		req.Header.Set("X-API-Key", jitKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		// 404 means auth passed and the endpoint was reached (no steward with that ID exists)
		assert.NotEqual(t, http.StatusUnauthorized, rec.Code, "JIT key must authenticate the request")
		assert.NotEqual(t, http.StatusForbidden, rec.Code, "JIT key must have steward:read permission")
	})

	t.Run("automatic cleanup removes expired keys", func(t *testing.T) {
		// Create a key then backdate its expiry so cleanup runs without sleeping
		ephemeralKey := NewEphemeralTestKey(t, server, []string{"test"}, "test", time.Hour)

		// Verify key exists
		server.mu.RLock()
		_, exists := server.keyCache[ephemeralKey]
		server.mu.RUnlock()
		require.True(t, exists, "Key should exist initially")

		// Backdate the expiry to the past so cleanupExpiredAPIKeys treats it as expired
		pastTime := time.Now().Add(-time.Hour)
		server.mu.Lock()
		server.keyCache[ephemeralKey].ExpiresAt = &pastTime
		server.mu.Unlock()

		// Manually trigger cleanup (normally happens every 10 minutes)
		server.cleanupExpiredAPIKeys()

		// Verify key is cleaned up
		server.mu.RLock()
		_, exists = server.keyCache[ephemeralKey]
		server.mu.RUnlock()
		assert.False(t, exists, "Expired key should be cleaned up")
	})

	t.Run("helper functions generate different keys", func(t *testing.T) {
		permissions := []string{"test"}

		// Generate multiple keys
		key1 := NewTestKey(t, server, permissions)
		key2 := NewTestKey(t, server, permissions)
		key3 := NewJITTestKey(t, server, permissions)

		// All keys should be different
		assert.NotEqual(t, key1, key2, "Each test key should be unique")
		assert.NotEqual(t, key1, key3, "Test and JIT keys should be different")
		assert.NotEqual(t, key2, key3, "Each key should be unique")

		// All should work
		for i, key := range []string{key1, key2, key3} {
			req := httptest.NewRequest("GET", "/api/v1/health", nil)
			req.Header.Set("X-API-Key", key)
			rec := httptest.NewRecorder()
			server.router.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code, "Key %d should work", i+1)
		}
	})
}

// setupTestServerWithLogger creates a test server using the provided logger.
// Use this when you need to capture log output for assertions.
func setupTestServerWithLogger(t *testing.T, logger logging.Logger) *Server {
	cfg := testConfig(t)
	cfg.Certificate.EnableCertManagement = false

	storageManager := pkgtesting.SetupTestStorage(t)

	rbacManager := rbac.NewManagerWithStorage(
		storageManager.GetAuditStore(),
		storageManager.GetRBACStore(),
	)
	err := rbacManager.Initialize(context.Background())
	require.NoError(t, err)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rbacManager.Close(closeCtx)
	})

	tenantStore := tenant.NewStorageAdapter(storageManager.GetTenantStore())
	tenantManager := tenant.NewManager(tenantStore, rbacManager)
	seedTestRootTenant(t, tenantManager)
	testTenantStores.Store(tenantManager, tenantStore)

	controllerService := service.NewControllerService(logger)
	configService := service.NewConfigurationServiceV2(logger, storageManager, controllerService)
	rbacService := service.NewRBACService(rbacManager)

	auditMgr, err := audit.NewManager(storageManager.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })

	server, err := New(
		cfg, logger, controllerService, configService,
		nil, rbacService, nil, tenantManager, rbacManager,
		nil, nil, nil, "", nil, auditMgr,
		nil, // No command publisher for basic tests
		nil, // No push store for basic tests
		nil, // No blob store for basic tests
		nil, // Issue #4208: health alert manager
		nil, // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	recordStorage(t, server, storageManager)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(closeCtx); err != nil {
			t.Errorf("server.Close: %v", err)
		}
	})

	return server
}

// TestTestEndpointAuthGate verifies that runtime environment variables cannot
// re-enable an authentication bypass in a production build. Test-only routes
// are compile-time isolated behind the cfgms_test_endpoints build tag.
func TestTestEndpointAuthGate(t *testing.T) {
	t.Run("default behavior enforces auth when env var is unset", func(t *testing.T) {
		server := setupTestServer(t)

		// Wrap a test handler with authenticationMiddleware
		handlerCalled := false
		testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
			w.WriteHeader(http.StatusOK)
		})
		wrappedHandler := server.authenticationMiddleware(testHandler)

		// PUT /api/v1/test/stewards/{id}/config — no API key, env var unset
		req := httptest.NewRequest("PUT", "/api/v1/test/stewards/test-steward-1/config", nil)
		rec := httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Should require auth when env var is unset")
		assert.False(t, handlerCalled, "Handler should not be called without authentication")

		// POST /api/v1/test/stewards/{id}/quic/connect — no API key, env var unset
		handlerCalled = false
		req = httptest.NewRequest("POST", "/api/v1/test/stewards/test-steward-1/quic/connect", nil)
		rec = httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Should require auth for QUIC endpoint when env var is unset")
		assert.False(t, handlerCalled, "Handler should not be called without authentication")

		// PUT /api/v1/test/stewards/{id}/status — Issue #2098: env var unset → auth required
		handlerCalled = false
		req = httptest.NewRequest("PUT", "/api/v1/test/stewards/test-steward-1/status", nil)
		rec = httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Should require auth for status endpoint when env var is unset")
		assert.False(t, handlerCalled, "Handler should not be called without authentication")

		// GET /api/v1/test/audit/count — Issue #2098: env var unset → auth required
		handlerCalled = false
		req = httptest.NewRequest("GET", "/api/v1/test/audit/count", nil)
		rec = httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Should require auth for audit count endpoint when env var is unset")
		assert.False(t, handlerCalled, "Handler should not be called without authentication")
	})

	t.Run("environment variable cannot enable bypass", func(t *testing.T) {
		server := setupTestServer(t)

		t.Setenv("CFGMS_ENABLE_TEST_ENDPOINTS", "true")

		handlerCalled := false
		testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
			w.WriteHeader(http.StatusOK)
		})
		wrappedHandler := server.authenticationMiddleware(testHandler)

		// Test-looking paths still traverse ordinary authentication middleware.
		req := httptest.NewRequest("PUT", "/api/v1/test/stewards/test-steward-1/config", nil)
		rec := httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Environment variable must not bypass auth")
		assert.False(t, handlerCalled, "Handler must not be called without authentication")

		// POST /api/v1/test/stewards/{id}/quic/connect — should bypass auth
		handlerCalled = false
		req = httptest.NewRequest("POST", "/api/v1/test/stewards/test-steward-1/quic/connect", nil)
		rec = httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Environment variable must not bypass auth")
		assert.False(t, handlerCalled, "Handler must not be called without authentication")

		// PUT /api/v1/test/stewards/{id}/status — Issue #2098: should bypass auth
		handlerCalled = false
		req = httptest.NewRequest("PUT", "/api/v1/test/stewards/test-steward-1/status", nil)
		rec = httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Environment variable must not bypass auth")
		assert.False(t, handlerCalled, "Handler must not be called without authentication")

		// GET /api/v1/test/audit/count — Issue #2098: should bypass auth
		handlerCalled = false
		req = httptest.NewRequest("GET", "/api/v1/test/audit/count", nil)
		rec = httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Environment variable must not bypass auth")
		assert.False(t, handlerCalled, "Handler must not be called without authentication")
	})

	t.Run("non-test endpoints still require auth when env var is set", func(t *testing.T) {
		server := setupTestServer(t)

		t.Setenv("CFGMS_ENABLE_TEST_ENDPOINTS", "true")

		handlerCalled := false
		testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
			w.WriteHeader(http.StatusOK)
		})
		wrappedHandler := server.authenticationMiddleware(testHandler)

		// Regular endpoint — should still require auth even with env var set
		req := httptest.NewRequest("GET", "/api/v1/stewards", nil)
		rec := httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Non-test endpoints must still require auth")
		assert.False(t, handlerCalled, "Handler should not be called for unauthenticated non-test request")
	})

	t.Run("wrong HTTP method does not bypass even with env var set", func(t *testing.T) {
		server := setupTestServer(t)

		t.Setenv("CFGMS_ENABLE_TEST_ENDPOINTS", "true")

		handlerCalled := false
		testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
			w.WriteHeader(http.StatusOK)
		})
		wrappedHandler := server.authenticationMiddleware(testHandler)

		// GET on the config test endpoint — should NOT bypass (only PUT is allowed)
		req := httptest.NewRequest("GET", "/api/v1/test/stewards/test-steward-1/config", nil)
		rec := httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "GET on config test endpoint should not bypass auth")
		assert.False(t, handlerCalled, "Handler should not be called for wrong HTTP method")

		// GET on the QUIC test endpoint — should NOT bypass (only POST is allowed)
		handlerCalled = false
		req = httptest.NewRequest("GET", "/api/v1/test/stewards/test-steward-1/quic/connect", nil)
		rec = httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "GET on QUIC test endpoint should not bypass auth")
		assert.False(t, handlerCalled, "Handler should not be called for wrong HTTP method")
	})

	t.Run("env var value must be exactly true", func(t *testing.T) {
		server := setupTestServer(t)

		// Set to something other than "true"
		t.Setenv("CFGMS_ENABLE_TEST_ENDPOINTS", "yes")

		handlerCalled := false
		testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
			w.WriteHeader(http.StatusOK)
		})
		wrappedHandler := server.authenticationMiddleware(testHandler)

		req := httptest.NewRequest("PUT", "/api/v1/test/stewards/test-steward-1/config", nil)
		rec := httptest.NewRecorder()
		wrappedHandler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code, "Env var value 'yes' should not bypass auth")
		assert.False(t, handlerCalled, "Handler should not be called with non-exact env var value")
	})
}

// TestTenantContextPropagation verifies that tenant ID set by the auth middleware flows
// through to the config handler and is used for config storage (not silently falling back
// to "default"). This is a regression test for the context key type mismatch fixed in
// Issue #430: auth middleware used typed contextKey("tenant_id") while handlers used
// plain string "tenant-id" — so context.Value() always returned nil before the fix.
func TestTenantContextPropagation(t *testing.T) {
	server := setupTestServer(t)

	// Create an API key for a specific tenant (not the default "test-tenant").
	// NewEphemeralTestKey stores the key with this tenantID in the server's in-memory
	// key map, so when the auth middleware validates the key it will read TenantID = "acme-corp"
	// and store it under ctxkeys.TenantID in the request context.
	configWriteKey := NewEphemeralTestKey(t, server, []string{"steward:write-config"}, "acme-corp", 5*time.Minute)

	// Build a minimal valid StewardConfig that passes ValidateConfiguration.
	configBody := []byte(`{
		"steward": {
			"id": "test-steward-1",
			"mode": "standalone",
			"logging": {"level": "info"}
		},
		"resources": []
	}`)

	req := httptest.NewRequest("PUT", "/api/v1/stewards/test-steward-1/config", bytes.NewReader(configBody))
	req.Header.Set("X-API-Key", configWriteKey)
	req.Header.Set("Content-Type", "application/json")
	req = withVars(req, map[string]string{"id": "test-steward-1"})
	rec := httptest.NewRecorder()

	// Exercise authenticationMiddleware directly (not the full router) so this
	// regression test stays focused on context propagation. Issue #3792 gates
	// steward:write-config at AssuranceStrong via requirePermission, which an
	// API-key principal (AssuranceMachine) can never satisfy — routing through
	// the full router would 403 here for an unrelated reason.
	handler := server.authenticationMiddleware(http.HandlerFunc(server.handleUpdateStewardConfig))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "Config write should succeed; body: %s", rec.Body.String())

	var response APIResponse
	err := json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	data, ok := response.Data.(map[string]interface{})
	require.True(t, ok, "Response data should be a map")

	// The tenant_id in the response must match the key's tenant, not "default".
	// Before the fix the handler extracted via plain string "tenant-id" which never
	// matched the typed contextKey set by the middleware, so tenantID was always "default".
	assert.Equal(t, "acme-corp", data["tenant_id"],
		"tenant_id in response should reflect the authenticated API key's tenant, not 'default'")
	assert.Equal(t, "test-steward-1", data["steward_id"])
}

// TestAPIServerStartStop verifies that a standalone api.Server created via api.New() can
// start and stop cleanly. This exercises the same lifecycle path used by server.Server
// (Issue #778): after removing the duplicate api.New() from controller.go, server.Server
// is the sole owner of the api.Server instance and its Start/Stop lifecycle.
func TestAPIServerStartStop(t *testing.T) {
	// Use an ephemeral HTTPS port so the test never conflicts with other tests or processes.
	t.Setenv("CFGMS_HTTP_LISTEN_ADDR", "127.0.0.1:0")

	server := setupTestServer(t)
	server.SetMetricsListener(bindLoopbackListener(t))
	server.cfg.Certificate.EnableCertManagement = true
	server.certManager = newTLSTestCertManager(t)

	err := server.Start()
	require.NoError(t, err, "api.Server.Start() must return no error")
	// A request that waits for the end of a pause of changes (PauseChanges) is answered.
	assert.Greater(t, server.httpServer.WriteTimeout, 2*changePauseWait)
	assert.Greater(t, server.metricsHTTPServer.WriteTimeout, 2*changePauseWait)

	// Stop() calls http.Server.Shutdown() which drains in-flight requests and returns
	// cleanly even if ListenAndServe hasn't bound yet — no sleep required.
	err = server.Stop()
	assert.NoError(t, err, "api.Server.Stop() must return no error")
}

// bindLoopbackListener binds a loopback listener on an OS-assigned port and
// returns it still open. Handing it to Server.SetMetricsListener (or the Raft /
// delivery equivalents) keeps the port held until Start, so no other process can
// take it between reservation and use. Start owns the listener once it succeeds;
// the cleanup only closes it if the test never reached that point.
func bindLoopbackListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// TestAPIServerStart_ConcurrentServersNeverCollide starts several servers at
// once in one process, each handed pre-bound listeners. Because the ports are
// held from bind until Start, no pair can collide. A reserve-then-release helper
// fails the equivalent forced collision (see the pre-bind subtest).
func TestAPIServerStart_ConcurrentServersNeverCollide(t *testing.T) {
	t.Setenv("CFGMS_HTTP_LISTEN_ADDR", "127.0.0.1:0")
	certMgr := newTLSTestCertManager(t)

	t.Run("injected listeners start concurrently", func(t *testing.T) {
		const n = 4
		servers := make([]*Server, n)
		addrs := make(map[string]bool)
		for i := range servers {
			srv := setupTestServer(t)
			srv.cfg.Certificate.EnableCertManagement = true
			srv.certManager = certMgr
			l := bindLoopbackListener(t)
			addrs[l.Addr().String()] = true
			srv.SetMetricsListener(l)
			servers[i] = srv
		}
		require.Len(t, addrs, n, "each server must hold a distinct metrics port")

		errs := make(chan error, n)
		for _, srv := range servers {
			go func(srv *Server) { errs <- srv.Start() }(srv)
		}
		for range servers {
			require.NoError(t, <-errs)
		}
		for _, srv := range servers {
			assert.NoError(t, srv.Stop())
		}
	})

	t.Run("a released port can be taken before Start", func(t *testing.T) {
		// Models the old reserve-then-release helper: the port is freed, another
		// process binds it, and Start then fails. An injected listener cannot
		// lose this race because the port is never released.
		released, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := released.Addr().String()
		require.NoError(t, released.Close())
		thief, err := net.Listen("tcp", addr)
		require.NoError(t, err)
		defer func() { _ = thief.Close() }()

		srv := setupTestServer(t)
		srv.cfg.Certificate.EnableCertManagement = true
		srv.certManager = certMgr
		srv.cfg.MetricsListenAddr = addr
		require.ErrorContains(t, srv.Start(), "bind private metrics listener")

		held := bindLoopbackListener(t)
		_, err = net.Listen("tcp", held.Addr().String())
		require.Error(t, err, "a held listener's port cannot be taken by another binder")
	})
}

func TestAPIServerStart_RejectsInjectedNonPrivateListener(t *testing.T) {
	t.Setenv("CFGMS_HTTP_LISTEN_ADDR", "127.0.0.1:0")
	l, err := net.Listen("tcp", "0.0.0.0:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()

	srv := setupTestServer(t)
	srv.SetMetricsListener(l)

	require.ErrorContains(t, srv.Start(), "invalid private metrics listener")
	assert.Nil(t, srv.httpServer)
}

func TestAPIServerStart_FailsClosedWithoutPrivateMetricsListener(t *testing.T) {
	server := setupTestServer(t)
	server.cfg.MetricsListenAddr = ""

	err := server.Start()

	require.ErrorContains(t, err, "invalid private metrics listener")
	assert.Nil(t, server.httpServer, "public API must not bind when private metrics configuration is missing")
	assert.Nil(t, server.metricsHTTPServer, "metrics server must not bind with missing configuration")
}

func TestAPIServerStart_RejectsUnsafePrivateMetricsListener(t *testing.T) {
	server := setupTestServer(t)
	server.cfg.MetricsListenAddr = "0.0.0.0:9090"

	err := server.Start()

	require.ErrorContains(t, err, "invalid private metrics listener")
	assert.Nil(t, server.httpServer, "public API must not bind when metrics configuration is unsafe")
	assert.Nil(t, server.metricsHTTPServer, "metrics server must not bind to an unsafe address")
}

// TestAPIServerStart_FailsClosedWithoutTLS guards against the former plaintext
// fallback: a missing certificate manager and absent legacy files must prevent
// startup instead of calling ListenAndServe.
func TestAPIServerStart_FailsClosedWithoutTLS(t *testing.T) {
	t.Setenv("CFGMS_HTTP_LISTEN_ADDR", "127.0.0.1:0")
	server := setupTestServer(t)
	server.cfg.MetricsListenAddr = "127.0.0.1:9090"
	server.cfg.CertPath = t.TempDir()

	err := server.Start()
	require.ErrorContains(t, err, "refusing to start public API without valid TLS")
	assert.Nil(t, server.httpServer, "no HTTP server may be published after TLS preflight fails")
}

func TestAPIServerStart_RejectsCertificateHostnameMismatch(t *testing.T) {
	t.Setenv("CFGMS_HTTP_LISTEN_ADDR", "127.0.0.1:0")
	server := setupTestServer(t)
	server.cfg.MetricsListenAddr = "127.0.0.1:9090"
	server.cfg.Certificate.EnableCertManagement = true
	server.cfg.ExternalURL = "https://wrong-host.example:8080"
	server.certManager = newTLSTestCertManager(t)

	err := server.Start()
	require.ErrorContains(t, err, "does not match external_url hostname")
	assert.Nil(t, server.httpServer, "identity mismatch must fail before listener publication")
}

// TestServerClose_Idempotent verifies the Close contract: calling Close more than once
// must not panic and must return nil on every call (Issue #862).
func TestServerClose_Idempotent(t *testing.T) {
	server := setupTestServer(t)
	ctx := context.Background()

	err := server.Close(ctx)
	assert.NoError(t, err, "first Close must succeed")

	// Second call must be a no-op: no panic, no error.
	err = server.Close(ctx)
	assert.NoError(t, err, "second Close must be idempotent and return nil")

	// Third call via Stop (which delegates to Close) must also be safe.
	err = server.Stop()
	assert.NoError(t, err, "Stop after Close must be idempotent")
}

// TestServerClose_CancelledContext verifies that Close with an already-cancelled
// context does not panic and returns a wrapped context.Canceled error or nil
// (non-deterministic: the cleanup goroutine may exit before the select checks ctx.Done).
// What matters is that the server is safely stopped in either case (Issue #862).
func TestServerClose_CancelledContext(t *testing.T) {
	server := setupTestServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately before calling Close

	err := server.Close(ctx)
	// Either nil (goroutine exited via stopCleanup before ctx.Done) or context.Canceled.
	if err != nil {
		assert.ErrorIs(t, err, context.Canceled,
			"non-nil error must wrap context.Canceled, got: %v", err)
	}

	// Server must be fully stopped regardless of which select arm won.
	// A subsequent close with a valid context must be a no-op.
	err2 := server.Close(context.Background())
	assert.NoError(t, err2, "subsequent Close after cancelled-context Close must be idempotent")
}

// TestTenantContextKeyType verifies that ctxkeys.TenantID can be retrieved from a context
// that was populated using the same key — confirming the type identity that was broken before.
func TestTenantContextKeyType(t *testing.T) {
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, "acme-corp")

	val, ok := ctx.Value(ctxkeys.TenantID).(string)
	assert.True(t, ok, "ctxkeys.TenantID should be retrievable with the same typed key")
	assert.Equal(t, "acme-corp", val)

	// Plain string "tenant_id" must NOT match the typed key — this confirms the
	// type-safe key prevents silent collisions with untyped string keys.
	plainVal := ctx.Value("tenant_id")
	assert.Nil(t, plainVal, "plain string 'tenant_id' must not match the typed ctxkeys.TenantID")

	// Old hyphenated string "tenant-id" must also not match.
	oldVal := ctx.Value("tenant-id")
	assert.Nil(t, oldVal, "old plain string 'tenant-id' must not match the typed ctxkeys.TenantID")
}

// TestServer_CertificateRevoke_RouteRegisteredAndGated confirms that POST
// /api/v1/certificates/{serial}/revoke is registered and gated at AssuranceStrong
// (Issue #3129). A Machine-assurance API key holding certificate:revoke receives
// 403, not 404 — proving the route exists and the assurance gate fires correctly.
func TestServer_CertificateRevoke_RouteRegisteredAndGated(t *testing.T) {
	server := setupTestServer(t)

	revokeKey := NewTestKey(t, server, []string{"certificate:revoke"})

	req := httptest.NewRequest("POST", "/api/v1/certificates/12345678901234567890/revoke", nil)
	req.Header.Set("X-API-Key", revokeKey)
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"AssuranceStrong-gated route must reject Machine-assurance API key with 403, not 404")
}

// TestServer_SetWorkflowHandler_PropagatesFleetQuery verifies that SetWorkflowHandler
// propagates the server's fleet query to the workflow handler (Issue #609).
// This exercises the integration path: server.fleetQuery → handler.fleetQuery.
// ADR-031 Decision 3, Issue #3764: SetWorkflowHandler now propagates the single
// cluster-safe-by-construction fleetQuery (retires the Issue #3495 clusterFleetQuery
// split) so the workflow handler sees fleet-wide steward data.
func TestServer_SetWorkflowHandler_PropagatesFleetQuery(t *testing.T) {
	server := setupTestServer(t)
	// server.fleetQuery is always set by New() via fleet.NewMemoryQuery.
	require.NotNil(t, server.fleetQuery, "server must have a fleet query after New()")

	handler := NewWorkflowHandler(nil, nil, nil, logging.NewNoopLogger())
	assert.Nil(t, handler.fleetQuery, "handler fleetQuery must be nil before SetWorkflowHandler")

	server.SetWorkflowHandler(handler)

	assert.Equal(t, server.fleetQuery, handler.fleetQuery,
		"SetWorkflowHandler must propagate the fleet query to the handler")
}

// TestServer_SetWorkflowHandler_NilHandler_NoopSafe verifies that passing nil to
// SetWorkflowHandler does not panic (defensive guard on the propagation branch).
func TestServer_SetWorkflowHandler_NilHandler_NoopSafe(t *testing.T) {
	server := setupTestServer(t)
	assert.NotPanics(t, func() {
		server.SetWorkflowHandler(nil)
	}, "SetWorkflowHandler(nil) must not panic")
	assert.Nil(t, server.workflowHandler, "workflowHandler must be nil after SetWorkflowHandler(nil)")
}

// TestServer_MonitoringStubRoutesDeregistered verifies that the 6 synthetic-data
// monitoring routes have been removed and return 404 rather than 200 with fabricated data.
func TestServer_MonitoringStubRoutesDeregistered(t *testing.T) {
	server := setupTestServer(t)

	// Create a key with the permissions that the removed routes previously required.
	// If the routes still exist, auth passes and the handler returns 200.
	// If the routes are gone, the mux returns 404 regardless of auth.
	monitoringKey := NewTestKey(t, server, []string{
		"monitoring:read-resources",
		"monitoring:read-logs",
		"monitoring:read-traces",
		"monitoring:read-events",
		"monitoring:read-steward-metrics",
		"monitoring:read-services",
	})

	stubRoutes := []string{
		"/api/v1/monitoring/resources",
		"/api/v1/monitoring/logs",
		"/api/v1/monitoring/traces",
		"/api/v1/monitoring/events",
		"/api/v1/monitoring/stewards/any-id/metrics",
		"/api/v1/monitoring/controller/services",
	}

	for _, path := range stubRoutes {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("X-API-Key", monitoringKey)
			rec := httptest.NewRecorder()

			server.router.ServeHTTP(rec, req)

			assert.NotEqual(t, http.StatusOK, rec.Code,
				"deregistered stub route must not return 200 with synthetic data")
			assert.True(t,
				rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed,
				"deregistered stub route %s should return 404 or 405, got %d", path, rec.Code)
		})
	}
}

// setupServerWithPublisher creates a server with a real commands.Publisher backed by
// the fixture's in-process control plane. Returns the server, configService, and
// controllerService so tests can interact with them directly.
func setupServerWithPublisher(t *testing.T, fx *controlPlaneFixture) (*Server, *service.ConfigurationServiceV2, *service.ControllerService) {
	t.Helper()
	cfg := testConfig(t)
	cfg.Certificate.EnableCertManagement = false
	logger := logging.NewNoopLogger()
	storageManager := pkgtesting.SetupTestStorage(t)

	controllerSvc := service.NewControllerService(logger)
	configSvc := service.NewConfigurationServiceV2(logger, storageManager, controllerSvc)

	rbacMgr := rbac.NewManagerWithStorage(
		storageManager.GetAuditStore(),
		storageManager.GetRBACStore(),
	)
	require.NoError(t, rbacMgr.Initialize(context.Background()))
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rbacMgr.Close(closeCtx)
	})

	tenantStore := tenant.NewStorageAdapter(storageManager.GetTenantStore())
	tenantMgr := tenant.NewManager(tenantStore, rbacMgr)
	rbacSvc := service.NewRBACService(rbacMgr)

	auditMgr, err := audit.NewManager(storageManager.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })

	publisher, err := commands.New(&commands.Config{ControlPlane: fx.server, Logger: logger})
	require.NoError(t, err)

	server, err := New(
		cfg, logger, controllerSvc, configSvc, nil, rbacSvc,
		nil, tenantMgr, rbacMgr, nil, nil, nil, "", nil, auditMgr, publisher, nil, nil,
		nil, // Issue #4208: health alert manager
		nil, // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Close(closeCtx)
	})

	return server, configSvc, controllerSvc
}

// TestNew_FanoutCallbackWired verifies that New() registers a save=deploy fanout callback
// on the config service when commandPublisher is non-nil, and that the callback correctly
// dispatches push.Fanout() to active stewards of the affected tenant only.
func TestNew_FanoutCallbackWired(t *testing.T) {
	minimalStewardCfg := func(id string) *stewardtypes.StewardConfig {
		return &stewardtypes.StewardConfig{
			Steward: stewardtypes.StewardSettings{
				ID:      id,
				Logging: stewardtypes.LoggingConfig{Level: "info"},
				ErrorHandling: stewardtypes.ErrorHandlingConfig{
					ModuleLoadFailure:  stewardtypes.ActionContinue,
					ResourceFailure:    stewardtypes.ActionWarn,
					ConfigurationError: stewardtypes.ActionFail,
				},
			},
			Modules: map[string]string{"file": "file"},
			Resources: []stewardtypes.ResourceConfig{
				{Name: "f", Module: "file", Config: map[string]interface{}{"path": "/tmp/f", "content": "x"}},
			},
		}
	}

	t.Run("fanout dispatched to active steward of matching tenant", func(t *testing.T) {
		fx := newControlPlaneFixture(t, "steward-1")
		_, configSvc, controllerSvc := setupServerWithPublisher(t, fx)

		// Register an active steward in the same tenant used for SetConfiguration.
		require.NoError(t, controllerSvc.RegisterSteward("steward-1", "tenant-a", "", "active"))

		err := configSvc.SetConfiguration(context.Background(), "tenant-a", "steward-1", minimalStewardCfg("steward-1"))
		require.NoError(t, err)

		// The goroutine inside the callback calls push.Fanout → TriggerConfigSync → SendCommand,
		// which the connected steward receives over the in-process control plane.
		select {
		case id := <-fx.delivered:
			assert.Equal(t, "steward-1", id, "fanout must reach the tenant's steward")
		case <-time.After(3 * time.Second):
			t.Fatal("save=deploy fanout did not deliver to active steward within timeout")
		}
	})

	t.Run("fanout skipped for steward of different tenant", func(t *testing.T) {
		fx := newControlPlaneFixture(t, "steward-b")
		_, configSvc, controllerSvc := setupServerWithPublisher(t, fx)

		// Register a steward in tenant-b; SetConfiguration is for tenant-a.
		require.NoError(t, controllerSvc.RegisterSteward("steward-b", "tenant-b", "", "active"))

		err := configSvc.SetConfiguration(context.Background(), "tenant-a", "steward-1", minimalStewardCfg("steward-1"))
		require.NoError(t, err)

		// No steward in tenant-a → fanout targets nobody → the connected tenant-b
		// steward must receive nothing.
		select {
		case id := <-fx.delivered:
			t.Fatalf("cross-tenant fanout must not occur: steward %s received a command", id)
		case <-time.After(200 * time.Millisecond):
			// success: no cross-tenant fanout
		}
	})

	// [REQUIRED TEST] Issue #3761, ADR-031 Decision 1: the save=deploy fanout callback
	// registered in New() used to return early when the node held no lease-backed
	// leadership (the former server.go-level HasLeadership() gate), silently dropping the
	// distribution of a config the node had just accepted and persisted. Any-node service
	// means every cluster node fans out the writes it serves — only the node that received
	// this specific SetConfiguration invokes its own callback instance, so there is no
	// duplicate fan-out to suppress. Exercised against a real, deliberately
	// non-authoritative *ha.Manager (ClusterMode, no lease ever acquired).
	t.Run("non-authoritative node still performs fanout", func(t *testing.T) {
		fx := newControlPlaneFixture(t, "steward-1")
		server, configSvc, controllerSvc := setupServerWithPublisher(t, fx)

		require.NoError(t, controllerSvc.RegisterSteward("steward-1", "tenant-a", "", "active"))

		// Real HA manager in the state a partitioned/follower controller is in:
		// HasLeadership() reports false for the whole of this subtest.
		haMgr := newNonAuthoritativeHAManager(t)
		server.haManager = haMgr
		require.False(t, haMgr.HasLeadership(),
			"precondition: serving node must hold no lease-backed leadership")

		err := configSvc.SetConfiguration(context.Background(), "tenant-a", "steward-1", minimalStewardCfg("steward-1"))
		require.NoError(t, err)

		select {
		case id := <-fx.delivered:
			assert.Equal(t, "steward-1", id,
				"fanout must reach the tenant's steward regardless of leadership")
		case <-time.After(3 * time.Second):
			t.Fatal("save=deploy fanout must fire on a non-authoritative node")
		}

		assert.False(t, haMgr.HasLeadership(),
			"node must still hold no leadership after serving the write")
	})
}

// TestSeedTestAPIKeys verifies the env-gated test API key seeding block in New(),
// including the installer key path added for Issue #1709 (PR #1831).
//
// Seeding is intentionally never on by default: it requires CFGMS_SEED_TEST_API_KEYS=1
// AND the specific key env var to be set. The block is the only code path that creates
// privileged keys without going through the admin API, so verifying both the gate and
// the resulting key/permission shape catches regressions that would otherwise only
// surface at E2E time.
// TestSeedAutomationGrantReaderAPIKey covers the Issue #6394 test seed: gated by
// CFGMS_SEED_TEST_API_KEYS, needs both its key and tenant variables, and holds only
// automation-grant:read.
func TestSeedAutomationGrantReaderAPIKey(t *testing.T) {
	seeded := func(s *Server) *APIKey {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.keyCache["grant-reader-test-key"]
	}

	t.Run("gate off: not seeded", func(t *testing.T) {
		t.Setenv("CFGMS_SEED_TEST_API_KEYS", "")
		t.Setenv("CFGMS_API_KEY_GRANT_READER", "grant-reader-test-key")
		t.Setenv("CFGMS_API_KEY_GRANT_READER_TENANT", "tenant-a")
		require.Nil(t, seeded(setupTestServer(t)))
	})

	t.Run("tenant unset: not seeded", func(t *testing.T) {
		t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
		t.Setenv("CFGMS_API_KEY_GRANT_READER", "grant-reader-test-key")
		t.Setenv("CFGMS_API_KEY_GRANT_READER_TENANT", "")
		require.Nil(t, seeded(setupTestServer(t)))
	})

	t.Run("gate on: seeded with the read permission only", func(t *testing.T) {
		t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
		t.Setenv("CFGMS_API_KEY_GRANT_READER", "grant-reader-test-key")
		t.Setenv("CFGMS_API_KEY_GRANT_READER_TENANT", "tenant-a")
		key := seeded(setupTestServer(t))
		require.NotNil(t, key)
		require.NotEmpty(t, key.ID)
		require.Equal(t, "tenant-a", key.TenantID)
		require.Equal(t, []string{"automation-grant:read"}, key.Permissions)
	})
}

func TestSeedTestAPIKeys(t *testing.T) {
	t.Run("gate off: installer key not seeded even when env var is set", func(t *testing.T) {
		t.Setenv("CFGMS_SEED_TEST_API_KEYS", "")
		t.Setenv("CFGMS_API_KEY_INSTALLER", "installer-test-key")

		server := setupTestServer(t)

		server.mu.RLock()
		_, exists := server.keyCache["installer-test-key"]
		server.mu.RUnlock()
		require.False(t, exists, "installer key must NOT be seeded when CFGMS_SEED_TEST_API_KEYS is unset")
	})

	t.Run("gate on, installer var unset: installer key not seeded", func(t *testing.T) {
		t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
		t.Setenv("CFGMS_API_KEY_INSTALLER", "")

		server := setupTestServer(t)

		server.mu.RLock()
		// Spot-check: there must not be an installer key with the conventional value
		_, exists := server.keyCache["installer-test-key"]
		server.mu.RUnlock()
		require.False(t, exists, "installer key must NOT be seeded when CFGMS_API_KEY_INSTALLER is empty")
	})

	t.Run("gate on, installer var set: installer key seeded with correct permissions and tenant", func(t *testing.T) {
		t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
		t.Setenv("CFGMS_API_KEY_INSTALLER", "installer-test-key")

		server := setupTestServer(t)

		server.mu.RLock()
		keyInfo, exists := server.keyCache["installer-test-key"]
		server.mu.RUnlock()

		require.True(t, exists, "installer key must be seeded when gate and env var are both set")
		require.Equal(t, "installer-test-key", keyInfo.Key)
		require.NotEmpty(t, keyInfo.TenantID)
		require.Equal(t, server.rootTenantID(context.Background()), keyInfo.TenantID,
			"installer key must use the resolved root tenant so the public download endpoint can find it")
		require.ElementsMatch(t,
			[]string{"installer:upload", "installer:read", "installer:delete", "steward:list"},
			keyInfo.Permissions,
			"installer key permissions must allow upload+read+delete on installer artifacts and steward listing for the E2E flow")
	})

	t.Run("gate on, installer var set, no resolvable root tenant: installer key not seeded", func(t *testing.T) {
		t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
		t.Setenv("CFGMS_API_KEY_INSTALLER", "installer-test-key")

		server := setupTestServerWithoutRootTenant(t)
		require.Empty(t, server.rootTenantID(context.Background()), "precondition: no root tenant resolves")

		server.mu.RLock()
		_, exists := server.keyCache["installer-test-key"]
		server.mu.RUnlock()

		require.False(t, exists, "installer key must NOT be seeded when no root tenant resolves")
	})

	t.Run("gate on, east/central/west loop: keys seeded in the HA steward tenant with steward permissions", func(t *testing.T) {
		t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
		t.Setenv("CFGMS_API_KEY_EAST", "east-key")
		t.Setenv("CFGMS_API_KEY_CENTRAL", "central-key")
		t.Setenv("CFGMS_API_KEY_WEST", "west-key")

		server := setupTestServer(t)

		for _, k := range []string{"east-key", "central-key", "west-key"} {
			server.mu.RLock()
			keyInfo, exists := server.keyCache[k]
			server.mu.RUnlock()
			require.True(t, exists, "loop key %s must be seeded", k)
			require.Equal(t, "test-tenant-integration", keyInfo.TenantID,
				"loop keys must be scoped to the tenant the HA stewards register into; "+
					"steward lookups are tenant-scoped, so a key in any other tenant reads "+
					"STEWARD_NOT_FOUND for a steward that registered successfully")
			require.ElementsMatch(t,
				[]string{
					"steward:read", "steward:read-dna", "steward:auth-refresh",
					"config:push",
					"workflow:execute", "workflow:read", "workflow:write",
					// Read-only HA grants so test/integration/ha can observe the
					// cluster it starts; every HA route is permission-gated.
					"ha:read-status", "ha:read-cluster", "ha:read-leader", "ha:read-nodes",
				},
				keyInfo.Permissions,
				"loop key %s must NOT have installer permissions (regression guard for Issue #1709)", k)
			require.NotContains(t, keyInfo.Permissions, "installer:upload",
				"loop key %s must NOT have installer permissions (Issue #1709)", k)
		}
	})
}

// TestSetupRouter_Tier0Routes_AccessibleWithoutCredentials verifies that Tier-0 routes
// registered on the base router (not the api subrouter) are reachable without any
// authentication credentials (Issue #2224).
func TestSetupRouter_Tier0Routes_AccessibleWithoutCredentials(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest("GET", "/api/v1/health", nil)
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code,
		"Tier-0 route GET /api/v1/health must return 200 with no auth credentials")
}

// TestSetupRouter_Tier1Routes_RequireAuthentication verifies that Tier-1 routes on the
// api subrouter reject unauthenticated callers with HTTP 401 (Issue #2224). The
// requireTier(TierAny) middleware added to the api subrouter is pass-through (tier < 3),
// so authentication is enforced by authenticationMiddleware, not requireTier — this test
// confirms the full middleware chain rejects anonymous callers as expected.
func TestSetupRouter_Tier1Routes_RequireAuthentication(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest("GET", "/api/v1/stewards", nil)
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"Tier-1 route GET /api/v1/stewards must return 401 with no auth credentials")
}

// errListSecretStore wraps a real SecretStore and forces ListSecrets to return an error.
// Used by TestStartupScan_ContinuesOnListError to exercise the error path in
// scanAPIKeysForPrivilegedAccess without mocking unrelated store operations.
type errListSecretStore struct {
	secretsif.SecretStore
	listErr error
}

func (s *errListSecretStore) ListSecrets(_ context.Context, _ *secretsif.SecretFilter) ([]*secretsif.SecretMetadata, error) {
	return nil, s.listErr
}

// TestStartupScan_ContinuesOnListError verifies that scanAPIKeysForPrivilegedAccess emits
// a Warn and returns the error when ListSecrets fails, and that the caller (New()) treats
// this as non-fatal — confirmed by the server being fully constructed in every other test
// whose setup calls New() with the scan wired in (Issue #2226).
func TestStartupScan_ContinuesOnListError(t *testing.T) {
	capLog := &auditCapturingLogger{}
	server := setupTestServerWithLogger(t, capLog)

	// Clear entries from server construction.
	capLog.mu.Lock()
	capLog.entries = nil
	capLog.mu.Unlock()

	// Replace the secret store with one whose ListSecrets always fails.
	listErr := fmt.Errorf("simulated store failure")
	server.secretStore = &errListSecretStore{SecretStore: server.secretStore, listErr: listErr}

	err := server.scanAPIKeysForPrivilegedAccess(context.Background())
	assert.ErrorIs(t, err, listErr, "scan must return the ListSecrets error to the caller")
	assert.True(t, capLog.hasLevel("WARN"), "scan must emit a Warn when ListSecrets fails")
}

// TestStartupScan_WarnsOnPrivilegedAPIKey verifies that scanAPIKeysForPrivilegedAccess
// emits a Warn entry containing key_id and overlapping_permissions when a stored API key
// holds at least one strong-assurance permission (Issue #2226, updated Issue #2780).
func TestStartupScan_WarnsOnPrivilegedAPIKey(t *testing.T) {
	capLog := &auditCapturingLogger{}
	server := setupTestServerWithLogger(t, capLog)

	// Clear any entries accumulated during server construction (scan ran against empty store).
	capLog.mu.Lock()
	capLog.entries = nil
	capLog.mu.Unlock()

	// Seed a key that holds the strong-assurance permission "api-key:create".
	const keyID = "test-privileged-key-id"
	const tenantID = "default"
	err := server.secretStore.StoreSecret(context.Background(), &secretsif.SecretRequest{
		Key:       "hash-privileged-test-key",
		Value:     "hash-privileged-test-key",
		TenantID:  tenantID,
		CreatedBy: "test",
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: string(secretsif.SecretTypeAPIKey),
			"id":                            keyID,
			"permissions":                   "steward:read,api-key:create",
		},
	})
	require.NoError(t, err, "seeding privileged key into secret store must succeed")

	err = server.scanAPIKeysForPrivilegedAccess(context.Background())
	require.NoError(t, err)

	assert.True(t, capLog.hasLevel("WARN"), "scan must emit a Warn entry for a key with strong-assurance permissions")
	assert.Equal(t, keyID, capLog.kvValue("key_id"),
		"Warn entry must include the key_id of the over-privileged key")
	overlapping, _ := capLog.kvValue("overlapping_permissions").(string)
	assert.Contains(t, overlapping, "api-key:create",
		"overlapping_permissions must name the strong-assurance permission held by the key")
}

// TestF4_StartupScan_WarnsOnClusterDrainNode is the F4 required test (Issue #2780).
// It verifies that the startup scan fires for an API key holding "cluster:drain-node",
// a permission added to permissionAssurance in Issue #2780 (not part of the former
// Tier-3 set). The scan must flag it because its Min > AssuranceMachine.
func TestF4_StartupScan_WarnsOnClusterDrainNode(t *testing.T) {
	capLog := &auditCapturingLogger{}
	server := setupTestServerWithLogger(t, capLog)

	capLog.mu.Lock()
	capLog.entries = nil
	capLog.mu.Unlock()

	const keyID = "test-cluster-drain-key-id"
	err := server.secretStore.StoreSecret(context.Background(), &secretsif.SecretRequest{
		Key:       "hash-cluster-drain-key",
		Value:     "hash-cluster-drain-key",
		TenantID:  "default",
		CreatedBy: "test",
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: string(secretsif.SecretTypeAPIKey),
			"id":                            keyID,
			"permissions":                   "steward:read,cluster:drain-node",
		},
	})
	require.NoError(t, err, "seeding cluster:drain-node key must succeed")

	err = server.scanAPIKeysForPrivilegedAccess(context.Background())
	require.NoError(t, err)

	assert.True(t, capLog.hasLevel("WARN"),
		"scan must emit a Warn entry for a key holding cluster:drain-node (Min: AssuranceStrong)")
	assert.Equal(t, keyID, capLog.kvValue("key_id"),
		"Warn entry must include the key_id of the over-privileged key")
	overlapping, _ := capLog.kvValue("overlapping_permissions").(string)
	assert.Contains(t, overlapping, "cluster:drain-node",
		"overlapping_permissions must name cluster:drain-node as the violating permission")
}

// TestStartupScan_NoWarnForUnprivilegedKey verifies that scanAPIKeysForPrivilegedAccess
// does not emit a strong-assurance over-privilege warning when the stored API key only
// holds non-strong-assurance permissions (Issue #2226, updated Issue #2780).
func TestStartupScan_NoWarnForUnprivilegedKey(t *testing.T) {
	capLog := &auditCapturingLogger{}
	server := setupTestServerWithLogger(t, capLog)

	// Clear any entries accumulated during server construction.
	capLog.mu.Lock()
	capLog.entries = nil
	capLog.mu.Unlock()

	// Seed a key that holds only the non-Tier-3 permission "steward:read".
	err := server.secretStore.StoreSecret(context.Background(), &secretsif.SecretRequest{
		Key:       "hash-unprivileged-test-key",
		Value:     "hash-unprivileged-test-key",
		TenantID:  "default",
		CreatedBy: "test",
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: string(secretsif.SecretTypeAPIKey),
			"id":                            "test-unprivileged-key-id",
			"permissions":                   "steward:read",
		},
	})
	require.NoError(t, err, "seeding unprivileged key into secret store must succeed")

	err = server.scanAPIKeysForPrivilegedAccess(context.Background())
	require.NoError(t, err)

	// No Warn entry whose overlapping_permissions field is populated — the key is clean.
	assert.Nil(t, capLog.kvValue("overlapping_permissions"),
		"scan must not emit an overlapping_permissions warning for a key with no Tier-3 permissions")
}

// ---- scanAccountsForStalePermissions tests (Issue #3574) ----
//
// The web-account rename (web-account:* -> account:*) is a deliberate hard break: a grant
// stored under an old ID matches nothing isKnownPermission honours. The startup scan is the
// signal that makes that break observable to an operator, so it needs the same coverage as
// scanAPIKeysForPrivilegedAccess: the store-failure path, the warn path and the clean path.

// seedAccountSecret writes a web-account record straight through the central secrets seam
// with the same metadata shape persistAccount uses, so the scan reads a real stored account
// rather than a substituted store.
func seedAccountSecret(t *testing.T, server *Server, username, tenantID, permissions string) {
	t.Helper()
	err := server.secretStore.StoreSecret(context.Background(), &secretsif.SecretRequest{
		Key:       "account-" + username,
		Value:     "argon2id$stored-password-hash-" + username,
		TenantID:  tenantID,
		CreatedBy: "test",
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: accountSecretType,
			"id":                            "id-" + username,
			"username":                      username,
			"permissions":                   permissions,
		},
	})
	require.NoError(t, err, "seeding web account %q into secret store must succeed", username)
}

// TestStartupScan_Accounts_ContinuesOnListError verifies that
// scanAccountsForStalePermissions emits a Warn and returns the ListSecrets error to its
// caller rather than panicking. New() treats the returned error as non-fatal.
func TestStartupScan_Accounts_ContinuesOnListError(t *testing.T) {
	capLog := &auditCapturingLogger{}
	server := setupTestServerWithLogger(t, capLog)

	// Clear entries from server construction.
	capLog.mu.Lock()
	capLog.entries = nil
	capLog.mu.Unlock()

	listErr := fmt.Errorf("secret store unavailable")
	server.secretStore = &errListSecretStore{SecretStore: server.secretStore, listErr: listErr}

	err := server.scanAccountsForStalePermissions(context.Background())
	assert.ErrorIs(t, err, listErr, "scan must return the ListSecrets error to the caller")
	assert.True(t, capLog.hasLevel("WARN"), "scan must emit a Warn when ListSecrets fails")
}

// TestStartupScan_WarnsOnStaleAccountPermission verifies that an account holding a
// pre-rename "web-account:*" grant produces a Warn naming the username, tenant and the
// unrecognised permission IDs (Issue #3574).
func TestStartupScan_WarnsOnStaleAccountPermission(t *testing.T) {
	capLog := &auditCapturingLogger{}
	server := setupTestServerWithLogger(t, capLog)

	const username = "stale-perms-admin"
	const tenantID = "default"
	// account:list is current; web-account:delete and web-account:update are the stale IDs.
	seedAccountSecret(t, server, username, tenantID, "account:list,web-account:delete,web-account:update")

	// Clear entries accumulated during construction and seeding.
	capLog.mu.Lock()
	capLog.entries = nil
	capLog.mu.Unlock()

	err := server.scanAccountsForStalePermissions(context.Background())
	require.NoError(t, err)

	assert.True(t, capLog.hasLevel("WARN"),
		"scan must emit a Warn entry for an account holding unrecognized permission IDs")
	assert.Equal(t, username, capLog.kvValue("username"),
		"Warn entry must name the account whose grants are stale")
	assert.Equal(t, tenantID, capLog.kvValue("tenant_id"),
		"Warn entry must name the tenant the stale account belongs to")
	stale, _ := capLog.kvValue("stale_permissions").(string)
	assert.Contains(t, stale, "web-account:delete",
		"stale_permissions must name every unrecognized grant")
	assert.Contains(t, stale, "web-account:update",
		"stale_permissions must name every unrecognized grant")
	assert.NotContains(t, stale, "account:list",
		"stale_permissions must not include grants isKnownPermission still recognizes")
}

// TestStartupScan_NoWarnForRenamedAccountPermissions verifies the clean path: an account
// whose grants are the renamed "account:*" IDs produces no stale-permission warning.
func TestStartupScan_NoWarnForRenamedAccountPermissions(t *testing.T) {
	capLog := &auditCapturingLogger{}
	server := setupTestServerWithLogger(t, capLog)

	seedAccountSecret(t, server, "renamed-perms-admin", "default",
		"account:list,account:create,account:get,account:update,account:delete,account:revoke-enrollment-link")

	capLog.mu.Lock()
	capLog.entries = nil
	capLog.mu.Unlock()

	err := server.scanAccountsForStalePermissions(context.Background())
	require.NoError(t, err)

	assert.Nil(t, capLog.kvValue("stale_permissions"),
		"scan must not warn for an account holding only permission IDs isKnownPermission recognizes")
}

// ---- SPA handler tests (Issue #2494) ----
//
// These exercise routing, headers and caching, which require a servable SPA to
// be embedded. The tracked web/dist/index.html is a placeholder the controller
// deliberately refuses to serve (Issue #3043), so each test substitutes a
// synthetic build via withEmbeddedSPA before constructing the server. The
// placeholder-refusal path itself is covered in spa_test.go.

func TestSPARootServe(t *testing.T) {
	withEmbeddedSPA(t, testEmbeddedAssetsWithBuild())
	server := setupTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	server.router.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Header().Get("Content-Type"), "text/html")
	assert.Contains(t, rr.Body.String(), "<html")
}

func TestSPADeepLinkFallback(t *testing.T) {
	withEmbeddedSPA(t, testEmbeddedAssetsWithBuild())
	server := setupTestServer(t)
	// A path that does not exist as a file in the embedded FS should fall back to index.html.
	req := httptest.NewRequest(http.MethodGet, "/app/dashboard/fleet", nil)
	rr := httptest.NewRecorder()
	server.router.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Header().Get("Content-Type"), "text/html")
	// The SPA fallback must serve the placeholder index.html, not a 404 page.
	assert.Contains(t, rr.Body.String(), "<html")
}

func TestSPAAPIPathNonInterference(t *testing.T) {
	withEmbeddedSPA(t, testEmbeddedAssetsWithBuild())
	server := setupTestServer(t)

	// Existing API route must continue to work unchanged.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	rr := httptest.NewRecorder()
	server.router.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)

	// A non-existent API path must return a non-200 status (API 404 must not be masked).
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/this-path-does-not-exist", nil)
	rr2 := httptest.NewRecorder()
	server.router.ServeHTTP(rr2, req2)
	assert.NotEqual(t, http.StatusOK, rr2.Code,
		"SPA fallback must not mask API 404s: /api/* path returned 200")
	assert.NotContains(t, rr2.Body.String(), "<html",
		"SPA index.html must not be served for unmatched /api/* paths")
}

func TestSPARaftPathNonInterference(t *testing.T) {
	withEmbeddedSPA(t, testEmbeddedAssetsWithBuild())
	server := setupTestServer(t)

	// Non-existent /raft/* path must not be masked by SPA fallback.
	req := httptest.NewRequest(http.MethodGet, "/raft/nonexistent", nil)
	rr := httptest.NewRecorder()
	server.router.ServeHTTP(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code,
		"SPA fallback must not mask /raft/* paths: returned 200")
}

func TestSPASecurityHeaders(t *testing.T) {
	withEmbeddedSPA(t, testEmbeddedAssetsWithBuild())
	server := setupTestServer(t)

	// Security headers must be present on: root (index.html), fallback (unknown path).
	paths := []string{"/", "/app/dashboard"}
	for _, urlPath := range paths {
		t.Run(urlPath, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, urlPath, nil)
			rr := httptest.NewRecorder()
			server.router.ServeHTTP(rr, req)

			csp := rr.Header().Get("Content-Security-Policy")
			assert.NotEmpty(t, csp, "CSP header missing on %s", urlPath)
			assert.Contains(t, csp, "default-src 'self'", "CSP default-src wrong on %s", urlPath)
			assert.Contains(t, csp, "frame-ancestors 'none'", "CSP frame-ancestors wrong on %s", urlPath)
			assert.Contains(t, csp, "base-uri 'none'", "CSP base-uri wrong on %s", urlPath)
			assert.Contains(t, csp, "form-action 'self'", "CSP form-action wrong on %s", urlPath)
			assert.Contains(t, csp, "object-src 'none'", "CSP object-src wrong on %s", urlPath)

			assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"),
				"X-Content-Type-Options missing on %s", urlPath)
			assert.NotEmpty(t, rr.Header().Get("Referrer-Policy"),
				"Referrer-Policy missing on %s", urlPath)
		})
	}
}

func TestSPAIndexNoStore(t *testing.T) {
	withEmbeddedSPA(t, testEmbeddedAssetsWithBuild())
	server := setupTestServer(t)

	// index.html (root and fallback) must be served no-store so browsers always
	// fetch the latest shell and pick up new hashed asset references.
	for _, urlPath := range []string{"/", "/deep/link/path"} {
		t.Run(urlPath, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, urlPath, nil)
			rr := httptest.NewRecorder()
			server.router.ServeHTTP(rr, req)
			assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"),
				"index.html must be no-store on path %s", urlPath)
		})
	}
}

func TestSPAPathTraversal(t *testing.T) {
	withEmbeddedSPA(t, testEmbeddedAssetsWithBuild())
	server := setupTestServer(t)

	// Path traversal attempts must never leak file content from outside the embedded FS.
	traversalPaths := []string{
		"/../go.mod",
		"/..%2f..%2f",
		"/%2e%2e/go.mod",
	}
	for _, urlPath := range traversalPaths {
		t.Run(urlPath, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, urlPath, nil)
			rr := httptest.NewRecorder()
			server.router.ServeHTTP(rr, req)

			body := rr.Body.String()
			assert.NotContains(t, body, "module github.com/cfgis/cfgms",
				"path traversal leaked go.mod content for path: %s", urlPath)
			assert.NotContains(t, body, "go 1.",
				"path traversal leaked go.mod content for path: %s", urlPath)
		})
	}
}

func TestSPAHeadRequest(t *testing.T) {
	withEmbeddedSPA(t, testEmbeddedAssetsWithBuild())
	server := setupTestServer(t)
	req := httptest.NewRequest(http.MethodHead, "/", nil)
	rr := httptest.NewRecorder()
	server.router.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	// HEAD must return headers but no body.
	assert.Empty(t, rr.Body.String())
	assert.NotEmpty(t, rr.Header().Get("Content-Security-Policy"))
}

// seedTestRootTenant creates the deployment's root tenant (ADR-032: the single
// tenant with no parent, Issue #4542); tests create their tenants beneath it.
func seedTestRootTenant(t *testing.T, m *tenant.Manager) {
	t.Helper()
	require.NoError(t, ensureTestRootTenant(context.Background(), m))
}

// ensureTestRootTenant creates the root tenant unless one already exists.
func ensureTestRootTenant(ctx context.Context, m *tenant.Manager) error {
	_, err := m.CreateTenant(ctx, &tenant.TenantRequest{ID: testRootTenantID})
	if errors.Is(err, tenant.ErrTenantExists) || errors.Is(err, tenant.ErrTopLevelTenantExists) {
		return nil
	}
	return err
}

// testRootTenantID is the conventional name of the root tenant the test servers
// seed. The root is identified by position (the single tenant with no parent),
// never by this name (Issue #4542).
const testRootTenantID = "root"

// testTenantStores maps a test server's tenant manager to the store behind it, so
// a test can write a tenant shape the manager itself refuses.
var testTenantStores sync.Map // *tenant.Manager -> tenant.Store

// testServerStorages maps a test server to the storage manager behind it while the
// server's test runs.
var testServerStorages sync.Map // *Server -> *interfaces.StorageManager

// recordStorage names storage as the storage manager behind server for storageOf.
func recordStorage(t *testing.T, server *Server, storage *interfaces.StorageManager) {
	t.Helper()
	testServerStorages.Store(server, storage)
	t.Cleanup(func() { testServerStorages.Delete(server) })
}

// storageOf returns the storage manager behind server, so that a fixture can give the
// server one more store of it, as the composition root does. A server whose builder
// does not call recordStorage gets a new storage.
func storageOf(t *testing.T, server *Server) *interfaces.StorageManager {
	t.Helper()
	if storage, ok := testServerStorages.Load(server); ok {
		return storage.(*interfaces.StorageManager)
	}
	return pkgtesting.SetupTestStorage(t)
}

// seedLegacyTopLevelTenant writes a second tenant with no parent straight to the
// store, the shape of a deployment seeded before the single-root rule (Issue
// #4542); tenant.Manager.CreateTenant refuses it. The root is then ambiguous.
func seedLegacyTopLevelTenant(t *testing.T, server *Server, id string) {
	t.Helper()
	v, ok := testTenantStores.Load(server.tenantManager)
	require.True(t, ok, "server was not built by a setupTestServer variant")
	now := time.Now()
	require.NoError(t, v.(tenant.Store).CreateTenant(context.Background(), &business.TenantData{
		ID: id, Name: id, Status: business.TenantStatusActive, CreatedAt: now, UpdatedAt: now}))
}

// TestTenantScopedTelemetryWrapper_SubtreeThroughTenantAncestry is a [REQUIRED
// TEST] for the ParentID-ancestry scope check on the telemetry route: a caller
// scoped to msp-a reaches a steward in its descendant tenant client-1 but gets
// 404 for a steward in the sibling tenant msp-b. Tenants come from the real
// tenant manager; stewards register through the real controller service.
func TestTenantScopedTelemetryWrapper_SubtreeThroughTenantAncestry(t *testing.T) {
	server := setupTestServer(t)
	seedTenantTree(t, server)

	inScope := registerActiveSteward(t, server.controllerService, "telemetry-client-1", "client-1")
	outOfScope := registerActiveSteward(t, server.controllerService, "telemetry-msp-b", "msp-b")

	reached := false
	handler := server.tenantScopedTelemetryWrapper(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	serve := func(stewardID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+stewardID+"/telemetry", nil)
		req = mux.SetURLVars(req, map[string]string{"id": stewardID})
		req = req.WithContext(withCallerTenant(req.Context(), "msp-a"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := serve(inScope)
	assert.Equal(t, http.StatusOK, rec.Code, "a client-1 steward is inside msp-a's subtree; body: %s", rec.Body.String())
	assert.True(t, reached, "the wrapped handler must run for an in-subtree steward")

	reached = false
	rec = serve(outOfScope)
	assert.Equal(t, http.StatusNotFound, rec.Code, "an msp-b steward is outside msp-a's subtree")
	assert.False(t, reached, "the wrapped handler must not run for an out-of-subtree steward")
}
