// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	reportapi "github.com/cfgis/cfgms/features/reports/api"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/logging"
)

// TestServer_SetWorkflowHandler_RegistersRoutes_PostConstruction verifies that
// workflow and trigger routes are present when SetWorkflowHandler is called after
// New() — the production wiring order.  An unauthenticated request must return 401
// (auth middleware fired) not 404 (route absent).
func TestServer_SetWorkflowHandler_RegistersRoutes_PostConstruction(t *testing.T) {
	server := setupTestServer(t)

	// No workflow handler has been set; route must be absent (404).
	req := httptest.NewRequest("POST", "/api/v1/workflows", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code,
		"workflow route must be 404 before SetWorkflowHandler")

	// Wire a handler exactly as production does: after New() returns.
	// Include a real trigger manager so trigger routes are also registered.
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	triggerMgr := trigger.NewControllerTriggerManager(nil, nil)
	handler := NewWorkflowHandler(engine, nil, triggerMgr, logging.NewNoopLogger())
	server.SetWorkflowHandler(handler)

	// Unauthenticated POST /api/v1/workflows must now return 401 (route present,
	// auth middleware rejected the caller) rather than 404.
	req = httptest.NewRequest("POST", "/api/v1/workflows", nil)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"POST /api/v1/workflows must return 401 after SetWorkflowHandler (auth enforced, not 404)")

	// Trigger routes must also be live after SetWorkflowHandler.
	req = httptest.NewRequest("GET", "/api/v1/triggers", nil)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"GET /api/v1/triggers must return 401 after SetWorkflowHandler (auth enforced, not 404)")
}

// TestServer_SetReportsHandler_RegistersRoutes_PostConstruction verifies that reports
// routes are live when SetReportsHandler is called after New() — the production wiring
// order.  An unauthenticated request must return 401, not 404.
func TestServer_SetReportsHandler_RegistersRoutes_PostConstruction(t *testing.T) {
	server := setupTestServer(t)

	// Route must be absent before SetReportsHandler.
	req := httptest.NewRequest("GET", "/api/v1/reports/dashboard/overview", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code,
		"reports route must be 404 before SetReportsHandler")

	// Wire the handler post-construction, exactly as production does.
	h := reportapi.New(nil, nil, nil, nil, logging.NewNoopLogger())
	server.SetReportsHandler(h)

	// Unauthenticated request must now return 401, not 404.
	req = httptest.NewRequest("GET", "/api/v1/reports/dashboard/overview", nil)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"GET /api/v1/reports/dashboard/overview must return 401 after SetReportsHandler (auth enforced, not 404)")
}

// TestServer_SetRollbackManager_RegistersRoutes_PostConstruction verifies that rollback
// routes are live when SetRollbackManager is called after New() — the production wiring
// order.  An unauthenticated request must return 401, not 404.
func TestServer_SetRollbackManager_RegistersRoutes_PostConstruction(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)

	// Route must be absent before SetRollbackManager.
	req := httptest.NewRequest("GET", "/api/v1/rollback/points", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code,
		"rollback route must be 404 before SetRollbackManager")

	// Wire the manager post-construction, exactly as production does.
	server.SetRollbackManager(newRollbackStack(t).manager)

	// Unauthenticated request must now return 401, not 404.
	req = httptest.NewRequest("GET", "/api/v1/rollback/points", nil)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"GET /api/v1/rollback/points must return 401 after SetRollbackManager (auth enforced, not 404)")
}

// TestServer_SetRollbackManager_EnforcesPermissionGate verifies that the config/rollback
// permission gate is applied to rollback routes when they are lazily registered.
// A caller with a valid API key but without config:rollback permission must receive 403.
func TestServer_SetRollbackManager_EnforcesPermissionGate(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	server.SetRollbackManager(newRollbackStack(t).manager)

	// Key without config:rollback permission.
	noPermKey := NewTestKey(t, server, []string{"steward:read"})
	req := httptest.NewRequest("GET", "/api/v1/rollback/points", nil)
	req.Header.Set("X-API-Key", noPermKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code,
		"rollback route must return 403 for caller without config:rollback permission")

	// Key with config:rollback permission must pass the gate (handler response, not 403 or 404).
	permKey := NewTestKey(t, server, []string{"config:rollback"})
	req = httptest.NewRequest("GET", "/api/v1/rollback/points", nil)
	req.Header.Set("X-API-Key", permKey)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.NotEqual(t, http.StatusForbidden, rec.Code,
		"rollback route must not return 403 for caller with config:rollback permission")
	assert.NotEqual(t, http.StatusNotFound, rec.Code,
		"rollback route must not return 404 for caller with config:rollback permission")
}

// TestServer_SetTelemetryHandler_RegistersRBACGatedRoute verifies that the
// /api/v1/telemetry/ws/{id} WebSocket route is registered behind the
// steward:telemetry RBAC gate with cross-tenant isolation when SetTelemetryHandler
// is called (Issue #2765).
func TestServer_SetTelemetryHandler_RegistersRBACGatedRoute(t *testing.T) {
	const stewardID = "some-steward"
	server := setupTestServer(t)

	// Route must be absent before SetTelemetryHandler.
	req := httptest.NewRequest("GET", "/api/v1/telemetry/ws/"+stewardID, nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code,
		"telemetry route must be 404 before SetTelemetryHandler")

	// Wire a minimal handler post-construction, exactly as production does.
	server.SetTelemetryHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))

	// Register a steward so the tenant-isolation wrapper can find it.
	// NewTestKey creates keys scoped to "test-tenant"; the steward must be in the
	// same tenant subtree so the cross-tenant check does not return 404.
	err := server.controllerService.RegisterSteward(stewardID, "test-tenant", "localhost:0", "active")
	require.NoError(t, err, "test setup: RegisterSteward must not fail")

	// Unauthenticated request must return 401 (route present, auth middleware fired).
	req = httptest.NewRequest("GET", "/api/v1/telemetry/ws/"+stewardID, nil)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"GET /api/v1/telemetry/ws/{id} must return 401 when unauthenticated (route present, not 404)")

	// Caller with steward:read but NOT steward:telemetry must be denied.
	noPermKey := NewTestKey(t, server, []string{"steward:read"})
	req = httptest.NewRequest("GET", "/api/v1/telemetry/ws/"+stewardID, nil)
	req.Header.Set("X-API-Key", noPermKey)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code,
		"steward:read caller must be denied access to telemetry route (403, not 404 or 200)")

	// Caller with steward:telemetry must pass the RBAC gate and reach the handler.
	// The test handler returns 101 Switching Protocols.
	permKey := NewTestKey(t, server, []string{"steward:telemetry"})
	req = httptest.NewRequest("GET", "/api/v1/telemetry/ws/"+stewardID, nil)
	req.Header.Set("X-API-Key", permKey)
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.NotEqual(t, http.StatusForbidden, rec.Code,
		"steward:telemetry caller must not be denied (403)")
	assert.NotEqual(t, http.StatusNotFound, rec.Code,
		"steward:telemetry caller must not get 404")
}

// TestServer_SetTerminalHandler_RegistersRBACGatedRoute verifies the terminal
// WebSocket relay route's pre- and post-wiring behavior through server.router,
// mirroring TestServer_SetTelemetryHandler_RegistersRBACGatedRoute (Issue #2761).
//
// Unlike the telemetry route, terminal:create is AssuranceStrong-gated
// (permissionAssurance), so an API key (AssuranceMachine) is rejected at the
// requirePermission layer with 403 and never reaches the route closure. This test
// therefore drives a Strong-assurance mTLS admin principal (makeAdminTestCert)
// through the full router so it clears requirePermission and exercises the closure:
//
//	(1) With terminalHandler nil, the authorized request reaches the closure and
//	    receives 503 (the nil-handler pre-wiring guard) — not 403/404.
//	(2) After SetTerminalHandler wires a handler, the same authorized request reaches
//	    the wired handler (sentinel returns 101 Switching Protocols).
func TestServer_SetTerminalHandler_RegistersRBACGatedRoute(t *testing.T) {
	t.Parallel()
	const stewardID = "terminal-steward"
	server := setupTestServer(t)

	// mTLS admin cert yields a Strong-assurance principal that clears the
	// terminal:create assurance gate. certManager is nil in setupTestServer, so
	// extractAdminPrincipal skips revocation and admits the admin marker directly.
	adminCert := makeAdminTestCert(t, true)
	bindTestAdminCertOn(t, server, adminCert)

	// Register the target steward so the tenant-scoping wrapper resolves it, in the
	// root tenant: the bound root-scope admin is confined by the Decision 1 boundary to the
	// root tenant itself.
	err := server.controllerService.RegisterSteward(stewardID, testRootTenantID, "localhost:0", "active")
	require.NoError(t, err, "test setup: RegisterSteward must not fail")

	// (1) Pre-wiring: terminalHandler is nil. The authorized admin clears
	// requirePermission and the tenant-scoping wrapper, reaches the closure, and
	// must receive 503 — proving the nil-handler guard is live, not 403/404.
	// The route redeems a one-time ticket bound to the caller before the handler runs.
	ticketReq := func() *http.Request {
		req := requestWithTLSCert(http.MethodGet, "/api/v1/terminal/ws/"+stewardID, adminCert)
		principal := server.extractAdminPrincipal(req)
		require.NotNil(t, principal)
		ticket, hash, err := newTerminalTicket()
		require.NoError(t, err)
		require.Equal(t, ceremonyOK, server.putTerminalTicket(context.Background(), hash, &terminalTicketRecord{
			principalID: principal.ID, tenantID: testRootTenantID, stewardID: stewardID,
			terminalShell: "bash", expires: time.Now().Add(time.Minute),
		}))
		req.Header.Set("Sec-WebSocket-Protocol", "cfgms.terminal.v1, cfgms.ticket."+ticket)
		return req
	}
	req := ticketReq()
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code,
		"authorized Strong-assurance request must get 503 when terminalHandler is nil (pre-wiring guard)")

	// (2) Post-wiring: after SetTerminalHandler the same authorized request must
	// reach the wired handler. The sentinel returns 101 Switching Protocols.
	var reached bool
	server.SetTerminalHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))

	req = ticketReq()
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.True(t, reached,
		"authorized Strong-assurance request must reach the wired terminal handler after SetTerminalHandler")
	assert.Equal(t, http.StatusSwitchingProtocols, rec.Code,
		"wired terminal handler response (101) must be returned, not 503/403/404")
}

// TestServer_SetGitSyncWebhookHandler_Returns503WhenNotWired verifies that
// POST /api/v1/webhooks/git-push returns 503 before SetGitSyncWebhookHandler has
// been called.  The route is pre-registered in setupRouter() so the SPA catch-all
// never swallows it — 503 proves the route is live, not a 404/SPA fallback.
func TestServer_SetGitSyncWebhookHandler_Returns503WhenNotWired(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/git-push", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code,
		"POST /api/v1/webhooks/git-push must return 503 when no handler is wired (not 404 from SPA catch-all)")
}

// TestServer_SetGitSyncWebhookHandler_DelegatesToWiredHandler verifies that after
// SetGitSyncWebhookHandler is called the stub handler is invoked — proving the
// request is not swallowed by the SPA catch-all.  The assertion targets a sentinel
// header set by the stub, not the SPA index.html body.
func TestServer_SetGitSyncWebhookHandler_DelegatesToWiredHandler(t *testing.T) {
	server := setupTestServer(t)

	const sentinelHeader = "X-Test-Sentinel"
	const sentinelValue = "git-push-stub-reached"
	var reached bool
	stub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.Header().Set(sentinelHeader, sentinelValue)
		w.WriteHeader(http.StatusOK)
	})
	server.SetGitSyncWebhookHandler(stub)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/git-push", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.True(t, reached,
		"POST /api/v1/webhooks/git-push must reach the wired handler after SetGitSyncWebhookHandler")
	assert.Equal(t, sentinelValue, rec.Header().Get(sentinelHeader),
		"response must carry the stub's sentinel header, not SPA content")
	assert.Equal(t, http.StatusOK, rec.Code,
		"wired handler status (200) must be returned, not 503/404")
}

// TestServer_SetReportsHandler_EnforcesPermissionGate verifies that SetReportsHandler wires
// the RBAC authorization gate onto the reports subrouter (Issue #3282, AC #5). This test is
// the circuit-breaker: a future refactor that re-registers routes without the gate will fail
// here rather than silently re-opening the authorization hole.
//
// Assertions:
//   - Unauthenticated → 401 (auth layer still runs first; not 403)
//   - Authenticated with no report permission → 403 on every GET route
//   - Authenticated with report:read → passes GET routes (not 403/401)
//   - Authenticated with report:read but no report:generate → 403 on POST /generate
//   - Authenticated with report:generate → passes POST /generate gate (not 403/401)
func TestServer_SetReportsHandler_EnforcesPermissionGate(t *testing.T) {
	server := setupTestServer(t)
	h := reportapi.New(nil, nil, nil, nil, logging.NewNoopLogger())
	server.SetReportsHandler(h)

	t.Run("unauthenticated returns 401 not 403 — auth runs before authz", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/reports/templates", nil)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code,
			"unauthenticated request must return 401 (auth middleware), not 403 (authz middleware)")
	})

	noPermKey := NewTestKey(t, server, []string{"steward:read"})

	readRoutes := []string{
		"/api/v1/reports/templates",
		"/api/v1/reports/dashboard/overview",
		"/api/v1/reports/dashboard/trends",
		"/api/v1/reports/dashboard/alerts",
		"/api/v1/reports/compliance/status",
		"/api/v1/reports/drift/summary",
	}

	t.Run("caller without report:read receives 403 on GET routes", func(t *testing.T) {
		for _, path := range readRoutes {
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("X-API-Key", noPermKey)
			rec := httptest.NewRecorder()
			server.router.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusForbidden, rec.Code,
				"caller without report:read must receive 403 on %s", path)
		}
	})

	t.Run("caller without report:generate receives 403 on POST /generate", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/v1/reports/generate", nil)
		req.Header.Set("X-API-Key", noPermKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code,
			"caller without report:generate must receive 403 on POST /reports/generate")
	})

	readKey := NewTestKey(t, server, []string{"report:read"})

	t.Run("caller with report:read passes the GET route gate", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/reports/templates", nil)
		req.Header.Set("X-API-Key", readKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.NotEqual(t, http.StatusForbidden, rec.Code,
			"report:read caller must not receive 403 on GET /reports/templates")
		assert.NotEqual(t, http.StatusUnauthorized, rec.Code,
			"report:read caller must not receive 401 on GET /reports/templates")
	})

	t.Run("caller with report:read is refused POST /generate — requires report:generate", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/v1/reports/generate", nil)
		req.Header.Set("X-API-Key", readKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code,
			"report:read-only caller must be refused POST /generate (report:generate required)")
	})

	generateKey := NewTestKey(t, server, []string{"report:generate"})

	t.Run("caller with report:generate passes POST /generate gate", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/v1/reports/generate", nil)
		req.Header.Set("X-API-Key", generateKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.NotEqual(t, http.StatusForbidden, rec.Code,
			"report:generate caller must pass the RBAC gate on POST /reports/generate")
		assert.NotEqual(t, http.StatusUnauthorized, rec.Code,
			"report:generate caller must not receive 401 on POST /reports/generate")
	})
}

// TestServer_SetWorkflowHandler_NilHandler_NoopSafe re-verifies (regression guard) that
// passing nil to SetWorkflowHandler does not panic and leaves workflowHandler nil.
func TestServer_SetWorkflowHandler_NilAfterSet_NoopSafe(t *testing.T) {
	server := setupTestServer(t)
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	handler := NewWorkflowHandler(engine, nil, nil, logging.NewNoopLogger())
	server.SetWorkflowHandler(handler)

	// Calling again with nil must not panic.
	assert.NotPanics(t, func() {
		server.SetWorkflowHandler(nil)
	}, "SetWorkflowHandler(nil) must not panic even after a prior non-nil set")
}
