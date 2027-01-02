// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// serveOnRoute registers handler behind requirePermission(resource, action) on a
// fresh router at the real path template, then serves req through it. mux.CurrentRoute
// is therefore set, so PresenceExemptRoutes matching works as it does in production,
// and path variables are populated from the request path.
func serveOnRoute(server *Server, method, template, resource, action string, handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	router := mux.NewRouter()
	router.Handle(template, server.requirePermission(resource, action)(handler)).Methods(method)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

var presenceOK = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

type exemptCase struct {
	method, template, path, permission string
	resource, action                   string
	gated                              bool
}

var exemptCases = []exemptCase{
	{http.MethodPut, "/api/v1/scripts/{id}/privilege", "/api/v1/scripts/s1/privilege", "script:admin", "script", "admin", true},
	{http.MethodDelete, "/api/v1/runs/{run_id}", "/api/v1/runs/r1", "steward:execute-scripts", "steward", "execute-scripts", false},
	{http.MethodPost, "/api/v1/runs/command", "/api/v1/runs/command", "steward:execute-scripts", "steward", "execute-scripts", false},
	{http.MethodGet, "/api/v1/scripts", "/api/v1/scripts", "script:admin", "script", "admin", false},
	{http.MethodGet, "/api/v1/scripts/{id}", "/api/v1/scripts/s1", "script:admin", "script", "admin", false},
	// Triggers (Issue #6488): create and update have their own permissions and take a tap;
	// under trigger:manage enable and manual execute take a tap, delete, disable and the
	// reads do not.
	{http.MethodPost, "/api/v1/triggers", "/api/v1/triggers", "trigger:create", "trigger", "create", true},
	{http.MethodPut, "/api/v1/triggers/{id}", "/api/v1/triggers/t1", "trigger:update", "trigger", "update", true},
	{http.MethodPost, "/api/v1/triggers/{id}/claim", "/api/v1/triggers/t1/claim", "trigger:update", "trigger", "update", true},
	{http.MethodPost, "/api/v1/triggers/{id}/enable", "/api/v1/triggers/t1/enable", "trigger:manage", "trigger", "manage", true},
	{http.MethodPost, "/api/v1/triggers/{id}/execute", "/api/v1/triggers/t1/execute", "trigger:manage", "trigger", "manage", true},
	{http.MethodDelete, "/api/v1/triggers/{id}", "/api/v1/triggers/t1", "trigger:manage", "trigger", "manage", false},
	{http.MethodPost, "/api/v1/triggers/{id}/disable", "/api/v1/triggers/t1/disable", "trigger:manage", "trigger", "manage", false},
	{http.MethodGet, "/api/v1/triggers", "/api/v1/triggers", "trigger:manage", "trigger", "manage", false},
	{http.MethodGet, "/api/v1/triggers/health", "/api/v1/triggers/health", "trigger:manage", "trigger", "manage", false},
	{http.MethodGet, "/api/v1/triggers/{id}", "/api/v1/triggers/t1", "trigger:manage", "trigger", "manage", false},
	{http.MethodGet, "/api/v1/triggers/{id}/executions", "/api/v1/triggers/t1/executions", "trigger:manage", "trigger", "manage", false},
	// workflow:share (Epic #6490): sharing takes a tap; withdrawing a share does not.
	{http.MethodPut, "/api/v1/workflows/{id}/share", "/api/v1/workflows/wf-1/share", "workflow:share", "workflow", "share", true},
	{http.MethodDelete, "/api/v1/workflows/{id}/share", "/api/v1/workflows/wf-1/share", "workflow:share", "workflow", "share", false},
	// script:publish (Epic #6537): both publish routes take a tap.
	{http.MethodPost, "/api/v1/scripts", "/api/v1/scripts", "script:publish", "script", "publish", true},
	{http.MethodPost, "/api/v1/scripts/{id}/versions", "/api/v1/scripts/s1/versions", "script:publish", "script", "publish", true},
	// script:admin per-version permission list (Issue #6900): the write takes a tap, the read does not.
	{http.MethodPut, "/api/v1/scripts/{id}/versions/{version}/permissions", "/api/v1/scripts/s1/versions/1.0.0/permissions", "script:admin", "script", "admin", true},
	{http.MethodGet, "/api/v1/scripts/{id}/versions/{version}/permissions", "/api/v1/scripts/s1/versions/1.0.0/permissions", "script:admin", "script", "admin", false},
	// workflow version permission list (Epic #6900): the write takes workflow:write and a tap,
	// the read takes workflow:read, which carries no tap.
	{http.MethodPut, "/api/v1/workflows/{id}/versions/{version}/permissions", "/api/v1/workflows/w1/versions/1.0.0/permissions", "workflow:write", "workflow", "write", true},
	{http.MethodGet, "/api/v1/workflows/{id}/versions/{version}/permissions", "/api/v1/workflows/w1/versions/1.0.0/permissions", "workflow:read", "workflow", "read", false},
	// workflow:execute (Epic #6900): the library reads that pick a script and the run state
	// of a version change nothing and take no tap; the run itself still does.
	{http.MethodGet, "/api/v1/scripts", "/api/v1/scripts", "workflow:execute", "workflow", "execute", false},
	{http.MethodGet, "/api/v1/scripts/{id}", "/api/v1/scripts/s1", "workflow:execute", "workflow", "execute", false},
	{http.MethodGet, "/api/v1/scripts/{id}/versions/{version}/run-workflow", "/api/v1/scripts/s1/versions/1.0.0/run-workflow", "workflow:execute", "workflow", "execute", false},
	{http.MethodPost, "/api/v1/workflows/{id}/execute", "/api/v1/workflows/w1/execute", "workflow:execute", "workflow", "execute", true},
	// tenant:update: changing the administrator contacts takes a tap; the tenant update does not.
	{http.MethodPut, "/api/v1/tenants/{id}/admin-contacts", "/api/v1/tenants/test-tenant/admin-contacts", "tenant:update", "tenant", "update", true},
	{http.MethodPut, "/api/v1/tenants/{id}", "/api/v1/tenants/test-tenant", "tenant:update", "tenant", "update", false},
}

func presenceStrongPrincipal(perm string) *Principal {
	return &Principal{ID: "presence-admin", Assurance: session.AssuranceStrong, Permissions: []string{perm}, TenantID: "test-tenant"}
}

func newExemptRequest(c exemptCase) *http.Request {
	var body *strings.Reader
	if c.method == http.MethodGet || c.method == http.MethodDelete {
		body = strings.NewReader("")
	} else {
		body = strings.NewReader(`{"x":1}`)
	}
	req := httptest.NewRequest(c.method, c.path, body)
	return withPrincipal(req, presenceStrongPrincipal(c.permission))
}

func assertPresenceChallenge(t *testing.T, rec *httptest.ResponseRecorder, permission string) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	challenge := rec.Header().Get("WWW-Authenticate")
	assert.Contains(t, challenge, "CFGMS-StepUp")
	assert.Contains(t, challenge, `presence="required"`)
	assert.Contains(t, challenge, `permission="`+permission+`"`)
}

func TestPresenceExemptRoutes_GatedAndExempt(t *testing.T) {
	server := setupTestServer(t)
	for _, c := range exemptCases {
		t.Run(c.method+" "+c.template+" "+c.permission, func(t *testing.T) {
			rec := serveOnRoute(server, c.method, c.template, c.resource, c.action, presenceOK, newExemptRequest(c))
			if c.gated {
				assertPresenceChallenge(t, rec, c.permission)
			} else {
				assert.Equal(t, http.StatusOK, rec.Code, "exempt route must reach its handler without a presence token")
			}
		})
	}
}

// A browser-minted token and a relay-minted token share one shape: bound to the
// exact request. Both pass on the gated routes.
func TestPresenceExemptRoutes_BoundTokensPass(t *testing.T) {
	server := setupTestServer(t)
	for _, c := range exemptCases {
		if !c.gated {
			continue
		}
		for _, source := range []string{"browser", "relay"} {
			t.Run(source+" "+c.method+" "+c.template, func(t *testing.T) {
				req := newExemptRequest(c)
				req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "presence-admin", req, c.permission))
				rec := serveOnRoute(server, c.method, c.template, c.resource, c.action, presenceOK, req)
				assert.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
			})
		}
	}
}

func TestPresenceExemptRoutes_BoundTokenForOtherRouteRefused(t *testing.T) {
	server := setupTestServer(t)
	gated, other := exemptCases[0], exemptCases[1]
	require.True(t, gated.gated)
	token := mintPresenceTokenFor(t, server, "presence-admin", newExemptRequest(other), other.permission)

	req := newExemptRequest(gated)
	req.Header.Set(presenceTokenHeader, token)
	rec := serveOnRoute(server, gated.method, gated.template, gated.resource, gated.action, presenceOK, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func serverWithOverride(t *testing.T, ov business.AssurancePolicyOverride) *Server {
	t.Helper()
	server := setupTestServer(t)
	apStore := newTestAssurancePolicyStore()
	require.NoError(t, apStore.SetPolicy(context.Background(), &business.AssurancePolicy{
		TenantID:  "test-tenant",
		Overrides: []business.AssurancePolicyOverride{ov},
	}))
	server.assurancePolicyStore = apStore
	server.tenantStore = newTestTenantStoreWithPath(map[string][]string{"test-tenant": {"test-tenant"}})
	return server
}

// An override that sets RequireUserPresence withdraws the exemptions: cancel is challenged.
func TestPresenceExemptRoutes_OverrideClearsExemptions(t *testing.T) {
	server := serverWithOverride(t, business.AssurancePolicyOverride{
		PermissionID: "steward:execute-scripts", RequireUserPresence: true,
	})
	c := exemptCases[2] // DELETE /api/v1/runs/{run_id}
	rec := serveOnRoute(server, c.method, c.template, c.resource, c.action, presenceOK, newExemptRequest(c))
	assertPresenceChallenge(t, rec, "steward:execute-scripts")
}

// An override that only raises Min leaves the exemptions in place.
func TestPresenceExemptRoutes_MinOnlyOverrideKeepsExemptions(t *testing.T) {
	strong := int(session.AssuranceStrong)
	server := serverWithOverride(t, business.AssurancePolicyOverride{
		PermissionID: "steward:execute-scripts", MinOverride: &strong,
	})
	c := exemptCases[2]
	rec := serveOnRoute(server, c.method, c.template, c.resource, c.action, presenceOK, newExemptRequest(c))
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestPresenceExemptRoutes_NoCurrentRouteIsChallenged(t *testing.T) {
	server := setupTestServer(t)
	c := exemptCases[2] // would be exempt on its route
	req := newExemptRequest(c)
	rec := httptest.NewRecorder()
	server.requirePermission(c.resource, c.action)(presenceOK).ServeHTTP(rec, req)
	assertPresenceChallenge(t, rec, "steward:execute-scripts")
}

func TestValidatePresenceExemptRoutes_RealRouterValid(t *testing.T) {
	server := setupTestServer(t)
	require.NoError(t, server.validatePresenceExemptRoutes())
}

func TestValidatePresenceExemptRoutes_StaleEntryNamed(t *testing.T) {
	requireSequential(t)
	server := setupTestServer(t)
	orig := permissionAssurance["script:admin"]
	t.Cleanup(func() { permissionAssurance["script:admin"] = orig })

	stale := orig
	stale.PresenceExemptRoutes = append(append([]string{}, orig.PresenceExemptRoutes...), "GET /api/v1/scripts/{renamed}")
	permissionAssurance["script:admin"] = stale

	err := server.validatePresenceExemptRoutes()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "GET /api/v1/scripts/{renamed}")
}

// newServerWithTriggerRoutes returns a server whose trigger routes are registered the
// production way: SetWorkflowHandler after New() (Issue #6488).
func newServerWithTriggerRoutes(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	server.SetWorkflowHandler(NewWorkflowHandler(engine, nil, trigger.NewControllerTriggerManager(nil, nil), logging.NewNoopLogger()))
	return server
}

// trigger:manage routes are registered after New() has validated the exemptions, so New()
// skips them and SetWorkflowHandler validates them once they exist.
func TestValidatePresenceExemptRoutes_TriggerRoutesValidatedLate(t *testing.T) {
	server := setupTestServer(t)

	require.NoError(t, server.validatePresenceExemptRoutes(),
		"construction must not fail on trigger routes that SetWorkflowHandler registers later")
	err := server.validateLatePresenceExemptRoutes()
	require.Error(t, err, "before SetWorkflowHandler the trigger routes are absent")
	assert.Contains(t, err.Error(), "trigger:manage")

	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	server.SetWorkflowHandler(NewWorkflowHandler(engine, nil, trigger.NewControllerTriggerManager(nil, nil), logging.NewNoopLogger()))
	require.NoError(t, server.validateLatePresenceExemptRoutes())
	require.NoError(t, server.validatePresenceExemptRoutes())
}

func TestValidatePresenceExemptRoutes_StaleTriggerEntryPanicsAtSetWorkflowHandler(t *testing.T) {
	requireSequential(t)
	server := setupTestServer(t)
	orig := permissionAssurance["trigger:manage"]
	t.Cleanup(func() { permissionAssurance["trigger:manage"] = orig })

	stale := orig
	stale.PresenceExemptRoutes = append(append([]string{}, orig.PresenceExemptRoutes...), "POST /api/v1/triggers/{id}/renamed")
	permissionAssurance["trigger:manage"] = stale

	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	h := NewWorkflowHandler(engine, nil, trigger.NewControllerTriggerManager(nil, nil), logging.NewNoopLogger())
	require.PanicsWithValue(t,
		"SetWorkflowHandler: presence-exempt routes match no registered route: trigger:manage: \"POST /api/v1/triggers/{id}/renamed\"",
		func() { server.SetWorkflowHandler(h) })
}

// With no trigger manager the trigger routes are not registered, so there is nothing to
// validate and SetWorkflowHandler must not panic.
func TestValidatePresenceExemptRoutes_NoTriggerManagerDoesNotPanic(t *testing.T) {
	server := setupTestServer(t)
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	require.NotPanics(t, func() {
		server.SetWorkflowHandler(NewWorkflowHandler(engine, nil, nil, logging.NewNoopLogger()))
	})
}
