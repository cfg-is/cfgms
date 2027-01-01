// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// permissionIndependenceFixture serves the real workflow routes and the real trigger
// routes on one router behind the Server's real requirePermission gate, over a real
// trigger manager and a durable workflow store.
type permissionIndependenceFixture struct {
	server *Server
	router *mux.Router
	mgr    *trigger.TriggerManagerImpl
}

func newPermissionIndependenceFixture(t *testing.T) *permissionIndependenceFixture {
	t.Helper()
	server := setupTestServer(t)
	prepareSelectedTenantServer(t, server)

	triggerStore := pkgtesting.SetupTestStorage(t).GetTriggerStore()
	require.NotNil(t, triggerStore)
	mgr := trigger.NewControllerTriggerManager(nil, &recordingWorkflowTrigger{})
	mgr.SetPersistence(triggerStore, server.secretStore)

	h, _ := newTestWorkflowHandler(t)
	h.triggerAPI = trigger.NewAPIHandler(mgr)
	h.triggerManager = mgr
	h.SetRequirePermFn(server.requirePermission)
	h.SetTenantResolution(server.rootTenantID, server.selectAuthorizedTenant)
	h.SetPermissionCheck(server.requestHoldsPermission)

	router := mux.NewRouter()
	require.NoError(t, h.RegisterWorkflowRoutes(router.PathPrefix("/api/v1/workflows").Subrouter()))
	h.RegisterTriggerRoutes(router.PathPrefix("/api/v1/triggers").Subrouter(), server.requirePermission)
	return &permissionIndependenceFixture{server: server, router: router, mgr: mgr}
}

// do serves one request as p. A passkey tap bound to the route's permission is attached
// when tapPermission is set.
func (f *permissionIndependenceFixture) do(t *testing.T, p *Principal, method, path string, body []byte, tapPermission string) *httptest.ResponseRecorder {
	t.Helper()
	req := triggerGateRequest(method, path, string(body), p)
	if tapPermission != "" {
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.server, p.ID, req, tapPermission))
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func workflowBody(t *testing.T, name string) []byte {
	t.Helper()
	// Control flow only: the run starts without a permission list (Epic #6900).
	b, err := json.Marshal(CreateWorkflowRequest{Name: name, Steps: []workflow.Step{
		{Name: "s1", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Millisecond}}}})
	require.NoError(t, err)
	return b
}

// permissionDetail returns the permission_id a 403 INSUFFICIENT_PERMISSIONS names.
func permissionDetail(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp), rec.Body.String())
	require.NotNil(t, resp.Error, rec.Body.String())
	id, _ := resp.Error.Details["permission_id"].(string)
	return id
}

// [REQUIRED TEST] Editing a workflow, creating a trigger, changing a trigger and running a
// workflow are granted independently (ADR-036 Amendment 3). Each principal holds exactly the
// permissions named; no permission implies another. Every principal is run against every
// workflow action and every one of the ten trigger routes, on a fresh fixture, so the state a
// permitted action changes (enable, disable, delete) cannot colour another principal's result.
func TestTriggerPermissions_IndependenceMatrix(t *testing.T) {
	t.Parallel()
	const (
		forbidden = http.StatusForbidden
		refused   = "INSUFFICIENT_PERMISSIONS"
		// executeRefusal is the refusal of the trigger routes for a missing workflow:execute:
		// the principal holds the route's own permission and has tapped.
		executeRefusal = "workflow:execute is required"
	)
	ok := []int{http.StatusOK}
	type action struct {
		name, method, path string
		body               []byte
		permission         string // the route's own permission, which a tap is bound to
		okStatuses         []int
	}
	// The order matters for a principal that is allowed: enable and run-now need the trigger
	// enabled and present, disable follows them, delete is last.
	actions := []action{
		{"edit workflow", http.MethodPut, "/api/v1/workflows/wf", workflowBody(t, "wf"), "workflow:write", ok},
		{"run workflow", http.MethodPost, "/api/v1/workflows/wf/execute", []byte(`{}`), "workflow:execute", []int{http.StatusAccepted}},
		{"create trigger", http.MethodPost, "/api/v1/triggers", scheduleTriggerBody(t, "new"), "trigger:create", []int{http.StatusCreated}},
		{"update trigger", http.MethodPut, "/api/v1/triggers/seeded", scheduleTriggerBody(t, "seeded"), "trigger:update", ok},
		{"health", http.MethodGet, "/api/v1/triggers/health", nil, "trigger:manage", ok},
		{"list triggers", http.MethodGet, "/api/v1/triggers", nil, "trigger:manage", ok},
		{"read trigger", http.MethodGet, "/api/v1/triggers/seeded", nil, "trigger:manage", ok},
		{"executions", http.MethodGet, "/api/v1/triggers/seeded/executions", nil, "trigger:manage", ok},
		{"enable trigger", http.MethodPost, "/api/v1/triggers/seeded/enable", nil, "trigger:manage", ok},
		{"run trigger now", http.MethodPost, "/api/v1/triggers/seeded/execute", []byte(`{}`), "trigger:manage", ok},
		{"disable trigger", http.MethodPost, "/api/v1/triggers/seeded/disable", nil, "trigger:manage", ok},
		{"delete trigger", http.MethodDelete, "/api/v1/triggers/seeded", nil, "trigger:manage", []int{http.StatusOK, http.StatusNoContent}},
	}

	set := func(names ...string) map[string]bool {
		m := map[string]bool{}
		for _, n := range names {
			m[n] = true
		}
		return m
	}
	manageRoutes := []string{"health", "list triggers", "read trigger", "executions", "enable trigger", "disable trigger", "delete trigger"}
	principals := []struct {
		name  string
		perms []string
		// allowed lists the actions that succeed; needsExecute the ones refused for a
		// missing workflow:execute. Every other action is refused for the action's own
		// permission (403 INSUFFICIENT_PERMISSIONS naming it).
		allowed      map[string]bool
		needsExecute map[string]bool
	}{
		{"workflow:write alone", []string{"workflow:write"}, set("edit workflow"), nil},
		{"workflow:execute alone", []string{"workflow:execute"}, set("run workflow"), nil},
		{"trigger:create alone", []string{"trigger:create"}, nil, set("create trigger")},
		{"trigger:create + workflow:execute", []string{"trigger:create", "workflow:execute"},
			set("run workflow", "create trigger"), nil},
		{"trigger:update alone", []string{"trigger:update"}, nil, set("update trigger")},
		{"trigger:update + workflow:execute", []string{"trigger:update", "workflow:execute"},
			set("run workflow", "update trigger"), nil},
		{"trigger:manage alone", []string{"trigger:manage"}, set(manageRoutes...), set("run trigger now")},
		{"trigger:manage + workflow:execute", []string{"trigger:manage", "workflow:execute"},
			set(append([]string{"run workflow", "run trigger now"}, manageRoutes...)...), nil},
	}

	for _, p := range principals {
		t.Run(p.name, func(t *testing.T) {
			f := newPermissionIndependenceFixture(t)
			admin := triggerGatePrincipal("seeder", session.AssuranceStrong,
				"workflow:write", "workflow:execute", "trigger:create", "trigger:update", "trigger:manage")
			require.Equal(t, http.StatusCreated, f.do(t, admin, http.MethodPost, "/api/v1/workflows", workflowBody(t, "wf"), "workflow:write").Code)
			require.Equal(t, http.StatusCreated, f.do(t, admin, http.MethodPost, "/api/v1/triggers", scheduleTriggerBody(t, "seeded"), "trigger:create").Code)

			principal := triggerGatePrincipal("p-"+p.name, session.AssuranceStrong, p.perms...)
			for _, a := range actions {
				rec := f.do(t, principal, a.method, a.path, a.body, a.permission)
				switch {
				case p.allowed[a.name]:
					assert.Contains(t, a.okStatuses, rec.Code, "%s must succeed: %s", a.name, rec.Body.String())
				case p.needsExecute[a.name]:
					assert.Equal(t, forbidden, rec.Code, a.name)
					assert.Contains(t, rec.Body.String(), executeRefusal, a.name)
				default:
					assert.Equal(t, forbidden, rec.Code, "%s must be refused: %s", a.name, rec.Body.String())
					assert.Equal(t, refused, codeOf(t, rec), a.name)
					assert.Equal(t, a.permission, permissionDetail(t, rec), "%s names the permission it needs", a.name)
				}
			}
		})
	}
}

// A human without a fresh tap is challenged on create and update before the
// workflow:execute check, whether or not it holds workflow:execute.
func TestTriggerPermissions_NoTapGetsStepUpChallenge(t *testing.T) {
	t.Parallel()
	f := newPermissionIndependenceFixture(t)
	for _, perms := range [][]string{
		{"trigger:create", "trigger:update"},
		{"trigger:create", "trigger:update", "workflow:execute"},
	} {
		human := triggerGatePrincipal("human", session.AssuranceStrong, perms...)
		rec := f.do(t, human, http.MethodPost, "/api/v1/triggers", scheduleTriggerBody(t, "t1"), "")
		assertPresenceChallenge(t, rec, "trigger:create")
		rec = f.do(t, human, http.MethodPut, "/api/v1/triggers/t1", scheduleTriggerBody(t, "t1"), "")
		assertPresenceChallenge(t, rec, "trigger:update")
	}
	assert.Empty(t, storedTriggerIDs(t, f.mgr), "a challenged create stores nothing")
}

// An account holding only trigger:manage is not implicitly granted the new permissions.
func TestTriggerPermissions_ManageDoesNotImplyCreateOrUpdate(t *testing.T) {
	f := newPermissionIndependenceFixture(t)
	manage := triggerGatePrincipal("manager", session.AssuranceStrong, "trigger:manage", "workflow:execute")
	rec := f.do(t, manage, http.MethodPost, "/api/v1/triggers", scheduleTriggerBody(t, "t1"), "trigger:create")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", codeOf(t, rec))
	assert.Equal(t, "trigger:create", permissionDetail(t, rec))
	rec = f.do(t, manage, http.MethodPut, "/api/v1/triggers/t1", scheduleTriggerBody(t, "t1"), "trigger:update")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "trigger:update", permissionDetail(t, rec))
	assert.Empty(t, storedTriggerIDs(t, f.mgr))
}

// An automation-grant principal is refused on every trigger route by the closed route table.
func TestTriggerPermissions_AutomationGrantRefusedOnEveryTriggerRoute(t *testing.T) {
	t.Parallel()
	f := newRunFixture(t)
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	f.srv.SetWorkflowHandler(NewWorkflowHandler(engine, nil, trigger.NewControllerTriggerManager(nil, nil), logging.NewNoopLogger()))

	routes := []struct{ method, template, path string }{
		{http.MethodGet, "/api/v1/triggers/health", "/api/v1/triggers/health"},
		{http.MethodPost, "/api/v1/triggers", "/api/v1/triggers"},
		{http.MethodGet, "/api/v1/triggers", "/api/v1/triggers"},
		{http.MethodGet, "/api/v1/triggers/{id}", "/api/v1/triggers/t1"},
		{http.MethodPut, "/api/v1/triggers/{id}", "/api/v1/triggers/t1"},
		{http.MethodDelete, "/api/v1/triggers/{id}", "/api/v1/triggers/t1"},
		{http.MethodPost, "/api/v1/triggers/{id}/enable", "/api/v1/triggers/t1/enable"},
		{http.MethodPost, "/api/v1/triggers/{id}/disable", "/api/v1/triggers/t1/disable"},
		{http.MethodPost, "/api/v1/triggers/{id}/execute", "/api/v1/triggers/t1/execute"},
		{http.MethodGet, "/api/v1/triggers/{id}/executions", "/api/v1/triggers/t1/executions"},
		{http.MethodPost, "/api/v1/triggers/{id}/claim", "/api/v1/triggers/t1/claim"},
	}
	for i, rt := range routes {
		assert.False(t, automationRouteAllowed(rt.method, rt.template), "%s %s is not in the automation route table", rt.method, rt.template)
		got, ok := f.matchedTemplate(rt.method, rt.path)
		require.True(t, ok, "%s %s must be a registered route", rt.method, rt.path)
		require.Equal(t, rt.template, got)
		req := httptest.NewRequest(rt.method, rt.path, bytes.NewReader([]byte(`{}`)))
		req.RemoteAddr = fmt.Sprintf("10.9.0.%d:5000", i+1)
		req.Header.Set("Authorization", "Bearer "+f.cred)
		rec := httptest.NewRecorder()
		f.srv.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s", rt.method, rt.template)
		assert.Equal(t, "AUTOMATION_ROUTE_DENIED", codeOf(t, rec), "%s %s", rt.method, rt.template)
	}
}
