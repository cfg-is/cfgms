// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// querySetRequestAs builds a request for a query set handler as a caller
// confined to tenantID.
func querySetRequestAs(method, id, tenantID string, body io.Reader) *http.Request {
	url := "/api/v1/rbac/query-sets"
	if id != "" {
		url += "/" + id
	}
	req := httptest.NewRequest(method, url, body)
	req = withPrincipal(req, &Principal{ID: "set-admin-" + tenantID, TenantID: tenantID, Channel: AuthChannelWebCookie})
	if id != "" {
		req = mux.SetURLVars(req, map[string]string{"id": id})
	}
	return req
}

// asRoleAdmin adds the principal the authentication middleware sets: a change of
// a role's query set is audited under it.
func asRoleAdmin(req *http.Request, tenantID string) *http.Request {
	return withPrincipal(req, &Principal{ID: "role-admin-" + tenantID, TenantID: tenantID, Channel: AuthChannelWebCookie})
}

func serve(handler http.HandlerFunc, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func diskSet(name string) map[string]any {
	return map[string]any{"name": name, "fact_kinds": []string{"uptime"}, "tables": []string{"uptime"}}
}

func createQuerySetFor(t *testing.T, server *Server, tenantID, name string) string {
	t.Helper()
	rec := serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", tenantID, roleBody(t, diskSet(name))))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	return id
}

func createRoleNaming(t *testing.T, server *Server, tenantID, querySetID string) *httptest.ResponseRecorder {
	t.Helper()
	fields := map[string]any{"name": "set-user", "description": "uses a set", "tenant_id": tenantID}
	if querySetID != "" {
		fields["query_set_id"] = querySetID
	}
	return serve(server.handleCreateRole, asRoleAdmin(roleMutationRequest(http.MethodPost, "", tenantID, roleBody(t, fields)), tenantID))
}

func updateRoleSet(t *testing.T, server *Server, tenantID, roleID, querySetID string) *httptest.ResponseRecorder {
	t.Helper()
	fields := map[string]any{"name": "set-user", "description": "uses a set"}
	if querySetID != "" {
		fields["query_set_id"] = querySetID
	}
	return serve(server.handleUpdateRole, asRoleAdmin(roleMutationRequest(http.MethodPut, roleID, tenantID, roleBody(t, fields)), tenantID))
}

func TestQuerySetAPI_LifecycleAndAudit(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")

	body := diskSet("uptime only")
	body["id"] = "chosen-by-client"
	rec := serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, body)))
	require.Equal(t, http.StatusBadRequest, rec.Code, "the server assigns IDs: %s", rec.Body.String())

	id := createQuerySetFor(t, server, "tenant-a", "uptime only")

	list := serve(server.handleListQuerySets, querySetRequestAs(http.MethodGet, "", "tenant-a", nil))
	require.Equal(t, http.StatusOK, list.Code, list.Body.String())
	for _, want := range []string{id, "minimal-technician", "agent-default", "all"} {
		assert.Contains(t, list.Body.String(), `"`+want+`"`)
	}

	update := diskSet("uptime renamed")
	update["version"] = 1
	rec = serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, id, "tenant-a", roleBody(t, update)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 2, responseData(t, rec)["version"])

	rec = serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, id, "tenant-a", roleBody(t, update)))
	require.Equal(t, http.StatusConflict, rec.Code, "a stale version is a lost update: %s", rec.Body.String())
	assert.Equal(t, "VERSION_CONFLICT", codeOf(t, rec))

	rec = serve(server.handleDeleteQuerySet, querySetRequestAs(http.MethodDelete, id, "tenant-a", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = serve(server.handleGetQuerySet, querySetRequestAs(http.MethodGet, id, "tenant-a", nil))
	assert.Equal(t, http.StatusNotFound, rec.Code)

	for _, action := range []string{querySetAuditCreate, querySetAuditUpdate, querySetAuditDelete} {
		entries := auditEntriesByAction(t, server, action)
		require.Len(t, entries, 1, action)
		assert.Equal(t, "tenant-a", entries[0].TenantID, action)
		assert.Equal(t, "set-admin-tenant-a", entries[0].UserID, action)
	}
}

func TestQuerySetAPI_ShippedSetsAreReadOnly(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")

	for _, id := range []string{"minimal-technician", "agent-default", "all"} {
		rec := serve(server.handleGetQuerySet, querySetRequestAs(http.MethodGet, id, "tenant-a", nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, true, responseData(t, rec)["read_only"])

		update := diskSet("mine")
		update["version"] = 1
		rec = serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, id, "tenant-a", roleBody(t, update)))
		assert.Equal(t, http.StatusForbidden, rec.Code, "update %s", id)
		rec = serve(server.handleDeleteQuerySet, querySetRequestAs(http.MethodDelete, id, "tenant-a", nil))
		assert.Equal(t, http.StatusForbidden, rec.Code, "delete %s", id)
	}
}

func TestQuerySetAPI_Refusals(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")

	cases := map[string]struct {
		body map[string]any
		says string
	}{
		"unknown kind":   {map[string]any{"name": "s", "fact_kinds": []string{"nope"}}, "nope"},
		"unreviewed":     {map[string]any{"name": "s", "tables": []string{"not_a_table"}}, "not_a_table"},
		"closed":         {map[string]any{"name": "s", "tables": []string{"curl"}}, "table curl is closed"},
		"risky":          {map[string]any{"name": "s", "tables": []string{"file"}}, "table file is risky"},
		"missing tables": {map[string]any{"name": "s", "fact_kinds": []string{"uptime"}}, "uptime"},
		"shipped name":   {map[string]any{"name": "all"}, "all"},
		"no name":        {map[string]any{"name": ""}, "query set"},
	}
	for name, tc := range cases {
		rec := serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, tc.body)))
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, rec.Body.String(), tc.says, name)
	}
	assert.Empty(t, auditEntriesByAction(t, server, querySetAuditCreate))
}

func TestQuerySetAPI_OtherTenantsSetsStayHidden(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	createTestTenant(t, server, "tenant-b", "")
	createTestTenant(t, server, "client-a", "tenant-a")
	setB := createQuerySetFor(t, server, "tenant-b", "b only")
	setA := createQuerySetFor(t, server, "tenant-a", "a only")
	setClient := createQuerySetFor(t, server, "client-a", "client only")

	update := diskSet("taken over")
	update["version"] = 1
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"get":    serve(server.handleGetQuerySet, querySetRequestAs(http.MethodGet, setB, "tenant-a", nil)),
		"update": serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, setB, "tenant-a", roleBody(t, update))),
		"delete": serve(server.handleDeleteQuerySet, querySetRequestAs(http.MethodDelete, setB, "tenant-a", nil)),
	} {
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", name, rec.Body.String())
	}
	list := serve(server.handleListQuerySets, querySetRequestAs(http.MethodGet, "", "tenant-a", nil))
	assert.NotContains(t, list.Body.String(), setB)

	nonexistent := createRoleNaming(t, server, "tenant-a", "no-such-set")
	require.Equal(t, http.StatusBadRequest, nonexistent.Code, nonexistent.Body.String())
	for name, set := range map[string]string{"sibling": setB, "below": setClient} {
		rec := createRoleNaming(t, server, "tenant-a", set)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		assert.Equal(t, codeOf(t, nonexistent), codeOf(t, createRoleNaming(t, server, "tenant-a", set)), name)
		assert.Contains(t, rec.Body.String(), "Query set does not exist", name)
	}
	rec := createRoleNaming(t, server, "client-a", setA)
	assert.Equal(t, http.StatusCreated, rec.Code, "a set of a tenant above: %s", rec.Body.String())

	rec = createRoleNaming(t, server, "tenant-a", "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	roleID, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	for name, set := range map[string]string{"sibling": setB, "below": setClient, "nonexistent": "no-such-set"} {
		for route, rec := range map[string]*httptest.ResponseRecorder{
			"update":    updateRoleSet(t, server, "tenant-a", roleID, set),
			"set route": setRoleSet(t, server, "tenant-a", roleID, set),
		} {
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s %s: %s", route, name, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "Query set does not exist", "%s %s", route, name)
		}
	}
}

func setRoleSet(t *testing.T, server *Server, tenantID, roleID, querySetID string) *httptest.ResponseRecorder {
	t.Helper()
	body := roleBody(t, map[string]any{"query_set_id": querySetID})
	return serve(server.handleSetRoleQuerySet, asRoleAdmin(roleMutationRequest(http.MethodPut, roleID, tenantID, body), tenantID))
}

func TestSetRoleQuerySetAPI_ChangesTheSetAloneAndIsAudited(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	createTestTenant(t, server, "tenant-b", "")
	set := createQuerySetFor(t, server, "tenant-a", "a set")
	rec := createRoleNaming(t, server, "tenant-a", "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	roleID, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)

	// A permission change the node's cache does not hold.
	store := server.rbacManager.GetRBACStore()
	role, err := store.GetRole(context.Background(), roleID)
	require.NoError(t, err)
	role.PermissionIds = []string{"steward.read"}
	require.NoError(t, store.UpdateRole(context.Background(), role))

	rec = setRoleSet(t, server, "tenant-a", roleID, set)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	role, err = store.GetRole(context.Background(), roleID)
	require.NoError(t, err)
	assert.Equal(t, set, role.QuerySetId)
	assert.Equal(t, []string{"steward.read"}, role.PermissionIds)

	entries := auditEntriesByAction(t, server, roleQuerySetAudit)
	require.Len(t, entries, 1)
	assert.Equal(t, business.DefaultQuerySetID, entries[0].Details["previous_query_set"])
	assert.Equal(t, set, entries[0].Details["new_query_set"])
	assert.Equal(t, testJustification, entries[0].Details["justification"])

	assert.Equal(t, http.StatusNotFound, setRoleSet(t, server, "tenant-b", roleID, "all").Code)
	assert.Equal(t, http.StatusForbidden, setRoleSet(t, server, "tenant-a", "system.admin", "all").Code)
	assert.Equal(t, http.StatusBadRequest, setRoleSet(t, server, "tenant-a", roleID, "").Code)
}

// A set deleted while a role is given it leaves the role naming no set, which
// grants nothing. The role still reads and can be changed.
func TestRoleNamingADeletedQuerySet(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	rec := createRoleNaming(t, server, "tenant-a", "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	roleID, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	require.NoError(t, server.rbacManager.SetRoleQuerySet(context.Background(), roleID, business.DefaultQuerySetID, "deleted-set"))

	rec = serve(server.handleGetRole, roleMutationRequest(http.MethodGet, roleID, "tenant-a", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "deleted-set", responseData(t, rec)["query_set_id"])
	list := callHandleListRoles(server, "tenant-a", "")
	assert.Equal(t, http.StatusOK, list.Code, list.Body.String())
	rec = updateRoleSet(t, server, "tenant-a", roleID, "")
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = serve(server.handleGetQuerySet, querySetRequestAs(http.MethodGet, "deleted-set", "tenant-a", nil))
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestQuerySetAPI_RootCallerNeedsACrossing(t *testing.T) {
	server := setupTestServer(t)
	wireCrossingStore(t, server)
	seedTenantTree(t, server)
	id := createQuerySetFor(t, server, "client-1", "client set")

	root := func(method string, body io.Reader) *http.Request {
		req := httptest.NewRequest(method, "/api/v1/rbac/query-sets/"+id, body)
		return mux.SetURLVars(withPrincipal(req, rootOperator()), map[string]string{"id": id})
	}
	assertCrossingChallenge(t, serve(server.handleGetQuerySet, root(http.MethodGet, nil)), "msp-a")
	assertCrossingChallenge(t, serve(server.handleDeleteQuerySet, root(http.MethodDelete, nil)), "msp-a")
	update := diskSet("changed by root")
	update["version"] = 1
	assertCrossingChallenge(t, serve(server.handleUpdateQuerySet, root(http.MethodPut, roleBody(t, update))), "msp-a")

	body := diskSet("made by root")
	body["tenant_id"] = "client-1"
	req := withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/rbac/query-sets", roleBody(t, body)), rootOperator())
	assertCrossingChallenge(t, serve(server.handleCreateQuerySet, req), "msp-a")

	list := serve(server.handleListQuerySets,
		withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/rbac/query-sets", nil), rootOperator()))
	require.Equal(t, http.StatusOK, list.Code, list.Body.String())
	assert.NotContains(t, list.Body.String(), id)
}

func TestRoleQuerySetAPI_KeptUnlessNamedAndChangeAudited(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	set := createQuerySetFor(t, server, "tenant-a", "a set")

	rec := createRoleNaming(t, server, "tenant-a", "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	roleID, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	assert.Equal(t, business.DefaultQuerySetID, responseData(t, rec)["query_set_id"])

	rec = updateRoleSet(t, server, "tenant-a", roleID, set)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, set, responseData(t, rec)["query_set_id"])

	rec = updateRoleSet(t, server, "tenant-a", roleID, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, set, responseData(t, rec)["query_set_id"], "an update without a set keeps it")
	rec = serve(server.handleGetRole, roleMutationRequest(http.MethodGet, roleID, "tenant-a", nil))
	assert.Equal(t, set, responseData(t, rec)["query_set_id"])

	entries := auditEntriesByAction(t, server, roleQuerySetAudit)
	require.Len(t, entries, 1, "only the change is audited")
	assert.Equal(t, business.DefaultQuerySetID, entries[0].Details["previous_query_set"])
	assert.Equal(t, set, entries[0].Details["new_query_set"])
	assert.Equal(t, "tenant-a", entries[0].TenantID)
	assert.NotEmpty(t, entries[0].UserID)

	rec = serve(server.handleDeleteQuerySet, querySetRequestAs(http.MethodDelete, set, "tenant-a", nil))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "1 role(s)")
}

func TestQuerySetAPI_NothingChangesWithoutTheAuditRecord(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	set := createQuerySetFor(t, server, "tenant-a", "kept")
	rec := createRoleNaming(t, server, "tenant-a", "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	roleID, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	require.NoError(t, server.auditManager.Stop(context.Background()))

	update := diskSet("lost")
	update["version"] = 1
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"create":   serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, diskSet("new")))),
		"update":   serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, set, "tenant-a", roleBody(t, update))),
		"delete":   serve(server.handleDeleteQuerySet, querySetRequestAs(http.MethodDelete, set, "tenant-a", nil)),
		"role set": updateRoleSet(t, server, "tenant-a", roleID, set),
	} {
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec), name)
	}
	stored, err := server.rbacManager.GetRBACStore().ListQuerySets(context.Background(), "tenant-a")
	require.NoError(t, err)
	require.Len(t, stored, 1)
	assert.Equal(t, "kept", stored[0].Name)
	assert.EqualValues(t, 1, stored[0].Version)
	role, err := server.rbacManager.GetRBACStore().GetRole(context.Background(), roleID)
	require.NoError(t, err)
	assert.Equal(t, business.DefaultQuerySetID, role.QuerySetId)
}

func TestQuerySetAPI_CatalogListsKindsAndTables(t *testing.T) {
	server := setupTestServer(t)
	rec := serve(server.handleListQueryFactKinds, querySetRequestAs(http.MethodGet, "", "tenant-a", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	data := responseData(t, rec)
	assert.NotEmpty(t, data["kinds"])
	assert.NotEmpty(t, data["tables"])
	assert.Contains(t, data["risky_tables"], map[string]any{
		"name": "groups",
		"risks": []any{map[string]any{
			"platforms": []any{"linux"},
			"reason":    "without a condition it can ask the directory server of a joined device for every account",
		}},
	})
}
