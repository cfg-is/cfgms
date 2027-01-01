// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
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
	t.Parallel()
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
	t.Parallel()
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

func setRoleLimit(t *testing.T, server *Server, tenantID, roleID string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	return serve(server.handleSetRoleQueryLimit,
		asRoleAdmin(roleMutationRequest(http.MethodPut, roleID, tenantID, roleBody(t, body)), tenantID))
}

func TestSetRoleQueryLimitAPI_ChangesTheLimitAloneAndIsAudited(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	createTestTenant(t, server, "tenant-b", "")
	roleID := createdRole(t, server, "tenant-a")

	// A permission change the node's cache does not hold.
	store := server.rbacManager.GetRBACStore()
	role := roleInStore(t, server, roleID)
	role.PermissionIds = []string{"steward.read"}
	require.NoError(t, store.UpdateRole(context.Background(), role))

	rec := setRoleLimit(t, server, "tenant-a", roleID, map[string]any{"query_limit": 120})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 120, responseData(t, rec)["query_limit"])
	role = roleInStore(t, server, roleID)
	assert.EqualValues(t, 120, role.QueryLimit)
	assert.Equal(t, business.DefaultQuerySetID, role.QuerySetId)
	assert.Equal(t, []string{"steward.read"}, role.PermissionIds)
	rec = serve(server.handleGetRole, roleMutationRequest(http.MethodGet, roleID, "tenant-a", nil))
	assert.EqualValues(t, 120, responseData(t, rec)["query_limit"])
	limits := map[any]any{}
	for _, listed := range listData(t, callHandleListRoles(server, "tenant-a", "")) {
		limits[listed["id"]] = listed["query_limit"]
	}
	assert.EqualValues(t, 120, limits[roleID])

	rec = setRoleLimit(t, server, "tenant-a", roleID, map[string]any{"query_limit": 120})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	entries := auditEntriesByAction(t, server, roleQueryLimitAudit)
	require.Len(t, entries, 1, "the same limit is no change")
	assert.EqualValues(t, business.DefaultQueryLimit, entries[0].Details["previous_query_limit"])
	assert.EqualValues(t, 120, entries[0].Details["new_query_limit"])
	assert.Equal(t, testJustification, entries[0].Details["justification"])
	assert.Equal(t, "tenant-a", entries[0].TenantID)
	assert.Equal(t, "role-admin-tenant-a", entries[0].UserID)

	for name, body := range map[string]map[string]any{
		"zero": {"query_limit": 0}, "negative": {"query_limit": -1}, "too high": {"query_limit": 6001},
		"absent": {}, "text": {"query_limit": "9"}, "unknown field": {"query_limit": 9, "name": "x"},
	} {
		rec := setRoleLimit(t, server, "tenant-a", roleID, body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "INVALID_QUERY_LIMIT", codeOf(t, rec), name)
	}
	req := asRoleAdmin(roleMutationRequest(http.MethodPut, roleID, "tenant-a", roleBody(t, map[string]any{"query_limit": 9})), "tenant-a")
	req.Header.Set("X-Justification", "short")
	rec = serve(server.handleSetRoleQueryLimit, req)
	assert.Equal(t, "JUSTIFICATION_REQUIRED", codeOf(t, rec), rec.Body.String())
	nine := map[string]any{"query_limit": 9}
	assert.Equal(t, http.StatusNotFound, setRoleLimit(t, server, "tenant-b", roleID, nine).Code)
	rec = setRoleLimit(t, server, "tenant-a", "system.admin", nine)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "SYSTEM_ROLE_IMMUTABLE", codeOf(t, rec))
	assert.EqualValues(t, 120, roleInStore(t, server, roleID).QueryLimit)
	assert.Len(t, auditEntriesByAction(t, server, roleQueryLimitAudit), 1)

	require.NoError(t, server.auditManager.Stop(context.Background()))
	rec = setRoleLimit(t, server, "tenant-a", roleID, nine)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
	assert.EqualValues(t, 120, roleInStore(t, server, roleID).QueryLimit)
}

func TestRoleQueryLimitAPI_CreateAndUpdate(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	create := func(fields map[string]any, justification string) *httptest.ResponseRecorder {
		fields["name"], fields["tenant_id"] = "limited", "tenant-a"
		req := asRoleAdmin(roleMutationRequest(http.MethodPost, "", "tenant-a", roleBody(t, fields)), "tenant-a")
		req.Header.Set("X-Justification", justification)
		return serve(server.handleCreateRole, req)
	}

	for _, limit := range []int{-1, 6001} {
		rec := create(map[string]any{"query_limit": limit}, testJustification)
		assert.Equal(t, "INVALID_QUERY_LIMIT", codeOf(t, rec), rec.Body.String())
	}
	rec := create(map[string]any{"query_limit": 600}, "")
	assert.Equal(t, "JUSTIFICATION_REQUIRED", codeOf(t, rec), rec.Body.String())
	rec = create(map[string]any{"query_limit": business.DefaultQueryLimit}, testJustification)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.EqualValues(t, business.DefaultQueryLimit, responseData(t, rec)["query_limit"])
	assert.Empty(t, auditEntriesByAction(t, server, roleQueryLimitAudit))
	assert.Empty(t, auditEntriesByAction(t, server, roleQuerySetAudit))

	rec = create(map[string]any{"query_limit": 600}, testJustification)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.EqualValues(t, 600, responseData(t, rec)["query_limit"])
	roleID, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	entries := auditEntriesByAction(t, server, roleQueryLimitAudit)
	require.Len(t, entries, 1)
	assert.EqualValues(t, 600, entries[0].Details["new_query_limit"])
	assert.Equal(t, roleID, entries[0].ResourceID)
	assert.Empty(t, auditEntriesByAction(t, server, roleQuerySetAudit))

	rec = create(map[string]any{"query_limit": 700, "query_set_id": "agent-default"}, testJustification)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	entries = auditEntriesByAction(t, server, roleQuerySetAudit)
	require.Len(t, entries, 1, "one event for one create")
	assert.EqualValues(t, 700, entries[0].Details["new_query_limit"])
	assert.Equal(t, "agent-default", entries[0].Details["new_query_set"])
	assert.Len(t, auditEntriesByAction(t, server, roleQueryLimitAudit), 1)

	update := func(fields map[string]any) *httptest.ResponseRecorder {
		fields["name"] = "renamed"
		return serve(server.handleUpdateRole,
			asRoleAdmin(roleMutationRequest(http.MethodPut, roleID, "tenant-a", roleBody(t, fields)), "tenant-a"))
	}
	rec = update(map[string]any{"query_limit": 9})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "INVALID_QUERY_LIMIT", codeOf(t, rec))
	assert.Contains(t, rec.Body.String(), "/query-limit")
	for _, fields := range []map[string]any{{}, {"query_limit": 600}, {"query_set_id": "all"}} {
		rec = update(fields)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.EqualValues(t, 600, responseData(t, rec)["query_limit"])
		assert.EqualValues(t, 600, roleInStore(t, server, roleID).QueryLimit)
	}
}

// otherLimitStore changes the limit of a role right after it was read, as another node does.
type otherLimitStore struct {
	business.RBACStore
	next int32
}

func (s *otherLimitStore) GetRole(ctx context.Context, id string) (*common.Role, error) {
	role, err := s.RBACStore.GetRole(ctx, id)
	if err == nil && s.next != 0 {
		next := s.next
		s.next = 0
		if err := s.SetRoleQueryLimit(ctx, id, role.QueryLimit, next); err != nil {
			return nil, err
		}
	}
	return role, err
}

func TestSetRoleQueryLimitAPI_SecondWriterIsRefused(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	storage, err := interfaces.CreateOSSStorageManager(t.TempDir(), t.TempDir()+"/rbac.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	store := &otherLimitStore{RBACStore: storage.GetRBACStore()}
	wireRBACStore(t, server, storage.GetAuditStore(), store)
	roleID := createdRole(t, server, "tenant-a")

	store.next = 200
	rec := setRoleLimit(t, server, "tenant-a", roleID, map[string]any{"query_limit": 300})
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "QUERY_LIMIT_CONFLICT", codeOf(t, rec))
	assert.EqualValues(t, 200, roleInStore(t, server, roleID).QueryLimit)
	var results []business.AuditResult
	for _, entry := range auditEntriesByAction(t, server, roleQueryLimitAudit) {
		results = append(results, entry.Result)
	}
	assert.ElementsMatch(t, []business.AuditResult{business.AuditResultSuccess, business.AuditResultFailure}, results)
}

func TestSetRoleQueryLimitAPI_NeedsAPerson(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	roleID := createdRole(t, server, "tenant-a")
	for name, channel := range map[string]AuthChannel{
		"relay": AuthChannelRelay, "grant": AuthChannelAutomationGrant, "API key": AuthChannelAPIKey, "unknown": AuthChannelUnknown,
	} {
		principal := &Principal{ID: "automation", TenantID: "tenant-a", Channel: channel,
			Permissions: []string{"rbac:update-role", "rbac:create-role"}}
		for what, rec := range map[string]*httptest.ResponseRecorder{
			"limit route": serve(server.handleSetRoleQueryLimit, withPrincipal(
				roleMutationRequest(http.MethodPut, roleID, "tenant-a", roleBody(t, map[string]any{"query_limit": 9})), principal)),
			"create": serve(server.handleCreateRole, withPrincipal(roleMutationRequest(http.MethodPost, "", "tenant-a",
				roleBody(t, map[string]any{"name": "fast", "tenant_id": "tenant-a", "query_limit": 6000})), principal)),
		} {
			assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s: %s", name, what, rec.Body.String())
			assert.Equal(t, "INSUFFICIENT_PERMISSIONS", codeOf(t, rec), "%s %s", name, what)
		}
	}
	assert.EqualValues(t, business.DefaultQueryLimit, roleInStore(t, server, roleID).QueryLimit)
	assert.Empty(t, auditEntriesByAction(t, server, roleQueryLimitAudit))
}

func TestGetSubjectRolesAPI_ShowsTheStoredSetAndLimit(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	roleID := createdRole(t, server, "tenant-a")
	const subject = "limit-subject"
	createSubjectForTenant(t, server, "tenant-a", subject, "Limit Subject")
	rec := callHandleAssignSubjectRole(server, "tenant-a", subject, roleID)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	// Changes that another node made: this node's memory does not hold them.
	store := server.rbacManager.GetRBACStore()
	require.NoError(t, store.SetRoleQuerySet(context.Background(), roleID, business.DefaultQuerySetID, "all"))
	require.NoError(t, store.SetRoleQueryLimit(context.Background(), roleID, business.DefaultQueryLimit, 90))

	rec = callHandleGetSubjectRoles(server, "tenant-a", subject)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	roles := listData(t, rec)
	require.Len(t, roles, 1)
	assert.Equal(t, "all", roles[0]["query_set_id"])
	assert.EqualValues(t, 90, roles[0]["query_limit"])
	updated, err := time.Parse(time.RFC3339, fmt.Sprint(roles[0]["updated_at"]))
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), updated, time.Hour)
}

// changedRoleStore cannot read roles when err is set, and holds no role gone, as after
// another node deleted it.
type changedRoleStore struct {
	business.RBACStore
	err  error
	gone string
}

func (s *changedRoleStore) GetRole(ctx context.Context, id string) (*common.Role, error) {
	if s.err != nil {
		return nil, s.err
	}
	if id == s.gone {
		return s.RBACStore.GetRole(ctx, "no-such-role")
	}
	return s.RBACStore.GetRole(ctx, id)
}

func (s *changedRoleStore) ListRoles(ctx context.Context, tenantID string) ([]*common.Role, error) {
	if s.err != nil {
		return nil, s.err
	}
	roles, err := s.RBACStore.ListRoles(ctx, tenantID)
	return slices.DeleteFunc(roles, func(role *common.Role) bool { return role.Id == s.gone }), err
}

func TestGetSubjectRolesAPI_RoleThatCannotBeRead(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	storage, err := interfaces.CreateOSSStorageManager(t.TempDir(), t.TempDir()+"/rbac.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	store := &changedRoleStore{RBACStore: storage.GetRBACStore()}
	wireRBACStore(t, server, storage.GetAuditStore(), store)
	roleID := createdRole(t, server, "tenant-a")
	const subject = "read-subject"
	createSubjectForTenant(t, server, "tenant-a", subject, "Read Subject")
	rec := callHandleAssignSubjectRole(server, "tenant-a", subject, roleID)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	store.err = errors.New("disk failure at /var/lib/cfgms")
	rec = callHandleGetSubjectRoles(server, "tenant-a", subject)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "STORE_ERROR", codeOf(t, rec))
	assert.NotContains(t, rec.Body.String(), "/var/lib")

	// Another node deleted the role after the assignments were read.
	store.err, store.gone = nil, roleID
	rec = callHandleGetSubjectRoles(server, "tenant-a", subject)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), roleID)
}

func TestCreateQuerySet_TenantThatCannotBeRead(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	create := func(ctx context.Context) *httptest.ResponseRecorder {
		req := querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, diskSet("unread")))
		return serve(server.handleCreateQuerySet, req.WithContext(ctx))
	}
	person := querySetRequestAs(http.MethodPost, "", "tenant-a", nil).Context()
	manager := server.tenantManager
	server.tenantManager = nil
	rec := create(person)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "SERVICE_UNAVAILABLE", codeOf(t, rec))

	server.tenantManager = manager
	ended, cancel := context.WithCancel(person)
	cancel()
	rec = create(ended)
	assert.GreaterOrEqual(t, rec.Code, http.StatusInternalServerError, rec.Body.String())
	for _, set := range listData(t, serve(server.handleListQuerySets, querySetRequestAs(http.MethodGet, "", "tenant-a", nil))) {
		assert.NotEqual(t, "unread", set["name"])
	}
}

func TestCreateQuerySet_TenantThatDoesNotExist(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	body := diskSet("orphan")
	body["tenant_id"] = "no-such-tenant"
	as := func(person *Principal) *httptest.ResponseRecorder {
		person.Channel = AuthChannelWebCookie
		return serve(server.handleCreateQuerySet,
			withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/rbac/query-sets", roleBody(t, body)), person))
	}
	// A root caller that the crossing boundary does not hold: its scope holds every
	// tenant ID, one that does not exist included.
	rec := as(&Principal{ID: "root-cert", GlobalScope: true, CertSerial: "01"})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "INVALID_QUERY_SET", codeOf(t, rec))
	assert.Contains(t, rec.Body.String(), "Tenant does not exist")

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"tenant caller":             serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, body))),
		"root caller with boundary": as(rootOperator()),
	} {
		assert.Equal(t, "TENANT_SCOPE_VIOLATION", codeOf(t, rec), "%s: the scope refusal comes first: %s", name, rec.Body.String())
	}

	sets, err := server.rbacManager.GetRBACStore().ListQuerySets(context.Background(), "no-such-tenant")
	require.NoError(t, err)
	assert.Empty(t, sets)
	assert.Empty(t, auditEntriesByAction(t, server, querySetAuditCreate))
}
