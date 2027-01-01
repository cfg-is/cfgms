// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func tableNames() []string {
	var names []string
	for _, table := range osquery.SafeTables() {
		names = append(names, table.Name)
	}
	return names
}

func detailList(t *testing.T, entry *business.AuditEntry, key string) []string {
	t.Helper()
	values, ok := entry.Details[key].([]any)
	require.True(t, ok, "%s is a list, got %T", key, entry.Details[key])
	names := make([]string, 0, len(values))
	for _, value := range values {
		names = append(names, fmt.Sprint(value))
	}
	return names
}

func createdRole(t *testing.T, server *Server, tenantID string) string {
	t.Helper()
	rec := createRoleNaming(t, server, tenantID, "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	return id
}

func roleInStore(t *testing.T, server *Server, id string) *common.Role {
	t.Helper()
	role, err := server.rbacManager.GetRBACStore().GetRole(context.Background(), id)
	require.NoError(t, err)
	return role
}

// wireRBACStore puts a manager on store behind the server's RBAC routes.
func wireRBACStore(t *testing.T, server *Server, audits business.AuditStore, store business.RBACStore) {
	t.Helper()
	manager := rbac.NewManagerWithStorage(audits, store)
	require.NoError(t, manager.Initialize(context.Background()))
	t.Cleanup(func() { _ = manager.Close(context.Background()) })
	server.rbacManager, server.rbacService = manager, service.NewRBACService(manager)
}

func TestQuerySetAudit_HoldsEveryNameAndTheDifference(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	tables := tableNames()
	require.Greater(t, len(strings.Join(tables, ",")), 1024, "one text would be cut")
	body := map[string]any{"name": "wide", "description": "every table", "tables": tables, "fact_kinds": []string{"uptime"}, "allow_raw": true}
	rec := serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, body)))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	created := auditEntriesByAction(t, server, querySetAuditCreate)
	require.Len(t, created, 1)
	assert.ElementsMatch(t, tables, detailList(t, created[0], "tables"))
	assert.Equal(t, []string{"uptime"}, detailList(t, created[0], "fact_kinds"))
	assert.Equal(t, true, created[0].Details["allow_raw"])
	assert.Equal(t, "every table", created[0].Details["description"])

	update := map[string]any{"name": "narrow", "tables": []string{"uptime", "processes"}, "fact_kinds": []string{"os"}, "version": 1}
	rec = serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, id, "tenant-a", roleBody(t, update)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	updated := auditEntriesByAction(t, server, querySetAuditUpdate)
	require.Len(t, updated, 1)
	assert.Equal(t, []string{"processes", "uptime"}, detailList(t, updated[0], "tables"))
	assert.Len(t, detailList(t, updated[0], "tables_removed"), len(tables)-2)
	assert.Empty(t, detailList(t, updated[0], "tables_added"))
	assert.Equal(t, []string{"os"}, detailList(t, updated[0], "fact_kinds_added"))
	assert.Equal(t, []string{"uptime"}, detailList(t, updated[0], "fact_kinds_removed"))
	assert.Equal(t, true, updated[0].Details["previous_allow_raw"])
	assert.Equal(t, false, updated[0].Details["allow_raw"])
	assert.Equal(t, "wide", updated[0].Details["previous_name"])
}

func TestRoleQuerySetChange_NeedsAJustification(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	roleID := createdRole(t, server, "tenant-a")
	role := map[string]any{"name": "set-user", "tenant_id": "tenant-a", "query_set_id": "all"}
	handlers := map[string]struct {
		handler      http.HandlerFunc
		method, role string
		body         map[string]any
	}{
		"set route": {server.handleSetRoleQuerySet, http.MethodPut, roleID, map[string]any{"query_set_id": "all"}},
		"update":    {server.handleUpdateRole, http.MethodPut, roleID, role},
		"create":    {server.handleCreateRole, http.MethodPost, "", role},
	}
	for name, tc := range handlers {
		for _, justification := range []string{"", "short", strings.Repeat("x", 1001)} {
			req := asRoleAdmin(roleMutationRequest(tc.method, tc.role, "tenant-a", roleBody(t, tc.body)), "tenant-a")
			req.Header.Set("X-Justification", justification)
			rec := serve(tc.handler, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
			assert.Equal(t, "JUSTIFICATION_REQUIRED", codeOf(t, rec), name)
			assert.Contains(t, rec.Body.String(), "justification", name)
		}
	}
	assert.Empty(t, auditEntriesByAction(t, server, roleQuerySetAudit))
	assert.Equal(t, business.DefaultQuerySetID, roleInStore(t, server, roleID).QuerySetId)

	require.Equal(t, http.StatusCreated, createRoleNaming(t, server, "tenant-a", "all").Code)
	require.Equal(t, http.StatusOK, updateRoleSet(t, server, "tenant-a", roleID, "all").Code)
	entries := auditEntriesByAction(t, server, roleQuerySetAudit)
	require.Len(t, entries, 2, "create and update")
	for _, entry := range entries {
		assert.Equal(t, testJustification, entry.Details["justification"])
	}
}

// otherNodeStore is a real store on which another node changes the query set of a role
// right after this node has read the role.
type otherNodeStore struct {
	business.RBACStore
	next string
}

func (s *otherNodeStore) GetRole(ctx context.Context, id string) (*common.Role, error) {
	role, err := s.RBACStore.GetRole(ctx, id)
	if err == nil && s.next != "" {
		next := s.next
		s.next = ""
		if err := s.SetRoleQuerySet(ctx, id, role.QuerySetId, next); err != nil {
			return nil, err
		}
	}
	return role, err
}

func TestRoleQuerySetChange_ComparesWithTheStore(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	storage, err := interfaces.CreateOSSStorageManager(t.TempDir(), t.TempDir()+"/rbac.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	store := &otherNodeStore{RBACStore: storage.GetRBACStore()}
	wireRBACStore(t, server, storage.GetAuditStore(), store)

	// The set the role has already: nothing is written over the other node's change.
	roleID := createdRole(t, server, "tenant-a")
	store.next = "all"
	rec := updateRoleSet(t, server, "tenant-a", roleID, business.DefaultQuerySetID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "all", roleInStore(t, server, roleID).QuerySetId, "a role update names the set it read")
	rec = setRoleSet(t, server, "tenant-a", roleID, "all")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, auditEntriesByAction(t, server, roleQuerySetAudit), "the same set is no change")

	for name, change := range map[string]func(*testing.T, *Server, string, string, string) *httptest.ResponseRecorder{
		"update": updateRoleSet, "set route": setRoleSet,
	} {
		roleID := createdRole(t, server, "tenant-a")
		store.next = "all"
		rec := change(t, server, "tenant-a", roleID, "agent-default")
		require.Equal(t, http.StatusConflict, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "VERSION_CONFLICT", codeOf(t, rec), name)
		assert.Equal(t, "all", roleInStore(t, server, roleID).QuerySetId, name)
	}
	failures := 0
	for _, entry := range auditEntriesByAction(t, server, roleQuerySetAudit) {
		if entry.Result == business.AuditResultFailure {
			failures++
		}
	}
	assert.Equal(t, 2, failures, "a refused change is corrected in the trail")
}

func TestListRoles_ShowsTheStoredQuerySet(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	roleID := createdRole(t, server, "tenant-a")
	require.NoError(t, server.rbacManager.GetRBACStore().SetRoleQuerySet(context.Background(), roleID, business.DefaultQuerySetID, "all"))
	rec := callHandleListRoles(server, "tenant-a", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	for _, role := range listData(t, rec) {
		if role["id"] == roleID {
			assert.Equal(t, "all", role["query_set_id"])
			updated, err := time.Parse(time.RFC3339, fmt.Sprint(role["updated_at"]))
			require.NoError(t, err)
			assert.WithinDuration(t, time.Now(), updated, time.Hour)
			return
		}
	}
	t.Fatal("the role is not listed")
}

func listData(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var items []map[string]any
	list, ok := decodeBody(t, rec)["data"].([]any)
	require.True(t, ok, rec.Body.String())
	for _, item := range list {
		entry, ok := item.(map[string]any)
		require.True(t, ok)
		items = append(items, entry)
	}
	return items
}

func TestQuerySetNames_AreUniqueAndLimited(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	createTestTenant(t, server, "tenant-b", "")
	createQuerySetFor(t, server, "tenant-a", "Help Desk")
	other := createQuerySetFor(t, server, "tenant-a", "other")
	createQuerySetFor(t, server, "tenant-b", "help desk")

	rename := diskSet("HELP DESK")
	rename["version"] = 1
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"create": serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, diskSet("help desk")))),
		"rename": serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, other, "tenant-a", roleBody(t, rename))),
	} {
		assert.Equal(t, http.StatusConflict, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "QUERY_SET_NAME_TAKEN", codeOf(t, rec), name)
	}
	rec := serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, diskSet("Agent_Default"))))
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	store := server.rbacManager.GetRBACStore()
	for i := 2; i < business.MaxQuerySetsPerTenant; i++ {
		require.NoError(t, store.StoreQuerySet(context.Background(),
			&business.QuerySet{ID: "bulk-" + strconv.Itoa(i), TenantID: "tenant-a", Name: "bulk " + strconv.Itoa(i), Version: 1}))
	}
	rec = serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, diskSet("one more"))))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "QUERY_SET_LIMIT", codeOf(t, rec))
}

func TestQuerySetCatalog_MarksCommandLines(t *testing.T) {
	marked := map[string]bool{}
	for _, table := range queryTableInfos() {
		marked[table.Name] = table.CommandLines
	}
	assert.True(t, marked["processes"])
	assert.False(t, marked["uptime"])
}

// Automation never changes what a role may ask for, whatever its permission list says.
func TestQuerySetChanges_NeedAPerson(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	set := createQuerySetFor(t, server, "tenant-a", "kept")
	roleID := createdRole(t, server, "tenant-a")
	update := diskSet("changed")
	update["version"] = 1
	named := map[string]any{"name": "set-user", "tenant_id": "tenant-a", "query_set_id": "all"}

	for name, channel := range map[string]AuthChannel{
		"relay": AuthChannelRelay, "grant": AuthChannelAutomationGrant, "API key": AuthChannelAPIKey, "unknown": AuthChannelUnknown,
	} {
		principal := &Principal{ID: "automation", TenantID: "tenant-a", Channel: channel,
			Permissions: []string{"rbac:create-query-set", "rbac:update-query-set", "rbac:delete-query-set", "rbac:update-role", "rbac:create-role"}}
		as := func(req *http.Request) *http.Request { return withPrincipal(req, principal) }
		for what, rec := range map[string]*httptest.ResponseRecorder{
			"create":      serve(server.handleCreateQuerySet, as(querySetRequestAs(http.MethodPost, "", "tenant-a", roleBody(t, diskSet("new"))))),
			"update":      serve(server.handleUpdateQuerySet, as(querySetRequestAs(http.MethodPut, set, "tenant-a", roleBody(t, update)))),
			"delete":      serve(server.handleDeleteQuerySet, as(querySetRequestAs(http.MethodDelete, set, "tenant-a", nil))),
			"role create": serve(server.handleCreateRole, as(roleMutationRequest(http.MethodPost, "", "tenant-a", roleBody(t, named)))),
			"role update": serve(server.handleUpdateRole, as(roleMutationRequest(http.MethodPut, roleID, "tenant-a", roleBody(t, named)))),
			"set route": serve(server.handleSetRoleQuerySet, as(roleMutationRequest(http.MethodPut, roleID, "tenant-a",
				roleBody(t, map[string]any{"query_set_id": "all"})))),
		} {
			assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s: %s", name, what, rec.Body.String())
			assert.Equal(t, "INSUFFICIENT_PERMISSIONS", codeOf(t, rec), "%s %s", name, what)
		}
		renamed := map[string]any{"name": "renamed by " + name, "description": "kept set"}
		rec := serve(server.handleUpdateRole, as(roleMutationRequest(http.MethodPut, roleID, "tenant-a", roleBody(t, renamed))))
		assert.Equal(t, http.StatusOK, rec.Code, "%s changes the rest of a role: %s", name, rec.Body.String())
	}
	assert.Equal(t, business.DefaultQuerySetID, roleInStore(t, server, roleID).QuerySetId)
	sets, err := server.rbacManager.GetRBACStore().ListQuerySets(context.Background(), "tenant-a")
	require.NoError(t, err)
	require.Len(t, sets, 1)
	assert.Equal(t, "kept", sets[0].Name)
}

// The same through the real relay path, where a listed permission skips the assurance
// floor and the tap.
func TestRelayRun_CannotCreateAQuerySet(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.grant(t, "dev-a", "msp-a", "exec-sets", []string{"rbac:create-query-set", "rbac:list-query-sets"})
	root := &business.QuerySet{ID: "root-set", TenantID: testRootTenantID, Name: "of the root", Version: 1}
	require.NoError(t, env.srv.rbacManager.GetRBACStore().StoreQuerySet(context.Background(), root))

	res := env.call(t, "dev-a", "exec-sets", http.MethodPost, "/api/v1/rbac/query-sets",
		b64(`{"name":"from a script","tables":["uptime"],"fact_kinds":["uptime"]}`))
	assert.Equal(t, http.StatusForbidden, res.status, string(res.body))
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", res.code(t))
	sets, err := env.srv.rbacManager.GetRBACStore().ListQuerySets(context.Background(), "msp-a")
	require.NoError(t, err)
	assert.Empty(t, sets)

	list := env.call(t, "dev-a", "exec-sets", http.MethodGet, "/api/v1/rbac/query-sets", "")
	require.Equal(t, http.StatusOK, list.status, string(list.body))
	assert.NotContains(t, string(list.body), "root-set", "a run sees its own tenant only")
}

func TestListQuerySets_ShowsTheSetsOfTenantsAbove(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "msp", "")
	createTestTenant(t, server, "client", "msp")
	createTestTenant(t, server, "sibling", "msp")
	createTestTenant(t, server, "below", "client")
	above := createQuerySetFor(t, server, "msp", "from above")
	own := createQuerySetFor(t, server, "client", "own")
	hidden := []string{createQuerySetFor(t, server, "sibling", "sibling"), createQuerySetFor(t, server, "below", "below")}

	rec := serve(server.handleListQuerySets, querySetRequestAs(http.MethodGet, "", "client", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	byID := map[any]map[string]any{}
	for _, set := range listData(t, rec) {
		byID[set["id"]] = set
	}
	assert.Equal(t, map[string]any{
		"id": above, "tenant_id": "msp", "name": "from above", "description": "", "read_only": true, "allow_raw": false,
		"fact_kinds": []any{"uptime"}, "tables": []any{"uptime"},
	}, byID[above], "what is needed to choose it, and nothing else")
	require.Contains(t, byID, any(own))
	assert.Equal(t, false, byID[own]["read_only"])
	for _, id := range hidden {
		assert.NotContains(t, byID, any(id))
	}
}

// assertGetMatchesList reads every set by ID: a set of the list has the content the list
// shows, and any other is 404 QUERY_SET_NOT_FOUND. It returns the IDs of the list.
func assertGetMatchesList(t *testing.T, server *Server, as func(id string) *http.Request, ids ...string) []string {
	t.Helper()
	rec := serve(server.handleListQuerySets, as(""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	listed := map[string]map[string]any{}
	for _, set := range listData(t, rec) {
		listed[set["id"].(string)] = set
		if !slices.Contains(ids, set["id"].(string)) {
			ids = append(ids, set["id"].(string))
		}
	}
	for _, id := range ids {
		rec := serve(server.handleGetQuerySet, as(id))
		if set, ok := listed[id]; ok {
			require.Equal(t, http.StatusOK, rec.Code, "%s: %s", id, rec.Body.String())
			assert.Equal(t, set, responseData(t, rec), id)
			continue
		}
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", id, rec.Body.String())
		assert.Equal(t, "QUERY_SET_NOT_FOUND", codeOf(t, rec), id)
	}
	return slices.Sorted(maps.Keys(listed))
}

func TestGetQuerySet_ShowsWhatTheListShows(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	createTestTenant(t, server, "msp", "")
	createTestTenant(t, server, "client", "msp")
	createTestTenant(t, server, "sibling", "msp")
	above := createQuerySetFor(t, server, "msp", "from above")
	own := createQuerySetFor(t, server, "client", "own")
	sibling := createQuerySetFor(t, server, "sibling", "sibling")

	as := func(id string) *http.Request { return querySetRequestAs(http.MethodGet, id, "client", nil) }
	listed := assertGetMatchesList(t, server, as, above, own, sibling, "no-such-set")
	assert.Subset(t, listed, []string{above, own})

	// Reading a set of a tenant above gives no right to change it.
	update := diskSet("taken over")
	update["version"] = 1
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"update": serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, above, "client", roleBody(t, update))),
		"delete": serve(server.handleDeleteQuerySet, querySetRequestAs(http.MethodDelete, above, "client", nil)),
	} {
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", name, rec.Body.String())
	}

	// A script relay request is locked to its own tenant.
	locked := func(id string) *http.Request {
		req := as(id)
		return req.WithContext(ctxkeys.WithExactTenantLock(req.Context(), "client"))
	}
	listed = assertGetMatchesList(t, server, locked, above, own, sibling)
	assert.Contains(t, listed, own)
	assert.NotContains(t, listed, above)
}

func TestGetQuerySet_RootCallerWithACrossing(t *testing.T) {
	server := setupTestServer(t)
	wireCrossingStore(t, server)
	seedTenantTree(t, server)
	ofMSP := createQuerySetFor(t, server, "msp-a", "msp set")
	ofOther := createQuerySetFor(t, server, "msp-b", "other set")
	seedCrossing(t, server, "bg-sets", "msp-a", rootOperator().ID, rootOperator().ID, business.TenantCrossingKindBreakGlass)

	as := func(id string) *http.Request {
		req := withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/rbac/query-sets/"+id, nil), rootOperator())
		return mux.SetURLVars(req, map[string]string{"id": id})
	}
	listed := assertGetMatchesList(t, server, as, ofMSP)
	assert.Contains(t, listed, ofMSP)
	assertCrossingChallenge(t, serve(server.handleGetQuerySet, as(ofOther)), "msp-b")
}

func TestCreateQuerySet_RootCallerDefaultsToTheRootTenant(t *testing.T) {
	server := setupTestServer(t)
	person := rootOperator()
	person.Channel = AuthChannelWebCookie
	req := withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/rbac/query-sets", roleBody(t, diskSet("root set"))), person)
	rec := serve(server.handleCreateQuerySet, req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, testRootTenantID, responseData(t, rec)["tenant_id"])
}

func TestRoleBody_IsLimited(t *testing.T) {
	server := setupTestServer(t)
	createTestTenant(t, server, "tenant-a", "")
	roleID := createdRole(t, server, "tenant-a")
	large := map[string]any{"name": "large", "tenant_id": "tenant-a", "permissions": []string{strings.Repeat("x", querySetMaxBody)}}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"create": serve(server.handleCreateRole, asRoleAdmin(roleMutationRequest(http.MethodPost, "", "tenant-a", roleBody(t, large)), "tenant-a")),
		"update": serve(server.handleUpdateRole, asRoleAdmin(roleMutationRequest(http.MethodPut, roleID, "tenant-a", roleBody(t, large)), "tenant-a")),
	} {
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "INVALID_JSON", codeOf(t, rec), name)
	}
}

// PostgreSQL refuses a write to another tenant than the caller's own. An administrator
// of a parent tenant, whom the API allows, still changes a role and a set of a tenant
// below. Skipped without a PostgreSQL server.
func TestPostgres_ParentAdminChangesRolesAndSetsBelow(t *testing.T) {
	storage, err := interfaces.CreateClusterStorageManager(skipRegistrationHookTestIfNoPostgres(t), "test-hmac-key-32-bytes-padding--", nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	server := setupTestServer(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	parent, child := "qsp-"+suffix, "qsc-"+suffix
	createTestTenant(t, server, parent, "")
	createTestTenant(t, server, child, parent)
	wireRBACStore(t, server, storage.GetAuditStore(), storage.GetRBACStore())
	t.Cleanup(func() {
		assert.NoError(t, server.rbacManager.DeleteRolesByTenant(context.Background(), child))
		assert.NoError(t, server.rbacManager.DeleteQuerySetsByTenant(context.Background(), child))
	})

	below := func(body map[string]any) map[string]any { body["tenant_id"] = child; return body }
	rec := serve(server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", parent, roleBody(t, below(diskSet("of the child")))))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	set, _ := responseData(t, rec)["id"].(string)
	update := diskSet("changed from above")
	update["version"] = 1
	rec = serve(server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, set, parent, roleBody(t, update)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	role := below(map[string]any{"name": "desk"})
	rec = serve(server.handleCreateRole, asRoleAdmin(roleMutationRequest(http.MethodPost, "", parent, roleBody(t, role)), parent))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	roleID, _ := responseData(t, rec)["id"].(string)
	rec = updateRoleSet(t, server, parent, roleID, "")
	require.Equal(t, http.StatusOK, rec.Code, "a plain update: %s", rec.Body.String())
	rec = updateRoleSet(t, server, parent, roleID, "agent-default")
	require.Equal(t, http.StatusOK, rec.Code, "an update with a set: %s", rec.Body.String())
	rec = setRoleSet(t, server, parent, roleID, set)
	require.Equal(t, http.StatusOK, rec.Code, "the set route: %s", rec.Body.String())
	ctx := querySetRequestAs(http.MethodGet, "", child, nil).Context()
	stored, err := storage.GetRBACStore().GetRole(ctx, roleID)
	require.NoError(t, err)
	assert.Equal(t, set, stored.QuerySetId)
	assert.Equal(t, "set-user", stored.Name)

	rec = setRoleSet(t, server, parent, roleID, business.DefaultQuerySetID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = serve(server.handleDeleteQuerySet, querySetRequestAs(http.MethodDelete, set, parent, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = serve(server.handleDeleteRole, asRoleAdmin(roleMutationRequest(http.MethodDelete, roleID, parent, nil), parent))
	require.Equal(t, http.StatusOK, rec.Code, "deleting the role: %s", rec.Body.String())
	_, err = storage.GetRBACStore().GetRole(ctx, roleID)
	assert.Error(t, err, "the role is gone from the store")
}
