// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Custom roles through the real REST router, so that every request passes the validation
// middleware the handler tests skip.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	rolesPath       = "/api/v1/rbac/roles"
	permissionsPath = "/api/v1/rbac/permissions"
	roleTestChild   = "as-msp-a-client"
)

func roleCaller(tenantID string) *Principal {
	caller := asTenantCaller(tenantID)
	caller.Permissions = []string{"rbac:create-role", "rbac:update-role", "rbac:delete-role",
		"rbac:read-role", "rbac:list-roles", "rbac:list-permissions", "rbac:read-permission"}
	return caller
}

// ownTenantRBACStore puts the tenant rule of the PostgreSQL store (validateTenantAccess: a
// tenant caller writes roles of its own tenant only) in front of a real store.
type ownTenantRBACStore struct{ business.RBACStore }

func (s ownTenantRBACStore) allow(ctx context.Context, tenantID string) error {
	if own, unrestricted, ok := ctxkeys.TenantRestriction(ctx); !ok || (!unrestricted && own != tenantID) {
		return fmt.Errorf("cross-tenant access denied: caller tenant=%q, role tenant=%q", own, tenantID)
	}
	return nil
}

func (s ownTenantRBACStore) StoreRole(ctx context.Context, role *common.Role) error {
	if err := s.allow(ctx, role.TenantId); err != nil {
		return err
	}
	return s.RBACStore.StoreRole(ctx, role)
}

func (s ownTenantRBACStore) UpdateRole(ctx context.Context, role *common.Role) error {
	if err := s.allow(ctx, role.TenantId); err != nil {
		return err
	}
	return s.RBACStore.UpdateRole(ctx, role)
}

func (s ownTenantRBACStore) DeleteRole(ctx context.Context, id string) error {
	role, err := s.GetRole(ctx, id)
	if err != nil {
		return err
	}
	if err := s.allow(ctx, role.TenantId); err != nil {
		return err
	}
	return s.RBACStore.DeleteRole(ctx, id)
}

// roleRoutesServer is accountSubjectServer with a tenant below asMSPA, on a role store
// that refuses a tenant caller every tenant but its own.
func roleRoutesServer(t *testing.T) *Server {
	t.Helper()
	server := accountSubjectServer(t)
	createTestTenant(t, server, roleTestChild, asMSPA)
	storage := pkgtesting.SetupTestStorage(t)
	useRBACStore(t, server, storage.GetAuditStore(), ownTenantRBACStore{storage.GetRBACStore()})
	return server
}

func useRBACStore(t *testing.T, server *Server, auditStore business.AuditStore, store business.RBACStore) {
	t.Helper()
	mgr := rbac.NewManagerWithStorage(auditStore, store)
	require.NoError(t, mgr.Initialize(context.Background()))
	t.Cleanup(func() { _ = mgr.Close(context.Background()) })
	server.rbacManager = mgr
	server.rbacService = service.NewRBACService(mgr)
}

func responseInto[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out struct {
		Data T `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out.Data
}

func errorMessage(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out.Error.Message
}

func createRoleVia(t *testing.T, server *Server, caller *Principal, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	return routeCall(t, server, caller, http.MethodPost, rolesPath, body, "rbac:create-role")
}

func updateRoleVia(t *testing.T, server *Server, caller *Principal, id string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	return routeCall(t, server, caller, http.MethodPut, rolesPath+"/"+id, body, "rbac:update-role")
}

func getVia[T any](t *testing.T, server *Server, caller *Principal, path string) T {
	t.Helper()
	rec := routeCall(t, server, caller, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, rec.Code, "%s: %s", path, rec.Body.String())
	return responseInto[T](t, rec)
}

// storeRole puts a role in the store past the API's checks.
func storeRole(t *testing.T, server *Server, role *common.Role) {
	t.Helper()
	ctx := rbac.WithSensitiveOperationJustification(ctxkeys.WithSystem(context.Background()), "test: a role stored earlier")
	require.NoError(t, server.rbacManager.CreateRole(ctx, role))
}

// durableRoles is what the role store holds, by role ID.
func durableRoles(t *testing.T, server *Server) map[string]*common.Role {
	t.Helper()
	all, err := server.rbacManager.GetRBACStore().ListRoles(context.Background(), "")
	require.NoError(t, err)
	held := make(map[string]*common.Role, len(all))
	for _, role := range all {
		held[role.Id] = role
	}
	return held
}

func TestRoleRoutes_ListedPermissionsAreStored(t *testing.T) {
	server := roleRoutesServer(t)
	caller := roleCaller(asMSPA)
	listed := getVia[[]PermissionInfo](t, server, caller, permissionsPath)
	require.Greater(t, len(listed), 2)
	want := []string{listed[0].ID, listed[1].ID}

	rec := createRoleVia(t, server, caller, map[string]any{"name": "Readers", "permissions": want, "tenant_id": asMSPA})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id := responseInto[RoleInfo](t, rec).ID
	assert.Equal(t, want, getVia[RoleInfo](t, server, caller, rolesPath+"/"+id).Permissions)

	rec = updateRoleVia(t, server, caller, id, map[string]any{"name": "Readers", "permissions": []string{listed[2].ID}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{listed[2].ID}, getVia[RoleInfo](t, server, caller, rolesPath+"/"+id).Permissions)
	assert.Equal(t, []string{listed[2].ID}, durableRoles(t, server)[id].PermissionIds)
}

func TestRoleRoutes_UnknownPermissionIsRefused(t *testing.T) {
	server := roleRoutesServer(t)
	caller := roleCaller(asMSPA)
	rec := createRoleVia(t, server, caller, map[string]any{"name": "Kept", "permissions": []string{"steward.read"}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id := responseInto[RoleInfo](t, rec).ID
	before := durableRoles(t, server)

	for _, unknown := range []string{"steward-read", "steward.raed"} {
		body := map[string]any{"name": "Changed", "permissions": []string{"config.read", unknown}}
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"create": createRoleVia(t, server, caller, body),
			"update": updateRoleVia(t, server, caller, id, body),
		} {
			require.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
			assert.Equal(t, "UNKNOWN_PERMISSION", errorCode(t, rec), name)
			assert.Contains(t, errorMessage(t, rec), unknown, name)
		}
	}

	after := durableRoles(t, server)
	assert.Len(t, after, len(before))
	assert.Equal(t, "Kept", after[id].Name)
	assert.Equal(t, []string{"steward.read"}, after[id].PermissionIds)
	assert.Equal(t, []string{"steward.read"}, getVia[RoleInfo](t, server, caller, rolesPath+"/"+id).Permissions)
}

func TestRoleRoutes_StoredUnknownPermissionIsShownAndCanBeRemoved(t *testing.T) {
	server := roleRoutesServer(t)
	caller := roleCaller(asMSPA)
	held := []string{"steward.read", "steward-read"}
	storeRole(t, server, &common.Role{Id: "old-role", Name: "Old", TenantId: asMSPA, PermissionIds: held})

	assert.Equal(t, held, getVia[RoleInfo](t, server, caller, rolesPath+"/old-role").Permissions)
	var listed []string
	for _, role := range getVia[[]RoleInfo](t, server, caller, rolesPath) {
		if role.ID == "old-role" {
			listed = role.Permissions
		}
	}
	assert.Equal(t, held, listed)

	rec := updateRoleVia(t, server, caller, "old-role", map[string]any{"name": "Old", "permissions": []string{"steward.read"}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"steward.read"}, durableRoles(t, server)["old-role"].PermissionIds)

	// A role that holds nothing but an unknown ID is left with none.
	storeRole(t, server, &common.Role{Id: "only-unknown", Name: "Old", TenantId: asMSPA, PermissionIds: []string{"steward-read"}})
	rec = updateRoleVia(t, server, caller, "only-unknown", map[string]any{"name": "Old", "permissions": []string{}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, durableRoles(t, server)["only-unknown"].PermissionIds)
}

func TestRoleRoutes_EveryListedIDCanBeRead(t *testing.T) {
	server := accountSubjectServer(t)
	longest := strings.Repeat("t", 63)
	createTestTenant(t, server, longest, "")

	for _, tenantID := range []string{asMSPA, longest} {
		caller := roleCaller(tenantID)
		var ids []string
		for _, role := range getVia[[]RoleInfo](t, server, caller, rolesPath) {
			ids = append(ids, role.ID)
			assert.Equal(t, role.ID, getVia[RoleInfo](t, server, caller, rolesPath+"/"+role.ID).ID)
		}
		assert.Contains(t, ids, "steward.service")
		assert.Contains(t, ids, tenantID+".tenant.viewer")
	}
	for _, perm := range getVia[[]PermissionInfo](t, server, roleCaller(asMSPA), permissionsPath) {
		assert.Equal(t, perm.ID, getVia[PermissionInfo](t, server, roleCaller(asMSPA), permissionsPath+"/"+perm.ID).ID)
	}
}

func TestRoleRoutes_OtherCharactersInAPathAreRefused(t *testing.T) {
	server := roleRoutesServer(t)
	caller := roleCaller(asMSPA)
	for _, id := range []string{"a b", "a:b", "a@b", "a\nb", "é", strings.Repeat("a", maxRoleIDBytes+1)} {
		for _, path := range []string{rolesPath, permissionsPath} {
			rec := routeCall(t, server, caller, http.MethodGet, path+"/"+url.PathEscape(id), nil, "")
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s/%q: %s", path, id, rec.Body.String())
			assert.Equal(t, "VALIDATION_ERROR", errorCode(t, rec))
		}
	}

	rec := routeCall(t, server, caller, http.MethodGet, rolesPath+"/"+strings.Repeat("a", maxRoleIDBytes), nil, "")
	assert.Equal(t, http.StatusNotFound, rec.Code, "the longest ID a store holds: %s", rec.Body.String())
	rec = createRoleVia(t, server, caller, map[string]any{"name": "New", "permissions": []string{strings.Repeat("a", maxPermissionIDBytes+1)}})
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "VALIDATION_ERROR", errorCode(t, rec))

	subjects := roleCaller(asMSPA)
	subjects.Permissions = []string{"rbac:list-subject-roles"}
	rec = routeCall(t, server, subjects, http.MethodGet, "/api/v1/rbac/subjects/a.b/roles", nil, "")
	assert.Equal(t, http.StatusBadRequest, rec.Code, "the dot is for role and permission IDs only: %s", rec.Body.String())
}

// The built-in roles can be read by ID, and no more than that.
func TestRoleRoutes_BuiltInRolesCannotBeWritten(t *testing.T) {
	server := accountSubjectServer(t)
	caller := roleCaller(asMSPA)
	for _, id := range []string{asMSPA + ".tenant.admin", "steward.service"} {
		before := getVia[RoleInfo](t, server, caller, rolesPath+"/"+id)
		for _, rec := range []*httptest.ResponseRecorder{
			updateRoleVia(t, server, caller, id, map[string]any{"name": "Changed", "permissions": []string{"config.read"}}),
			routeCall(t, server, caller, http.MethodDelete, rolesPath+"/"+id, nil, ""),
		} {
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "VALIDATION_ERROR", errorCode(t, rec))
		}
		assert.Equal(t, before, getVia[RoleInfo](t, server, caller, rolesPath+"/"+id))
	}
}

// The query limit is the one thing of a default tenant role that can change. A system role,
// which every tenant shares, keeps its limit too.
func TestRoleRoutes_TheLimitOfADefaultTenantRoleCanChange(t *testing.T) {
	server := accountSubjectServer(t)
	caller := roleCaller(asMSPA)
	setLimit := func(id string) *httptest.ResponseRecorder {
		return routeCall(t, server, caller, http.MethodPut, rolesPath+"/"+id+"/query-limit",
			map[string]any{"query_limit": 120}, "rbac:update-role")
	}

	id := asMSPA + ".tenant.agent"
	before := getVia[RoleInfo](t, server, caller, rolesPath+"/"+id)
	rec := setLimit(id)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	want := before
	want.QueryLimit = 120
	want.UpdatedAt = getVia[RoleInfo](t, server, caller, rolesPath+"/"+id).UpdatedAt
	assert.Equal(t, want, getVia[RoleInfo](t, server, caller, rolesPath+"/"+id))

	rec = routeCall(t, server, caller, http.MethodPut, rolesPath+"/"+id+"/query-set",
		map[string]any{"query_set_id": "minimal-technician"}, "rbac:update-role")
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "VALIDATION_ERROR", errorCode(t, rec))
	assert.Equal(t, before.QuerySetID, getVia[RoleInfo](t, server, caller, rolesPath+"/"+id).QuerySetID)

	system := getVia[RoleInfo](t, server, caller, rolesPath+"/steward.service")
	rec = setLimit("steward.service")
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "SYSTEM_ROLE_IMMUTABLE", errorCode(t, rec))
	assert.Equal(t, system, getVia[RoleInfo](t, server, caller, rolesPath+"/steward.service"))

	rec = setLimit("a:b")
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "VALIDATION_ERROR", errorCode(t, rec))
}

func TestRoleRoutes_PermissionLimitHoldsForAnyKeyCase(t *testing.T) {
	server := roleRoutesServer(t)
	many := make([]string, maxRolePermissions+1)
	for i := range many {
		many[i] = "steward.read"
	}
	for _, key := range []string{"permissions", "Permissions"} {
		rec := createRoleVia(t, server, roleCaller(asMSPA), map[string]any{"name": "Many", key: many})
		assert.Equal(t, http.StatusBadRequest, rec.Code, key)
		assert.Equal(t, "VALIDATION_ERROR", errorCode(t, rec), key)
	}
}

func TestRoleRoutes_JustificationIsRequired(t *testing.T) {
	server := roleRoutesServer(t)
	caller := roleCaller(asMSPA)
	rec := createRoleVia(t, server, caller, map[string]any{"name": "Kept"})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id := responseInto[RoleInfo](t, rec).ID
	before := durableRoles(t, server)

	body := map[string]any{"name": "Changed", "permissions": []string{"steward.read"}}
	for _, justification := range []string{"", "too short", strings.Repeat("j", 1001), strings.Repeat("é", 501)} {
		for _, call := range []struct {
			method, path, presence string
			body                   any
		}{
			{http.MethodPost, rolesPath, "rbac:create-role", body},
			{http.MethodPut, rolesPath + "/" + id, "rbac:update-role", body},
			{http.MethodDelete, rolesPath + "/" + id, "", nil},
		} {
			rec := routeCallJustified(t, server, caller, call.method, call.path, call.body, call.presence, justification)
			require.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", call.method, rec.Body.String())
			assert.Equal(t, "JUSTIFICATION_REQUIRED", errorCode(t, rec))
			assert.Contains(t, errorMessage(t, rec), "X-Justification")
			assert.Contains(t, errorMessage(t, rec), "10-1000 bytes")
		}
	}

	after := durableRoles(t, server)
	assert.Len(t, after, len(before))
	assert.Equal(t, "Kept", after[id].Name)
}

func TestRoleRoutes_OmittedTenantIsTheCallersOwn(t *testing.T) {
	server := roleRoutesServer(t)

	rec := createRoleVia(t, server, roleCaller(asMSPA), map[string]any{"name": "Own", "permissions": []string{"steward.read"}})

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	created := responseInto[RoleInfo](t, rec)
	assert.Equal(t, asMSPA, created.TenantID)
	assert.Equal(t, asMSPA, durableRoles(t, server)[created.ID].TenantId)
}

func TestRoleRoutes_RootCallerThatOmitsTheTenant(t *testing.T) {
	server := roleRoutesServer(t)

	root := asRootCaller()
	root.AccountBound, root.RootScoped = true, true // as every root caller in production

	rec := createRoleVia(t, server, root, map[string]any{"name": "Rootless"})

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Empty(t, responseInto[RoleInfo](t, rec).TenantID, "the caller's root tenant is not filled in")
}

func TestRoleRoutes_RoleOfATenantBelow(t *testing.T) {
	server := roleRoutesServer(t)
	caller := roleCaller(asMSPA)

	rec := createRoleVia(t, server, caller, map[string]any{
		"name": "Below", "permissions": []string{"steward.read"}, "tenant_id": roleTestChild})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	path := rolesPath + "/" + responseInto[RoleInfo](t, rec).ID
	id := strings.TrimPrefix(path, rolesPath+"/")
	assert.Equal(t, roleTestChild, durableRoles(t, server)[id].TenantId)
	assert.Equal(t, roleTestChild, getVia[RoleInfo](t, server, caller, path).TenantID)

	rec = updateRoleVia(t, server, caller, id, map[string]any{"name": "Renamed", "permissions": []string{"config.read"}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "Renamed", durableRoles(t, server)[id].Name)
	assert.Equal(t, roleTestChild, durableRoles(t, server)[id].TenantId)

	rec = routeCall(t, server, caller, http.MethodDelete, path, nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, durableRoles(t, server), id)
}

func TestRoleRoutes_SiblingAndParentTenantStayRefused(t *testing.T) {
	server := roleRoutesServer(t)
	for _, tc := range []struct{ caller, target string }{
		{asMSPA, asMSPB},           // sibling
		{asMSPA, testRootTenantID}, // parent
		{roleTestChild, asMSPA},    // parent
	} {
		id := "role-of-" + tc.target
		storeRole(t, server, &common.Role{Id: id, Name: "Kept", TenantId: tc.target})
		before := durableRoles(t, server)
		caller := roleCaller(tc.caller)

		rec := createRoleVia(t, server, caller, map[string]any{"name": "New", "tenant_id": tc.target})
		assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, "TENANT_SCOPE_VIOLATION", errorCode(t, rec))
		for _, rec := range []*httptest.ResponseRecorder{
			routeCall(t, server, caller, http.MethodGet, rolesPath+"/"+id, nil, ""),
			updateRoleVia(t, server, caller, id, map[string]any{"name": "Changed"}),
			routeCall(t, server, caller, http.MethodDelete, rolesPath+"/"+id, nil, ""),
		} {
			assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, "ROLE_NOT_FOUND", errorCode(t, rec))
		}

		after := durableRoles(t, server)
		assert.Len(t, after, len(before))
		assert.Equal(t, "Kept", after[id].Name)
	}
}

// refusingRoleStore is a real store that takes no role write.
type refusingRoleStore struct{ business.RBACStore }

var errDiskFull = errors.New("disk full at /var/lib/cfgms")

func (refusingRoleStore) StoreRole(context.Context, *common.Role) error  { return errDiskFull }
func (refusingRoleStore) UpdateRole(context.Context, *common.Role) error { return errDiskFull }
func (refusingRoleStore) DeleteRole(context.Context, string) error       { return errDiskFull }

func TestRoleRoutes_FailedStoreWriteChangesNothingAndDisclosesNothing(t *testing.T) {
	server := accountSubjectServer(t)
	storage := pkgtesting.SetupTestStorage(t)
	require.NoError(t, storage.GetRBACStore().StoreRole(context.Background(), &common.Role{
		Id: "kept", Name: "Kept", TenantId: asMSPA, PermissionIds: []string{"steward.read"}}))
	useRBACStore(t, server, storage.GetAuditStore(), refusingRoleStore{storage.GetRBACStore()})
	caller := roleCaller(asMSPA)
	body := map[string]any{"name": "Changed", "permissions": []string{"config.read"}}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"create": createRoleVia(t, server, caller, body),
		"update": updateRoleVia(t, server, caller, "kept", body),
		"delete": routeCall(t, server, caller, http.MethodDelete, rolesPath+"/kept", nil, ""),
	} {
		require.Equal(t, http.StatusInternalServerError, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "INTERNAL_ERROR", errorCode(t, rec), name)
		assert.NotContains(t, rec.Body.String(), "disk full", name)
	}

	var listed []string
	for _, role := range getVia[[]RoleInfo](t, server, caller, rolesPath) {
		if role.TenantID == asMSPA {
			listed = append(listed, role.Name)
		}
	}
	assert.Equal(t, []string{"Kept"}, listed)
	assert.Equal(t, []string{"steward.read"}, getVia[RoleInfo](t, server, caller, rolesPath+"/kept").Permissions)
}

func TestRoleRoutes_AlreadyExistsIsLoggedOnlyForARoleThatExists(t *testing.T) {
	const text = "role already exists"
	capture := &captureAllLogger{}
	server := setupTestServerWithLogger(t, capture)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: asMSPA, ParentID: testRootTenantID})
	require.NoError(t, err)
	body := map[string]any{"name": "New"}

	rec := routeCallJustified(t, server, roleCaller(asMSPA), http.MethodPost, rolesPath, body, "rbac:create-role", "")
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	storage := pkgtesting.SetupTestStorage(t)
	useRBACStore(t, server, storage.GetAuditStore(), refusingRoleStore{storage.GetRBACStore()})
	rec = createRoleVia(t, server, roleCaller(asMSPA), body)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())

	assert.Contains(t, capture.captured(), "disk full")
	assert.NotContains(t, capture.captured(), text)
}
