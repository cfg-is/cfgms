// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Every account has an RBAC subject, so roles can be assigned to it. These tests go
// through the real REST router, with the caller supplied through the in-process
// principal seam and a real presence token where the permission needs a tap.
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	asMSPA = "as-msp-a"
	asMSPB = "as-msp-b"
)

// accountSubjectServer is a test server with two sibling tenants under the root.
func accountSubjectServer(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	seedAccountSubjectTenants(t, server)
	return server
}

func seedAccountSubjectTenants(t *testing.T, server *Server) {
	t.Helper()
	for _, id := range []string{asMSPA, asMSPB} {
		_, err := server.tenantManager.CreateTenant(context.Background(),
			&tenant.TenantRequest{ID: id, Name: id, ParentID: testRootTenantID})
		require.NoError(t, err)
	}
}

func asRootCaller() *Principal {
	return &Principal{ID: "as-root-admin", Channel: AuthChannelMTLS, Assurance: session.AssuranceStrong,
		GlobalScope: true, TenantID: testRootTenantID, ImplicitAdmin: true}
}

func asTenantCaller(tenantID string) *Principal {
	return &Principal{ID: "as-admin-" + tenantID, Channel: AuthChannelMTLS, Assurance: session.AssuranceStrong,
		TenantID: tenantID, Permissions: []string{"account:create", "account:delete",
			"rbac:assign-role", "rbac:revoke-role", "rbac:list-subject-roles"}}
}

// routeCall serves one request on the server's router as caller. presence names the
// permission a passkey tap is minted for, "" for a route that needs none.
func routeCall(t *testing.T, server *Server, caller *Principal, method, path string, body interface{}, presence string) *httptest.ResponseRecorder {
	t.Helper()
	return routeCallJustified(t, server, caller, method, path, body, presence, "test: account role assignment")
}

// routeCallJustified is routeCall with the X-Justification value to send, "" for no header.
func routeCallJustified(t *testing.T, server *Server, caller *Principal, method, path string, body interface{}, presence, justification string) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		require.NoError(t, err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	if justification != "" {
		req.Header.Set("X-Justification", justification)
	}
	scopeTenant := caller.TenantID
	if caller.GlobalScope {
		scopeTenant = ""
	}
	ctx := context.WithValue(req.Context(), relayPrincipalKey, caller)
	ctx = context.WithValue(ctx, principalContextKey, caller)
	ctx = context.WithValue(ctx, ctxkeys.UserIDKey, caller.ID)
	req = req.WithContext(withCallerTenant(ctx, scopeTenant))
	if presence != "" {
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, caller.ID, req, presence))
	}
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

func createAccountViaAPI(t *testing.T, server *Server, caller *Principal, req AccountRequest) AccountCreateResponse {
	t.Helper()
	rec := routeCall(t, server, caller, http.MethodPost, "/api/v1/accounts", req, "account:create")
	require.Less(t, rec.Code, 300, rec.Body.String())
	var out struct {
		Data AccountCreateResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out.Data
}

func assignVia(t *testing.T, server *Server, caller *Principal, subjectID, roleID string) *httptest.ResponseRecorder {
	t.Helper()
	return routeCall(t, server, caller, http.MethodPost, "/api/v1/rbac/subjects/"+subjectID+"/roles",
		RoleAssignmentRequest{RoleID: roleID}, "rbac:assign-role")
}

func revokeVia(t *testing.T, server *Server, caller *Principal, subjectID, roleID string) *httptest.ResponseRecorder {
	t.Helper()
	return routeCall(t, server, caller, http.MethodDelete,
		"/api/v1/rbac/subjects/"+subjectID+"/roles/"+roleID, nil, "")
}

// rolesVia is the IDs of the roles the list route answers for subjectID.
func rolesVia(t *testing.T, server *Server, caller *Principal, subjectID string) []string {
	t.Helper()
	rec := routeCall(t, server, caller, http.MethodGet, "/api/v1/rbac/subjects/"+subjectID+"/roles", nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out struct {
		Data []RoleInfo `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	ids := []string{}
	for _, role := range out.Data {
		ids = append(ids, role.ID)
	}
	return ids
}

// storedSubject is the subject in the durable store, nil when it holds none.
func storedSubject(t *testing.T, server *Server, id string) *common.Subject {
	t.Helper()
	all, err := server.rbacManager.GetRBACStore().ListSubjects(context.Background(), "", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	require.NoError(t, err)
	for _, s := range all {
		if s.Id == id {
			return s
		}
	}
	return nil
}

func storedAssignments(t *testing.T, server *Server, subjectID string) []*common.RoleAssignment {
	t.Helper()
	all, err := server.rbacManager.GetRBACStore().ListRoleAssignments(context.Background(), subjectID, "", "")
	require.NoError(t, err)
	return all
}

func accountAuditEvents(t *testing.T, server *Server, tenantID, action string) []*business.AuditEntry {
	t.Helper()
	require.NoError(t, server.auditManager.Flush(context.Background()))
	entries, err := server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, e := range entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// secondNode builds another controller node over the same durable stores as first: its
// own RBAC manager, loaded now, and the same account and tenant records.
func secondNode(t *testing.T, first *Server) *Server {
	t.Helper()
	node := setupTestServer(t)
	mgr := rbac.NewManagerWithStorage(pkgtesting.SetupTestStorage(t).GetAuditStore(), first.rbacManager.GetRBACStore())
	require.NoError(t, mgr.Initialize(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mgr.Close(ctx)
	})
	node.rbacManager = mgr
	node.rbacService = service.NewRBACService(mgr)
	node.secretStore = first.secretStore
	node.tenantManager = first.tenantManager
	return node
}

func TestAccountSubject_ANewAccountsSubjectIsMarked(t *testing.T) {
	server := accountSubjectServer(t)
	made := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-marked", TenantID: asMSPA})
	assert.True(t, rbac.IsAccountSubject(storedSubject(t, server, made.ID)), "marked before any start step or route read")
}

func TestAccountSubject_CreateAssignListRevoke(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, asMSPA, "as-role-a", "Role A")
	createRoleForTenant(t, server, testRootTenantID, "as-role-root", "Role Root")

	for name, c := range map[string]struct {
		req          AccountRequest
		tenant, role string
		auditTenant  string
	}{
		"tenant account": {AccountRequest{Username: "as-tenant", TenantID: asMSPA}, asMSPA, "as-role-a", asMSPA},
		"root-scope account": {AccountRequest{Username: "as-rootacct", RootScope: true},
			testRootTenantID, "as-role-root", accountStorageTenant("")},
	} {
		t.Run(name, func(t *testing.T) {
			acct := createAccountViaAPI(t, server, asRootCaller(), c.req)
			subject := storedSubject(t, server, acct.ID)
			require.NotNil(t, subject, "every account has a subject")
			assert.Equal(t, c.tenant, subject.TenantId)
			assert.Equal(t, common.SubjectType_SUBJECT_TYPE_USER, subject.Type)
			assert.Equal(t, c.req.Username, subject.DisplayName)
			assert.True(t, subject.IsActive)
			assert.Empty(t, storedAssignments(t, server, acct.ID), "a new account holds no role")

			for range 2 {
				rec := assignVia(t, server, asRootCaller(), acct.ID, c.role)
				require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			}
			assert.Len(t, storedAssignments(t, server, acct.ID), 1, "a second assignment adds no row")
			assert.Equal(t, []string{c.role}, rolesVia(t, server, asRootCaller(), acct.ID))

			rec := revokeVia(t, server, asRootCaller(), acct.ID, c.role)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Empty(t, rolesVia(t, server, asRootCaller(), acct.ID))
			assert.Empty(t, storedAssignments(t, server, acct.ID))

			assigned := accountAuditEvents(t, server, c.auditTenant, "account.role_assigned")
			require.NotEmpty(t, assigned)
			assert.Equal(t, asRootCaller().ID, assigned[0].UserID)
			assert.Equal(t, c.role, assigned[0].Details["role_id"])
			assert.Equal(t, c.req.Username, assigned[0].ResourceID)
			assert.NotEmpty(t, accountAuditEvents(t, server, c.auditTenant, "account.role_revoked"))
		})
	}
}

func TestAccountSubject_ApproveNewAccount(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	lodged := lodgeTestCredentialRequest(t, server, asMSPA)
	rec := approveCredentialRequest(t, server, implicitAdminPrincipal("as-approver"), lodged.RequestID,
		ApproveCredentialRequestBody{Fingerprint: lodged.PublicKeyFingerprint, NewAccountUsername: "as-host"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	subject := storedSubject(t, server, decodeApproveResponse(t, rec).AccountID)
	require.NotNil(t, subject)
	assert.Equal(t, asMSPA, subject.TenantId)
	assert.Equal(t, "as-host", subject.DisplayName)
}

func TestAccountSubject_SiblingTenantIsRefused(t *testing.T) {
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, asMSPB, "as-role-b", "Role B")
	acct := createAccountViaAPI(t, server, asTenantCaller(asMSPA), AccountRequest{Username: "as-sib", TenantID: asMSPA})

	rec := assignVia(t, server, asTenantCaller(asMSPA), acct.ID, "as-role-b")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "ROLE_NOT_FOUND", errorCode(t, rec))

	rec = routeCall(t, server, asTenantCaller(asMSPB), http.MethodGet, "/api/v1/rbac/subjects/"+acct.ID+"/roles", nil, "")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "SUBJECT_NOT_FOUND", errorCode(t, rec))
	rec = assignVia(t, server, asTenantCaller(asMSPB), acct.ID, "as-role-b")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Empty(t, storedAssignments(t, server, acct.ID))
}

func TestAccountSubject_ResetFollowsTheAccountTenant(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, asMSPA, "as-role-a", "Role A")
	createRoleForTenant(t, server, asMSPB, "as-role-b", "Role B")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-move", TenantID: asMSPA})
	require.Equal(t, http.StatusCreated, assignVia(t, server, asRootCaller(), acct.ID, "as-role-a").Code)

	createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-move", TenantID: asMSPA, ResetCredentials: true})
	assert.Equal(t, []string{"as-role-a"}, rolesVia(t, server, asRootCaller(), acct.ID), "same tenant keeps the roles")

	createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-move", TenantID: asMSPB})
	subject := storedSubject(t, server, acct.ID)
	require.NotNil(t, subject)
	assert.Equal(t, asMSPB, subject.TenantId)
	assert.Empty(t, storedAssignments(t, server, acct.ID), "no assignment follows into another tenant")
	assert.Empty(t, rolesVia(t, server, asRootCaller(), acct.ID))
	require.Equal(t, http.StatusCreated, assignVia(t, server, asRootCaller(), acct.ID, "as-role-b").Code)
	assert.Equal(t, []string{"as-role-b"}, rolesVia(t, server, asRootCaller(), acct.ID))
}

func TestAccountSubject_DeleteRemovesSubjectAndAssignments(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, asMSPA, "as-role-a", "Role A")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-del", TenantID: asMSPA})
	require.Equal(t, http.StatusCreated, assignVia(t, server, asRootCaller(), acct.ID, "as-role-a").Code)

	rec := routeCall(t, server, asRootCaller(), http.MethodDelete, "/api/v1/accounts/as-del", nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	assert.Nil(t, storedSubject(t, server, acct.ID))
	assert.Empty(t, storedAssignments(t, server, acct.ID))
	restarted := secondNode(t, server)
	_, err := restarted.rbacManager.GetSubject(context.Background(), acct.ID)
	assert.Error(t, err, "the subject stays deleted after a restart")
	rec = routeCall(t, restarted, asRootCaller(), http.MethodGet, "/api/v1/rbac/subjects/"+acct.ID+"/roles", nil, "")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	deleted := accountAuditEvents(t, server, asMSPA, "account.deleted")
	require.Len(t, deleted, 1)
	assert.NotContains(t, deleted[0].Details, "rbac_subject_removal_failed")
}

func TestAccountSubject_DeleteReportsAFailedRemovalInTheAudit(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-del-fail", TenantID: asMSPA})
	require.NoError(t, server.rbacManager.GetRBACStore().Close())

	rec := routeCall(t, server, asRootCaller(), http.MethodDelete, "/api/v1/accounts/as-del-fail", nil, "")
	require.Equal(t, http.StatusOK, rec.Code, "the delete is finished: %s", rec.Body.String())
	deleted := accountAuditEvents(t, server, asMSPA, "account.deleted")
	require.Len(t, deleted, 1)
	assert.Equal(t, true, deleted[0].Details["rbac_subject_removal_failed"])
}

// storedAccountWithoutSubject writes an account record the way an account stored before
// it had a subject, or one written by a local tool, looks.
func storedAccountWithoutSubject(t *testing.T, server *Server, id, tenantID string, rootScope, disabled bool) {
	t.Helper()
	require.NoError(t, server.persistAccount(context.Background(), &account{
		ID: id, Username: id, TenantID: tenantID, RootScope: rootScope, Disabled: disabled,
		Permissions: []string{}, CreatedAt: time.Now().UTC(),
	}, "test"))
}

func TestAccountSubject_StartStepCreatesMissingSubjects(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	storedAccountWithoutSubject(t, server, "as-old-tenant", asMSPA, false, false)
	storedAccountWithoutSubject(t, server, "as-old-disabled", asMSPB, false, true)
	storedAccountWithoutSubject(t, server, "as-old-root", "", true, false)

	server.loadAPIKeysAndScan() // what controller start runs

	want := map[string]string{"as-old-tenant": asMSPA, "as-old-disabled": asMSPB, "as-old-root": testRootTenantID}
	first := map[string]*common.Subject{}
	for id, tenantID := range want {
		subject := storedSubject(t, server, id)
		require.NotNil(t, subject, id)
		assert.Equal(t, tenantID, subject.TenantId, id)
		assert.Empty(t, storedAssignments(t, server, id), "the start step gives no role: "+id)
		first[id] = subject
	}

	server.loadAPIKeysAndScan()
	for id := range want {
		assert.Equal(t, first[id].UpdatedAt, storedSubject(t, server, id).UpdatedAt, "a second start changes nothing: "+id)
	}
}

// Without a root tenant a root-scope account cannot have a subject. That one failure
// must not stop the others.
func TestAccountSubject_StartStepContinuesAfterOneFailure(t *testing.T) {
	t.Parallel()
	server := setupTestServerWithoutRootTenant(t)
	storedAccountWithoutSubject(t, server, "as-fail-root", "", true, false)
	for _, id := range []string{"as-ok-1", "as-ok-2"} {
		storedAccountWithoutSubject(t, server, id, "tenant-a", false, false)
	}

	server.loadAPIKeysAndScan()

	assert.Nil(t, storedSubject(t, server, "as-fail-root"))
	assert.NotNil(t, storedSubject(t, server, "as-ok-1"))
	assert.NotNil(t, storedSubject(t, server, "as-ok-2"))
}

func TestAccountSubject_AccountWrittenByALocalToolGetsItsSubjectWhenAddressed(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	storedAccountWithoutSubject(t, server, "as-tool", asMSPA, false, false)
	assert.Empty(t, rolesVia(t, server, asRootCaller(), "as-tool"))
	require.NotNil(t, storedSubject(t, server, "as-tool"))
}

func TestAccountSubject_TwoNodesSeeEachOthersWrites(t *testing.T) {
	t.Parallel()
	nodeA := accountSubjectServer(t)
	nodeB := secondNode(t, nodeA)
	// Both the account and the role are made after node B loaded its memory.
	acct := createAccountViaAPI(t, nodeA, asRootCaller(), AccountRequest{Username: "as-ha", TenantID: asMSPA})
	createRoleForTenant(t, nodeA, asMSPA, "as-role-ha", "Role HA")

	assert.Empty(t, rolesVia(t, nodeB, asRootCaller(), acct.ID))
	rec := assignVia(t, nodeB, asRootCaller(), acct.ID, "as-role-ha")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"as-role-ha"}, rolesVia(t, nodeA, asRootCaller(), acct.ID))

	rec = revokeVia(t, nodeA, asRootCaller(), acct.ID, "as-role-ha")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, rolesVia(t, nodeB, asRootCaller(), acct.ID))

	require.Equal(t, http.StatusCreated, assignVia(t, nodeA, asRootCaller(), acct.ID, "as-role-ha").Code)
	rec = revokeVia(t, nodeB, asRootCaller(), acct.ID, "as-role-ha")
	require.Equal(t, http.StatusOK, rec.Code, "a node revokes what another assigned: %s", rec.Body.String())
	assert.Empty(t, storedAssignments(t, nodeA, acct.ID))

	rec = routeCall(t, nodeA, asRootCaller(), http.MethodDelete, "/api/v1/accounts/as-ha", nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = routeCall(t, nodeB, asRootCaller(), http.MethodGet, "/api/v1/rbac/subjects/"+acct.ID+"/roles", nil, "")
	assert.Equal(t, http.StatusNotFound, rec.Code, "node B drops a subject deleted on node A")
}

func TestAccountSubject_UnreadableStoreRefuses(t *testing.T) {
	server := accountSubjectServer(t)
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-closed", TenantID: asMSPA})
	require.NoError(t, server.rbacManager.GetRBACStore().Close())

	rec := routeCall(t, server, asRootCaller(), http.MethodGet, "/api/v1/rbac/subjects/"+acct.ID+"/roles", nil, "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "STORE_ERROR", errorCode(t, rec))

	// The subject cannot be stored, so no account is created and no link returned.
	rec = routeCall(t, server, asRootCaller(), http.MethodPost, "/api/v1/accounts",
		AccountRequest{Username: "as-nostore", TenantID: asMSPA}, "account:create")
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "STORE_ERROR", errorCode(t, rec))
	assert.NotContains(t, rec.Body.String(), "enrollment_magic_link")
	missing, err := server.loadAccountFromStore(context.Background(), "as-nostore", "")
	require.NoError(t, err)
	assert.Nil(t, missing)
}

func TestAccountSubject_RootScopeAccountNeedsARootTenant(t *testing.T) {
	server := setupTestServerWithoutRootTenant(t)
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "as-noroot", RootScope: true})
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	all, err := server.rbacManager.GetRBACStore().ListSubjects(context.Background(), "", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	require.NoError(t, err)
	assert.Empty(t, all, "no subject with an empty tenant is stored")
}

// subjectsNamed is the durable subjects with the given display name.
func subjectsNamed(t *testing.T, server *Server, name string) []*common.Subject {
	t.Helper()
	all, err := server.rbacManager.GetRBACStore().ListSubjects(context.Background(), "", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	require.NoError(t, err)
	var out []*common.Subject
	for _, s := range all {
		if s.DisplayName == name {
			out = append(out, s)
		}
	}
	return out
}

func TestAccountSubject_LostAccountWriteLeavesNoSubject(t *testing.T) {
	t.Parallel()
	t.Run("create", func(t *testing.T) {
		server, race := casRaceServer(t)
		race.arm("as-race", func() { createCASAccount(t, server, "as-race", nil) })
		rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "as-race", TenantID: "tenant-a"})
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		left := subjectsNamed(t, server, "as-race")
		require.Len(t, left, 1, "only the competing account's subject stays")
		assert.Equal(t, casStoredAccount(t, server, "as-race").ID, left[0].Id)
	})
	t.Run("approve", func(t *testing.T) {
		server, race := casRaceServer(t)
		lodged := lodgeTestCredentialRequest(t, server, "as-approve-race")
		race.arm("as-race-host", func() { createApprovalTestAccount(t, server, "as-race-host", "as-approve-race") })
		rec := approveCredentialRequest(t, server, implicitAdminPrincipal("as-approver"), lodged.RequestID,
			ApproveCredentialRequestBody{Fingerprint: lodged.PublicKeyFingerprint, NewAccountUsername: "as-race-host"})
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		left := subjectsNamed(t, server, "as-race-host")
		require.Len(t, left, 1)
		assert.Equal(t, casStoredAccount(t, server, "as-race-host").ID, left[0].Id)
	})
	t.Run("reset that moves the tenant", func(t *testing.T) {
		server, race := casRaceServer(t)
		createCASAccount(t, server, "as-race-move", nil)
		id := casStoredAccount(t, server, "as-race-move").ID
		dropAccountCache(server)
		race.arm("as-race-move", func() {
			commitCompetingWrite(t, server, "as-race-move", func(a *account) { a.Disabled = true })
		})
		rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "as-race-move", TenantID: "tenant-b"})
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		subject := storedSubject(t, server, id)
		require.NotNil(t, subject, "the account still exists and keeps a subject")
		assert.Equal(t, casStoredAccount(t, server, "as-race-move").TenantID, subject.TenantId)
	})
}

// misplaceSubject builds by hand the state a half-done tenant move leaves: the account's
// subject stored in tenantID, with a role of that tenant.
func misplaceSubject(t *testing.T, server *Server, accountID, tenantID, roleID string) {
	t.Helper()
	ctx := rbac.WithSensitiveOperationJustification(ctxkeys.WithSystem(context.Background()), "test: misplaced subject")
	require.NoError(t, server.rbacManager.DeleteSubject(ctx, accountID))
	require.NoError(t, server.rbacManager.CreateSubject(ctx, &common.Subject{
		Id: accountID, Type: common.SubjectType_SUBJECT_TYPE_USER, TenantId: tenantID, IsActive: true}))
	require.NoError(t, server.rbacManager.AssignRole(ctx, &common.RoleAssignment{
		SubjectId: accountID, RoleId: roleID, TenantId: tenantID}))
}

func TestAccountSubject_TheAccountTenantDecides(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ account, subject string }{
		"subject moved and the account write never landed": {asMSPA, asMSPB},
		"subject recreated in the tenant the account left": {asMSPB, asMSPA},
	} {
		setup := func(t *testing.T) (*Server, string) {
			server := accountSubjectServer(t)
			createRoleForTenant(t, server, c.subject, "as-role-left", "Left")
			acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-moved", TenantID: c.account})
			misplaceSubject(t, server, acct.ID, c.subject, "as-role-left")
			return server, acct.ID
		}
		repaired := func(t *testing.T, server *Server, id string) {
			assert.Equal(t, c.account, storedSubject(t, server, id).TenantId)
			assert.Empty(t, storedAssignments(t, server, id))
			assert.Len(t, accountAuditEvents(t, server, c.subject, "account.roles_removed"), 1)
		}
		t.Run(name+"/routes", func(t *testing.T) {
			server, id := setup(t)
			path := "/api/v1/rbac/subjects/" + id + "/roles"
			rec := routeCall(t, server, asTenantCaller(c.subject), http.MethodGet, path, nil, "")
			require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			rec = assignVia(t, server, asTenantCaller(c.subject), id, "as-role-left")
			require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, c.subject, storedSubject(t, server, id).TenantId, "an out-of-scope caller writes nothing")

			assert.Empty(t, rolesVia(t, server, asTenantCaller(c.account), id))
			repaired(t, server, id)
		})
		t.Run(name+"/start step", func(t *testing.T) {
			server, id := setup(t)
			server.loadAPIKeysAndScan()
			repaired(t, server, id)
		})
	}
}

func TestAccountSubject_AssigningAHeldRoleIsNoEvent(t *testing.T) {
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, asMSPA, "as-role-a", "Role A")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-twice", TenantID: asMSPA})
	for range 2 {
		rec := assignVia(t, server, asRootCaller(), acct.ID, "as-role-a")
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	}
	assert.Len(t, storedAssignments(t, server, acct.ID), 1)
	assert.Len(t, accountAuditEvents(t, server, asMSPA, "account.role_assigned"), 1)
}

func TestAccountSubject_StartStepRemovesADeletedAccountsSubject(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, asMSPA, "as-role-a", "Role A")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-left", TenantID: asMSPA})
	rec := routeCall(t, server, asRootCaller(), http.MethodDelete, "/api/v1/accounts/as-left", nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	// The state a failed removal leaves: the subject and its role are still stored.
	ctx := rbac.WithSensitiveOperationJustification(ctxkeys.WithSystem(context.Background()), "test: left subject")
	require.NoError(t, server.rbacManager.CreateSubject(ctx, &common.Subject{
		Id: acct.ID, Type: common.SubjectType_SUBJECT_TYPE_USER, TenantId: asMSPA, IsActive: true}))
	require.NoError(t, server.rbacManager.AssignRole(ctx, &common.RoleAssignment{
		SubjectId: acct.ID, RoleId: "as-role-a", TenantId: asMSPA}))

	server.loadAPIKeysAndScan()

	assert.Nil(t, storedSubject(t, server, acct.ID))
	assert.Empty(t, storedAssignments(t, server, acct.ID))
}

func TestAccountSubject_AnOutOfScopeReadWritesNothing(t *testing.T) {
	server := accountSubjectServer(t)
	storedAccountWithoutSubject(t, server, "as-unseen", asMSPA, false, false)
	rec := routeCall(t, server, asTenantCaller(asMSPB), http.MethodGet, "/api/v1/rbac/subjects/as-unseen/roles", nil, "")
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Nil(t, storedSubject(t, server, "as-unseen"))
}

// A tenant account of the root tenant is refused a root-scope account by the account
// routes; the subject routes apply the same rule.
func TestAccountSubject_RootTenantAccountCannotReachARootScopeAccount(t *testing.T) {
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, testRootTenantID, "as-role-root", "Role Root")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-rootadmin", RootScope: true})
	caller := asTenantCaller(testRootTenantID)

	rec := assignVia(t, server, caller, acct.ID, "as-role-root")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	rec = revokeVia(t, server, caller, acct.ID, "as-role-root")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	rec = routeCall(t, server, caller, http.MethodGet, "/api/v1/rbac/subjects/"+acct.ID+"/roles", nil, "")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Empty(t, storedAssignments(t, server, acct.ID))
}

// A role assigned to an account gives it no permission in the RBAC manager. A subject
// stored without the account mark gets it at controller start.
func TestAccountSubject_ARoleGivesTheAccountNoPermission(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	createRoleCarryingPermissions(t, server, asMSPA, "as-role-perm", "Role with a permission", []string{"steward.read"})
	made := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-perm", TenantID: asMSPA})
	storedAccountWithoutSubject(t, server, "as-unmarked", asMSPA, false, false)
	require.NoError(t, server.rbacManager.CreateSubject(ctxkeys.WithSystem(context.Background()), &common.Subject{
		Id: "as-unmarked", Type: common.SubjectType_SUBJECT_TYPE_USER, TenantId: asMSPA, IsActive: true}))
	server.loadAPIKeysAndScan()

	for _, id := range []string{made.ID, "as-unmarked"} {
		rec := assignVia(t, server, asTenantCaller(asMSPA), id, "as-role-perm")
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		assert.Equal(t, []string{"as-role-perm"}, rolesVia(t, server, asTenantCaller(asMSPA), id))
		resp, err := server.rbacManager.CheckPermission(context.Background(), &common.AccessRequest{
			SubjectId: id, TenantId: asMSPA, PermissionId: "steward.read"})
		require.NoError(t, err)
		assert.False(t, resp.Granted, id)
	}
}

func TestAccountSubject_ARoleOfAnotherTenantIsRefused(t *testing.T) {
	server := accountSubjectServer(t)
	_, err := server.tenantManager.CreateTenant(context.Background(),
		&tenant.TenantRequest{ID: "as-client", Name: "as-client", ParentID: asMSPA})
	require.NoError(t, err)
	createRoleForTenant(t, server, asMSPA, "as-role-parent", "Parent")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-child", TenantID: "as-client"})

	rec := assignVia(t, server, asTenantCaller(asMSPA), acct.ID, "as-role-parent")

	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "ROLE_TENANT_MISMATCH", errorCode(t, rec))
	assert.Empty(t, storedAssignments(t, server, acct.ID))
	assert.Empty(t, accountAuditEvents(t, server, "as-client", "account.role_assigned"))
}

func TestAccountSubject_RootScopeAccountRevokesItsSetUp(t *testing.T) {
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, testRootTenantID, "as-role-root", "Role Root")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-rootsetup", RootScope: true})
	require.Equal(t, http.StatusCreated, assignVia(t, server, asRootCaller(), acct.ID, "as-role-root").Code)

	rec := routeCall(t, server, asRootCaller(), http.MethodDelete,
		"/api/v1/rbac/subjects/"+acct.ID+"/roles/as-role-root?revoke_set_up=true", nil, "")

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// trippedNode is a node whose RBAC store lives in a database the test can fail by hand.
func trippedNode(t *testing.T, first *Server) (*Server, *sql.DB) {
	t.Helper()
	dir := t.TempDir()
	storage, err := interfaces.CreateOSSStorageManager(dir+"/flatfile", dir+"/cfgms.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	db, err := sql.Open("sqlite", dir+"/cfgms.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	mgr := rbac.NewManagerWithStorage(storage.GetAuditStore(), storage.GetRBACStore())
	require.NoError(t, mgr.Initialize(context.Background()))
	first.rbacManager = mgr
	first.rbacService = service.NewRBACService(mgr)
	return first, db
}

func TestAccountSubject_AHalfDoneMoveIsAudited(t *testing.T) {
	t.Parallel()
	server, db := trippedNode(t, accountSubjectServer(t))
	createRoleForTenant(t, server, asMSPB, "as-role-b", "B")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-half", TenantID: asMSPA})
	misplaceSubject(t, server, acct.ID, asMSPB, "as-role-b")
	_, err := db.Exec(`CREATE TRIGGER keep_subject BEFORE DELETE ON rbac_subjects
		BEGIN SELECT RAISE(ABORT, 'kept'); END`)
	require.NoError(t, err)

	rec := routeCall(t, server, asRootCaller(), http.MethodGet, "/api/v1/rbac/subjects/"+acct.ID+"/roles", nil, "")

	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Empty(t, storedAssignments(t, server, acct.ID))
	assert.Len(t, accountAuditEvents(t, server, asMSPB, "account.roles_removed"), 1)
}

func TestAccountSubject_ARequestNeverRemovesADeletedAccountsSubject(t *testing.T) {
	t.Parallel()
	server := accountSubjectServer(t)
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-ghost", TenantID: asMSPA})
	rec := routeCall(t, server, asRootCaller(), http.MethodDelete, "/api/v1/accounts/as-ghost", nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, server.rbacManager.CreateSubject(ctxkeys.WithSystem(context.Background()), &common.Subject{
		Id: acct.ID, Type: common.SubjectType_SUBJECT_TYPE_USER, TenantId: asMSPA, IsActive: true}))

	rec = routeCall(t, server, asTenantCaller(asMSPB), http.MethodGet, "/api/v1/rbac/subjects/"+acct.ID+"/roles", nil, "")

	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.NotNil(t, storedSubject(t, server, acct.ID))
}

// secondUsernameLookup runs hook at the second lookup of username's record: the first is
// the subject route's own read, the second the first read of settleAccountSubject, after
// which the subject is written.
func secondUsernameLookup(race *raceSecretStore, username string, hook func()) {
	race.arm(username, func() { race.arm(username, hook) })
}

func TestAccountSubject_AResetRacingAReadIsFollowed(t *testing.T) {
	t.Parallel()
	server, race := casRaceServer(t)
	createCASAccount(t, server, "as-retry", nil)
	id := casStoredAccount(t, server, "as-retry").ID
	fired := false
	secondUsernameLookup(race, "as-retry", func() {
		fired = true
		rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "as-retry", TenantID: "tenant-b"})
		require.Less(t, rec.Code, 300, rec.Body.String())
	})

	rec := routeCall(t, server, asRootCaller(), http.MethodGet, "/api/v1/rbac/subjects/"+id+"/roles", nil, "")

	require.True(t, fired)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "tenant-b", storedSubject(t, server, id).TenantId)
}

func TestAccountSubject_ADeleteRacingAReadLeavesNoSubject(t *testing.T) {
	t.Parallel()
	server, race := casRaceServer(t)
	createCASAccount(t, server, "as-vanish", nil)
	id := casStoredAccount(t, server, "as-vanish").ID
	fired := false
	secondUsernameLookup(race, "as-vanish", func() {
		fired = true
		rec := routeCall(t, server, asRootCaller(), http.MethodDelete, "/api/v1/accounts/as-vanish", nil, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	rec := routeCall(t, server, asRootCaller(), http.MethodGet, "/api/v1/rbac/subjects/"+id+"/roles", nil, "")

	require.True(t, fired)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Nil(t, storedSubject(t, server, id))
}

func TestAccountSubject_AResetGoesOnWhenTheSubjectCannotBeStored(t *testing.T) {
	server := accountSubjectServer(t)
	createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "as-taken", TenantID: asMSPA})
	require.NoError(t, server.rbacManager.GetRBACStore().Close())

	rec := postAccount(t, server, testAdminPrincipal(),
		AccountRequest{Username: "as-taken", TenantID: asMSPA, ResetCredentials: true})

	require.Less(t, rec.Code, 300, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "enrollment_magic_link")
	require.NoError(t, server.auditManager.Flush(context.Background()))
	entries, err := server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: asMSPA})
	require.NoError(t, err)
	marked := 0
	for _, e := range entries {
		if e.Details["rbac_subject_store_failed"] == true {
			marked++
		}
	}
	assert.Equal(t, 1, marked)

	// A tenant move still fails closed.
	rec = postAccount(t, server, testAdminPrincipal(),
		AccountRequest{Username: "as-taken", TenantID: asMSPB, ResetCredentials: true})
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
}

func TestAccountSubject_AnUnmarkedSubjectIsMarked(t *testing.T) {
	server := accountSubjectServer(t)
	storedAccountWithoutSubject(t, server, "as-nomark", asMSPA, false, false)
	require.NoError(t, server.rbacManager.CreateSubject(ctxkeys.WithSystem(context.Background()), &common.Subject{
		Id: "as-nomark", Type: common.SubjectType_SUBJECT_TYPE_USER, DisplayName: "as-nomark",
		TenantId: asMSPA, IsActive: true}))

	rolesVia(t, server, asRootCaller(), "as-nomark")

	assert.True(t, rbac.IsAccountSubject(storedSubject(t, server, "as-nomark")))
}

func TestAccountSubject_ASubjectInAnotherTenantThanItsAccountIsRefused(t *testing.T) {
	server := accountSubjectServer(t)
	_, err := server.subjectDecidingTenant(context.Background(),
		&common.Subject{Id: "s", TenantId: asMSPB}, &account{ID: "s", TenantID: asMSPA})
	assert.ErrorIs(t, err, errAccountSubjectNotSettled)
}

func TestAccountSubject_UnreadableRoleStoreRefusesARoleWrite(t *testing.T) {
	server := accountSubjectServer(t)
	createRoleForTenant(t, server, asMSPA, "as-role-a", "A")
	require.NoError(t, server.rbacManager.GetRBACStore().Close())

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/rbac/roles/as-role-a", nil)
	req = req.WithContext(withCallerTenant(context.WithValue(req.Context(), principalContextKey, asRootCaller()), ""))
	_, ok := server.loadRoleForWrite(rec, req, "as-role-a", "", "deleted")

	assert.False(t, ok)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "STORE_ERROR", errorCode(t, rec))
}

func TestAccountSubject_ApprovalFailsWhenTheSubjectCannotBeStored(t *testing.T) {
	server := accountSubjectServer(t)
	lodged := lodgeTestCredentialRequest(t, server, asMSPA)
	require.NoError(t, server.rbacManager.GetRBACStore().Close())

	rec := approveCredentialRequest(t, server, implicitAdminPrincipal("as-approver"), lodged.RequestID,
		ApproveCredentialRequestBody{Fingerprint: lodged.PublicKeyFingerprint, NewAccountUsername: "as-unstored"})

	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	missing, err := server.loadAccountFromStore(context.Background(), "as-unstored", "")
	require.NoError(t, err)
	assert.Nil(t, missing)
}
