// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// setUpFixture is a trigger fire fixture where alice owns a trigger in an MSP tenant
// and one in a client tenant below it, and bob owns one in the MSP tenant.
type setUpFixture struct {
	*triggerFireFixture
	alice, bob *Principal
}

func newSetUpFixture(t *testing.T) *setUpFixture {
	t.Helper()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	// The client tenant's trigger pins a version in the client tenant's own library.
	clientPub := *f.pub
	clientPub.store = workflow.NewWorkflowStore(f.server.workflowHandler.configStore, tsClient1)
	(&rootPublishFixture{publishFixture: &clientPub, tenant: tsClient1}).publish(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("a-msp", "1.0.0", nil)))
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsClient1), setupTrigger("a-client", "1.0.0", nil)))
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(bob, tsMSPA), setupTrigger("b-msp", "1.0.0", nil)))
	return &setUpFixture{triggerFireFixture: f, alice: alice, bob: bob}
}

// load is trigger id as stored now, in whatever tenant it lives.
func (f *setUpFixture) load(t *testing.T, id string) *trigger.Trigger {
	t.Helper()
	got, err := f.mgr.LoadTriggerForFire(context.Background(), id)
	require.NoError(t, err)
	return got
}

// accountCall serves one account route on the server's real router-free handler with
// caller as the authenticated principal.
func accountCall(t *testing.T, handler http.HandlerFunc, method, url string, body interface{}, vars map[string]string, caller *Principal) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		require.NoError(t, err)
	}
	req := withPrincipal(actorRequest(method, url, payload, vars, caller.TenantID, caller), caller)
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func decodeRevocation(t *testing.T, rec *httptest.ResponseRecorder) SetUpRevocation {
	t.Helper()
	var envelope struct {
		Data SetUpRevocation `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope), rec.Body.String())
	return envelope.Data
}

// assertRevoked requires trigger id stopped with owner_access_revoked by admin.
func (f *setUpFixture) assertRevoked(t *testing.T, id, admin string) {
	t.Helper()
	got := f.load(t, id)
	assert.Equal(t, trigger.TriggerStatusInactive, got.Status, id)
	require.NotNil(t, got.Stopped, id)
	assert.Equal(t, trigger.StopReasonOwnerAccessRevoked, got.Stopped.Reason, id)
	assert.Equal(t, admin, got.Stopped.By, id)
}

// assertRunning requires trigger id active and not stopped.
func (f *setUpFixture) assertRunning(t *testing.T, id string) {
	t.Helper()
	got := f.load(t, id)
	assert.Equal(t, trigger.TriggerStatusActive, got.Status, id)
	assert.Nil(t, got.Stopped, id)
}

// auditEntries is every audit entry of action under tenantID.
func (f *setUpFixture) auditEntries(t *testing.T, tenantID, action string) []*business.AuditEntry {
	t.Helper()
	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, e := range entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func disableBody(revoke bool) AccountUpdateRequest {
	disabled := true
	return AccountUpdateRequest{Disabled: &disabled, RevokeSetUp: revoke}
}

// TestAccountSetUp_DisableKeepsTriggersRunning: disabling an account without the
// revoke choice leaves every trigger it owns running; the next fire starts a run and the
// account change records the choice.
func TestAccountSetUp_DisableKeepsTriggersRunning(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	rec := accountCall(t, f.server.handleUpdateAccount, http.MethodPut, "/api/v1/accounts/ts-alice", disableBody(false),
		map[string]string{"username": "ts-alice"}, testAdminPrincipal())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, decodeRevocation(t, rec).RevokedSetUp)
	assert.Contains(t, rec.Body.String(), `"revoked_set_up":[]`)
	f.assertRunning(t, "a-msp")
	f.assertRunning(t, "a-client")
	reason, _ := f.scheduledFire(t, "a-msp")
	assert.Empty(t, reason)

	disabled := f.auditEntries(t, tsMSPA, "account.disabled")
	require.Len(t, disabled, 1)
	assert.Equal(t, false, disabled[0].Details["revoke_set_up"])
}

// TestAccountSetUp_DisableWithRevoke: PUT with revoke_set_up revokes every trigger the
// account owns, in both tenants, names the administrator and leaves another owner's
// trigger running; the next fire is refused, the account change records the choice and
// each trigger gets its own trigger.revoke under its tenant. A second revoke changes
// nothing.
func TestAccountSetUp_DisableWithRevoke(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	admin := testAdminPrincipal()
	rec := accountCall(t, f.server.handleUpdateAccount, http.MethodPut, "/api/v1/accounts/ts-alice", disableBody(true),
		map[string]string{"username": "ts-alice"}, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rev := decodeRevocation(t, rec)
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, rev.RevokedSetUp)
	assert.Empty(t, rev.RevokeFailed)
	assert.False(t, rev.RevokeIncomplete)
	f.assertRevoked(t, "a-msp", admin.ID)
	f.assertRevoked(t, "a-client", admin.ID)
	f.assertRunning(t, "b-msp")
	assert.Equal(t, f.alice.ID, f.load(t, "a-msp").Owner, "the person stays the recorded owner")

	reason, _ := f.scheduledFire(t, "a-msp")
	assert.Equal(t, trigger.FireReasonTriggerNotActive, reason)

	disabled := f.auditEntries(t, tsMSPA, "account.disabled")
	require.Len(t, disabled, 1)
	assert.Equal(t, true, disabled[0].Details["revoke_set_up"])
	assert.EqualValues(t, 2, disabled[0].Details["revoked_count"], "the outcome is audited, not only the choice")
	assert.EqualValues(t, 0, disabled[0].Details["revoke_failed_count"])
	assert.Equal(t, false, disabled[0].Details["revoke_incomplete"])
	for tenantID, id := range map[string]string{tsMSPA: "a-msp", tsClient1: "a-client"} {
		events := f.auditEntries(t, tenantID, "trigger.revoke")
		require.Len(t, events, 1, tenantID)
		ev := events[0]
		assert.Equal(t, id, ev.ResourceID)
		assert.Equal(t, business.AuditResultSuccess, ev.Result)
		assert.Equal(t, admin.ID, ev.UserID, "the event names who revoked")
		assert.Equal(t, f.alice.ID, ev.Details["owner"])
		assert.Equal(t, trigger.StopReasonOwnerAccessRevoked, ev.Details["reason"])
	}

	rec = accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/ts-alice/revoke-set-up", nil,
		map[string]string{"username": "ts-alice"}, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, decodeRevocation(t, rec).RevokedSetUp, "already revoked triggers are left as they are")
	assert.Len(t, f.auditEntries(t, tsMSPA, "trigger.revoke"), 1)
}

// TestAccountSetUp_RefusedWriteRevokesNothing: an update refused before it is written
// (a permission the caller does not hold, or an account outside the caller's scope)
// revokes nothing.
func TestAccountSetUp_RefusedWriteRevokesNothing(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	mspAdmin := &Principal{ID: "msp-a-admin", Channel: AuthChannelMTLS, TenantID: tsMSPA, Permissions: []string{"account:update"}}
	perms := []string{"workflow:execute"}
	rec := accountCall(t, f.server.handleUpdateAccount, http.MethodPut, "/api/v1/accounts/ts-alice",
		AccountUpdateRequest{Permissions: &perms, RevokeSetUp: true}, map[string]string{"username": "ts-alice"}, mspAdmin)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

	mspBAdmin := &Principal{ID: "msp-b-admin", Channel: AuthChannelMTLS, TenantID: tsMSPB, Permissions: []string{"account:update"}}
	rec = accountCall(t, f.server.handleUpdateAccount, http.MethodPut, "/api/v1/accounts/ts-alice", disableBody(true),
		map[string]string{"username": "ts-alice"}, mspBAdmin)
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	rec = accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/ts-alice/revoke-set-up", nil,
		map[string]string{"username": "ts-alice"}, mspBAdmin)
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	f.assertRunning(t, "a-msp")
	f.assertRunning(t, "a-client")
	assert.Empty(t, f.auditEntries(t, tsMSPA, "trigger.revoke"))
}

// TestAccountSetUp_DeleteWithRevoke: DELETE ?revoke_set_up=true revokes after the
// account is deleted; without it the triggers keep their deleted owner and keep
// running (the owner was not root-bound).
func TestAccountSetUp_DeleteWithRevoke(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	admin := testAdminPrincipal()
	rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-alice?revoke_set_up=true", nil,
		map[string]string{"username": "ts-alice"}, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, decodeRevocation(t, rec).RevokedSetUp)
	f.assertRevoked(t, "a-msp", admin.ID)
	f.assertRevoked(t, "a-client", admin.ID)
	deleted := f.auditEntries(t, tsMSPA, "account.deleted")
	require.Len(t, deleted, 1)
	assert.Equal(t, true, deleted[0].Details["revoke_set_up"])
	assert.EqualValues(t, 2, deleted[0].Details["revoked_count"])

	rec = accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-bob", nil,
		map[string]string{"username": "ts-bob"}, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	f.assertRunning(t, "b-msp")
}

// roleRevokeFixture is a set-up fixture where the role role-ops is assigned in tsMSPA to
// alice's account subject (a user subject), to a user subject that is no account and to
// a service subject carrying bob's account id.
func roleRevokeFixture(t *testing.T) *setUpFixture {
	t.Helper()
	f := newSetUpFixture(t)
	createRoleForTenant(t, f.server, tsMSPA, "role-ops", "Ops")
	ctx := rbac.WithSensitiveOperationJustification(context.Background(), "test: role for revoke-set-up")
	// alice and bob were created through the API, so each has a user subject. Bob's is
	// replaced by a service subject carrying his account id.
	_, err := f.server.rbacService.DeleteSubject(ctx, &controller.DeleteSubjectRequest{SubjectId: f.bob.ID})
	require.NoError(t, err)
	for id, typ := range map[string]common.SubjectType{
		"subject-not-an-account": common.SubjectType_SUBJECT_TYPE_USER,
		f.bob.ID:                 common.SubjectType_SUBJECT_TYPE_SERVICE,
	} {
		_, err = f.server.rbacService.CreateSubject(ctx, &controller.CreateSubjectRequest{
			Subject: &common.Subject{Id: id, DisplayName: id, TenantId: tsMSPA, Type: typ}})
		require.NoError(t, err)
	}
	for _, id := range []string{f.alice.ID, "subject-not-an-account", f.bob.ID} {
		_, err = f.server.rbacService.AssignRole(ctx, &controller.AssignRoleRequest{
			Assignment: &common.RoleAssignment{SubjectId: id, RoleId: "role-ops", TenantId: tsMSPA}})
		require.NoError(t, err)
	}
	return f
}

// revokeRole serves DELETE /rbac/subjects/{subject}/roles/role-ops?revoke_set_up=true for caller.
func (f *setUpFixture) revokeRole(subject string, caller *Principal) *httptest.ResponseRecorder {
	url := fmt.Sprintf("/api/v1/rbac/subjects/%s/roles/role-ops?revoke_set_up=true", subject)
	req := withPrincipal(actorRequest(http.MethodDelete, url, nil, map[string]string{"id": subject, "role_id": "role-ops"}, caller.TenantID, caller), caller)
	req.Header.Set("X-Justification", "test: revoke role with revoke-set-up")
	rec := httptest.NewRecorder()
	f.server.handleRevokeSubjectRole(rec, req)
	return rec
}

// TestAccountSetUp_RoleRevokeRefusedWhole: ?revoke_set_up=true on a role revoke is
// refused 403 before the role is revoked when the subject is not an account, is not a
// user subject, or the caller does not hold account:update; the role stays assigned and
// nothing is revoked.
func TestAccountSetUp_RoleRevokeRefusedWhole(t *testing.T) {
	t.Parallel()
	f := roleRevokeFixture(t)
	roleOnly := &Principal{ID: "role-admin", Channel: AuthChannelMTLS, TenantID: tsMSPA, Permissions: []string{"rbac:revoke-role"}}
	for name, c := range map[string]struct {
		subject string
		caller  *Principal
	}{
		"not an account":              {"subject-not-an-account", testAdminPrincipal()},
		"not a user subject":          {f.bob.ID, testAdminPrincipal()},
		"caller lacks account:update": {f.alice.ID, roleOnly},
	} {
		rec := f.revokeRole(c.subject, c.caller)
		require.Equal(t, http.StatusForbidden, rec.Code, name+": "+rec.Body.String())
		assert.Equal(t, "REVOKE_SET_UP_NOT_PERMITTED", errorCode(t, rec), name)
		roles, err := f.server.rbacService.GetSubjectRoles(context.Background(), &controller.GetSubjectRolesRequest{SubjectId: c.subject, TenantId: tsMSPA})
		require.NoError(t, err)
		assert.Len(t, roles.Roles, 1, name+": the role stays assigned")
	}
	f.assertRunning(t, "a-msp")
	f.assertRunning(t, "b-msp")
}

// TestAccountSetUp_RoleRevokeWithRevoke: revoking a role from an account subject with
// ?revoke_set_up=true revokes what the account set up and records the choice.
func TestAccountSetUp_RoleRevokeWithRevoke(t *testing.T) {
	t.Parallel()
	f := roleRevokeFixture(t)
	admin := testAdminPrincipal()
	rec := f.revokeRole(f.alice.ID, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, decodeRevocation(t, rec).RevokedSetUp)
	f.assertRevoked(t, "a-msp", admin.ID)
	f.assertRunning(t, "b-msp")
	events := f.auditEntries(t, tsMSPA, "account.role_revoked")
	require.Len(t, events, 1)
	assert.Equal(t, true, events[0].Details["revoke_set_up"])
	assert.Equal(t, "role-ops", events[0].Details["role_id"])
}

// TestAccountSetUp_StandaloneRevoke: POST /accounts/{username}/revoke-set-up revokes
// without changing the account and records the choice and each trigger.
func TestAccountSetUp_StandaloneRevoke(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	mspAdmin := &Principal{ID: "msp-a-admin", Channel: AuthChannelMTLS, TenantID: tsMSPA, Permissions: []string{"account:update"}}
	rec := accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/ts-alice/revoke-set-up", nil,
		map[string]string{"username": "ts-alice"}, mspAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, decodeRevocation(t, rec).RevokedSetUp)
	f.assertRevoked(t, "a-msp", mspAdmin.ID)
	f.assertRunning(t, "b-msp")
	acct, err := f.server.loadAccountByIDFresh(context.Background(), f.alice.ID)
	require.NoError(t, err)
	assert.False(t, acct.Disabled, "the account itself is not changed")
	events := f.auditEntries(t, tsMSPA, "account.set_up_revoked")
	require.Len(t, events, 1)
	assert.Equal(t, true, events[0].Details["revoke_set_up"])
	assert.Len(t, f.auditEntries(t, tsClient1, "trigger.revoke"), 1)
}

// TestAccountSetUp_ListIsCallerScoped: GET /accounts/{username}/set-up lists the
// account's triggers in tenants the caller may see; a sibling MSP's admin and an
// unknown username get the same 404; a root caller without a crossing sees a root
// account but not its trigger in an MSP tenant.
func TestAccountSetUp_ListIsCallerScoped(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	get := func(username string, caller *Principal) *httptest.ResponseRecorder {
		return accountCall(t, f.server.handleGetAccountSetUp, http.MethodGet, "/api/v1/accounts/"+username+"/set-up", nil,
			map[string]string{"username": username}, caller)
	}
	_, err := f.server.workflowHandler.triggerManager.(trigger.OwnerSetUp).RevokeTriggersOwnedBy(context.Background(), f.bob.ID, "x")
	require.NoError(t, err)

	mspAdmin := &Principal{ID: "msp-a-admin", Channel: AuthChannelMTLS, TenantID: tsMSPA, Permissions: []string{"account:get"}}
	rec := get("ts-alice", mspAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var listed struct {
		Data AccountSetUpResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
	byID := map[string]SetUpItem{}
	for _, item := range listed.Data.SetUp {
		byID[item.ID] = item
	}
	require.Len(t, byID, 2)
	assert.Equal(t, SetUpItem{ID: "a-client", Name: "a-client", Type: "manual", TenantID: tsClient1, Status: "active"}, byID["a-client"])
	rec = get("ts-bob", mspAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"stopped_reason":"owner_access_revoked"`)

	mspBAdmin := &Principal{ID: "msp-b-admin", Channel: AuthChannelMTLS, TenantID: tsMSPB, Permissions: []string{"account:get"}}
	outside, unknown := get("ts-alice", mspBAdmin), get("ts-nobody", mspBAdmin)
	assert.Equal(t, http.StatusNotFound, outside.Code)
	assert.Equal(t, unknown.Code, outside.Code)
	assert.Equal(t, errorCode(t, unknown), errorCode(t, outside), "unknown and out-of-scope answer the same")

	// The route is gated on trigger:manage; the handler also requires account:get.
	triggerOnly := &Principal{ID: "msp-a-trigger", Channel: AuthChannelMTLS, TenantID: tsMSPA, Permissions: []string{"trigger:manage"}}
	rec = get("ts-alice", triggerOnly)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errorCode(t, rec))
	assert.Equal(t, "ACCOUNT_NOT_FOUND", errorCode(t, outside))
	assert.NotContains(t, outside.Body.String(), "a-msp")

	rooted := f.person(t, "ts-rooted", testRootTenantID, false, setupPerms...)
	f.storeRaw(t, "rooted-trig", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q`, rooted.ID, f.pinnedHash(t, "1.0.0")))
	rootCaller := &Principal{ID: "root-op", AccountBound: true, GlobalScope: true, ImplicitAdmin: true, Channel: AuthChannelWebCookie}
	rec = get("ts-rooted", rootCaller)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "rooted-trig", "a trigger in a tenant the caller may not see is not listed")
}

// TestAccountSetUp_EnableRefusedUpdateKeepsClaimResumes: through the REST routes and
// the real set-up check, a revoked trigger's enable is refused 409 TRIGGER_REVOKED; its
// owner's update keeps it revoked; a claim by another person resumes it under the
// claimant; and after the manager is rebuilt over the same store a revoked trigger
// stays revoked and a kept one still fires.
func TestAccountSetUp_EnableRefusedUpdateKeepsClaimResumes(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	revokeSetUp(t, f.mgr, f.alice.ID)

	req := withTenantContext(httptest.NewRequest(http.MethodPost, "/api/v1/triggers/a-msp/enable", nil), tsMSPA)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), trigger.ReasonTriggerRevoked)
	f.assertRevoked(t, "a-msp", "test-admin")

	update := setupTrigger("a-msp", "1.0.0", nil)
	update.Status = trigger.TriggerStatusActive
	require.NoError(t, f.mgr.UpdateTrigger(ctxFor(f.alice, tsMSPA), update))
	f.assertRevoked(t, "a-msp", "test-admin")

	// Restart: a manager rebuilt over the same store keeps the revocation.
	f.mgr = f.newFiringManager(f.firer)
	require.NoError(t, f.mgr.Start(context.Background()))
	t.Cleanup(func() { _ = f.mgr.Stop(context.Background()) })
	f.assertRevoked(t, "a-client", "test-admin")
	reason, _ := f.scheduledFire(t, "a-client")
	assert.Equal(t, trigger.FireReasonTriggerNotActive, reason)
	reason, _ = f.scheduledFire(t, "b-msp")
	assert.Empty(t, reason, "the kept trigger still fires after the restart")

	claimed, err := f.mgr.ClaimTrigger(ctxFor(f.bob, tsMSPA), "a-msp", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Equal(t, f.bob.ID, claimed.Owner)
	f.assertRunning(t, "a-msp")
	reason, _ = f.scheduledFire(t, "a-msp")
	assert.Empty(t, reason, "the claimed trigger fires under the claimant")
}

// TestAccountSetUp_RoutesAreServed: the two set-up routes are matched by the real
// router beside the other account routes (an unauthenticated request reaches the
// authentication middleware, 401), and a path no route matches is not.
func TestAccountSetUp_RoutesAreServed(t *testing.T) {
	s := setupRouteTestServer(t)
	router := s.GetRouter()
	serve := func(method, url string) int {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(method, url, nil))
		return rec.Code
	}
	assert.Equal(t, http.StatusUnauthorized, serve(http.MethodGet, "/api/v1/accounts/someone/set-up"))
	assert.Equal(t, http.StatusUnauthorized, serve(http.MethodPost, "/api/v1/accounts/someone/revoke-set-up"))
	assert.Equal(t, http.StatusUnauthorized, serve(http.MethodGet, "/api/v1/deleted-accounts"))
	assert.Equal(t, http.StatusUnauthorized, serve(http.MethodGet, "/api/v1/deleted-accounts/some-id/set-up"))
	assert.Equal(t, http.StatusUnauthorized, serve(http.MethodPost, "/api/v1/deleted-accounts/some-id/revoke-set-up"))
	assert.Equal(t, http.StatusUnauthorized, serve(http.MethodGet, "/api/v1/accounts/someone"), "the account route still matches")
	assert.NotEqual(t, http.StatusUnauthorized, serve(http.MethodGet, "/api/v1/accounts/someone/no-such-route"))
}

// TestAccountSetUp_DeleteStoreFailureRevokesNoTrigger: when the durable delete fails
// the account is not deleted, so the request answers 500 ACCOUNT_DELETE_FAILED, not
// deleted, and revokes no trigger (the person's set-up revocation record, stored after
// the disable, is covered by TestDeleteAccount_RevokeSetUpStoresTheRecordBeforeAnEarlyFailure).
func TestAccountSetUp_DeleteStoreFailureRevokesNoTrigger(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	f.server.secretStore = &errDeleteSecretStore{SecretStore: f.server.secretStore}
	rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-alice?revoke_set_up=true", nil,
		map[string]string{"username": "ts-alice"}, testAdminPrincipal())
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "ACCOUNT_DELETE_FAILED", errorCode(t, rec))
	assert.NotContains(t, rec.Body.String(), "storage error", "no internal detail")
	f.assertRunning(t, "a-msp")
	f.assertRunning(t, "a-client")
	assert.Empty(t, f.auditEntries(t, tsMSPA, "account.deleted"))
	acct, err := f.server.loadAccountByIDFresh(context.Background(), f.alice.ID)
	require.NoError(t, err)
	require.NotNil(t, acct, "the account record stays")
	assert.True(t, acct.Disabled)
}

// TestAccountSetUp_StandaloneAuditsOutcome: the standalone route's account event
// records the outcome: the total revoked (counted over every tenant, not only those the
// response names), and that nothing was left unrevoked.
func TestAccountSetUp_StandaloneAuditsOutcome(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	clientAdmin := &Principal{ID: "msp-a-admin", Channel: AuthChannelMTLS, TenantID: tsMSPA, Permissions: []string{"account:update"}}
	rec := accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/ts-alice/revoke-set-up", nil,
		map[string]string{"username": "ts-alice"}, clientAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	events := f.auditEntries(t, tsMSPA, "account.set_up_revoked")
	require.Len(t, events, 1)
	assert.EqualValues(t, 2, events[0].Details["revoked_count"])
	assert.Equal(t, false, events[0].Details["revoke_incomplete"])
	assert.Equal(t, false, events[0].Details["revoke_not_listed"])
}
