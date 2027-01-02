// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// The own query set of an account (Issue #6542), through the real REST router with the
// real RBAC manager and the real stores.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// storedSet stores a custom query set of tenantID with the fact kinds.
func storedSet(t *testing.T, server *Server, tenantID, id string, kinds ...string) string {
	t.Helper()
	now := time.Now().UTC()
	set := &business.QuerySet{ID: id, TenantID: tenantID, Name: id, FactKinds: kinds, Version: 1, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, server.rbacManager.GetRBACStore().StoreQuerySet(ctxkeys.WithSystem(context.Background()), set))
	return id
}

// ownSetServer is a server with one stored device in the first MSP and one in its
// client, and a person of the MSP whose role allows the kinds.
func ownSetServer(t *testing.T, name string, roleKinds ...string) (*Server, *Principal) {
	t.Helper()
	server := askerServer(t)
	server.fleetQuery = seededFleetQuery(fqDevice("o-msp", asMSPA, "linux"), fqDevice("o-client", qaClient, "linux"))
	server.SetOsqueryDispatcher(silentDispatcher{t})
	fqStored(t, server, map[string]map[string]string{
		"o-msp":    {"os": "linux", "os_name": "Distro", "hostname": "host-o-msp"},
		"o-client": {"os": "linux", "os_name": "Distro", "hostname": "host-o-client"},
	}, nil)
	askingKinds(t, server, asMSPA, "role-"+name, 200, roleKinds...)
	return server, fqPerson(t, server, name, asMSPA, "role-"+name)
}

func ownSetPath(accountID string) string { return "/api/v1/rbac/subjects/" + accountID + "/query-set" }

func putOwnSet(t *testing.T, server *Server, caller *Principal, accountID, setID string) *httptest.ResponseRecorder {
	t.Helper()
	return routeCall(t, server, caller, http.MethodPut, ownSetPath(accountID), map[string]any{"query_set_id": setID}, "rbac:update-role")
}

// ownSetCaller is a tenant caller that may also change a role, and so an own set.
func ownSetCaller(tenantID string) *Principal {
	p := asTenantCaller(tenantID)
	p.Permissions = append(p.Permissions, "rbac:update-role")
	return p
}

func mustPutOwnSet(t *testing.T, server *Server, accountID, setID string) {
	t.Helper()
	rec := putOwnSet(t, server, ownSetCaller(asMSPA), accountID, setID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, setID, responseData(t, rec)["query_set_id"])
}

func ownSetOf(t *testing.T, server *Server, accountID string) string {
	t.Helper()
	subject := storedSubject(t, server, accountID)
	require.NotNil(t, subject)
	return subject.QuerySetId
}

// listedKinds are the kinds GET /api/v1/query/kinds answers for the person.
func listedKinds(t *testing.T, server *Server, p *Principal) []string {
	t.Helper()
	rec := routeCall(t, server, p, http.MethodGet, "/api/v1/query/kinds", nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Data fleetQueryKinds `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	names := []string{}
	for _, kind := range body.Data.Kinds {
		names = append(names, kind.Name)
	}
	return names
}

func askKind(t *testing.T, server *Server, p *Principal, kind string, devices ...string) *httptest.ResponseRecorder {
	t.Helper()
	return routeCall(t, server, p, http.MethodPost, "/api/v1/query", byIDs(kind, devices), "osquery:execute")
}

// assertMayAsk checks what the person may ask, on the list of kinds and on a question.
func assertMayAsk(t *testing.T, server *Server, p *Principal, allowed, refused []string) {
	t.Helper()
	assert.ElementsMatch(t, allowed, listedKinds(t, server, p))
	for _, kind := range allowed {
		got := answered(t, askKind(t, server, p, kind, "o-msp"))
		assert.Equal(t, map[string]string{"o-msp": "answered"}, got.outcomes(), kind)
	}
	for _, kind := range refused {
		refusedWith(t, askKind(t, server, p, kind, "o-msp"), http.StatusForbidden, "KIND_NOT_ALLOWED")
	}
}

func TestSubjectQuerySet_TakesThePlaceOfTheSetsOfTheRoles(t *testing.T) {
	server, person := ownSetServer(t, "sq-wider", "os")
	assertMayAsk(t, server, person, []string{"os"}, []string{"custom_properties"})
	mustPutOwnSet(t, server, person.ID, storedSet(t, server, asMSPA, "sq-both", "os", "custom_properties"))
	assertMayAsk(t, server, person, []string{"os", "custom_properties"}, nil)
	mustPutOwnSet(t, server, person.ID, storedSet(t, server, testRootTenantID, "sq-above", "custom_properties"))
	assertMayAsk(t, server, person, []string{"custom_properties"}, []string{"os"})
	assert.EqualValues(t, 200, askerOf(t, server, person).reach.QueryLimit(), "the limit is that of the role")
	mustPutOwnSet(t, server, person.ID, business.AllQuerySetID)
	assert.Greater(t, len(listedKinds(t, server, person)), 2, "a shipped set")

	mustPutOwnSet(t, server, person.ID, "")
	assert.Empty(t, ownSetOf(t, server, person.ID))
	assertMayAsk(t, server, person, []string{"os"}, []string{"custom_properties"})
}

func TestSubjectQuerySet_CountsOnlyInATenantThatARoleReaches(t *testing.T) {
	server, person := ownSetServer(t, "sq-two", "os")
	// An account holds roles of its own tenant only through the API, so the role of the
	// client alone is assigned in the store.
	ctx := ctxkeys.WithSystem(context.Background())
	store := server.rbacManager.GetRBACStore()
	askingKinds(t, server, qaClient, "role-sq-client", 200, "os")
	require.NoError(t, store.DeleteRoleAssignment(ctx, person.ID, "role-sq-two", asMSPA))
	require.NoError(t, store.StoreRoleAssignment(ctx, &common.RoleAssignment{
		Id: "sq-two-client", SubjectId: person.ID, RoleId: "role-sq-client", TenantId: asMSPA}))
	mustPutOwnSet(t, server, person.ID, storedSet(t, server, asMSPA, "sq-two-own", "custom_properties"))

	got := answered(t, askKind(t, server, person, "custom_properties", "o-msp", "o-client"))
	assert.Equal(t, map[string]string{"o-msp": "refused", "o-client": "answered"}, got.outcomes())
	refusedWith(t, askKind(t, server, person, "os", "o-client"), http.StatusForbidden, "KIND_NOT_ALLOWED")
}

func TestSubjectQuerySet_ASetThatIsNotUsableGrantsNothing(t *testing.T) {
	server, person := ownSetServer(t, "sq-gone", "os")
	ctx := ctxkeys.WithSystem(context.Background())
	store := server.rbacManager.GetRBACStore()
	mustPutOwnSet(t, server, person.ID, storedSet(t, server, asMSPA, "sq-doomed", "custom_properties"))
	require.NoError(t, store.DeleteQuerySet(ctx, "sq-doomed"))
	assertMayAsk(t, server, person, nil, []string{"os", "custom_properties"})

	// A set of a tenant that is not at or above the account's, as a tenant move leaves.
	for _, set := range []string{
		storedSet(t, server, asMSPB, "sq-sibling", "os"), storedSet(t, server, qaClient, "sq-below", "os"),
	} {
		require.NoError(t, store.SetSubjectQuerySet(ctx, person.ID, asMSPA, ownSetOf(t, server, person.ID), set))
		assertMayAsk(t, server, person, nil, []string{"os"})
	}
}

func TestSubjectQuerySet_ReadAndChangeAreAudited(t *testing.T) {
	server, person := ownSetServer(t, "sq-audit", "os")
	set := storedSet(t, server, asMSPA, "sq-audit-set", "os")
	read := func() any {
		rec := routeCall(t, server, asTenantCaller(asMSPA), http.MethodGet, ownSetPath(person.ID), nil, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return responseData(t, rec)["query_set_id"]
	}
	assert.Equal(t, "", read())
	mustPutOwnSet(t, server, person.ID, "")
	assert.Empty(t, auditEntriesByAction(t, server, subjectQuerySetAudit), "the same value is no change")

	mustPutOwnSet(t, server, person.ID, set)
	assert.Equal(t, set, read())
	mustPutOwnSet(t, server, person.ID, set)
	entries := auditEntriesByAction(t, server, subjectQuerySetAudit)
	require.Len(t, entries, 1)
	assert.Equal(t, asMSPA, entries[0].TenantID)
	assert.Equal(t, person.ID, entries[0].ResourceID)
	assert.Equal(t, "", entries[0].Details["previous_query_set"])
	assert.Equal(t, set, entries[0].Details["new_query_set"])
	assert.Equal(t, "test: account role assignment", entries[0].Details["justification"])

	require.NoError(t, server.auditManager.Stop(context.Background()))
	rec := putOwnSet(t, server, ownSetCaller(asMSPA), person.ID, "")
	refusedWith(t, rec, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE")
	assert.Equal(t, set, ownSetOf(t, server, person.ID))
}

// The audit event is stored before the change: it is there, with a failure record after
// it, when the store refuses the write. A change made in between answers as for a role.
func TestSubjectQuerySet_TheChangeFails(t *testing.T) {
	for name, c := range map[string]struct {
		raise, code string
		status      int
	}{
		"store error": {"ABORT, 'kept'", "INTERNAL_ERROR", http.StatusInternalServerError},
		"lost":        {"IGNORE", "VERSION_CONFLICT", http.StatusConflict},
	} {
		t.Run(name, func(t *testing.T) {
			server, db := trippedNode(t, accountSubjectServer(t))
			acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "sq-fails", TenantID: asMSPA})
			_, err := db.Exec(`CREATE TRIGGER keep_set BEFORE UPDATE OF query_set_id ON rbac_subjects
				BEGIN SELECT RAISE(` + c.raise + `); END`)
			require.NoError(t, err)

			refusedWith(t, putOwnSet(t, server, ownSetCaller(asMSPA), acct.ID, "all"), c.status, c.code)
			assert.Empty(t, ownSetOf(t, server, acct.ID))
			assert.Len(t, auditEntriesByAction(t, server, subjectQuerySetAudit), 2)
		})
	}
}

func TestSubjectQuerySet_Refusals(t *testing.T) {
	server, person := ownSetServer(t, "sq-refused", "os")
	own := storedSet(t, server, asMSPA, "sq-refused-own", "os")
	sibling := storedSet(t, server, asMSPB, "sq-refused-sibling", "os")
	below := storedSet(t, server, qaClient, "sq-refused-below", "os")
	caller := ownSetCaller(asMSPA)
	path := ownSetPath(person.ID)

	for name, body := range map[string]any{"missing": map[string]any{}, "null": map[string]any{"query_set_id": nil},
		"unknown field": map[string]any{"query_set_id": own, "other": 1}} {
		rec := routeCall(t, server, caller, http.MethodPut, path, body, "rbac:update-role")
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "INVALID_QUERY_SET", errorCode(t, rec), name)
	}
	for _, set := range []string{sibling, below, "no-such-set"} {
		rec := putOwnSet(t, server, caller, person.ID, set)
		refusedWith(t, rec, http.StatusBadRequest, "INVALID_QUERY_SET")
		assert.Contains(t, rec.Body.String(), "Query set does not exist", set)
	}
	for _, justification := range []string{"", "short"} {
		rec := routeCallJustified(t, server, caller, http.MethodPut, path,
			map[string]any{"query_set_id": own}, "rbac:update-role", justification)
		refusedWith(t, rec, http.StatusBadRequest, "JUSTIFICATION_REQUIRED")
	}

	rec := routeCall(t, server, caller, http.MethodPut, path, map[string]any{"query_set_id": own}, "")
	assert.Equal(t, http.StatusUnauthorized, rec.Code, "no tap: %s", rec.Body.String())

	noPermission := asTenantCaller(asMSPA)
	noPermission.Permissions, noPermission.ImplicitAdmin = []string{"rbac:list-subject-roles", "rbac:assign-role"}, false
	assert.Equal(t, http.StatusForbidden, putOwnSet(t, server, noPermission, person.ID, own).Code,
		"rbac:assign-role alone does not decide what an account may ask")

	for _, channel := range []AuthChannel{AuthChannelRelay, AuthChannelAutomationGrant, AuthChannelAPIKey, AuthChannelUnknown} {
		automation := ownSetCaller(asMSPA)
		automation.Channel = channel
		rec := putOwnSet(t, server, automation, person.ID, own)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", channel, rec.Body.String())
	}

	other := ownSetCaller(asMSPB)
	refusedWith(t, putOwnSet(t, server, other, person.ID, sibling), http.StatusNotFound, "SUBJECT_NOT_FOUND")
	rec = routeCall(t, server, other, http.MethodGet, path, nil, "")
	refusedWith(t, rec, http.StatusNotFound, "SUBJECT_NOT_FOUND")

	require.NoError(t, server.rbacManager.CreateSubject(ctxkeys.WithSystem(context.Background()), &common.Subject{
		Id: "sq-refused-device", Type: common.SubjectType_SUBJECT_TYPE_STEWARD, TenantId: asMSPA, IsActive: true}))
	refusedWith(t, putOwnSet(t, server, caller, "sq-refused-device", own), http.StatusBadRequest, "NOT_AN_ACCOUNT")

	assert.Empty(t, ownSetOf(t, server, person.ID))
	assert.Empty(t, auditEntriesByAction(t, server, subjectQuerySetAudit))
}

// The account routes make the subject from the account, so a body cannot give it a set
// or take one away.
func TestSubjectQuerySet_AccountRoutesDoNotSetIt(t *testing.T) {
	server := accountSubjectServer(t)
	caller := asRootCaller()
	rec := routeCall(t, server, caller, http.MethodPost, "/api/v1/accounts",
		map[string]any{"username": "sq-body", "tenant_id": asMSPA, "query_set_id": "all"}, "account:create")
	require.Less(t, rec.Code, 300, rec.Body.String())
	id, ok := responseData(t, rec)["id"].(string)
	require.True(t, ok)
	assert.Empty(t, ownSetOf(t, server, id))

	mustPutOwnSet(t, server, id, "agent-default")
	for _, body := range []map[string]any{{"query_set_id": "all"}, {"query_set_id": ""}} {
		routeCall(t, server, caller, http.MethodPut, "/api/v1/accounts/sq-body", body, "account:update")
		assert.Equal(t, "agent-default", ownSetOf(t, server, id))
	}
	createAccountViaAPI(t, server, caller, AccountRequest{Username: "sq-body", TenantID: asMSPA, ResetCredentials: true})
	assert.Equal(t, "agent-default", ownSetOf(t, server, id), "a reset in the same tenant keeps it")
}

// A move removes the subject with its roles, and its own set with it. A delete removes
// the subject.
func TestSubjectQuerySet_MoveAndDeleteRemoveIt(t *testing.T) {
	server := accountSubjectServer(t)
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "sq-move", TenantID: asMSPA})
	mustPutOwnSet(t, server, acct.ID, "all")

	createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "sq-move", TenantID: asMSPB})
	assert.Equal(t, asMSPB, storedSubject(t, server, acct.ID).TenantId)
	assert.Empty(t, ownSetOf(t, server, acct.ID))

	rec := routeCall(t, server, asRootCaller(), http.MethodDelete, "/api/v1/accounts/sq-move", nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Nil(t, storedSubject(t, server, acct.ID))
}

func TestSubjectQuerySet_ASetInUseIsNotDeleted(t *testing.T) {
	server := accountSubjectServer(t)
	set := storedSet(t, server, asMSPA, "sq-used", "os")
	caller := asTenantCaller(asMSPA)
	caller.Permissions = append(caller.Permissions, "rbac:delete-query-set")
	remove := func() *httptest.ResponseRecorder {
		return routeCall(t, server, caller, http.MethodDelete, "/api/v1/rbac/query-sets/"+set, nil, "rbac:delete-query-set")
	}
	first := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "sq-uses-a", TenantID: asMSPA})
	mustPutOwnSet(t, server, first.ID, set)
	rec := remove()
	refusedWith(t, rec, http.StatusConflict, "QUERY_SET_IN_USE")
	assert.Contains(t, rec.Body.String(), "in use by 0 role(s) and 1 account(s) in your scope")

	createRoleForTenant(t, server, asMSPA, "role-sq-used", "sq used")
	require.NoError(t, server.rbacManager.SetRoleQuerySet(context.Background(), "role-sq-used", business.DefaultQuerySetID, set))
	assert.Contains(t, remove().Body.String(), "in use by 1 role(s) and 1 account(s) in your scope")

	mustPutOwnSet(t, server, first.ID, "")
	rec = remove()
	assert.Contains(t, rec.Body.String(), `in use by 1 role(s) and 0 account(s) in your scope`)
	require.NoError(t, server.rbacManager.SetRoleQuerySet(context.Background(), "role-sq-used", set, business.AllQuerySetID))
	rec = remove()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// A move names the own set that it removed, also for an account without a role, and
// also when the move then fails.
func TestSubjectQuerySet_AMoveIsAuditedWithTheRemovedSet(t *testing.T) {
	removed := func(t *testing.T, server *Server, want ...string) {
		t.Helper()
		var got []string
		for _, entry := range accountAuditEvents(t, server, asMSPA, "account.roles_removed") {
			set, ok := entry.Details["removed_query_set"].(string)
			require.True(t, ok, "%v", entry.Details)
			assert.NotContains(t, entry.Details, "role_ids")
			assert.NotContains(t, entry.Details, "removal_unconfirmed")
			assert.Equal(t, asMSPB, entry.Details["to_tenant"])
			got = append(got, set)
		}
		assert.Equal(t, want, got)
	}
	t.Run("moved", func(t *testing.T) {
		server := accountSubjectServer(t)
		acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "sq-audit-move", TenantID: asMSPA})
		mustPutOwnSet(t, server, acct.ID, "all")
		createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "sq-audit-move", TenantID: asMSPB})
		removed(t, server, "all")
	})
	for name, c := range map[string]struct {
		trigger string
		want    []string
	}{
		"the new subject is refused": {"BEFORE INSERT ON rbac_subjects", []string{"all"}},
		"the subject is kept":        {"BEFORE DELETE ON rbac_subjects", nil},
	} {
		t.Run(name, func(t *testing.T) {
			server, db := trippedNode(t, accountSubjectServer(t))
			acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "sq-audit-half", TenantID: asMSPA})
			mustPutOwnSet(t, server, acct.ID, "all")
			_, err := db.Exec(`CREATE TRIGGER trip ` + c.trigger + ` BEGIN SELECT RAISE(ABORT, 'kept'); END`)
			require.NoError(t, err)

			rec := routeCall(t, server, asRootCaller(), http.MethodPost, "/api/v1/accounts",
				map[string]any{"username": "sq-audit-half", "tenant_id": asMSPB}, "account:create")

			require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			removed(t, server, c.want...)
		})
	}
}

// The own set is read before and after the roles; a question between two values, or
// with a subject of another tenant than that of the roles, is refused.
func TestSubjectQuerySet_AChangeWhileTheRolesAreReadIsRefused(t *testing.T) {
	read := func(tenantID, set string) *common.Subject {
		return &common.Subject{Id: "s1", TenantId: tenantID, QuerySetId: set}
	}
	for name, c := range map[string]struct {
		before, after *common.Subject
		refused       bool
	}{
		"no set":              {read(asMSPA, ""), read(asMSPA, ""), false},
		"the same set":        {read(asMSPA, "a"), read(asMSPA, "a"), false},
		"set given":           {read(asMSPA, ""), read(asMSPA, "a"), true},
		"set removed":         {read(asMSPA, "a"), read(asMSPA, ""), true},
		"set changed":         {read(asMSPA, "a"), read(asMSPA, "b"), true},
		"moved before":        {read(asMSPB, ""), read(asMSPA, ""), true},
		"moved while reading": {read(asMSPA, "a"), read(asMSPB, "a"), true},
		"moved":               {read(asMSPB, ""), read(asMSPB, ""), true},
	} {
		id, err := stableQuerySetID(c.before, c.after, asMSPA)
		if c.refused {
			assert.Error(t, err, name)
			continue
		}
		require.NoError(t, err, name)
		assert.Equal(t, c.after.QuerySetId, id, name)
	}

	server, person := ownSetServer(t, "sq-torn", "os")
	store := server.rbacManager.GetRBACStore()
	ctx := ctxkeys.WithSystem(context.Background())
	roles, own, err := server.rolesAndOwnSet(ctx, askedSets{RBACStore: store}, person.ID, asMSPA)
	require.NoError(t, err)
	assert.Len(t, roles, 1)
	assert.Nil(t, own)
	roles, own, err = server.rolesAndOwnSet(ctx, askedSets{RBACStore: store}, person.ID, asMSPB)
	assert.Error(t, err, "the subject is not in the tenant of the roles")
	assert.Nil(t, roles)
	assert.Nil(t, own)
}
