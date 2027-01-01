// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// What a caller may ask about the fleet: its roles, their query sets and its limit,
// with the real RBAC manager and the real store.
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const qaClient = "qa-client"

// askerServer is accountSubjectServer with a client tenant below the first MSP.
func askerServer(t *testing.T) *Server {
	t.Helper()
	server := accountSubjectServer(t)
	createTestTenant(t, server, qaClient, asMSPA)
	return server
}

// askingRole stores a role of tenantID with its own query set over tables.
func askingRole(t *testing.T, server *Server, tenantID, roleID string, limit int32, raw bool, tables ...string) {
	t.Helper()
	now := time.Now().UTC()
	set := &business.QuerySet{ID: "set-" + roleID, TenantID: tenantID, Name: "set " + roleID, Tables: tables,
		AllowRaw: raw, Version: 1, CreatedAt: now, UpdatedAt: now}
	ctx := ctxkeys.WithSystem(context.Background())
	require.NoError(t, server.rbacManager.GetRBACStore().StoreQuerySet(ctx, set))
	createRoleForTenant(t, server, tenantID, roleID, roleID)
	require.NoError(t, server.rbacManager.SetRoleQuerySet(ctx, roleID, business.DefaultQuerySetID, set.ID))
	if limit != business.DefaultQueryLimit {
		require.NoError(t, server.rbacManager.SetRoleQueryLimit(ctx, roleID, business.DefaultQueryLimit, limit))
	}
}

// askingAccount creates an account of tenantID that holds the roles, and returns the
// principal of its web session.
func askingAccount(t *testing.T, server *Server, name, tenantID string, roleIDs ...string) *Principal {
	t.Helper()
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: name, TenantID: tenantID})
	for _, roleID := range roleIDs {
		rec := assignVia(t, server, asRootCaller(), acct.ID, roleID)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	}
	return &Principal{ID: acct.ID, TenantID: tenantID, Channel: AuthChannelWebCookie, AccountBound: true}
}

func ask(server *Server, p *Principal) (*queryAsker, *httptest.ResponseRecorder) {
	rec := httptest.NewRecorder()
	asker, ok := server.queryAskerFor(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/", nil), p))
	if !ok {
		return nil, rec
	}
	return asker, rec
}

func askerOf(t *testing.T, server *Server, p *Principal) *queryAsker {
	t.Helper()
	asker, rec := ask(server, p)
	require.NotNil(t, asker, rec.Body.String())
	return asker
}

func grantOf(t *testing.T, server *Server, p *Principal, deviceTenant string) osquery.Grant {
	t.Helper()
	grant, err := server.queryGrant(context.Background(), askerOf(t, server, p), deviceTenant)
	require.NoError(t, err)
	return grant
}

func assertRefused(t *testing.T, server *Server, p *Principal, status int, code, message string) {
	t.Helper()
	asker, rec := ask(server, p)
	assert.Nil(t, asker, message)
	assert.Equal(t, status, rec.Code, "%s: %s", message, rec.Body.String())
	assert.Equal(t, code, errorCode(t, rec), message)
}

func TestQueryAsker_RolesAddUpAndRawKeepsToItsSet(t *testing.T) {
	server := askerServer(t)
	askingRole(t, server, asMSPA, "qa-raw", 5, true, "uptime")
	askingRole(t, server, asMSPA, "qa-wide", 90, false, "users")
	person := askingAccount(t, server, "qa-two", asMSPA, "qa-raw", "qa-wide")

	asker := askerOf(t, server, person)
	assert.Equal(t, person.ID, asker.accountID)
	assert.Equal(t, asMSPA, asker.tenantID)
	assert.EqualValues(t, 90, asker.reach.QueryLimit(), "the highest limit wins")
	grant := grantOf(t, server, person, asMSPA)
	assert.Equal(t, []string{"uptime", "users"}, grant.Tables)
	assert.Equal(t, []string{"uptime"}, grant.RawTables)
}

func TestQueryAsker_TheTenantOfTheRoleBoundsTheReach(t *testing.T) {
	t.Parallel()
	server := askerServer(t)
	askingRole(t, server, asMSPA, "qa-parent", 60, true, "uptime")
	askingRole(t, server, qaClient, "qa-below", 60, true, "uptime")
	parent := askingAccount(t, server, "qa-parent-user", asMSPA, "qa-parent")
	client := askingAccount(t, server, "qa-client-user", qaClient, "qa-below")

	for _, c := range []struct {
		who     *Principal
		tenant  string
		reached bool
	}{
		{parent, asMSPA, true}, {parent, qaClient, true}, {parent, asMSPB, false}, {parent, testRootTenantID, false},
		{client, qaClient, true}, {client, asMSPA, false}, {client, asMSPB, false},
	} {
		grant := grantOf(t, server, c.who, c.tenant)
		assert.Equal(t, c.reached, len(grant.Tables) > 0, "%s -> %s", c.who.TenantID, c.tenant)
		assert.Equal(t, c.reached, len(grant.RawTables) > 0, "%s -> %s", c.who.TenantID, c.tenant)
	}

	grant, err := server.queryGrant(context.Background(), askerOf(t, server, parent), "no-such-tenant")
	assert.Empty(t, grant)
	assert.Error(t, err, "a tenant that does not exist cannot be checked")
}

func TestQueryAsker_OnlyAValidAssignmentCounts(t *testing.T) {
	server := askerServer(t)
	askingRole(t, server, asMSPA, "qa-timed", 60, false, "uptime")
	for name, c := range map[string]struct {
		change  func(*common.RoleAssignment)
		granted bool
	}{
		"expired":     {func(a *common.RoleAssignment) { a.ExpiresAt = time.Now().Add(-time.Minute).Unix() }, false},
		"conditional": {func(a *common.RoleAssignment) { a.Conditions = []string{"office-hours"} }, false},
		"not expired": {func(a *common.RoleAssignment) { a.ExpiresAt = time.Now().Add(time.Hour).Unix() }, true},
	} {
		person := askingAccount(t, server, "qa-"+strings.ReplaceAll(name, " ", "-"), asMSPA)
		assignment := &common.RoleAssignment{SubjectId: person.ID, RoleId: "qa-timed", TenantId: asMSPA}
		c.change(assignment)
		ctx := rbac.WithSensitiveOperationJustification(ctxkeys.WithSystem(context.Background()), "test: timed role assignment")
		require.NoError(t, server.rbacManager.AssignRole(ctx, assignment), name)
		if c.granted {
			assert.NotEmpty(t, grantOf(t, server, person, asMSPA).Tables, name)
			continue
		}
		assertRefused(t, server, person, http.StatusForbidden, "NO_QUERY_ROLE", name)
	}
}

func TestQueryAsker_SeesWhatAnotherNodeChanged(t *testing.T) {
	nodeA := askerServer(t)
	nodeB := secondNode(t, nodeA)
	ctx := ctxkeys.WithSystem(context.Background())
	store := nodeA.rbacManager.GetRBACStore()
	askingRole(t, nodeA, asMSPA, "qa-changed", 60, false, "uptime")
	person := askingAccount(t, nodeA, "qa-ha", asMSPA, "qa-changed")
	assert.Equal(t, []string{"uptime"}, grantOf(t, nodeB, person, asMSPA).Tables)

	require.NoError(t, nodeA.rbacManager.SetRoleQueryLimit(ctx, "qa-changed", 60, 7))
	assert.EqualValues(t, 7, askerOf(t, nodeB, person).reach.QueryLimit())

	set, err := store.GetQuerySet(ctx, "set-qa-changed")
	require.NoError(t, err)
	set.Tables, set.Version = []string{"users"}, set.Version+1
	require.NoError(t, store.StoreQuerySet(ctx, set))
	assert.Equal(t, []string{"users"}, grantOf(t, nodeB, person, asMSPA).Tables)

	require.NoError(t, nodeA.rbacManager.SetRoleQuerySet(ctx, "qa-changed", set.ID, business.AllQuerySetID))
	assert.NotEmpty(t, grantOf(t, nodeB, person, asMSPA).RawTables)

	rec := revokeVia(t, nodeA, asRootCaller(), person.ID, "qa-changed")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assertRefused(t, nodeB, person, http.StatusForbidden, "NO_QUERY_ROLE", "revoked on the other node")
}

func TestQueryAsker_ASetTheRoleMayNotNameGrantsNothing(t *testing.T) {
	server := askerServer(t)
	ctx := ctxkeys.WithSystem(context.Background())
	askingRole(t, server, asMSPA, "qa-a", 9, true, "uptime")
	askingRole(t, server, asMSPB, "qa-b", 60, true, "users")
	person := askingAccount(t, server, "qa-noset", asMSPA, "qa-a")
	require.NotEmpty(t, grantOf(t, server, person, asMSPA).Tables)

	require.NoError(t, server.rbacManager.GetRBACStore().DeleteQuerySet(ctx, "set-qa-a"))
	assert.Empty(t, grantOf(t, server, person, asMSPA), "a deleted set")
	assert.EqualValues(t, 9, askerOf(t, server, person).reach.QueryLimit())

	require.NoError(t, server.rbacManager.SetRoleQuerySet(ctx, "qa-a", "set-qa-a", "set-qa-b"))
	assert.Empty(t, grantOf(t, server, person, asMSPA), "a set of a sibling tenant")
}

func TestQueryAsker_RefusedChannels(t *testing.T) {
	server := askerServer(t)
	askingRole(t, server, asMSPA, "qa-chan", 60, false, "uptime")
	person := askingAccount(t, server, "qa-channels", asMSPA, "qa-chan")
	for channel, code := range map[AuthChannel]string{
		AuthChannelRelay: "SCRIPT_CANNOT_ASK", AuthChannelAPIKey: "CALLER_CANNOT_ASK",
		AuthChannelAutomationGrant: "CALLER_CANNOT_ASK", AuthChannelUnknown: "CALLER_CANNOT_ASK", AuthChannel(99): "CALLER_CANNOT_ASK",
	} {
		caller := *person
		caller.Channel, caller.ImplicitAdmin = channel, true
		assertRefused(t, server, &caller, http.StatusForbidden, code, strconv.Itoa(int(channel)))
	}
	for _, channel := range []AuthChannel{AuthChannelWebCookie, AuthChannelCfgBearer, AuthChannelMTLS} {
		caller := *person
		caller.Channel = channel
		askerOf(t, server, &caller)
	}

	rec := httptest.NewRecorder()
	_, ok := server.queryAskerFor(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	assert.False(t, ok)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestQueryAsker_RootOperatorAndAgentNeedARole(t *testing.T) {
	server := askerServer(t)
	askingRole(t, server, testRootTenantID, "qa-root", 60, false, "uptime")
	acct := createAccountViaAPI(t, server, asRootCaller(), AccountRequest{Username: "qa-rootop", RootScope: true})
	root := &Principal{ID: acct.ID, TenantID: testRootTenantID, Channel: AuthChannelMTLS, AccountBound: true,
		GlobalScope: true, ImplicitAdmin: true, RootScoped: true}
	assertRefused(t, server, root, http.StatusForbidden, "NO_QUERY_ROLE", "root operator without a role")
	unbound := *root
	unbound.AccountBound = false

	require.Equal(t, http.StatusCreated, assignVia(t, server, asRootCaller(), acct.ID, "qa-root").Code)
	assert.Equal(t, []string{"uptime"}, grantOf(t, server, root, qaClient).Tables)
	assertRefused(t, server, &unbound, http.StatusForbidden, "NO_QUERY_ROLE", "a credential without an account")

	agent := *root
	agent.Channel, agent.ImplicitAdmin, agent.RootAgent = AuthChannelCfgBearer, false, true
	assert.Equal(t, []string{"uptime"}, grantOf(t, server, &agent, qaClient).Tables)
}

func TestQueryAsker_AnAgentAccountAsksLikeAPerson(t *testing.T) {
	server := askerServer(t)
	askingRole(t, server, asMSPA, "qa-agent", business.AgentQueryLimit, false, "uptime")
	agent := askingAccount(t, server, "qa-agent-acct", asMSPA, "qa-agent")
	acct, err := server.loadAccountByIDFresh(context.Background(), agent.ID)
	require.NoError(t, err)
	acct.AllowSoftwareAuthenticator = true
	require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
	agent.Channel = AuthChannelCfgBearer

	assert.Equal(t, []string{"uptime"}, grantOf(t, server, agent, asMSPA).Tables)
	assert.Equal(t, business.AgentQueryLimit, askerOf(t, server, agent).reach.QueryLimit())

	acct.Disabled = true
	require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
	assertRefused(t, server, agent, http.StatusForbidden, "NO_QUERY_ROLE", "disabled account")
}

func TestQueryAsker_AStoreThatCannotBeReadGrantsNothing(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"rbac_query_sets", "rbac_roles", "rbac_role_assignments"} {
		server, db := trippedNode(t, askerServer(t))
		askingRole(t, server, asMSPA, "qa-tripped", 60, true, "uptime")
		person := askingAccount(t, server, "qa-tripped-user", asMSPA, "qa-tripped")
		askerOf(t, server, person)
		_, err := db.Exec("ALTER TABLE " + table + " RENAME TO gone_" + table)
		require.NoError(t, err)

		asker, rec := ask(server, person)
		assert.Nil(t, asker, table)
		assert.Equal(t, http.StatusInternalServerError, rec.Code, table)
		assert.Equal(t, "STORE_ERROR", errorCode(t, rec), table)
		assert.NotContains(t, rec.Body.String(), "no such table")
	}
}

func admit(server *Server, asker *queryAsker) (bool, *httptest.ResponseRecorder) {
	rec := httptest.NewRecorder()
	return server.admitQuestion(rec, httptest.NewRequest(http.MethodPost, "/", nil), asker), rec
}

func assertOverLimit(t *testing.T, server *Server, asker *queryAsker) {
	t.Helper()
	admitted, rec := admit(server, asker)
	require.False(t, admitted)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "QUERY_LIMIT_REACHED", errorCode(t, rec))
	seconds, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	require.NoError(t, err)
	assert.True(t, seconds >= 1 && seconds <= 60, seconds)
}

func TestAdmitQuestion_NodesShareTheCountOfEachAccount(t *testing.T) {
	t.Parallel()
	nodeA := askerServer(t)
	nodeB := secondNode(t, nodeA)
	counters := pkgtesting.SetupTestRateCounterStore()
	nodeA.rateCounterStore, nodeB.rateCounterStore = counters, counters
	askingRole(t, nodeA, asMSPA, "qa-one", 1, false, "uptime")
	askingRole(t, nodeA, asMSPA, "qa-twice", 2, false, "uptime")
	first := askerOf(t, nodeA, askingAccount(t, nodeA, "qa-first", asMSPA, "qa-one", "qa-twice"))
	second := askerOf(t, nodeA, askingAccount(t, nodeA, "qa-second", asMSPA, "qa-one"))

	for _, node := range []*Server{nodeA, nodeB} {
		admitted, rec := admit(node, first)
		require.True(t, admitted, rec.Body.String())
	}
	assertOverLimit(t, nodeA, first)
	assertOverLimit(t, nodeB, first)

	admitted, _ := admit(nodeB, second)
	assert.True(t, admitted, "another account has its own count")
	assertOverLimit(t, nodeA, second)
}

func TestAdmitQuestion_WithoutASharedCountAndWithAFullStore(t *testing.T) {
	server := setupTestServer(t)
	asker := &queryAsker{accountID: "qa-local", tenantID: asMSPA, reach: osquery.NewReach(asMSPA, []osquery.RoleReach{{TenantID: asMSPA, QueryLimit: 1}})}
	server.rateCounterStore = nil
	admitted, _ := admit(server, asker)
	require.True(t, admitted)
	assertOverLimit(t, server, asker)
	assert.True(t, server.admitStewardAction(context.Background(), asker.accountID, 1), "an action has its own count")

	server.rateCounterStore = pkgtesting.SetupTestRateCounterStoreWithMaxKeys(1)
	_, _, err := server.rateCounterStore.Increment(context.Background(), "occupied", time.Minute)
	require.NoError(t, err)
	assertOverLimit(t, server, &queryAsker{accountID: "qa-full", tenantID: asMSPA, reach: asker.reach})
	server.rateCounterStore = pkgtesting.SetupTestRateCounterStore()
	assertOverLimit(t, server, &queryAsker{accountID: "qa-zero"})
}
