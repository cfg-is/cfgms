// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// Tenant tree of the set-up tests: root > {ts-msp-a > {ts-client-1 > ts-site-1,
// ts-client-1b}, ts-msp-b > ts-client-2}.
const (
	tsMSPA    = "ts-msp-a"
	tsClient1 = "ts-client-1"
	tsSite1   = "ts-site-1"
	tsClient2 = "ts-client-2"
	tsMSPB    = "ts-msp-b"
	tsWF      = "publish-wf"
)

// triggerSetupFixture is a real server (accounts, tenant manager, audit manager,
// automation grant store, content approval store), a real workflow store holding a
// tap-published version in ts-msp-a, and a real trigger manager over a sqlite trigger
// store with the server's set-up authorizer and auditor installed.
type triggerSetupFixture struct {
	pub    *publishFixture
	server *Server
	mgr    *trigger.TriggerManagerImpl
	ts     business.TriggerStore
	grants *AutomationGrantStore
	router *mux.Router
}

func newTriggerSetupFixture(t *testing.T) *triggerSetupFixture {
	t.Helper()
	server, _ := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, server.tenantManager))
	for _, req := range []*tenant.TenantRequest{
		{ID: tsMSPA, ParentID: testRootTenantID},
		{ID: tsClient1, ParentID: tsMSPA},
		{ID: tsSite1, ParentID: tsClient1},
		{ID: "ts-client-1b", ParentID: tsMSPA},
		{ID: tsMSPB, ParentID: testRootTenantID},
		{ID: tsClient2, ParentID: tsMSPB},
	} {
		if _, err := server.tenantManager.CreateTenant(ctx, req); err != nil && !errors.Is(err, tenant.ErrTenantExists) {
			require.NoError(t, err)
		}
	}

	const publisher = "ts-publisher"
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{
		Username: publisher, TenantID: tsMSPA, Permissions: []string{workflow.PublishPermission},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	priv, pubKey := generateSyntheticCredential(t)
	credID := []byte("ts-publish-cred")
	injectSignCredential(t, server, publisher, credID, pubKey, 0)

	h, configStore := newTestWorkflowHandler(t)
	pub := &publishFixture{server: server, handler: h, username: publisher, priv: priv, credID: credID,
		store: workflow.NewWorkflowStore(configStore, tsMSPA)}

	sm := pkgtesting.SetupTestStorage(t)
	approvals, err := NewContentApprovalStore(sm.GetConfigStore())
	require.NoError(t, err)
	server.SetContentApprovalStore(approvals)
	server.SetPrivilegeStore(sm.GetConfigStore())
	grants, err := NewAutomationGrantStore(sm.GetConfigStore(), server.secretStore)
	require.NoError(t, err)
	server.SetAutomationGrantStore(grants)

	ts := pkgtesting.SetupTestStorage(t).GetTriggerStore()
	require.NotNil(t, ts)
	mgr := trigger.NewControllerTriggerManager(nil, &recordingWorkflowTrigger{})
	mgr.SetPersistence(ts, server.secretStore)
	h.triggerManager = mgr
	h.triggerAPI = trigger.NewAPIHandler(mgr)
	h.SetTenantResolution(server.rootTenantID, server.selectAuthorizedTenant)
	h.SetPermissionCheck(server.requestHoldsPermission)
	server.workflowHandler = h
	server.installTriggerSetup(h)

	router := mux.NewRouter()
	h.RegisterTriggerRoutes(router.PathPrefix("/api/v1/triggers").Subrouter(), allowAllPermFn)
	return &triggerSetupFixture{pub: pub, server: server, mgr: mgr, ts: ts, grants: grants, router: router}
}

// publish stores and tap-publishes version of the fixture workflow in ts-msp-a.
func (f *triggerSetupFixture) publish(t *testing.T, version string, preapproved bool) {
	t.Helper()
	vw := publishTestWorkflow(version)
	vw.PreapprovedForAutomation = preapproved
	f.publishVersion(t, vw)
}

// publishVersion stores vw (a version of the fixture workflow) in ts-msp-a and
// tap-publishes it.
func (f *triggerSetupFixture) publishVersion(t *testing.T, vw *workflow.VersionedWorkflow) {
	t.Helper()
	version := vw.SemanticVersion.String()
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), vw))
	f.pub.nextSess++
	sess := fmt.Sprintf("ts-sess-%d", f.pub.nextSess)
	rec := f.pub.call(t, "begin", version, sess, tsMSPA, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	rec = f.pub.call(t, "finish", version, sess, tsMSPA, f.pub.assertion(t, resp.Data.Assertion.Response.Challenge.String(), 0x05))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// seedUnpublished stores a version without publishing it.
func (f *triggerSetupFixture) seedUnpublished(t *testing.T, version string) {
	t.Helper()
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), publishTestWorkflow(version)))
}

// person creates an account and returns its web-session principal.
func (f *triggerSetupFixture) person(t *testing.T, username, tenantID string, rootScope bool, perms ...string) *Principal {
	t.Helper()
	rec := postAccount(t, f.server, testAdminPrincipal(), AccountRequest{
		Username: username, TenantID: tenantID, RootScope: rootScope, Permissions: perms,
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	return &Principal{
		ID: testAccountID(t, f.server, username), Name: username, Channel: AuthChannelWebCookie, AccountBound: true,
		Assurance: session.AssuranceStrong, Permissions: perms, TenantID: tenantID,
		GlobalScope: rootScope, RootScoped: rootScope,
	}
}

// ctxFor is the context the trigger routes hand the manager: the principal, its id and
// the trigger's tenant.
func ctxFor(p *Principal, triggerTenant string) context.Context {
	ctx := context.WithValue(context.Background(), principalContextKey, p)
	ctx = context.WithValue(ctx, ctxkeys.UserIDKey, p.ID)
	return context.WithValue(ctx, ctxkeys.TenantID, triggerTenant)
}

func setupTrigger(id, version string, scope *trigger.TriggerScope) *trigger.Trigger {
	return &trigger.Trigger{ID: id, Name: id, Type: trigger.TriggerTypeManual, WorkflowName: tsWF,
		WorkflowVersion: version, Scope: scope}
}

func tenantsScope(ids ...string) *trigger.TriggerScope {
	return &trigger.TriggerScope{Mode: trigger.ScopeModeTenants, Tenants: ids}
}

var setupPerms = []string{"workflow:execute", "trigger:create", "trigger:update", "trigger:manage"}

// parked runs the full set-up check without the slice guard (supportedSetup): the scope
// and grant rules a later slice of Epic #6490 enables stay exercised. tr gets the
// tenant of ctx, as the manager sets it.
func (f *triggerSetupFixture) parked(ctx context.Context, tr *trigger.Trigger) error {
	return f.parkedWith(newTriggerSetupAuthorizer(f.server, f.server.workflowHandler), ctx, tr)
}

func (f *triggerSetupFixture) parkedWith(a *triggerSetupAuthorizer, ctx context.Context, tr *trigger.Trigger) error {
	tr.TenantID, _ = ctx.Value(ctxkeys.TenantID).(string)
	return a.authorizeSetup(ctx, trigger.SetupActionCreate, tr, nil)
}

// TestTriggerSetup_SliceGuard: until the fire path runs them, a scope other than own
// and a grant authority are refused for create, update and claim with 400 and a code.
func TestTriggerSetup_SliceGuard(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)
	reason := func(err error) string {
		var se *trigger.SetupError
		require.ErrorAs(t, err, &se)
		assert.ErrorIs(t, err, trigger.ErrSetupInvalid)
		return se.Reason
	}
	for _, scope := range []*trigger.TriggerScope{tenantsScope(tsMSPA), tenantsScope(tsClient1), {Mode: trigger.ScopeModeDescendants}} {
		assert.Equal(t, "scope_unsupported", reason(f.mgr.CreateTrigger(ctx, setupTrigger("g", "1.0.0", scope))))
	}
	grant := setupTrigger("g", "1.0.0", nil)
	grant.Authority = &trigger.TriggerAuthority{Kind: trigger.AuthorityGrant, GrantID: "some-grant"}
	assert.Equal(t, "authority_unsupported", reason(f.mgr.CreateTrigger(ctx, grant)))

	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("own", "1.0.0", &trigger.TriggerScope{Mode: trigger.ScopeModeOwn})))
	assert.Equal(t, "scope_unsupported", reason(f.mgr.UpdateTrigger(ctx, setupTrigger("own", "1.0.0", tenantsScope(tsClient1)))))
	_, err := f.mgr.ClaimTrigger(ctx, "own", &trigger.ClaimRequest{WorkflowVersion: "1.0.0", Scope: &trigger.TriggerScope{Mode: trigger.ScopeModeDescendants}})
	assert.Equal(t, "scope_unsupported", reason(err))
	_, err = f.mgr.ClaimTrigger(ctx, "own", &trigger.ClaimRequest{WorkflowVersion: "1.0.0", Authority: &trigger.TriggerAuthority{Kind: trigger.AuthorityGrant, GrantID: "g"}})
	assert.Equal(t, "authority_unsupported", reason(err))

	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("h", "1.0.0", tenantsScope(tsClient1)))
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "scope_unsupported", body["code"])
}

func TestTriggerSetup_ScopeMatrix(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)

	allowed := map[string]*trigger.TriggerScope{
		"own default":    nil,
		"own explicit":   {Mode: trigger.ScopeModeOwn},
		"self listed":    tenantsScope(tsMSPA),
		"child":          tenantsScope(tsClient1),
		"grandchild":     tenantsScope(tsSite1),
		"child and more": tenantsScope(tsClient1, "ts-client-1b", tsSite1),
		"descendants":    {Mode: trigger.ScopeModeDescendants},
	}
	i := 0
	for name, scope := range allowed {
		i++
		err := f.parked(ctx, setupTrigger(fmt.Sprintf("ok-%d", i), "1.0.0", scope))
		assert.NoError(t, err, name)
	}

	var unavailable []string
	for name, scope := range map[string]*trigger.TriggerScope{
		"sibling MSP's client": tenantsScope(tsClient2),
		"sibling MSP":          tenantsScope(tsMSPB),
		"parent":               tenantsScope(testRootTenantID),
		"unknown":              tenantsScope("ts-no-such-tenant"),
		"mixed known/unknown":  tenantsScope(tsClient1, "ts-no-such-tenant"),
	} {
		err := f.parked(ctx, setupTrigger("refused", "1.0.0", scope))
		require.Error(t, err, name)
		assert.ErrorIs(t, err, trigger.ErrScopeTenantUnavailable, name)
		unavailable = append(unavailable, err.Error())
	}
	for _, msg := range unavailable {
		assert.Equal(t, unavailable[0], msg, "unknown and outside tenants get the identical answer")
	}

	many := make([]string, trigger.MaxScopeTenants+1)
	for j := range many {
		many[j] = fmt.Sprintf("ts-x-%d", j)
	}
	for name, scope := range map[string]*trigger.TriggerScope{
		"duplicate": tenantsScope(tsClient1, tsClient1),
		"empty":     {Mode: trigger.ScopeModeTenants},
		"501 ids":   tenantsScope(many...),
	} {
		assert.ErrorIs(t, f.mgr.CreateTrigger(ctx, setupTrigger("refused", "1.0.0", scope)), trigger.ErrSetupInvalid, name)
	}
}

func TestTriggerSetup_CallerRules(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)

	nox := f.person(t, "ts-nox", tsMSPA, false, "trigger:create", "trigger:update")
	assert.ErrorIs(t, f.mgr.CreateTrigger(ctxFor(nox, tsMSPA), setupTrigger("t", "1.0.0", nil)), trigger.ErrSetupForbidden,
		"a caller without workflow:execute is refused")

	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	apiKey := *alice
	apiKey.Channel, apiKey.AccountBound = AuthChannelAPIKey, false
	assert.ErrorIs(t, f.mgr.CreateTrigger(ctxFor(&apiKey, tsMSPA), setupTrigger("t", "1.0.0", nil)), trigger.ErrSetupForbidden,
		"an API key principal is refused")
	for _, ch := range []AuthChannel{AuthChannelRelay, AuthChannelAutomationGrant, AuthChannelUnknown} {
		p := *alice
		p.Channel = ch
		assert.ErrorIs(t, f.mgr.CreateTrigger(ctxFor(&p, tsMSPA), setupTrigger("t", "1.0.0", nil)), trigger.ErrSetupForbidden)
	}
	unbound := *alice
	unbound.Channel, unbound.AccountBound = AuthChannelMTLS, false
	assert.ErrorIs(t, f.mgr.CreateTrigger(ctxFor(&unbound, tsMSPA), setupTrigger("t", "1.0.0", nil)), trigger.ErrSetupForbidden,
		"a certificate without an account is refused")

	// An account of the root tenant that is not root-scope names only the root tenant
	// without an ADR-025 crossing.
	rooted := f.person(t, "ts-rooted", testRootTenantID, false, setupPerms...)
	err := f.parked(ctxFor(rooted, testRootTenantID), setupTrigger("r1", "1.0.0", tenantsScope(tsMSPA)))
	assert.ErrorIs(t, err, trigger.ErrScopeTenantUnavailable)

	// A root-scope account may not use descendants or name an MSP tenant.
	operator := f.person(t, "ts-operator", "", true, setupPerms...)
	err = f.parked(ctxFor(operator, testRootTenantID), setupTrigger("r2", "1.0.0", &trigger.TriggerScope{Mode: trigger.ScopeModeDescendants}))
	assert.ErrorIs(t, err, trigger.ErrSetupForbidden)
	err = f.parked(ctxFor(operator, testRootTenantID), setupTrigger("r3", "1.0.0", tenantsScope(tsMSPA)))
	assert.Error(t, err, "a root-scope account cannot name an MSP tenant")
}

func TestTriggerSetup_VersionRules(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	f.seedUnpublished(t, "1.1.0")
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)

	cases := []struct {
		version, reason string
		kind            error
	}{
		{"", "not_pinned", trigger.ErrSetupInvalid},
		{"9.9.9", "version_not_found", trigger.ErrSetupInvalid},
		{"1.1.0", "version_not_published", trigger.ErrSetupForbidden},
	}
	for _, c := range cases {
		err := f.mgr.CreateTrigger(ctx, setupTrigger("v", c.version, nil))
		require.Error(t, err, c.version)
		assert.ErrorIs(t, err, c.kind, c.version)
		var se *trigger.SetupError
		require.ErrorAs(t, err, &se)
		assert.Equal(t, c.reason, se.Reason)
	}
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("v", "1.0.0", nil)))

	// The signer loses workflow:publish: the publication no longer verifies.
	f.pub.mutateAccount(t, func(a *account) { a.Permissions = nil })
	err := f.mgr.CreateTrigger(ctx, setupTrigger("v2", "1.0.0", nil))
	var se *trigger.SetupError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "version_not_published", se.Reason)
}

func TestTriggerSetup_GrantAuthority(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	f.publish(t, "2.0.0", true)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := context.Background()

	mk := func(tenantID string, expires *time.Time) string {
		g, _, err := f.grants.Create(ctx, tenantID, "g-"+tenantID, "admin", expires)
		require.NoError(t, err)
		return g.ID
	}
	inMSP := mk(tsMSPA, nil)
	otherMSP := mk(tsMSPB, nil)
	below := mk(tsClient1, nil)
	revoked := mk(tsMSPA, nil)
	_, err := f.grants.Revoke(ctx, tsMSPA, revoked, "admin")
	require.NoError(t, err)
	soon := time.Now().Add(time.Hour)
	expiring := mk(tsMSPA, &soon)

	grantTrigger := func(id, grantID, version string) *trigger.Trigger {
		tr := setupTrigger(id, version, nil)
		tr.Authority = &trigger.TriggerAuthority{Kind: trigger.AuthorityGrant, GrantID: grantID}
		return tr
	}
	tctx := ctxFor(alice, tsMSPA)
	require.NoError(t, f.parked(tctx, grantTrigger("g-ok", inMSP, "2.0.0")))
	for name, gid := range map[string]string{"other MSP": otherMSP, "below the trigger's tenant": below, "revoked": revoked, "unknown": "no-such-grant"} {
		err := f.parked(tctx, grantTrigger("g-bad", gid, "2.0.0"))
		var se *trigger.SetupError
		require.ErrorAs(t, err, &se, name)
		assert.Equal(t, "grant_unavailable", se.Reason, name)
	}
	err = f.parked(tctx, grantTrigger("g-na", inMSP, "1.0.0"))
	var se *trigger.SetupError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "version_not_approved", se.Reason, "a published version without the pre-approval request is not approved for a grant")

	// Expired: judged by a clock past the grant's end date.
	late := newTriggerSetupAuthorizer(f.server, f.server.workflowHandler)
	late.now = func() time.Time { return soon.Add(time.Minute) }
	require.ErrorAs(t, f.parkedWith(late, tctx, grantTrigger("g-exp", expiring, "2.0.0")), &se)
	assert.Equal(t, "grant_unavailable", se.Reason)
}

func TestTriggerSetup_UpdateClaimAndRestart(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("u1", "1.0.0", nil)))

	err := f.mgr.UpdateTrigger(ctxFor(bob, tsMSPA), setupTrigger("u1", "1.0.0", nil))
	assert.ErrorIs(t, err, trigger.ErrNotTriggerOwner, "only the owner updates")
	require.NoError(t, f.mgr.UpdateTrigger(ctxFor(alice, tsMSPA), setupTrigger("u1", "1.0.0", nil)))

	// Carol holds workflow:execute only for ts-client-1's subtree, below the trigger's
	// tenant.
	carol := f.person(t, "ts-carol", tsClient1, false, setupPerms...)
	_, err = f.mgr.ClaimTrigger(ctxFor(carol, tsMSPA), "u1", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	assert.Error(t, err, "carol cannot even reach the trigger's tenant")

	// Bob takes the trigger over.
	got, err := f.mgr.ClaimTrigger(ctxFor(bob, tsMSPA), "u1", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Equal(t, bob.ID, got.Owner)
	assert.Equal(t, bob.ID, got.AuthorizedBy)
	assert.Equal(t, trigger.ScopeModeOwn, got.Scope.Mode)

	// Restart: every field survives.
	restarted := trigger.NewControllerTriggerManager(nil, &recordingWorkflowTrigger{})
	restarted.SetPersistence(f.ts, f.server.secretStore)
	require.NoError(t, restarted.Start(context.Background()))
	t.Cleanup(func() { _ = restarted.Stop(context.Background()) })
	re, err := restarted.GetTrigger(ctxFor(bob, tsMSPA), "u1")
	require.NoError(t, err)
	assert.Equal(t, bob.ID, re.Owner)
	assert.Equal(t, "1.0.0", re.WorkflowVersion)
	assert.Equal(t, trigger.ScopeModeOwn, re.Scope.Mode)
	assert.Empty(t, re.Attention)
}

// TestTriggerSetup_ClaimOwnerlessResetsStoredScope: a claim does not inherit a stored
// scope: the claimed trigger's scope is own unless the claim names one.
func TestTriggerSetup_ClaimOwnerlessResetsStoredScope(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	now := time.Now().UTC()
	payload := fmt.Sprintf(`{"v":2,"trigger":{"id":"legacy","name":"legacy","type":"manual","workflow_name":%q,"scope":{"mode":"tenants","tenants":[%q,%q]}}}`, tsWF, tsClient1, tsClient2)
	require.NoError(t, f.ts.StoreTrigger(context.Background(), &business.TriggerRecord{
		ID: "legacy", TenantID: tsMSPA, Name: "legacy", Type: "manual", Status: "active", WorkflowName: tsWF,
		CreatedAt: now, UpdatedAt: now, ConfigPayload: []byte(payload),
	}))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)

	listed, err := f.mgr.ListTriggers(ctx, &trigger.TriggerFilter{Attention: trigger.AttentionOwnerUnknown})
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, []string{trigger.AttentionOwnerUnknown, trigger.AttentionNotPinned}, listed[0].Attention)

	_, err = f.mgr.ClaimTrigger(ctx, "legacy", &trigger.ClaimRequest{WorkflowVersion: "1.0.0", Scope: tenantsScope(tsClient1)})
	assert.ErrorIs(t, err, trigger.ErrSetupInvalid, "a claim naming another scope is checked like a create")
	got, err := f.mgr.ClaimTrigger(ctx, "legacy", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Equal(t, alice.ID, got.Owner)
	assert.Equal(t, trigger.ScopeModeOwn, got.Scope.Mode)
	assert.Empty(t, got.Attention)
}

// doTrigger sends one request through the real trigger routes as p.
func (f *triggerSetupFixture) doTrigger(t *testing.T, p *Principal, method, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	req = withPrincipal(req, p)
	req = req.WithContext(context.WithValue(req.Context(), ctxkeys.UserIDKey, p.ID))
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func TestTriggerSetup_RESTStatusMapping(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)

	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("h1", "", nil))
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "pinned")
	assert.Contains(t, rec.Body.String(), `"code":"not_pinned"`)
	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("h1", "1.0.0", tenantsScope(tsClient2)))
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	outside := rec.Body.String()
	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("h1", "1.0.0", tenantsScope("ts-nope")))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.JSONEq(t, withoutTimestamp(t, outside), withoutTimestamp(t, rec.Body.String()), "unknown and outside answer the same")

	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("h1", "1.0.0", nil))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created trigger.Trigger
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	assert.Equal(t, alice.ID, created.Owner)
	assert.Equal(t, "1.0.0", created.WorkflowVersion)

	rec = f.doTrigger(t, bob, http.MethodPut, "/api/v1/triggers/h1", setupTrigger("h1", "1.0.0", nil))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "claim")
	assert.Contains(t, rec.Body.String(), `"code":"not_owner"`)

	apiKey := *alice
	apiKey.Channel, apiKey.AccountBound = AuthChannelAPIKey, false
	rec = f.doTrigger(t, &apiKey, http.MethodPost, "/api/v1/triggers", setupTrigger("h2", "1.0.0", nil))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

	rec = f.doTrigger(t, bob, http.MethodPost, "/api/v1/triggers/h1/claim", nil)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"code":"not_pinned"`, "a claim must pin a version")
	rec = f.doTrigger(t, bob, http.MethodPost, "/api/v1/triggers/h1/claim", map[string]interface{}{"workflow_version": "1.0.0"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var claimed map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &claimed))
	for _, k := range []string{"owner", "scope", "authority", "workflow_version", "authorized_by", "authorized_at"} {
		assert.Contains(t, claimed, k)
	}
	assert.Equal(t, bob.ID, claimed["owner"])

	rec = f.doTrigger(t, bob, http.MethodPost, "/api/v1/triggers/h1/claim", map[string]interface{}{"owner": "mallory"})
	assert.Equal(t, http.StatusBadRequest, rec.Code, "unknown claim fields are refused")

	rec = f.doTrigger(t, bob, http.MethodGet, "/api/v1/triggers?attention=any", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"count":0`)
	rec = f.doTrigger(t, bob, http.MethodGet, "/api/v1/triggers?attention=bogus", nil)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func withoutTimestamp(t *testing.T, body string) string {
	t.Helper()
	var m map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(body), &m))
	delete(m, "timestamp")
	out, err := json.Marshal(m)
	require.NoError(t, err)
	return string(out)
}

func TestTriggerSetup_AuditEvents(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	ctxA, ctxB := ctxFor(alice, tsMSPA), ctxFor(bob, tsMSPA)

	require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("a1", "1.0.0", nil)))
	require.NoError(t, f.mgr.UpdateTrigger(ctxA, setupTrigger("a1", "1.0.0", nil)))
	require.Error(t, f.mgr.CreateTrigger(ctxA, setupTrigger("a2", "1.0.0", tenantsScope(tsClient2))))
	_, err := f.mgr.ClaimTrigger(ctxB, "a1", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	require.NoError(t, f.mgr.DisableTrigger(ctxB, "a1"))
	require.NoError(t, f.mgr.EnableTrigger(ctxB, "a1"))
	require.NoError(t, f.mgr.DeleteTrigger(ctxB, "a1"))

	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	byTenant := func(tenantID string) map[string][]*business.AuditEntry {
		entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
		require.NoError(t, err)
		out := map[string][]*business.AuditEntry{}
		for _, e := range entries {
			if e.ResourceType == "trigger" {
				out[e.Action] = append(out[e.Action], e)
			}
		}
		return out
	}
	msp := byTenant(tsMSPA)
	for _, action := range []string{"trigger.create", "trigger.update", "trigger.claim", "trigger.disable", "trigger.enable", "trigger.delete"} {
		require.NotEmpty(t, msp[action], action)
		succeeded := false
		for _, e := range msp[action] {
			succeeded = succeeded || e.Result == business.AuditResultSuccess
		}
		assert.True(t, succeeded, action)
	}
	create := msp["trigger.create"]
	var denied *business.AuditEntry
	for _, e := range create {
		if e.Result == business.AuditResultDenied {
			denied = e
		}
	}
	require.NotNil(t, denied, "the refused create is recorded")
	assert.Equal(t, "scope_unsupported", denied.Details["reason"])
	ok := create[0]
	if ok.Result != business.AuditResultSuccess {
		ok = create[1]
	}
	assert.Equal(t, alice.ID, ok.UserID)
	assert.Equal(t, alice.ID, ok.Details["owner"])
	assert.Equal(t, "own", ok.Details["scope_mode"])
	assert.Equal(t, tsMSPA, ok.Details["scope_tenants"])
	assert.Equal(t, "1.0.0", ok.Details["workflow_version"])

	assert.Empty(t, byTenant(tsClient2)["trigger.create"], "a refused scope files nothing under the tenant it named")
}
