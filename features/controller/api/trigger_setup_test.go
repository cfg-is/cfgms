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
	// The server's own Close cleanup was registered before this storage, so it would run
	// after the storage's temp dir is removed. Close it here first (cleanups run last in,
	// first out); Close is once-guarded, so the later cleanup is a no-op.
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Close(closeCtx); err != nil {
			t.Errorf("server.Close: %v", err)
		}
	})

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

// publishVersion stores vw (a version of the fixture workflow, or of the workflow vw
// names) in ts-msp-a and tap-publishes it.
func (f *triggerSetupFixture) publishVersion(t *testing.T, vw *workflow.VersionedWorkflow) {
	t.Helper()
	version := vw.SemanticVersion.String()
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), vw))
	f.pub.nextSess++
	sess := fmt.Sprintf("ts-sess-%d", f.pub.nextSess)
	rec := f.pub.callNamed(t, vw.Name, "begin", version, sess, tsMSPA, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	rec = f.pub.callNamed(t, vw.Name, "finish", version, sess, tsMSPA, f.pub.assertion(t, resp.Data.Assertion.Response.Challenge.String(), 0x05))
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

func TestTriggerSetup_CallerRules(t *testing.T) {
	t.Parallel()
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

	// A root-tenant account and a root-scope account set up only scope own: a run set
	// never spans MSPs.
	rooted := f.person(t, "ts-rooted", testRootTenantID, false, setupPerms...)
	operator := f.person(t, "ts-operator", "", true, setupPerms...)
	for _, p := range []*Principal{rooted, operator} {
		for _, scope := range []*trigger.TriggerScope{tenantsScope(tsMSPA), {Mode: trigger.ScopeModeClients}} {
			var se *trigger.SetupError
			require.ErrorAs(t, f.parked(ctxFor(p, testRootTenantID), setupTrigger("r", "1.0.0", scope)), &se)
			assert.Equal(t, "scope_root_unsupported", se.Reason)
		}
	}
}

func TestTriggerSetup_VersionRules(t *testing.T) {
	t.Parallel()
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

	// The signer losing workflow:publish leaves the publication verifying.
	f.pub.mutateAccount(t, func(a *account) { a.Permissions = nil })
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("v1", "1.0.0", nil)))

	// What the signer set up is revoked: the publication no longer verifies.
	revokeSetUpOf(t, f.server, f.pub.username)
	err := f.mgr.CreateTrigger(ctx, setupTrigger("v2", "1.0.0", nil))
	var se *trigger.SetupError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "version_not_published", se.Reason)
}

// TestTriggerSetup_RepeatedTargetTermRefused: a trigger of a script's one-step workflow
// whose stored targets repeat a single-value term is refused at set-up and not stored;
// the same trigger with the term given once is set up.
func TestTriggerSetup_RepeatedTargetTermRefused(t *testing.T) {
	t.Parallel()
	f := newRWTriggers(t)
	ctx := ctxFor(f.person, publishTenant)
	withTargets := func(targets string) *trigger.Trigger {
		tr := setupTrigger("repeat", "1.0.0", nil)
		tr.WorkflowName = f.name
		tr.Variables = map[string]interface{}{"targets": targets, "param_zone": "eu"}
		return tr
	}

	for _, targets := range []string{"os:linux os:windows", "web-01 name:web-02", "dna.role:a dna.role:a"} {
		err := f.mgr.CreateTrigger(ctx, withTargets(targets))
		require.ErrorIs(t, err, trigger.ErrSetupInvalid, targets)
		var se *trigger.SetupError
		require.ErrorAs(t, err, &se, targets)
		assert.Equal(t, "inputs_invalid", se.Reason, targets)
	}
	list, err := f.mgr.ListTriggers(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), nil)
	require.NoError(t, err)
	assert.Empty(t, list, "no refused trigger was stored")

	require.NoError(t, f.mgr.CreateTrigger(ctx, withTargets("os:linux")))
}

func TestTriggerSetup_UpdateClaimAndRestart(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

	_, err = f.mgr.ClaimTrigger(ctx, "legacy", &trigger.ClaimRequest{WorkflowVersion: "1.0.0", Scope: tenantsScope(tsClient2)})
	assert.ErrorIs(t, err, trigger.ErrScopeTenantUnavailable, "a claim naming a scope is checked like a create")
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
	t.Parallel()
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)

	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("h1", "", nil))
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "pinned")
	assert.Contains(t, rec.Body.String(), `"code":"not_pinned"`)
	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("h1", "1.0.0", tenantsScope(tsClient2)))
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	outside := rec.Body.String()
	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("h1", "1.0.0", tenantsScope("ts-nope")))
	assert.Equal(t, http.StatusNotFound, rec.Code)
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

// TestTriggerSetup_InvalidDefinitionSaysWhy: through the real routes, a create and an update
// with an invalid definition answer 400 with a code and the reason, and store nothing. A
// taken id is not among them.
func TestTriggerSetup_InvalidDefinitionSaysWhy(t *testing.T) {
	t.Parallel()
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)

	scheduled := func(id, cron, zone string, status trigger.TriggerStatus) *trigger.Trigger {
		tr := setupTrigger(id, "1.0.0", nil)
		tr.Type, tr.Status = trigger.TriggerTypeSchedule, status
		tr.Schedule = &trigger.ScheduleConfig{CronExpression: cron, Timezone: zone, Enabled: true}
		return tr
	}
	refused := func(method, path string, body *trigger.Trigger, code, why string) {
		t.Helper()
		rec := f.doTrigger(t, alice, method, path, body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var answer struct{ Error, Code string }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
		assert.Equal(t, code, answer.Code)
		assert.Contains(t, answer.Error, why)
	}
	stored := func(id string) string {
		t.Helper()
		rec := f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers/"+id, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var answer map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
		delete(answer["schedule"].(map[string]any), "next_execution") // computed at each read
		out, err := json.Marshal(answer)
		require.NoError(t, err)
		return string(out)
	}

	for _, status := range []trigger.TriggerStatus{trigger.TriggerStatusActive, trigger.TriggerStatusInactive} {
		id := "good-" + string(status)
		rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", scheduled(id, "0 2 * * *", "UTC", status))
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		before := stored(id)
		for _, bad := range []struct{ cron, zone, why string }{
			{"61 * * * *", "UTC", "minute field: 61 is not inside 0-59"},
			{"hello", "UTC", "a cron expression has 5 or 6 fields"},
			{"0 2 * * *", "Mars/Olympus", `time zone "Mars/Olympus" is not known`},
		} {
			refused(http.MethodPost, "/api/v1/triggers", scheduled("bad", bad.cron, bad.zone, status), "schedule_invalid", bad.why)
			refused(http.MethodPut, "/api/v1/triggers/"+id, scheduled(id, bad.cron, bad.zone, status), "schedule_invalid", bad.why)
		}
		unnamed := scheduled("bad", "0 2 * * *", "UTC", status)
		unnamed.Name = ""
		refused(http.MethodPost, "/api/v1/triggers", unnamed, "trigger_invalid", "trigger name is required")
		refused(http.MethodPut, "/api/v1/triggers/"+id, unnamed, "trigger_invalid", "trigger name is required")
		notify := scheduled("bad", "0 2 * * *", "UTC", status)
		notify.ErrorHandling = &trigger.TriggerErrorHandling{OnError: trigger.TriggerErrorActionNotify}
		refused(http.MethodPost, "/api/v1/triggers", notify, "notify_unsupported", "error_handling.on_error")
		refused(http.MethodPut, "/api/v1/triggers/"+id, notify, "notify_unsupported", "error_handling.on_error")
		assert.JSONEq(t, before, stored(id))
	}
	rec := f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers/bad", nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, "no refused create leaves a trigger")

	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("good-active", "1.0.0", nil))
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.JSONEq(t, `{"error":"Failed to create trigger"}`, withoutTimestamp(t, rec.Body.String()))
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
	t.Parallel()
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
	assert.Equal(t, "scope_tenant_unavailable", denied.Details["reason"])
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
