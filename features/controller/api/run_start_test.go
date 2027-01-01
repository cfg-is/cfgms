// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The one start check of a workflow run (authorizeRunStart, Epic #6900), driven through
// the real server: accounts, tenant tree, automation grants, workflow store, publications
// and approval evaluator.

// loadVersion reads version of the fixture workflow from ts-msp-a.
func (f *triggerSetupFixture) loadVersion(t *testing.T, version string) *workflow.VersionedWorkflow {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	vw, err := f.pub.store.GetWorkflow(context.Background(), tsWF, *sv)
	require.NoError(t, err)
	return vw
}

// TestAuthorizeRunStart_Origins drives the start check for each origin: a person, a
// trigger (schedule or event) and an automation grant. Each is allowed, refused where it
// may not trigger, refused when revoked (an inactive trigger, a disabled owner, a revoked
// grant) and refused for content that is not the content it names (a hash mismatch, a
// version whose publication does not verify, a version not approved for automation).
func TestAuthorizeRunStart_Origins(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, approvedVersion("1.0.0"))
	f.publishVersion(t, delayVersion("3.0.0", "not-preapproved"))
	f.seedUnpublished(t, "2.0.0")
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	nox := f.person(t, "ts-nox", tsMSPA, false, "trigger:manage")
	gus := f.person(t, "ts-gus", tsMSPA, false, setupPerms...)
	f.mutatePerson(t, "ts-gus", func(a *account) { a.Disabled = true })
	cara := f.person(t, "ts-cara", tsClient1, false, setupPerms...)
	apiKey := &Principal{ID: "key-1", Name: "key-1", Channel: AuthChannelAPIKey, TenantID: tsClient1, Permissions: []string{"workflow:execute"}}
	f.addSuspendedClient3(t)
	usable := f.newGrant(t, tsMSPA, nil)
	revoked := f.newGrant(t, tsMSPA, nil)
	_, err := f.grants.Revoke(context.Background(), tsMSPA, revoked, "admin")
	require.NoError(t, err)

	v1, v2, v3 := f.loadVersion(t, "1.0.0"), f.loadVersion(t, "2.0.0"), f.loadVersion(t, "3.0.0")
	hash1 := f.pinnedHash(t, "1.0.0")
	trig := func(mut func(*trigger.Trigger)) *trigger.Trigger {
		tr := &trigger.Trigger{ID: "t", Name: "t", TenantID: tsMSPA, Status: trigger.TriggerStatusActive, Owner: alice.ID,
			WorkflowName: tsWF, WorkflowVersion: "1.0.0", WorkflowHash: hash1}
		if mut != nil {
			mut(tr)
		}
		return tr
	}
	person := func(p *Principal, vw *workflow.VersionedWorkflow, pinned string) runStart {
		return runStart{origin: runOriginPerson, person: p, tenant: tsMSPA,
			content: runContent{vw: vw, owner: tsMSPA, pinnedHash: pinned}}
	}
	// personIn is a person's start of v1 in tenantID (a fan-out target, say).
	personIn := func(p *Principal, tenantID string) runStart {
		st := person(p, v1, "")
		st.tenant = tenantID
		return st
	}
	grant := func(id, tenantID string, vw *workflow.VersionedWorkflow) runStart {
		return runStart{origin: runOriginGrant, grantTenant: tsMSPA, grantID: id, tenant: tenantID,
			content: runContent{vw: vw, owner: tsMSPA}}
	}

	for name, tc := range map[string]struct {
		start   runStart
		reason  string // "" allowed
		stop    bool
		targets []string
	}{
		"person allowed":                         {start: person(alice, v1, ""), targets: []string{tsMSPA}},
		"person runs an unpublished own version": {start: person(alice, v2, ""), targets: []string{tsMSPA}},
		"person allowed on the shared content":   {start: person(alice, v1, hash1), targets: []string{tsMSPA}},
		"person without workflow:execute":        {start: person(nox, v1, ""), reason: runStartReasonNotPermitted},
		"person, pinned hash mismatch":           {start: person(alice, v1, "other-hash"), reason: trigger.FireReasonVersionNotVerified},
		"person, pinned version unpublished":     {start: person(alice, v2, hash1), reason: trigger.FireReasonVersionNotVerified},
		"person missing":                         {start: person(nil, v1, ""), reason: trigger.FireReasonAuthorizationUnavailable},
		// Decided per tenant from the account read fresh: workflow:execute in tenant A only.
		"account in its own tenant":         {start: personIn(cara, tsClient1), targets: []string{tsClient1}},
		"account in a sibling tenant":       {start: personIn(cara, "ts-client-1b"), reason: runStartReasonNotPermitted},
		"account in its parent tenant":      {start: personIn(cara, tsMSPA), reason: runStartReasonNotPermitted},
		"api key in its own tenant":         {start: personIn(apiKey, tsClient1), targets: []string{tsClient1}},
		"api key outside its subtree":       {start: personIn(apiKey, "ts-client-1b"), reason: runStartReasonNotPermitted},
		"account principal with no account": {start: personIn(&Principal{ID: "gone", AccountBound: true, Permissions: []string{"workflow:execute"}}, tsMSPA), reason: runStartReasonNotPermitted},

		"trigger allowed": {start: runStart{origin: runOriginTrigger, trig: trig(nil)}, targets: []string{tsMSPA}},
		// A person's access change keeps their triggers running: a lost permission or a
		// disabled account is not a reason; an owner gone with no deleted-account record
		// still is outside the root tenant.
		"trigger owner without workflow:execute": {start: runStart{origin: runOriginTrigger,
			trig: trig(func(tr *trigger.Trigger) { tr.Owner = nox.ID })}, targets: []string{tsMSPA}},
		"trigger not active": {start: runStart{origin: runOriginTrigger,
			trig: trig(func(tr *trigger.Trigger) { tr.Status = trigger.TriggerStatusInactive })}, reason: trigger.FireReasonTriggerNotActive},
		"trigger owner disabled": {start: runStart{origin: runOriginTrigger,
			trig: trig(func(tr *trigger.Trigger) { tr.Owner = gus.ID })}, targets: []string{tsMSPA}},
		"trigger owner deleted": {start: runStart{origin: runOriginTrigger,
			trig: trig(func(tr *trigger.Trigger) { tr.Owner = "no-such-account" })}, reason: trigger.FireReasonOwnerDeleted},
		"trigger content hash mismatch": {start: runStart{origin: runOriginTrigger,
			trig: trig(func(tr *trigger.Trigger) { tr.WorkflowHash = "changed-in-place" })}, reason: trigger.FireReasonVersionNotVerified},
		"trigger pinned version unpublished": {start: runStart{origin: runOriginTrigger,
			trig: trig(func(tr *trigger.Trigger) { tr.WorkflowVersion = "2.0.0" })}, reason: trigger.FireReasonVersionNotVerified},
		"trigger under a revoked grant": {start: runStart{origin: runOriginTrigger, trig: trig(func(tr *trigger.Trigger) {
			tr.Authority = &trigger.TriggerAuthority{Kind: trigger.AuthorityGrant, GrantID: revoked, GrantTenant: tsMSPA}
		})}, reason: trigger.FireReasonGrantRevoked, stop: true},

		"grant allowed":                           {start: grant(usable, tsClient1, v1), targets: []string{tsClient1}},
		"grant outside its reach":                 {start: grant(usable, tsMSPB, v1), reason: trigger.FireReasonOutsideGrantReach},
		"grant revoked":                           {start: grant(revoked, tsClient1, v1), reason: trigger.FireReasonGrantRevoked, stop: true},
		"grant, run tenant suspended":             {start: grant(usable, scClient3, v1), reason: trigger.FireReasonTenantUnavailable},
		"grant, version not approved":             {start: grant(usable, tsClient1, v3), reason: trigger.FireReasonVersionNotApproved},
		"grant, unpublished version not opted in": {start: grant(usable, tsClient1, v2), reason: trigger.FireReasonVersionNotApproved},
	} {
		t.Run(name, func(t *testing.T) {
			plan, refusal := f.server.authorizeRunStart(context.Background(), tc.start)
			if tc.reason == "" {
				require.Nil(t, refusal)
				require.NotNil(t, plan)
				assert.Equal(t, tc.targets, plan.targets)
				require.NotNil(t, plan.version)
				return
			}
			require.NotNil(t, refusal)
			assert.Equal(t, tc.reason, refusal.Reason)
			assert.Equal(t, tc.stop, refusal.Stop)
			assert.False(t, refusal.Caller)
			if plan != nil {
				assert.Nil(t, plan.version, "a refused start names no version to run")
			}
		})
	}
}

// TestRunStart_ManualRunPathCallsTheCheck: POST /workflows/{id}/execute (and each target
// of a fan-out, launchManualRun) passes the start check: a person who may not trigger
// the workflow in the run tenant is refused 403 START_NOT_PERMITTED, audited as denied,
// and the engine never sees the start. The route's own permission gate is open here, so
// the refusal is the start check's.
func TestRunStart_ManualRunPathCallsTheCheck(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	h := f.server.workflowHandler
	h.SetRunStartCheck(f.server.authorizeRunStart)
	h.SetAuditManager(f.server.auditManager)
	router := newWorkflowRouter(h)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	nox := f.person(t, "ts-nox", tsMSPA, false, "workflow:read")

	execute := func(p *Principal) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/workflows/"+tsWF+"/execute", bytes.NewReader([]byte("{}")))
		req = withTenantContext(req, tsMSPA)
		req = req.WithContext(context.WithValue(req.Context(), principalContextKey, p))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	rec := execute(nox)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "START_NOT_PERMITTED", body["code"])
	execs, err := f.engine.ListExecutions(context.Background(), tsMSPA)
	require.NoError(t, err)
	assert.Empty(t, execs, "a refused start never reaches the engine")

	// A fan-out starts each target through launchManualRun: the same check.
	run := manualRun{scope: workflowRunScope{tenant: tsMSPA, ceiling: tsMSPA}, vw: f.loadVersion(t, "1.0.0"), owner: tsMSPA}
	exec, err := h.launchManualRun(context.Background(), nox, run, nil)
	assert.Nil(t, exec)
	var refused *runStartRefusedError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, runStartReasonNotPermitted, refused.reason)
	execs, err = f.engine.ListExecutions(context.Background(), tsMSPA)
	require.NoError(t, err)
	assert.Empty(t, execs)

	// Each fan-out target is decided by the one check: an account holding workflow:execute
	// in client-1 only starts there and is refused in client-1b.
	cara := f.person(t, "ts-cara", tsClient1, false, setupPerms...)
	target := func(tenantID string) manualRun {
		return manualRun{scope: workflowRunScope{tenant: tenantID, ceiling: tsMSPA}, vw: f.loadVersion(t, "1.0.0"), owner: tsMSPA, fanoutID: "fan-1"}
	}
	exec, err = h.launchManualRun(context.Background(), cara, target(tsClient1), nil)
	require.NoError(t, err)
	require.NotNil(t, exec)
	assert.Equal(t, tsClient1, exec.TenantID)
	waitDoneIn(t, f.engine, tsClient1, exec.ID)
	exec, err = h.launchManualRun(context.Background(), cara, target("ts-client-1b"), nil)
	assert.Nil(t, exec)
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, runStartReasonNotPermitted, refused.reason)
	execs, err = f.engine.ListExecutions(context.Background(), "ts-client-1b")
	require.NoError(t, err)
	assert.Empty(t, execs, "the refused target never reaches the engine")

	denied := 0
	for _, e := range auditEntriesByAction(t, f.server, workflowRunAuditAction) {
		if e.Result == business.AuditResultDenied {
			denied++
			assert.Equal(t, runStartReasonNotPermitted, e.Details["reason"])
		}
	}
	assert.Equal(t, 3, denied, "each refused start is audited as denied")

	rec = execute(alice)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())

	// Without a wired check nothing starts (fail closed).
	h.SetRunStartCheck(nil)
	rec = execute(alice)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
}

// TestRunStart_TriggerRunNowByAnotherPerson: a run now by a person who is not the
// trigger's owner must also pass "may trigger" (workflow:execute in each run tenant). A
// caller who may not is refused 403 run_now_not_permitted, the engine never sees the
// start and the trigger's last fire is untouched; a caller who may runs it, and the run's
// origin stays the trigger. The owner's own run now needs nothing more.
func TestRunStart_TriggerRunNowByAnotherPerson(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	manager := f.person(t, "ts-manager", tsMSPA, false, "trigger:manage")
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("rn", "1.0.0", nil)))

	// The run-now route already requires workflow:execute of the caller
	// (triggerWorkflowExecuteMiddleware); the start check decides it in every run tenant,
	// as the route's manager call reaches it.
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("rn-client", "1.0.0", tenantsScope(tsClient1))))
	carol := f.person(t, "ts-carol", "ts-client-1b", false, setupPerms...)
	for _, c := range []struct {
		p  *Principal
		id string
	}{{manager, "rn"}, {carol, "rn-client"}} {
		te, err := f.mgr.ExecuteTrigger(ctxFor(c.p, tsMSPA), c.id, nil)
		assert.Nil(t, te)
		require.ErrorIs(t, err, trigger.ErrSetupForbidden, c.p.Name)
		assert.Equal(t, trigger.FireReasonRunNowNotPermitted, setupReasonOf(t, err), c.p.Name)
		assert.Nil(t, f.stored(t, alice, c.id).LastFire, "the caller's refusal is not the trigger's fire")
	}
	execs, err := f.engine.ListExecutions(context.Background(), tsMSPA)
	require.NoError(t, err)
	assert.Empty(t, execs, "a refused start never reaches the engine")
	assert.Nil(t, f.stored(t, alice, "rn").LastFire, "the caller's refusal is not the trigger's fire")

	// A caller without workflow:execute is refused before anything about the trigger is
	// read: not owner_disabled, nothing stored, no stop.
	gus := f.person(t, "ts-gus", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(gus, tsMSPA), setupTrigger("rn-gus", "1.0.0", nil)))
	f.mutatePerson(t, "ts-gus", func(a *account) { a.Disabled = true })
	te, err := f.mgr.ExecuteTrigger(ctxFor(manager, tsMSPA), "rn-gus", nil)
	assert.Nil(t, te)
	assert.Equal(t, trigger.FireReasonRunNowNotPermitted, setupReasonOf(t, err))
	stored := f.stored(t, alice, "rn-gus")
	assert.Nil(t, stored.LastFire)
	assert.Nil(t, stored.Stopped, "a caller's refusal never stops the trigger")
	assert.Equal(t, trigger.TriggerStatusActive, stored.Status)

	reason, exec := f.fire(t, bob, "rn", nil)
	require.Empty(t, reason)
	require.NotNil(t, exec.Record)
	assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: "rn"}, exec.Record.StartedBy, "the origin stays the trigger")
	waitDone(t, f.engine, exec.ID)

	reason, exec = f.fire(t, alice, "rn", nil)
	require.Empty(t, reason)
	waitDone(t, f.engine, exec.ID)

	// Every run now names its caller in the trigger.fire audit, started or refused.
	byCaller := map[string]business.AuditResult{}
	for _, e := range auditEntriesByAction(t, f.server, triggerFireAuditAction) {
		by, _ := e.Details["run_now_by"].(string)
		id, _ := e.Details["trigger_id"].(string)
		if by != "" && e.Details["tenant"] == nil {
			byCaller[by+"/"+id] = e.Result
		}
	}
	assert.Equal(t, business.AuditResultDenied, byCaller[manager.ID+"/rn"])
	assert.Equal(t, business.AuditResultDenied, byCaller[carol.ID+"/rn-client"])
	assert.Equal(t, business.AuditResultDenied, byCaller[manager.ID+"/rn-gus"])
	assert.Equal(t, business.AuditResultSuccess, byCaller[bob.ID+"/rn"])
	assert.Equal(t, business.AuditResultSuccess, byCaller[alice.ID+"/rn"])

	// A schedule, webhook or SIEM fire has no caller: the owner's check alone decides.
	stored = f.stored(t, alice, "rn")
	started, err := f.firer.Fire(context.Background(), stored, nil)
	require.NoError(t, err)
	waitDone(t, f.engine, started.ID)
}

// TestRunStart_GrantRoutePathCallsTheCheck: the automation grant's workflow route
// passes the start check, which reads the grant fresh: a grant revoked after the route
// admitted the call and before the start is refused there, and nothing starts.
func TestRunStart_GrantRoutePathCallsTheCheck(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("s", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
	hooks := f.hookRunGuard(t)
	hooks.armStartCheck(func() { automationStops["grant revoked"](t, f, runID) })

	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0"})
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "AUTOMATION_RUN_DENIED", codeOf(t, rec))
	assert.Empty(t, f.executionsOfRunTenant(t), "a refused start never reaches the engine")
	reasons := []interface{}{}
	for _, e := range f.workflowAudit(t) {
		assert.Equal(t, business.AuditResultDenied, e.Result)
		reasons = append(reasons, e.Details["reason"])
	}
	assert.Equal(t, []interface{}{trigger.FireReasonGrantRevoked}, reasons)
}
