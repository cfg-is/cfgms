// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A script of a run that acts under an automation grant starts another workflow
// through the relay only as a grant start may (Epic #6900): the grant usable and the run
// tenant in its reach, and the version approved for automation there. A person's run
// that starts one through the relay keeps the person rule alone.

// relayAs is a relay principal of tenantID serving the grant of a run with origin.
func relayAs(tenantID string, origin business.RunOrigin) *Principal {
	return &Principal{
		Channel: AuthChannelRelay, ID: "relay:dev-1:exec-1", Name: "relay-script:dev-1", Assurance: session.AssuranceMachine,
		TenantID: tenantID, Permissions: []string{"workflow:execute"}, RunOrigin: &origin,
	}
}

// relayStartRun posts the start of the named workflow as p through the real handler.
func (f *workflowRunFixture) relayStartRun(t *testing.T, name string, p *Principal) *httptest.ResponseRecorder {
	t.Helper()
	h := f.srv.workflowHandler
	h.SetRequirePermFn(allowAllPermFn)
	rec := httptest.NewRecorder()
	newWorkflowRouter(h).ServeHTTP(rec, requestAsPrincipal(t, http.MethodPost, "/workflows/"+name+"/execute", "", p, []byte("{}")))
	return rec
}

func TestRelayStart_GrantOriginStartsOnlyContentApprovedForAutomation(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	require.NoError(t, f.approvals.SetMode(context.Background(), runClient1, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	approved := versionedWorkflow(t, "approved-wf", "1.0.0", nil, delayStep("only", time.Millisecond))
	f.approveWorkflow(t, runClient1, f.putWorkflow(t, runClient1, approved))
	unapproved := versionedWorkflow(t, "unapproved-wf", "1.0.0", nil, delayStep("only", time.Millisecond))
	unapproved.PreapprovedForAutomation = false
	f.putWorkflow(t, runClient1, unapproved)

	origin := business.RunOrigin{Kind: business.RunOriginGrant, ID: f.grant.ID, Tenant: runMSP, StartedAt: time.Now().Add(-time.Minute).UTC()}
	relay := relayAs(runClient1, origin)

	rec := f.relayStartRun(t, "unapproved-wf", relay)
	assert.NotEqual(t, http.StatusAccepted, rec.Code, "a grant's run may not start content that is not approved for automation: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "preapproved_for_automation: true")
	assert.Empty(t, f.executionsOfRunTenant(t), "nothing started")
	denied := 0
	for _, e := range f.auditEntries(t, runClient1, workflowRunAuditAction) {
		if e.Result == business.AuditResultDenied {
			denied++
		}
	}
	assert.Equal(t, 1, denied, "the refused start is audited as refused")

	rec = f.relayStartRun(t, "approved-wf", relay)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	id, _ := decodeMap(t, rec)["execution_id"].(string)
	ex := f.waitStatus(t, id, finished)
	require.NotNil(t, ex.Record)
	require.NotNil(t, ex.Record.Origin)
	assert.Equal(t, business.RunOriginGrant, ex.Record.Origin.Kind, "the child carries the grant origin")
	assert.Equal(t, f.grant.ID, ex.Record.Origin.ID)
	assert.Equal(t, workflow.RunInitiatorRelay, ex.Record.StartedBy.Kind)

	_, err := f.store.Revoke(context.Background(), runMSP, f.grant.ID, "admin")
	require.NoError(t, err)
	rec = f.relayStartRun(t, "approved-wf", relay)
	assert.NotEqual(t, http.StatusAccepted, rec.Code, "a revoked grant starts nothing: %s", rec.Body.String())
}

func TestRelayStart_PersonOriginStartsUnapprovedContentAsBefore(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	require.NoError(t, f.approvals.SetMode(context.Background(), runClient1, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	unapproved := versionedWorkflow(t, "unapproved-wf", "1.0.0", nil, delayStep("only", time.Millisecond))
	unapproved.PreapprovedForAutomation = false
	f.putWorkflow(t, runClient1, unapproved)

	relay := relayAs(runClient1, business.RunOrigin{Kind: business.RunOriginPerson, ID: "someone", StartedAt: time.Now().UTC()})
	rec := f.relayStartRun(t, "unapproved-wf", relay)
	assert.Equal(t, http.StatusAccepted, rec.Code, "only the person rule applies: %s", rec.Body.String())
}

// A trigger bound to a grant: its runs act under the grant, so a script of such a run
// starts only content approved for automation. A script of a run of a trigger of a
// person's authority starts only a published version, approved for automation or not.
func TestRelayStart_TriggerUnderGrantStartsOnlyApprovedContent(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, approvedVersion("1.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)
	ctx := ctxFor(alice, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctx, grantTrigger("bound", "1.0.0", grantID, tenantsScope(scClient1))))
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("plain", "1.0.0", nil)))
	bound, plain := f.stored(t, alice, "bound"), f.stored(t, alice, "plain")

	unapproved := delayVersion("9.0.0", "u-step")
	unapproved.Name = "other-wf"
	unapproved.PreapprovedForAutomation = false
	content := runContent{vw: unapproved, owner: tsMSPA}
	check := func(trig *trigger.Trigger) *trigger.FireRefusal {
		origin := *trigger.RunOrigin(trig, nil, time.Now())
		_, refusal := f.server.authorizeRunStart(context.Background(), runStart{
			origin: runOriginPerson, person: relayAs(tsClient1, origin), tenant: tsClient1, content: content})
		return refusal
	}
	refusal := check(bound)
	require.NotNil(t, refusal, "a trigger under a grant: content not approved for automation is refused")
	assert.Equal(t, trigger.FireReasonVersionNotApproved, refusal.Reason)
	refusal = check(plain)
	require.NotNil(t, refusal, "a trigger of a person's authority: an unpublished version is refused")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, refusal.Reason)
	f.publish(t, "2.0.0", false)
	content = runContent{vw: f.loadVersion(t, "2.0.0"), owner: tsMSPA}
	assert.Nil(t, check(plain), "a trigger of a person's authority: a published version starts, approved for automation or not")

	_, err := f.grants.Revoke(context.Background(), tsMSPA, grantID, "admin")
	require.NoError(t, err)
	approvedContent := content
	approvedContent.vw = approvedVersion("1.0.0")
	_, refusal = f.server.authorizeRunStart(context.Background(), runStart{origin: runOriginPerson,
		person: relayAs(tsClient1, *trigger.RunOrigin(bound, nil, time.Now())), tenant: tsClient1, content: approvedContent})
	require.NotNil(t, refusal, "the trigger's grant is revoked")
}

// A trigger's run now by a script of a run under a grant is held to the grant rule too:
// the trigger's pinned version must be approved for automation. A script of a person's
// run may run it now as before.
func TestRelayStart_RunNowByAGrantRunNeedsApprovedContent(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("plain", "1.0.0", nil)))
	grantID := f.newGrant(t, tsMSPA, nil)

	relay := func(origin business.RunOrigin) *Principal {
		p := relayAs(tsMSPA, origin)
		p.Permissions = setupPerms
		return p
	}
	underGrant := relay(business.RunOrigin{Kind: business.RunOriginGrant, ID: grantID, Tenant: tsMSPA, StartedAt: time.Now().UTC()})
	reason, exec := f.fire(t, underGrant, "plain", nil)
	assert.Nil(t, exec)
	assert.NotEmpty(t, reason, "a run under a grant may not run now content that is not approved for automation")

	byPerson := relay(business.RunOrigin{Kind: business.RunOriginPerson, ID: alice.ID, StartedAt: time.Now().UTC()})
	_, err := f.mgr.ExecuteTrigger(ctxFor(byPerson, tsMSPA), "plain", nil)
	assert.NotEqual(t, trigger.FireReasonVersionNotApproved, trigger.FireRefusalReason(err), "the person rule alone applies to a person's run")
}

// A definite refusal of a start a script of a grant's run asks through the relay has its
// own status and code; 503 is only for a check that could not be made (Epic #6900).
func TestRelayStart_GrantRunRefusalsAnswerTheirReason(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	require.NoError(t, f.approvals.SetMode(context.Background(), runClient1, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	f.putWorkflow(t, runClient1, versionedWorkflow(t, "pending-wf", "1.0.0", nil, delayStep("only", time.Millisecond)))
	// A publication that does not verify: the version is denied, never pending.
	forged := versionedWorkflow(t, "forged-wf", "1.0.0", nil, delayStep("only", time.Millisecond))
	forged.Publication = &workflow.Publication{ContentHash: "not-the-content", Nonce: "n"}
	f.putWorkflow(t, runClient1, forged)
	approved := versionedWorkflow(t, "approved-wf", "1.0.0", nil, delayStep("only", time.Millisecond))
	f.approveWorkflow(t, runClient1, f.putWorkflow(t, runClient1, approved))

	origin := business.RunOrigin{Kind: business.RunOriginGrant, ID: f.grant.ID, Tenant: runMSP, StartedAt: time.Now().Add(-time.Minute).UTC()}
	relay := relayAs(runClient1, origin)

	// Not approved for automation in the run tenant yet: it awaits an approval.
	rec := f.relayStartRun(t, "pending-wf", relay)
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_PENDING", decodeMap(t, rec)["code"])

	rec = f.relayStartRun(t, "forged-wf", relay)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "CONTENT_NOT_APPROVED", decodeMap(t, rec)["code"])

	_, err := f.store.Revoke(context.Background(), runMSP, f.grant.ID, "admin")
	require.NoError(t, err)
	rec = f.relayStartRun(t, "approved-wf", relay)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	body := decodeMap(t, rec)
	assert.Equal(t, "RUN_ORIGIN_ENDED", body["code"])
	assert.Equal(t, trigger.FireReasonGrantRevoked, body["reason"])

	assert.Empty(t, f.executionsOfRunTenant(t), "nothing started")
}

// Every reason the start check can give a manual start answers a definite status and
// code, and only a check that could not be made answers 503.
func TestManualStartRefusal_OnlyAnUnmadeCheckIs503(t *testing.T) {
	cases := []struct {
		refused *runStartRefusedError
		status  int
		code    string
	}{
		{&runStartRefusedError{reason: trigger.FireReasonAuthorizationUnavailable}, http.StatusServiceUnavailable, "START_CHECK_UNAVAILABLE"},
		{&runStartRefusedError{reason: runStartReasonNotPermitted}, http.StatusForbidden, "START_NOT_PERMITTED"},
		{&runStartRefusedError{reason: trigger.FireReasonTenantUnavailable}, http.StatusForbidden, "OUTSIDE_GRANT_REACH"},
		{&runStartRefusedError{reason: trigger.FireReasonOutsideGrantReach}, http.StatusForbidden, "OUTSIDE_GRANT_REACH"},
		{&runStartRefusedError{reason: trigger.FireReasonVersionNotVerified, shared: true}, http.StatusConflict, errCodeSharedVersionNotVerified},
		{&runStartRefusedError{reason: trigger.FireReasonVersionNotVerified}, http.StatusConflict, errCodePublicationNotVerified},
		{&runStartRefusedError{reason: trigger.FireReasonVersionNotApproved, approvalPending: true}, http.StatusConflict, "APPROVAL_PENDING"},
		{&runStartRefusedError{reason: trigger.FireReasonVersionNotApproved}, http.StatusForbidden, "CONTENT_NOT_APPROVED"},
		{&runStartRefusedError{reason: trigger.FireReasonGrantRevoked}, http.StatusForbidden, "RUN_ORIGIN_ENDED"},
		{&runStartRefusedError{reason: trigger.FireReasonGrantExpired}, http.StatusForbidden, "RUN_ORIGIN_ENDED"},
		{&runStartRefusedError{reason: trigger.FireReasonGrantUnavailable}, http.StatusForbidden, "RUN_ORIGIN_ENDED"},
		{&runStartRefusedError{reason: trigger.FireReasonTriggerNotActive}, http.StatusForbidden, "RUN_ORIGIN_ENDED"},
		{&runStartRefusedError{reason: runReasonTriggerDeleted}, http.StatusForbidden, "RUN_ORIGIN_ENDED"},
		{&runStartRefusedError{reason: runReasonTriggerReclaimed}, http.StatusForbidden, "RUN_ORIGIN_ENDED"},
		{&runStartRefusedError{reason: runReasonTriggerSetUpAgain}, http.StatusForbidden, "RUN_ORIGIN_ENDED"},
		{&runStartRefusedError{reason: trigger.FireReasonOwnerLostAccess}, http.StatusForbidden, "START_REFUSED"},
	}
	for _, c := range cases {
		status, body := manualStartRefusal(c.refused)
		assert.Equal(t, c.status, status, c.refused.reason)
		assert.Equal(t, c.code, body["code"], c.refused.reason)
		assert.NotEmpty(t, body["error"], c.refused.reason)
	}
}

// A grant's run that runs a trigger of a person's authority now starts a run whose
// origin is the trigger, run now by the grant's run (origin.By). A script of that run
// stays under the grant: it starts only content approved for automation, and nothing
// once the grant is revoked.
func TestRelayStart_RunNowByAGrantRunKeepsTheGrantRule(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, approvedVersion("1.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("plain", "1.0.0", nil)))
	plain := f.stored(t, alice, "plain")

	grantRun := &business.RunOrigin{Kind: business.RunOriginGrant, ID: grantID, Tenant: tsMSPA, StartedAt: time.Now().UTC()}
	child := *trigger.RunOrigin(plain, grantRun, time.Now())
	start := func(vw *workflow.VersionedWorkflow) *trigger.FireRefusal {
		_, refusal := f.server.authorizeRunStart(context.Background(), runStart{
			origin: runOriginPerson, person: relayAs(tsClient1, child), tenant: tsClient1, content: runContent{vw: vw, owner: tsMSPA}})
		return refusal
	}

	unapproved := delayVersion("9.0.0", "u-step")
	unapproved.Name = "other-wf"
	unapproved.PreapprovedForAutomation = false
	refusal := start(unapproved)
	require.NotNil(t, refusal, "a run a grant's run started stays under the grant")
	assert.Equal(t, trigger.FireReasonVersionNotApproved, refusal.Reason)

	personRun := *trigger.RunOrigin(plain, &business.RunOrigin{Kind: business.RunOriginPerson, ID: "someone", StartedAt: time.Now().UTC()}, time.Now())
	_, refusal = f.server.authorizeRunStart(context.Background(), runStart{
		origin: runOriginPerson, person: relayAs(tsClient1, personRun), tenant: tsClient1, content: runContent{vw: unapproved, owner: tsMSPA}})
	require.NotNil(t, refusal, "a run now by a person's run is a trigger's run: an unpublished version is refused")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, refusal.Reason)
	f.publish(t, "2.0.0", false)
	_, refusal = f.server.authorizeRunStart(context.Background(), runStart{
		origin: runOriginPerson, person: relayAs(tsClient1, personRun), tenant: tsClient1, content: runContent{vw: f.loadVersion(t, "2.0.0"), owner: tsMSPA}})
	assert.Nil(t, refusal, "a run now by a person's run is under no grant: a published version starts, approved for automation or not")

	// The run that ran the trigger now is itself a run of a trigger bound to the grant.
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("bound", "1.0.0", grantID, tenantsScope(scClient1))))
	boundRun := trigger.RunOrigin(f.stored(t, alice, "bound"), nil, time.Now())
	viaBound := *trigger.RunOrigin(plain, boundRun, time.Now())
	_, refusal = f.server.authorizeRunStart(context.Background(), runStart{
		origin: runOriginPerson, person: relayAs(tsClient1, viaBound), tenant: tsClient1, content: runContent{vw: unapproved, owner: tsMSPA}})
	require.NotNil(t, refusal, "a run now by a run of a grant-bound trigger stays under that grant")
	assert.Equal(t, trigger.FireReasonVersionNotApproved, refusal.Reason)

	_, err := f.grants.Revoke(context.Background(), tsMSPA, grantID, "admin")
	require.NoError(t, err)
	refusal = start(approvedVersion("1.0.0"))
	require.NotNil(t, refusal, "the grant of the run that ran the trigger now is revoked")
	assert.Equal(t, trigger.FireReasonGrantRevoked, refusal.Reason)
}

// A start made by a run passes every grant that applies (Epic #6900): a run of a trigger
// bound to one grant, run now by a run under another grant, starts through the relay
// only where both grants reach, only while both are usable, and only content approved
// for automation.
func TestRelayStart_StartPassesEveryGrantThatApplies(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, approvedVersion("1.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	mspGrant := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("bound", "1.0.0", mspGrant, tenantsScope(scClient1))))
	bound := f.stored(t, alice, "bound")
	published := f.loadVersion(t, "1.0.0")

	grantRun := func(tenantID, grantID string) *business.RunOrigin {
		return &business.RunOrigin{Kind: business.RunOriginGrant, ID: grantID, Tenant: tenantID, StartedAt: time.Now().UTC()}
	}
	start := func(origin business.RunOrigin, tenantID string) *trigger.FireRefusal {
		_, refusal := f.server.authorizeRunStart(context.Background(), runStart{
			origin: runOriginPerson, person: relayAs(tenantID, origin), tenant: tenantID,
			content: runContent{vw: published, owner: tsMSPA}})
		return refusal
	}

	// The run that ran the trigger now acts under a grant that reaches wider than the
	// trigger's own grant.
	rootGrant := f.newGrant(t, testRootTenantID, nil)
	wideBy := *trigger.RunOrigin(bound, grantRun(testRootTenantID, rootGrant), time.Now())
	refusal := start(wideBy, tsClient2)
	require.NotNil(t, refusal, "a tenant the trigger's own grant does not reach is refused")
	assert.Equal(t, trigger.FireReasonOutsideGrantReach, refusal.Reason)
	assert.Nil(t, start(wideBy, tsClient1), "a tenant both grants reach starts")

	// The run that ran the trigger now acts under a grant that reaches narrower than the
	// trigger's own grant.
	clientGrant := f.newGrant(t, tsClient1, nil)
	narrowBy := *trigger.RunOrigin(bound, grantRun(tsClient1, clientGrant), time.Now())
	refusal = start(narrowBy, "ts-client-1b")
	require.NotNil(t, refusal, "a tenant the grant of the run that ran the trigger now does not reach is refused")
	assert.Equal(t, trigger.FireReasonOutsideGrantReach, refusal.Reason)
	assert.Nil(t, start(narrowBy, tsSite1), "a tenant both grants reach starts")

	// Each grant must stay usable: revoking the trigger's own grant stops the start even
	// though the grant of the run that ran it now is usable.
	_, err := f.grants.Revoke(context.Background(), tsMSPA, mspGrant, "admin")
	require.NoError(t, err)
	refusal = start(wideBy, tsClient1)
	require.NotNil(t, refusal, "the trigger's own grant is revoked")
	assert.Equal(t, trigger.FireReasonGrantRevoked, refusal.Reason)
}

// A trigger's run now asked by a script of a run that acts under two grants (its
// trigger's own and the grant of the run that ran that trigger now) is held to both as a
// check of its caller: every tenant the trigger runs in must lie in the reach of each,
// and a refusal is the caller's, never stored on the trigger it runs now.
func TestRelayStart_RunNowPassesEveryGrantThatApplies(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, approvedVersion("1.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	mspGrant := f.newGrant(t, tsMSPA, nil)
	clientGrant := f.newGrant(t, tsClient1, nil)
	ctx := ctxFor(alice, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctx, grantTrigger("bound-msp", "1.0.0", mspGrant, tenantsScope(scClient1))))
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("sibling", "1.0.0", tenantsScope("ts-client-1b"))))
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("inside", "1.0.0", tenantsScope(scClient1))))

	grantRun := func(tenantID, grantID string) *business.RunOrigin {
		return &business.RunOrigin{Kind: business.RunOriginGrant, ID: grantID, Tenant: tenantID, StartedAt: time.Now().UTC()}
	}
	relayOf := func(origin business.RunOrigin) *Principal {
		p := relayAs(tsMSPA, origin)
		p.Permissions = setupPerms
		return p
	}
	runNow := func(p *Principal, id string) (*trigger.TriggerExecution, error) {
		return f.mgr.ExecuteTrigger(ctxFor(p, tsMSPA), id, nil)
	}
	refusedAsCaller := func(te *trigger.TriggerExecution, err error, msg string) {
		t.Helper()
		assert.Nil(t, te, msg)
		require.ErrorIs(t, err, trigger.ErrSetupForbidden, msg)
	}

	// The grant of the run that ran the trigger now reaches narrower than the trigger's
	// own grant.
	narrowBy := relayOf(*trigger.RunOrigin(f.stored(t, alice, "bound-msp"), grantRun(tsClient1, clientGrant), time.Now()))
	te, err := runNow(narrowBy, "sibling")
	refusedAsCaller(te, err, "a tenant the grant of the run that ran the trigger now does not reach")
	assert.Equal(t, trigger.FireReasonRunNowNotPermitted, setupReasonOf(t, err))
	te, err = runNow(narrowBy, "inside")
	require.NoError(t, err, "a tenant both grants reach starts")
	require.NotNil(t, te)

	// The asking run's trigger's own grant must stay usable too, though the grant of the
	// run that ran that trigger now is: revoking it refuses the caller and leaves the
	// trigger run now active, with no refusal stored on it.
	_, err = f.grants.Revoke(context.Background(), tsMSPA, mspGrant, "admin")
	require.NoError(t, err)
	before := f.stored(t, alice, "inside")
	te, err = runNow(narrowBy, "inside")
	refusedAsCaller(te, err, "the asking run's trigger's own grant is revoked")
	assert.Equal(t, trigger.FireReasonGrantRevoked, setupReasonOf(t, err))
	after := f.stored(t, alice, "inside")
	assert.Equal(t, before.Status, after.Status, "the trigger run now is not stopped")
	assert.Equal(t, before.LastFire, after.LastFire, "no refusal is stored on the trigger run now")
}

// relayStartIn posts the start of the named workflow in ts-msp-a through the real
// handler, as a script of a run with origin asks it through the relay.
func (f *triggerFireFixture) relayStartIn(t *testing.T, name string, origin business.RunOrigin) *httptest.ResponseRecorder {
	t.Helper()
	h := f.server.workflowHandler
	h.SetRequirePermFn(allowAllPermFn)
	h.SetRunStartCheck(f.server.authorizeRunStart)
	h.SetAuditManager(f.server.auditManager)
	rec := httptest.NewRecorder()
	newWorkflowRouter(h).ServeHTTP(rec, requestAsPrincipal(t, http.MethodPost, "/workflows/"+name+"/execute", "", relayAs(tsMSPA, origin), []byte("{}")))
	return rec
}

// namedVersion is name@1.0.0 in the trigger fixture's tenant: steps, unpublished.
func namedVersion(name string, steps ...workflow.Step) *workflow.VersionedWorkflow {
	return &workflow.VersionedWorkflow{Workflow: workflow.Workflow{Name: name, Version: "1.0.0", Steps: steps},
		SemanticVersion: workflow.SemanticVersion{Major: 1}}
}

// TestRelayStart_TriggerRunStartsOnlyAPublishedVersionThatBindsItsCalls: a script of a
// run of a trigger under no grant starts through the relay as the trigger's run would: a
// version with no Publication is refused 409 WORKFLOW_PUBLICATION_NOT_VERIFIED, a
// version published before publications bound the workflows they call that calls another
// workflow is refused 409 WORKFLOW_CALLS_OTHER_WORKFLOWS (each audited as refused,
// nothing runs), a published version that calls none starts and runs as a run started
// through the relay with the trigger's origin, and a published version whose Publication
// binds its call starts and calls the bound version. A script of a person's run starts
// the unpublished version as before.
func TestRelayStart_TriggerRunStartsOnlyAPublishedVersionThatBindsItsCalls(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	composeAsTheController(f.engine, f.server, f.server.workflowHandler)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("plain", "1.0.0", nil)))
	triggerRun := *trigger.RunOrigin(f.stored(t, alice, "plain"), nil, time.Now())

	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), namedVersion("unpublished-wf", delayStep("unpublished-step", time.Millisecond))))
	f.publishTriggerChild(t, "1.0.0", "child-step")
	f.legacyPublishVersion(t, namedVersion("calling-wf", delayStep("calling-step", time.Millisecond), callStep("call-child", "child")))
	cs := f.server.workflowHandler.configStore
	setWorkflowPerms(t, cs, tsMSPA, storedWorkflow(t, cs, tsMSPA, "calling-wf", "1.0.0"), permWfExecute)
	f.publishVersion(t, namedVersion("plain-wf", delayStep("plain-step", time.Millisecond)))
	f.publishVersion(t, namedVersion("bound-wf", delayStep("bound-step", time.Millisecond), callStep("call-child", "child")))
	setWorkflowPerms(t, cs, tsMSPA, storedWorkflow(t, cs, tsMSPA, "bound-wf", "1.0.0"), permWfExecute)

	for name, code := range map[string]string{
		"unpublished-wf": errCodePublicationNotVerified,
		"calling-wf":     errCodeCallsOtherWorkflows,
	} {
		rec := f.relayStartIn(t, name, triggerRun)
		require.Equal(t, http.StatusConflict, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, code, decodeMap(t, rec)["code"], name)
	}
	all, err := f.engine.ListExecutions(context.Background(), tsMSPA)
	require.NoError(t, err)
	assert.Empty(t, all, "nothing runs")
	denied := map[string]interface{}{}
	for _, e := range f.auditsOf(t, tsMSPA, workflowRunAuditAction) {
		if e.Result == business.AuditResultDenied {
			denied[fmt.Sprint(e.Details["workflow_name"])] = e.Details["reason"]
		}
	}
	assert.Equal(t, map[string]interface{}{
		"unpublished-wf": trigger.FireReasonVersionNotVerified,
		"calling-wf":     trigger.FireReasonCallsOtherWorkflows,
	}, denied, "each refused start is audited as refused with its reason")

	f.storeTriggerChild(t, "2.0.0", "newer-child-step")
	rec := f.relayStartIn(t, "bound-wf", triggerRun)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	bound := waitDone(t, f.engine, decodeMap(t, rec)["execution_id"].(string))
	assert.Equal(t, workflow.StatusCompleted, bound.Status, bound.Error)
	require.Eventually(t, func() bool {
		children := runsIn(t, f.engine, tsMSPA, "child")
		return len(children) == 1 && finished(children[0].Status)
	}, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"child-step"}, ranSteps(runsIn(t, f.engine, tsMSPA, "child")[0]), "the bound child runs, not the latest")

	rec = f.relayStartIn(t, "plain-wf", triggerRun)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	id, _ := decodeMap(t, rec)["execution_id"].(string)
	var ex *workflow.WorkflowExecution
	require.Eventually(t, func() bool {
		ex, err = f.engine.GetExecution(context.Background(), tsMSPA, id)
		return err == nil && finished(ex.Status)
	}, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)
	assert.Equal(t, []string{"plain-step"}, ranSteps(ex))
	require.NotNil(t, ex.Record)
	require.NotNil(t, ex.Record.Origin)
	assert.Equal(t, business.RunOriginTrigger, ex.Record.Origin.Kind, "the run carries the trigger's origin")
	assert.Equal(t, workflow.RunInitiatorRelay, ex.Record.StartedBy.Kind)

	personRun := business.RunOrigin{Kind: business.RunOriginPerson, ID: alice.ID, StartedAt: time.Now().UTC()}
	rec = f.relayStartIn(t, "unpublished-wf", personRun)
	assert.Equal(t, http.StatusAccepted, rec.Code, "a person's run keeps the person rule: %s", rec.Body.String())
}
