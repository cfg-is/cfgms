// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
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
// starts only content approved for automation; a trigger of a person's authority does not.
func TestRelayStart_TriggerUnderGrantStartsOnlyApprovedContent(t *testing.T) {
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
	assert.Nil(t, check(plain), "a trigger of a person's authority: the person rule alone")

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
