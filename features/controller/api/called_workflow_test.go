// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A called workflow passes the same version checks as the workflow that calls it. A start
// that runs only the one version it names (a trigger's fire or run now, a start under an
// automation grant, a run of a shared version) is refused calls_other_workflows when that
// version calls other workflows, and a trigger is never set up on one. In a person's own
// run, each called version is checked when it loads, as a direct start of it would be.
// These tests use the real server, accounts, tenant tree, workflow, trigger, grant,
// approval and execution stores, the real engine with the controller's check, and versions
// published through the real publish ceremony.

// callStep is a workflow step that calls child.
func callStep(name, child string) workflow.Step {
	return workflow.Step{Name: name, Type: workflow.StepTypeWorkflow, WorkflowCall: &workflow.WorkflowCallConfig{WorkflowName: child}}
}

// callingFixtureVersion is a version of the trigger fixture workflow that runs one delay
// step, then calls child.
func callingFixtureVersion(version string, preapproved bool) *workflow.VersionedWorkflow {
	vw := delayVersion(version, "parent-step")
	vw.Steps = append(vw.Steps, callStep("call-child", "child"))
	vw.PreapprovedForAutomation = preapproved
	return vw
}

// storeTriggerChild stores child@version, one delay step named step, in the trigger
// fixture's tenant, unpublished.
func (f *triggerSetupFixture) storeTriggerChild(t *testing.T, version, step string) {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	require.NoError(t, workflow.NewWorkflowStore(f.server.workflowHandler.configStore, tsMSPA).StoreWorkflow(context.Background(),
		&workflow.VersionedWorkflow{Workflow: workflow.Workflow{Name: "child", Version: version,
			Steps: []workflow.Step{delayStep(step, time.Millisecond)}}, SemanticVersion: *sv}))
}

// publishTriggerChild stores child@version, one delay step named step, in the trigger
// fixture's tenant and publishes it, so a calling version can be published: a
// publication binds the version of each workflow it calls.
func (f *triggerSetupFixture) publishTriggerChild(t *testing.T, version, step string) {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	f.publishVersion(t, &workflow.VersionedWorkflow{Workflow: workflow.Workflow{Name: "child", Version: version,
		Steps: []workflow.Step{delayStep(step, time.Millisecond)}}, SemanticVersion: *sv})
}

// composeAsTheController makes engine resolve called workflows from store as the
// controller does, with the controller's check of each called version.
func composeAsTheController(engine *workflow.Engine, s *Server, h *WorkflowHandler) {
	engine.SetWorkflowResolver(workflow.NewStoreWorkflowResolver(h.configStore))
	engine.SetComposedWorkflowCheck(workflow.NewComposedWorkflowCheck(s.VerifyWorkflowPublication))
}

// storedTrigger reads trigger id as stored, as caller.
func (f *triggerSetupFixture) storedTrigger(t *testing.T, caller *Principal, id string) *trigger.Trigger {
	t.Helper()
	got, err := f.mgr.GetTrigger(ctxFor(caller, tsMSPA), id)
	require.NoError(t, err)
	return got
}

// TestCalledWorkflow_TriggerSetupRefusesACallingVersion: a create, an update that pins a
// calling version, a claim of a trigger pinned to one and a create under grant authority
// are refused calls_other_workflows (ErrSetupInvalid, a 400 naming the code); nothing is
// stored or changed. A claim that pins a version calling none is allowed.
func TestCalledWorkflow_TriggerSetupRefusesACallingVersion(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", true)
	f.publishTriggerChild(t, "1.0.0", "child-step")
	f.publishVersion(t, callingFixtureVersion("2.0.0", true))
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	ctx := ctxFor(alice, tsMSPA)

	err := f.mgr.CreateTrigger(ctx, setupTrigger("calls", "2.0.0", nil))
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, setupReasonOf(t, err))
	assert.ErrorIs(t, err, trigger.ErrSetupInvalid)
	_, err = f.mgr.GetTrigger(ctx, "calls")
	assert.Error(t, err, "nothing is stored")

	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("calls-http", "2.0.0", nil))
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"code":"calls_other_workflows"`)
	_, err = f.mgr.GetTrigger(ctx, "calls-http")
	assert.Error(t, err, "nothing is stored")

	grantID := f.newGrant(t, tsMSPA, nil)
	err = f.mgr.CreateTrigger(ctx, grantTrigger("calls-grant", "2.0.0", grantID, nil))
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, setupReasonOf(t, err), "an approved calling version under a grant")

	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("plain", "1.0.0", nil)))
	before := f.storedTrigger(t, alice, "plain")
	err = f.mgr.UpdateTrigger(ctx, setupTrigger("plain", "2.0.0", nil))
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, setupReasonOf(t, err), "a re-pin to a calling version")
	after := f.storedTrigger(t, alice, "plain")
	assert.Equal(t, "1.0.0", after.WorkflowVersion)
	assert.Equal(t, before.WorkflowHash, after.WorkflowHash)

	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	f.storeRaw(t, "old", fmt.Sprintf(`,"owner":%q,"workflow_version":"2.0.0","workflow_hash":%q`, alice.ID, f.pinnedHash(t, "2.0.0")))
	_, err = f.mgr.ClaimTrigger(ctxFor(bob, tsMSPA), "old", &trigger.ClaimRequest{WorkflowVersion: "2.0.0"})
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, setupReasonOf(t, err), "a claim that keeps the calling version")
	kept := f.storedTrigger(t, alice, "old")
	assert.Equal(t, alice.ID, kept.Owner, "the claim changed nothing")
	assert.Equal(t, "2.0.0", kept.WorkflowVersion)

	claimed, err := f.mgr.ClaimTrigger(ctxFor(bob, tsMSPA), "old", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err, "a claim that pins a version calling none")
	assert.Equal(t, bob.ID, claimed.Owner)
}

// triggerFireAudits is every trigger.fire entry under tenantID.
func (f *triggerSetupFixture) triggerFireAudits(t *testing.T, tenantID string) []*business.AuditEntry {
	t.Helper()
	return f.auditsOf(t, tenantID, "trigger.fire")
}

// auditsOf is every entry of action under tenantID.
func (f *triggerSetupFixture) auditsOf(t *testing.T, tenantID, action string) []*business.AuditEntry {
	t.Helper()
	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	all, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, e := range all {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// TestCalledWorkflow_TriggerPinnedToACallingVersionRefusesEachFire: a trigger stored
// pinned to a calling version (as an earlier release stored it) is refused
// calls_other_workflows at each scheduled fire and run now: the refusal is its last fire
// and is audited, the trigger is not stopped and nothing of either workflow runs. An
// unpublished edit of the called workflow changes nothing.
func TestCalledWorkflow_TriggerPinnedToACallingVersionRefusesEachFire(t *testing.T) {
	f := newTriggerFireFixture(t)
	composeAsTheController(f.engine, f.server, f.server.workflowHandler)
	f.publishTriggerChild(t, "1.0.0", "child-step")
	f.publishVersion(t, callingFixtureVersion("1.0.0", false))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	f.storeRaw(t, "old", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q`, alice.ID, f.pinnedHash(t, "1.0.0")))

	assertRefused := func(t *testing.T, reason string) {
		t.Helper()
		assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, reason)
		got, err := f.mgr.LoadTriggerForFire(context.Background(), "old")
		require.NoError(t, err)
		require.NotNil(t, got.LastFire)
		assert.Equal(t, trigger.FireOutcomeRefused, got.LastFire.Outcome)
		assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, got.LastFire.Reason)
		assert.Nil(t, got.Stopped, "the trigger is not stopped")
		assert.Equal(t, trigger.TriggerStatusActive, got.Status)
		all, err := f.engine.ListExecutions(context.Background(), tsMSPA)
		require.NoError(t, err)
		assert.Empty(t, all, "nothing of either workflow runs")
	}

	reason, _ := f.scheduledFire(t, "old")
	assertRefused(t, reason)
	reason, _ = f.fire(t, alice, "old", nil)
	assertRefused(t, reason)

	f.storeTriggerChild(t, "2.0.0", "edited-child-step")
	reason, _ = f.scheduledFire(t, "old")
	assertRefused(t, reason)

	audits := f.triggerFireAudits(t, tsMSPA)
	require.Len(t, audits, 3, "each refused fire is audited")
	for _, e := range audits {
		assert.Equal(t, business.AuditResultDenied, e.Result)
		assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, e.Details["reason"])
	}
}

// TestCalledWorkflow_TriggerUnderGrantRefusesACallingVersion: a trigger under grant
// authority pinned to a calling version approved for automation is refused
// calls_other_workflows: the refusal is its last fire and is audited, no grant run opens
// and nothing runs in the target.
func TestCalledWorkflow_TriggerUnderGrantRefusesACallingVersion(t *testing.T) {
	f := newTriggerFireFixture(t)
	composeAsTheController(f.engine, f.server, f.server.workflowHandler)
	f.publishTriggerChild(t, "1.0.0", "child-step")
	f.publishVersion(t, callingFixtureVersion("1.0.0", true))
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)
	f.storeRaw(t, "bound", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q,"scope":{"mode":"tenants","tenants":[%q]},"authority":{"kind":"grant","grant_id":%q,"grant_tenant":%q}`,
		alice.ID, f.pinnedHash(t, "1.0.0"), scClient1, grantID, tsMSPA))

	reason, got := f.fireScoped(t, alice, "bound", nil)
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, reason)
	assert.Nil(t, got.Stopped)
	assert.Zero(t, f.openGrantRuns(t, tsMSPA, grantID), "no grant run opens")
	for _, tenantID := range []string{tsMSPA, scClient1} {
		all, err := f.engine.ListExecutions(context.Background(), tenantID)
		require.NoError(t, err)
		assert.Empty(t, all, "nothing runs in %s", tenantID)
	}
	stored, err := f.mgr.LoadTriggerForFire(context.Background(), "bound")
	require.NoError(t, err)
	require.NotNil(t, stored.LastFire)
	assert.Equal(t, trigger.FireOutcomeRefused, stored.LastFire.Outcome)
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, stored.LastFire.Reason, "the refusal is the trigger's last fire")
	audits := f.triggerFireAudits(t, tsMSPA)
	require.Len(t, audits, 1, "the refused fire is audited")
	assert.Equal(t, business.AuditResultDenied, audits[0].Result)
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, audits[0].Details["reason"])
}

// grantCallingFixture is the grant workflow route fixture whose engine composes as the
// controller does, with child (unpublished) and a calling version of wfRunName approved
// for automation in the MSP library.
func grantCallingFixture(t *testing.T) *workflowRunFixture {
	t.Helper()
	f := newWorkflowRunFixture(t)
	composeAsTheController(f.engine, f.srv, f.srv.workflowHandler)
	f.putWorkflow(t, runMSP, versionedWorkflow(t, "child", "1.0.0", nil, delayStep("child-step", time.Millisecond)))
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil,
		delayStep("parent-step", time.Millisecond), callStep("call-child", "child")))
	return f
}

// TestCalledWorkflow_GrantRouteRefusesACallingVersion: the grant workflow route refuses
// an approved calling version 409 WORKFLOW_CALLS_OTHER_WORKFLOWS, audited denied with the
// reason; nothing of either workflow runs.
func TestCalledWorkflow_GrantRouteRefusesACallingVersion(t *testing.T) {
	f := grantCallingFixture(t)
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0"})
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodeCallsOtherWorkflows, codeOf(t, rec))
	assert.Empty(t, f.executionsOfRunTenant(t), "nothing runs")

	events := f.workflowAudit(t)
	require.Len(t, events, 1)
	assert.Equal(t, business.AuditResultDenied, events[0].Result)
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, events[0].Details["reason"])
	assert.Equal(t, errCodeCallsOtherWorkflows, events[0].Details["code"])
}

// TestCalledWorkflow_RelayStartUnderGrantRefusesACallingVersion: a start a script of a
// grant's run asks through the relay is held to the grant: an approved calling version
// is refused 409 WORKFLOW_CALLS_OTHER_WORKFLOWS, audited as refused with the reason, and
// nothing runs. A person's run asking
// the same start keeps the person rule.
func TestCalledWorkflow_RelayStartUnderGrantRefusesACallingVersion(t *testing.T) {
	f := newWorkflowRunFixture(t)
	composeAsTheController(f.engine, f.srv, f.srv.workflowHandler)
	require.NoError(t, f.approvals.SetMode(context.Background(), runClient1, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	f.putWorkflow(t, runClient1, versionedWorkflow(t, "child", "1.0.0", nil, delayStep("child-step", time.Millisecond)))
	calling := f.putWorkflow(t, runClient1, versionedWorkflow(t, "calling-wf", "1.0.0", nil,
		delayStep("parent-step", time.Millisecond), callStep("call-child", "child")))
	f.approveWorkflow(t, runClient1, calling)

	grantRun := relayAs(runClient1, business.RunOrigin{Kind: business.RunOriginGrant, ID: f.grant.ID, Tenant: runMSP,
		StartedAt: time.Now().Add(-time.Minute).UTC()})
	rec := f.relayStartRun(t, "calling-wf", grantRun)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodeCallsOtherWorkflows, decodeMap(t, rec)["code"])
	assert.Empty(t, f.executionsOfRunTenant(t), "nothing runs")
	var denied []*business.AuditEntry
	for _, e := range f.auditEntries(t, runClient1, workflowRunAuditAction) {
		if e.Result == business.AuditResultDenied {
			denied = append(denied, e)
		}
	}
	require.Len(t, denied, 1, "the refused start is audited as refused")
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, denied[0].Details["reason"])
	assert.Equal(t, "calling-wf", denied[0].Details["workflow_name"])

	plan, refusal := f.srv.authorizeRunStart(context.Background(), runStart{origin: runOriginPerson,
		person: relayAs(runClient1, business.RunOrigin{Kind: business.RunOriginPerson, ID: "someone", StartedAt: time.Now().UTC()}),
		tenant: runClient1, content: runContent{vw: calling, owner: runClient1}})
	assert.Nil(t, refusal, "a person's run keeps the person rule")
	assert.NotNil(t, plan)
}

// TestCalledWorkflow_SharedRunRefusesACallingVersion: a share record of a calling version
// (written as an earlier release stored it) is refused by the one start check
// (calls_other_workflows) as well as by the run route (409 WORKFLOW_NOT_SHAREABLE); a
// fan-out runs only the caller's own library, so it never reaches the shared version.
func TestCalledWorkflow_SharedRunRefusesACallingVersion(t *testing.T) {
	f := newShareFixture(t)
	f.store(t, mrMSP, "child", "1.0.0", delayStep("child-step", time.Millisecond))
	f.publish(t, mrMSP, "child", "1.0.0")
	f.store(t, mrMSP, "outer", "1.0.0", delayStep("parent-step", time.Millisecond), callStep("call-child", "child"))
	f.publish(t, mrMSP, "outer", "1.0.0")
	vw := storedWorkflow(t, f.cs, mrMSP, "outer", "1.0.0")
	require.NoError(t, workflow.NewWorkflowShareStore(f.cs, nil).Put(context.Background(), &workflow.WorkflowShare{
		OwnerTenant: mrMSP, Name: "outer", Version: "1.0.0", ContentHash: vw.Publication.ContentHash,
		SharedBy: "someone", SharedAt: time.Now().UTC(),
	}))
	client := shareClient("client-user", mrClient1)

	_, refusal := f.srv.authorizeRunStart(context.Background(), runStart{origin: runOriginPerson, person: client, tenant: mrClient1,
		content: runContent{vw: vw, owner: mrMSP, pinnedHash: vw.Publication.ContentHash}})
	require.NotNil(t, refusal)
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, refusal.Reason)
	status, body := manualStartRefusal(&runStartRefusedError{reason: refusal.Reason, shared: true})
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, errCodeWorkflowNotShareable, body["code"])

	rec := f.do(t, http.MethodPost, "/workflows/outer/execute", client, []byte("{}"))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodeWorkflowNotShareable, decodeMap(t, rec)["code"])

	rec = f.do(t, http.MethodPost, "/workflows/outer/fanout", shareAdmin("client-admin", mrClient1), fanoutBody(t, mrSite))
	assert.NotEqual(t, http.StatusAccepted, rec.Code, rec.Body.String())
	for _, tenantID := range []string{mrClient1, mrSite} {
		assert.Zero(t, f.executionsIn(t, tenantID), "nothing runs in %s", tenantID)
	}
}

// childRunsIn is every execution of child in tenantID.
func (f *shareFixture) childRunsIn(t *testing.T, tenantID string) []*workflow.WorkflowExecution {
	t.Helper()
	all, err := f.engine.ListExecutions(context.Background(), tenantID)
	require.NoError(t, err)
	var out []*workflow.WorkflowExecution
	for _, ex := range all {
		if ex.WorkflowName == "child" {
			out = append(out, ex)
		}
	}
	return out
}

// callingReport stores report@1.0.0 in the MSP tenant, unpublished, with a delay step and
// a call of child, and gives it a list holding workflow:execute; it stores child@1.0.0
// and publishes it.
func (f *shareFixture) callingReport(t *testing.T) {
	t.Helper()
	f.store(t, mrMSP, "child", "1.0.0", delayStep("child-step", time.Millisecond))
	f.publish(t, mrMSP, "child", "1.0.0")
	f.store(t, mrMSP, "report", "1.0.0", delayStep("report-step", time.Millisecond), callStep("call-child", "child"))
	setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, "report", "1.0.0"), permWfExecute)
}

// calledChildBreaks are the ways a called version's publication stops verifying.
func calledChildBreaks() map[string]func(t *testing.T, f *shareFixture) {
	return map[string]func(t *testing.T, f *shareFixture){
		"publisher's set-up revoked": func(t *testing.T, f *shareFixture) {
			revokeSetUpOf(t, f.srv, f.publisher(t, mrMSP).username)
		},
		"content changed after publishing": func(t *testing.T, f *shareFixture) {
			ws := workflow.NewWorkflowStore(f.cs, mrMSP)
			vw := storedWorkflow(t, f.cs, mrMSP, "child", "1.0.0")
			require.NotNil(t, vw.Publication)
			vw.Steps = []workflow.Step{delayStep("swapped-step", time.Millisecond)}
			require.NoError(t, ws.StoreWorkflow(context.Background(), vw))
		},
	}
}

// TestCalledWorkflow_PersonsOwnRunChecksEachCalledVersion: in a person's own run (in the
// owner tenant, and targeted at a client tenant), a called version whose publication
// verifies runs; once it stops verifying (its publisher's set-up revoked, its content
// changed after publishing) the call is refused when it loads: none of the child's steps
// run and the run fails. A later unpublished version of the child runs, as a direct start
// of it would.
func TestCalledWorkflow_PersonsOwnRunChecksEachCalledVersion(t *testing.T) {
	for breakName, breakIt := range calledChildBreaks() {
		for runName, rc := range manualRunCases() {
			t.Run(breakName+"/"+runName, func(t *testing.T) {
				f := newShareFixture(t)
				f.callingReport(t)

				ex := f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
				require.Equal(t, workflow.StatusCompleted, ex.GetStatus(), "precondition: a verifying child runs: %s", ex.GetError())
				require.Len(t, f.childRunsIn(t, rc.runTenant), 1)

				breakIt(t, f)
				ex = f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
				assert.Equal(t, workflow.StatusFailed, ex.GetStatus(), "the run fails as a failed step does")
				assert.Contains(t, ex.GetError(), workflow.ErrCalledWorkflowNotVerified.Error())
				assert.Equal(t, []string{"report-step"}, ranSteps(ex))
				assert.Len(t, f.childRunsIn(t, rc.runTenant), 1, "none of the refused child's steps run")

				f.store(t, mrMSP, "child", "1.1.0", delayStep("draft-child-step", time.Millisecond))
				ex = f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
				assert.Equal(t, workflow.StatusCompleted, ex.GetStatus(), "an unpublished child runs: %s", ex.GetError())
				children := f.childRunsIn(t, rc.runTenant)
				require.Len(t, children, 2)
				var ran [][]string
				for _, c := range children {
					ran = append(ran, ranSteps(c))
				}
				assert.ElementsMatch(t, [][]string{{"child-step"}, {"draft-child-step"}}, ran,
					"the second child run is the unpublished version's")
			})
		}
	}
}

// runsOf is every execution of name in tenantID.
func (f *shareFixture) runsOf(t *testing.T, tenantID, name string) []*workflow.WorkflowExecution {
	t.Helper()
	all, err := f.engine.ListExecutions(context.Background(), tenantID)
	require.NoError(t, err)
	var out []*workflow.WorkflowExecution
	for _, ex := range all {
		if ex.WorkflowName == name {
			out = append(out, ex)
		}
	}
	return out
}

// TestCalledWorkflow_PersonsOwnRunChecksEachLevel: in a person's own run (in the owner
// tenant, and targeted at a client tenant) of report, which calls child, which calls
// grandchild, all published: while every version verifies the run completes and each
// level runs. Once grandchild's content changes after publishing, its call is refused
// when it loads: none of its steps run, and the run fails.
func TestCalledWorkflow_PersonsOwnRunChecksEachLevel(t *testing.T) {
	for runName, rc := range manualRunCases() {
		t.Run(runName, func(t *testing.T) {
			f := newShareFixture(t)
			f.store(t, mrMSP, "grandchild", "1.0.0", delayStep("grandchild-step", time.Millisecond))
			f.publish(t, mrMSP, "grandchild", "1.0.0")
			f.store(t, mrMSP, "child", "1.0.0", delayStep("child-step", time.Millisecond), callStep("call-grandchild", "grandchild"))
			f.publish(t, mrMSP, "child", "1.0.0")
			setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, "child", "1.0.0"), permWfExecute)
			f.store(t, mrMSP, "report", "1.0.0", delayStep("report-step", time.Millisecond), callStep("call-child", "child"))
			f.publish(t, mrMSP, "report", "1.0.0")
			setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, "report", "1.0.0"), permWfExecute)

			ex := f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
			require.Equal(t, workflow.StatusCompleted, ex.GetStatus(), "every level verifies: %s", ex.GetError())
			require.Len(t, f.runsOf(t, rc.runTenant, "child"), 1)
			grandchildren := f.runsOf(t, rc.runTenant, "grandchild")
			require.Len(t, grandchildren, 1)
			assert.Equal(t, []string{"grandchild-step"}, ranSteps(grandchildren[0]))

			ws := workflow.NewWorkflowStore(f.cs, mrMSP)
			gc := storedWorkflow(t, f.cs, mrMSP, "grandchild", "1.0.0")
			require.NotNil(t, gc.Publication)
			gc.Steps = []workflow.Step{delayStep("swapped-step", time.Millisecond)}
			require.NoError(t, ws.StoreWorkflow(context.Background(), gc))

			ex = f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
			assert.Equal(t, workflow.StatusFailed, ex.GetStatus(), "the run fails as a failed step does")
			assert.Contains(t, ex.GetError(), workflow.ErrCalledWorkflowNotVerified.Error())
			assert.Len(t, f.runsOf(t, rc.runTenant, "child"), 2, "the verifying child loads")
			assert.Len(t, f.runsOf(t, rc.runTenant, "grandchild"), 1, "none of the changed grandchild's steps run")
		})
	}
}

// TestCalledWorkflow_PersonsOwnFanoutChecksEachCalledVersion: each target of a person's
// own fan-out starts, and in each the call of a child whose publisher's set-up was
// revoked is refused when it loads: no child runs and each target's run fails.
func TestCalledWorkflow_PersonsOwnFanoutChecksEachCalledVersion(t *testing.T) {
	f := newShareFixture(t)
	f.callingReport(t)
	revokeSetUpOf(t, f.srv, f.publisher(t, mrMSP).username)

	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/report/fanout", mrOperator("op", mrMSP), fanoutBody(t, mrClient1, mrClient2)))
	require.Len(t, got.Targets, 2)
	for _, target := range got.Targets {
		require.Equal(t, workflow.RunFanoutTargetStarted, target.Status, target.TenantID)
		ex := f.waitTerminal(t, f.engine, target.TenantID, target.ExecutionID)
		assert.Equal(t, workflow.StatusFailed, ex.GetStatus(), target.TenantID)
		assert.Contains(t, ex.GetError(), workflow.ErrCalledWorkflowNotVerified.Error())
		assert.Empty(t, f.childRunsIn(t, target.TenantID), "no child runs in %s", target.TenantID)
	}
}
