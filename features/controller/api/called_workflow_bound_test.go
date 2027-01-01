// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// A run calls each workflow at the version its publication binds. A version whose
// Publication binds the workflows it calls (published through the real ceremony, which
// binds each call to the highest version of the called name whose own Publication
// verifies) starts by a trigger, under an automation grant, through a share, through a
// fan-out and by a person, and each call runs that exact version from the tenant that
// holds the calling version, never a later one and never a same-named workflow of the
// run tenant. Every start checks each bound version, at every depth, as it checks the
// caller: a bound version whose publisher's set-up an administrator revoked refuses the
// start. The called versions here are published by a second publisher of the owner
// tenant, so revoking that publisher's set-up reaches them and not the caller.

// calleePublisher is the second publisher of the trigger fixture's tenant.
const calleePublisher = "ts-callee-publisher"

// runsIn is every execution of name in tenantID.
func runsIn(t *testing.T, engine *workflow.Engine, tenantID, name string) []*workflow.WorkflowExecution {
	t.Helper()
	all, err := engine.ListExecutions(context.Background(), tenantID)
	require.NoError(t, err)
	var out []*workflow.WorkflowExecution
	for _, ex := range all {
		if ex.WorkflowName == name {
			out = append(out, ex)
		}
	}
	return out
}

// awaitChildren waits until tenantID holds n finished runs of name and returns them.
func awaitChildren(t *testing.T, engine *workflow.Engine, tenantID, name string, n int) []*workflow.WorkflowExecution {
	t.Helper()
	require.Eventually(t, func() bool {
		runs := runsIn(t, engine, tenantID, name)
		if len(runs) != n {
			return false
		}
		for _, r := range runs {
			if !finished(r.GetStatus()) {
				return false
			}
		}
		return true
	}, 10*time.Second, 10*time.Millisecond, "%d finished runs of %s in %s", n, name, tenantID)
	return runsIn(t, engine, tenantID, name)
}

// assertBoundChildRuns asserts each of runs completed, ran step and names version.
func assertBoundChildRuns(t *testing.T, runs []*workflow.WorkflowExecution, step, version string) {
	t.Helper()
	for _, r := range runs {
		assert.Equal(t, workflow.StatusCompleted, r.GetStatus(), r.GetError())
		assert.Equal(t, []string{step}, ranSteps(r), "the bound version runs, not the latest")
		require.NotNil(t, r.Record)
		assert.Equal(t, version, r.Record.Version, "the called run names the version that ran")
	}
}

// boundTriggerFixture is the trigger fire fixture whose engine composes as the
// controller does, holding child@1.0.0 (published by the callee publisher), the fixture
// workflow at 1.0.0 calling child (published by the fixture's publisher, its call bound
// to child@1.0.0, preapproved for automation, with a list that lets it call), and two
// later versions of child: 2.0.0 unpublished and 3.0.0 published.
type boundTriggerFixture struct {
	*triggerFireFixture
	callee *sharePublisher
	alice  *Principal
}

func newBoundTriggerFixture(t *testing.T) *boundTriggerFixture {
	t.Helper()
	f := &boundTriggerFixture{triggerFireFixture: newTriggerFireFixture(t)}
	composeAsTheController(f.engine, f.server, f.server.workflowHandler)
	f.callee = newSharePublisher(t, f.server, tsMSPA, calleePublisher)
	f.publishChild(t, "1.0.0", "bound-child-step")
	f.publishVersion(t, callingFixtureVersion("1.0.0", true))
	cs := f.server.workflowHandler.configStore
	setWorkflowPerms(t, cs, tsMSPA, storedWorkflow(t, cs, tsMSPA, tsWF, "1.0.0"), permWfExecute)
	f.storeTriggerChild(t, "2.0.0", "draft-child-step")
	f.publishChild(t, "3.0.0", "newer-child-step")
	f.alice = f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	return f
}

// publishChild stores child@version, one delay step named step, and publishes it as the
// callee publisher.
func (f *boundTriggerFixture) publishChild(t *testing.T, version, step string) {
	t.Helper()
	f.storeTriggerChild(t, version, step)
	ceremonyPublish(t, f.server, f.callee, tsMSPA, "child", version)
}

// TestCalledWorkflow_TriggerSetUpOfABoundCallingVersion: a create, a create over HTTP, a
// create under grant authority (the caller approved for automation, the child not), a
// re-pin and a claim of a version whose Publication binds its call are allowed. Once the
// bound child's publisher's set-up is revoked, a set-up of it is refused
// version_not_verified and nothing is stored.
func TestCalledWorkflow_TriggerSetUpOfABoundCallingVersion(t *testing.T) {
	t.Parallel()
	f := newBoundTriggerFixture(t)
	f.publish(t, "2.0.0", true)
	ctx := ctxFor(f.alice, tsMSPA)
	vw := storedWorkflow(t, f.server.workflowHandler.configStore, tsMSPA, tsWF, "1.0.0")
	require.Len(t, vw.Publication.WorkflowBindings, 1)
	assert.Equal(t, workflow.WorkflowBinding{Name: "child", Version: "1.0.0", ContentHash: vw.Publication.WorkflowBindings[0].ContentHash},
		vw.Publication.WorkflowBindings[0], "the call is bound to the child published when the caller was")

	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("calls", "1.0.0", nil)))
	rec := f.doTrigger(t, f.alice, http.MethodPost, "/api/v1/triggers", setupTrigger("calls-http", "1.0.0", nil))
	assert.Less(t, rec.Code, 300, rec.Body.String())
	grantID := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctx, grantTrigger("calls-grant", "1.0.0", grantID, nil)),
		"the caller's approval covers the composition: the child needs no approval of its own")
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("plain", "2.0.0", nil)))
	require.NoError(t, f.mgr.UpdateTrigger(ctx, setupTrigger("plain", "1.0.0", nil)), "a re-pin to the bound caller")
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	f.storeRaw(t, "old", fmt.Sprintf(`,"owner":"someone","workflow_version":"2.0.0","workflow_hash":%q`, f.pinnedHash(t, "2.0.0")))
	_, err := f.mgr.ClaimTrigger(ctxFor(bob, tsMSPA), "old", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err, "a claim that pins the bound caller")

	revokeSetUpOf(t, f.server, calleePublisher)
	err = f.mgr.CreateTrigger(ctx, setupTrigger("after-revoke", "1.0.0", nil))
	assert.Equal(t, trigger.FireReasonVersionNotVerified, setupReasonOf(t, err))
	assert.ErrorIs(t, err, trigger.ErrSetupForbidden)
	_, err = f.mgr.GetTrigger(ctx, "after-revoke")
	assert.Error(t, err, "nothing is stored")
}

// TestCalledWorkflow_TriggerFireRunsTheBoundVersion: a scheduled fire and a run now of a
// trigger pinned to a bound caller run the child at the version the caller's Publication
// binds, not the newer unpublished or newer published version. Once the child's
// publisher's set-up is revoked the fire is refused version_not_verified, audited, and
// nothing of either workflow runs.
func TestCalledWorkflow_TriggerFireRunsTheBoundVersion(t *testing.T) {
	t.Parallel()
	f := newBoundTriggerFixture(t)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(f.alice, tsMSPA), setupTrigger("bound", "1.0.0", nil)))

	reason, _ := f.scheduledFire(t, "bound")
	require.Empty(t, reason)
	reason, exec := f.fire(t, f.alice, "bound", nil)
	require.Empty(t, reason)
	assert.Equal(t, workflow.StatusCompleted, waitDone(t, f.engine, exec.ID).GetStatus())
	assertBoundChildRuns(t, awaitChildren(t, f.engine, tsMSPA, "child", 2), "bound-child-step", "1.0.0")

	revokeSetUpOf(t, f.server, calleePublisher)
	before := len(runsIn(t, f.engine, tsMSPA, tsWF))
	reason, got := f.scheduledFire(t, "bound")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, reason)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, trigger.FireReasonVersionNotVerified, got.LastFire.Reason)
	assert.Len(t, runsIn(t, f.engine, tsMSPA, tsWF), before, "the caller does not run")
	assert.Len(t, runsIn(t, f.engine, tsMSPA, "child"), 2, "no child runs")
	var denied []*business.AuditEntry
	for _, e := range f.triggerFireAudits(t, tsMSPA) {
		if e.Result == business.AuditResultDenied {
			denied = append(denied, e)
		}
	}
	require.Len(t, denied, 1, "the refused fire is audited")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, denied[0].Details["reason"])
}

// TestCalledWorkflow_TriggerFireRefusesARevokedGrandchild: a bound caller whose bound
// child calls a bound grandchild runs every level; once the grandchild's publisher's
// set-up is revoked, the fire is refused version_not_verified before anything runs.
func TestCalledWorkflow_TriggerFireRefusesARevokedGrandchild(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	composeAsTheController(f.engine, f.server, f.server.workflowHandler)
	cs := f.server.workflowHandler.configStore
	callee := newSharePublisher(t, f.server, tsMSPA, calleePublisher)
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), namedVersion("grandchild", delayStep("grandchild-step", time.Millisecond))))
	ceremonyPublish(t, f.server, callee, tsMSPA, "grandchild", "1.0.0")
	f.publishVersion(t, namedVersion("child", delayStep("child-step", time.Millisecond), callStep("call-grandchild", "grandchild")))
	setWorkflowPerms(t, cs, tsMSPA, storedWorkflow(t, cs, tsMSPA, "child", "1.0.0"), permWfExecute)
	f.publishVersion(t, callingFixtureVersion("1.0.0", false))
	setWorkflowPerms(t, cs, tsMSPA, storedWorkflow(t, cs, tsMSPA, tsWF, "1.0.0"), permWfExecute)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("bound", "1.0.0", nil)))

	reason, exec := f.fire(t, alice, "bound", nil)
	require.Empty(t, reason)
	assert.Equal(t, workflow.StatusCompleted, waitDone(t, f.engine, exec.ID).GetStatus())
	awaitChildren(t, f.engine, tsMSPA, "grandchild", 1)

	revokeSetUpOf(t, f.server, calleePublisher)
	reason, _ = f.scheduledFire(t, "bound")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, reason)
	assert.Len(t, runsIn(t, f.engine, tsMSPA, tsWF), 1, "nothing new runs")
	assert.Len(t, runsIn(t, f.engine, tsMSPA, "child"), 1)
	assert.Len(t, runsIn(t, f.engine, tsMSPA, "grandchild"), 1)
}

// TestCalledWorkflow_TriggerFireWhoseBoundVersionCannotBeReadIsUnavailable: when the
// stored record of a bound child cannot be read, the fire is refused
// authorization_unavailable (the check could not be made), not version_not_verified, and
// the trigger is not stopped; nothing runs.
func TestCalledWorkflow_TriggerFireWhoseBoundVersionCannotBeReadIsUnavailable(t *testing.T) {
	t.Parallel()
	f := newBoundTriggerFixture(t)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(f.alice, tsMSPA), setupTrigger("bound", "1.0.0", nil)))
	breakBoundRecord(t, f.server.workflowHandler.configStore, tsMSPA, "child", "1.0.0")

	reason, got := f.scheduledFire(t, "bound")
	assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	require.NotNil(t, got)
	assert.Nil(t, got.Stopped, "a check that could not be made never stops the trigger")
	assert.Empty(t, runsIn(t, f.engine, tsMSPA, tsWF), "nothing runs")
}

// TestCalledWorkflow_ASignerThatCannotBeReadIsUnavailable: when the revocation record of a
// bound child's publisher cannot be read, whether the child's publication verifies is not
// known. A scheduled fire is refused authorization_unavailable and error_handling does not
// stop the schedule, a set-up answers 503 and a publication of a caller binds no other
// version of the child.
func TestCalledWorkflow_ASignerThatCannotBeReadIsUnavailable(t *testing.T) {
	t.Parallel()
	f := newBoundTriggerFixture(t)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(f.alice, tsMSPA), stoppingSchedule("bound", "1.0.0")))
	writeRawSetUpRevocation(t, f.server, f.callee.accountID, revocationMetadata(f.callee.accountID, "not a time"))

	reason, got := f.scheduledFire(t, "bound")
	assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	assert.Nil(t, got.ScheduleFailures, "the schedule goes on")
	rec := f.doTrigger(t, f.alice, http.MethodPost, "/api/v1/triggers", setupTrigger("new", "1.0.0", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())

	caller := storedWorkflow(t, f.server.workflowHandler.configStore, tsMSPA, tsWF, "1.0.0")
	_, err := workflow.ResolveWorkflowBindings(context.Background(), tsMSPA, caller, f.server.publicationLookup())
	assert.ErrorIs(t, err, workflow.ErrPublicationCheckUnavailable)
	w := httptest.NewRecorder()
	_, ok := f.server.publishWorkflowBindings(context.Background(), w, tsMSPA, caller)
	assert.False(t, ok)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Equal(t, "WORKFLOW_REFERENCE_UNCHECKED", codeOf(t, w))
	assert.Contains(t, w.Body.String(), "version 3.0.0", "the version to publish again is named")
	assert.NotContains(t, w.Body.String(), "revoked_at", "the cause goes to the log")
}

// breakBoundRecord stores an undecodable record at name@version in tenantID, so a read of
// that bound version fails (the check cannot be made) rather than finding it absent.
func breakBoundRecord(t *testing.T, cs cfgconfig.ConfigStore, tenantID, name, version string) {
	t.Helper()
	require.NoError(t, cs.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: workflow.WorkflowNamespace, Name: name, Scope: version},
		Data: []byte("{not yaml: ["), Format: cfgconfig.ConfigFormatYAML,
	}))
}

// TestCalledWorkflow_TriggerSetUpWhoseBoundVersionCannotBeReadIsUnavailable: a create of
// a trigger pinned to a bound caller whose bound child cannot be read answers 503 with
// authorization_unavailable (the check could not be made), never a 500, and stores
// nothing.
func TestCalledWorkflow_TriggerSetUpWhoseBoundVersionCannotBeReadIsUnavailable(t *testing.T) {
	t.Parallel()
	f := newBoundTriggerFixture(t)
	breakBoundRecord(t, f.server.workflowHandler.configStore, tsMSPA, "child", "1.0.0")

	rec := f.doTrigger(t, f.alice, http.MethodPost, "/api/v1/triggers", setupTrigger("unreadable", "1.0.0", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"code":"`+trigger.FireReasonAuthorizationUnavailable+`"`)
	_, err := f.mgr.GetTrigger(ctxFor(f.alice, tsMSPA), "unreadable")
	assert.Error(t, err, "nothing is stored")
}

// TestCalledWorkflow_ShareWhoseBoundVersionCannotBeReadIsUnavailable: sharing a bound
// caller whose bound child cannot be read answers 503, not 409
// WORKFLOW_PUBLICATION_NOT_VERIFIED: nothing was found wrong with the version.
func TestCalledWorkflow_ShareWhoseBoundVersionCannotBeReadIsUnavailable(t *testing.T) {
	t.Parallel()
	f := newBoundShareFixture(t)
	breakBoundRecord(t, f.cs, mrMSP, "child", "1.0.0")

	rec := f.share(t, mrMSP, "report", "1.0.0")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
}

// TestCalledWorkflow_RunsOfAPublicationThatCannotBeCheckedAreUnavailable: when the
// revocation record of a version's publisher cannot be read, sharing it, a person's run of
// it and a run through its share answer 503, not that it no longer verifies.
func TestCalledWorkflow_RunsOfAPublicationThatCannotBeCheckedAreUnavailable(t *testing.T) {
	t.Parallel()
	f := newBoundShareFixture(t)
	require.Equal(t, http.StatusOK, f.share(t, mrMSP, "report", "1.0.0").Code)
	signer := storedWorkflow(t, f.cs, mrMSP, "report", "1.0.0").Publication.SignerAccountID
	writeRawSetUpRevocation(t, f.srv, signer, revocationMetadata(signer, "not a time"))

	rec := f.share(t, mrMSP, "report", "1.0.0")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	runs := manualRunCases()
	runs["through the share"] = manualRunCase{caller: shareClient("client-tech", mrClient1), path: "/workflows/report/execute"}
	for name, rc := range runs {
		rec := f.do(t, http.MethodPost, rc.path, rc.caller, []byte("{}"))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "START_CHECK_UNAVAILABLE", name)
	}
}

// TestCalledWorkflow_TriggerUnderGrantRunsTheBoundVersion: a trigger under grant
// authority pinned to a bound caller approved for automation runs, in the grant run, the
// child at its bound version; the child is not approved for automation on its own.
func TestCalledWorkflow_TriggerUnderGrantRunsTheBoundVersion(t *testing.T) {
	t.Parallel()
	f := newBoundTriggerFixture(t)
	grantID := f.newGrant(t, tsMSPA, nil)
	f.storeRaw(t, "bound", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q,"scope":{"mode":"tenants","tenants":[%q]},"authority":{"kind":"grant","grant_id":%q,"grant_tenant":%q}`,
		f.alice.ID, f.pinnedHash(t, "1.0.0"), scClient1, grantID, tsMSPA))

	reason, got := f.fireScoped(t, f.alice, "bound", nil)
	require.Empty(t, reason)
	assert.Nil(t, got.Stopped)
	callers := awaitChildren(t, f.engine, scClient1, tsWF, 1)
	assert.Equal(t, workflow.StatusCompleted, callers[0].GetStatus(), callers[0].GetError())
	assertBoundChildRuns(t, awaitChildren(t, f.engine, scClient1, "child", 1), "bound-child-step", "1.0.0")
}

// TestCalledWorkflow_GrantRouteRunsTheBoundVersion: the grant workflow route starts a
// bound caller approved for automation and the grant run calls the child at its bound
// version; the child is not approved for automation on its own, and a newer published
// child changes nothing.
func TestCalledWorkflow_GrantRouteRunsTheBoundVersion(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	composeAsTheController(f.engine, f.srv, f.srv.workflowHandler)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	f.srv.SetWebAuthn(wa)
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	p := newSharePublisher(t, f.srv, runMSP, "grant-route-publisher")
	publish := func(vw *workflow.VersionedWorkflow) {
		f.putWorkflow(t, runMSP, vw)
		ceremonyPublish(t, f.srv, p, runMSP, vw.Name, vw.SemanticVersion.String())
	}
	child := versionedWorkflow(t, "child", "1.0.0", nil, delayStep("bound-child-step", time.Millisecond))
	child.PreapprovedForAutomation = false
	publish(child)
	publish(versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("parent-step", time.Millisecond), callStep("call-child", "child")))
	setWorkflowPerms(t, f.raw, runMSP, storedWorkflow(t, f.raw, runMSP, wfRunName, "1.0.0"), permWfExecute)
	newer := versionedWorkflow(t, "child", "2.0.0", nil, delayStep("newer-child-step", time.Millisecond))
	newer.PreapprovedForAutomation = false
	publish(newer)

	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	ex := f.waitStatus(t, resp.ExecutionID, finished)
	assert.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)
	assertBoundChildRuns(t, awaitChildren(t, f.engine, runClient1, "child", 1), "bound-child-step", "1.0.0")

	// The start check passes, then the caller's publisher's set-up is revoked before the
	// engine admits it: the engine refuses it, and the route answers and audits it as a
	// version whose own publication no longer verifies.
	hook := func() { revokeSetUpOf(t, f.srv, p.username) }
	f.beforeEngineVerify.Store(&hook)
	rec := f.start(f.beginOK(t, f.cred, runClient1, "ticket-2"), wfRunName, map[string]any{"version": "1.0.0"})
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodePublicationNotVerified, codeOf(t, rec))
	var refusal ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refusal))
	require.NotNil(t, refusal.Error)
	assert.Equal(t, msgPublicationNotVerified, refusal.Error.Message, "the calling version's own publication failed, not a called one")
	assert.Len(t, runsIn(t, f.engine, runClient1, "child"), 1, "no child runs")
	var denied []*business.AuditEntry
	for _, e := range f.workflowAudit(t) {
		if e.Result == business.AuditResultDenied {
			denied = append(denied, e)
		}
	}
	require.Len(t, denied, 1, "the refused start is audited denied")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, denied[0].Details["reason"])
	assert.Equal(t, errCodePublicationNotVerified, denied[0].Details["code"])
}

// boundShareFixture is the share fixture holding, in the MSP tenant, child@1.0.0
// published by a second publisher, report@1.0.0 calling child, published by the MSP
// publisher (its call bound to child@1.0.0) with a list that lets it call, and a newer
// published child@2.0.0.
type boundShareFixture struct {
	*shareFixture
	callee *sharePublisher
}

func newBoundShareFixture(t *testing.T) *boundShareFixture {
	t.Helper()
	f := &boundShareFixture{shareFixture: newShareFixture(t)}
	f.callee = newSharePublisher(t, f.srv, mrMSP, "callee-publisher-msp")
	f.store(t, mrMSP, "child", "1.0.0", delayStep("bound-child-step", time.Millisecond))
	ceremonyPublish(t, f.srv, f.callee, mrMSP, "child", "1.0.0")
	f.store(t, mrMSP, "report", "1.0.0", delayStep("report-step", time.Millisecond), callStep("call-child", "child"))
	f.publish(t, mrMSP, "report", "1.0.0")
	setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, "report", "1.0.0"), permWfExecute)
	f.store(t, mrMSP, "child", "2.0.0", delayStep("newer-child-step", time.Millisecond))
	ceremonyPublish(t, f.srv, f.callee, mrMSP, "child", "2.0.0")
	return f
}

// TestCalledWorkflow_PersonsRunOfABoundCaller: a person's run of a published caller (in
// the owner tenant, and targeted at a client tenant) runs the child at its bound version,
// whose run record (read back through the execution route) names that version. Once the
// child's publisher's set-up is revoked, the start is refused 409
// WORKFLOW_PUBLICATION_NOT_VERIFIED, as a start of a version whose own publication does
// not verify is, and nothing starts.
func TestCalledWorkflow_PersonsRunOfABoundCaller(t *testing.T) {
	t.Parallel()
	for runName, rc := range manualRunCases() {
		t.Run(runName, func(t *testing.T) {
			f := newBoundShareFixture(t)
			f.store(t, mrMSP, "child", "3.0.0", delayStep("draft-child-step", time.Millisecond))

			ex := f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
			require.Equal(t, workflow.StatusCompleted, ex.GetStatus(), ex.GetError())
			children := awaitChildren(t, f.engine, rc.runTenant, "child", 1)
			assertBoundChildRuns(t, children, "bound-child-step", "1.0.0")
			if rc.runTenant == mrMSP {
				rec := f.do(t, http.MethodGet, "/workflows/child/executions/"+children[0].ID, rc.caller, nil)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				record, _ := decodeMap(t, rec)["run_record"].(map[string]interface{})
				assert.Equal(t, "1.0.0", record["version"], "the execution read names the version the call ran")
			}

			revokeSetUpOf(t, f.srv, f.callee.username)
			started := f.executionsIn(t, rc.runTenant)
			rec := f.do(t, http.MethodPost, rc.path, rc.caller, []byte("{}"))
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"])
			assert.Equal(t, started, f.executionsIn(t, rc.runTenant), "nothing starts")
		})
	}
}

// TestCalledWorkflow_PersonsFanoutOfABoundCaller: each target of a person's fan-out of a
// published caller runs the child at its bound version, from the owner tenant. Once the
// child's publisher's set-up is revoked, each target's start is refused and no child
// runs.
func TestCalledWorkflow_PersonsFanoutOfABoundCaller(t *testing.T) {
	t.Parallel()
	f := newBoundShareFixture(t)
	op := mrOperator("op", mrMSP)
	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/report/fanout", op, fanoutBody(t, mrClient1, mrClient2)))
	require.Len(t, got.Targets, 2)
	for _, target := range got.Targets {
		require.Equal(t, workflow.RunFanoutTargetStarted, target.Status, target.TenantID)
		ex := f.waitTerminal(t, f.engine, target.TenantID, target.ExecutionID)
		assert.Equal(t, workflow.StatusCompleted, ex.GetStatus(), ex.GetError())
		assertBoundChildRuns(t, awaitChildren(t, f.engine, target.TenantID, "child", 1), "bound-child-step", "1.0.0")
	}

	revokeSetUpOf(t, f.srv, f.callee.username)
	got = fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/report/fanout", op, fanoutBody(t, mrClient1, mrClient2)))
	for _, target := range got.Targets {
		assert.Equal(t, workflow.RunFanoutTargetRefused, target.Status, target.TenantID)
		assert.Len(t, f.childRunsIn(t, target.TenantID), 1, "no child runs in %s", target.TenantID)
	}
}

// TestCalledWorkflow_SharedRunOfABoundCaller: the owner shares a bound caller; a client
// runs it through the share and the child runs at its bound version from the owner
// tenant, though the client tenant holds a workflow of the child's name of its own. Once
// the child's publisher's set-up is revoked, the shared run is refused 409
// SHARED_VERSION_NOT_VERIFIED and sharing the version again is refused 409
// WORKFLOW_PUBLICATION_NOT_VERIFIED; nothing starts.
func TestCalledWorkflow_SharedRunOfABoundCaller(t *testing.T) {
	t.Parallel()
	f := newBoundShareFixture(t)
	rec := f.share(t, mrMSP, "report", "1.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	f.store(t, mrClient1, "child", "9.0.0", delayStep("client-child-step", time.Millisecond))
	client := shareClient("client-user", mrClient1)

	ex := f.waitTerminal(t, f.engine, mrClient1, f.executeOK(t, "/workflows/report/execute", client))
	require.Equal(t, workflow.StatusCompleted, ex.GetStatus(), ex.GetError())
	children := awaitChildren(t, f.engine, mrClient1, "child", 1)
	assertBoundChildRuns(t, children, "bound-child-step", "1.0.0")
	assert.Equal(t, mrMSP, children[0].Record.OwnerTenant, "the child is the owner tenant's")

	revokeSetUpOf(t, f.srv, f.callee.username)
	started := f.executionsIn(t, mrClient1)
	rec = f.do(t, http.MethodPost, "/workflows/report/execute", client, []byte("{}"))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodeSharedVersionNotVerified, decodeMap(t, rec)["code"])
	assert.Equal(t, started, f.executionsIn(t, mrClient1), "nothing starts")

	rec = f.share(t, mrMSP, "report", "1.0.0")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"])
}

// TestCalledWorkflow_CallerStoppingToVerifyAfterTheStartCheckIsRefused: the start check
// passes a person's run (and each fan-out target) of a published caller, then its
// publisher's set-up is revoked before the engine admits it. The engine verifies the
// caller again, finds it no longer verifies and refuses the start: the run never falls
// back to calling the child at its latest version (child@2.0.0, published), and no child
// runs.
func TestCalledWorkflow_CallerStoppingToVerifyAfterTheStartCheckIsRefused(t *testing.T) {
	t.Parallel()
	revokeAtAdmission := func(t *testing.T, f *boundShareFixture) {
		hook := func() { revokeSetUpOf(t, f.srv, f.publisher(t, mrMSP).username) }
		f.beforeEngineVerify.Store(&hook)
	}
	for runName, rc := range manualRunCases() {
		t.Run(runName, func(t *testing.T) {
			f := newBoundShareFixture(t)
			revokeAtAdmission(t, f)
			rec := f.do(t, http.MethodPost, rc.path, rc.caller, []byte("{}"))
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"])
			assert.Empty(t, f.childRunsIn(t, rc.runTenant), "no child runs")
		})
	}
	t.Run("through a share", func(t *testing.T) {
		f := newBoundShareFixture(t)
		rec := f.share(t, mrMSP, "report", "1.0.0")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		revokeAtAdmission(t, f)
		rec = f.do(t, http.MethodPost, "/workflows/report/execute", shareClient("client-user", mrClient1), []byte("{}"))
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeSharedVersionNotVerified, decodeMap(t, rec)["code"],
			"the code the start check gives for a shared version")
		assert.Empty(t, f.childRunsIn(t, mrClient1), "no child runs")
	})
	t.Run("fan-out", func(t *testing.T) {
		f := newBoundShareFixture(t)
		revokeAtAdmission(t, f)
		op := mrOperator("op", mrMSP)
		got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/report/fanout", op, fanoutBody(t, mrClient1, mrClient2)))
		require.Len(t, got.Targets, 2)
		for _, target := range got.Targets {
			assert.Equal(t, workflow.RunFanoutTargetRefused, target.Status, target.TenantID)
			assert.Empty(t, f.childRunsIn(t, target.TenantID), "no child runs in %s", target.TenantID)
		}
	})
}

// childRebinds are the ways child@1.0.0 of tenantID, with the same content, comes to hold
// a publication that binds a newer grandchild than when its caller was published: the
// callee publisher publishes it again, or it is removed, stored again and published.
func childRebinds() map[string]func(t *testing.T, srv *Server, cs cfgconfig.ConfigStore, callee *sharePublisher, tenantID string) {
	return map[string]func(t *testing.T, srv *Server, cs cfgconfig.ConfigStore, callee *sharePublisher, tenantID string){
		"published again": func(t *testing.T, srv *Server, _ cfgconfig.ConfigStore, callee *sharePublisher, tenantID string) {
			ceremonyPublish(t, srv, callee, tenantID, "child", "1.0.0")
		},
		"removed, stored again and published": func(t *testing.T, srv *Server, cs cfgconfig.ConfigStore, callee *sharePublisher, tenantID string) {
			ws := workflow.NewWorkflowStore(cs, tenantID)
			require.NoError(t, ws.DeleteWorkflow(context.Background(), "child", workflow.SemanticVersion{Major: 1}))
			require.NoError(t, ws.StoreWorkflow(context.Background(), callingChild()))
			ceremonyPublish(t, srv, callee, tenantID, "child", "1.0.0")
		},
	}
}

// callingChild is child@1.0.0: a delay step, then a call of grandchild.
func callingChild() *workflow.VersionedWorkflow {
	return namedVersion("child", delayStep("child-step", time.Millisecond), callStep("call-grandchild", "grandchild"))
}

// grandchildAt is grandchild at major.0.0 with one delay step named step.
func grandchildAt(major int, step string) *workflow.VersionedWorkflow {
	return &workflow.VersionedWorkflow{Workflow: workflow.Workflow{Name: "grandchild", Version: fmt.Sprintf("%d.0.0", major),
		Steps: []workflow.Step{delayStep(step, time.Millisecond)}}, SemanticVersion: workflow.SemanticVersion{Major: major}}
}

// publishCallingChain stores and publishes, as callee in tenantID, grandchild@1.0.0 and
// child@1.0.0 calling it (child gets a list that lets it call).
func publishCallingChain(t *testing.T, srv *Server, cs cfgconfig.ConfigStore, callee *sharePublisher, tenantID string) {
	t.Helper()
	ws := workflow.NewWorkflowStore(cs, tenantID)
	require.NoError(t, ws.StoreWorkflow(context.Background(), grandchildAt(1, "bound-grandchild-step")))
	ceremonyPublish(t, srv, callee, tenantID, "grandchild", "1.0.0")
	require.NoError(t, ws.StoreWorkflow(context.Background(), callingChild()))
	ceremonyPublish(t, srv, callee, tenantID, "child", "1.0.0")
	setWorkflowPerms(t, cs, tenantID, storedWorkflow(t, cs, tenantID, "child", "1.0.0"), permWfExecute)
}

// publishNewerGrandchild stores grandchild@2.0.0 in tenantID and publishes it as callee.
func publishNewerGrandchild(t *testing.T, srv *Server, cs cfgconfig.ConfigStore, callee *sharePublisher, tenantID string) {
	t.Helper()
	require.NoError(t, workflow.NewWorkflowStore(cs, tenantID).StoreWorkflow(context.Background(), grandchildAt(2, "newer-grandchild-step")))
	ceremonyPublish(t, srv, callee, tenantID, "grandchild", "2.0.0")
}

// TestCalledWorkflow_TriggerFireAfterTheChildBindsANewerGrandchild: a trigger pinned to
// a caller whose publication bound child@1.0.0 (which bound grandchild@1.0.0) is refused
// version_not_verified once child@1.0.0 holds a publication binding grandchild@2.0.0:
// nothing of the caller, the child or either grandchild runs. Once the caller is
// published again, a trigger of it runs the child and grandchild@2.0.0.
func TestCalledWorkflow_TriggerFireAfterTheChildBindsANewerGrandchild(t *testing.T) {
	t.Parallel()
	for name, rebind := range childRebinds() {
		t.Run(name, func(t *testing.T) {
			f := newTriggerFireFixture(t)
			composeAsTheController(f.engine, f.server, f.server.workflowHandler)
			cs := f.server.workflowHandler.configStore
			callee := newSharePublisher(t, f.server, tsMSPA, calleePublisher)
			publishCallingChain(t, f.server, cs, callee, tsMSPA)
			f.publishVersion(t, callingFixtureVersion("1.0.0", false))
			setWorkflowPerms(t, cs, tsMSPA, storedWorkflow(t, cs, tsMSPA, tsWF, "1.0.0"), permWfExecute)
			bound := storedWorkflow(t, cs, tsMSPA, tsWF, "1.0.0").Publication.WorkflowBindings
			require.Len(t, bound, 1)
			require.NotEmpty(t, bound[0].BindingsHash, "the caller fixes what the child calls")
			alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
			require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("bound", "1.0.0", nil)))

			publishNewerGrandchild(t, f.server, cs, callee, tsMSPA)
			rebind(t, f.server, cs, callee, tsMSPA)
			reason, _ := f.scheduledFire(t, "bound")
			assert.Equal(t, trigger.FireReasonVersionNotVerified, reason)
			reason, _ = f.fire(t, alice, "bound", nil)
			assert.Equal(t, trigger.FireReasonVersionNotVerified, reason)
			assert.Empty(t, runsIn(t, f.engine, tsMSPA, tsWF), "the caller does not run")
			assert.Empty(t, runsIn(t, f.engine, tsMSPA, "child"), "the child does not run")
			assert.Empty(t, runsIn(t, f.engine, tsMSPA, "grandchild"), "no grandchild runs")

			f.publishVersion(t, callingFixtureVersion("1.0.0", false))
			require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("published-again", "1.0.0", nil)))
			reason, exec := f.fire(t, alice, "published-again", nil)
			require.Empty(t, reason)
			assert.Equal(t, workflow.StatusCompleted, waitDone(t, f.engine, exec.ID).GetStatus())
			assertBoundChildRuns(t, awaitChildren(t, f.engine, tsMSPA, "grandchild", 1), "newer-grandchild-step", "2.0.0")
		})
	}
}

// TestCalledWorkflow_PersonsRunAfterTheChildBindsANewerGrandchild: a person's run of a
// published caller is refused 409 WORKFLOW_PUBLICATION_NOT_VERIFIED once the child it
// binds holds a publication that binds a newer grandchild; nothing starts. Once the
// caller is published again, the run calls the child and grandchild@2.0.0.
func TestCalledWorkflow_PersonsRunAfterTheChildBindsANewerGrandchild(t *testing.T) {
	t.Parallel()
	for name, rebind := range childRebinds() {
		for runName, rc := range manualRunCases() {
			t.Run(name+"/"+runName, func(t *testing.T) {
				f := newShareFixture(t)
				callee := newSharePublisher(t, f.srv, mrMSP, "callee-publisher-msp")
				publishCallingChain(t, f.srv, f.cs, callee, mrMSP)
				f.store(t, mrMSP, "report", "1.0.0", delayStep("report-step", time.Millisecond), callStep("call-child", "child"))
				f.publish(t, mrMSP, "report", "1.0.0")
				setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, "report", "1.0.0"), permWfExecute)

				publishNewerGrandchild(t, f.srv, f.cs, callee, mrMSP)
				rebind(t, f.srv, f.cs, callee, mrMSP)
				started := f.executionsIn(t, rc.runTenant)
				rec := f.do(t, http.MethodPost, rc.path, rc.caller, []byte("{}"))
				require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
				assert.Equal(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"])
				assert.Equal(t, started, f.executionsIn(t, rc.runTenant), "nothing starts")

				f.publish(t, mrMSP, "report", "1.0.0")
				ex := f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
				require.Equal(t, workflow.StatusCompleted, ex.GetStatus(), ex.GetError())
				assertBoundChildRuns(t, awaitChildren(t, f.engine, rc.runTenant, "grandchild", 1), "newer-grandchild-step", "2.0.0")
			})
		}
	}
}
