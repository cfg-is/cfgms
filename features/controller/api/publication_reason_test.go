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
)

// A refused published version says why and which called workflow to publish first
// (Epic #6490): the refusal of a person's run, a grant start, a trigger's fire and run
// now, and the workflow and trigger lists carry a publication state. The called
// workflows are named only to a caller that acts in the tenant that holds the version;
// a client of a share is never told why the owner's version failed. These tests use the
// real server, stores, engine and audit manager, versions published through the real
// publish ceremony, and publications in the format made before publications bound the
// workflows they call, signed by a real passkey without bindings (legacyPublishIn).

// publicationOf decodes the "publication" field of a refusal body, or nil.
func publicationOf(t *testing.T, body []byte) *workflow.PublicationState {
	t.Helper()
	var out struct {
		Publication *workflow.PublicationState `json:"publication"`
	}
	require.NoError(t, json.Unmarshal(body, &out), string(body))
	return out.Publication
}

// legacyChainFixture is the share fixture's MSP tenant holding leaf@1.0.0 (published),
// middle@1.0.0 calling leaf and report@1.0.0 calling middle, both published in the format
// made before publications bound the workflows they call.
func legacyChainFixture(t *testing.T) *shareFixture {
	t.Helper()
	f := newShareFixture(t)
	f.store(t, mrMSP, "leaf", "1.0.0", delayStep("leaf-step", time.Millisecond))
	f.publish(t, mrMSP, "leaf", "1.0.0")
	f.store(t, mrMSP, "middle", "1.0.0", publishCallStep("leaf"))
	f.legacyPublish(t, mrMSP, "middle", "1.0.0")
	f.store(t, mrMSP, "report", "1.0.0", publishCallStep("middle"))
	f.legacyPublish(t, mrMSP, "report", "1.0.0")
	return f
}

// TestPublicationReason_ManualRunOfAnOldFormatCaller: a person's run of a calling version
// published before publications bound the workflows they call is refused 409
// WORKFLOW_PUBLICATION_NOT_VERIFIED; in the tenant that holds it the answer says why and
// names middle (no version of it verifies) as the workflow to publish first, and its
// "error" is that sentence. A run an MSP operator targets at a client tenant gets the
// reason without names. The audit records version_not_verified as before.
func TestPublicationReason_ManualRunOfAnOldFormatCaller(t *testing.T) {
	t.Parallel()
	f := legacyChainFixture(t)

	rec := f.do(t, http.MethodPost, "/workflows/report/execute", shareClient("tech", mrMSP), []byte("{}"))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	body := decodeMap(t, rec)
	assert.Equal(t, errCodePublicationNotVerified, body["code"])
	got := publicationOf(t, rec.Body.Bytes())
	require.NotNil(t, got)
	assert.Equal(t, workflow.PublicationReasonCallsNotBound, got.Reason)
	assert.Equal(t, []workflow.CalledVersion{{Name: "middle"}}, got.PublishFirst)
	assert.Equal(t, got.Message, body["error"])
	assert.Contains(t, got.Message, "does not bind the workflows it calls")
	assert.Contains(t, got.Message, "Publish middle first")
	denied := f.runAudit(t, mrMSP)
	require.Len(t, denied, 1)
	assert.Equal(t, trigger.FireReasonVersionNotVerified, denied[0].Details["reason"], "audited as before")

	rec = f.do(t, http.MethodPost, "/workflows/report/execute?tenant="+mrClient1, mrOperator("op", mrMSP), []byte("{}"))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	got = publicationOf(t, rec.Body.Bytes())
	require.NotNil(t, got)
	assert.Equal(t, workflow.PublicationReasonCallsNotBound, got.Reason)
	assert.Empty(t, got.PublishFirst, "the run acts in another tenant than the one that holds the version")
	assert.NotContains(t, rec.Body.String(), "middle")
	assert.NotContains(t, rec.Body.String(), "leaf")
}

// TestPublicationReason_SharedRunNamesNothing: once a workflow a shared version calls
// stops being the content bound, the owner's own run is told which called workflow and
// version to publish, and a client running it through the share gets
// SHARED_VERSION_NOT_VERIFIED with no publication state and no name.
func TestPublicationReason_SharedRunNamesNothing(t *testing.T) {
	t.Parallel()
	f := newShareFixture(t)
	f.store(t, mrMSP, "child", "1.0.0", delayStep("child-step", time.Millisecond))
	f.publish(t, mrMSP, "child", "1.0.0")
	f.publishAndShare(t, mrMSP, "report", "1.0.0", publishCallStep("child"))
	ws := workflow.NewWorkflowStore(f.cs, mrMSP)
	child, err := ws.GetWorkflow(context.Background(), "child", workflow.SemanticVersion{Major: 1})
	require.NoError(t, err)
	child.Steps = []workflow.Step{delayStep("swapped", time.Millisecond)}
	require.NoError(t, ws.StoreWorkflow(context.Background(), child))

	rec := f.do(t, http.MethodPost, "/workflows/report/execute", shareClient("tech", mrMSP), []byte("{}"))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	got := publicationOf(t, rec.Body.Bytes())
	require.NotNil(t, got)
	assert.Equal(t, workflow.PublicationReasonCalledNotVerified, got.Reason)
	assert.Equal(t, &workflow.CalledVersion{Name: "child", Version: "1.0.0"}, got.Called)
	assert.Equal(t, []workflow.CalledVersion{{Name: "child", Version: "1.0.0"}}, got.PublishFirst)

	rec = f.do(t, http.MethodPost, "/workflows/report/execute", shareClient("client-user", mrClient1), []byte("{}"))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodeSharedVersionNotVerified, decodeMap(t, rec)["code"])
	assert.Nil(t, publicationOf(t, rec.Body.Bytes()))
	assert.NotContains(t, rec.Body.String(), "child")
}

// TestPublicationReason_WorkflowListShowsEveryAffectedVersion: the workflow list carries
// publication_state on each published entry: verifies for leaf, calls_not_bound naming
// middle for report, calls_not_bound with nothing to publish first for middle. An
// unpublished entry has none. A targeted list of a client tenant shows the MSP's entries
// without names.
func TestPublicationReason_WorkflowListShowsEveryAffectedVersion(t *testing.T) {
	t.Parallel()
	f := legacyChainFixture(t)
	f.store(t, mrMSP, "draft", "1.0.0", delayStep("draft-step", time.Millisecond))

	stateOf := func(entry map[string]interface{}) *workflow.PublicationState {
		raw, ok := entry["publication_state"]
		if !ok {
			return nil
		}
		b, err := json.Marshal(raw)
		require.NoError(t, err)
		var s workflow.PublicationState
		require.NoError(t, json.Unmarshal(b, &s))
		return &s
	}
	items := listed(t, f.do(t, http.MethodGet, "/workflows", shareClient("tech", mrMSP), nil))
	assert.Equal(t, &workflow.PublicationState{Verifies: true}, stateOf(items["/leaf"]))
	report := stateOf(items["/report"])
	require.NotNil(t, report)
	assert.False(t, report.Verifies)
	assert.Equal(t, workflow.PublicationReasonCallsNotBound, report.Reason)
	assert.Equal(t, []workflow.CalledVersion{{Name: "middle"}}, report.PublishFirst)
	middle := stateOf(items["/middle"])
	require.NotNil(t, middle)
	assert.Equal(t, workflow.PublicationReasonCallsNotBound, middle.Reason)
	assert.Empty(t, middle.PublishFirst, "leaf verifies: middle is published again")
	assert.Nil(t, stateOf(items["/draft"]), "an unpublished version has no state")

	items = listed(t, f.do(t, http.MethodGet, "/workflows?tenant="+mrClient1, mrOperator("op", mrMSP), nil))
	inherited := stateOf(items[mrMSP+"/report"])
	require.NotNil(t, inherited)
	assert.Equal(t, workflow.PublicationReasonCallsNotBound, inherited.Reason)
	assert.Empty(t, inherited.PublishFirst)
	assert.NotContains(t, inherited.Message, "middle")
}

// TestPublicationReason_PublishedAgainVerifies: publishing middle, then report, again
// through the ceremony (a version already published is published again) makes both
// verify: the list says so and a run is no longer refused for its publication.
func TestPublicationReason_PublishedAgainVerifies(t *testing.T) {
	t.Parallel()
	f := legacyChainFixture(t)
	f.publish(t, mrMSP, "middle", "1.0.0")
	f.publish(t, mrMSP, "report", "1.0.0")
	items := listed(t, f.do(t, http.MethodGet, "/workflows", shareClient("tech", mrMSP), nil))
	for _, name := range []string{"/middle", "/report"} {
		assert.Equal(t, map[string]interface{}{"verifies": true}, items[name]["publication_state"], name)
	}
	rec := f.do(t, http.MethodPost, "/workflows/report/execute", shareClient("tech", mrMSP), []byte("{}"))
	assert.NotEqual(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"], "the start check passes it: %s", rec.Body.String())
}

// TestPublicationReason_TriggerFireOfAnOldFormatCaller: a trigger pinned to a calling
// version published before publications bound the workflows they call is refused
// calls_other_workflows at a scheduled fire and at a run now; the stored last fire, the
// run-now answer and the trigger list each say why and name child (no version of it
// verifies) as the workflow to publish first. The audit records the reason as before.
func TestPublicationReason_TriggerFireOfAnOldFormatCaller(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	composeAsTheController(f.engine, f.server, f.server.workflowHandler)
	legacy := newSharePublisher(t, f.server, tsMSPA, "ts-legacy-publisher")
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), namedVersion("grandchild", delayStep("grandchild-step", time.Millisecond))))
	f.publishVersion(t, namedVersion("grandchild", delayStep("grandchild-step", time.Millisecond)))
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), namedVersion("child", callStep("call-grandchild", "grandchild"))))
	legacyPublishIn(t, f.pub.store, legacy, tsMSPA, "child", "1.0.0")
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), callingFixtureVersion("1.0.0", false)))
	legacyPublishIn(t, f.pub.store, legacy, tsMSPA, tsWF, "1.0.0")
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	f.storeRaw(t, "old", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q`, alice.ID, f.pinnedHash(t, "1.0.0")))

	assertNamesChild := func(t *testing.T, got *workflow.PublicationState) {
		t.Helper()
		require.NotNil(t, got)
		assert.Equal(t, workflow.PublicationReasonCallsNotBound, got.Reason)
		assert.Equal(t, []workflow.CalledVersion{{Name: "child"}}, got.PublishFirst)
		assert.Contains(t, got.Message, "Publish child first")
	}

	reason, stored := f.scheduledFire(t, "old")
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, reason)
	require.NotNil(t, stored.LastFire)
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, stored.LastFire.Reason)
	assertNamesChild(t, stored.LastFire.Publication)

	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers/old/execute", nil)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, decodeMap(t, rec)["code"])
	assertNamesChild(t, publicationOf(t, rec.Body.Bytes()))

	// A run now a script asks through the relay names child only when the person whose
	// run it belongs to may list workflows in the trigger's tenant; the fire's record
	// keeps the names either way.
	reader := f.person(t, "ts-reader", tsMSPA, false, append([]string{workflowListPermission}, setupPerms...)...)
	relayOf := func(p *Principal) *Principal {
		relay := relayAs(tsMSPA, business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID, StartedAt: time.Now().UTC()})
		relay.Permissions = setupPerms
		return relay
	}
	rec = f.doTrigger(t, relayOf(alice), http.MethodPost, "/api/v1/triggers/old/execute", nil)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, decodeMap(t, rec)["code"])
	stripped := publicationOf(t, rec.Body.Bytes())
	require.NotNil(t, stripped)
	assert.Equal(t, workflow.PublicationReasonCallsNotBound, stripped.Reason)
	assert.Empty(t, stripped.PublishFirst)
	assert.NotContains(t, rec.Body.String(), "child")
	_, stored = f.scheduledFire(t, "old")
	assertNamesChild(t, stored.LastFire.Publication)

	rec = f.doTrigger(t, relayOf(reader), http.MethodPost, "/api/v1/triggers/old/execute", nil)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assertNamesChild(t, publicationOf(t, rec.Body.Bytes()))

	rec = f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list struct {
		Triggers []struct {
			ID                string                     `json:"id"`
			PinnedPublication *workflow.PublicationState `json:"pinned_publication"`
		} `json:"triggers"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list.Triggers, 1)
	assertNamesChild(t, list.Triggers[0].PinnedPublication)

	audits := f.triggerFireAudits(t, tsMSPA)
	require.NotEmpty(t, audits)
	for _, e := range audits {
		assert.Equal(t, business.AuditResultDenied, e.Result)
		assert.Equal(t, trigger.FireReasonCallsOtherWorkflows, e.Details["reason"], "audited as before")
	}
}

// TestPublicationReason_TriggerListOfAVerifyingPin: an enabled trigger pinned to a
// version that verifies says so in the list.
func TestPublicationReason_TriggerListOfAVerifyingPin(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("ok", "1.0.0", nil)))
	rec := f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"pinned_publication":{"verifies":true}`)
}

// TestPublicationReason_GrantRouteNamesOnlyInTheOwnersTenant: a grant start of a bound
// caller whose bound child is no longer the content bound is refused 409
// WORKFLOW_PUBLICATION_NOT_VERIFIED. The answer's details name child at 1.0.0 only when
// the run acts in the tenant that holds the caller and the grant's creator may list
// workflows there; for a grant whose creator may not, and in a client tenant, they name
// nothing.
func TestPublicationReason_GrantRouteNamesOnlyInTheOwnersTenant(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	composeAsTheController(f.engine, f.srv, f.srv.workflowHandler)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	f.srv.SetWebAuthn(wa)
	p := newSharePublisher(t, f.srv, runMSP, "grant-route-publisher")
	publish := func(vw *workflow.VersionedWorkflow) {
		f.putWorkflow(t, runMSP, vw)
		ceremonyPublish(t, f.srv, p, runMSP, vw.Name, vw.SemanticVersion.String())
	}
	publish(versionedWorkflow(t, "child", "1.0.0", nil, delayStep("child-step", time.Millisecond)))
	publish(versionedWorkflow(t, wfRunName, "1.0.0", nil, callStep("call-child", "child")))
	ws := workflow.NewWorkflowStore(f.raw, runMSP)
	child, err := ws.GetWorkflow(context.Background(), "child", workflow.SemanticVersion{Major: 1})
	require.NoError(t, err)
	child.Steps = []workflow.Step{delayStep("swapped", time.Millisecond)}
	require.NoError(t, ws.StoreWorkflow(context.Background(), child))

	// grantBy is a grant on the MSP tenant created by a new account of the MSP tenant
	// holding perms.
	grantBy := func(username string, perms ...string) string {
		rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: username, TenantID: runMSP, Permissions: perms})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		_, cred, err := f.store.Create(context.Background(), runMSP, "deploy-"+username, testAccountID(t, f.srv, username), grantEnd(24*time.Hour))
		require.NoError(t, err)
		return cred
	}
	reader := grantBy("grant-reader", workflowListPermission)
	nonReader := grantBy("grant-non-reader", "workflow:read")

	details := func(rec *httptest.ResponseRecorder) (string, *workflow.PublicationState) {
		var refusal struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
				Details struct {
					Publication *workflow.PublicationState `json:"publication"`
				} `json:"details"`
			} `json:"error"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refusal), rec.Body.String())
		assert.Equal(t, errCodePublicationNotVerified, refusal.Error.Code)
		return refusal.Error.Message, refusal.Error.Details.Publication
	}
	unnamed := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		message, got := details(rec)
		require.NotNil(t, got)
		assert.Equal(t, workflow.PublicationReasonCalledNotVerified, got.Reason)
		assert.Nil(t, got.Called)
		assert.Empty(t, got.PublishFirst)
		assert.NotContains(t, message, "child")
	}

	start := func(cred, tenantID, ref string) *httptest.ResponseRecorder {
		return f.do(http.MethodPost, f.workflowPath(f.beginOK(t, cred, tenantID, ref), wfRunName), cred, map[string]any{"version": "1.0.0"})
	}
	rec := start(reader, runMSP, "own")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	message, got := details(rec)
	require.NotNil(t, got)
	assert.Equal(t, workflow.PublicationReasonCalledNotVerified, got.Reason)
	assert.Equal(t, &workflow.CalledVersion{Name: "child", Version: "1.0.0"}, got.Called)
	assert.Equal(t, got.Message, message)

	unnamed(start(nonReader, runMSP, "own-non-reader"))
	unnamed(start(f.cred, runMSP, "own-no-account"))
	unnamed(start(reader, runClient1, "client"))
}

// TestPublicationAnswer_Visibility: a run through a share is never told a state, even
// when its run tenant holds the version; a caller in the holding tenant gets the names;
// any other caller the reason alone.
func TestPublicationAnswer_Visibility(t *testing.T) {
	state := &workflow.PublicationState{
		Reason:       workflow.PublicationReasonCalledNotVerified,
		Called:       &workflow.CalledVersion{Name: "child", Version: "1.0.0"},
		PublishFirst: []workflow.CalledVersion{{Name: "child", Version: "1.0.0"}},
		Message:      "names child",
	}
	assert.Nil(t, publicationAnswer(state, true, true))
	assert.Nil(t, publicationAnswer(state, true, false))
	assert.Nil(t, publicationAnswer(nil, false, true))
	assert.Same(t, state, publicationAnswer(state, false, true))
	other := publicationAnswer(state, false, false)
	require.NotNil(t, other)
	assert.Equal(t, workflow.PublicationReasonCalledNotVerified, other.Reason)
	assert.Nil(t, other.Called)
	assert.Empty(t, other.PublishFirst)
	assert.NotContains(t, other.Message, "child")
}

// TestPublicationReason_ListStateIsNotAStartDecision: the list keeps a state for
// workflow.PublicationStateTTL, so a bound child changed since the last list still shows
// its caller as verifying there; a start of the caller is refused all the same, because
// the start check verifies again and never reads the kept state.
func TestPublicationReason_ListStateIsNotAStartDecision(t *testing.T) {
	t.Parallel()
	f := newShareFixture(t)
	f.store(t, mrMSP, "child", "1.0.0", delayStep("child-step", time.Millisecond))
	f.publish(t, mrMSP, "child", "1.0.0")
	f.store(t, mrMSP, "report", "1.0.0", publishCallStep("child"))
	f.publish(t, mrMSP, "report", "1.0.0")
	verifies := map[string]interface{}{"verifies": true}
	items := listed(t, f.do(t, http.MethodGet, "/workflows", shareClient("tech", mrMSP), nil))
	require.Equal(t, verifies, items["/report"]["publication_state"])

	ws := workflow.NewWorkflowStore(f.cs, mrMSP)
	child, err := ws.GetWorkflow(context.Background(), "child", workflow.SemanticVersion{Major: 1})
	require.NoError(t, err)
	child.Steps = []workflow.Step{delayStep("swapped", time.Millisecond)}
	require.NoError(t, ws.StoreWorkflow(context.Background(), child))

	items = listed(t, f.do(t, http.MethodGet, "/workflows", shareClient("tech", mrMSP), nil))
	assert.Equal(t, verifies, items["/report"]["publication_state"], "the kept state is shown until it expires")
	assert.NotEqual(t, verifies, items["/child"]["publication_state"], "the changed child is a new key")

	rec := f.do(t, http.MethodPost, "/workflows/report/execute", shareClient("tech", mrMSP), []byte("{}"))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"])
	got := publicationOf(t, rec.Body.Bytes())
	require.NotNil(t, got)
	assert.Equal(t, workflow.PublicationReasonCalledNotVerified, got.Reason)
}
