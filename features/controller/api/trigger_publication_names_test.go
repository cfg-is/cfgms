// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestTriggerAnswers_OneRuleForCalledWorkflowNames: the list and the read of a trigger
// name the called workflows, in pinned_publication and last_fire.publication, only for
// a caller that may read them: a script on the relay whose run's authority may not list
// workflows gets the reason without names. The stored record keeps the names, and no
// answer carries the fire history.
func TestTriggerAnswers_OneRuleForCalledWorkflowNames(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	composeAsTheController(f.engine, f.server, f.server.workflowHandler)
	legacy := newSharePublisher(t, f.server, tsMSPA, "ts-legacy-publisher")
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), namedVersion("child", delayStep("child-step", time.Millisecond))))
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), callingFixtureVersion("1.0.0", false)))
	legacyPublishIn(t, f.pub.store, legacy, tsMSPA, tsWF, "1.0.0")
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	reader := f.person(t, "ts-reader", tsMSPA, false, append([]string{workflowListPermission}, setupPerms...)...)
	f.storeRaw(t, "old", `,"owner":"`+alice.ID+`","workflow_version":"1.0.0","workflow_hash":"`+f.pinnedHash(t, "1.0.0")+`"`)
	reason, _ := f.scheduledFire(t, "old")
	require.Equal(t, trigger.FireReasonCallsOtherWorkflows, reason)

	relayOf := func(p *Principal) *Principal {
		relay := relayAs(tsMSPA, business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID, StartedAt: time.Now().UTC()})
		relay.Permissions = setupPerms
		return relay
	}
	type answered struct {
		PinnedPublication *workflow.PublicationState `json:"pinned_publication"`
		LastFire          struct {
			Publication *workflow.PublicationState `json:"publication"`
		} `json:"last_fire"`
	}
	read := func(t *testing.T, p *Principal) (list, one answered, bodies string) {
		t.Helper()
		rec := f.doTrigger(t, p, http.MethodGet, "/api/v1/triggers", nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var listed struct {
			Triggers []answered `json:"triggers"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
		require.Len(t, listed.Triggers, 1)
		bodies = rec.Body.String()
		rec = f.doTrigger(t, p, http.MethodGet, "/api/v1/triggers/old", nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &one))
		return listed.Triggers[0], one, bodies + rec.Body.String()
	}
	named := func(t *testing.T, p *Principal) {
		t.Helper()
		list, one, bodies := read(t, p)
		for _, got := range []*workflow.PublicationState{list.PinnedPublication, list.LastFire.Publication, one.PinnedPublication, one.LastFire.Publication} {
			require.NotNil(t, got)
			assert.Equal(t, []workflow.CalledVersion{{Name: "child"}}, got.PublishFirst)
			assert.Contains(t, got.Message, "Publish child first")
		}
		assert.NotContains(t, bodies, "recent_fires")
	}

	named(t, alice)

	list, one, bodies := read(t, relayOf(alice))
	for _, got := range []*workflow.PublicationState{list.PinnedPublication, list.LastFire.Publication, one.PinnedPublication, one.LastFire.Publication} {
		require.NotNil(t, got)
		assert.Equal(t, workflow.PublicationReasonCallsNotBound, got.Reason)
		assert.Empty(t, got.PublishFirst)
		assert.NotEmpty(t, got.Message)
	}
	assert.NotContains(t, bodies, "child")

	named(t, relayOf(reader))
	named(t, alice)
	record, err := f.ts.GetTrigger(context.Background(), "old")
	require.NoError(t, err)
	assert.Contains(t, string(record.ConfigPayload), "Publish child first")

	// The answers of a create, update and claim are for a person only: a relay caller
	// is refused before there is a trigger to answer.
	rec := f.doTrigger(t, relayOf(alice), http.MethodPost, "/api/v1/triggers/old/claim", map[string]string{"workflow_version": "1.0.0"})
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "not_a_person", decodeMap(t, rec)["code"])
}

// TestTriggerAnswers_ErrorDetailFollowsTheNameRule: a run's error_detail names steps, so
// the list and the read carry it only for a caller that may be named the called
// workflows. The reason stays, and the stored record keeps the detail.
func TestTriggerAnswers_ErrorDetailFollowsTheNameRule(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	vw := publishTestWorkflow("1.0.0")
	vw.Steps = []workflow.Step{{Name: "tell-payroll", Type: workflow.StepTypeNotify}}
	f.publishVersion(t, vw)
	setWorkflowPerms(t, f.server.workflowHandler.configStore, tsMSPA,
		storedWorkflow(t, f.server.workflowHandler.configStore, tsMSPA, tsWF, "1.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	reader := f.person(t, "ts-reader", tsMSPA, false, append([]string{workflowListPermission}, setupPerms...)...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("deny", "1.0.0", nil)))
	_, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: "deny"}, nil)
	require.ErrorIs(t, err, workflow.ErrStepNotPermitted)

	relayOf := func(p *Principal) *Principal {
		relay := relayAs(tsMSPA, business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID, StartedAt: time.Now().UTC()})
		relay.Permissions = setupPerms
		return relay
	}
	bodies := func(p *Principal) []string {
		t.Helper()
		var out []string
		for _, path := range []string{"/api/v1/triggers", "/api/v1/triggers/deny"} {
			rec := f.doTrigger(t, p, http.MethodGet, path, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), `"error_reason":"`+trigger.FireReasonStepNotPermitted+`"`)
			out = append(out, rec.Body.String())
		}
		return out
	}
	for _, body := range bodies(relayOf(alice)) {
		assert.NotContains(t, body, "error_detail")
		assert.NotContains(t, body, "tell-payroll")
		assert.Contains(t, body, `"execution_id"`)
	}
	for _, p := range []*Principal{relayOf(reader), alice} {
		for _, body := range bodies(p) {
			assert.Contains(t, body, `"error_detail":"step \"tell-payroll\"`)
		}
	}
	// A run now that does not start follows the same rule in its error.
	runNow := func(p *Principal) string {
		t.Helper()
		rec := f.doTrigger(t, p, http.MethodPost, "/api/v1/triggers/deny/execute", map[string]string{})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), `"status":"failed"`)
		return rec.Body.String()
	}
	unnamed := runNow(relayOf(alice))
	assert.NotContains(t, unnamed, "tell-payroll")
	assert.Contains(t, unnamed, `"error":"`+trigger.FireReasonStepNotPermitted+`"`)
	for _, p := range []*Principal{relayOf(reader), alice} {
		assert.Contains(t, runNow(p), "tell-payroll")
	}
	record, err := f.ts.GetTrigger(context.Background(), "deny")
	require.NoError(t, err)
	assert.Contains(t, string(record.ConfigPayload), "tell-payroll")
}
