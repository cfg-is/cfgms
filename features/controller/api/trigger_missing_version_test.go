// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// markedTrigger is what a list entry or a read by ID says about a trigger that does not run.
type markedTrigger struct {
	ID           string                `json:"id"`
	Status       trigger.TriggerStatus `json:"status"`
	Attention    []string              `json:"attention"`
	StatusReason string                `json:"status_reason"`
}

// listMarked is GET /api/v1/triggers as p, with the attention filter when it is set.
func (f *triggerSetupFixture) listMarked(t *testing.T, p *Principal, query url.Values) []markedTrigger {
	t.Helper()
	rec := f.doTrigger(t, p, http.MethodGet, "/api/v1/triggers?"+query.Encode(), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out struct {
		Triggers []markedTrigger `json:"triggers"`
		Count    int             `json:"count"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	assert.Equal(t, len(out.Triggers), out.Count)
	return out.Triggers
}

func (f *triggerSetupFixture) readMarked(t *testing.T, p *Principal, id string) markedTrigger {
	t.Helper()
	rec := f.doTrigger(t, p, http.MethodGet, "/api/v1/triggers/"+id, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out markedTrigger
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// stoppingSchedule is a daily schedule of tsWF at version that its error_handling stops
// after the first failed start.
func stoppingSchedule(id, version string) *trigger.Trigger {
	tr := setupTrigger(id, version, nil)
	tr.Type = trigger.TriggerTypeSchedule
	tr.Schedule = &trigger.ScheduleConfig{CronExpression: "0 2 * * *", Timezone: "UTC", Enabled: true}
	tr.ErrorHandling = &trigger.TriggerErrorHandling{OnError: trigger.TriggerErrorActionPause}
	return tr
}

func attention(v string) url.Values { return url.Values{"attention": {v}} }

// An enabled trigger whose pinned version is deleted is marked before it fires, whether the
// workflow is gone or only that version. It is not disabled, a scheduled fire starts nothing
// and records why, the mark stays when error_handling then stops the schedule, and it goes
// when the same version is back.
func TestTriggerMissingVersion_IsMarkedUntilItIsBack(t *testing.T) {
	t.Parallel()
	for name, others := range map[string][]string{"the workflow is deleted": nil, "only the version is deleted": {"2.0.0"}} {
		t.Run(name, func(t *testing.T) {
			f := newTriggerFireFixture(t)
			f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
			for _, v := range others {
				f.publishVersion(t, delayVersion(v, "other-step"))
			}
			alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
			ctxA := ctxFor(alice, tsMSPA)
			require.NoError(t, f.mgr.CreateTrigger(ctxA, stoppingSchedule("gone", "1.0.0")))
			require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("off", "1.0.0", nil)))
			require.NoError(t, f.mgr.DisableTrigger(ctxA, "off"))
			assert.Empty(t, f.listMarked(t, alice, attention(trigger.AttentionAny)))

			version := workflow.SemanticVersion{Major: 1}
			kept, err := f.pub.store.GetWorkflow(context.Background(), tsWF, version)
			require.NoError(t, err)
			require.NoError(t, f.pub.store.DeleteWorkflow(context.Background(), tsWF, version))

			one := f.readMarked(t, alice, "gone")
			assert.Equal(t, trigger.TriggerStatusActive, one.Status, "the controller does not disable it")
			assert.Equal(t, []string{trigger.AttentionCannotRun}, one.Attention)
			assert.Contains(t, one.StatusReason, "version 1.0.0 of workflow "+tsWF+" was not found")
			assert.Empty(t, f.readMarked(t, alice, "off").Attention, "a disabled trigger does not fire")
			for _, want := range []string{trigger.AttentionCannotRun, trigger.AttentionAny} {
				assert.Equal(t, []markedTrigger{one}, f.listMarked(t, alice, attention(want)), want)
			}
			assert.Empty(t, f.listMarked(t, alice, attention(trigger.AttentionStopped)))
			assert.Len(t, f.listMarked(t, alice, nil), 2)

			reason, fired := f.scheduledFire(t, "gone")
			assert.Equal(t, trigger.FireReasonVersionNotFound, reason)
			require.NotNil(t, fired.LastFire)
			assert.Equal(t, trigger.FireOutcomeRefused, fired.LastFire.Outcome)
			assert.Equal(t, trigger.FireReasonVersionNotFound, fired.LastFire.Reason)
			assert.Empty(t, fired.LastFire.Runs, "no run was started")
			assert.Nil(t, fired.Stopped)
			both := f.readMarked(t, alice, "gone")
			assert.Equal(t, []string{trigger.AttentionStopped, trigger.AttentionCannotRun}, both.Attention)
			assert.Contains(t, both.StatusReason, "error_handling stopped the schedule")
			assert.Contains(t, both.StatusReason, ". Also, "+one.StatusReason)
			for _, want := range both.Attention {
				assert.Equal(t, []markedTrigger{both}, f.listMarked(t, alice, attention(want)), want)
			}

			require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), kept))
			assert.Equal(t, []string{trigger.AttentionStopped}, f.readMarked(t, alice, "gone").Attention,
				"only a person starts the schedule again")
			require.NoError(t, f.mgr.DisableTrigger(ctxA, "gone"))
			require.NoError(t, f.mgr.EnableTrigger(ctxA, "gone"))
			assert.Empty(t, f.readMarked(t, alice, "gone").Attention)
			assert.Empty(t, f.listMarked(t, alice, attention(trigger.AttentionAny)))
			reason, _ = f.scheduledFire(t, "gone")
			assert.Empty(t, reason, "it runs again")
		})
	}
}

// The page is cut after the filter, so a limit never hides a marked trigger behind others.
func TestTriggerMissingVersion_PageIsCutAfterTheFilter(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	f.publishVersion(t, delayVersion("2.0.0", "v2-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	for id, version := range map[string]string{"a": "1.0.0", "b": "1.0.0", "c": "2.0.0", "d": "2.0.0", "e": "2.0.0"} {
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger(id, version, nil)))
	}
	require.NoError(t, f.pub.store.DeleteWorkflow(context.Background(), tsWF, workflow.SemanticVersion{Major: 1}))
	query := attention(trigger.AttentionCannotRun)
	query.Set("limit", "2")
	marked := f.listMarked(t, alice, query)
	require.Len(t, marked, 2)
	assert.Equal(t, []string{"a", "b"}, []string{marked[0].ID, marked[1].ID}, "in one order for every page")
	query.Set("offset", "1")
	assert.Equal(t, marked[1:], f.listMarked(t, alice, query))
	query.Set("offset", "2")
	assert.Empty(t, f.listMarked(t, alice, query))
}

// any lists each trigger that shows something to look at, also one whose pinned version is
// stored and not published, which has no marker. The page is cut after the filter.
func TestTriggerAttentionAny_ListsAPinnedVersionThatIsNotPublished(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	f.publishVersion(t, delayVersion("2.0.0", "v2-step"))
	f.publishVersion(t, delayVersion("3.0.0", "v3-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctxA := ctxFor(alice, tsMSPA)
	for id, version := range map[string]string{"a-fine": "2.0.0", "b-open": "1.0.0", "c-fine": "2.0.0", "d-gone": "3.0.0", "e-open": "1.0.0", "f-off": "1.0.0"} {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger(id, version, nil)))
	}
	require.NoError(t, f.mgr.DisableTrigger(ctxA, "f-off"))
	f.seedUnpublished(t, "1.0.0")
	require.NoError(t, f.pub.store.DeleteWorkflow(context.Background(), tsWF, workflow.SemanticVersion{Major: 3}))

	ids := func(query url.Values) []string {
		out := []string{}
		for _, tr := range f.listMarked(t, alice, query) {
			out = append(out, tr.ID)
		}
		return out
	}
	assert.Equal(t, []string{"b-open", "d-gone", "e-open"}, ids(attention(trigger.AttentionAny)))
	assert.Equal(t, []string{"d-gone"}, ids(attention(trigger.AttentionCannotRun)))
	assert.Empty(t, f.readMarked(t, alice, "b-open").Attention)
	for offset, want := range map[string][]string{"0": {"b-open", "d-gone"}, "2": {"e-open"}, "3": {}} {
		query := attention(trigger.AttentionAny)
		query.Set("limit", "2")
		query.Set("offset", offset)
		assert.Equal(t, want, ids(query), "offset %s", offset)
	}
}

// A store that cannot be read says nothing about the version: the trigger is not marked, a
// fire is refused because the check could not be made, and nothing is stopped.
func TestTriggerMissingVersion_AFailedReadIsNotMissing(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), stoppingSchedule("kept", "1.0.0")))
	h := f.server.workflowHandler
	working := h.configStore
	h.configStore = workflowReadFails{ConfigStore: working}

	one := f.readMarked(t, alice, "kept")
	assert.Empty(t, one.Attention)
	assert.Empty(t, one.StatusReason)
	assert.Empty(t, f.listMarked(t, alice, attention(trigger.AttentionAny)))
	reason, fired := f.scheduledFire(t, "kept")
	assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	assert.Nil(t, fired.Stopped)
	assert.Equal(t, trigger.TriggerStatusActive, fired.Status)
	assert.Nil(t, fired.ScheduleFailures, "error_handling does not stop the schedule for it")
	assert.Empty(t, f.readMarked(t, alice, "kept").Attention)
	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("new", "1.0.0", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "a set-up does not call the version missing either")
	assert.Contains(t, rec.Body.String(), `"code":"`+trigger.FireReasonAuthorizationUnavailable+`"`)

	h.configStore = working
	reason, _ = f.scheduledFire(t, "kept")
	assert.Empty(t, reason)
}

// A stored version that does not decode is not a missing one: for as long as it stays so the
// trigger is not marked, each scheduled fire is refused because the check could not be made,
// and the schedule is not stopped. Setting the trigger to another version ends it.
func TestTriggerMissingVersion_ARecordThatDoesNotDecodeKeepsTheSchedule(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	f.publishVersion(t, delayVersion("2.0.0", "v2-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), stoppingSchedule("kept", "1.0.0")))
	store := f.server.workflowHandler.configStore
	entry, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: tsMSPA, Namespace: workflow.WorkflowNamespace, Name: tsWF, Scope: "1.0.0",
	})
	require.NoError(t, err)
	entry.Data = []byte("name: [")
	require.NoError(t, store.StoreConfig(context.Background(), entry))

	for i := 0; i < 3; i++ {
		reason, fired := f.scheduledFire(t, "kept")
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
		assert.Nil(t, fired.ScheduleFailures)
		assert.Equal(t, trigger.TriggerStatusActive, fired.Status)
		require.NotNil(t, fired.LastFire)
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, fired.LastFire.Reason)
		one := f.readMarked(t, alice, "kept")
		assert.Empty(t, one.Attention)
		assert.Empty(t, one.StatusReason)
	}

	rec := f.doTrigger(t, alice, http.MethodPut, "/api/v1/triggers/kept", stoppingSchedule("kept", "2.0.0"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	reason, _ := f.scheduledFire(t, "kept")
	assert.Empty(t, reason)
}

// workflowReadFails is a real config store whose reads of workflow versions fail.
type workflowReadFails struct{ cfgconfig.ConfigStore }

func (s workflowReadFails) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if key.Namespace == workflow.WorkflowNamespace {
		return readFailingConfigStore(s).GetConfig(ctx, key)
	}
	return s.ConfigStore.GetConfig(ctx, key)
}

// A trigger of a library script is marked when the script version it pins is deleted.
func TestTriggerMissingVersion_ScriptTrigger(t *testing.T) {
	t.Parallel()
	f := newRWTriggers(t)
	tr := f.created(t, map[string]interface{}{
		"name": "nightly-probe", "type": "schedule", "variables": storedInputs(),
		"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
	})
	read := func() markedTrigger {
		rec := f.call(t, f.person, http.MethodGet, "/"+tr.ID, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out markedTrigger
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}
	assert.Empty(t, read().Attention)

	repo, err := f.f.library.ForTenant(publishTenant)
	require.NoError(t, err)
	require.NoError(t, repo.Delete(rwScriptID, "1.0.0"))
	got := read()
	assert.Equal(t, []string{trigger.AttentionCannotRun}, got.Attention)
	assert.Contains(t, got.StatusReason, "version 1.0.0 of script "+rwScriptID+" was not found")
	assert.Equal(t, trigger.FireReasonVersionNotFound, f.fireRefusedFor(t, tr))
	stored, err := f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
	require.NoError(t, err)
	assert.Equal(t, trigger.TriggerStatusActive, stored.Status)
}

// A trigger of a library script says why it finds no version to run when a second library of
// its tenant's chain holds the script id, and a library that cannot be read marks nothing.
func TestTriggerMissingVersion_ScriptTriggerSaysWhy(t *testing.T) {
	t.Parallel()
	schedule := func(f *rwTriggers) *trigger.Trigger {
		return f.created(t, map[string]interface{}{
			"name": "nightly-probe", "type": "schedule", "variables": storedInputs(),
			"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
		})
	}
	pinned := func(f *rwTriggers, tr *trigger.Trigger) trigger.PinnedVersion {
		stored, err := f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
		require.NoError(t, err)
		return f.srv.pinnedVersionFor(context.Background())(stored)
	}
	t.Run("two libraries hold the script", func(t *testing.T) {
		f := newRWTriggers(t)
		tr := schedule(f)
		f.receive(t, "root", "1.0.0", "#!/bin/bash\necho other\n")
		assert.Contains(t, pinned(f, tr).NotFound, "more than one script library")
		assert.Equal(t, trigger.FireReasonVersionNotFound, f.fireRefusedFor(t, tr))
	})
	t.Run("the library cannot be read", func(t *testing.T) {
		f := newRWTriggers(t)
		tr := schedule(f)
		f.srv.SetScriptRepository(nil)
		assert.Empty(t, pinned(f, tr))
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, f.fireRefusedFor(t, tr))
	})
}

// A set-up that pins a workflow name no store can hold is refused as not found, not answered
// as a failure of the store.
func TestTriggerMissingVersion_SetupWithANameNoStoreCanHold(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	for _, name := range []string{"a/b", "a:b", "wf.", "CON", "wf ", strings.Repeat("w", 300)} {
		tr := setupTrigger("new", "1.0.0", nil)
		tr.WorkflowName = name
		rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", tr)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "version_not_found", name)
	}
}

// A publication whose signer's revocation record cannot be read is not one that no longer
// verifies: the fire is refused because the check could not be made, and error_handling does
// not stop the schedule for it.
func TestTriggerMissingVersion_ASignerThatCannotBeReadStopsNothing(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), stoppingSchedule("kept", "1.0.0")))
	vw, err := f.pub.store.GetWorkflow(context.Background(), tsWF, workflow.SemanticVersion{Major: 1})
	require.NoError(t, err)
	signer := vw.Publication.SignerAccountID
	writeRawSetUpRevocation(t, f.server, signer, revocationMetadata(signer, "not a time"))

	reason, fired := f.scheduledFire(t, "kept")
	assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	assert.Nil(t, fired.ScheduleFailures)
	assert.Empty(t, f.readMarked(t, alice, "kept").Attention)
	assert.Len(t, f.listMarked(t, alice, attention(trigger.AttentionAny)), 1, "the list says that it could not be checked")
	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("new", "1.0.0", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
}
