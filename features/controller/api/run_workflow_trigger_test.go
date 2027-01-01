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

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// A schedule or an event trigger of a script's one-step workflow (Epic #6900). The
// trigger is set up through the real create route and set-up check; it pins
// script-run-<id> at the script version (the content hash the published script version
// builds) and stores the run inputs (targets and param_<name>) as its variables. A
// fire derives the workflow from the library again and starts it through the real
// Firer, fire-time check, engine, script step, run manager and queue: one entry per
// targeted device, with the stored parameter values. The event data never sets a run
// input. Nothing is ever stored as a workflow version.

// rwTriggers is the run-workflow fixture with a trigger manager that fires through the
// real fire path and the real trigger routes.
type rwTriggers struct {
	*runWorkflowFixture
	mgr    *trigger.TriggerManagerImpl
	firer  *trigger.Firer
	router *mux.Router
}

func newRWTriggers(t *testing.T) *rwTriggers {
	t.Helper()
	// The fixture builds the tenant tree the set-up and fire-time checks read.
	f := newRunWorkflowFixture(t)
	firer := &trigger.Firer{Authorizer: f.srv, Engine: f.engine, Auditor: f.srv,
		Fanouts: workflow.NewRunFanoutStore(f.cs, nil)}
	mgr := trigger.NewControllerTriggerManager(nil, firerTrigger{f: firer})
	mgr.SetPersistence(pkgtesting.SetupTestStorage(t).GetTriggerStore(), f.srv.secretStore)
	firer.Recorder = mgr
	h := f.srv.workflowHandler
	h.triggerManager = mgr
	h.triggerAPI = trigger.NewAPIHandler(mgr)
	h.SetTenantResolution(f.srv.rootTenantID, f.srv.selectAuthorizedTenant)
	h.SetPermissionCheck(f.srv.requestHoldsPermission)
	f.srv.installTriggerSetup(h)
	router := mux.NewRouter()
	h.RegisterTriggerRoutes(router.PathPrefix("/api/v1/triggers").Subrouter(), allowAllPermFn)
	return &rwTriggers{runWorkflowFixture: f, mgr: mgr, firer: firer, router: router}
}

// create posts a trigger of the one-step workflow as the fixture's person.
func (f *rwTriggers) create(t *testing.T, body map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	return f.createAs(t, f.person, "", body)
}

// createAs posts a trigger of the one-step workflow as p, with query ("" or "?...") on
// the path.
func (f *rwTriggers) createAs(t *testing.T, p *Principal, query string, body map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	body["workflow_name"] = f.name
	if _, ok := body["workflow_version"]; !ok {
		body["workflow_version"] = "1.0.0"
	}
	return f.call(t, p, http.MethodPost, query, body)
}

// call sends body as p to the trigger routes, with path after /api/v1/triggers.
func (f *rwTriggers) call(t *testing.T, p *Principal, method, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(method, "/api/v1/triggers"+path, bytes.NewReader(raw))
	req = withPrincipal(req, p)
	req = req.WithContext(context.WithValue(req.Context(), ctxkeys.UserIDKey, p.ID))
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *rwTriggers) created(t *testing.T, body map[string]interface{}) *trigger.Trigger {
	t.Helper()
	rec := f.create(t, body)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var got trigger.Trigger
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.NotEmpty(t, got.ID)
	return &got
}

// storedInputs are the run inputs a trigger of the fixture's script stores.
func storedInputs() map[string]interface{} {
	return map[string]interface{}{"targets": "all", "param_zone": "eu"}
}

// assertQueuedStored checks one queue entry per fixture device, with the stored zone
// and the device's own DNA-bound site, and none for the device of another tenant.
func (f *rwTriggers) assertQueuedStored(t *testing.T) {
	t.Helper()
	for device, site := range rwDevices {
		var queued []*script.QueuedExecution
		await(t, 10*time.Millisecond, func() bool {
			queued = f.queue.PeekForDevice(device)
			return len(queued) > 0
		}, "a command is queued for "+device)
		require.Len(t, queued, 1, device)
		assert.Equal(t, map[string]string{"site": site, "zone": "eu"}, queued[0].Parameters,
			"the stored literal value and this device's DNA-bound value, never the event's")
		assert.Equal(t, f.name, queued[0].Metadata[script.MetaPinWorkflowID])
		assert.Equal(t, "1.0.0", queued[0].Metadata[script.MetaPinVersion])
	}
	assert.Empty(t, f.queue.PeekForDevice(rwOtherDev))
}

// finishedExec waits for execution id in the fixture tenant to leave running.
func (f *rwTriggers) finishedExec(t *testing.T, id string) *workflow.WorkflowExecution {
	t.Helper()
	var exec *workflow.WorkflowExecution
	await(t, 10*time.Millisecond, func() bool {
		var err error
		exec, err = f.engine.GetExecution(context.Background(), publishTenant, id)
		return err == nil && exec.GetStatus() != workflow.StatusRunning && exec.GetStatus() != workflow.StatusPending
	}, "the execution has left running")
	return exec
}

// 8. A schedule of a published script version fires and runs, and refuses once no
// person's tapped publish of the script version holds.
func TestRunWorkflowTrigger_ScheduleQueuesStoredInputs(t *testing.T) {
	t.Parallel()
	f := newRWTriggers(t)
	tr := f.created(t, map[string]interface{}{
		"name": "nightly-probe", "type": "schedule", "variables": storedInputs(),
		"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
	})
	hash := derivedHash(t, f.libraryVersion(t, publishTenant, "1.0.0"))
	assert.Equal(t, hash, tr.WorkflowHash, "set-up pins the content the published script version builds")
	assert.Equal(t, f.person.ID, tr.Owner)

	// The data a schedule fire carries (scheduler.go), plus keys an event could try.
	data := map[string]interface{}{"trigger_type": "schedule", "trigger_id": tr.ID,
		"targets": "name:" + rwOtherDev, "param_zone": "us", "param_extra": "x"}
	exec, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, data)
	require.NoError(t, err)
	assert.Equal(t, storedInputs(), exec.RunInputs, "the admitted snapshot holds the stored run inputs")
	done := f.finishedExec(t, exec.ID)
	require.Equal(t, workflow.StatusCompleted, done.GetStatus(), done.GetError())
	f.assertQueuedStored(t)
	f.assertNoWorkflowStored(t, publishTenant)

	// The publisher (here also the trigger's owner, who keeps workflow:execute) may no
	// longer publish scripts: the publish still stands (Epic #6490) and the next fire
	// runs; a revocation of what the publisher set up refuses the fire after it, and
	// nothing more is queued.
	f.f.mutateAccount(t, func(a *account) {
		perms := a.Permissions[:0]
		for _, p := range a.Permissions {
			if p != "script:publish" {
				perms = append(perms, p)
			}
		}
		a.Permissions = perms
	})
	exec, err = f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.NoError(t, err, "losing script:publish does not stop the version")
	done = f.finishedExec(t, exec.ID)
	require.Equal(t, workflow.StatusCompleted, done.GetStatus(), done.GetError())
	setUpRevoked, err := f.srv.recordSetUpRevocation(context.Background(), f.person.ID, "admin", time.Now())
	require.NoError(t, err)
	require.False(t, setUpRevoked.IsZero())
	depth := f.queue.GetTotalQueueDepth()
	_, err = f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.Error(t, err)
	fired, err := f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
	require.NoError(t, err)
	require.NotNil(t, fired.LastFire)
	assert.Equal(t, trigger.FireOutcomeRefused, fired.LastFire.Outcome)
	assert.Equal(t, trigger.FireReasonVersionNotVerified, fired.LastFire.Reason)
	assert.Equal(t, depth, f.queue.GetTotalQueueDepth())
}

func TestRunWorkflowTrigger_EventPayloadNeverSetsRunInputs(t *testing.T) {
	t.Parallel()
	f := newRWTriggers(t)
	tr := f.created(t, map[string]interface{}{
		"name": "on-ticket", "type": "webhook", "variables": storedInputs(),
		"webhook": map[string]interface{}{"path": "/hooks/on-ticket", "enabled": true,
			// Even a mapping the owner wrote cannot route the payload into a run input.
			"payload_mapping": map[string]string{"targets": "devices", "param_zone": "zone", "ticket": "ticket"}},
	})
	stored, err := f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
	require.NoError(t, err)
	wh := trigger.NewHTTPWebhookHandler(f.mgr, firerTrigger{f: f.firer})
	require.NoError(t, wh.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, wh.Stop(context.Background())) })
	require.NoError(t, wh.RegisterWebhook(context.Background(), stored))

	payload := []byte(`{"devices":"name:` + rwOtherDev + `","zone":"us","ticket":"T-7"}`)
	_, err = wh.HandleWebhook(context.Background(), tr.ID, payload, map[string]string{"Content-Type": "application/json"})
	require.NoError(t, err)
	f.assertQueuedStored(t)

	var fired *trigger.Trigger
	await(t, 10*time.Millisecond, func() bool {
		fired, err = f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
		return err == nil && fired.LastFire != nil && len(fired.LastFire.ExecutionIDs) == 1
	}, "the trigger has fired one execution")
	done := f.finishedExec(t, fired.LastFire.ExecutionIDs[0])
	require.Equal(t, workflow.StatusCompleted, done.GetStatus(), done.GetError())
	for k, v := range storedInputs() {
		assert.Equal(t, v, done.GetVariables()[k], "the run's %s is the stored value", k)
	}
	assert.Equal(t, "T-7", done.GetVariables()["ticket"], "event data that is not a run input still reaches the run")
}

func TestRunWorkflowTrigger_SetupRefusals(t *testing.T) {
	t.Parallel()
	f := newRWTriggers(t)
	f.receive(t, publishTenant, "1.1.0", "#!/bin/bash\necho received\n")
	sched := func(vars map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"name": "probe", "type": "schedule", "variables": vars,
			"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "enabled": true}}
	}
	reason := func(rec *httptest.ResponseRecorder) string {
		var body struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return body.Code
	}

	received := sched(storedInputs())
	received["workflow_version"] = "1.1.0"
	rec := f.create(t, received)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "version_not_published", reason(rec), "a script version no person published cannot be pinned")

	for name, vars := range map[string]map[string]interface{}{
		"undeclared param": {"targets": "all", "param_bogus": "x"},
		"no targets":       {"param_zone": "eu"},
		"expression value": {"targets": "all", "param_zone": "{{ .secret }}"},
		"non-string value": {"targets": "all", "param_zone": 7},
		"tenant path":      {"targets": publishTenant + "/web-01"},
		"bad selector":     {"targets": "bogus:x"},
		"empty selector":   {"targets": " "},
	} {
		rec := f.create(t, sched(vars))
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "inputs_invalid", reason(rec), name)
	}
	list, err := f.mgr.ListTriggers(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), nil)
	require.NoError(t, err)
	assert.Empty(t, list, "no refused trigger was stored")
}

// fireRefusedFor fires tr once more, checks that the fire was refused with nothing
// queued, and returns the reason the trigger records.
func (f *rwTriggers) fireRefusedFor(t *testing.T, tr *trigger.Trigger) string {
	t.Helper()
	depth := f.queue.GetTotalQueueDepth()
	_, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.Error(t, err)
	fired, err := f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
	require.NoError(t, err)
	require.NotNil(t, fired.LastFire)
	assert.Equal(t, trigger.FireOutcomeRefused, fired.LastFire.Outcome)
	assert.Equal(t, depth, f.queue.GetTotalQueueDepth(), "nothing more was queued")
	return fired.LastFire.Reason
}

// A fire derives the workflow again and refuses it when what it derives is not what
// set-up pinned: content changed under the same script version (published again by a
// person), or another library of the trigger tenant's chain holding the same script id.
func TestRunWorkflowTrigger_FireRefusedWhenTheDerivedContentIsNotThePin(t *testing.T) {
	t.Parallel()
	schedule := func(f *rwTriggers) *trigger.Trigger {
		return f.created(t, map[string]interface{}{
			"name": "nightly-probe", "type": "schedule", "variables": storedInputs(),
			"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
		})
	}
	t.Run("content changed and published again", func(t *testing.T) {
		f := newRWTriggers(t)
		tr := schedule(f)
		repo, err := f.f.library.ForTenant(publishTenant)
		require.NoError(t, err)
		require.NoError(t, repo.Delete(rwScriptID, "1.0.0"))
		f.receive(t, publishTenant, "1.0.0", "#!/bin/bash\necho changed\n")
		f.publishScript(t, "1.0.0", "#!/bin/bash\necho changed\n")
		require.Equal(t, runWorkflowPublished, f.state(t, "1.0.0").State)
		assert.Equal(t, trigger.FireReasonVersionNotVerified, f.fireRefusedFor(t, tr))
	})
	t.Run("an ancestor library holds the same id", func(t *testing.T) {
		f := newRWTriggers(t)
		tr := schedule(f)
		f.receive(t, testRootTenantID, "1.0.0", "#!/bin/bash\necho root copy\n")
		assert.Equal(t, trigger.FireReasonVersionNotFound, f.fireRefusedFor(t, tr))
	})
}

// relayExecute posts a run of the fixture script's one-step workflow at version with the
// stored run inputs to the real execute handler, as a script of a run with origin asks
// it through the relay.
func (f *rwTriggers) relayExecute(t *testing.T, origin business.RunOrigin, version string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(ExecuteWorkflowRequest{Version: version, Inputs: storedInputs()})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/workflows/"+f.name+"/execute", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, relayAs(publishTenant, origin))
	req = mux.SetURLVars(req, map[string]string{"id": f.name})
	rec := httptest.NewRecorder()
	f.srv.workflowHandler.handleExecuteWorkflow(rec, req)
	return rec
}

// TestRunWorkflowTrigger_RunOfATriggerStartsAPublishedScriptRunThroughTheRelay: a script of
// a run of a trigger under no grant starts a published script version's one-step
// workflow through the relay, and it runs; a script version no person published is
// refused 409 VERSION_NOT_PUBLISHED and nothing more is queued. The start check holds the
// relay start to the published script version itself: the one-step workflow of the
// unpublished version is refused version_not_verified, and once what the publisher set
// up is revoked, the published version is refused too.
func TestRunWorkflowTrigger_RunOfATriggerStartsAPublishedScriptRunThroughTheRelay(t *testing.T) {
	t.Parallel()
	f := newRWTriggers(t)
	tr := f.created(t, map[string]interface{}{
		"name": "nightly-probe", "type": "schedule", "variables": storedInputs(),
		"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
	})
	stored, err := f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
	require.NoError(t, err)
	triggerRun := *trigger.RunOrigin(stored, nil, time.Now())

	rec := f.relayExecute(t, triggerRun, "1.0.0")
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	id, _ := decodeMap(t, rec)["execution_id"].(string)
	done := f.finishedExec(t, id)
	require.Equal(t, workflow.StatusCompleted, done.GetStatus(), done.GetError())
	require.NotNil(t, done.Record)
	assert.Equal(t, workflow.RunInitiatorRelay, done.Record.StartedBy.Kind)
	f.assertQueuedStored(t)

	f.receive(t, publishTenant, "2.0.0", "#!/bin/bash\necho unpublished\n")
	depth := f.queue.GetTotalQueueDepth()
	rec = f.relayExecute(t, triggerRun, "2.0.0")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "VERSION_NOT_PUBLISHED", decodeMap(t, rec)["code"])
	assert.Equal(t, depth, f.queue.GetTotalQueueDepth(), "nothing more is queued")

	check := func(version string) *trigger.FireRefusal {
		c, err := buildScriptRunContent(f.libraryVersion(t, publishTenant, version), publishTenant)
		require.NoError(t, err)
		_, refusal := f.srv.authorizeRunStart(context.Background(), runStart{origin: runOriginPerson,
			person: relayAs(publishTenant, triggerRun), tenant: publishTenant, content: runContent{vw: c.vw, owner: publishTenant}})
		return refusal
	}
	assert.Nil(t, check("1.0.0"), "the published script version's one-step workflow starts")
	refusal := check("2.0.0")
	require.NotNil(t, refusal, "the unpublished script version's one-step workflow is refused")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, refusal.Reason)

	_, err = f.srv.recordSetUpRevocation(context.Background(), f.person.ID, "admin", time.Now())
	require.NoError(t, err)
	refusal = check("1.0.0")
	require.NotNil(t, refusal, "a publish that no longer stands is refused")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, refusal.Reason)
}

// The console's Triggers page edits a script trigger as it edits any other: it reads the
// trigger and sends it back with the fields of its form. The stored run inputs stay, and an
// edit that sends no variables is refused.
func TestRunWorkflowTrigger_AnEditKeepsTheStoredInputs(t *testing.T) {
	t.Parallel()
	f := newRWTriggers(t)
	tr := f.created(t, map[string]interface{}{
		"name": "nightly-probe", "type": "schedule", "variables": storedInputs(),
		"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
	})
	read := f.call(t, f.person, http.MethodGet, "/"+tr.ID, nil)
	require.Equal(t, http.StatusOK, read.Code, read.Body.String())
	var shown map[string]interface{}
	require.NoError(t, json.Unmarshal(read.Body.Bytes(), &shown))
	edit := map[string]interface{}{
		"name": "early-probe", "type": "schedule", "workflow_name": shown["workflow_name"],
		"workflow_version": shown["workflow_version"], "variables": shown["variables"],
		"schedule": map[string]interface{}{"cron_expression": "0 4 * * *", "timezone": "UTC", "enabled": true},
	}
	rec := f.call(t, f.person, http.MethodPut, "/"+tr.ID, edit)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	stored, err := f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
	require.NoError(t, err)
	assert.Equal(t, "early-probe", stored.Name)
	assert.Equal(t, "0 4 * * *", stored.Schedule.CronExpression)
	assert.Equal(t, storedInputs(), stored.Variables)
	assert.Equal(t, tr.WorkflowHash, stored.WorkflowHash)
	_, err = f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.NoError(t, err)
	f.assertQueuedStored(t)

	delete(edit, "variables")
	rec = f.call(t, f.person, http.MethodPut, "/"+tr.ID, edit)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "inputs_invalid")
}

// A trigger's run now of a script's one-step workflow is unchanged by the person's
// run signature (Epic #6900): POST /api/v1/triggers/{id}/execute still takes the
// trigger:manage presence tap, needs no run signature, and its entries carry none.
func TestRunWorkflowTrigger_RunNowOfATriggerStillTakesTheTapAndNoSignature(t *testing.T) {
	t.Parallel()
	f := newRWTriggers(t)
	tr := f.created(t, map[string]interface{}{
		"name": "on-demand-probe", "type": "schedule", "variables": storedInputs(),
		"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
	})
	gated := mux.NewRouter()
	f.srv.workflowHandler.RegisterTriggerRoutes(gated.PathPrefix("/api/v1/triggers").Subrouter(), f.srv.requirePermission)
	owner := *f.person
	owner.Permissions = append(append([]string(nil), f.person.Permissions...), "trigger:manage", "workflow:execute")
	runNow := func(tap bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/triggers/"+tr.ID+"/execute", bytes.NewReader([]byte(`{}`)))
		req.Header.Set("Content-Type", "application/json")
		req = withPrincipal(req, &owner)
		if tap {
			req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, owner.ID, req, "trigger:manage"))
		}
		rec := httptest.NewRecorder()
		gated.ServeHTTP(rec, req)
		return rec
	}

	rec := runNow(false)
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`)
	assert.Zero(t, f.queue.GetTotalQueueDepth())

	rec = runNow(true)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	f.assertQueuedStored(t)
	for device := range rwDevices {
		_, signed := f.queue.PeekForDevice(device)[0].PersonRunSignature()
		assert.False(t, signed, device)
	}
}
