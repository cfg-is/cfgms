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
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// A schedule or an event trigger of a script's one-step workflow (Epic #6900). The
// trigger is set up through the real create route and set-up check; it pins the
// published script-run-<id> version and stores the run inputs (targets and
// param_<name>) as its variables. A fire starts the version through the real Firer,
// fire-time check, engine, script step, run manager and queue: one entry per targeted
// device, with the stored parameter values. The event data never sets a run input.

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
	f := newRunWorkflowFixture(t)
	// The set-up and fire-time checks read the tenant tree.
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, f.srv.tenantManager))
	if _, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: publishTenant, ParentID: testRootTenantID}); err != nil {
		require.ErrorIs(t, err, tenant.ErrTenantExists)
	}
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
	body["workflow_name"] = f.name
	if _, ok := body["workflow_version"]; !ok {
		body["workflow_version"] = "1.0.0"
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/triggers", bytes.NewReader(raw))
	req = withPrincipal(req, f.person)
	req = req.WithContext(context.WithValue(req.Context(), ctxkeys.UserIDKey, f.person.ID))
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
		require.Eventually(t, func() bool {
			queued = f.queue.PeekForDevice(device)
			return len(queued) > 0
		}, 10*time.Second, 10*time.Millisecond, device)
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
	require.Eventually(t, func() bool {
		var err error
		exec, err = f.engine.GetExecution(context.Background(), publishTenant, id)
		return err == nil && exec.GetStatus() != workflow.StatusRunning && exec.GetStatus() != workflow.StatusPending
	}, 10*time.Second, 10*time.Millisecond)
	return exec
}

func TestRunWorkflowTrigger_ScheduleQueuesStoredInputs(t *testing.T) {
	f := newRWTriggers(t)
	f.published(t)
	tr := f.created(t, map[string]interface{}{
		"name": "nightly-probe", "type": "schedule", "variables": storedInputs(),
		"schedule": map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
	})
	vw := storedWorkflow(t, f.cs, publishTenant, f.name, "1.0.0")
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	assert.Equal(t, hash, tr.WorkflowHash, "set-up pins the published content")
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
}

func TestRunWorkflowTrigger_EventPayloadNeverSetsRunInputs(t *testing.T) {
	f := newRWTriggers(t)
	f.published(t)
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
	require.Eventually(t, func() bool {
		fired, err = f.mgr.GetTrigger(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), tr.ID)
		return err == nil && fired.LastFire != nil && len(fired.LastFire.ExecutionIDs) == 1
	}, 10*time.Second, 10*time.Millisecond)
	done := f.finishedExec(t, fired.LastFire.ExecutionIDs[0])
	require.Equal(t, workflow.StatusCompleted, done.GetStatus(), done.GetError())
	for k, v := range storedInputs() {
		assert.Equal(t, v, done.GetVariables()[k], "the run's %s is the stored value", k)
	}
	assert.Equal(t, "T-7", done.GetVariables()["ticket"], "event data that is not a run input still reaches the run")
}

func TestRunWorkflowTrigger_SetupRefusals(t *testing.T) {
	f := newRWTriggers(t)
	require.Equal(t, runWorkflowSaved, f.save(t).State)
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

	rec := f.create(t, sched(storedInputs()))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "version_not_published", reason(rec), "a saved, unpublished version cannot be pinned")

	rec = f.f.publishNamed(t, f.name, "1.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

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
