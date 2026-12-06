// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// firerWorkflowTrigger is the trigger package's own Firer behind the WorkflowTrigger
// seam, as the controller wires it.
type firerWorkflowTrigger struct{ f *Firer }

func (w firerWorkflowTrigger) TriggerWorkflow(ctx context.Context, trig *Trigger, data map[string]interface{}) (*workflow.WorkflowExecution, error) {
	return w.f.Fire(ctx, trig, data)
}

func (firerWorkflowTrigger) ValidateTrigger(context.Context, *Trigger) error { return nil }

func scheduledFor(t *testing.T, mgr *TriggerManagerImpl, id string) bool {
	t.Helper()
	cs, ok := mgr.scheduler.(*CronScheduler)
	require.True(t, ok)
	cs.mutex.RLock()
	defer cs.mutex.RUnlock()
	_, found := cs.scheduledTriggers[id]
	return found
}

func scheduleTrigger(id string) *Trigger {
	return &Trigger{ID: id, Name: id, Type: TriggerTypeSchedule, WorkflowName: "wf", WorkflowVersion: "1.0.0",
		Schedule: &ScheduleConfig{CronExpression: "0 2 * * *", Enabled: true}}
}

// TestCronScheduler_DisabledEntryDueExactlyNowDoesNotFire guards the precedence of the
// due check: a disabled entry whose next run equals the check time is not due.
func TestCronScheduler_DisabledEntryDueExactlyNowDoesNotFire(t *testing.T) {
	wt := NewTestWorkflowTrigger()
	cs := NewCronScheduler(nil, wt)
	sched, err := cs.parseCronExpression("0 2 * * *", "")
	require.NoError(t, err)
	now := time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC)
	disabled := &scheduledTrigger{trigger: &Trigger{ID: "off", TenantID: "t", Schedule: &ScheduleConfig{}}, nextRun: now, cronSchedule: sched, enabled: false}
	enabled := &scheduledTrigger{trigger: &Trigger{ID: "on", TenantID: "t", Schedule: &ScheduleConfig{}}, nextRun: now, cronSchedule: sched, enabled: true}
	cs.scheduledTriggers["off"] = disabled
	cs.scheduledTriggers["on"] = enabled

	cs.checkAndExecuteDueTriggers(context.Background(), now)

	assert.True(t, disabled.nextRun.Equal(now), "a disabled entry due exactly now is not executed")
	assert.True(t, enabled.nextRun.After(now), "an enabled entry due exactly now is executed and rescheduled")
	require.Eventually(t, func() bool { return len(wt.GetExecutions()) == 1 }, 5*time.Second, 10*time.Millisecond)
}

// TestRecordTriggerFire_StopPersistsAndClears: a fire that stops the trigger makes it
// inactive, unregisters it, shows attention "stopped" and survives a restart without
// being registered again. Enable, update and claim each clear the stop; enable keeps
// the last fire.
func TestRecordTriggerFire_StopPersistsAndClears(t *testing.T) {
	dir, db := t.TempDir(), filepath.Join(t.TempDir(), "triggers.db")
	open := func() (business.TriggerStore, func()) {
		sm, err := interfaces.CreateOSSStorageManager(dir, db)
		require.NoError(t, err)
		ts := sm.GetTriggerStore()
		require.NotNil(t, ts)
		return ts, func() { _ = sm.Close() }
	}
	ts, closeStore := open()
	mgr := restartedManager(t, ts)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-f", "alice")
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("f-1")))
	require.True(t, scheduledFor(t, mgr, "f-1"))

	at := time.Now().UTC().Truncate(time.Second)
	rec := FireRecord{At: at, Outcome: FireOutcomeRefused, Reason: FireReasonOwnerDisabled}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "f-1", rec, &StopRecord{Reason: FireReasonOwnerDisabled, At: at, DecidedOwner: "alice"}))

	got, err := mgr.GetTrigger(ctx, "f-1")
	require.NoError(t, err)
	assert.Equal(t, TriggerStatusInactive, got.Status)
	require.NotNil(t, got.Stopped)
	assert.Equal(t, FireReasonOwnerDisabled, got.Stopped.Reason)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, FireOutcomeRefused, got.LastFire.Outcome)
	assert.Contains(t, got.Attention, AttentionStopped)
	assert.False(t, scheduledFor(t, mgr, "f-1"), "a stopped trigger is unregistered")

	list, err := mgr.ListTriggers(ctx, &TriggerFilter{Attention: AttentionStopped})
	require.NoError(t, err)
	require.Len(t, list, 1)
	list, err = mgr.ListTriggers(ctx, &TriggerFilter{Attention: AttentionAny})
	require.NoError(t, err)
	require.Len(t, list, 1)

	// Restart over the same store: owner, pin, stop and last fire are back, and the
	// stopped trigger is not registered with the scheduler.
	require.NoError(t, mgr.Stop(context.Background()))
	closeStore()
	ts, closeStore = open()
	t.Cleanup(closeStore)
	re := restartedManager(t, ts)
	re.SetSetupAuthorizer(allowAllAuthorizer{})
	got, err = re.GetTrigger(ctx, "f-1")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.Owner)
	assert.Equal(t, "1.0.0", got.WorkflowVersion)
	require.NotNil(t, got.Stopped)
	assert.Equal(t, FireReasonOwnerDisabled, got.Stopped.Reason)
	require.NotNil(t, got.LastFire)
	assert.True(t, got.LastFire.At.Equal(at))
	assert.False(t, scheduledFor(t, re, "f-1"))

	// Enable clears the stop and keeps the last fire.
	require.NoError(t, re.EnableTrigger(ctx, "f-1"))
	got, err = re.GetTrigger(ctx, "f-1")
	require.NoError(t, err)
	assert.Nil(t, got.Stopped)
	assert.NotNil(t, got.LastFire)
	assert.True(t, scheduledFor(t, re, "f-1"))

	// Update clears a stop and keeps the last fire; a body cannot set either.
	require.NoError(t, re.RecordTriggerFire(context.Background(), "f-1", rec, &StopRecord{Reason: FireReasonOwnerDeleted, At: at, DecidedOwner: "alice"}))
	body := scheduleTrigger("f-1")
	body.Stopped = &StopRecord{Reason: "forged"}
	body.LastFire = &FireRecord{Outcome: "forged"}
	require.NoError(t, re.UpdateTrigger(ctx, body))
	got, err = re.GetTrigger(ctx, "f-1")
	require.NoError(t, err)
	assert.Nil(t, got.Stopped)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, FireOutcomeRefused, got.LastFire.Outcome)

	// Claim clears a stop.
	require.NoError(t, re.RecordTriggerFire(context.Background(), "f-1", rec, &StopRecord{Reason: FireReasonOwnerDeleted, At: at, DecidedOwner: "alice"}))
	claimed, err := re.ClaimTrigger(contextWithTenantAndPrincipal("tenant-f", "bob"), "f-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Nil(t, claimed.Stopped)
	assert.Equal(t, "bob", claimed.Owner)
}

// TestFirer_NilAuthorizerRefusesAndRunNowAnswers409: without an authorizer every fire
// is refused with authorization_unavailable, recorded on the trigger, and the run-now
// route answers 409 with the reason code.
func TestFirer_NilAuthorizerRefusesAndRunNowAnswers409(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	f := &Firer{}
	mgr := NewControllerTriggerManager(nil, firerWorkflowTrigger{f: f})
	mgr.SetPersistence(ts, newTestSecretStore(t))
	f.Recorder = mgr
	require.NoError(t, mgr.Start(context.Background()))
	t.Cleanup(func() { _ = mgr.Stop(context.Background()) })
	ctx := contextWithTenantAndPrincipal("tenant-n", "alice")
	tr := manualTrigger("n-1")
	tr.WorkflowVersion = "1.0.0"
	require.NoError(t, mgr.CreateTrigger(ctx, tr))

	exec, err := mgr.ExecuteTrigger(ctx, "n-1", map[string]interface{}{"tenant_id": "elsewhere"})
	assert.Nil(t, exec)
	assert.Equal(t, FireReasonAuthorizationUnavailable, FireRefusalReason(err))
	assert.Equal(t, "trigger fire refused: authorization_unavailable", err.Error())
	got, err := mgr.GetTrigger(ctx, "n-1")
	require.NoError(t, err)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, FireOutcomeRefused, got.LastFire.Outcome)
	assert.Equal(t, FireReasonAuthorizationUnavailable, got.LastFire.Reason)
	assert.Nil(t, got.Stopped, "an unavailable check does not stop the trigger")

	router := mux.NewRouter()
	NewAPIHandler(mgr).RegisterGatedRoutes(router.PathPrefix("/triggers").Subrouter(), func(_ string, h http.Handler) http.Handler { return h })
	req := httptest.NewRequest(http.MethodPost, "/triggers/n-1/execute", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, FireReasonAuthorizationUnavailable, body["code"])
	assert.NotEmpty(t, body["error"])
}

// TestSetupError_BodyCarriesCode: a refused set-up answers with the reason as "code".
func TestSetupError_BodyCarriesCode(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	router := mux.NewRouter()
	NewAPIHandler(mgr).RegisterGatedRoutes(router.PathPrefix("/triggers").Subrouter(), func(_ string, h http.Handler) http.Handler { return h })
	ctx := contextWithTenantAndPrincipal("tenant-c", "alice")
	req := httptest.NewRequest(http.MethodPost, "/triggers", jsonBody(t, map[string]interface{}{
		"name": "x", "type": "manual", "workflow_name": "wf", "workflow_version": "not-a-version",
	})).WithContext(ctx)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "version_invalid", body["code"])
	assert.NotEmpty(t, body["error"])
}

func jsonBody(t *testing.T, v interface{}) *bytes.Reader {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return bytes.NewReader(b)
}

// TestTriggerRoutes_UnknownAndForeignIDsAnswerTheSame: on every route that resolves a
// trigger id, an id that does not exist and a trigger of another tenant get the same
// status and body, and the body says nothing about the id.
func TestTriggerRoutes_UnknownAndForeignIDsAnswerTheSame(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	require.NoError(t, mgr.CreateTrigger(contextWithTenantAndPrincipal("tenant-owner", "alice"), scheduleTrigger("foreign-1")))
	router := mux.NewRouter()
	NewAPIHandler(mgr).RegisterGatedRoutes(router.PathPrefix("/triggers").Subrouter(), func(_ string, h http.Handler) http.Handler { return h })
	caller := contextWithTenantAndPrincipal("tenant-other", "mallory")

	serve := func(method, path string, body []byte) (int, string) {
		req := httptest.NewRequest(method, path, bytes.NewReader(body)).WithContext(caller)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var m map[string]interface{}
		if json.Unmarshal(rec.Body.Bytes(), &m) == nil {
			delete(m, "timestamp")
			out, _ := json.Marshal(m)
			return rec.Code, string(out)
		}
		return rec.Code, rec.Body.String()
	}
	update, _ := json.Marshal(scheduleTrigger("x"))
	claim := []byte(`{"workflow_version":"1.0.0"}`)
	for _, route := range []struct {
		method, suffix string
		body           []byte
	}{
		{http.MethodGet, "", nil}, {http.MethodGet, "/executions", nil}, {http.MethodPut, "", update},
		{http.MethodDelete, "", nil}, {http.MethodPost, "/enable", nil}, {http.MethodPost, "/disable", nil},
		{http.MethodPost, "/execute", nil}, {http.MethodPost, "/claim", claim},
	} {
		unknownCode, unknownBody := serve(route.method, "/triggers/no-such-trigger"+route.suffix, route.body)
		foreignCode, foreignBody := serve(route.method, "/triggers/foreign-1"+route.suffix, route.body)
		name := route.method + " " + route.suffix
		assert.Equal(t, http.StatusNotFound, unknownCode, name)
		assert.Equal(t, unknownCode, foreignCode, name)
		assert.Equal(t, unknownBody, foreignBody, name)
		assert.NotContains(t, foreignBody, "foreign-1", name)
		assert.NotContains(t, foreignBody, "details", name)
	}
	got, err := mgr.GetTrigger(contextWithTenant("tenant-owner"), "foreign-1")
	require.NoError(t, err, "the foreign trigger was not touched")
	assert.Equal(t, TriggerStatusActive, got.Status)
}
