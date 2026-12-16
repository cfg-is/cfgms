// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The set-up grant (a permission list stored on a trigger) is removed: a trigger decides
// who may start which workflow version where, and what a run may do comes from that
// version's permission list.

// TestSetupGrantRemoved_RequestBodyIsRefused: a create, update or claim body that still
// sends setup_grant is refused 400 removed_field and changes nothing; the same body
// without it is accepted.
func TestSetupGrantRemoved_RequestBodyIsRefused(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	router := newTestTriggerRouter(NewAPIHandler(mgr))
	ctx := contextWithTenantAndPrincipal(testTenantID, "alice")
	require.NoError(t, mgr.CreateTrigger(ctx, manualTrigger("kept")))

	send := func(method, path string, body map[string]interface{}) *httptest.ResponseRecorder {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw)).WithContext(ctx)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	grant := map[string]interface{}{"permissions": []string{"steward:list"}}
	body := func(id string, withGrant bool) map[string]interface{} {
		b := map[string]interface{}{"id": id, "name": id, "type": "manual", "workflow_name": "wf"}
		if withGrant {
			b["setup_grant"] = grant
		}
		return b
	}

	for name, tc := range map[string]struct {
		method, path string
		body         map[string]interface{}
	}{
		"create": {http.MethodPost, "/triggers", body("new", true)},
		"update": {http.MethodPut, "/triggers/kept", body("kept", true)},
		"claim":  {http.MethodPost, "/triggers/kept/claim", map[string]interface{}{"setup_grant": grant}},
		"null":   {http.MethodPost, "/triggers", map[string]interface{}{"id": "nul", "name": "nul", "type": "manual", "workflow_name": "wf", "setup_grant": nil}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := send(tc.method, tc.path, tc.body)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			var got map[string]interface{}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			assert.Equal(t, CodeRemovedField, got["code"])
			assert.Contains(t, got["error"], "setup_grant was removed")
		})
	}
	_, err := mgr.GetTrigger(ctx, "new")
	assert.ErrorIs(t, err, ErrTriggerNotFound, "a refused create stores nothing")

	rec := send(http.MethodPost, "/triggers", body("new", false))
	assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	rec = send(http.MethodPut, "/triggers/kept", body("kept", false))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = send(http.MethodPost, "/triggers/kept/claim", map[string]interface{}{"workflow_version": "1.0.0"})
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "setup_grant")
}

// TestSetupGrantRemoved_StoredTriggerStillLoads: a trigger an earlier release stored with
// a set-up grant loads after a restart; the old field is ignored, never re-emitted and
// gives the trigger nothing.
func TestSetupGrantRemoved_StoredTriggerStillLoads(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	now := time.Now().UTC().Truncate(time.Second)
	ctx := contextWithTenantAndPrincipal("tenant-g", "alice")
	require.NoError(t, ts.StoreTrigger(ctx, &business.TriggerRecord{ID: "g-old", TenantID: "tenant-g", Name: "g-old", Type: "manual",
		Status: "active", WorkflowName: "wf", CreatedAt: now, UpdatedAt: now,
		ConfigPayload: []byte(`{"v":2,"trigger":{"id":"g-old","name":"g-old","type":"manual","workflow_name":"wf",` +
			`"owner":"alice","workflow_version":"1.0.0","workflow_hash":"h1",` +
			`"setup_grant":{"permissions":["steward:list"],"set_by":"alice","set_at":"2026-01-01T00:00:00Z"}}}`)}))

	re := restartedManager(t, ts)
	got, err := re.GetTrigger(ctx, "g-old")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.Owner)
	assert.Equal(t, "1.0.0", got.WorkflowVersion)
	assert.Equal(t, "h1", got.WorkflowHash)
	out, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "setup_grant")
}

// callerRefusingAuthorizer refuses every run now for its caller, as the controller's
// fire-time check does for a caller who is not the owner and may not trigger the run;
// any other fire it allows with plan.
type callerRefusingAuthorizer struct{ plan *FirePlan }

func (a callerRefusingAuthorizer) AuthorizeTriggerFire(ctx context.Context, _ *Trigger) (*FirePlan, *FireRefusal) {
	if IsRunNow(ctx) {
		return nil, &FireRefusal{Reason: FireReasonRunNowNotPermitted, Caller: true}
	}
	return a.plan, nil
}

// fireAuditLog keeps every audited fire.
type fireAuditLog struct{ recs []FireRecord }

func (l *fireAuditLog) AuditTriggerFire(_ context.Context, _ *Trigger, rec FireRecord, _ bool) error {
	l.recs = append(l.recs, rec)
	return nil
}

// TestFirer_RunNowCallerRefusal: a run now the fire-time check refuses for its caller
// starts nothing, answers the caller with a forbidden SetupError, is audited, and is not
// stored as the trigger's last fire. A fire that is not a run now (a schedule, webhook or
// SIEM event) has no caller and fires.
func TestFirer_RunNowCallerRefusal(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-a", "bob")
	require.NoError(t, mgr.CreateTrigger(ctx, manualTrigger("rn")))

	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	plan := &FirePlan{Version: delayVersion(t, "wf", time.Millisecond), OwnerTenant: "tenant-a", Targets: []string{"tenant-a"}}
	audit := &fireAuditLog{}
	f := &Firer{Authorizer: callerRefusingAuthorizer{plan: plan}, Recorder: mgr, Engine: engine, Auditor: audit}
	mgr.workflowTrigger = firerAdapter{f: f}

	te, err := mgr.ExecuteTrigger(ctx, "rn", nil)
	require.Error(t, err)
	assert.Nil(t, te)
	assert.ErrorIs(t, err, ErrSetupForbidden)
	assert.Equal(t, FireReasonRunNowNotPermitted, setupReason(err))
	execs, lerr := engine.ListExecutions(context.Background(), "tenant-a")
	require.NoError(t, lerr)
	assert.Empty(t, execs, "nothing started")
	require.Len(t, audit.recs, 1, "the refused caller is audited")
	assert.Equal(t, FireOutcomeRefused, audit.recs[0].Outcome)
	assert.Equal(t, FireReasonRunNowNotPermitted, audit.recs[0].Reason)
	assert.Equal(t, "bob", audit.recs[0].RunNowBy, "the audit names the run-now caller")
	stored, err := mgr.GetTrigger(ctx, "rn")
	require.NoError(t, err)
	assert.Nil(t, stored.LastFire, "a caller's refusal is not the trigger's fire")

	_, err = f.Fire(context.Background(), stored, nil)
	require.NoError(t, err, "a fire with no run-now caller is not refused for one")
	require.Len(t, audit.recs, 2)
	assert.Empty(t, audit.recs[1].RunNowBy, "a fire that is not a run now names no caller")
}

// firerAdapter puts a Firer behind the WorkflowTrigger seam, as the controller does.
type firerAdapter struct{ f *Firer }

func (a firerAdapter) TriggerWorkflow(ctx context.Context, trig *Trigger, data map[string]interface{}) (*workflow.WorkflowExecution, error) {
	return a.f.Fire(ctx, trig, data)
}

func (firerAdapter) ValidateTrigger(context.Context, *Trigger) error { return nil }
