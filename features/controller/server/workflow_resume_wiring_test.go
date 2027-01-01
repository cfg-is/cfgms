// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
)

// engineHas reports whether the unexported engine field name holds a non-nil value.
func engineHas(t *testing.T, e *workflow.Engine, name string) bool {
	t.Helper()
	field := reflect.ValueOf(e).Elem().FieldByName(name)
	require.True(t, field.IsValid(), "engine field %s", name)
	return !field.IsNil()
}

// [REQUIRED TEST] The engine New builds is given the two collaborators a grant-bound run
// needs when it resumes after an approval gate: the run guard rebuilt over its automation
// run and grant, and the function that ends its automation run once the tail finishes.
// The resume itself is exercised against a real engine and approval store in
// features/workflow (TestGrantRun_ApprovalResumeStaysBoundToTheGrant); an approval gate
// cannot suspend here because the flatfile secret backend this fixture runs on does not
// accept the tenant-prefixed checkpoint key the engine stores.
func TestServer_New_EngineHasTheGrantResumeCollaborators(t *testing.T) {
	t.Parallel()
	srv, _ := sharedServer(t, transportShape)
	assert.True(t, engineHas(t, srv.workflowEngine, "resumeGuardFn"), "the resume guard must be wired")
	assert.True(t, engineHas(t, srv.workflowEngine, "endRunBinding"), "the run binding end must be wired")
}

// [REQUIRED TEST] The functions New hands the engine behave as a resumed tail needs: the
// guard refuses once the grant is revoked, and ending the run frees one of the grant's
// open-run slots.
func TestServer_New_ResumeCollaboratorsFollowTheGrantAndFreeTheSlot(t *testing.T) {
	t.Parallel()
	f := newApproverWiringFixture(t)
	run := workflow.RestrictedRun{RunID: f.runID, GrantID: f.grantID, Ceiling: approverWiringTenant}

	guard, err := f.srv.httpServer.ResumeRunGuard(context.Background(), run, approverWiringTenant)
	require.NoError(t, err)
	require.NoError(t, guard(context.Background()), "open run, valid grant")

	// Fill the grant's open-run slots (this run holds one).
	for i := 0; ; i++ {
		rec := f.call(http.MethodPost, approverRunsPath, map[string]any{
			"tenant_id": approverWiringTenant, "event_ref": "fill-" + string(rune('a'+i)), "event_source": "psa-a"})
		if rec.Code != http.StatusCreated {
			break
		}
		require.Less(t, i, 50, "the grant has a cap of open runs")
	}
	capped := f.call(http.MethodPost, approverRunsPath, map[string]any{
		"tenant_id": approverWiringTenant, "event_ref": "after-cap", "event_source": "psa-a"})
	require.NotEqual(t, http.StatusCreated, capped.Code, "the grant is at its cap")

	// A run a REST client opened is the client's to end: the resumed tail leaves it open.
	f.srv.httpServer.EndResumedRun(context.Background(), run)
	require.NoError(t, guard(context.Background()), "a REST-route run is not ended by the engine")

	// A run a trigger opened is ended when its tail finishes.
	trig := f.call(http.MethodPost, approverRunsPath, map[string]any{
		"tenant_id": approverWiringTenant, "event_ref": "trig", "event_source": "trigger"})
	if trig.Code != http.StatusCreated {
		// the cap is already reached: free a slot by ending the REST run through its route
		f.call(http.MethodPost, approverRunsPath+"/"+f.runID+"/end", nil)
		trig = f.call(http.MethodPost, approverRunsPath, map[string]any{
			"tenant_id": approverWiringTenant, "event_ref": "trig", "event_source": "trigger"})
	}
	require.Equal(t, http.StatusCreated, trig.Code, trig.Body.String())
	var tr struct {
		Data struct {
			RunID string `json:"run_id"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(trig.Body.Bytes(), &tr))
	trigRun := workflow.RestrictedRun{RunID: tr.Data.RunID, GrantID: f.grantID, Ceiling: approverWiringTenant}
	trigGuard, err := f.srv.httpServer.ResumeRunGuard(context.Background(), trigRun, approverWiringTenant)
	require.NoError(t, err)
	f.srv.httpServer.EndResumedRun(context.Background(), trigRun)
	require.Error(t, trigGuard(context.Background()), "an ended run's guard refuses")
	freed := f.call(http.MethodPost, approverRunsPath, map[string]any{
		"tenant_id": approverWiringTenant, "event_ref": "after-end", "event_source": "psa-a"})
	assert.Equal(t, http.StatusCreated, freed.Code, "the finished tail freed its slot: %s", freed.Body.String())

	// A revoked grant stops a tail resumed under another run of it.
	other := workflow.RestrictedRun{RunID: f.runID, GrantID: f.grantID, Ceiling: approverWiringTenant}
	guard2, err := f.srv.httpServer.ResumeRunGuard(context.Background(), other, approverWiringTenant)
	require.NoError(t, err)
	_, err = f.srv.httpServer.AutomationGrantStore().Revoke(context.Background(), approverWiringTenant, f.grantID, "admin")
	require.NoError(t, err)
	require.Error(t, guard2(context.Background()), "a revoked grant refuses")
}
