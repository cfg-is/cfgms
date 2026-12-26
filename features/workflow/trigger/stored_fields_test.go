// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// loadedNode is a started manager that loaded its triggers from ts.
func loadedNode(t *testing.T, ts business.TriggerStore) *TriggerManagerImpl {
	t.Helper()
	m := newRealTriggerManager()
	m.SetPersistence(ts, nil)
	require.NoError(t, m.Start(context.Background()))
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m
}

// runDue runs the armed schedule of id at its next time, starts a run or fails to, and waits
// for it.
func runDue(t *testing.T, m *TriggerManagerImpl, id string, fail bool) {
	t.Helper()
	n := nodeOf(t, m)
	next, err := n.cs.GetNextExecutionTime(id)
	require.NoError(t, err)
	n.started.SetFailNext(fail)
	n.cs.checkAndExecuteDueTriggers(context.Background(), *next)
	n.cs.fires.Wait()
}

func failStart(t *testing.T, m *TriggerManagerImpl, id string) {
	t.Helper()
	runDue(t, m, id, true)
}

// nextExecution is the schedule.next_execution a read of id answers, nil when it is stopped.
func nextExecution(t *testing.T, m *TriggerManagerImpl, id string) any {
	t.Helper()
	code, answer := apiCall(t, m, "GET", "/triggers/"+id, "")
	require.Equal(t, http.StatusOK, code)
	schedule, ok := answer["schedule"].(map[string]any)
	require.True(t, ok, "%v", answer)
	return schedule["next_execution"]
}

// fill sets every exported field below v to a value that is not zero.
func fill(t *testing.T, v reflect.Value) {
	t.Helper()
	if v.Type() == reflect.TypeFor[time.Time]() {
		v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			fill(t, v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(t, v.Index(0))
	case reflect.Map:
		value := reflect.New(v.Type().Elem()).Elem()
		fill(t, value)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(reflect.ValueOf("k").Convert(v.Type().Key()), value)
	case reflect.String, reflect.Interface:
		v.Set(reflect.ValueOf("x").Convert(v.Type()))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(7)
	case reflect.Float64:
		v.SetFloat(1.5)
	default:
		require.Fail(t, "fill does not know the kind", "%s", v.Type())
	}
}

// TestStoredTrigger_KeepsEveryField: a trigger read from its record has every field it was
// stored with. A field that is not stored, or is not read as it was stored, is named here.
func TestStoredTrigger_KeepsEveryField(t *testing.T) {
	var want Trigger
	fill(t, reflect.ValueOf(&want).Elem())
	payload, err := marshalTriggerConfig(&want)
	require.NoError(t, err)
	got, err := triggerFromRecord(&business.TriggerRecord{
		ID: want.ID, TenantID: want.TenantID, Name: want.Name, Type: string(want.Type),
		Status: string(want.Status), WorkflowName: want.WorkflowName,
		ConfigPayload: payload, CreatedAt: want.CreatedAt, UpdatedAt: want.UpdatedAt,
	})
	require.NoError(t, err)

	// Computed on a read.
	want.Ownerless, want.Attention, want.StatusReason = false, nil, ""
	want.ErrorHandling.CurrentConsecutiveFailures = 0
	// A trigger sends no notification.
	want.ErrorHandling.NotificationChannels = nil
	// Kept in memory only.
	want.Stopped.DecidedOwner = ""
	// The credential values are in the secret store.
	auth := want.Webhook.Authentication
	auth.Secret, auth.APIKey, auth.BearerToken, auth.BasicAuth = "", "", "", nil
	assert.Equal(t, &want, got)
}

// TestStoredTrigger_IsTheSameOnEveryNode: the tags, monitoring, workflow path and error
// handling a person set are answered by a node that loaded the trigger from the store, also
// after a fire was recorded in the store, and the tag filter finds the trigger there.
func TestStoredTrigger_IsTheSameOnEveryNode(t *testing.T) {
	ts := sqliteTriggers(t)
	first := loadedNode(t, ts)
	set := map[string]any{
		"tags":           []any{"nightly"},
		"monitoring":     map[string]any{"metrics": []any{"error_rate"}, "log_level": "debug", "enabled": true},
		"workflow_path":  "a/b",
		"error_handling": map[string]any{"on_error": "pause", "max_consecutive_failures": 2.0},
	}
	code, answer := apiCall(t, first, "POST", "/triggers", definition(t, "t1", "manual", set))
	require.Equal(t, http.StatusCreated, code, "%v", answer)

	hasAll := func(why string) {
		t.Helper()
		code, answer := apiCall(t, loadedNode(t, ts), "GET", "/triggers/t1", "")
		require.Equal(t, http.StatusOK, code)
		for field, value := range set {
			assert.Equal(t, value, answer[field], "%s: %s", why, field)
		}
	}
	hasAll("as created")
	require.NoError(t, first.RecordTriggerFire(contextWithTenant(testTenantID), "t1", FireRecord{At: time.Now().UTC(), Kind: "manual", Outcome: FireOutcomeStarted}, nil))
	hasAll("after a recorded fire")

	found, err := loadedNode(t, ts).ListTriggers(contextWithTenant(testTenantID), &TriggerFilter{Tags: []string{"nightly"}})
	require.NoError(t, err)
	require.Len(t, found, 1)
	assert.Equal(t, "t1", found[0].ID)
}

// TestErrorHandling_StopsAScheduleLoadedFromTheStore: what a person set for an error holds on
// a node that loaded the trigger from the store.
func TestErrorHandling_StopsAScheduleLoadedFromTheStore(t *testing.T) {
	for _, tc := range []struct {
		name     string
		handling *TriggerErrorHandling
		stopsAt  int // the failure that stops the schedule, 0 when none does
	}{
		{"pause", &TriggerErrorHandling{OnError: TriggerErrorActionPause}, 1},
		{"disable", &TriggerErrorHandling{OnError: TriggerErrorActionDisable}, 1},
		{"continue", &TriggerErrorHandling{OnError: TriggerErrorActionContinue}, 0},
		{"a limit", &TriggerErrorHandling{OnError: TriggerErrorActionContinue, MaxConsecutiveFailures: 2}, 2},
		{"none", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := sqliteTriggers(t)
			stored := scheduleTrigger("t1")
			stored.TenantID, stored.Status, stored.ErrorHandling = testTenantID, TriggerStatusActive, tc.handling
			storeAsIs(t, ts, stored)
			m := loadedNode(t, ts)
			for failure := 1; failure <= 3; failure++ {
				failStart(t, m, "t1")
				if tc.stopsAt > 0 && failure >= tc.stopsAt {
					assert.Nil(t, nextExecution(t, m, "t1"), "failure %d", failure)
				} else {
					assert.NotNil(t, nextExecution(t, m, "t1"), "failure %d", failure)
				}
			}
		})
	}
}

// TestErrorHandling_CountsFailuresInARow: a read answers the failures since the last start; a
// start and a change to the trigger begin the count again, a count in a body is ignored, and
// none is stored.
func TestErrorHandling_CountsFailuresInARow(t *testing.T) {
	ts := sqliteTriggers(t)
	m := loadedNode(t, ts)
	body := func(description string) string {
		return definition(t, "t1", "schedule", map[string]any{
			"description":    description,
			"schedule":       map[string]any{"cron_expression": "0 2 * * *", "enabled": true},
			"error_handling": map[string]any{"on_error": "continue", "max_consecutive_failures": 3, "current_consecutive_failures": 2},
		})
	}
	count := func(m *TriggerManagerImpl) any {
		t.Helper()
		code, answer := apiCall(t, m, "GET", "/triggers/t1", "")
		require.Equal(t, http.StatusOK, code)
		handling, ok := answer["error_handling"].(map[string]any)
		require.True(t, ok, "%v", answer)
		return handling["current_consecutive_failures"]
	}
	code, answer := apiCall(t, m, "POST", "/triggers", body("first"))
	require.Equal(t, http.StatusCreated, code, "%v", answer)
	assert.Nil(t, count(m), "a body does not set the count")

	failStart(t, m, "t1")
	failStart(t, m, "t1")
	assert.Equal(t, 2.0, count(m))
	assert.Nil(t, count(loadedNode(t, ts)), "the node that runs the schedule counts")
	runDue(t, m, "t1", false)
	assert.Nil(t, count(m), "a start begins the count again")
	failStart(t, m, "t1")
	failStart(t, m, "t1")
	assert.NotNil(t, nextExecution(t, m, "t1"), "four failures, not three in a row")

	code, answer = apiCall(t, m, "PUT", "/triggers/t1", body("second"))
	require.Equal(t, http.StatusOK, code, "%v", answer)
	assert.Nil(t, count(m), "a change begins the count again")
	for range 3 { // the first tick only skips the due times that ran before the change
		failStart(t, m, "t1")
	}
	assert.Equal(t, 2.0, count(m))
	assert.NotNil(t, nextExecution(t, m, "t1"))
	failStart(t, m, "t1")
	assert.Nil(t, nextExecution(t, m, "t1"), "three failures in a row stop it")

	record, err := ts.GetTrigger(context.Background(), "t1")
	require.NoError(t, err)
	var payload triggerConfigPayload
	require.NoError(t, json.Unmarshal(record.ConfigPayload, &payload))
	assert.Zero(t, payload.Trigger.ErrorHandling.CurrentConsecutiveFailures)
}
