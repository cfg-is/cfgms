// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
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

// nextExecution is the schedule.next_execution a read of id answers, nil when it has none.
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
			if v.Type().Field(i).IsExported() {
				fill(t, v.Field(i))
			}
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
	want.LastFire.ScheduleStopped, want.RecentFires[0].ScheduleStopped = false, false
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
