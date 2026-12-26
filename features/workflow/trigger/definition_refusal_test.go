// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
)

// definition is a valid trigger body of the given type with the fields of change set over it;
// a nil value removes the field.
func definition(t *testing.T, id, kind string, change map[string]any) string {
	t.Helper()
	body := map[string]any{"id": id, "name": id, "type": kind, "workflow_name": "wf", "status": "active"}
	switch kind {
	case "webhook":
		body["webhook"] = map[string]any{"path": "/hooks/a", "enabled": true}
	case "siem":
		body["siem"] = siemDefinition(nil)
	}
	for field, value := range change {
		if value == nil {
			delete(body, field)
			continue
		}
		body[field] = value
	}
	out, err := json.Marshal(body)
	require.NoError(t, err)
	return string(out)
}

// siemDefinition is a valid siem block with the fields of change set over it.
func siemDefinition(change map[string]any) map[string]any {
	siem := map[string]any{"event_types": []string{"login"}, "conditions": []any{}, "window_size": int64(time.Minute), "enabled": true}
	for field, value := range change {
		siem[field] = value
	}
	return siem
}

// TestDefinitionRefusal_SaysWhy: a create and an update with an invalid definition answer 400
// with the field and the reason and change nothing, also for a trigger that is not active.
func TestDefinitionRefusal_SaysWhy(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		change     map[string]any
		want       string
	}{
		{"no name", "manual", map[string]any{"name": nil}, "trigger name is required"},
		{"no workflow", "manual", map[string]any{"workflow_name": nil}, "workflow name is required"},
		{"no type", "manual", map[string]any{"type": nil}, "trigger type is required"},
		{"an unknown type", "manual", map[string]any{"type": "hourly"}, `unsupported trigger type: "hourly"`},
		{"no webhook block", "webhook", map[string]any{"webhook": nil}, "webhook configuration is required"},
		{"no webhook path", "webhook", map[string]any{"webhook": map[string]any{"enabled": true}}, "webhook path is required"},
		{"no siem block", "siem", map[string]any{"siem": nil}, "SIEM configuration is required"},
		{"no event types", "siem", map[string]any{"siem": siemDefinition(map[string]any{"event_types": []string{}})}, "at least one event type is required (event_types)"},
		{"no window", "siem", map[string]any{"siem": siemDefinition(map[string]any{"window_size": 0})}, "window_size must be greater than 0"},
		{"a window over a day", "siem", map[string]any{"siem": siemDefinition(map[string]any{"window_size": int64(25 * time.Hour)})}, "window_size cannot exceed 24 hours"},
		{"a condition with no field", "siem", map[string]any{"siem": siemDefinition(map[string]any{"conditions": []any{map[string]any{"operator": "equals"}}})}, "condition 0: field is required"},
		{"an empty condition", "siem", map[string]any{"siem": siemDefinition(map[string]any{"conditions": []any{nil}})}, "condition 0: field is required"},
		{"a condition with no operator", "siem", map[string]any{"siem": siemDefinition(map[string]any{"conditions": []any{map[string]any{"field": "user"}}})}, "condition 0: operator is required"},
		{"a threshold of nothing", "siem", map[string]any{"siem": siemDefinition(map[string]any{"threshold": map[string]any{}})}, "at least one threshold value must be greater than 0"},
	} {
		for _, status := range []string{"active", "inactive"} {
			t.Run(tc.name+" "+status, func(t *testing.T) {
				tc.change["status"] = status
				m := newRealTriggerManager()
				code, answer := apiCall(t, m, "POST", "/triggers", definition(t, "bad", tc.kind, tc.change))
				assert.Equal(t, http.StatusBadRequest, code)
				assert.Equal(t, ReasonTriggerInvalid, answer["code"])
				assert.Contains(t, answer["error"], tc.want)
				assert.Empty(t, m.triggers)

				code, answer = apiCall(t, m, "POST", "/triggers", definition(t, "good", tc.kind, map[string]any{"status": status}))
				require.Equal(t, http.StatusCreated, code, "%v", answer)
				stored := *m.triggers["good"]
				code, answer = apiCall(t, m, "PUT", "/triggers/good", definition(t, "good", tc.kind, tc.change))
				assert.Equal(t, http.StatusBadRequest, code)
				assert.Equal(t, ReasonTriggerInvalid, answer["code"])
				assert.Contains(t, answer["error"], tc.want)
				assert.Equal(t, stored, *m.triggers["good"])
			})
		}
	}
}

// TestDefinitionRefusal_OfAnID: an id that could not be a safe part of a name is refused by
// name, and the answer quotes only the start of a long one.
func TestDefinitionRefusal_OfAnID(t *testing.T) {
	for _, id := range []string{"a/b", `a\b`, "a..b", strings.Repeat("é", 4000) + "/"} {
		m := newRealTriggerManager()
		code, answer := apiCall(t, m, "POST", "/triggers", definition(t, id, "manual", nil))
		assert.Equal(t, http.StatusBadRequest, code)
		assert.Equal(t, ReasonTriggerInvalid, answer["code"])
		message, _ := answer["error"].(string)
		assert.Contains(t, message, "invalid trigger id")
		assert.LessOrEqual(t, len(message), maxErrorDetailBytes)
		assert.Empty(t, m.triggers)
	}
}

// TestDefinitionRefusal_OfAnIDWithACredential: the secret of a webhook trigger is named after
// the id, so an id that no secret can be named after is refused when the trigger has a
// credential, on a create and on an update, and taken when it has none.
func TestDefinitionRefusal_OfAnIDWithACredential(t *testing.T) {
	webhook := func(auth map[string]any) map[string]any {
		return map[string]any{"webhook": map[string]any{"path": "/hooks/a", "enabled": true, "authentication": auth}}
	}
	credentials := []map[string]any{
		{"type": "hmac", "secret": "s"},
		{"type": "api_key", "api_key": "k"},
		{"type": "bearer", "bearer_token": "b"},
		{"type": "basic", "basic_auth": map[string]any{"username": "u", "password": "p"}},
	}
	withStores := func() *TriggerManagerImpl {
		m := newRealTriggerManager()
		m.SetPersistence(sqliteTriggers(t), newTestSecretStore(t))
		return m
	}
	for i, id := range []string{"a:b", "a*b", "a?b", "a<b", "a>b", "a|b", `a"b`, "a\x00b", strings.Repeat("a", maxCredentialIDBytes+1)} {
		auth := credentials[i%len(credentials)]
		m := withStores()
		code, answer := apiCall(t, m, "POST", "/triggers", definition(t, id, "webhook", webhook(auth)))
		assert.Equal(t, http.StatusBadRequest, code, "%v", answer)
		assert.Equal(t, ReasonTriggerInvalid, answer["code"])
		assert.Contains(t, answer["error"], "invalid trigger id: with a webhook credential")
		assert.Empty(t, m.triggers)

		code, answer = apiCall(t, m, "POST", "/triggers", definition(t, id, "webhook", webhook(map[string]any{"type": "none"})))
		require.Equal(t, http.StatusCreated, code, "%v", answer)
		code, answer = apiCall(t, m, "PUT", "/triggers/"+url.PathEscape(id), definition(t, id, "webhook", webhook(auth)))
		assert.Equal(t, http.StatusBadRequest, code, "%v", answer)
		assert.Equal(t, ReasonTriggerInvalid, answer["code"])
	}
	longest := strings.Repeat("a", maxCredentialIDBytes)
	for _, auth := range credentials {
		code, answer := apiCall(t, withStores(), "POST", "/triggers", definition(t, longest, "webhook", webhook(auth)))
		assert.Equal(t, http.StatusCreated, code, "%v", answer)
	}
}

// TestCreate_ThatIsNotStoredGivesNoDetail: a valid definition the store does not take is the
// controller's fault, answered 500 with no reason.
func TestCreate_ThatIsNotStoredGivesNoDetail(t *testing.T) {
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "triggers.db"))
	require.NoError(t, err)
	m := newRealTriggerManager()
	m.SetPersistence(sm.GetTriggerStore(), nil)
	require.NoError(t, sm.Close())

	code, answer := apiCall(t, m, "POST", "/triggers", definition(t, "good", "manual", nil))
	assert.Equal(t, http.StatusInternalServerError, code)
	assert.Equal(t, "Failed to create trigger", answer["error"])
	assert.NotContains(t, answer, "code")
	assert.NotContains(t, answer, "details")
	assert.Empty(t, m.triggers)
}

// errorNotify is an error_handling block that asks for a notification.
func errorNotify(onError string, channels ...string) map[string]any {
	return map[string]any{"error_handling": map[string]any{"on_error": onError, "notification_channels": channels}}
}

// TestErrorNotify_IsRefused: a trigger sends no notification, so a create and an update that
// ask for one are refused with the field named.
func TestErrorNotify_IsRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change map[string]any
		want   string
	}{
		{"on_error", errorNotify("notify"), "error_handling.on_error"},
		{"channels", errorNotify("continue", "ops"), "error_handling.notification_channels"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newRealTriggerManager()
			code, answer := apiCall(t, m, "POST", "/triggers", definition(t, "t1", "manual", tc.change))
			assert.Equal(t, http.StatusBadRequest, code)
			assert.Equal(t, ReasonNotifyUnsupported, answer["code"])
			assert.Contains(t, answer["error"], tc.want)
			assert.Empty(t, m.triggers)

			code, answer = apiCall(t, m, "POST", "/triggers", definition(t, "t1", "manual", errorNotify("pause")))
			require.Equal(t, http.StatusCreated, code, "%v", answer)
			code, answer = apiCall(t, m, "PUT", "/triggers/t1", definition(t, "t1", "manual", tc.change))
			assert.Equal(t, http.StatusBadRequest, code)
			assert.Equal(t, ReasonNotifyUnsupported, answer["code"])
			assert.Equal(t, TriggerErrorActionPause, m.triggers["t1"].ErrorHandling.OnError)
			assert.Empty(t, m.triggers["t1"].ErrorHandling.NotificationChannels)
		})
	}
}

// TestErrorNotify_StoredStaysReadable: a trigger an earlier release stored with on_error
// notify and channels loads, is armed, is answered as one that goes on after an error, goes on
// after one, and takes the update that sends back what a read answered.
func TestErrorNotify_StoredStaysReadable(t *testing.T) {
	ts := sqliteTriggers(t)
	stored := scheduleTrigger("old")
	stored.TenantID, stored.Status = testTenantID, TriggerStatusActive
	stored.ErrorHandling = &TriggerErrorHandling{OnError: TriggerErrorActionNotify, NotificationChannels: []string{"ops"}, MaxConsecutiveFailures: 3}
	storeAsIs(t, ts, stored)
	node := newFiringNode(t, ts)
	m := node.TriggerManagerImpl

	want := map[string]any{"on_error": "continue", "max_consecutive_failures": 3.0}
	code, answer := apiCall(t, m, "GET", "/triggers/old", "")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "active", answer["status"])
	assert.NotContains(t, answer, "status_reason")
	assert.Equal(t, want, answer["error_handling"])

	node.due(t, 1, true)
	assert.NotNil(t, nextExecution(t, m, "old"), "it goes on after an error")

	_, answer = apiCall(t, m, "GET", "/triggers/old", "")
	want["current_consecutive_failures"] = 1.0
	assert.Equal(t, want, answer["error_handling"])
	delete(want, "current_consecutive_failures")
	answer["description"] = "changed"
	body, err := json.Marshal(answer)
	require.NoError(t, err)
	code, answer = apiCall(t, m, "PUT", "/triggers/old", string(body))
	require.Equal(t, http.StatusOK, code, "%v", answer)
	assert.Equal(t, "changed", answer["description"])
	assert.Equal(t, want, answer["error_handling"])
}
