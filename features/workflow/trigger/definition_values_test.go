// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

func condition(field, operator string, value any) map[string]any {
	return map[string]any{"field": field, "operator": operator, "value": value}
}

func siemWith(change map[string]any) map[string]any {
	return map[string]any{"siem": siemDefinition(change)}
}

// unknownDefinitions are definitions with one value a trigger does nothing with.
var unknownDefinitions = []struct {
	name, kind string
	change     map[string]any
	want       string
}{
	{"a name of spaces", "manual", map[string]any{"name": " \t "}, "trigger name is required: it has only spaces"},
	{"status", "manual", map[string]any{"status": "on"}, `status "on" is not known: use one of active, inactive, paused`},
	{"status deleted", "manual", map[string]any{"status": "deleted"}, `status "deleted" is not known`},
	{"on_error", "manual", map[string]any{"error_handling": map[string]any{"on_error": "stop"}}, `error_handling.on_error "stop" is not known: use one of continue, pause, disable`},
	{"a limit below 0", "manual", map[string]any{"error_handling": map[string]any{"on_error": "continue", "max_consecutive_failures": -1}},
		"error_handling.max_consecutive_failures must not be below 0: -1"},
	{"authentication type", "webhook", map[string]any{"webhook": map[string]any{"path": "/a", "authentication": map[string]any{"type": "digest"}}},
		`webhook.authentication.type "digest" is not known: use one of none, hmac, api_key, bearer, basic`},
	{"no authentication type", "webhook", map[string]any{"webhook": map[string]any{"path": "/a", "authentication": map[string]any{}}},
		`webhook.authentication.type "" is not known`},
	{"an empty event type", "siem", siemWith(map[string]any{"event_types": []string{"login", " "}}), "siem.event_types: an entry is empty"},
	{"operator", "siem", siemWith(map[string]any{"conditions": []any{condition("user", "is", "x")}}), `siem.conditions, field "user": operator "is" is not known: use one of equals`},
	{"a regular expression", "siem", siemWith(map[string]any{"conditions": []any{condition("user", "regex", "a(")}}), `siem.conditions, field "user": value "a(" is not a regular expression`},
	{"threshold count", "siem", siemWith(map[string]any{"threshold": map[string]any{"count": -1, "rate": 2}}), "siem.threshold.count must not be below 0: -1"},
	{"threshold rate", "siem", siemWith(map[string]any{"threshold": map[string]any{"count": 1, "rate": -0.5}}), "siem.threshold.rate must not be below 0: -0.5"},
	{"threshold sum", "siem", siemWith(map[string]any{"threshold": map[string]any{"count": 1, "sum": -3}}), "siem.threshold.sum must not be below 0: -3"},
	{"threshold average", "siem", siemWith(map[string]any{"threshold": map[string]any{"count": 1, "average": -3}}), "siem.threshold.average must not be below 0: -3"},
}

// TestUnknownValue_IsRefused: a create and an update that name a value a trigger does nothing
// with answer 400 with the field and change nothing.
func TestUnknownValue_IsRefused(t *testing.T) {
	for _, tc := range unknownDefinitions {
		t.Run(tc.name, func(t *testing.T) {
			m := newRealTriggerManager()
			refused := func(method, path string) {
				t.Helper()
				code, answer := apiCall(t, m, method, path, definition(t, "t1", tc.kind, tc.change))
				assert.Equal(t, http.StatusBadRequest, code)
				assert.Equal(t, ReasonTriggerInvalid, answer["code"])
				assert.Contains(t, answer["error"], tc.want)
			}
			refused("POST", "/triggers")
			assert.Empty(t, m.triggers)

			code, answer := apiCall(t, m, "POST", "/triggers", definition(t, "t1", tc.kind, nil))
			require.Equal(t, http.StatusCreated, code, "%v", answer)
			stored := *m.triggers["t1"]
			refused("PUT", "/triggers/t1")
			assert.Equal(t, stored, *m.triggers["t1"])
		})
	}
}

// TestUnknownValue_StoredIsKept: a trigger an earlier release stored with such a value loads
// and is answered as it is, takes an update that sends it back, and refuses another one.
func TestUnknownValue_StoredIsKept(t *testing.T) {
	for _, tc := range unknownDefinitions {
		t.Run(tc.name, func(t *testing.T) {
			ts := sqliteTriggers(t)
			var stored Trigger
			require.NoError(t, json.Unmarshal([]byte(definition(t, "t1", tc.kind, tc.change)), &stored))
			stored.TenantID = testTenantID
			storeAsIs(t, ts, &stored)
			m := loadedNode(t, ts)

			code, read := apiCall(t, m, "GET", "/triggers/t1", "")
			require.Equal(t, http.StatusOK, code)
			assert.Equal(t, stored.Name, read["name"])
			assert.Equal(t, string(stored.Status), read["status"])

			read["description"] = "changed"
			body, err := json.Marshal(read)
			require.NoError(t, err)
			code, answer := apiCall(t, m, "PUT", "/triggers/t1", string(body))
			require.Equal(t, http.StatusOK, code, "%v", answer)
			assert.Equal(t, "changed", answer["description"])

			read["error_handling"] = map[string]any{"on_error": "another"}
			body, err = json.Marshal(read)
			require.NoError(t, err)
			code, answer = apiCall(t, m, "PUT", "/triggers/t1", string(body))
			assert.Equal(t, http.StatusBadRequest, code)
			assert.Contains(t, answer["error"], `error_handling.on_error "another"`)
		})
	}
}

// TestUnknownValue_StoredStandsForOne: a stored value is kept as it is. A further one, and
// another value that is wrong in the same way, are refused.
func TestUnknownValue_StoredStandsForOne(t *testing.T) {
	with := func(expressions, events []string) string {
		conditions := []any{}
		for _, e := range expressions {
			conditions = append(conditions, condition("message", "regex", e))
		}
		return definition(t, "t1", "siem", siemWith(map[string]any{"conditions": conditions, "event_types": events}))
	}
	ts := sqliteTriggers(t)
	var stored Trigger
	require.NoError(t, json.Unmarshal([]byte(with([]string{`\y`}, []string{"login", ""})), &stored))
	stored.TenantID = testTenantID
	storeAsIs(t, ts, &stored)
	m := loadedNode(t, ts)
	for _, tc := range []struct {
		name                string
		expressions, events []string
		want                int
	}{
		{"another expression", []string{`new\y`}, []string{"login"}, http.StatusBadRequest},
		{"a second one", []string{`\y`, `\y`}, []string{"login"}, http.StatusBadRequest},
		{"a second empty event type", nil, []string{"", ""}, http.StatusBadRequest},
		{"the same in another order", []string{"a", `\y`}, []string{"", "logout"}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, answer := apiCall(t, m, "PUT", "/triggers/t1", with(tc.expressions, tc.events))
			assert.Equal(t, tc.want, code, "%v", answer)
		})
	}
}

// TestKnownValues_AreTaken: every value the documents name is taken on a create.
func TestKnownValues_AreTaken(t *testing.T) {
	taken := func(t *testing.T, kind string, change map[string]any) {
		t.Helper()
		code, answer := apiCall(t, newRealTriggerManager(), "POST", "/triggers", definition(t, "t1", kind, change))
		assert.Equal(t, http.StatusCreated, code, "%v: %v", change, answer)
	}
	for _, status := range []string{"active", "inactive", "paused", ""} {
		taken(t, "manual", map[string]any{"status": status})
	}
	for _, action := range []string{"continue", "pause", "disable", ""} {
		taken(t, "manual", map[string]any{"error_handling": map[string]any{"on_error": action}})
	}
	for _, auth := range []string{"none", "hmac", "api_key", "bearer", "basic"} {
		taken(t, "webhook", map[string]any{"webhook": map[string]any{"path": "/a", "authentication": map[string]any{"type": auth}}})
	}
	for _, operator := range []string{"equals", "not_equals", "contains", "not_contains", "starts_with", "ends_with",
		"regex", "greater_than", "less_than", "exists", "not_exists"} {
		taken(t, "siem", siemWith(map[string]any{"conditions": []any{condition("user", operator, "^a.*")}}))
	}
	taken(t, "siem", siemWith(map[string]any{"conditions": []any{condition("user", "contains", "a(")}, "window_size": int64(time.Hour)}))
}

// TestRefusedSetUp_LogsOneWarning: a definition the caller got wrong is one warning in the
// controller's log, on a create and on an update.
func TestRefusedSetUp_LogsOneWarning(t *testing.T) {
	dir := captureAPILog(t)
	m := newRealTriggerManager()
	code, _ := apiCall(t, m, "POST", "/triggers", definition(t, "t1", "manual", nil))
	require.Equal(t, http.StatusCreated, code)
	aboveInfo := func() (lines []string) {
		require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))
		for _, entry := range readAPILogEntries(t, dir) {
			if level, _ := entry["level"].(string); level != "INFO" && level != "DEBUG" {
				lines = append(lines, fmt.Sprint(level, " ", entry["message"]))
			}
		}
		return lines
	}
	require.Empty(t, aboveInfo())

	code, _ = apiCall(t, m, "POST", "/triggers", definition(t, "t2", "manual", map[string]any{"status": "on"}))
	require.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, []string{"WARN Trigger create refused"}, aboveInfo())
	code, _ = apiCall(t, m, "PUT", "/triggers/t1", scheduleBody(t, "t1", "nonsense", "", "active"))
	require.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, []string{"WARN Trigger create refused", "WARN Trigger update refused"}, aboveInfo())
}
