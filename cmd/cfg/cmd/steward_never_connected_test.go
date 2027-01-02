// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// neverConnectedRow is a steward as a controller answers it when it never connected.
// lastAttempt is left out when empty.
func neverConnectedRow(lastAttempt string) map[string]interface{} {
	never := map[string]interface{}{"registered_at": "2026-12-31T10:00:00Z", "waiting_seconds": 7500}
	if lastAttempt != "" {
		never["last_attempt_at"] = lastAttempt
	}
	return map[string]interface{}{
		"id": "steward-abc123", "status": "registered", "connection_state": "disconnected",
		"last_seen": "2026-12-31T10:00:00Z", "never_connected": never,
		"health_reasons": []map[string]string{{
			"component": "control_connection", "code": "connection.unknown",
			"message": "The steward has not reported why its control connection is not open.",
		}},
	}
}

// runStewardAgainst runs run against a controller that answers every steward read with
// row, and returns what it printed.
func runStewardAgainst(t *testing.T, row map[string]interface{}, run func() error) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body interface{}
		switch r.URL.Path {
		case "/api/v1/registration/pending":
			body = []interface{}{}
		case "/api/v1/stewards", "/api/v1/fleet/resolve":
			body = map[string]interface{}{"data": []interface{}{row}}
		default:
			body = map[string]interface{}{"data": row}
		}
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))
	t.Cleanup(server.Close)

	origURL, origInsecure := stewardURL, stewardTLSInsecure
	t.Cleanup(func() { stewardURL, stewardTLSInsecure = origURL, origInsecure })
	stewardURL, stewardTLSInsecure = server.URL, true

	return captureStdout(t, func() { require.NoError(t, run()) })
}

func stewardListRuns() map[string]func() error {
	return map[string]func() error{
		"plain":    func() error { return runStewardList(stewardListCmd, nil) },
		"selector": func() error { return runStewardList(stewardListCmd, []string{"all"}) },
	}
}

func stewardStatusRun() error {
	return runStewardStatus(stewardStatusCmd, []string{"steward-abc123"})
}

func TestStewardList_NeverConnected(t *testing.T) {
	for name, run := range stewardListRuns() {
		t.Run(name, func(t *testing.T) {
			out := runStewardAgainst(t, neverConnectedRow(""), run)
			assert.Contains(t, out, "registered (never connected)")
			assert.Contains(t, out, "never, registered 2026-12-31 10:00:00, waiting 2h5m")
			assert.Contains(t, out, "connection.unknown")
		})
	}
}

func TestStewardList_WithoutNeverConnected(t *testing.T) {
	// A controller that does not send the field answers the same way.
	row := neverConnectedRow("")
	delete(row, "never_connected")
	delete(row, "health_reasons")
	for name, run := range stewardListRuns() {
		t.Run(name, func(t *testing.T) {
			out := runStewardAgainst(t, row, run)
			assert.Contains(t, out, "registered")
			assert.Contains(t, out, "2026-12-31 10:00:00")
			assert.NotContains(t, out, "never")
			assert.NotContains(t, out, "waiting")
		})
	}
}

func TestStewardStatus_NeverConnected(t *testing.T) {
	out := runStewardAgainst(t, neverConnectedRow(""), stewardStatusRun)
	assert.Contains(t, out, "Status:           registered\n"+
		"Never connected:  registered 2026-12-31 10:00:00, waiting 2h5m\n"+
		"Last attempt:     unknown\n")
	assert.Contains(t, out, "Last Seen:        never\n")
	assert.Contains(t, out, "[control_connection] connection.unknown: The steward has not reported why")

	out = runStewardAgainst(t, neverConnectedRow("2026-12-31T12:04:10Z"), stewardStatusRun)
	assert.Contains(t, out, "Last attempt:     2026-12-31 12:04:10\n")
}

func TestStewardStatus_WithoutNeverConnected(t *testing.T) {
	row := neverConnectedRow("")
	delete(row, "never_connected")
	out := runStewardAgainst(t, row, stewardStatusRun)
	assert.NotContains(t, out, "Never connected:")
	assert.NotContains(t, out, "Last attempt:")
	assert.Contains(t, out, "Last Seen:        2026-12-31 10:00:00\n")
}

func TestStewardNeverConnected_HostileText(t *testing.T) {
	const hostile = "x\x1b[2J\nforged"
	row := neverConnectedRow("")
	for _, field := range []string{"id", "connection_state", "key_protection_level", "key_algorithm", "tenant_id", "group"} {
		row[field] = hostile
	}
	row["status"] = "registered\x1b[2J\nforged"
	row["version"] = "1.0\x1b[2J\nforged"
	row["dna"] = map[string]any{"hostname": "h\x1b[2J\nforged", "os": "o\x1b[2J\nforged", "architecture": "a\nforged"}
	row["health_reasons"] = []map[string]string{{
		"component": "control_connection",
		"code":      "connection.\x1b]0;x\x07unknown\tcolumn",
		"message":   "why\r\nForged line:\x1b[31m",
	}}
	runs := stewardListRuns()
	runs["status"] = func() error { return runStewardStatus(stewardStatusCmd, []string{"all"}) }
	runs["status of two stewards"] = func() error {
		payload, err := json.Marshal(map[string]any{"data": row})
		if err != nil {
			return err
		}
		one, two := StewardInfo{ID: hostile}, StewardInfo{ID: "second\nforged"}
		printStewardStatusResults([]StewardInfo{one, two}, map[string]fanOutResult{
			stewardKey(one): {Payload: payload}, stewardKey(two): {Payload: payload},
		})
		return nil
	}
	for name, run := range runs {
		t.Run(name, func(t *testing.T) {
			out := runStewardAgainst(t, row, run)
			assert.NotContains(t, out, "\x1b")
			assert.NotContains(t, out, "\x07")
			assert.NotContains(t, out, "\r")
			assert.NotContains(t, out, "\nforged")
			assert.NotContains(t, out, "\nForged line:")
		})
	}
}

// The error lines name the device by its hostname and ID, which the terminal must not act on.
func TestPrintStewardStatusResults_HostileNameInErrors(t *testing.T) {
	const hostile = "x\x1b[2J\nforged"
	failed, unreadable := StewardInfo{ID: "one" + hostile}, StewardInfo{ID: "two" + hostile}
	var out string
	errOut := captureStderr(t, func() {
		out = captureStdout(t, func() {
			printStewardStatusResults([]StewardInfo{failed, unreadable}, map[string]fanOutResult{
				stewardKey(failed):     {Err: errors.New("no answer")},
				stewardKey(unreadable): {Payload: json.RawMessage("{")},
			})
		})
	})
	assert.Contains(t, errOut, "error: "+sanitizeTerminal(stewardKey(failed))+": no answer\n")
	assert.Contains(t, errOut, "error: "+sanitizeTerminal(stewardKey(unreadable))+": failed to parse result: ")
	for _, text := range []string{out, errOut} {
		assert.NotContains(t, text, "\x1b")
		assert.NotContains(t, text, "\nforged")
	}
}

func TestFormatWaiting(t *testing.T) {
	for seconds, want := range map[int64]string{
		-5:     "0s",
		0:      "0s",
		45:     "45s",
		60:     "1m",
		3599:   "59m",
		3600:   "1h",
		7500:   "2h5m",
		86400:  "1d",
		273600: "3d4h",
	} {
		assert.Equal(t, want, formatWaiting(seconds), "%d seconds", seconds)
	}
}
