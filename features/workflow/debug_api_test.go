// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	_ "github.com/cfgis/cfgms/pkg/logging/providers/file" // registers the "file" provider used by this test
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// TestDebugAPI_SanitizesActionInLogFile covers the log-injection finding at
// features/workflow/debug_api.go:184 (Issue #4086): StepExecution logs
// req.Action, a DebugAction-typed field decoded straight from the request body.
//
// DebugAPI.logger is a concrete *logging.ModuleLogger with no injectable
// interface, so the only way to observe what actually reaches the sink is to
// point the global logging manager at a real file provider and read back the
// written JSON line — this exercises the real ModuleLogger -> LoggingManager
// -> FileProvider path end to end rather than a fake.
//
// req.Action is deliberately the field under test rather than "error" or
// "execution_id" (also flagged at other call sites in this file): pkg/logging's
// keysAndValuesToMap runs every field through sanitizeValueRecursive before a
// ModuleLogger call ever reaches a provider, and that recursive sanitizer's
// type switch already catches plain `string` and `error` values by their exact
// Go type — so a call site logging a bare `string` or `error` is redundantly
// safe at the sink regardless of the SanitizeLogValue wrap this story adds,
// which would make a revert of that wrap invisible to a sink-level test. A type
// switch matches concrete types exactly: DebugAction ("type DebugAction
// string", no String()/Error() method) does not match any case in that switch
// and falls through to `default: return v` unsanitized. That makes the action
// field the one flagged site in this file where the call-site wrap is not
// merely defense-in-depth but the only thing standing between attacker input
// and the log file, and the only one where an end-to-end test through the real
// sink can actually fail on revert.
//
// This fails on revert: removing the logging.SanitizeLogValue wrap around
// string(req.Action) at that call site writes the raw control-character value
// into the log file's "action" field.
//
// Global logging state is process-wide, so this test cannot run t.Parallel().
func TestDebugAPI_SanitizesActionInLogFile(t *testing.T) {
	tmpDir := pkgtesting.LogToFile(t)

	engine := NewEngine(nil, logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	debugEngine := NewDebugEngine(engine, logging.NewNoopLogger())
	api := NewDebugAPI(debugEngine, logging.NewNoopLogger())

	// No debug session exists for "nonexistent-session", so
	// DebugEngine.StepExecution fails before ever inspecting the action value —
	// the API logs the attacker-supplied action purely because it was decoded
	// off the request, not because it was semantically meaningful.
	const controlAction = DebugAction("step\x07evil")
	body, err := json.Marshal(StepExecutionRequest{Action: controlAction})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/debug/sessions/nonexistent-session/step", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	api.StepExecution(rec, req)
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))

	entries := pkgtesting.ReadLogEntries(t, tmpDir)
	found := false
	for _, e := range entries {
		if e["message"] != "Failed to execute debug step" {
			continue
		}
		fields, _ := e["fields"].(map[string]interface{})
		actionVal, ok := fields["action"].(string)
		if !ok {
			continue
		}
		found = true
		if strings.Contains(actionVal, string(controlAction)) {
			t.Fatalf("log entry contains the raw control-character action: %q", actionVal)
		}
		require.Equal(t, logging.SanitizeLogValue(string(controlAction)), actionVal)
	}
	require.True(t, found, "expected a 'Failed to execute debug step' log entry with an action field")
}
