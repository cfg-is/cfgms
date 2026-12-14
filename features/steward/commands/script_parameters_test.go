// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// runParamScript runs an execute_script command through handleExecuteScript with
// the real executor. params are merged into the command after a JSON encode and
// decode round trip, so values arrive as they do on the wire (nested objects
// become map[string]interface{}). It returns the recorded events and the log.
func runParamScript(t *testing.T, shell, body string, extra map[string]interface{}) ([]*cpTypes.Event, *capturingLogger) {
	t.Helper()
	return runParamCommand(t, shell, body, extra, nil)
}

// runParamCommand is runParamScript with direct: entries set on the command
// after the round trip, unchanged, as an in-process transport hands them over.
func runParamCommand(t *testing.T, shell, body string, extra, direct map[string]interface{}) ([]*cpTypes.Event, *capturingLogger) {
	t.Helper()
	capLog := &capturingLogger{}
	cb, getEvents := collectEvents()
	h, err := New(&Config{StewardID: "steward-test", OnStatus: cb, Logger: capLog})
	require.NoError(t, err)
	h.RegisterExecuteScriptHandler()

	params := map[string]interface{}{
		"script_content": base64.StdEncoding.EncodeToString([]byte(body)),
		"shell":          shell,
		"execution_id":   "exec-params",
	}
	for k, v := range extra {
		params[k] = v
	}
	wire, err := json.Marshal(params)
	require.NoError(t, err)
	var decoded map[string]interface{}
	require.NoError(t, json.Unmarshal(wire, &decoded))
	for k, v := range direct {
		decoded[k] = v
	}

	cmd := &cpTypes.Command{
		ID:        "cmd-exec-params",
		Type:      cpTypes.CommandExecuteScript,
		StewardID: "steward-test",
		Timestamp: time.Now(),
		Params:    decoded,
	}
	require.NoError(t, h.handleExecuteScript(context.Background(), cmd))
	return getEvents(), capLog
}

// paramProbeBody prints CFGMS_PARAM_TARGET_HOST between markers.
func paramProbeBody() string {
	if runtime.GOOS == "windows" {
		return `Write-Output ("V[" + $env:CFGMS_PARAM_TARGET_HOST + "]")`
	}
	return `printf 'V[%s]' "$CFGMS_PARAM_TARGET_HOST"`
}

// paramProbeLine returns the one stdout line paramProbeBody printed ("V[...]").
// Windows PowerShell may write other text to a redirected stdout (for example
// module-preparation progress on a fresh runner), so the probe line is found by
// its markers instead of comparing the whole stream; a missing line fails with
// the full stdout and stderr.
func paramProbeLine(t *testing.T, done *cpTypes.Event) string {
	t.Helper()
	stdout, _ := done.Details["stdout"].(string)
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "V[") && strings.HasSuffix(line, "]") {
			return line
		}
	}
	t.Fatalf("no V[...] line in script output\n--- stdout ---\n%q\n--- stderr ---\n%q\nexit_code=%v",
		stdout, done.Details["stderr"], done.Details["exit_code"])
	return ""
}

// leakToken is carried by every offending name and value in the refusal tests; a
// log line containing it means the handler logged a name or value of the command.
const leakToken = "Qz7LeakToken"

// assertRefusedWithoutLeak checks that the script did not run, that the refusal was
// reported with the fixed text, that the refusal was logged, and that no log line
// carries leakToken.
func assertRefusedWithoutLeak(t *testing.T, events []*cpTypes.Event, capLog *capturingLogger) {
	t.Helper()
	assert.Nil(t, firstEventOfType(events, cpTypes.EventScriptCompleted), "script must not run")
	failed := firstEventOfType(events, cpTypes.EventCommandFailed)
	require.NotNil(t, failed, "refusal must be reported")
	assert.Equal(t, "invalid script parameters", failed.Details["error"])
	assert.NotContains(t, fmt.Sprint(failed.Details), leakToken, "the refusal must not echo a name or value")
	lines := capLog.Lines()
	var logged bool
	for _, line := range lines {
		if strings.Contains(line, "refusing invalid parameters") {
			logged = true
		}
		assert.NotContains(t, line, leakToken, "a parameter name or value must never be logged")
	}
	assert.True(t, logged, "the refusal must be logged, so the leak check reads real log output")
}

func TestExecuteScriptHandler_LibraryParameters_InvalidSetRefused(t *testing.T) {
	tooMany := map[string]interface{}{}
	for i := 0; i <= maxScriptParameters; i++ {
		tooMany[fmt.Sprintf("%s_p%d", leakToken, i)] = leakToken + "-value"
	}
	cases := map[string]interface{}{
		"bad name":        map[string]interface{}{leakToken + "-bad-name": leakToken + "-value"},
		"leading digit":   map[string]interface{}{"1" + leakToken: leakToken + "-value"},
		"empty name":      map[string]interface{}{"": leakToken + "-value"},
		"non-string":      map[string]interface{}{leakToken + "_ok": 5},
		"null value":      map[string]interface{}{leakToken + "_ok": nil},
		"NUL in value":    map[string]interface{}{leakToken + "_ok": leakToken + "\x00b"},
		"case collision":  map[string]interface{}{leakToken + "_host": leakToken + "-a", strings.ToUpper(leakToken) + "_HOST": leakToken + "-b"},
		"too many":        tooMany,
		"not an object":   []interface{}{leakToken},
		"string instead":  leakToken + "_host=" + leakToken,
		"one bad of good": map[string]interface{}{"good": "x", leakToken + " bad": leakToken + "-value"},
	}
	for name, parameters := range cases {
		t.Run(name, func(t *testing.T) {
			marker := "RAN-" + strings.ReplaceAll(name, " ", "-")
			events, capLog := runParamScript(t, platformShell(), "echo "+marker, map[string]interface{}{
				"script_id":  "lib-1",
				"parameters": parameters,
			})
			assertRefusedWithoutLeak(t, events, capLog)
		})
	}
}

// An in-process transport may hand the dispatcher's map[string]string over
// without a JSON round trip: it is bound the same way as the decoded form.
func TestExecuteScriptHandler_LibraryParameters_StringMapBound(t *testing.T) {
	events, capLog := runParamCommand(t, platformShell(), paramProbeBody(),
		map[string]interface{}{"script_id": "lib-1"},
		map[string]interface{}{"parameters": map[string]string{"target_host": "a b'c"}})
	require.Nil(t, firstEventOfType(events, cpTypes.EventCommandFailed))
	done := firstEventOfType(events, cpTypes.EventScriptCompleted)
	require.NotNil(t, done)
	assert.Equal(t, "V[a b'c]", paramProbeLine(t, done))
	for _, line := range capLog.Lines() {
		assert.NotContains(t, line, "a b'c", "values must never be logged")
	}
}

// A map[string]string gets the same name, NUL, collision and count checks.
func TestExecuteScriptHandler_LibraryParameters_InvalidStringMapRefused(t *testing.T) {
	tooMany := map[string]string{}
	for i := 0; i <= maxScriptParameters; i++ {
		tooMany[fmt.Sprintf("%s_p%d", leakToken, i)] = leakToken + "-value"
	}
	cases := map[string]map[string]string{
		"bad name":       {leakToken + "-bad-name": leakToken + "-value"},
		"empty name":     {"": leakToken + "-value"},
		"NUL in value":   {leakToken + "_ok": leakToken + "\x00b"},
		"case collision": {leakToken + "_host": leakToken + "-a", strings.ToUpper(leakToken) + "_HOST": leakToken + "-b"},
		"too many":       tooMany,
	}
	for name, parameters := range cases {
		t.Run(name, func(t *testing.T) {
			marker := "RAN-" + strings.ReplaceAll(name, " ", "-")
			events, capLog := runParamCommand(t, platformShell(), "echo "+marker,
				map[string]interface{}{"script_id": "lib-1"},
				map[string]interface{}{"parameters": parameters})
			assertRefusedWithoutLeak(t, events, capLog)
		})
	}
}

func TestExecuteScriptHandler_InlineCommandParameters_IgnoredWithWarning(t *testing.T) {
	events, capLog := runParamScript(t, platformShell(), paramProbeBody(), map[string]interface{}{
		// script_id omitted: inline command
		"parameters": map[string]interface{}{"target_host": "secret-value-xyz"},
	})
	require.Nil(t, firstEventOfType(events, cpTypes.EventCommandFailed))
	done := firstEventOfType(events, cpTypes.EventScriptCompleted)
	require.NotNil(t, done)
	assert.Equal(t, "V[]", paramProbeLine(t, done))

	var warned bool
	for _, line := range capLog.Lines() {
		assert.NotContains(t, line, "secret-value-xyz", "values must never be logged")
		if strings.Contains(line, "ignoring parameters on inline command") {
			warned = true
		}
	}
	assert.True(t, warned, "inline command carrying parameters must log a warning")
}
