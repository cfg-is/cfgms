// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// The log lines of a variable that a person changes, of a nested workflow's output and of
// a replayed call that fails name the variables and the destination.
func TestLogLines_NameVariablesAndDestination(t *testing.T) {
	const value = "run-variable-value"
	logDir := pkgtesting.LogToFile(t)
	engine, _ := createTestEngineWithDebug(t)
	ctx := execStoreCtx("test-tenant")
	execution, err := engine.ExecuteWorkflow(ctx, createTestWorkflow(), map[string]interface{}{"region": value})
	require.NoError(t, err)
	debugEngine := engine.GetDebugEngine()
	session, err := debugEngine.StartDebugSession(ctx, execution.ID, DebugSettings{MaxHistorySize: 100})
	require.NoError(t, err)

	require.NoError(t, debugEngine.UpdateVariable(session.ID, "region", value+"-new"))

	nested, err := engine.ExecuteWorkflow(ctx, createTestWorkflow(), map[string]interface{}{"result": value})
	require.NoError(t, err)
	applyNestedOutputMappings(logging.ForModule("workflow"), map[string]string{"answer": "result"}, nested, execution)
	mapped, _ := execution.GetVariable("answer")
	require.Equal(t, value, mapped)

	server := httptest.NewServer(http.NotFoundHandler())
	server.Close() // nothing listens there any more
	session.mutex.Lock()
	session.APICallLog = append(session.APICallLog, APICallInfo{ID: "call", Method: http.MethodGet, URL: server.URL + "/" + value + "?q=" + value, CanReplay: true})
	session.mutex.Unlock()
	replayed, err := debugEngine.ReplayAPICall(session.ID, "call")
	require.NoError(t, err)
	require.NotEmpty(t, replayed.Error)

	waitForWorkflowCompletion(t, execution, 10*time.Second)
	waitForWorkflowCompletion(t, nested, 10*time.Second)
	require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))
	lines := map[string]string{}
	for _, entry := range pkgtesting.ReadLogEntries(t, logDir) {
		line, err := json.Marshal(entry)
		require.NoError(t, err)
		assert.NotContains(t, string(line), value)
		message, _ := entry["message"].(string)
		lines[message] = string(line)
	}
	assert.Contains(t, lines["Updated variable during debug"], `"variable_name":"region"`)
	assert.Contains(t, lines["Mapped output variable"], `"nested_var":"result"`)
	assert.Contains(t, lines["Replay HTTP request failed"], server.URL)
}
