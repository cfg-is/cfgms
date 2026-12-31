// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	_ "github.com/cfgis/cfgms/pkg/storage/providers/flatfile" // registers the provider of openTestConfigStore
)

// openTestConfigStore opens the registered flatfile provider's config store over a
// directory of its own: the store that holds workflows and scripts on a controller. A test
// that needs no other store uses it instead of a whole storage manager, which also creates
// every business table.
func openTestConfigStore(t *testing.T) cfgconfig.ConfigStore {
	t.Helper()
	provider, err := interfaces.GetStorageProvider("flatfile")
	require.NoError(t, err)
	store, err := provider.CreateConfigStore(map[string]interface{}{"root": t.TempDir()})
	require.NoError(t, err)
	return store
}

// Standard test workflows used across nested_workflow_test.go and error_workflow_test.go.
// Tests that invoke loadWorkflowByName must register these on the engine before executing.

var testNestedWorkflow = Workflow{
	Name: "test-nested-workflow",
	Variables: map[string]interface{}{
		"nested_result": "default",
	},
	Steps: []Step{
		{
			Name: "nested-delay",
			Type: StepTypeDelay,
			Delay: &DelayConfig{
				Duration: 1 * time.Millisecond,
				Message:  "Nested workflow executed",
			},
		},
	},
}

var errorHandlerWorkflow = Workflow{
	Name: "test-error-handler",
	Variables: map[string]interface{}{
		"handled":         "handled",
		"recovery_status": "handled",
		"resolution":      "error_resolved",
		"remediation":     "auto_fix_applied",
		"next_action":     "continue_execution",
	},
	Steps: []Step{
		{
			Name: "handle-error-step",
			Type: StepTypeDelay,
			Delay: &DelayConfig{
				Duration: 1 * time.Millisecond,
				Message:  "Error handled by recovery workflow",
			},
		},
	},
}

// waitForWorkflowCompletion waits for the workflow execution to fully complete.
//
// If the execution has a Done channel (created via ExecuteWorkflow), it waits on
// that channel which closes only after executeWorkflowAsync finishes all work
// including logging. This eliminates the race condition where tests exit while
// goroutines are still writing to stderr.
//
// If Done is nil (manually-created executions in tests), falls back to polling
// status until a terminal state is reached.
//
// Usage:
//
//	execution, err := engine.ExecuteWorkflow(ctx, workflow, nil)
//	require.NoError(t, err)
//	waitForWorkflowCompletion(t, execution, 2*time.Second)
//	assert.Equal(t, StatusCompleted, execution.GetStatus())
func waitForWorkflowCompletion(t *testing.T, execution *WorkflowExecution, timeout time.Duration) {
	t.Helper()

	if execution.Done != nil {
		select {
		case <-execution.Done:
			return
		case <-time.After(timeout):
			logAllGoroutineStacks(t)
			t.Fatalf("timeout waiting for workflow completion after %v, status: %s, execution_id: %s",
				timeout, execution.GetStatus(), execution.ID)
		}
		return
	}

	// Fallback: poll status for manually-created executions without Done channel
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for range ticker.C {
		status := execution.GetStatus()
		if status != StatusPending && status != StatusRunning {
			return
		}
		if time.Now().After(deadline) {
			logAllGoroutineStacks(t)
			t.Fatalf("timeout waiting for workflow completion after %v, status: %s, execution_id: %s",
				timeout, status, execution.ID)
		}
	}
}

// allGoroutineStacks returns a dump of every goroutine's stack. The buffer
// grows until the whole dump fits, so the output is never truncated.
func allGoroutineStacks() []byte {
	buf := make([]byte, 64*1024)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return buf[:n]
		}
		buf = make([]byte, 2*len(buf))
	}
}

// logAllGoroutineStacks writes a full all-goroutine stack dump to the test log.
// Called when a wait times out, so a CI failure shows which call was blocked.
func logAllGoroutineStacks(t *testing.T) {
	t.Helper()
	t.Logf("all goroutine stacks at timeout:\n%s", allGoroutineStacks())
}

// waitForWorkflowRunning polls until the workflow execution reaches StatusRunning.
// Use this to synchronize with async goroutine startup before performing actions
// like pause or cancel that require the workflow to be running.
func waitForWorkflowRunning(t *testing.T, execution *WorkflowExecution, timeout time.Duration) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()

	for range ticker.C {
		status := execution.GetStatus()
		if status == StatusRunning {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for workflow to reach running status after %v, status: %s, execution_id: %s",
				timeout, status, execution.ID)
		}
	}
}
