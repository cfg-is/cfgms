// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One way in (Epic #6900): a library script is queued only by a workflow script
// step. QueueExecution refuses one; QueueStepExecution queues it only with the step
// capability; the dispatcher's retry copy of an entry the queue holds is queued again.

func TestQueueExecution_RefusesALibraryScript(t *testing.T) {
	for name, qe := range map[string]*QueuedExecution{
		"script ref": {ExecutionID: "e-ref", ScriptRef: "lib", Shell: ShellBash},
		"script id":  {ExecutionID: "e-id", ScriptID: "lib", Shell: ShellBash},
		"pinned":     (&QueuedExecution{ExecutionID: "e-pin", ScriptRef: "lib"}).WithPin("t", "1.0.0", "h"),
	} {
		t.Run(name, func(t *testing.T) {
			q := newTestQueue(nil, time.Hour)
			defer q.Stop()
			require.ErrorIs(t, q.QueueExecution("dev", qe), ErrLibraryScriptNeedsStep)
			assert.Empty(t, q.PeekForDevice("dev"), "nothing is queued")
		})
	}
}

func TestQueueExecution_QueuesInlineCommandsAndStewardActions(t *testing.T) {
	q := newTestQueue(nil, time.Hour)
	defer q.Stop()
	require.NoError(t, q.QueueExecution("dev", &QueuedExecution{
		ExecutionID: "inline", Shell: ShellBash,
		Metadata: map[string]interface{}{"inline_script_content": "echo hi"},
	}))
	require.NoError(t, q.QueueExecution("dev", &QueuedExecution{
		ExecutionID: "action", Kind: QueueKindStewardAction,
		Action: &StewardActionSpec{Verb: "stop", TargetKind: "service", TargetName: "svc"},
	}))
	assert.Len(t, q.PeekForDevice("dev"), 2)
}

func TestQueueStepExecution_NeedsTheStepCapability(t *testing.T) {
	q := newTestQueue(nil, time.Hour)
	defer q.Stop()
	qe := &QueuedExecution{ExecutionID: "e1", ScriptRef: "lib", Shell: ShellBash}
	require.ErrorIs(t, q.QueueStepExecution(StepCapability{}, "dev", qe), ErrLibraryScriptNeedsStep,
		"the zero capability is not the step's")
	assert.Empty(t, q.PeekForDevice("dev"))

	require.NoError(t, q.QueueStepExecution(NewStepCapability(), "dev", qe))
	got := q.PeekForDevice("dev")
	require.Len(t, got, 1)
	assert.Equal(t, "lib", got[0].ScriptRef)
}

func TestQueueExecution_QueuesTheRetryCopyOfAQueuedStep(t *testing.T) {
	q := newTestQueue(nil, time.Hour)
	defer q.Stop()
	require.NoError(t, q.QueueStepExecution(NewStepCapability(), "dev",
		&QueuedExecution{ExecutionID: "e1", ScriptRef: "lib", Shell: ShellBash, Parameters: map[string]string{"a": "1"}}))
	stored := q.PeekForDevice("dev")
	require.Len(t, stored, 1)
	require.NoError(t, q.CancelExecution("dev", "e1"))

	require.NoError(t, q.QueueExecution("dev", stored[0].RetryCopy("e1-retry")),
		"the dispatcher's retry of the same queued step stays")
	got := q.PeekForDevice("dev")
	require.Len(t, got, 1)
	assert.Equal(t, "e1-retry", got[0].ExecutionID)
}

func TestQueueExecution_RefusesARetryCopyOfAnEntryTheQueueNeverHeld(t *testing.T) {
	q := newTestQueue(nil, time.Hour)
	defer q.Stop()
	made := &QueuedExecution{ExecutionID: "e1", ScriptRef: "lib", Shell: ShellBash}
	require.ErrorIs(t, q.QueueExecution("dev", made.RetryCopy("e1-retry")), ErrLibraryScriptNeedsStep)
	assert.Empty(t, q.PeekForDevice("dev"))
}
