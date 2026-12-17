// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import "errors"

// ErrLibraryScriptNeedsStep refuses to queue a library script from anywhere but a
// workflow script step (Epic #6900: one way in).
var ErrLibraryScriptNeedsStep = errors.New("a library script is queued only by a step of a workflow run")

// StepCapability is what a workflow script step holds to queue a library script.
// The zero value holds nothing. Only the workflow script step
// (features/workflow/nodes) calls NewStepCapability, and only it and the run it
// starts (controllerrun.StartScriptStep) call QueueStepExecution: an architecture
// test (TestOneWayIn_*) fails on any other non-test caller.
type StepCapability struct{ held bool }

// NewStepCapability returns the capability of a workflow script step.
func NewStepCapability() StepCapability { return StepCapability{held: true} }

// QueueStepExecution queues an execution of a workflow script step, library script
// or not, as QueueExecution does. Without the step capability it queues nothing and
// returns ErrLibraryScriptNeedsStep.
func (q *ExecutionQueue) QueueStepExecution(step StepCapability, deviceID string, execution *QueuedExecution) error {
	if !step.held {
		return ErrLibraryScriptNeedsStep
	}
	return q.enqueue(deviceID, execution)
}

// isLibraryScript reports whether the execution names a library script: the
// steward is sent the stored script it names, not inline content or an action.
func (e *QueuedExecution) isLibraryScript() bool {
	return e.ScriptRef != "" || e.ScriptID != ""
}
