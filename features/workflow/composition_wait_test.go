// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A step that runs another workflow and waits for it returns only after that run has
// ended, also when the step's timeout or a failed sibling cancels it. The run-finished
// hook, which the engine calls just before a run's Done closes, holds the end of the
// cancelled run open, so a step that returned at the cancel would always be seen.
func TestComposition_ACancelledRunEndsBeforeItsStep(t *testing.T) {
	t.Parallel()
	const timeout = 50 * time.Millisecond
	composite := func(strategy CompositionStrategy, limit time.Duration, comps ...WorkflowComponent) Step {
		return Step{Name: "start", Type: StepTypeComposite, Composite: &CompositeConfig{
			Strategy: strategy, FailurePolicy: CompositeFailurePolicyFail, Timeout: limit, Components: comps}}
	}
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	slow := WorkflowComponent{Name: "slow", WorkflowName: "slow"}
	slowWithTimeout := WorkflowComponent{Name: "slow", WorkflowName: "slow", Timeout: timeout}

	for name, step := range map[string]Step{
		"dependency, a sibling fails": composite(CompositionStrategyDependency, 0, slow,
			WorkflowComponent{Name: "first", WorkflowName: "quick"},
			WorkflowComponent{Name: "bad", WorkflowName: "no-such-workflow", DependsOn: []string{"first"}}),
		"dependency, step timeout":  composite(CompositionStrategyDependency, timeout, slow),
		"parallel, step timeout":    composite(CompositionStrategyParallel, timeout, slow),
		"sequential, step timeout":  composite(CompositionStrategySequential, timeout, slow),
		"pipeline, step timeout":    composite(CompositionStrategyPipeline, timeout, slow),
		"conditional, step timeout": composite(CompositionStrategyConditional, timeout, slow),
		"component timeout":         composite(CompositionStrategySequential, 0, slowWithTimeout),
		"workflow step timeout": {Name: "start", Type: StepTypeWorkflow,
			WorkflowCall: &WorkflowCallConfig{WorkflowName: "slow", Timeout: timeout}},
		"error workflow timeout": {Name: "start", Type: StepTypeErrorWorkflow,
			ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "slow", Timeout: timeout}},
	} {
		t.Run(name, func(t *testing.T) {
			hold := func(run FinishedRun) {
				if run.WorkflowName == "slow" {
					time.Sleep(200 * time.Millisecond)
				}
			}
			e := newExecutionStoreEngine(t, store, WithRunFinishedHook(hold))
			permitEveryStep(e)
			resolveEdited(e, Workflow{Name: "slow", Steps: []Step{delayStep("wait", time.Minute)}},
				Workflow{Name: "quick", Steps: []Step{delayStep("wait", timeout)}})
			started := time.Now()
			parent, err := runEdited(e, runRecordCtx("client-1", manualRunRecord), Workflow{Name: "parent", Steps: []Step{step}}, nil)
			require.NoError(t, err)
			awaitDone(t, parent)

			assert.Equal(t, StatusFailed, parent.GetStatus())
			assert.Less(t, time.Since(started), 30*time.Second, "the cancel ends the called run, the step does not wait it out")
			children := executionsOf(e, "slow")
			require.Len(t, children, 1)
			select {
			case <-children[0].Done:
			default:
				t.Fatal("the called run was still going after its step returned")
			}
		})
	}
}

// A run cancelled while it waits at a breakpoint ends as cancelled: the step that started
// it, which waits for that end, does not hang on a debugger that sends nothing more. The
// step it was paused on does not run, also when that step would ignore the cancel.
func TestDebugBreakpoint_ACancelledRunLeavesIt(t *testing.T) {
	addToGroup := Step{Name: "second", Type: StepTypeWaitGroup,
		WaitGroup: &WaitGroupConfig{Name: "group", Action: WaitGroupActionAdd, Count: 1}}
	cancel := func(_ DebugEngine, _ string, run *WorkflowExecution) error { run.Cancel(); return nil }
	stop := func(debugger DebugEngine, sessionID string, _ *WorkflowExecution) error {
		return debugger.StepExecution(sessionID, DebugActionStop)
	}
	for name, tc := range map[string]struct {
		paused Step
		end    func(DebugEngine, string, *WorkflowExecution) error
	}{
		"cancel, the step honors it":     {delayStep("second", time.Minute), cancel},
		"cancel, the step ignores it":    {addToGroup, cancel},
		"debugger stop, step ignores it": {addToGroup, stop},
	} {
		t.Run(name, func(t *testing.T) {
			engine, _ := createTestEngineWithDebug(t)
			debugger := engine.GetDebugEngine()
			run, err := engine.ExecuteWorkflow(execStoreCtx("client-1"), Workflow{Name: "debugged", Steps: []Step{
				delayStep("first", 300*time.Millisecond), tc.paused}}, nil)
			require.NoError(t, err)
			session, err := debugger.StartDebugSession(execStoreCtx("client-1"), run.ID, DebugSettings{})
			require.NoError(t, err)
			_, err = debugger.SetBreakpoint(session.ID, "second", nil)
			require.NoError(t, err)
			eventually(t, "the run waits at the breakpoint", func() bool { return run.GetStatus() == StatusPaused })

			require.NoError(t, tc.end(debugger, session.ID, run))
			awaitDone(t, run)
			assert.Equal(t, StatusCancelled, run.GetStatus())
			assert.Len(t, run.GetStepResults(), 1, "only the first step ran, not the one the run was paused on")
		})
	}
}
