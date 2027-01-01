// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func fanOutWorkflow(items int, maxConcurrency int, worker Step) Workflow {
	return Workflow{Name: "fan", Steps: []Step{{
		Name: "spread", Type: StepTypeFanOut,
		FanOut: &FanOutConfig{DataSource: "items", WorkerTemplate: worker, MaxConcurrency: maxConcurrency},
	}}}
}

func fanOutItems(n int) map[string]interface{} {
	items := make([]interface{}, n)
	for i := range items {
		items[i] = i
	}
	return map[string]interface{}{"items": items}
}

func startGrantWith(e *Engine, wf Workflow, vars map[string]interface{}, opts RestrictedOptions) (*WorkflowExecution, error) {
	return e.ExecuteRestrictedWorkflowWithOptions(asEdited(restrictedCtx(), wf), wf, vars,
		RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: restrictedTestTenant}, opts)
}

// Workers of a grant-bound run stay bound: the guard runs before each worker step, the
// step bound counts them, and the run stops as a plain bound or guard stop does.
func TestGrantRun_FanOutWorkersStayBound(t *testing.T) {
	loop := Step{Name: "w", Type: StepTypeFor, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: 1, End: 3}, Steps: []Step{restrictedDelayStep("tick")}}

	t.Run("guard stops the workers", func(t *testing.T) {
		engine, _ := newListEngine(t, listOf(StepPermissionIDs()...))
		var calls atomic.Int32
		guard := func(context.Context) error {
			if calls.Add(1) > 1 {
				return errors.New("grant revoked")
			}
			return nil
		}
		exec, err := startGrantWith(engine, fanOutWorkflow(3, 0, loop), fanOutItems(3), RestrictedOptions{RunGuard: guard})
		require.NoError(t, err)
		awaitDone(t, exec)
		assert.Equal(t, StatusCancelled, exec.GetStatus(), exec.GetError())
		assert.Contains(t, exec.GetError(), "grant revoked")
		assert.GreaterOrEqual(t, calls.Load(), int32(2), "the guard ran for worker steps")
	})

	t.Run("worker steps count against the step bound", func(t *testing.T) {
		engine, _ := newListEngine(t, listOf(StepPermissionIDs()...))
		exec, err := startGrantWith(engine, fanOutWorkflow(4, 0, restrictedDelayStep("w")), fanOutItems(4), RestrictedOptions{MaxSteps: 3})
		require.NoError(t, err)
		awaitDone(t, exec)
		assert.Equal(t, StatusFailed, exec.GetStatus())
		assert.Contains(t, exec.GetError(), "more than 3 steps")
	})

	t.Run("loop iterations in workers are bounded", func(t *testing.T) {
		engine, _ := newListEngine(t, listOf(StepPermissionIDs()...))
		looping := Step{Name: "w", Type: StepTypeFor, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: 1, End: 100}, Steps: []Step{restrictedDelayStep("tick")}}
		exec, err := startGrantWith(engine, fanOutWorkflow(2, 0, looping), fanOutItems(2), RestrictedOptions{MaxLoopIterations: 5})
		require.NoError(t, err)
		awaitDone(t, exec)
		assert.Equal(t, StatusFailed, exec.GetStatus())
		assert.Contains(t, exec.GetError(), "loop iterations")
	})
}

// A fan-out's workers count against the run's concurrent branches: every item at once
// when MaxConcurrency is unset, MaxConcurrency at a time otherwise.
func TestGrantRun_FanOutWorkersCountAgainstMaxFanOut(t *testing.T) {
	engine, _ := newListEngine(t, listOf(StepPermissionIDs()...))

	exec, err := startGrantWith(engine, fanOutWorkflow(5, 0, restrictedDelayStep("w")), fanOutItems(5), RestrictedOptions{MaxFanOut: 3})
	require.NoError(t, err)
	awaitDone(t, exec)
	assert.Equal(t, StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), "more than 3 parallel branches")

	exec, err = startGrantWith(engine, fanOutWorkflow(5, 2, restrictedDelayStep("w")), fanOutItems(5), RestrictedOptions{MaxFanOut: 3})
	require.NoError(t, err)
	awaitDone(t, exec)
	assert.Equal(t, StatusCompleted, exec.GetStatus(), "MaxConcurrency 2 keeps at most 2 workers running: %s", exec.GetError())

	// A plain run has no such bound.
	plain, err := startPlain(engine, fanOutWorkflow(12, 0, restrictedDelayStep("w")))
	require.NoError(t, err)
	awaitDone(t, plain)
}

// A worker never runs a script step, in a grant-bound run or a plain one: it has no
// Publication of its own.
func TestGrantRun_FanOutWorkerScriptStepIsRefused(t *testing.T) {
	wf := fanOutWorkflow(2, 0, scriptStep("w"))

	engine, scripts := newListEngine(t, listOf(StepPermissionIDs()...))
	exec, err := startGrantWith(engine, wf, fanOutItems(2), RestrictedOptions{})
	require.NoError(t, err)
	awaitDone(t, exec)
	assert.Equal(t, StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), ErrScriptStepNotRestricted.Error())
	assert.Zero(t, scripts.runs.Load())

	_, err = startPlain(engine, wf)
	require.ErrorIs(t, err, ErrScriptStepNotRestricted)

	// Even a plain run whose Publication verified refuses a worker's script step.
	parent := &WorkflowExecution{TenantID: restrictedTestTenant, PublicationVerified: true,
		Variables: map[string]interface{}{}, StepResults: map[string]StepResult{}, Context: context.Background()}
	worker := parent.derivedExecution("w", "w", context.Background())
	err = engine.executeScriptStep(context.Background(), scriptStep("s"), worker, "s")
	require.ErrorIs(t, err, ErrScriptStepNotRestricted)
	assert.Zero(t, scripts.runs.Load())
}

// Components that run at once count against the run's concurrent branches.
func TestGrantRun_ComposedComponentsCountAgainstMaxFanOut(t *testing.T) {
	engine, _ := newListEngine(t, listOf(StepPermissionIDs()...))
	leaf := Workflow{Name: "leaf", Steps: []Step{restrictedDelayStep("d")}}
	resolveEdited(engine, leaf)
	comps := []WorkflowComponent{{Name: "a", WorkflowName: "leaf"}, {Name: "b", WorkflowName: "leaf"}, {Name: "c", WorkflowName: "leaf"}}
	wf := Workflow{Name: "parent", Steps: []Step{{Name: "compose", Type: StepTypeComposite, Composite: &CompositeConfig{
		Strategy: CompositionStrategyParallel, FailurePolicy: CompositeFailurePolicyFail, Components: comps,
	}}}}
	exec, err := startGrantWith(engine, wf, nil, RestrictedOptions{MaxFanOut: 2})
	require.NoError(t, err)
	awaitDone(t, exec)
	assert.Equal(t, StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), "more than 2 parallel branches")

	exec, err = startGrantWith(engine, wf, nil, RestrictedOptions{MaxFanOut: 3})
	require.NoError(t, err)
	awaitDone(t, exec)
	assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
}

// An asynchronous child does not outlive its grant-bound parent's wall time: it is bound
// by the parent's absolute deadline, which the parent finishing does not lift.
func TestGrantRun_AsyncChildIsBoundByTheParentsDeadline(t *testing.T) {
	engine, _ := newListEngine(t, listOf(StepPermissionIDs()...))
	slow := Workflow{Name: "slow", Steps: []Step{{Name: "wait", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Minute}}}}
	resolveEdited(engine, slow)
	wf := Workflow{Name: "parent", Steps: []Step{{Name: "call", Type: StepTypeWorkflow,
		WorkflowCall: &WorkflowCallConfig{WorkflowName: "slow", Async: true}}}}
	exec, err := startGrantWith(engine, wf, nil, RestrictedOptions{MaxWallTime: 400 * time.Millisecond})
	require.NoError(t, err)
	awaitDone(t, exec)
	require.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())

	var kid *WorkflowExecution
	require.Eventually(t, func() bool {
		kids := executionsOf(engine, "slow")
		if len(kids) != 1 {
			return false
		}
		kid = kids[0]
		return true
	}, 5*time.Second, 10*time.Millisecond)
	select {
	case <-kid.Done:
	case <-time.After(5 * time.Second):
		t.Fatal("the async child outlived the parent's wall time")
	}
	assert.NotEqual(t, StatusCompleted, kid.GetStatus())
}

// grantRecord is the run record of a grant-bound run with a real origin.
func grantRecord(grantID, ceiling string) RunRecord {
	return RunRecord{
		StartedBy: RunInitiator{Kind: RunInitiatorAutomationGrant, ID: grantID},
		Authority: RunAuthorityGrant,
		GrantID:   grantID,
		Origin:    &business.RunOrigin{Kind: business.RunOriginGrant, ID: grantID, Tenant: ceiling, StartedAt: time.Now()},
	}
}

type resumeFixture struct {
	h       *approvalHarness
	engine  *Engine
	scripts *countingScriptExecutor
	guardOK atomic.Bool
	ended   []RestrictedRun
	endedMu sync.Mutex
}

func (f *resumeFixture) endedRuns() []RestrictedRun {
	f.endedMu.Lock()
	defer f.endedMu.Unlock()
	return append([]RestrictedRun(nil), f.ended...)
}

func newResumeFixture(t *testing.T, withGuard bool) *resumeFixture {
	t.Helper()
	f := &resumeFixture{h: newApprovalHarness(t), scripts: &countingScriptExecutor{}}
	f.guardOK.Store(true)
	opts := []EngineOption{WithScriptStepExecutor(f.scripts), WithContentPermissionLookup(listOf("workflow:create-approval", "workflow:execute")),
		WithRunBindingEnd(func(_ context.Context, run RestrictedRun) {
			f.endedMu.Lock()
			f.ended = append(f.ended, run)
			f.endedMu.Unlock()
		})}
	if withGuard {
		opts = append(opts, WithResumeGuard(func(_ context.Context, run RestrictedRun, _ string) (RunGuard, error) {
			return func(context.Context) error {
				if !f.guardOK.Load() {
					return errors.New("the automation run has ended or its grant is revoked")
				}
				return nil
			}, nil
		}))
	}
	f.engine = f.h.engine(opts...)
	return f
}

// suspend starts wf as a grant-bound run and returns the pending approval it stops at.
func (f *resumeFixture) suspend(t *testing.T, wf Workflow, rec RunRecord, opts RestrictedOptions) *business.WorkflowApproval {
	t.Helper()
	ctx := WithRunRecord(asEdited(tenantCtx(), wf), rec)
	exec, err := f.engine.ExecuteRestrictedWorkflowWithOptions(ctx, wf, nil,
		RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: approvalTestTenant}, opts)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 30*time.Second)
	require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), "error: %s", exec.GetError())
	pending, err := f.h.store.ListPending(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	f.h.decide(pending[0], business.ApprovalStatusApproved)
	return pending[0]
}

func (f *resumeFixture) resume(t *testing.T, p *business.WorkflowApproval) *WorkflowExecution {
	t.Helper()
	resumed, err := f.engine.ResumeFromApproval(context.Background(), p.TenantID, p.ApprovalID)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, resumed, 30*time.Second)
	return resumed
}

func gatedScriptWorkflow() Workflow {
	return Workflow{Name: "gated", Steps: []Step{gateStep("gate", time.Hour), scriptStep("after")}}
}

// A grant-bound run that suspended at an approval gate resumes only while its automation
// run is open and its grant valid: the guard is rebuilt for the tail and runs before its
// first step.
func TestGrantRun_ApprovalResumeStaysBoundToTheGrant(t *testing.T) {
	t.Parallel()
	t.Run("valid grant: the tail runs bound", func(t *testing.T) {
		f := newResumeFixture(t, true)
		p := f.suspend(t, gatedScriptWorkflow(), grantRecord("grant-1", approvalTestTenant), RestrictedOptions{})
		resumed := f.resume(t, p)
		assert.Equal(t, StatusCompleted, resumed.GetStatus(), "error: %s", resumed.GetError())
		require.NotNil(t, resumed.Restricted)
		assert.Equal(t, "grant-1", resumed.Restricted.GrantID)
		assert.EqualValues(t, 1, f.scripts.runs.Load(), "a grant-bound tail may run a script step")
	})

	t.Run("grant revoked or automation run ended while suspended: the tail stops", func(t *testing.T) {
		f := newResumeFixture(t, true)
		p := f.suspend(t, gatedScriptWorkflow(), grantRecord("grant-1", approvalTestTenant), RestrictedOptions{})
		f.guardOK.Store(false)
		resumed := f.resume(t, p)
		assert.Equal(t, StatusCancelled, resumed.GetStatus(), "error: %s", resumed.GetError())
		assert.Contains(t, resumed.GetError(), "grant is revoked")
		assert.Zero(t, f.scripts.runs.Load(), "no tail step ran")
	})

	t.Run("no guard can be rebuilt: the resume fails closed", func(t *testing.T) {
		f := newResumeFixture(t, false)
		p := f.suspend(t, gatedScriptWorkflow(), grantRecord("grant-1", approvalTestTenant), RestrictedOptions{})
		resumed := f.resume(t, p)
		assert.Equal(t, StatusFailed, resumed.GetStatus())
		assert.Contains(t, resumed.GetError(), ErrResumeGuardUnavailable.Error())
		assert.Zero(t, f.scripts.runs.Load())
	})

	t.Run("a binding that does not match the run record is refused", func(t *testing.T) {
		for name, rec := range map[string]RunRecord{
			"no origin":       func() RunRecord { r := grantRecord("grant-1", approvalTestTenant); r.Origin = nil; return r }(),
			"another grant":   func() RunRecord { r := grantRecord("grant-1", approvalTestTenant); r.Origin.ID = "grant-2"; return r }(),
			"another ceiling": func() RunRecord { r := grantRecord("grant-1", approvalTestTenant); r.Origin.Tenant = "other"; return r }(),
			"not grant-bound": func() RunRecord {
				r := grantRecord("grant-1", approvalTestTenant)
				r.Authority = RunAuthorityOwner
				return r
			}(),
			"record names none": {},
		} {
			f := newResumeFixture(t, true)
			p := f.suspend(t, gatedScriptWorkflow(), rec, RestrictedOptions{})
			resumed := f.resume(t, p)
			assert.Equal(t, StatusFailed, resumed.GetStatus(), name)
			assert.Contains(t, resumed.GetError(), errResumeUnbound.Error(), name)
			assert.Zero(t, f.scripts.runs.Load(), name)
		}
	})

	t.Run("the tail continues the budget the run had used", func(t *testing.T) {
		// The tail takes the default bounds, not stored ones; the steps used before the gate
		// (the delays and the gate) count against them.
		before := make([]Step, 0, DefaultRestrictedMaxSteps)
		for i := 0; i < DefaultRestrictedMaxSteps-2; i++ {
			before = append(before, Step{Name: fmt.Sprintf("d%d", i), Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Nanosecond}})
		}
		run := func(tail ...Step) *WorkflowExecution {
			f := newResumeFixture(t, true)
			steps := append(append([]Step{}, before...), gateStep("gate", time.Hour))
			wf := Workflow{Name: "gated", Steps: append(steps, tail...)}
			return f.resume(t, f.suspend(t, wf, grantRecord("grant-1", approvalTestTenant), RestrictedOptions{}))
		}
		over := run(scriptStep("a"), scriptStep("b"))
		assert.Equal(t, StatusFailed, over.GetStatus())
		assert.Contains(t, over.GetError(), "more than 500 steps")
		fits := run(scriptStep("a"))
		assert.Equal(t, StatusCompleted, fits.GetStatus(), "error: %s", fits.GetError())
	})
}

// A resumed grant-bound run that reaches a terminal status ends its run binding, once, so
// it no longer holds one of its grant's open-run slots; a run that suspended and has not
// resumed, and a run suspended again at a second gate, keep it.
func TestGrantRun_ResumedRunEndsItsBinding(t *testing.T) {
	rec := grantRecord("grant-1", approvalTestTenant)

	t.Run("completed tail", func(t *testing.T) {
		f := newResumeFixture(t, true)
		p := f.suspend(t, gatedScriptWorkflow(), rec, RestrictedOptions{})
		assert.Empty(t, f.endedRuns(), "a suspended run keeps its binding")
		resumed := f.resume(t, p)
		require.Equal(t, StatusCompleted, resumed.GetStatus(), "error: %s", resumed.GetError())
		assert.Equal(t, []RestrictedRun{{RunID: "run-1", GrantID: "grant-1", Ceiling: approvalTestTenant}}, f.endedRuns())
	})

	t.Run("tail stopped by the guard", func(t *testing.T) {
		f := newResumeFixture(t, true)
		p := f.suspend(t, gatedScriptWorkflow(), rec, RestrictedOptions{})
		f.guardOK.Store(false)
		f.resume(t, p)
		assert.Len(t, f.endedRuns(), 1)
	})

	t.Run("refused resume", func(t *testing.T) {
		f := newResumeFixture(t, false)
		p := f.suspend(t, gatedScriptWorkflow(), rec, RestrictedOptions{})
		f.resume(t, p)
		assert.Len(t, f.endedRuns(), 1)
	})

	t.Run("second gate keeps the binding", func(t *testing.T) {
		f := newResumeFixture(t, true)
		wf := Workflow{Name: "gated", Steps: []Step{gateStep("one", time.Hour), gateStep("two", time.Hour), scriptStep("after")}}
		p := f.suspend(t, wf, rec, RestrictedOptions{})
		resumed, err := f.engine.ResumeFromApproval(context.Background(), p.TenantID, p.ApprovalID)
		require.NoError(t, err)
		waitForWorkflowCompletion(t, resumed, 5*time.Second)
		require.Equal(t, StatusAwaitingApproval, resumed.GetStatus(), "error: %s", resumed.GetError())
		assert.Empty(t, f.endedRuns())
	})
}

// dependencyComposite is a composite of n independent components of workflow "leaf".
func dependencyComposite(n, maxConcurrency int) Workflow {
	comps := make([]WorkflowComponent, n)
	for i := range comps {
		comps[i] = WorkflowComponent{Name: string(rune('a' + i)), WorkflowName: "leaf"}
	}
	return Workflow{Name: "parent", Steps: []Step{{Name: "compose", Type: StepTypeComposite, Composite: &CompositeConfig{
		Strategy: CompositionStrategyDependency, FailurePolicy: CompositeFailurePolicyFail,
		Components: comps, MaxConcurrency: maxConcurrency,
	}}}}
}

// runningLeaves samples how many executions of name are unfinished, until stop is closed,
// and reports the most it saw at once.
func runningLeaves(e *Engine, name string, stop <-chan struct{}) <-chan int {
	peak := make(chan int, 1)
	go func() {
		most := 0
		for {
			running := 0
			for _, ex := range executionsOf(e, name) {
				select {
				case <-ex.Done:
				default:
					running++
				}
			}
			most = max(most, running)
			select {
			case <-stop:
				peak <- most
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	return peak
}

// A dependency composite honours MaxConcurrency, so the branches a grant-bound run
// reserved for it are the components running: never more.
func TestGrantRun_DependencyCompositeHonoursMaxConcurrency(t *testing.T) {
	leaf := Workflow{Name: "leaf", Steps: []Step{{Name: "wait", Type: StepTypeDelay, Delay: &DelayConfig{Duration: 40 * time.Millisecond}}}}

	t.Run("one at a time", func(t *testing.T) {
		engine, _ := newListEngine(t, listOf(StepPermissionIDs()...))
		resolveEdited(engine, leaf)
		stop := make(chan struct{})
		peak := runningLeaves(engine, "leaf", stop)
		exec, err := startGrantWith(engine, dependencyComposite(6, 1), nil, RestrictedOptions{MaxFanOut: 2})
		require.NoError(t, err)
		awaitDone(t, exec)
		close(stop)
		assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
		assert.Len(t, executionsOf(engine, "leaf"), 6)
		assert.LessOrEqual(t, <-peak, 1, "MaxConcurrency 1 runs one component at a time")
	})

	t.Run("more than the bound is refused", func(t *testing.T) {
		for _, c := range []int{3, 0} {
			engine, _ := newListEngine(t, listOf(StepPermissionIDs()...))
			resolveEdited(engine, leaf)
			exec, err := startGrantWith(engine, dependencyComposite(6, c), nil, RestrictedOptions{MaxFanOut: 2})
			require.NoError(t, err)
			awaitDone(t, exec)
			assert.Equal(t, StatusFailed, exec.GetStatus(), "MaxConcurrency %d", c)
			assert.Contains(t, exec.GetError(), "more than 2 parallel branches")
		}
	})
}

// When one component fails, the dependency composite waits for the components still
// running (cancelled) before it returns, so none outlives the step or its branch hold.
func TestGrantRun_DependencyCompositeWaitsForRunningComponentsOnFailure(t *testing.T) {
	// "fast" holds a step its own list does not allow, so it fails at its start.
	engine, _ := newListEngine(t, childLists(map[string][]string{"parent": {"workflow:execute"}, "fast": {}, "slow": {}}))
	resolveEdited(engine,
		Workflow{Name: "fast", Steps: []Step{formerlyDeniedSteps(unreachableURL)[StepTypeHTTP]}},
		Workflow{Name: "slow", Steps: []Step{{Name: "wait", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Minute}}}})
	wf := Workflow{Name: "parent", Steps: []Step{{Name: "guard", Type: StepTypeTry, Try: &TryConfig{
		Try: []Step{{Name: "compose", Type: StepTypeComposite, Composite: &CompositeConfig{
			Strategy: CompositionStrategyDependency, FailurePolicy: CompositeFailurePolicyFail,
			Components: []WorkflowComponent{{Name: "a", WorkflowName: "fast"}, {Name: "b", WorkflowName: "slow"}},
		}}},
		Catch: []CatchBlock{{Steps: []Step{{Name: "recover", Type: StepTypeParallel, Steps: []Step{
			restrictedDelayStep("r1"), restrictedDelayStep("r2")}}}}},
	}}}}
	exec, err := startGrantWith(engine, wf, nil, RestrictedOptions{MaxFanOut: 4})
	require.NoError(t, err)
	awaitDone(t, exec)
	assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
	for _, ex := range executionsOf(engine, "slow") {
		select {
		case <-ex.Done:
		default:
			t.Fatal("a component was still running after the step returned")
		}
	}
}

// A run record of grant authority whose checkpoint carries no grant binding is refused on
// resume: the binding was lost, and the tail must not run as an unbound run.
func TestGrantRun_ResumeRefusesALostGrantBinding(t *testing.T) {
	f := newResumeFixture(t, true)
	wf := Workflow{Name: "gated", Steps: []Step{gateStep("gate", time.Hour), restrictedDelayStep("after")}}
	rec := grantRecord("grant-1", approvalTestTenant)
	exec, err := f.engine.ExecuteWorkflow(WithRunRecord(asEdited(tenantCtx(), wf), rec), wf, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), "error: %s", exec.GetError())
	pending, err := f.h.store.ListPending(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	f.h.decide(pending[0], business.ApprovalStatusApproved)

	resumed := f.resume(t, pending[0])
	assert.Equal(t, StatusFailed, resumed.GetStatus())
	assert.Contains(t, resumed.GetError(), errResumeUnbound.Error())
}

// A child run that suspended at its own gate resumes still refusing script steps.
func TestGrantRun_ChildNoScriptsSurvivesAResume(t *testing.T) {
	f := newResumeFixture(t, true)
	child := Workflow{Name: "child", Steps: []Step{gateStep("gate", time.Hour), restrictedDelayStep("after")}}
	resolveEdited(f.engine, child)
	parent := Workflow{Name: "parent", Steps: []Step{grantCallStep("call", "child")}}
	exec, err := f.engine.ExecuteRestrictedWorkflow(WithRunRecord(asEdited(tenantCtx(), parent), grantRecord("grant-1", approvalTestTenant)), parent, nil,
		RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: approvalTestTenant})
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	pending, err := f.h.store.ListPending(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	f.h.decide(pending[0], business.ApprovalStatusApproved)

	resumed := f.resume(t, pending[0])
	assert.True(t, resumed.noScripts, "a child's resume keeps refusing script steps")
	require.NotNil(t, resumed.Restricted)
}

// The budget a resume restores is never below zero, and its bounds are the defaults.
func TestRestrictedBudget_ResumeValues(t *testing.T) {
	var none *RestrictedBudget
	assert.Equal(t, RestrictedBudget{}, none.used())
	b := &RestrictedBudget{Steps: -5, Iterations: -1, Elapsed: -time.Hour}
	assert.Equal(t, RestrictedBudget{}, b.used())
	b = &RestrictedBudget{Steps: 7, Iterations: 3, Elapsed: time.Second}
	assert.Equal(t, *b, b.used())
	assert.Equal(t, RestrictedOptions{}, none.options(nil))
}

// A grant-bound run whose approval expires while it is suspended ends its run binding.
func TestGrantRun_ExpiredApprovalEndsItsBinding(t *testing.T) {
	f := newResumeFixture(t, true)
	wf := Workflow{Name: "gated", Steps: []Step{gateStep("gate", 50*time.Millisecond), scriptStep("after")}}
	ctx := WithRunRecord(asEdited(tenantCtx(), wf), grantRecord("grant-1", approvalTestTenant))
	exec, err := f.engine.ExecuteRestrictedWorkflow(ctx, wf, nil, RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: approvalTestTenant})
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), "error: %s", exec.GetError())
	assert.Empty(t, f.endedRuns())

	time.Sleep(120 * time.Millisecond)
	require.NoError(t, f.engine.RecoverApprovals(context.Background()))
	assert.Equal(t, []RestrictedRun{{RunID: "run-1", GrantID: "grant-1", Ceiling: approvalTestTenant}}, f.endedRuns())
}
