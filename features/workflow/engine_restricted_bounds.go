// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Restricted run bounds and run guard (ADR-036 section 3).
//
// A restricted run is bounded in steps, loop iterations, fan-out and wall time,
// because delay and loops are a denial-of-service vector against the controller.
// It is also guarded: the engine calls the run guard before every step, so a
// revoked grant or an ended run reaches a running workflow at its next step.
// Unrestricted runs (ExecuteWorkflow) are neither bounded nor guarded.

const (
	// DefaultRestrictedMaxSteps bounds the steps one restricted run starts,
	// counting nested steps, loop-body steps and retries.
	DefaultRestrictedMaxSteps = 500
	// DefaultRestrictedMaxLoopIterations bounds the loop-body iterations one
	// restricted run starts, summed over every for, while and foreach loop in it.
	DefaultRestrictedMaxLoopIterations = 250
	// DefaultRestrictedMaxFanOut bounds the parallel branches a restricted run has
	// running at once, counting nested parallel steps.
	DefaultRestrictedMaxFanOut = 10
	// DefaultRestrictedMaxWallTime bounds the time from start to the end of a
	// restricted run.
	DefaultRestrictedMaxWallTime = 15 * time.Minute
)

var (
	// ErrRestrictedBoundExceeded is wrapped by the reason recorded when a
	// restricted run exceeds a step, iteration, fan-out or wall-time bound.
	ErrRestrictedBoundExceeded = errors.New("restricted run bound exceeded")
	// ErrRestrictedRunGuardStopped is wrapped by the reason recorded when the run
	// guard returns an error: the run has ended or its grant was revoked.
	ErrRestrictedRunGuardStopped = errors.New("restricted run stopped by the run guard")
)

// RunGuard reports whether a restricted run may continue. A non-nil error means
// the run has ended or its grant was revoked: the engine cancels the execution
// and records the error as the reason. The engine calls it before every step,
// possibly from concurrent parallel branches, so it must be safe for concurrent
// use and quick.
type RunGuard func(ctx context.Context) error

// RestrictedOptions are the per-run bounds and guard of a restricted execution.
// A zero or negative bound takes its default; a bound cannot be turned off.
type RestrictedOptions struct {
	// MaxSteps bounds the steps the run starts.
	MaxSteps int
	// MaxLoopIterations bounds the loop-body iterations the run starts in total.
	MaxLoopIterations int
	// MaxFanOut bounds the parallel branches the run has running at once.
	MaxFanOut int
	// MaxWallTime bounds the run's duration.
	MaxWallTime time.Duration
	// RunGuard is called before every step. Nil means no guard.
	RunGuard RunGuard
}

// withDefaults returns o with every unset bound replaced by its default.
func (o RestrictedOptions) withDefaults() RestrictedOptions {
	if o.MaxSteps <= 0 {
		o.MaxSteps = DefaultRestrictedMaxSteps
	}
	if o.MaxLoopIterations <= 0 {
		o.MaxLoopIterations = DefaultRestrictedMaxLoopIterations
	}
	if o.MaxFanOut <= 0 {
		o.MaxFanOut = DefaultRestrictedMaxFanOut
	}
	if o.MaxWallTime <= 0 {
		o.MaxWallTime = DefaultRestrictedMaxWallTime
	}
	return o
}

// restrictedState is the live accounting of one restricted run. It travels in the
// run's context, so every step, including those in parallel branches, reaches it.
type restrictedState struct {
	opts   RestrictedOptions
	cancel context.CancelFunc
	timer  *time.Timer

	// started and deadline are the run's wall-time window: deadline is absolute, so a
	// nested run that inherits the binding is bound by it after the run's timer
	// stopped. With the controller's ComposedWorkflowCheck a grant-bound run calls no
	// other workflow, so only an engine without that check starts one.
	started  time.Time
	deadline time.Time

	mu         sync.Mutex
	steps      int
	iterations int
	branches   int
	stopErr    error
	stopStatus ExecutionStatus
}

type restrictedStateKey struct{}

// loopBodyKey marks the context a loop step runs its body in, so the engine can
// recognise each iteration of the body without a hook in the loop executors.
type loopBodyKey struct{}

// loopBody identifies a loop step's body by its first step: the loop executors
// pass step.Steps itself to executeSteps for every iteration.
type loopBody struct {
	first *Step
	n     int
}

// RestrictedBudget is what a grant-bound run has consumed of its bounds. A run suspended at an approval gate keeps it in its checkpoint,
// so the tail that resumes continues the same budget. It holds no guard.
type RestrictedBudget struct {
	Steps      int           `json:"steps"`
	Iterations int           `json:"iterations"`
	Elapsed    time.Duration `json:"elapsed"`
}

// newRestrictedState starts the accounting for a run. cancel stops the run's
// execution; the wall-time timer stops it when MaxWallTime elapses.
func newRestrictedState(opts RestrictedOptions, cancel context.CancelFunc) *restrictedState {
	return newRestrictedStateFrom(opts, cancel, RestrictedBudget{})
}

// newRestrictedStateFrom is newRestrictedState for a run that already consumed
// part of its budget: the counters continue, and the wall time left is what the
// run had not used.
func newRestrictedStateFrom(opts RestrictedOptions, cancel context.CancelFunc, used RestrictedBudget) *restrictedState {
	now := time.Now()
	s := &restrictedState{opts: opts.withDefaults(), cancel: cancel, steps: used.Steps, iterations: used.Iterations}
	s.started = now.Add(-used.Elapsed)
	s.deadline = s.started.Add(s.opts.MaxWallTime)
	s.timer = time.AfterFunc(time.Until(s.deadline), func() {
		_ = s.exceeded("wall time %s", s.opts.MaxWallTime)
	})
	return s
}

// budget returns what the run has consumed so far and the bounds it runs under.
func (s *restrictedState) budget() RestrictedBudget {
	s.mu.Lock()
	defer s.mu.Unlock()
	return RestrictedBudget{Steps: s.steps, Iterations: s.iterations, Elapsed: time.Since(s.started)}
}

// acquireBranches reserves n concurrent branches of the whole grant-bound run (its
// parallel steps, fan-out workers, composed components and asynchronous children
// share one counter). The returned function gives them back. More than MaxFanOut at
// once stops the run.
func (s *restrictedState) acquireBranches(n int) (func(), error) {
	if _, err := s.stopped(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	over := s.branches+n > s.opts.MaxFanOut
	if !over {
		s.branches += n
	}
	s.mu.Unlock()
	if over {
		return nil, s.exceeded("more than %d parallel branches at once", s.opts.MaxFanOut)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.branches -= n
			s.mu.Unlock()
		})
	}, nil
}

// withRestrictedState returns ctx carrying the accounting of a restricted run,
// and the function that releases it once the run has ended. An unrestricted run
// gets ctx back unchanged and a release that does nothing.
func withRestrictedState(ctx context.Context, cancel context.CancelFunc, restricted bool, opts RestrictedOptions, used RestrictedBudget) (context.Context, func()) {
	if !restricted {
		return ctx, func() {}
	}
	state := newRestrictedStateFrom(opts, cancel, used)
	return context.WithValue(ctx, restrictedStateKey{}, state), state.release
}

// restrictedRunKey carries the grant binding of a run in its context, so a child
// the run starts (sub-workflow, composed workflow, error workflow) is bound to the
// same grant, guard, ceiling, script approver and shared bounds.
type restrictedRunKey struct{}

// withGrantBinding returns ctx naming run as the grant binding of every run started
// under it.
func withGrantBinding(ctx context.Context, run *RestrictedRun) context.Context {
	return context.WithValue(ctx, restrictedRunKey{}, run)
}

// inheritedGrantBinding returns the grant binding ctx carries, or nil.
func inheritedGrantBinding(ctx context.Context) *RestrictedRun {
	run, _ := ctx.Value(restrictedRunKey{}).(*RestrictedRun)
	return run
}

// bindGrantRun gives a grant-bound run its accounting and grant binding in ctx. A run
// that inherited its binding from a parent shares the parent's accounting (already in
// ctx) and is bound by the parent's absolute deadline, which it cancels on release;
// the parent's own timer stopping when the parent ends does not free it. used is what
// a run resumed from a checkpoint already consumed. guarded reports whether the run
// guard decides the grant before every step, which makes the origin check redundant.
func bindGrantRun(ctx context.Context, cancel context.CancelFunc, restricted *RestrictedRun, inherited bool, opts RestrictedOptions, used RestrictedBudget) (out context.Context, release func(), guarded bool) {
	switch {
	case restricted == nil:
		return ctx, func() {}, false
	case inherited:
		state := restrictedStateFrom(ctx)
		if state == nil {
			return ctx, func() {}, false
		}
		ctx, cancelDeadline := context.WithDeadline(ctx, state.deadline)
		return ctx, cancelDeadline, state.opts.RunGuard != nil
	}
	ctx, release = withRestrictedState(ctx, cancel, true, opts, used)
	return withGrantBinding(ctx, restricted), release, opts.RunGuard != nil
}

// holdBranches reserves n concurrent branches of the grant-bound run ctx belongs to
// and returns the function that gives them back. A run with no bounds in ctx (a plain
// run) holds nothing.
func (e *Engine) holdBranches(ctx context.Context, step Step, n int) (func(), error) {
	state := restrictedStateFrom(ctx)
	if state == nil {
		return func() {}, nil
	}
	release, err := state.acquireBranches(n)
	if err != nil {
		return func() {}, restrictedStopError(step, err)
	}
	return release, nil
}

func restrictedStateFrom(ctx context.Context) *restrictedState {
	s, _ := ctx.Value(restrictedStateKey{}).(*restrictedState)
	return s
}

// release stops the wall-time timer once the run has ended.
func (s *restrictedState) release() { s.timer.Stop() }

// stop records why the run ended and cancels its execution. The first reason
// wins; later calls change nothing.
func (s *restrictedState) stop(status ExecutionStatus, reason error) error {
	s.mu.Lock()
	first := s.stopErr == nil
	if first {
		s.stopErr, s.stopStatus = reason, status
	}
	recorded := s.stopErr
	s.mu.Unlock()
	if first {
		s.cancel()
	}
	return recorded
}

// stopped returns the recorded stop reason and the status the run ends in.
func (s *restrictedState) stopped() (ExecutionStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopStatus, s.stopErr
}

// exceeded records a bound violation and returns the recorded reason.
func (s *restrictedState) exceeded(format string, args ...interface{}) error {
	return s.stop(StatusFailed, fmt.Errorf("%w: %s", ErrRestrictedBoundExceeded, fmt.Sprintf(format, args...)))
}

// admitStep runs before every step of a restricted run: a run already stopped
// refuses the step, the guard is consulted, then the step is counted.
func (s *restrictedState) admitStep(ctx context.Context) error {
	if _, err := s.stopped(); err != nil {
		return err
	}
	if s.opts.RunGuard != nil {
		if err := s.opts.RunGuard(ctx); err != nil {
			return s.stop(StatusCancelled, fmt.Errorf("%w: %w", ErrRestrictedRunGuardStopped, err))
		}
	}
	s.mu.Lock()
	s.steps++
	over := s.steps > s.opts.MaxSteps
	s.mu.Unlock()
	if over {
		return s.exceeded("more than %d steps", s.opts.MaxSteps)
	}
	return nil
}

// admitIteration runs before every iteration of a loop body.
func (s *restrictedState) admitIteration() error {
	if _, err := s.stopped(); err != nil {
		return err
	}
	s.mu.Lock()
	s.iterations++
	over := s.iterations > s.opts.MaxLoopIterations
	s.mu.Unlock()
	if over {
		return s.exceeded("more than %d loop iterations", s.opts.MaxLoopIterations)
	}
	return nil
}

// peakFanOut is the most parallel branches step can have running at once: a
// parallel step runs its branches together with whatever each branch runs, any
// other step with children runs them one after another. It depends only on the
// workflow's shape, never on how branches are scheduled.
func peakFanOut(step Step) int {
	nested := 0
	for _, child := range step.Steps {
		peak := peakFanOut(child)
		if step.Type == StepTypeParallel {
			nested += peak
		} else if peak > nested {
			nested = peak
		}
	}
	if step.Type == StepTypeParallel {
		return len(step.Steps) + nested
	}
	return nested
}

// checkFanOut refuses a parallel step whose peak fan-out exceeds the bound.
func (s *restrictedState) checkFanOut(step Step) error {
	if _, err := s.stopped(); err != nil {
		return err
	}
	if peakFanOut(step) > s.opts.MaxFanOut {
		return s.exceeded("more than %d parallel branches at once", s.opts.MaxFanOut)
	}
	return nil
}

// restrictedStopError wraps a recorded stop reason as a workflow error no error
// policy retries.
func restrictedStopError(step Step, reason error) error {
	return NewWorkflowError(ErrorCodeCancellation, reason.Error(), step.Name, step.Type, reason)
}

// admitRestrictedStep is called before a step of a restricted execution runs.
func (e *Engine) admitRestrictedStep(ctx context.Context, step Step) error {
	state := restrictedStateFrom(ctx)
	if state == nil {
		// startWorkflow gives every restricted execution its state; only an
		// execution assembled by hand, outside the engine's start path, lacks one.
		return nil
	}
	if err := state.admitStep(ctx); err != nil {
		return restrictedStopError(step, err)
	}
	return nil
}

// markRestrictedLoopBody returns ctx marked with step's body when step is a loop.
func markRestrictedLoopBody(ctx context.Context, step Step) context.Context {
	switch step.Type {
	case StepTypeFor, StepTypeWhile, StepTypeForeach:
		if len(step.Steps) > 0 {
			return context.WithValue(ctx, loopBodyKey{}, loopBody{first: &step.Steps[0], n: len(step.Steps)})
		}
	}
	return ctx
}

// admitRestrictedIteration is called by executeSteps. When steps is the body of
// the loop the run is inside, the call is one iteration of that loop.
func (e *Engine) admitRestrictedIteration(ctx context.Context, steps []Step) error {
	if len(steps) == 0 {
		return nil
	}
	body, ok := ctx.Value(loopBodyKey{}).(loopBody)
	if !ok || body.first != &steps[0] || body.n != len(steps) {
		return nil
	}
	state := restrictedStateFrom(ctx)
	if state == nil {
		return nil
	}
	if err := state.admitIteration(); err != nil {
		return restrictedStopError(steps[0], err)
	}
	return nil
}

// admitRestrictedFanOut is called before a parallel step of a restricted
// execution starts its branches.
func (e *Engine) admitRestrictedFanOut(ctx context.Context, step Step) error {
	state := restrictedStateFrom(ctx)
	if state == nil {
		return nil
	}
	if err := state.checkFanOut(step); err != nil {
		return restrictedStopError(step, err)
	}
	return nil
}

// restrictedStop returns the reason and status a restricted execution was
// stopped with, or nil when it was not stopped.
func restrictedStop(execution *WorkflowExecution) (ExecutionStatus, error) {
	if execution.Restricted == nil || execution.Context == nil {
		return "", nil
	}
	if state := restrictedStateFrom(execution.Context); state != nil {
		return state.stopped()
	}
	return "", nil
}

// finishRestrictedStop ends execution in the status of its stop reason and
// records the reason as the execution's error. It reports whether the execution
// had been stopped.
func (e *Engine) finishRestrictedStop(execution *WorkflowExecution) bool {
	status, reason := restrictedStop(execution)
	if reason == nil {
		return false
	}
	details := NewWorkflowError(ErrorCodeCancellation, reason.Error(), execution.GetCurrentStep(), "", reason).
		WithVariableState(execution.Variables)
	execution.Finish(status, time.Now(), details.Error(), details)
	e.logger.Warn("Restricted workflow execution stopped",
		"execution_id", execution.ID,
		"status", string(status),
		"reason", details.FullError())
	return true
}
