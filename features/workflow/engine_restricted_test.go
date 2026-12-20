// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

const restrictedTestTenant = "tenant-a"

// countingScriptExecutor is a script step executor that counts the steps that
// reach it, so a test can prove nothing ran.
type countingScriptExecutor struct {
	runs atomic.Int32
}

func (c *countingScriptExecutor) ExecuteStep(_ context.Context, _ Step, _ *WorkflowExecution) (StepResult, error) {
	c.runs.Add(1)
	return StepResult{Status: StatusCompleted}, nil
}

func newRestrictedEngine(t *testing.T) (*Engine, *countingScriptExecutor) {
	t.Helper()
	scripts := &countingScriptExecutor{}
	engine := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		WithScriptStepExecutor(scripts),
	)
	t.Cleanup(func() { engine.Shutdown() })
	return engine, scripts
}

func restrictedCtx() context.Context {
	return context.WithValue(context.Background(), ctxkeys.TenantID, restrictedTestTenant)
}

func runRestricted(engine *Engine, wf Workflow, vars map[string]interface{}) (*WorkflowExecution, error) {
	permitEveryStep(engine)
	return engine.ExecuteRestrictedWorkflow(asEdited(restrictedCtx(), wf), wf, vars,
		RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: restrictedTestTenant})
}

func scriptStep(name string) Step {
	return Step{Name: name, Type: StepTypeScript, Config: map[string]interface{}{"script_id": "s1"}}
}

func restrictedDelayStep(name string) Step {
	return Step{Name: name, Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}
}

func notifyStep(name, url string) Step {
	return Step{Name: name, Type: StepTypeNotify, Notify: &NotifyConfig{URL: url, Title: "t"}}
}

// stepTypeConstants returns every StepType constant declared in types.go, read
// from the source so a type added later is enumerated without editing the test.
func stepTypeConstants(t *testing.T) map[string]StepType {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "types.go", nil, 0)
	require.NoError(t, err)
	found := map[string]StepType{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs := spec.(*ast.ValueSpec)
			ident, ok := vs.Type.(*ast.Ident)
			if !ok || ident.Name != "StepType" {
				continue
			}
			for i, name := range vs.Names {
				lit, ok := vs.Values[i].(*ast.BasicLit)
				require.True(t, ok, "StepType constant %s must be a string literal", name.Name)
				value, err := strconv.Unquote(lit.Value)
				require.NoError(t, err)
				found[name.Name] = StepType(value)
			}
		}
	}
	require.NotEmpty(t, found)
	return found
}

// nestings wrap a step inside every nested body shape the engine executes.
var nestings = map[string]func(Step) Step{
	"top level":   func(s Step) Step { return s },
	"sequential":  func(s Step) Step { return Step{Name: "wrap", Type: StepTypeSequential, Steps: []Step{s}} },
	"parallel":    func(s Step) Step { return Step{Name: "wrap", Type: StepTypeParallel, Steps: []Step{s}} },
	"conditional": func(s Step) Step { return Step{Name: "wrap", Type: StepTypeConditional, Steps: []Step{s}} },
	"for":         func(s Step) Step { return Step{Name: "wrap", Type: StepTypeFor, Steps: []Step{s}} },
	"while":       func(s Step) Step { return Step{Name: "wrap", Type: StepTypeWhile, Steps: []Step{s}} },
	"foreach":     func(s Step) Step { return Step{Name: "wrap", Type: StepTypeForeach, Steps: []Step{s}} },
	"try body":    func(s Step) Step { return Step{Name: "wrap", Type: StepTypeTry, Try: &TryConfig{Try: []Step{s}}} },
	"try finally": func(s Step) Step { return Step{Name: "wrap", Type: StepTypeTry, Try: &TryConfig{Finally: []Step{s}}} },
	"try catch": func(s Step) Step {
		return Step{Name: "wrap", Type: StepTypeTry, Try: &TryConfig{Catch: []CatchBlock{{Steps: []Step{s}}}}}
	},
	"switch case": func(s Step) Step {
		return Step{Name: "wrap", Type: StepTypeSwitch, Switch: &SwitchConfig{Cases: []SwitchCase{{Steps: []Step{s}}}}}
	},
	"switch default": func(s Step) Step {
		return Step{Name: "wrap", Type: StepTypeSwitch, Switch: &SwitchConfig{Default: []Step{s}}}
	},
	"fallback": func(s Step) Step {
		return Step{Name: "wrap", Type: StepTypeDelay, ErrorHandling: &ErrorHandlingConfig{FallbackStep: &s}}
	},
	"nested parallel": func(s Step) Step {
		return Step{Name: "o", Type: StepTypeParallel, Steps: []Step{{Name: "i", Type: StepTypeTry, Try: &TryConfig{Try: []Step{s}}}}}
	},
}

// A step shape of every kind the former grant-only step-type allowlist refused. Each
// carries the configuration its kind needs to pass the start-time walk.
func formerlyDeniedSteps(url string) map[StepType]Step {
	steps := map[StepType]Step{}
	for _, st := range []StepType{StepTypeTask, StepTypeHTTP, StepTypeAPI, StepTypeWebhook, StepTypeApproval,
		StepTypeWorkflow, StepTypeComposite, StepTypeErrorWorkflow, StepTypeQueryRingHealth, StepTypeSetHARole,
		StepTypeMoveResourceToCluster, StepTypeTransform, StepTypeBarrier, StepTypeSemaphore, StepTypeLock,
		StepTypeWaitGroup, StepTypeFanOut, StepTypeFanIn, StepTypeNotify} {
		steps[st] = Step{Name: "step-" + string(st), Type: st, Module: "file",
			HTTP: &HTTPConfig{URL: url}, WorkflowCall: &WorkflowCallConfig{}, Composite: &CompositeConfig{},
			Webhook: &WebhookConfig{URL: url}, Notify: &NotifyConfig{URL: url, Title: "t"}}
	}
	return steps
}

// listOf is a content permission lookup that gives every workflow version the same list.
func listOf(items ...string) ContentPermissionLookup {
	return func(context.Context, string, string, string, string) (bool, []string, error) {
		return true, items, nil
	}
}

// unreachableURL is a loopback address nothing listens on: a step that sends to it fails
// at once, and no request leaves the test host.
const unreachableURL = "https://127.0.0.1:1/hook"

func newListEngine(t *testing.T, lookup ContentPermissionLookup, extra ...EngineOption) (*Engine, *countingScriptExecutor) {
	t.Helper()
	scripts := &countingScriptExecutor{}
	opts := append([]EngineOption{WithScriptStepExecutor(scripts)}, extra...)
	if lookup != nil {
		opts = append(opts, WithContentPermissionLookup(lookup))
	}
	engine := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, opts...)
	t.Cleanup(engine.Shutdown)
	return engine, scripts
}

// startPlain and startGrant start wf as a stored version whose list is the engine's
// lookup, as a plain run and as a grant-bound run.
func startPlain(e *Engine, wf Workflow) (*WorkflowExecution, error) {
	return e.ExecuteWorkflow(asEdited(restrictedCtx(), wf), wf, nil)
}

func startGrant(e *Engine, wf Workflow) (*WorkflowExecution, error) {
	return e.ExecuteRestrictedWorkflow(asEdited(restrictedCtx(), wf), wf, nil,
		RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: restrictedTestTenant})
}

func awaitDone(t *testing.T, exec *WorkflowExecution) {
	t.Helper()
	select {
	case <-exec.Done:
	case <-time.After(10 * time.Second):
		t.Fatal("the run did not finish")
	}
}

// One workflow version, one list: a grant-bound run and a plain run start the same
// steps, and refuse the same step with the same error.
func TestGrantRun_SameListSameVerdictAsPlainRun(t *testing.T) {
	// Outbound steps send to a local server, never to a real host. The engine's client
	// trusts its own generated certificate and may dial the loopback address.
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(receiver.Close)
	client := NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: testServerCAPEM(receiver)})

	for stepType, step := range formerlyDeniedSteps(receiver.URL) {
		for nestName, nest := range nestings {
			t.Run(string(stepType)+"/"+nestName, func(t *testing.T) {
				wf := Workflow{Name: "wf", Steps: []Step{nest(step)}}
				allowAll, _ := newListEngine(t, listOf(StepPermissionIDs()...), WithHTTPClient(client))
				statuses := map[string]ExecutionStatus{}
				for runName, start := range map[string]func(*Engine, Workflow) (*WorkflowExecution, error){"plain": startPlain, "grant": startGrant} {
					exec, err := start(allowAll, wf)
					require.NoError(t, err, "%s run of a step its list allows", runName)
					awaitDone(t, exec)
					statuses[runName] = exec.GetStatus()
				}
				assert.Equal(t, statuses["plain"], statuses["grant"], "the same version ends the same way whoever triggered it")
				assert.Contains(t, []ExecutionStatus{StatusCompleted, StatusFailed}, statuses["grant"])

				// A list that holds every permission but the step's own.
				var others []string
				for _, id := range StepPermissionIDs() {
					if !slices.Contains(stepPermissionTable[stepType].permissions, id) {
						others = append(others, id)
					}
				}
				denyThis, _ := newListEngine(t, listOf(others...), WithHTTPClient(client))
				_, plainErr := startPlain(denyThis, wf)
				grantExec, grantErr := startGrant(denyThis, wf)
				if stepPermissionTable[stepType].kind == stepRuleControlFlow {
					require.NoError(t, plainErr)
					require.NoError(t, grantErr)
					awaitDone(t, grantExec)
					return
				}
				require.ErrorIs(t, plainErr, ErrStepNotPermitted)
				require.ErrorIs(t, grantErr, ErrStepNotPermitted)
				assert.Equal(t, plainErr.Error(), grantErr.Error(), "one list rule for both triggers")
				assert.Equal(t, StatusFailed, grantExec.GetStatus())
				assert.Empty(t, grantExec.GetStepResults(), "no step may start")
			})
		}
	}
}

// A received version (no list a person set) runs script steps and control flow only,
// whoever triggered it.
func TestGrantRun_ReceivedVersionRunsOnlyScriptSteps(t *testing.T) {
	engine, scripts := newListEngine(t, nil)
	ok := Workflow{Name: "ok", Steps: []Step{scriptStep("s"), restrictedDelayStep("d")}}
	exec, err := startGrant(engine, ok)
	require.NoError(t, err)
	awaitDone(t, exec)
	assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.EqualValues(t, 1, scripts.runs.Load())

	for stepType, step := range formerlyDeniedSteps(unreachableURL) {
		if stepPermissionTable[stepType].kind == stepRuleControlFlow {
			continue
		}
		// A plain run of a script step needs a verified Publication, so the plain run
		// is compared on the step alone.
		_, plainErr := startPlain(engine, Workflow{Name: "wf", Steps: []Step{step}})
		_, grantErr := startGrant(engine, Workflow{Name: "wf", Steps: []Step{scriptStep("first"), step}})
		require.ErrorIs(t, grantErr, ErrStepNotPermitted, string(stepType))
		require.ErrorIs(t, plainErr, ErrStepNotPermitted, string(stepType))
	}
	assert.EqualValues(t, 1, scripts.runs.Load(), "a refused workflow runs no step")
}

// A step built at run time is checked against the list at dispatch for a grant-bound
// execution, as for a plain one.
func TestGrantRun_DispatchChecksTheListOfAGrantBoundExecution(t *testing.T) {
	engine, _ := newRestrictedEngine(t)
	execution := &WorkflowExecution{
		ID: "e1", TenantID: restrictedTestTenant, Variables: map[string]interface{}{},
		StepResults: map[string]StepResult{}, Context: context.Background(),
		Restricted: &RestrictedRun{RunID: "r", GrantID: "g"},
		stepPerms:  receivedStepGrant(nil),
	}
	err := engine.executeStep(context.Background(), formerlyDeniedSteps(unreachableURL)[StepTypeTask], execution)
	require.ErrorIs(t, err, ErrStepNotPermitted)
	err = engine.executeStep(context.Background(), formerlyDeniedSteps(unreachableURL)[StepTypeNotify], execution)
	require.ErrorIs(t, err, ErrStepNotPermitted)

	execution.stepPerms = everyStepGrant()
	err = engine.executeStep(context.Background(), restrictedDelayStep("d"), execution)
	require.NoError(t, err)
}

// childLists is a lookup that gives each workflow version the list named for it.
func childLists(lists map[string][]string) ContentPermissionLookup {
	return func(_ context.Context, _ string, id, _, _ string) (bool, []string, error) {
		items, ok := lists[id]
		return ok, items, nil
	}
}

func executionsOf(e *Engine, name string) []*WorkflowExecution {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	var out []*WorkflowExecution
	for _, ex := range e.executions {
		if ex.WorkflowName == name {
			out = append(out, ex)
		}
	}
	return out
}

func grantCallStep(name, target string) Step {
	return Step{Name: name, Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: target}}
}

// A child of a grant-bound run is bound to the same grant: same run, guard and
// bounds, and the child's own list decides its steps.
func TestGrantRun_ChildStaysBoundToTheGrant(t *testing.T) {
	child := Workflow{Name: "child", Steps: []Step{restrictedDelayStep("c1"), restrictedDelayStep("c2")}}
	parent := Workflow{Name: "parent", Steps: []Step{grantCallStep("call", "child")}}
	lists := childLists(map[string][]string{"parent": {"workflow:execute"}, "child": {}})

	t.Run("runs bound, guard consulted for every step", func(t *testing.T) {
		engine, _ := newListEngine(t, lists)
		resolveEdited(engine, child)
		var guardCalls atomic.Int32
		exec, err := engine.ExecuteRestrictedWorkflowWithOptions(asEdited(restrictedCtx(), parent), parent, nil,
			RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: restrictedTestTenant},
			RestrictedOptions{RunGuard: func(context.Context) error { guardCalls.Add(1); return nil }})
		require.NoError(t, err)
		awaitDone(t, exec)
		require.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
		assert.EqualValues(t, 3, guardCalls.Load(), "the guard saw the parent's step and both of the child's")
		kids := executionsOf(engine, "child")
		require.Len(t, kids, 1)
		require.NotNil(t, kids[0].Restricted, "a child of a grant run is never an unbound run")
		assert.Equal(t, "run-1", kids[0].Restricted.RunID)
		assert.Equal(t, "grant-1", kids[0].Restricted.GrantID)
	})

	t.Run("a revoked grant stops the child", func(t *testing.T) {
		engine, _ := newListEngine(t, lists)
		resolveEdited(engine, child)
		var calls atomic.Int32
		guard := func(context.Context) error {
			if calls.Add(1) > 1 {
				return errors.New("grant revoked")
			}
			return nil
		}
		exec, err := engine.ExecuteRestrictedWorkflowWithOptions(asEdited(restrictedCtx(), parent), parent, nil,
			RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: restrictedTestTenant}, RestrictedOptions{RunGuard: guard})
		require.NoError(t, err)
		awaitDone(t, exec)
		assert.Equal(t, StatusCancelled, exec.GetStatus())
		for _, kid := range executionsOf(engine, "child") {
			for name, res := range kid.GetStepResults() {
				assert.NotEqual(t, StatusCompleted, res.Status, "child step %s ran after the guard refused", name)
			}
		}
	})

	t.Run("bounds are shared with the child", func(t *testing.T) {
		engine, _ := newListEngine(t, lists)
		resolveEdited(engine, child)
		exec, err := engine.ExecuteRestrictedWorkflowWithOptions(asEdited(restrictedCtx(), parent), parent, nil,
			RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: restrictedTestTenant}, RestrictedOptions{MaxSteps: 2})
		require.NoError(t, err)
		awaitDone(t, exec)
		assert.Equal(t, StatusFailed, exec.GetStatus())
		assert.Contains(t, exec.GetError(), "more than 2 steps")
	})

	t.Run("the child's own list decides its steps", func(t *testing.T) {
		engine, scripts := newListEngine(t, lists)
		bad := Workflow{Name: "child", Steps: []Step{restrictedDelayStep("c1"), formerlyDeniedSteps(unreachableURL)[StepTypeHTTP]}}
		resolveEdited(engine, bad)
		exec, err := startGrant(engine, parent)
		require.NoError(t, err)
		awaitDone(t, exec)
		assert.Equal(t, StatusFailed, exec.GetStatus())
		assert.Contains(t, exec.GetError(), "workflow:call-external")
		assert.Zero(t, scripts.runs.Load())
	})

	t.Run("script steps of a child are refused, as in a plain run", func(t *testing.T) {
		withScript := Workflow{Name: "child", Steps: []Step{scriptStep("c1")}}
		for name, start := range map[string]func(*Engine, Workflow) (*WorkflowExecution, error){"plain": startPlain, "grant": startGrant} {
			engine, scripts := newListEngine(t, lists)
			resolveEdited(engine, withScript)
			exec, err := start(engine, parent)
			require.NoError(t, err, name)
			awaitDone(t, exec)
			assert.Equal(t, StatusFailed, exec.GetStatus(), name)
			assert.Contains(t, exec.GetError(), ErrScriptStepNotRestricted.Error(), name)
			assert.Zero(t, scripts.runs.Load(), "%s: the child's script step must not queue", name)
		}
	})

	t.Run("a plain run's child stays a plain run", func(t *testing.T) {
		engine, _ := newListEngine(t, lists)
		plainChild := Workflow{Name: "child", Steps: []Step{restrictedDelayStep("d")}}
		resolveEdited(engine, plainChild)
		exec, err := startPlain(engine, parent)
		require.NoError(t, err)
		awaitDone(t, exec)
		kids := executionsOf(engine, "child")
		require.Len(t, kids, 1)
		assert.Nil(t, kids[0].Restricted)
	})
}

func TestRestricted_FlagNotSettableByWorkflowOrInputs(t *testing.T) {
	engine, scripts := newRestrictedEngine(t)

	// Variables and inputs that look like the flag change nothing on either path.
	vars := map[string]interface{}{"restricted": false, "Restricted": nil, "run_id": "x"}
	wf := Workflow{Name: "wf", Variables: vars, Steps: []Step{scriptStep("s")}}
	grant, err := runRestricted(engine, wf, vars)
	require.NoError(t, err)
	awaitDone(t, grant)
	require.NotNil(t, grant.Restricted, "a grant-bound run stays bound whatever the definition says")
	assert.Equal(t, "run-1", grant.Restricted.RunID)

	// The unrestricted path never yields a restricted execution, and refuses a
	// script step instead of running it.
	plain, err := engine.ExecuteWorkflow(restrictedCtx(), Workflow{Name: "p", Variables: map[string]interface{}{"restricted": true}, Steps: []Step{restrictedDelayStep("d")}}, map[string]interface{}{"Restricted": true})
	require.NoError(t, err)
	waitForWorkflowCompletion(t, plain, 5*time.Second)
	assert.Nil(t, plain.Restricted)

	_, err = engine.ExecuteWorkflow(restrictedCtx(), Workflow{Name: "p", Steps: []Step{scriptStep("s")}}, nil)
	require.ErrorIs(t, err, ErrScriptStepNotRestricted)
	assert.EqualValues(t, 1, scripts.runs.Load(), "only the grant-bound run ran its script step")

	// The flag has no serialized form a definition or input could carry.
	raw, err := json.Marshal(&WorkflowExecution{Restricted: &RestrictedRun{RunID: "r"}})
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "RunID")
	assert.NotContains(t, string(raw), "estricted")
}

func TestStepRunners_EveryStepTypeHasAnExecutor(t *testing.T) {
	for name, stepType := range stepTypeConstants(t) {
		assert.Contains(t, stepRunners, stepType, "step type %s has no executor", name)
	}
	engine, _ := newRestrictedEngine(t)
	err := engine.dispatchStep(context.Background(), Step{Name: "x", Type: "added_later"},
		&WorkflowExecution{Variables: map[string]interface{}{}, StepResults: map[string]StepResult{}}, "x")
	assert.ErrorContains(t, err, "unknown step type")
}
