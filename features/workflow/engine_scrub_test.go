// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

var goSourcePath = regexp.MustCompile(`\.go\b|github\.com/cfgis`)

// assertReadClean is the guard every live-read test uses: it marshals what a reader gets
// and fails when the JSON has a stack_trace or variable_state key anywhere, or a Go
// source path or module path in any string.
func assertReadClean(t *testing.T, read interface{}, where string) {
	t.Helper()
	body, err := json.Marshal(read)
	require.NoError(t, err, where)
	var decoded interface{}
	require.NoError(t, json.Unmarshal(body, &decoded), where)
	walkJSON(t, decoded, where)
	assert.False(t, goSourcePath.Match(body), "%s: a Go source path or module path is in the read", where)
}

func walkJSON(t *testing.T, v interface{}, where string) {
	t.Helper()
	switch x := v.(type) {
	case map[string]interface{}:
		for k, e := range x {
			assert.NotEqual(t, "stack_trace", k, where)
			assert.NotEqual(t, "variable_state", k, where)
			walkJSON(t, e, where)
		}
	case []interface{}:
		for _, e := range x {
			walkJSON(t, e, where)
		}
	}
}

func rawWorkflowError(msg string) *WorkflowError {
	return NewWorkflowError(ErrorCodeStepExecution, msg, "s", StepTypeTask, errors.New("cause")).
		WithVariableState(map[string]interface{}{"childsecret": "child-run-variable-value"})
}

func scrubEngine(t *testing.T) *Engine {
	t.Helper()
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := NewEngine(NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithExecutionStore(store))
	t.Cleanup(e.Shutdown)
	return e
}

func readBoth(t *testing.T, e *Engine, exec *WorkflowExecution, where string) *WorkflowExecution {
	t.Helper()
	got, err := e.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assertReadClean(t, got, where+" get")
	list, err := e.ListExecutions(context.Background(), executionTestTenant)
	require.NoError(t, err)
	assertReadClean(t, list, where+" list")
	return got
}

// A failing component: the parent keeps the child's step results as a run variable, which
// a live read must not serve with stack frames or the child's variables.
func TestEngineReads_ComponentResultVariableCarriesNoStackTrace(t *testing.T) {
	t.Parallel()
	e := scrubEngine(t)
	resolveEdited(e, Workflow{
		Name:      "child",
		Variables: map[string]interface{}{"childsecret": "child-run-variable-value"},
		Steps:     []Step{{Name: "boom", Type: StepTypeTask, Module: "no-such-module"}},
	})
	exec, err := runEdited(e, execStoreCtx(executionTestTenant), Workflow{
		Name: "parent",
		Steps: []Step{{Name: "compose", Type: StepTypeComposite, Composite: &CompositeConfig{
			Strategy:      CompositionStrategySequential,
			FailurePolicy: CompositeFailurePolicyFail,
			Components:    []WorkflowComponent{{Name: "A", WorkflowName: "child"}},
		}}},
	}, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 30*time.Second)
	got := readBoth(t, e, exec, "component")
	_, ok := got.Variables["compose_component_A_result"]
	assert.True(t, ok, "the result variable is still returned")
	body, _ := json.Marshal(got)
	assert.NotContains(t, string(body), "child-run-variable-value")
	own, _ := exec.GetVariable("compose_component_A_result")
	assertReadClean(t, own, "the engine's own variable")
}

// A raw error carried to the parent through component OutputMappings, a DataFlow mapping
// and a nested workflow's OutputMappings is scrubbed on read.
func TestEngineReads_ErrorsCarriedThroughMappingsCarryNoStackTrace(t *testing.T) {
	t.Parallel()
	e := scrubEngine(t)
	raw := rawWorkflowError("carried")
	e.RegisterWorkflow(Workflow{
		Name:      "child",
		Variables: map[string]interface{}{"raw": raw},
		Steps:     []Step{{Name: "ok", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}},
	})
	exec, err := runEdited(e, execStoreCtx(executionTestTenant), Workflow{
		Name:      "parent",
		Variables: map[string]interface{}{"seed": raw},
		Steps: []Step{
			{Name: "compose", Type: StepTypeComposite, Composite: &CompositeConfig{
				Strategy:      CompositionStrategyPipeline,
				FailurePolicy: CompositeFailurePolicyFail,
				Components: []WorkflowComponent{
					{Name: "A", WorkflowName: "child", OutputMappings: map[string]string{"raw": "from_component"}},
				},
				DataFlow: []DataFlowMapping{{FromComponent: "A", FromVariable: "seed", ToComponent: "B", ToVariable: "from_dataflow"}},
			}},
			{Name: "call", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{
				WorkflowName: "child", OutputMappings: map[string]string{"from_nested": "raw"},
			}},
		},
	}, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 30*time.Second)
	require.Equal(t, StatusCompleted, exec.GetStatus())
	got := readBoth(t, e, exec, "mappings")
	for _, name := range []string{"from_component", "from_dataflow", "from_nested"} {
		v, ok := got.Variables[name].(*WorkflowError)
		require.True(t, ok, name)
		assert.Equal(t, "carried", v.Message, name)
		assert.Empty(t, v.StackTrace, name)
	}
	assert.NotEmpty(t, raw.StackTrace, "the engine's own value is untouched")
	assert.NotEmpty(t, raw.VariableState)
}

func mustJSON(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

type holder struct{ Err error }

func TestScrubVariableValue_EveryContainerKind(t *testing.T) {
	mk := func() *WorkflowError { return rawWorkflowError("deep") }
	sr := func() StepResult {
		return StepResult{Status: StatusFailed, ErrorDetails: mk(), Output: map[string]interface{}{"e": mk()}}
	}
	step := func() ExecutionStep { return ExecutionStep{StepName: "x", Variables: map[string]interface{}{"a": 1}} }
	cases := map[string]func() interface{}{
		"*WorkflowError":          func() interface{} { return mk() },
		"WorkflowError":           func() interface{} { return *mk() },
		"wrapped error":           func() interface{} { return fmt.Errorf("wrap: %w", mk()) },
		"StepResult":              func() interface{} { return sr() },
		"*StepResult":             func() interface{} { r := sr(); return &r },
		"map[string]StepResult":   func() interface{} { return map[string]StepResult{"a": sr()} },
		"[]StepResult":            func() interface{} { return []StepResult{sr()} },
		"ExecutionStep":           func() interface{} { return step() },
		"[]ExecutionStep":         func() interface{} { return []ExecutionStep{step()} },
		"[]error":                 func() interface{} { return []error{mk(), errors.New("plain")} },
		"[]*WorkflowError":        func() interface{} { return []*WorkflowError{mk()} },
		"map[string]interface{}":  func() interface{} { return map[string]interface{}{"a": mk()} },
		"[]interface{}":           func() interface{} { return []interface{}{mk()} },
		"map[string][]*WErr":      func() interface{} { return map[string][]*WorkflowError{"a": {mk()}} },
		"map[string]map[string]E": func() interface{} { return map[string]map[string]error{"a": {"b": mk()}} },
		"three levels": func() interface{} {
			return map[string]interface{}{"a": []interface{}{map[string]StepResult{"b": sr()}}}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			orig := build()
			origJSON, err := json.Marshal(orig)
			require.NoError(t, err)

			got := scrubVariableValue(orig)

			assertReadClean(t, got, name)
			again, err := json.Marshal(orig)
			require.NoError(t, err)
			assert.JSONEq(t, string(origJSON), string(again), "the original is unchanged")
			switch name {
			case "wrapped error":
				_, isWE := got.(*WorkflowError)
				assert.True(t, isWE, "an error wrapping a WorkflowError becomes the scrubbed WorkflowError")
				return
			case "ExecutionStep", "[]ExecutionStep":
				assert.IsType(t, orig, got)
				assert.Contains(t, string(again), `"variables"`, "the original keeps its snapshot")
				assert.NotContains(t, mustJSON(t, got), `"variables"`)
				return
			}
			assert.IsType(t, orig, got, "the value type is kept")
			assert.Contains(t, string(origJSON), "stack_trace", "the original really had the trace")
		})
	}

	t.Run("plain and unrelated values are untouched", func(t *testing.T) {
		plain := errors.New("plain")
		assert.Same(t, plain, scrubVariableValue(plain))
		assert.Equal(t, 5, scrubVariableValue(5))
		assert.Equal(t, "s", scrubVariableValue("s"))
		assert.Equal(t, []string{"a"}, scrubVariableValue([]string{"a"}))
		assert.Equal(t, map[string]int{"a": 1}, scrubVariableValue(map[string]int{"a": 1}))
		assert.Nil(t, scrubVariableValue(nil))
		h := holder{Err: errors.New("x")}
		assert.Equal(t, h, scrubVariableValue(h))
	})
}

func TestScrubVariableValue_DepthCap(t *testing.T) {
	var deep interface{} = rawWorkflowError("bottom")
	for i := 0; i < maxScrubDepth+5; i++ {
		deep = map[string]interface{}{"n": deep}
	}
	got := scrubVariableValue(deep)
	body, err := json.Marshal(got)
	require.NoError(t, err)
	assert.Contains(t, string(body), scrubDepthMarker)
	assertReadClean(t, got, "depth cap")

	// A cycle ends at the cap instead of looping.
	cyc := map[string]interface{}{}
	cyc["self"] = cyc
	assert.NotPanics(t, func() { scrubVariableValue(cyc) })

	// A marker cannot be stored in a typed container: that element is zeroed, never kept raw.
	var typed interface{} = []*WorkflowError{rawWorkflowError("x")}
	for i := 0; i < maxScrubDepth+2; i++ {
		typed = []interface{}{typed}
	}
	assertReadClean(t, scrubVariableValue(typed), "typed depth")
}

// wrappingErr is an error type of its own that wraps a WorkflowError. Its Unwrap
// dereferences the receiver, as error types in this package do.
type wrappingErr struct{ inner *WorkflowError }

func (w *wrappingErr) Error() string { return "wrapping: " + w.inner.Message }
func (w *wrappingErr) Unwrap() error { return w.inner }

// A container typed to another error type cannot hold the scrubbed WorkflowError: the
// element is dropped from the read copy, never kept with its trace.
func TestScrubVariableValue_TypedErrorContainerFailsClosed(t *testing.T) {
	raw := rawWorkflowError("typed")
	require.NotEmpty(t, raw.StackTrace, "the original really has a trace")
	orig := []*wrappingErr{{inner: raw}}

	got, ok := scrubVariableValue(orig).([]*wrappingErr)
	require.True(t, ok, "the container type is kept")
	require.Len(t, got, 1)
	assert.Nil(t, got[0], "an element that cannot be stored scrubbed is zeroed")
	assert.Same(t, raw, orig[0].inner, "the original is unchanged")
	assert.NotEmpty(t, orig[0].inner.StackTrace)

	byKey, ok := scrubVariableValue(map[string]*wrappingErr{"a": {inner: raw}}).(map[string]*wrappingErr)
	require.True(t, ok)
	assert.Nil(t, byKey["a"])

	// Outside a typed container the same error becomes the scrubbed WorkflowError.
	single, ok := scrubVariableValue(&wrappingErr{inner: raw}).(*WorkflowError)
	require.True(t, ok)
	assert.Empty(t, single.StackTrace)
}

// A nil pointer held in an error interface is kept; the scrub does not call its methods.
func TestScrubVariableValue_TypedNilErrorDoesNotPanic(t *testing.T) {
	var typedNil error = (*wrappingErr)(nil)
	assert.NotPanics(t, func() {
		assert.Equal(t, typedNil, scrubVariableValue(typedNil))
	})
	assert.NotPanics(t, func() {
		got, ok := scrubVariableValue([]error{typedNil, rawWorkflowError("x")}).([]error)
		require.True(t, ok)
		require.Len(t, got, 2)
		assert.Equal(t, typedNil, got[0])
		assertReadClean(t, got[1], "error beside a typed nil")
	})
	assert.NotPanics(t, func() {
		scrubVariableValue(map[string]interface{}{"e": typedNil})
	})
}

// A read while the run is still writing variables is race free.
func TestEngineReads_ReadDuringRunIsRaceFree(t *testing.T) {
	t.Parallel()
	e := scrubEngine(t)
	exec, err := runEdited(e, execStoreCtx(executionTestTenant), Workflow{
		Name:      "busy",
		Variables: map[string]interface{}{"items": []interface{}{"a", "b", "c"}, "raw": rawWorkflowError("r")},
		Steps: []Step{{Name: "fo", Type: StepTypeFanOut, FanOut: &FanOutConfig{
			DataSource:     "items",
			WorkerTemplate: Step{Name: "w", Type: StepTypeTask, Module: "no-such-module"},
		}}},
	}, nil)
	require.NoError(t, err)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if got, err := e.GetExecution(context.Background(), executionTestTenant, exec.ID); err == nil {
					_, _ = json.Marshal(got)
				}
			}
		}()
	}
	wg.Wait()
	waitForWorkflowCompletion(t, exec, 30*time.Second)
	readBoth(t, e, exec, "after run")
}
