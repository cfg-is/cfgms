// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wantScriptAPIKeyRefusal = `script step sets %q: a script run is never given an API key; a script reaches the cfg API only through the steward relay (CFGMS_API_SOCKET) with the access granted to its run`

func TestCheckScriptStepAPIKey(t *testing.T) {
	require.NoError(t, CheckScriptStepAPIKey(nil))
	require.NoError(t, CheckScriptStepAPIKey(map[string]interface{}{"script_id": "inventory", "script_version": "1.0.0"}))

	cases := []struct {
		key   string
		value interface{}
	}{
		{"generate_api_key", true},
		{"generate_api_key", false},
		{"generate_api_key", "yes"},
		{"generate_api_key", nil},
		{"api_key_ttl", "1h"},
		{"api_key_ttl", 0},
		{"api_key_ttl", int64(0)},
		{"api_key_ttl", nil},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s=%v", tc.key, tc.value), func(t *testing.T) {
			err := CheckScriptStepAPIKey(map[string]interface{}{"script_id": "inventory", tc.key: tc.value})
			require.ErrorIs(t, err, ErrScriptAPIKeyRemoved)
			assert.EqualError(t, err, fmt.Sprintf(wantScriptAPIKeyRefusal, tc.key))
		})
	}

	t.Run("both keys report generate_api_key", func(t *testing.T) {
		err := CheckScriptStepAPIKey(map[string]interface{}{"api_key_ttl": "1h", "generate_api_key": true})
		assert.EqualError(t, err, fmt.Sprintf(wantScriptAPIKeyRefusal, "generate_api_key"))
	})
}

func scriptStepWith(name string, extra map[string]interface{}) Step {
	cfg := map[string]interface{}{"script_id": "inventory", "script_version": "1.0.0"}
	for k, v := range extra {
		cfg[k] = v
	}
	return Step{Name: name, Type: StepTypeScript, Config: cfg}
}

// TestScriptAPIKeyFieldInDefinition finds a script step that sets an API key field
// at any depth of the definition, and ignores the same key on a step of another
// type or in free-form author data.
func TestScriptAPIKeyFieldInDefinition(t *testing.T) {
	delay := Step{Name: "d", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}
	keyed := scriptStepWith("s", map[string]interface{}{"generate_api_key": false})
	ttl := scriptStepWith("s", map[string]interface{}{"api_key_ttl": "1h"})
	cases := map[string]struct {
		wf   Workflow
		want string
	}{
		"no script step":         {Workflow{Name: "w", Steps: []Step{delay}}, ""},
		"script step without it": {Workflow{Name: "w", Steps: []Step{scriptStepWith("s", nil)}}, ""},
		"top-level script step":  {Workflow{Name: "w", Steps: []Step{keyed}}, "generate_api_key"},
		"api_key_ttl":            {Workflow{Name: "w", Steps: []Step{ttl}}, "api_key_ttl"},
		"inside sequential and parallel": {Workflow{Name: "w", Steps: []Step{{Name: "a", Type: StepTypeSequential, Steps: []Step{
			{Name: "b", Type: StepTypeParallel, Steps: []Step{delay, ttl}},
		}}}}, "api_key_ttl"},
		"inside a try block": {Workflow{Name: "w", Steps: []Step{{Name: "t", Type: StepTypeTry, Try: &TryConfig{Try: []Step{delay}, Finally: []Step{keyed}}}}}, "generate_api_key"},
		"inside a switch case": {Workflow{Name: "w", Steps: []Step{{Name: "sw", Type: StepTypeSwitch, Switch: &SwitchConfig{
			Cases: []SwitchCase{{Steps: []Step{ttl}}},
		}}}}, "api_key_ttl"},
		// Every place a step can sit in a definition (types.go): Workflow.Steps,
		// Step.Steps (sequential, parallel, conditional and loop bodies),
		// SwitchConfig.Cases[].Steps and Default, TryConfig.Try, Catch[].Steps and
		// Finally, ErrorHandlingConfig.FallbackStep and FanOutConfig.WorkerTemplate.
		"conditional body": {Workflow{Name: "w", Steps: []Step{{Name: "c", Type: StepTypeConditional,
			Condition: &Condition{Type: ConditionTypeVariable, Variable: "go", Operator: OperatorEqual, Value: true}, Steps: []Step{keyed}}}}, "generate_api_key"},
		"for loop body":     {Workflow{Name: "w", Steps: []Step{{Name: "l", Type: StepTypeFor, Loop: &LoopConfig{Type: LoopTypeFor}, Steps: []Step{keyed}}}}, "generate_api_key"},
		"while loop body":   {Workflow{Name: "w", Steps: []Step{{Name: "l", Type: StepTypeWhile, Loop: &LoopConfig{Type: LoopTypeWhile}, Steps: []Step{keyed}}}}, "generate_api_key"},
		"foreach loop body": {Workflow{Name: "w", Steps: []Step{{Name: "l", Type: StepTypeForeach, Loop: &LoopConfig{Type: LoopTypeForeach}, Steps: []Step{keyed}}}}, "generate_api_key"},
		"switch default": {Workflow{Name: "w", Steps: []Step{{Name: "sw", Type: StepTypeSwitch, Switch: &SwitchConfig{
			Cases: []SwitchCase{{Steps: []Step{delay}}}, Default: []Step{keyed},
		}}}}, "generate_api_key"},
		"try body":    {Workflow{Name: "w", Steps: []Step{{Name: "t", Type: StepTypeTry, Try: &TryConfig{Try: []Step{keyed}}}}}, "generate_api_key"},
		"catch block": {Workflow{Name: "w", Steps: []Step{{Name: "t", Type: StepTypeTry, Try: &TryConfig{Try: []Step{delay}, Catch: []CatchBlock{{Steps: []Step{keyed}}}}}}}, "generate_api_key"},
		"error handling fallback step": {Workflow{Name: "w", Steps: []Step{{Name: "d", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond},
			ErrorHandling: &ErrorHandlingConfig{FallbackStep: &keyed}}}}, "generate_api_key"},
		"fan-out worker template": {Workflow{Name: "w", Steps: []Step{{Name: "f", Type: StepTypeFanOut,
			FanOut: &FanOutConfig{DataSource: "items", WorkerTemplate: keyed}}}}, "generate_api_key"},
		"key on a task step": {Workflow{Name: "w", Steps: []Step{
			{Name: "t", Type: StepTypeTask, Module: "file", Config: map[string]interface{}{"generate_api_key": true, "api_key_ttl": "1h"}},
		}}, ""},
		"script-shaped object in variables": {Workflow{Name: "w", Steps: []Step{delay}, Variables: map[string]interface{}{
			"x": map[string]interface{}{"type": "script", "config": map[string]interface{}{"generate_api_key": true}},
		}}, ""},
		"first in definition order wins": {Workflow{Name: "w", Steps: []Step{ttl, keyed}}, "api_key_ttl"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := ScriptAPIKeyFieldInDefinition(tc.wf)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestScriptAPIKeyIssues(t *testing.T) {
	assert.Nil(t, ScriptAPIKeyIssues(Workflow{Name: "w", Steps: []Step{scriptStepWith("s", nil)}}))

	issues := ScriptAPIKeyIssues(Workflow{Name: "w", Steps: []Step{scriptStepWith("s", map[string]interface{}{"api_key_ttl": 0})}})
	require.Len(t, issues, 1)
	assert.Equal(t, "steps", issues[0].Path)
	assert.Equal(t, fmt.Sprintf(wantScriptAPIKeyRefusal, "api_key_ttl"), issues[0].Message)
}
