// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

func runScript(version string, params ...script.ScriptParameter) *script.VersionedScript {
	v, err := script.ParseVersion(version)
	if err != nil {
		panic(err)
	}
	return &script.VersionedScript{
		Metadata: &script.ScriptMetadata{ID: "probe", Version: v, Shell: script.ShellBash, Parameters: params},
		Content:  "#!/bin/bash\necho ok\n",
		Hash:     "content-hash",
	}
}

func TestBuildScriptRunWorkflow_OneScriptStepReadingTheRunInputs(t *testing.T) {
	vs := runScript("1.2.0",
		script.ScriptParameter{Name: "zone", Type: "string", Required: true},
		script.ScriptParameter{Name: "mode", Type: "string", AllowedValues: []string{"a", "b"}},
		script.ScriptParameter{Name: "host", Type: "string", DNAPath: "host.name"})
	vw, err := BuildScriptRunWorkflow(vs)
	require.NoError(t, err)

	assert.Equal(t, "script-run.probe", vw.Name)
	assert.Equal(t, ScriptRunWorkflowName("probe"), vw.Name)
	assert.Equal(t, "1.2.0", vw.Version)
	assert.Equal(t, "1.2.0", vw.SemanticVersion.String())
	require.Len(t, vw.Steps, 1)
	step := vw.Steps[0]
	assert.Equal(t, StepTypeScript, step.Type)
	assert.Equal(t, "probe", step.Config["script_id"])
	assert.Equal(t, "1.2.0", step.Config["script_version"])
	assert.Equal(t, ScriptRunTargetsInput, step.Config["target_input"])
	assert.Equal(t, map[string]interface{}{"host": "param_host", "mode": "param_mode", "zone": "param_zone"},
		step.Config["parameter_inputs"])

	require.NoError(t, ValidateInputSpecs(vw.Inputs))
	byName := map[string]InputSpec{}
	for _, in := range vw.Inputs {
		byName[in.Name] = in
	}
	assert.True(t, byName["targets"].Required, "the targets are a required run input")
	assert.False(t, byName["param_zone"].Required, "a parameter's value may come from DNA or its default; the step resolves it")
	assert.Equal(t, InputTypeEnum, byName["param_mode"].Type)
	assert.Equal(t, []string{"a", "b"}, byName["param_mode"].Options)
	assert.Equal(t, InputTypeString, byName["param_host"].Type)
}

// The same script version always yields the same content hash; another version or
// another parameter set does not.
func TestBuildScriptRunWorkflow_DeterministicContentHash(t *testing.T) {
	p := []script.ScriptParameter{{Name: "a"}, {Name: "b"}, {Name: "c"}}
	first, err := BuildScriptRunWorkflow(runScript("1.0.0", p...))
	require.NoError(t, err)
	h1, err := CanonicalWorkflowHash(first)
	require.NoError(t, err)
	for i := 0; i < 5; i++ {
		again, err := BuildScriptRunWorkflow(runScript("1.0.0", p[2], p[0], p[1]))
		require.NoError(t, err)
		h, err := CanonicalWorkflowHash(again)
		require.NoError(t, err)
		assert.Equal(t, h1, h)
	}
	other, err := BuildScriptRunWorkflow(runScript("1.0.1", p...))
	require.NoError(t, err)
	h2, err := CanonicalWorkflowHash(other)
	require.NoError(t, err)
	assert.NotEqual(t, h1, h2)
	fewer, err := BuildScriptRunWorkflow(runScript("1.0.0", p[0]))
	require.NoError(t, err)
	h3, err := CanonicalWorkflowHash(fewer)
	require.NoError(t, err)
	assert.NotEqual(t, h1, h3)
}

func TestBuildScriptRunWorkflow_RefusesWhatCannotBeARunInput(t *testing.T) {
	_, err := BuildScriptRunWorkflow(nil)
	assert.Error(t, err)
	_, err = BuildScriptRunWorkflow(&script.VersionedScript{})
	assert.Error(t, err)
	_, err = BuildScriptRunWorkflow(runScript("1.0.0", script.ScriptParameter{Name: "bad-name"}))
	assert.Error(t, err, "a parameter whose input name is not a valid input name")
	withBuild := runScript("1.0.0")
	withBuild.Metadata.Version.BuildMeta = "b1"
	_, err = BuildScriptRunWorkflow(withBuild)
	assert.Error(t, err, "a run pins one exact version")
}

func TestCheckRunInputs_RefusesUndeclaredAndNonLiteralParameters(t *testing.T) {
	vw, err := BuildScriptRunWorkflow(runScript("1.0.0", script.ScriptParameter{Name: "zone"}))
	require.NoError(t, err)

	assert.NoError(t, CheckRunInputs(vw.Workflow, map[string]interface{}{"targets": "all", "param_zone": "eu"}))
	assert.NoError(t, CheckRunInputs(vw.Workflow, map[string]interface{}{"targets": "all"}))

	err = CheckRunInputs(vw.Workflow, map[string]interface{}{"targets": "all", "param_other": "x"})
	ie, ok := AsInputsError(err)
	require.True(t, ok, "an undeclared parameter is an input error: %v", err)
	assert.Equal(t, "param_other", ie.Fields[0].Field)

	for _, v := range []string{"{{ .Secrets.x }}", "${zone}"} {
		err = CheckRunInputs(vw.Workflow, map[string]interface{}{"targets": "all", "param_zone": v})
		ie, ok = AsInputsError(err)
		require.True(t, ok, "a non-literal value is an input error: %v", err)
		assert.Equal(t, "param_zone", ie.Fields[0].Field)
	}
	err = CheckRunInputs(vw.Workflow, map[string]interface{}{"targets": "{{ x }}"})
	_, ok = AsInputsError(err)
	assert.True(t, ok, "the targets are literal too")

	// A workflow whose script steps read no run inputs is not checked.
	plain := Workflow{Name: "w", Steps: []Step{{Name: "s", Type: StepTypeScript, Config: map[string]interface{}{"script_id": "x"}}}}
	assert.NoError(t, CheckRunInputs(plain, map[string]interface{}{"param_x": "{{ y }}"}))
}

// A script step may read only declared inputs: never a variable another step sets.
func TestCheckRunInputSteps_RefusesAnUndeclaredRunInput(t *testing.T) {
	vw, err := BuildScriptRunWorkflow(runScript("1.0.0", script.ScriptParameter{Name: "zone"}))
	require.NoError(t, err)
	require.NoError(t, CheckRunInputSteps(vw.Workflow))

	for name, mutate := range map[string]func(*Workflow){
		"targets": func(w *Workflow) { w.Steps[0].Config[StepConfigTargetInput] = "probe_body" },
		"parameter": func(w *Workflow) {
			w.Steps[0].Config[StepConfigParameterInputs] = map[string]interface{}{"zone": "fetch_body"}
		},
		"undeclared after removal": func(w *Workflow) { w.Inputs = w.Inputs[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			w := vw.Workflow
			w.Inputs = append([]InputSpec(nil), vw.Inputs...)
			w.Steps = CloneSteps(vw.Steps)
			w.Steps[0].Config = map[string]interface{}{}
			for k, v := range vw.Steps[0].Config {
				w.Steps[0].Config[k] = v
			}
			mutate(&w)
			err := CheckRunInputSteps(w)
			_, ok := AsInputsError(err)
			assert.True(t, ok, "refused: %v", err)
			_, ok = AsInputsError(CheckRunInputs(w, map[string]interface{}{"targets": "all"}))
			assert.True(t, ok, "refused at start too")
		})
	}
}

func TestRunID_IsAReservedInputName(t *testing.T) {
	assert.Error(t, ValidateInputSpecs([]InputSpec{{Name: "run_id", Type: InputTypeString}}))
}
