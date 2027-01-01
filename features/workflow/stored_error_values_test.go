// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Every error field of a run and of its steps is shortened at the marker, at any depth.
func TestWithoutStoredErrorValues_ShortensEveryErrorField(t *testing.T) {
	const value = "text after the marker, with \" and ; in it"
	marker := business.StoredErrorValueMarkers[0]
	text := "step a failed: " + marker + value
	details := func() *WorkflowError {
		return &WorkflowError{
			Code: "c", Message: text, CauseMessage: text, StepName: "a",
			Details:     map[string]interface{}{"original_try_error": text, "try_catch_error": text, "count": 3},
			ChildErrors: []*WorkflowError{{Message: text, ChildErrors: []*WorkflowError{{CauseMessage: text}}}},
		}
	}
	payload, err := json.Marshal(executionPayload{
		Error: text, ErrorDetails: details(),
		StepResults: map[string]StepResult{
			"a": {
				Status: StatusFailed, Error: text, ErrorDetails: details(), Duration: time.Second,
				RetryAttempts: []RetryAttempt{{Error: details()}, {Error: &WorkflowError{Message: "timeout"}}},
			},
			"b": {Status: StatusCompleted, Output: map[string]interface{}{"error": text}},
		},
	})
	require.NoError(t, err)

	cleaned, changed, err := WithoutStoredErrorValues(payload)
	require.NoError(t, err)
	require.True(t, changed)
	assert.Equal(t, 1, strings.Count(string(cleaned), marker), "a step's output stays")
	var got executionPayload
	require.NoError(t, json.Unmarshal(cleaned, &got))
	const short = "step a failed: unable to parse expression"
	for _, e := range []*WorkflowError{got.ErrorDetails, got.StepResults["a"].ErrorDetails} {
		assert.Equal(t, short, e.Message)
		assert.Equal(t, short, e.CauseMessage)
		assert.Equal(t, map[string]interface{}{"original_try_error": short, "try_catch_error": short, "count": 3.0}, e.Details)
		assert.Equal(t, short, e.ChildErrors[0].Message)
		assert.Equal(t, short, e.ChildErrors[0].ChildErrors[0].CauseMessage)
		assert.Equal(t, "a", e.StepName)
	}
	assert.Equal(t, short, got.Error)
	assert.Equal(t, short, got.StepResults["a"].Error)
	assert.Equal(t, short, got.StepResults["a"].RetryAttempts[0].Error.Message)
	assert.Equal(t, "timeout", got.StepResults["a"].RetryAttempts[1].Error.Message)
	assert.Equal(t, time.Second, got.StepResults["a"].Duration)
	assert.Equal(t, text, got.StepResults["b"].Output["error"])

	again, changed, err := WithoutStoredErrorValues(cleaned)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, cleaned, again)
}

// Fields that this build does not know stay, and numbers keep every digit.
func TestWithoutStoredErrorValues_KeepsEveryOtherField(t *testing.T) {
	const big = "9007199254740993"
	marker := business.StoredErrorValueMarkers[0]
	cleaned, changed, err := WithoutStoredErrorValues([]byte(`{"later_field":{"n":` + big + `,"text":"` + marker + `x"},` +
		`"error":"` + marker + `x","step_results":{"s":{"later":"` + marker + `y","n":` + big + `}}}`))
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 2, strings.Count(string(cleaned), big))
	assert.JSONEq(t, `{"later_field":{"n":`+big+`,"text":"`+marker+`x"},"error":"unable to parse expression",`+
		`"step_results":{"s":{"later":"`+marker+`y","n":`+big+`}}}`, string(cleaned))
}

func TestWithoutStoredErrorValues_NothingToShorten(t *testing.T) {
	for name, payload := range map[string]string{
		"empty":             ``,
		"null":              `null`,
		"another error":     `{ "error": "boom", "step_results": {"s": {"error": ""}} }`,
		"no step results":   `{"step_results": null}`,
		"step of no object": `{"step_results": {"s": "x"}}`,
		"step output":       `{"step_results": {"s": {"output": "` + business.StoredErrorValueMarkers[0] + `"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			cleaned, changed, err := WithoutStoredErrorValues([]byte(payload))
			require.NoError(t, err)
			assert.False(t, changed)
			assert.Equal(t, payload, string(cleaned))
		})
	}
}

func TestWithoutStoredErrorValues_DamagedPayload(t *testing.T) {
	for name, payload := range map[string]string{
		"cut off":       `{"error":"` + business.StoredErrorValueMarkers[0] + `some-text`,
		"not an object": `["some-text"]`,
		"not JSON":      `some-text`,
		"more than one": `{"error":"` + business.StoredErrorValueMarkers[0] + `some-text"} {}`,
	} {
		t.Run(name, func(t *testing.T) {
			cleaned, changed, err := WithoutStoredErrorValues([]byte(payload))
			require.ErrorIs(t, err, errUnreadableStoredPayload)
			assert.EqualError(t, err, "the execution payload is not readable JSON", "nothing of the payload is quoted")
			assert.False(t, changed)
			assert.Equal(t, payload, string(cleaned))
		})
	}
}

// An older text gets the form of those written now, which stay as they are.
func TestStoredErrorInPresentForm(t *testing.T) {
	const at = `executing "step" at <.zone>: `
	for text, want := range map[string]string{
		"a: unable to parse expression: x": "a: unable to parse expression",
		"template render error: template: step:1:3: " + at + "error calling index: index out of range: 7 (original error: disk full)":               "template render error in step text: template: step:1:3: " + at + "error calling index: index out of range (original error: disk full)",
		"template render error: " + at + "map has no entry for key \"zone\"":                                                                        "template render error in step text: " + at + "map has no entry for key \"zone\"",
		"template render error: " + at + "range can't iterate over x, step: a":                                                                      "template render error in step text: " + at + "range can't iterate over",
		"unable to parse expression: index out of range: 7":                                                                                         "unable to parse expression",
		"index out of range: 7: unable to parse expression: x":                                                                                      "index out of range: unable to parse expression",
		"a: for loop iteration -7 failed: for loop iteration 48215 failed: boom":                                                                    "a: for loop failed: for loop failed: boom",
		"for loop iteration 7 failed: unable to parse expression: x":                                                                                "for loop failed: unable to parse expression",
		"API operation failed: invalid configuration: unsupported service: 48215":                                                                   "API operation failed",
		"API operation failed: operation failed: github provider: minting registration token: Post \"https://h/48215\": EOF":                        "API operation failed",
		"webhook request failed: invalid HTTP configuration: invalid HTTP method: 48215 (original error: x)":                                        "webhook request failed: invalid HTTP configuration: invalid HTTP method",
		"HTTP request failed: HTTP request failed after 1 attempts: failed to read response body: malformed MIME header: missing colon: \"/48215\"": "HTTP request failed: HTTP request failed after 1 attempts: failed to read response body",
		"set_ha_role step \"s\": device config for steward \"48215\" not found":                                                                     "set_ha_role in step \"s\": device config for steward",
		"set_ha_role step \"s\": read device config for steward \"48215\": invalid name \"48215\"":                                                  "set_ha_role in step \"s\": read device config for steward",
		"set_ha_role step \"s\": unmarshal steward config for \"48215\": yaml: x":                                                                   "set_ha_role in step \"s\": unmarshal steward config for",
		"set_ha_role step \"s\": hyperv.vm resource \"48215\" not found in steward \"48215\" device config":                                         "set_ha_role in step \"s\": hyperv.vm resource",
		"set_ha_role step \"s\": persist config for steward \"48215\": x":                                                                           "set_ha_role in step \"s\": persist config for steward",
		"move_resource_to_cluster step \"a \\\"b\\\": c\": store cluster config \"48215\": x":                                                       "move_resource_to_cluster in step \"a \\\"b\\\": c\": store cluster config",
		"move_resource_to_cluster step \"s\": unmarshal cluster config \"48215\": x":                                                                "move_resource_to_cluster in step \"s\": unmarshal cluster config",
		"move_resource_to_cluster step \"s\": hyperv.vm resource \"48215\" not found in device config for steward \"48215\" or x":                   "move_resource_to_cluster in step \"s\": hyperv.vm resource",
		"move_resource_to_cluster step \"s\": conflicting resource definitions for \"48215\" in device (steward \"48215\")":                         "move_resource_to_cluster in step \"s\": conflicting resource definitions for",
		"move_resource_to_cluster step \"s\": persist device config for steward \"48215\": x":                                                       "move_resource_to_cluster in step \"s\": persist device config for steward",
		"set_ha_role step \"s\": missing required variable \"vm_name\"":                                                                             "set_ha_role in step \"s\": missing required variable \"vm_name\"",
		"set_ha_role step \"invalid HTTP method: x\": hyperv.vm resource \"48215\" not found":                                                       "set_ha_role in step \"invalid HTTP method, x\": hyperv.vm resource",
		"configured tenant_id \"48215\" does not match execution's authenticated tenant \"t\"":                                                      "configured tenant_id",
		"configured tenant_id \"48215 does not match the M365 tenant\" does not match execution's authenticated tenant \"t\"":                       "configured tenant_id",
		"the targets name device \"48215\", which is not a matched device of the run tenant":                                                        "the targets name device",
		"the targets input is not a device selector: unknown selector key \"48215\"; nothing was queued":                                            "the targets input is not a device selector",
		"cause: rpc error: API operation failed: 403 Forbidden, step: x":                                                                            "cause: rpc error: API operation failed, reason: 403 Forbidden, step: x",
		"set_ha_role step \"for loop iteration x\": device config for steward \"48215\" not found":                                                  "set_ha_role in step \"for loop, iteration x\": device config for steward",
		"configured tenant_id \"48215\\\" does not match the M365 tenant\" does not match execution's authenticated tenant \"t\"":                   "configured tenant_id",
		"index out of range: 7: 5":                                        "index out of range",
		"for loop iteration 48215":                                        "for loop failed",
		"index out of range [7]":                                          "",
		"for loop failed at iteration 2: boom":                            "",
		"foreach loop iteration 2 failed: boom":                           "",
		"API step failed: operation failed: boom":                         "",
		"invalid HTTP method (want GET)":                                  "",
		"device config not found for the steward":                         "",
		"the targets name a device (1 of 2) that is not a matched device": "",
		"tenant_id is not the execution's authenticated tenant \"t\"":     "",
		"configured tenant_id \"t\" does not match the M365 tenant configured for this workflow execution (tenant \"u\")": "",
		"device a: can't use port 80: in use":         "",
		templateRenderError + "boom":                  "",
		errUnparsableExpression.Error() + ": ${zone}": "",
	} {
		got, changed := storedErrorInPresentForm(text)
		if want == "" {
			assert.False(t, changed, text)
			assert.Equal(t, text, got)
			continue
		}
		assert.True(t, changed, text)
		assert.Equal(t, want, got)
		_, changed = storedErrorInPresentForm(got)
		assert.False(t, changed, "a second edit changes nothing: %s", got)
		assert.NotContains(t, got, "48215")
		for _, marker := range business.StoredErrorValueMarkers {
			assert.NotContains(t, got, marker)
		}
	}
}

// The error of a template names its expression, whichever way text/template fails on an
// operand, and the older text of the same error loses the operand.
func TestRenderStepString_ErrorNamesTheExpression(t *testing.T) {
	vars := map[string]interface{}{
		"list": []int{1}, "zone": 48215577, "text": "operand-48215577", "part": 48215577.5, "tags": []string{"operand-48215577"},
		"map": map[string]string{"k": "operand-48215577"}, "word": "ab", "on": true, "nothing": nil,
	}
	for _, tc := range []struct{ step, reason string }{
		{"{{ index .list .zone }}", "index out of range"},
		{"{{ slice .word 2 1 }}", "invalid slice index"},
		{"{{ range .part }}{{ end }}", "range can't iterate over"},
		{"{{ range .on }}{{ end }}", "range can't iterate over"},
		{"{{ range $i, $v := .zone }}{{ end }}", "can't use"},
		{"{{ eq .tags .tags }}", "non-comparable type"},
		{"{{ eq .map .map }}", "non-comparable type"},
		{`{{ define "part" }}{{ range $a, $b := . }}{{ end }}{{ end }}{{ template "part" .zone }}`, "can't use"},
		{`{{ define "at <x>: " }}{{ range . }}{{ end }}{{ end }}{{ template "at <x>: " .part }}`, "range can't iterate over"},
		{`{{ block "a \"part\"" . }}{{ eq .tags .tags }}{{ end }}`, "non-comparable type"},
		{"{{ eq .text .zone }}", "incompatible types for comparison"},
		{"{{ index .list .text }}", "cannot index slice/array with type string"},
		{"{{ .text.name }}", "can't evaluate field name in type"},
		{"{{ len .zone }}", "len of type int"},
		{"{{ call .text }}", "non-function .text of type string"},
		{"{{ .absent }}", `map has no entry for key "absent"`},
	} {
		t.Run(tc.step, func(t *testing.T) {
			_, err := renderStepString(tc.step, vars)
			require.Error(t, err)
			assert.True(t, strings.HasPrefix(err.Error(), templateRenderError+`template: `), err)
			assert.Contains(t, err.Error(), tc.reason)
			assert.NotContains(t, err.Error(), "48215577")

			raw := template.Must(template.New("step").Option("missingkey=error").Parse(tc.step)).Execute(io.Discard, vars)
			require.Error(t, raw)
			short, changed := storedErrorInPresentForm(olderTemplateRenderError + raw.Error())
			assert.True(t, changed)
			assert.Equal(t, err.Error(), short)
		})
	}
}
