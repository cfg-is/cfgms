// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"encoding/json"
	"strings"
	"testing"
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

// A text is cut after the first marker in it, whichever that is. Of a for loop only the
// number is removed. A text written now stays as it is.
func TestWithoutErrorValue(t *testing.T) {
	for text, want := range map[string]string{
		"a: unable to parse expression: x":                                       "a: unable to parse expression",
		"error calling index: index out of range: 7":                             "error calling index: index out of range",
		"unable to parse expression: index out of range: 7":                      "unable to parse expression",
		"index out of range: 7: unable to parse expression: x":                   "index out of range",
		"a: for loop iteration -7 failed: for loop iteration 48215 failed: boom": "a: for loop failed: for loop failed: boom",
		"for loop iteration 7 failed: unable to parse expression: x":             "for loop failed: unable to parse expression",
		"index out of range [7]":                                                 "",
		"for loop failed at iteration 2: boom":                                   "",
		"foreach loop iteration 2 failed: boom":                                  "",
		errUnparsableExpression.Error() + ": ${zone}":                            "",
	} {
		got, cut := withoutErrorValue(text)
		if want == "" {
			assert.False(t, cut, text)
			assert.Equal(t, text, got)
			continue
		}
		assert.True(t, cut, text)
		assert.Equal(t, want, got)
	}
}

func TestRenderStepString_IndexErrorNamesNoValue(t *testing.T) {
	_, err := renderStepString("{{ index .list .zone }}", map[string]interface{}{"list": []int{1}, "zone": 48215577})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "<index .list .zone>")
	assert.Contains(t, err.Error(), "index out of range")
	assert.NotContains(t, err.Error(), "48215577")
}
