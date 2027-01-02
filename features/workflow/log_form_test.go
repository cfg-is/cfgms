// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

const (
	olderErrorHead = "WorkflowError: [STEP_EXECUTION_FAILED] step a failed, step: a, cause: boom\n" +
		"  Code: STEP_EXECUTION_FAILED\n  Message: step a failed\n  Timestamp: 2026-11-02T10:00:00Z\n" +
		"  Step: a (task)\n  Recoverable: false\n  Retry Attempt: 0\n  Execution Path: a -> b\n"
	olderDetails = "  Details:\n    module: file\n    resource_id: /etc/hosts\n"
	olderStack   = "  Stack Trace:\n    /src/features/workflow/engine.go:912 in github.com/cfgis/cfgms/features/workflow.(*Engine).run()\n" +
		"    /src/features/workflow/engine.go:40 in github.com/cfgis/cfgms/features/workflow.run()\n"
)

func olderVariables(value string) string {
	return "  Variable State:\n    zone: " + value + "\n    count: 3\n"
}

// A full error keeps all but its variables, whatever text one has.
func TestPresentLogForm_FullError(t *testing.T) {
	const removed = "  Variable State: [removed]\n"
	for name, value := range map[string]string{
		"word":              "value-7781",
		"lines":             "value-7781\n    second: value-7781",
		"title of details":  "x\n  Details:\nvalue-7781",
		"title of a stack":  "x\n  Stack Trace:\n    value-7781",
		"title of children": "x\n  Child Errors:\n    value-7781",
		"title again":       "x\n  Variable State:\n    value-7781",
		"older marker":      "unable to parse expression: value-7781",
	} {
		t.Run(name, func(t *testing.T) {
			for shape, tc := range map[string]struct{ text, want string }{
				"details and stack": {olderErrorHead + olderVariables(value) + olderDetails + olderStack,
					olderErrorHead + removed + olderDetails + olderStack},
				"stack": {olderErrorHead + olderVariables(value) + olderStack, olderErrorHead + removed + olderStack},
			} {
				for _, field := range []string{"error", "reason"} {
					want := logging.SanitizeLogValue(tc.want)
					assert.Equal(t, want, editedField(t, field, logging.SanitizeLogValue(tc.text)), shape)
					assert.Equal(t, tc.want, editedField(t, field, tc.text), "%s, with line breaks", shape)
				}
			}
		})
	}
}

// Whatever follows the variables and is not in the form of a detail or a stack frame goes
// with them, and so does all behind them in a text that was too long to store.
func TestPresentLogForm_FullErrorKeepsKnownLines(t *testing.T) {
	head := olderErrorHead + "  Variable State:\n    zone: "
	kept := logging.SanitizeLogValue(olderErrorHead) + "  Variable State: [removed]"
	for name, tc := range map[string]struct{ text, want string }{
		"other details": {head + "x\n  Details:\n    original_try_error: value-7781\n" + olderStack,
			kept + logging.SanitizeLogValue("\n"+olderStack)},
		"stack is no stack": {head + "x\n  Stack Trace:\n    value-7781\n", kept + "_  Stack Trace:_"},
		"no stack":          {head + "value-7781", kept},
		"cut off in a value": {head + strings.Repeat("value-7781 ", 200),
			kept + "[truncated]"},
		"cut off behind the title of a stack": {head + "x\n  Stack Trace:\n    /value-7781.go:1 in b()\n" + strings.Repeat("x", 1000),
			kept + "_  Stack Trace:_[truncated]"},
		"cut off behind a full error": {head + olderErrorHead + olderStack + strings.Repeat("value-7781 ", 100),
			kept + "[truncated]"},
		"cut off in the stack": {head + "value-7781\n" + olderStack + "    /src/" + strings.Repeat("a", 1000) + ".go:1 in b()\n",
			kept + logging.SanitizeLogValue("\n"+olderStack) + "[truncated]"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, editedField(t, "error", logging.SanitizeLogValue(tc.text)))
		})
	}
}

// The text of the error itself is in a full error twice.
func TestPresentLogForm_ErrorTexts(t *testing.T) {
	full := func(message string) string {
		return strings.ReplaceAll(strings.ReplaceAll(olderErrorHead, "step a failed", message), "boom", message)
	}
	const from = "[STEP_EXECUTION_FAILED] "
	timestamp := logging.SanitizeLogValue(olderErrorHead[strings.Index(olderErrorHead, "\n  Timestamp"):])
	for name, tc := range map[string]struct{ text, want string }{
		"expression":  {full("a: unable to parse expression: value-7781"), "WorkflowError: " + from + "a: unable to parse expression" + timestamp},
		"other title": {full("unable to parse expression: x\n  Message: value-7781\n  Code: Y"), "WorkflowError: " + from + "unable to parse expression" + timestamp},
		"expression with variables": {full("a: unable to parse expression: value-7781") + olderVariables("value-7781") + olderStack,
			"WorkflowError: " + from + "a: unable to parse expression" + timestamp + "  Variable State: [removed]_" + logging.SanitizeLogValue(olderStack)},
		"expression with a timestamp": {full("unable to parse expression: x\n  Timestamp: t\n  Step: value-7781"), "WorkflowError: " + from + "unable to parse expression"},
		"expression with titles, cut off": {full("unable to parse expression: x\n  Code: A\n  Message: b\n  Timestamp: t\n  Step: value-7781 " + strings.Repeat("p", 900)),
			"WorkflowError: " + from + "unable to parse expression"},
		"expression with empty titles, cut off": {full("unable to parse expression: x\n  Code: STEP_EXECUTION_FAILED\n  Message: \n  Timestamp: t\n  Step: value-7781 " + strings.Repeat("p", 1000)),
			"WorkflowError: " + from + "unable to parse expression"},
		"expression, cut off behind the head": {full("unable to parse expression: value-7781") + olderVariables(strings.Repeat("value-7781 ", 100)),
			"WorkflowError: " + from + "unable to parse expression"},
		"expression with a full error": {full("unable to parse expression: " + olderErrorHead + olderVariables("value-7781")),
			"WorkflowError: " + from + "unable to parse expression"},
		"expression with a full error, cut off": {full("unable to parse expression: " + strings.ReplaceAll(olderErrorHead, "step a", strings.Repeat("value-7781 ", 20))),
			"WorkflowError: " + from + "unable to parse expression"},
		"template": {full(`template render error: executing "step" at <.zone>: range can't iterate over value-7781`),
			"WorkflowError: " + from + `template render error: executing "step" at <.zone>: range can't iterate over` + timestamp},
		"index":          {full("index out of range: 7781: disk full"), logging.SanitizeLogValue(full("index out of range: disk full"))},
		"loop cut off":   {"for loop iteration 7781[truncated]", "for loop failed[truncated]"},
		"cut off":        {full("unable to parse expression: " + strings.Repeat("value-7781 ", 200)), "WorkflowError: " + from + "unable to parse expression"},
		"for loop":       {full("for loop iteration 7781 failed: disk full"), logging.SanitizeLogValue(full("for loop failed: disk full"))},
		"short":          {"run failed: unable to parse expression: value-7781", "run failed: unable to parse expression"},
		"short for loop": {"for loop iteration -7781 failed: disk full", "for loop failed: disk full"},
		"API step":       {full("API operation failed: operation failed: value-7781"), "WorkflowError: " + from + "API operation failed" + timestamp},
		"config step": {full(`set_ha_role step "s": device config for steward "value-7781" not found`),
			"WorkflowError: " + from + `set_ha_role step "s": device config for steward` + timestamp},
		"config step, cut off": {full(`set_ha_role step "s": hyperv.vm resource "` + strings.Repeat("value-7781 ", 200)),
			"WorkflowError: " + from + `set_ha_role step "s": hyperv.vm resource`},
		"tenant, cut off": {`run failed: configured tenant_id "` + strings.Repeat("value-7781 ", 200), "run failed: configured tenant_id"},
		"decoder number":  {"json: cannot unmarshal number 7.781e999 into Go value of type float64", "json: cannot unmarshal number into Go value of type float64"},
		"tenant with the words of another error, cut off": {`configured tenant_id "x\" does not match the M365 tenant value-7781`, "configured tenant_id"},
		"payload number": {"field 'n': expected integer value, got 7781.5", "field 'n': expected integer value"},
		"large number":   {"field 'n': expected integer value, got 7.781e+30; ignored", "field 'n': expected integer value; ignored"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, editedField(t, "error", logging.SanitizeLogValue(tc.text)))
		})
	}
}

// editedField edits an entry with text in field, checks that a second edit finds nothing,
// and returns the field.
func editedField(t *testing.T, field, text string) string {
	t.Helper()
	entry := storedEntry(t, "Workflow execution failed", map[string]interface{}{"module": "workflow", "execution_id": "e-1", field: text})
	require.True(t, PresentLogForm().Entry(&entry), text)
	assert.Equal(t, "Workflow execution failed", entry.Message)
	assert.Equal(t, "e-1", entry.Fields["execution_id"])
	edited, _ := entry.Fields[field].(string)
	assert.NotContains(t, edited, "7781")
	assert.False(t, PresentLogForm().Entry(&entry), "a second edit changes nothing: %s", edited)
	return edited
}

// storedEntry returns an entry as a provider reads it back.
func storedEntry(t *testing.T, message string, fields map[string]interface{}) interfaces.LogEntry {
	t.Helper()
	line, err := json.Marshal(interfaces.LogEntry{Level: "INFO", Message: message, Fields: fields})
	require.NoError(t, err)
	decoder := json.NewDecoder(strings.NewReader(string(line)))
	decoder.UseNumber()
	var entry interfaces.LogEntry
	require.NoError(t, decoder.Decode(&entry))
	return entry
}

func TestPresentLogForm_Fields(t *testing.T) {
	const gone = "[removed]"
	for message, tc := range map[string]struct{ fields, want map[string]interface{} }{
		"Switch variable evaluated": {map[string]interface{}{"variable": "zone", "value": map[string]interface{}{"a": 7781}},
			map[string]interface{}{"variable": "zone", "value": gone}},
		"Switch expression evaluated": {map[string]interface{}{"expression": "${zone}", "value": "7781"},
			map[string]interface{}{"expression": "${zone}", "value": gone}},
		"Switch case matched": {map[string]interface{}{"step": "s", "case_value": 7781, "switch_value": 7781},
			map[string]interface{}{"step": "s", "case_value": gone, "switch_value": gone}},
		"Executing matched switch case": {map[string]interface{}{"steps_count": "2", "case_value": "7781", "switch_value": nil},
			map[string]interface{}{"steps_count": "2", "case_value": gone, "switch_value": gone}},
		"Executing default switch case": {map[string]interface{}{"switch_value": true}, map[string]interface{}{"switch_value": gone}},
		"No switch case matched and no default case": {map[string]interface{}{"switch_value": []int{7781}},
			map[string]interface{}{"switch_value": gone}},
		"Mapped output variable": {map[string]interface{}{"current_var": "a", "nested_var": "b", "value": "7781"},
			map[string]interface{}{"current_var": "a", "nested_var": "b", "value": gone}},
		"Updated variable during debug": {map[string]interface{}{"variable_name": "a", "old_value": 7781, "new_value": 7781},
			map[string]interface{}{"variable_name": "a", "old_value": gone, "new_value": gone}},
		"Starting for loop": {map[string]interface{}{"variable": "i", "start": 7781, "end": 7782, "step": 7781},
			map[string]interface{}{"variable": "i", "start": gone, "end": gone, "step": gone}},
		"Breaking out of for loop": {map[string]interface{}{"step": "s", "iteration": 7781}, map[string]interface{}{"step": "s", "iteration": gone}},
		"API step completed": {map[string]interface{}{"step": "s", "provider": "7781", "service": "7781", "operation": "7781", "success": true},
			map[string]interface{}{"step": "s", "provider": gone, "service": gone, "operation": gone, "success": true}},
		"Continuing for loop": {map[string]interface{}{"step": "s", "iteration": 7781}, map[string]interface{}{"step": "s", "iteration": gone}},
	} {
		t.Run(message, func(t *testing.T) {
			tc.fields["module"], tc.want["module"] = "workflow", "workflow"
			entry := storedEntry(t, message, tc.fields)
			assert.True(t, PresentLogForm().Entry(&entry))
			assert.Equal(t, tc.want, entry.Fields)
			assert.False(t, PresentLogForm().Entry(&entry), "a second edit changes nothing")

			start := fmt.Sprintf(`{"timestamp":"2026-11-02T10:00:00Z","level":"INFO","message":"%s","fields":{"component":"engine",`, message)
			field := `"` + olderLogFields[message][0] + `":`
			edited, changed := PresentLogForm().Damaged(start + field + `"7781`)
			assert.True(t, changed)
			assert.True(t, strings.HasPrefix(edited, start), edited)
			assert.NotContains(t, edited, "7781")
			_, changed = PresentLogForm().Damaged(edited)
			assert.False(t, changed)
			_, changed = PresentLogForm().Damaged(start + `"module":"workflow","step":"7781`)
			assert.False(t, changed, "a line without the older fields")
		})
	}
	for message := range olderLogFields {
		t.Run(message+" without them", func(t *testing.T) {
			entry := storedEntry(t, message, map[string]interface{}{"module": "workflow-debug", "step": "7781", "variable": "zone", "iterations": 3})
			assert.False(t, PresentLogForm().Entry(&entry))
			none := interfaces.LogEntry{Message: message}
			assert.False(t, PresentLogForm().Entry(&none))
		})
	}
}

// The entries that the API providers wrote have the module of the logger they were given.
func TestPresentLogForm_FieldsOfAPIProviders(t *testing.T) {
	for message, fields := range map[string]map[string]interface{}{
		"API operation completed":                 {"provider": "7781", "service": "7781", "operation": "7781", "success": true},
		"github runner registration token minted": {"owner": "7781", "repo": "7781"},
	} {
		for _, module := range []string{"controller", "workflow"} {
			t.Run(message+" of "+module, func(t *testing.T) {
				fields["module"] = module
				entry := storedEntry(t, message, fields)
				line, err := json.Marshal(entry)
				require.NoError(t, err)
				require.True(t, PresentLogForm().Entry(&entry))
				assert.NotContains(t, fmt.Sprint(entry.Fields), "7781")
				assert.Equal(t, module, entry.Fields["module"])
				assert.False(t, PresentLogForm().Entry(&entry), "a second edit changes nothing")
				for end := range line {
					edited, _ := PresentLogForm().Damaged(string(line[:end]))
					require.NotContains(t, edited, "7781")
					_, changed := PresentLogForm().Damaged(edited)
					require.False(t, changed)
				}

				other := storedEntry(t, "API operation started", fields)
				assert.Equal(t, 0, strings.Count(fmt.Sprint(other.Fields), removedMark))
				assert.False(t, PresentLogForm().Entry(&other), "another message")
			})
		}
	}
}

// What the engine and others write now stays as it is.
func TestPresentLogForm_OtherEntriesStay(t *testing.T) {
	now := NewWorkflowError(ErrorCodeStepExecution, errUnparsableExpression.Error()+": ${zone}", "a", StepTypeTask, nil).
		WithVariableState(map[string]interface{}{"zone": "x"}).WithDetails("module", "file")
	for name, text := range map[string]string{
		"full error":    logging.SanitizeLogValue(now.FullError()),
		"for loop":      "for loop failed at iteration 2: foreach loop iteration 1 failed",
		"go panic":      "runtime error: index out of range [7] with length 3",
		"module tenant": `configured tenant_id "a.example" does not match the M365 tenant configured for this workflow execution`,
		"API step":      "API operation failed, reason: invalid configuration: unsupported service (want runners)",
		"payload":       "expected type integer, got a number that is none",
	} {
		t.Run(name, func(t *testing.T) {
			entry := storedEntry(t, "Workflow execution failed", map[string]interface{}{"module": "workflow", "error": text, "value": "v", "nested": []string{text}})
			before := storedEntry(t, "Workflow execution failed", entry.Fields)
			assert.False(t, PresentLogForm().Entry(&entry))
			assert.Equal(t, before, entry)
			line, err := json.Marshal(entry)
			require.NoError(t, err)
			edited, changed := PresentLogForm().Damaged(string(line))
			assert.False(t, changed)
			assert.Equal(t, string(line), edited)
		})
	}
}

// Text of a request in an entry of another part of the controller stays.
func TestPresentLogForm_EntriesOfOtherModulesStay(t *testing.T) {
	for _, fields := range []map[string]interface{}{
		{"path": "/api/v1/index out of range: 7", "error": "unable to parse expression: x"},
		{"module": "api", "user": "WorkflowError:   Variable State: x"},
		{"module": 7, "value": "x"},
		nil,
	} {
		line, err := json.Marshal(interfaces.LogEntry{Message: "Mapped output variable", Fields: fields})
		require.NoError(t, err)
		if _, named := fields["module"].(string); named {
			_, changed := PresentLogForm().Damaged(strings.TrimSuffix(string(line), "}"))
			assert.False(t, changed)
		}
		entry := storedEntry(t, "Mapped output variable", fields)
		before := storedEntry(t, "Mapped output variable", fields)
		assert.False(t, PresentLogForm().Entry(&entry))
		assert.Equal(t, before, entry)
	}
}

// The name of a step can have the words of an older error text. Such an entry is changed
// once at most.
func TestPresentLogForm_StepNamesDoNotChangeTwice(t *testing.T) {
	for _, name := range []string{"index out of range: 7", "unable to parse expression: x", "for loop iteration 7"} {
		full := NewWorkflowError(ErrorCodeStepExecution, "unable to parse expression: y", name, StepTypeTask, nil).
			WithVariableState(map[string]interface{}{"zone": "x"}).FullError()
		entry := storedEntry(t, "m", map[string]interface{}{"module": "workflow", "error": logging.SanitizeLogValue(full)})
		PresentLogForm().Entry(&entry)
		assert.False(t, PresentLogForm().Entry(&entry), name)
	}
}

func TestPresentLogForm_DamagedLine(t *testing.T) {
	const start = `{"timestamp":"2026-11-02T10:00:00Z","level":"ERROR","message":"Workflow execution failed","fields":{"error":"`
	for text, want := range map[string]string{
		logging.SanitizeLogValue(olderErrorHead + "  Variable State:\n    zone: 7781"): logging.SanitizeLogValue(olderErrorHead) + "  Variable State:",
		"a: unable to parse expression: 7781":                                          "a: unable to parse expression",
		"for loop iteration 7781 failed: dis":                                          "for loop failed: dis",
		`API operation failed: invalid configuration: unsupported service: 7781`:       "API operation failed",
		`set_ha_role step \"s\": device config for steward \"7781`:                     `set_ha_role step \"s\": device config for steward`,
		`configured tenant_id \"x\\\" does not match the M365 tenant 7781`:             `configured tenant_id`,
		`configured tenant_id \"7781`:                                                  `configured tenant_id`,
		`x: executing \"step\" at \u003c.zone\u003e: range can't iterate over 7781`:    `x: executing \"step\" at \u003c.zone\u003e: range can't iterate over`,
		"expected integer value, got 7781":                                             "expected integer value",
	} {
		edited, changed := PresentLogForm().Damaged(start + text)
		assert.True(t, changed)
		assert.Equal(t, start+want, edited)
		_, changed = PresentLogForm().Damaged(edited)
		assert.False(t, changed)
	}
}

// An entry can be cut off at any byte, and the next entry can stand on the same line.
func TestPresentLogForm_LineCutOffAnywhere(t *testing.T) {
	t.Parallel()
	const next = `{"timestamp":"2026-11-02T10:00:01Z","level":"INFO","message":"older for loop iteration 5512","fields":{"module":"api"}}`
	for message, fields := range map[string]map[string]interface{}{
		"Switch case matched":       {"case_value": "7781", "module": "workflow", "switch_value": "7781"},
		"Mapped output variable":    {"module": "workflow", "value": "7781", "variable": "a"},
		"Switch variable evaluated": {"module": "workflow", "value": map[string]interface{}{"timestamp": "2026-11-01T00:00:00Z", "zone": "7781"}},
		"Updated variable during debug": {"module": "workflow-debug", "new_value": []interface{}{map[string]interface{}{"timestamp": "2026-11-01T00:00:00Z", "zone": "7781"}},
			"old_value": "7781"},
		"Breaking out of for loop":  {"iteration": 7781, "module": "workflow"},
		"Workflow execution failed": {"error": "for loop iteration 7781 failed: x", "module": "workflow-debug"},
		"Step failed":               {"error": "WorkflowError: [A] b\n  Variable State:\n    a: 7781\n", "module": "workflow"},
	} {
		t.Run(message, func(t *testing.T) {
			line, err := json.Marshal(interfaces.LogEntry{Message: message, Fields: fields})
			require.NoError(t, err)
			for end := range line {
				edited, _ := PresentLogForm().Damaged(string(line[:end]))
				require.NotContains(t, edited, "7781")
				again, changed := PresentLogForm().Damaged(edited)
				require.False(t, changed, again)

				joined, _ := PresentLogForm().Damaged(string(line[:end]) + next)
				require.Equal(t, edited+next, joined)
			}
		})
	}
}

func TestPresentLogForm_CutOffLineOfAnotherModuleStays(t *testing.T) {
	const start = `{"timestamp":"2026-11-02T10:00:00Z","level":"INFO","message":"x","fields":{"error":"unable to parse expression: a",`
	for _, rest := range []string{`"module":"ap`, `"module":"api","z":{"timestamp":"2026","text":"for loop iteration 7 failed"`} {
		_, changed := PresentLogForm().Damaged(start + rest)
		assert.False(t, changed, rest)
	}
}
