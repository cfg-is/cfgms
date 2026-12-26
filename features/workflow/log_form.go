// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"regexp"
	"strings"

	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

// removedMark stands in a stored log entry for a part that entries written now do not have.
const removedMark = "[removed]"

// olderLogFields are the fields that entries of the engine no longer have, by the message
// of the entry. The step of a for loop is now its name.
var olderLogFields = map[string][]string{
	"Switch variable evaluated":                  {"value"},
	"Switch expression evaluated":                {"value"},
	"Switch case matched":                        {"case_value", "switch_value"},
	"Executing matched switch case":              {"case_value", "switch_value"},
	"Executing default switch case":              {"switch_value"},
	"No switch case matched and no default case": {"switch_value"},
	"Mapped output variable":                     {"value"},
	"Updated variable during debug":              {"old_value", "new_value"},
	"Starting for loop":                          {"start", "end", "step"},
	"Breaking out of for loop":                   {"iteration"},
	"Continuing for loop":                        {"iteration"},
	"API step completed":                         {"provider", "service", "operation"},
}

// olderAPILogFields are olderLogFields for the entries that the API providers wrote with
// the logger of the controller. No other part of it has these messages.
var olderAPILogFields = map[string][]string{
	"API operation completed":                 {"provider", "service", "operation"},
	"github runner registration token minted": {"owner", "repo"},
}

const (
	fullErrorStart     = "WorkflowError: "
	variableStateTitle = "  Variable State:"
	truncatedSuffix    = "[truncated]"
)

// The parts of a logged WorkflowError.FullError. Its line breaks are stored as "_".
var (
	loggedErrorTimestamp = regexp.MustCompile(`[_\n]  Timestamp: \S+[_\n]  Step: `)
	loggedStackTitle     = regexp.MustCompile(`[_\n]  Stack Trace:[_\n]`)
	loggedStackFrames    = regexp.MustCompile(`^(?:    \S+\.go:\d+ in \S+\(\)(?:[_\n]|$))*`)
	loggedOwnFrames      = regexp.MustCompile(`^(?:    \S+\.go:\d+ in github\.com/cfgis/cfgms/\S+\(\)(?:[_\n]|$))*`)
	loggedDetails        = regexp.MustCompile(`  Details:[_\n](?:    (?:module|resource_id|original_error_code): \S*[_\n])+$`)
	loggedNumber         = regexp.MustCompile(`(expected integer value|cannot unmarshal number)(?:, got)? [-+.0-9eE]+`)
)

// PresentLogForm returns the edit that brings older log entries of the engine, its API providers and the
// webhook trigger to the form of those written now. Every other part of an entry stays:
// time, level, step, error and stack trace.
func PresentLogForm() interfaces.StoredEntryEdit {
	return interfaces.StoredEntryEdit{Entry: entryInPresentForm, Damaged: lineInPresentForm}
}

func entryInPresentForm(entry *interfaces.LogEntry) (changed bool) {
	changed = markOlderFields(entry.Fields, olderAPILogFields[entry.Message])
	// Entries of other parts of the controller can quote text of a request.
	if module, _ := entry.Fields["module"].(string); !strings.HasPrefix(module, "workflow") {
		return changed
	}
	changed = markOlderFields(entry.Fields, olderLogFields[entry.Message]) || changed
	for name, field := range entry.Fields {
		if value, cut := editTexts(field, errorInPresentForm); cut {
			entry.Fields[name], changed = value, true
		}
	}
	return changed
}

// markOlderFields puts removedMark in place of the fields names.
func markOlderFields(fields map[string]interface{}, names []string) (changed bool) {
	for _, name := range names {
		if hasOlderField(name, fields) {
			fields[name], changed = removedMark, true
		}
	}
	return changed
}

func hasOlderField(name string, fields map[string]interface{}) bool {
	value, ok := fields[name]
	if _, isName := value.(string); name == "step" && isName {
		return false
	}
	return ok && value != removedMark
}

// errorInPresentForm returns text, a field of a log entry, with an older error text in it
// shortened and without the variables of a full error.
func errorInPresentForm(text string) (edited string, changed bool) {
	edited = loggedNumber.ReplaceAllString(text, "$1")
	if strings.HasPrefix(edited, fullErrorStart) {
		edited = fullErrorInPresentForm(edited)
	} else {
		edited = shortErrorText(edited)
	}
	return edited, edited != text
}

// fullErrorInPresentForm shortens a full error. The error itself stands there twice, in the
// first line and as the message, so all of it from the first open error text to the
// timestamp is removed. The code of the error is in front of that.
func fullErrorInPresentForm(text string) string {
	start, rest := "", withoutErrorNumbers(text)
	end, title := openErrorEnd(rest), strings.Index(rest, variableStateTitle)
	if end >= 0 && (title < 0 || end < title) {
		timestamp := fullErrorTimestamp(rest, end)
		if timestamp < 0 {
			return rest[:end]
		}
		start, rest = rest[:end], rest[timestamp:]
	}
	head, variables, found := strings.Cut(rest, variableStateTitle)
	if end := openErrorEnd(head); end >= 0 {
		head = head[:end] // the name of a step can have such a text
	}
	if !found {
		return start + head
	}
	if !strings.HasPrefix(variables, " "+removedMark) || strings.Contains(variables, variableStateTitle) {
		variables = " " + removedMark + afterVariables(variables)
	}
	return start + head + variableStateTitle + variables
}

// fullErrorTimestamp returns where the timestamp of the full error text is, or -1 when that
// is not certain: a text that was cut off can lack its own, and more than one can stand in
// the text. The timestamp is behind the open error text, which ends at end.
func fullErrorTimestamp(text string, end int) int {
	timestamps := loggedErrorTimestamp.FindAllStringIndex(text, -1)
	if strings.HasSuffix(text, truncatedSuffix) || len(timestamps) != 1 || timestamps[0][0] < end {
		return -1
	}
	return timestamps[0][0]
}

// afterVariables returns what follows the variables in a full error: its details when each
// is a single word, and its stack trace. A title can stand in the text more than once: the
// last one counts, and only lines in the form of a detail or a stack frame stay. A text that
// was cut off can lack its own last title, so there only frames of CFGMS itself stay.
func afterVariables(text string) string {
	frames, end := loggedStackFrames, ""
	if strings.HasSuffix(text, truncatedSuffix) {
		frames, end = loggedOwnFrames, truncatedSuffix
	}
	titles := loggedStackTitle.FindAllStringIndex(text, -1)
	quoted := strings.Contains(text, fullErrorStart)
	if len(titles) == 0 || (quoted && end != "") {
		return end
	}
	title := titles[len(titles)-1]
	details := loggedDetails.FindString(text[:title[0]+1])
	if quoted {
		details = ""
	}
	return text[title[0]:title[0]+1] + details + text[title[0]+1:title[1]] +
		frames.FindString(text[title[1]:]) + end
}

// loggedModule is the module of an entry in a line of JSON, which can be cut off. loggedStart
// is the start of an entry; a map in a field has its keys in order, so level is not behind
// timestamp there.
var (
	loggedModule = regexp.MustCompile(`"module":"([^"]*)`)
	loggedStart  = regexp.MustCompile(`\{"timestamp":"[^"]*","level":"`)
)

// lineInPresentForm shortens a stored line that is no readable entry. An entry that was cut
// off can have the next one on its line, so each part between the starts of entries is
// shortened for itself.
func lineInPresentForm(line string) (edited string, changed bool) {
	var parts strings.Builder
	last := 0
	for _, start := range loggedStart.FindAllStringIndex(line, -1) {
		parts.WriteString(partInPresentForm(line[last:start[0]]))
		last = start[0]
	}
	parts.WriteString(partInPresentForm(line[last:]))
	return parts.String(), parts.String() != line
}

// partInPresentForm shortens a part of a line, except one of another part of the controller.
func partInPresentForm(line string) string {
	line = withoutOlderFieldsOf(olderAPILogFields, line)
	if module := loggedModule.FindStringSubmatch(line); module != nil &&
		!strings.HasPrefix(module[1], "workflow") && !strings.HasPrefix("workflow", module[1]) {
		return line
	}
	edited := cutFrom(withoutOlderFieldsOf(olderLogFields, line), variableStateTitle)
	edited = loggedNumber.ReplaceAllString(edited, "$1")
	return shortErrorText(edited)
}

// withoutOlderFieldsOf cuts line at the first of the fields that its message has in fields.
func withoutOlderFieldsOf(fields map[string][]string, line string) string {
	for message, names := range fields {
		if strings.Contains(line, `"message":"`+message+`"`) {
			line = withoutOlderFields(line, names)
		}
	}
	return line
}

// withoutOlderFields cuts line at the first of the fields names. The fields of an entry are
// in the order of their names, so the step of a for loop, which now has its name, is behind
// the others.
func withoutOlderFields(line string, names []string) string {
	for _, name := range names {
		if name != "step" {
			line = cutFrom(line, `"`+name+`":`)
		}
	}
	return line
}

// cutFrom returns text up to and with title.
func cutFrom(text, title string) string {
	if before, _, found := strings.Cut(text, title); found {
		return before + title
	}
	return text
}
