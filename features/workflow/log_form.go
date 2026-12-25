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
}

const (
	fullErrorStart     = "WorkflowError: "
	variableStateTitle = "  Variable State:"
	truncatedSuffix    = "[truncated]"
)

// The parts of a logged WorkflowError.FullError. Its line breaks are stored as "_".
var (
	loggedErrorTimestamp = regexp.MustCompile(`[_\n]  Timestamp: \S+[_\n]  Step: `)
	loggedErrorMessage   = regexp.MustCompile(`[_\n]  Code: [A-Z_]+[_\n]  Message: `)
	loggedStackTitle     = regexp.MustCompile(`[_\n]  Stack Trace:[_\n]`)
	loggedStackFrames    = regexp.MustCompile(`^(?:    \S+\.go:\d+ in \S+\(\)(?:[_\n]|$))*`)
	loggedOwnFrames      = regexp.MustCompile(`^(?:    \S+\.go:\d+ in github\.com/cfgis/cfgms/\S+\(\)(?:[_\n]|$))*`)
	loggedDetails        = regexp.MustCompile(`  Details:[_\n](?:    (?:module|resource_id|original_error_code): \S*[_\n])+$`)
	loggedNumber         = regexp.MustCompile(`expected integer value, got [-+.0-9eE]+`)
)

// PresentLogForm returns the edit that brings older log entries of the engine and of the
// webhook trigger to the form of those written now. Every other part of an entry stays:
// time, level, step, error and stack trace.
func PresentLogForm() interfaces.StoredEntryEdit {
	return interfaces.StoredEntryEdit{Entry: entryInPresentForm, Damaged: lineInPresentForm}
}

func entryInPresentForm(entry *interfaces.LogEntry) (changed bool) {
	// Entries of other parts of the controller can quote text of a request.
	if module, _ := entry.Fields["module"].(string); !strings.HasPrefix(module, "workflow") {
		return false
	}
	for _, name := range olderLogFields[entry.Message] {
		if hasOlderField(name, entry.Fields) {
			entry.Fields[name], changed = removedMark, true
		}
	}
	for name, field := range entry.Fields {
		if value, cut := editTexts(field, errorInPresentForm); cut {
			entry.Fields[name], changed = value, true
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
	edited = loggedNumber.ReplaceAllString(text, "expected integer value")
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
	if !strings.HasPrefix(variables, " "+removedMark) {
		variables = " " + removedMark + afterVariables(variables)
	}
	return start + head + variableStateTitle + variables
}

// fullErrorTimestamp returns where the timestamp of the full error text is, which is behind
// the code and the message, or -1 when that is not certain: what follows an open error text
// can have the form of a full error itself.
func fullErrorTimestamp(text string, end int) int {
	timestamps := loggedErrorTimestamp.FindAllStringIndex(text, -1)
	message := loggedErrorMessage.FindStringIndex(text[end:])
	if len(timestamps) != 1 || message == nil || end+message[1] > timestamps[0][0] ||
		strings.Count(text, fullErrorStart) != 1 {
		return -1
	}
	return timestamps[0][0]
}

// afterVariables returns what follows the variables in a full error: its details when each
// is a single word, and its stack trace. A variable can have any text, one that looks like
// a title too, so the last title counts, and only lines in the form of a detail or a stack
// frame stay. The last title of a text that was cut off can be that of a variable, so there
// only frames of CFGMS itself stay.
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

// lineInPresentForm shortens a stored line that is no readable entry.
func lineInPresentForm(line string) (edited string, changed bool) {
	edited = line
	for message := range olderLogFields {
		if strings.Contains(edited, `"message":"`+message+`"`) {
			edited = cutFrom(edited, `"fields":`)
		}
	}
	edited = cutFrom(edited, variableStateTitle)
	edited = loggedNumber.ReplaceAllString(edited, "expected integer value")
	edited = shortErrorText(edited)
	return edited, edited != line
}

// cutFrom returns text up to and with title.
func cutFrom(text, title string) string {
	if before, _, found := strings.Cut(text, title); found {
		return before + title
	}
	return text
}
