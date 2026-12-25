// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"regexp"
	"strings"
)

// The start of the error of a template that could not be rendered, now and in older texts.
// business.StoredErrorValueMarkers has the older one.
const (
	templateRenderError      = "template render error in step text: "
	olderTemplateRenderError = "template render error: "
)

// numberedErrorTexts are error texts with a number that the texts written now do not have,
// and what they are without it. Text can follow the number. In a line of JSON ">" is written as \u003e.
var numberedErrorTexts = []struct {
	pattern *regexp.Regexp
	text    string
}{
	{regexp.MustCompile(`for loop iteration -?\d+(?: failed)?`), "for loop failed"},
	{regexp.MustCompile(`index out of range(?:: -?\d+)+`), "index out of range"},
	{regexp.MustCompile(`invalid slice index: -?\d+(?: (?:>|\\u003e) -?\d*)?`), "invalid slice index"},
}

// openErrorTexts are the error texts that end here in the present form: that of an older
// condition, and those that text/template continues with an operand, in a step's text and
// in a template that the text defines. The first group that matches is what stays.
var openErrorTexts = regexp.MustCompile(`(?s)(unable to parse expression): ` +
	`|(executing \\?".*?" at (?:<|\\u003c).*?(?:>|\\u003e): (?:error calling \w+: )?` +
	`(?:if/with can't use|can't use|range can't iterate over|non-comparable types?)) `)

// withoutErrorNumbers returns text without the numbers of numberedErrorTexts.
func withoutErrorNumbers(text string) string {
	for _, numbered := range numberedErrorTexts {
		text = numbered.pattern.ReplaceAllLiteralString(text, numbered.text)
	}
	return text
}

// openErrorEnd returns where the first of openErrorTexts in text ends, or -1.
func openErrorEnd(text string) int {
	match := openErrorTexts.FindStringSubmatchIndex(text)
	if match == nil {
		return -1
	}
	return max(match[3], match[5])
}

// shortErrorText returns text in the form of the errors that the engine writes now: with
// the expression or template as its author wrote it, and nothing of the run.
func shortErrorText(text string) string {
	text = withoutErrorNumbers(text)
	if end := openErrorEnd(text); end >= 0 {
		return text[:end]
	}
	return text
}

// storedErrorInPresentForm is shortErrorText for a stored execution. The older start of a
// template error is replaced too, so that the cleanup does not look at the text again.
func storedErrorInPresentForm(text string) (edited string, changed bool) {
	edited = shortErrorText(strings.ReplaceAll(text, olderTemplateRenderError, templateRenderError))
	return edited, edited != text
}
