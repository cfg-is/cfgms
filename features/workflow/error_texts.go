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

// openErrorTexts are the error texts that end here in the present form, because a value of
// the run follows: those of older conditions and steps, and those that text/template
// continues with an operand, in a step's text and in a template that the text defines. The
// group is what stays. contains is in every text that pattern matches. In a line of JSON a
// quotation mark has a backslash.
var openErrorTexts = []struct {
	contains string
	pattern  *regexp.Regexp
}{
	{"unable to parse expression: ", regexp.MustCompile(`(unable to parse expression): `)},
	{"executing ", regexp.MustCompile(`(?s)(executing \\?".*?" at (?:<|\\u003c).*?(?:>|\\u003e): (?:error calling \w+: )?` +
		`(?:if/with can't use|can't use|range can't iterate over|non-comparable types?)) `)},
	{"API operation failed: ", regexp.MustCompile(`(API operation failed): (?:failed to get provider|invalid configuration|operation failed): `)},
	{"invalid HTTP method: ", regexp.MustCompile(`(invalid HTTP configuration: invalid HTTP method): `)},
	{"attempts: failed to read response body: ", regexp.MustCompile(`(attempts: failed to read response body): `)},
	{" step ", regexp.MustCompile(`(?s)((?:set_ha_role|move_resource_to_cluster) step \\?".*?": ` +
		`(?:(?:\w+ )?(?:(?:device|steward|cluster) )?config(?: for(?: steward)?)?|hyperv\.vm resource|conflicting resource definitions for)) \\?"`)},
	{"the targets name device ", regexp.MustCompile(`(the targets name device) `)},
	{"the targets input is not a device selector: ", regexp.MustCompile(`(the targets input is not a device selector): `)},
}

// olderTenantError is the start of an older error of a step whose tenant_id is not that of
// the run. The error of a cloud module about its own configuration, moduleTenantError,
// starts in the same way and stays: a value with a quotation mark has a backslash in it.
var (
	olderTenantError  = regexp.MustCompile(`configured tenant_id \\?"`)
	moduleTenantError = regexp.MustCompile(`^configured tenant_id (?:"[^"\\]*"|\\"[^"\\]*\\") does not match the M365 tenant`)
)

// presentErrorStarts replaces what is left of an older error text, so that the text has
// none of business.StoredErrorValueMarkers any more, also when the words are those of
// another error or of the name of a step.
var presentErrorStarts = strings.NewReplacer(
	olderTemplateRenderError, templateRenderError,
	"set_ha_role step ", "set_ha_role in step ",
	"move_resource_to_cluster step ", "move_resource_to_cluster in step ",
	"does not match execution", "is not that of the execution",
	"API operation failed: ", "API operation failed, reason: ",
	"invalid HTTP method: ", "invalid HTTP method, ",
	"for loop iteration ", "for loop, iteration ",
)

// withoutErrorNumbers returns text without the numbers of numberedErrorTexts.
func withoutErrorNumbers(text string) string {
	for _, numbered := range numberedErrorTexts {
		text = numbered.pattern.ReplaceAllLiteralString(text, numbered.text)
	}
	return text
}

// openErrorEnd returns where the first of openErrorTexts in text ends, or -1.
func openErrorEnd(text string) int {
	end := olderTenantErrorEnd(text)
	for _, open := range openErrorTexts {
		if !strings.Contains(text, open.contains) {
			continue
		}
		if match := open.pattern.FindStringSubmatchIndex(text); match != nil && (end < 0 || match[3] < end) {
			end = match[3]
		}
	}
	return end
}

// olderTenantErrorEnd returns where the first olderTenantError in text ends, without the
// value, or -1.
func olderTenantErrorEnd(text string) int {
	for _, at := range olderTenantError.FindAllStringIndex(text, -1) {
		if !moduleTenantError.MatchString(text[at[0]:]) {
			return at[0] + len("configured tenant_id")
		}
	}
	return -1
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

// storedErrorInPresentForm is shortErrorText for a stored execution. The older start of an
// error is replaced too, so that the cleanup does not look at the text again.
func storedErrorInPresentForm(text string) (edited string, changed bool) {
	edited = presentErrorStarts.Replace(shortErrorText(text))
	return edited, edited != text
}
