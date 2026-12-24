// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logredact

import (
	"regexp"
	"strings"
)

var (
	// commandOption is an option up to where its value starts, in a command line
	// or in a printed list of arguments ("--key","value"). An option before a
	// ":" or "=" is left to redactKeyValues.
	commandOption = regexp.MustCompile("(?:^|[\\s\"'`(\\[{,;|&=])" + `((?:--?|/)[A-Za-z][\w.-]*)(?:\\*["'],\s*|\\*["']?(?:[ \t]|\\\r?\n)+)`)
	// anotherOption has no digits, so that a value that starts with "-" is
	// rarely taken for one.
	anotherOption = regexp.MustCompile(`(?s)^(?:--?|/)[A-Za-z][A-Za-z-]*(?:[=:].*)?$`)
	requestMethod = regexp.MustCompile(`(?:^|[^A-Za-z])(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$`)
)

// afterOption are words that follow an option in a sentence about it.
var afterOption = map[string]bool{
	"and": true, "are": true, "argument": true, "as": true, "but": true, "can": true,
	"cannot": true, "failed": true, "flag": true, "for": true, "from": true, "has": true,
	"if": true, "in": true, "is": true, "may": true, "missing": true, "must": true,
	"not": true, "option": true, "or": true, "parameter": true, "required": true,
	"requires": true, "returned": true, "should": true, "to": true, "was": true,
	"when": true, "will": true, "with": true, "without": true,
}

// redactOptions removes the value of every option with a sensitive name, where
// only a space stands between them.
func redactOptions(s string) string {
	var out strings.Builder
	copied, at := 0, 0
	for at < len(s) {
		m := commandOption.FindStringSubmatchIndex(s[at:])
		if m == nil {
			break
		}
		nameStart, name, value := at+m[2], s[at+m[2]:at+m[3]], at+m[1]
		at = value
		if !sensitiveKey(strings.TrimLeft(name, "-/")) || isRequestPath(s, nameStart) {
			continue
		}
		from, to := optionValue(s, value, name[0])
		if from == to {
			continue
		}
		out.WriteString(s[copied:from])
		out.WriteString(Placeholder)
		copied, at = to, to
	}
	if copied == 0 {
		return s
	}
	out.WriteString(s[copied:])
	return out.String()
}

// optionValue returns the bounds of the value at s[at:] of an option that starts
// with prefix; they are equal when there is none.
func optionValue(s string, at int, prefix byte) (from, to int) {
	if start, end, ok := quoted(s, at); ok {
		return start, end
	}
	if at < len(s) && s[at] == '(' { // a PowerShell expression
		return at, wordEnd(s, indexFrom(s, at, ")"))
	}
	end := wordEnd(s, at)
	if isNoValue(s[at:end], prefix) {
		return at, at
	}
	return at, end
}

// isNoValue reports that the word after an option that starts with prefix is
// removed already, part of a sentence, or the next option.
func isNoValue(word string, prefix byte) bool {
	if isRedacted(word) || afterOption[strings.TrimRight(word, ".,;:)]")] {
		return true
	}
	return anotherOption.MatchString(word) && (word[0] == '-' || word[0] == prefix)
}

// wordEnd is the first white space from at on that no backslash escapes.
func wordEnd(s string, at int) int {
	for ; at < len(s); at++ {
		switch s[at] {
		case ' ', '\t', '\r', '\n':
			return at
		case '\\':
			at++
		}
	}
	return len(s)
}

// isRequestPath tells "POST /token" from the option "/token".
func isRequestPath(s string, at int) bool {
	if s[at] != '/' {
		return false
	}
	before := strings.TrimRight(s[:at], " \"'`")
	return requestMethod.MatchString(before[max(0, len(before)-8):])
}
