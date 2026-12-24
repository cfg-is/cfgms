// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logredact

import (
	"regexp"
	"strings"
	"sync"
	"unicode"

	"github.com/cfgis/cfgms/pkg/audit"
)

// keyPattern finds a sensitive key up to where its value starts. It is wider
// than the pattern of audit.RedactString, which stops at an escaped quote and
// does not know "api-key". It is built on first use, because audit.RedactedKeys
// may be extended until then.
var keyPattern = sync.OnceValue(func() *regexp.Regexp {
	keys := make([]string, len(audit.RedactedKeys))
	for i, key := range audit.RedactedKeys {
		keys[i] = strings.ReplaceAll(regexp.QuoteMeta(key), "_", "[_-]")
	}
	return regexp.MustCompile(`(?i)(?:` + strings.Join(keys, "|") + `)[\w-]*\\*["']?\s*[:=]\s*`)
})

// unquotedEnd is where a value without quotes or brackets ends: at a newline, or
// at a comma that starts something new. Any other comma may belong to a password.
// A "=" that ends a word may be the padding of base64, so it makes no new key.
var unquotedEnd = regexp.MustCompile(`\n|,(?:[\s"'\\]|[\w.-]+[ \t]*(?::|=[^\s=]))`)

// sensitiveKey is audit.IsSensitiveKey, with "api-key" taken as "api_key".
func sensitiveKey(key string) bool {
	return audit.IsSensitiveKey(key) || audit.IsSensitiveKey(strings.ReplaceAll(key, "-", "_"))
}

// redactKeyValues removes the value after every sensitive key and its ":" or
// "=". A quoted value ends at its closing quote, a list or an object at its
// closing bracket, any other at unquotedEnd.
func redactKeyValues(s string) string {
	pattern := keyPattern()
	var out strings.Builder
	copied, at := 0, 0
	next := -1 // the first unquotedEnd at or after the last key
	for at < len(s) {
		m := pattern.FindStringIndex(s[at:])
		if m == nil {
			break
		}
		key, from := s[at+m[0]:at+m[1]], at+m[1]
		if from > next {
			next = nextUnquotedEnd(s, from)
		}
		at = from
		to := next
		if start, end, ok := enclosed(s, from); ok {
			from, to = start, end
		} else if from == to || isErrorText(key, s[from:to]) || isRedacted(s[from:to]) {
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

func nextUnquotedEnd(s string, start int) int {
	if m := unquotedEnd.FindStringIndex(s[start:]); m != nil {
		return start + m[0]
	}
	return len(s)
}

// indexFrom is the first position from start on of one of chars, else len(s).
func indexFrom(s string, start int, chars string) int {
	if i := strings.IndexAny(s[start:], chars); i >= 0 {
		return start + i
	}
	return len(s)
}

// enclosed returns the value at s[at:] when it has an end of its own: a quoted
// text, or a list or an object with its brackets.
func enclosed(s string, at int) (from, to int, ok bool) {
	if at < len(s) && (s[at] == '[' || s[at] == '{') && !strings.HasPrefix(s[at:], Placeholder) {
		return at, closingBracket(s, at), true
	}
	return quoted(s, at)
}

// closingBracket returns the position after the bracket that closes the one at
// s[at], or len(s) when none does. Brackets inside quoted texts do not count.
func closingBracket(s string, at int) int {
	depth := 0
	for i := at; i < len(s); i++ {
		switch s[i] {
		case '[', '{':
			depth++
		case ']', '}':
			if depth--; depth == 0 {
				return i + 1
			}
		case '\\', '"', '\'':
			i = lastOfQuoted(s, i)
		}
	}
	return len(s)
}

// lastOfQuoted returns the position of the closing quote of the text that opens at
// s[at:], or that of the last backslash there when no quote follows.
func lastOfQuoted(s string, at int) int {
	if _, end, ok := quoted(s, at); ok {
		return indexFrom(s, end, `"'`)
	}
	for at+1 < len(s) && s[at+1] == '\\' {
		at++
	}
	return at
}

// quoted returns what lies between the quote that opens at s[at:] and its
// closing quote. The quote may itself be escaped, as in JSON inside a string. A
// quote that never closes (a cut text) reaches to the end of s.
func quoted(s string, at int) (from, to int, ok bool) {
	quote := at
	for quote < len(s) && s[quote] == '\\' {
		quote++
	}
	if quote == len(s) || (s[quote] != '"' && s[quote] != '\'') {
		return 0, 0, false
	}
	return quote + 1, closingQuote(s, quote+1, quote-at, s[quote]), true
}

// closingQuote returns where the closing quote starts, its backslashes included,
// for a text whose opening quote had the given number of backslashes. Each level
// of escaping turns r backslashes before a quote into 2r+1, so a quote inside
// the text and the closing one differ in the remainder.
func closingQuote(s string, from, slashes int, quote byte) int {
	run := 0
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '\\':
			run++
			continue
		case quote:
			if run%(2*slashes+2) == slashes {
				return i - slashes
			}
		}
		run = 0
	}
	return len(s)
}

// isRedacted reports that nothing is left to remove from an unquoted value: a
// placeholder, and at most the closing marks of the text around it. Removing
// those too would eat a little more of the text each time it is redacted.
func isRedacted(value string) bool {
	after, ok := strings.CutPrefix(value, Placeholder)
	if !ok {
		return false
	}
	rest := strings.TrimLeft(after, "\\\"'`)]} ")
	return rest == "" || (len(rest) < len(after) && len(rest) > 1 && rest[0] == ',' && strings.IndexByte(" \"'\\[{", rest[1]) >= 0)
}

// errorStarts are the first words of the error texts that follow "something
// token: " in a wrapped error.
var errorStarts = map[string]bool{
	"cannot": true, "close": true, "connection": true, "context": true, "could": true,
	"create": true, "credential": true, "decode": true, "dial": true, "encode": true,
	"encoding/json": true, "exec": true, "exit": true, "failed": true, "fetch": true,
	"generate": true, "get": true, "invalid": true, "json:": true, "load": true,
	"lookup": true, "lstat": true, "mkdir": true, "no": true, "not": true, "open": true,
	"parse": true, "permission": true, "read": true, "remove": true, "rename": true,
	"rpc": true, "secret": true, "stat": true, "store": true, "sync": true, "tls:": true,
	"unable": true, "unexpected": true, "unmarshal": true, "write": true, "x509:": true,
}

// isErrorText reports that an unquoted value is a wrapped error rather than a
// secret: "key: " followed by the words of an error. Without this, "read
// registration token: open /path: ..." would lose its cause.
func isErrorText(key, value string) bool {
	name := strings.TrimRight(key, " \t")
	if name == key || !strings.HasSuffix(name, ":") || strings.Contains(key, "=") {
		return false
	}
	word, rest := value, ""
	if i := strings.IndexFunc(value, unicode.IsSpace); i >= 0 {
		word, rest = value[:i], strings.TrimLeftFunc(value[i:], unicode.IsSpace)
	}
	if rest == "" {
		return word == "EOF"
	}
	return errorStarts[word]
}

// mayHoldKey reports whether s can name a sensitive key at all. Most messages do
// not, and the patterns cost far more than this. A text outside ASCII always
// goes to the patterns, whose case folding is wider.
func mayHoldKey(s string) bool {
	if !strings.ContainsAny(s, ":=-/") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	lower := strings.ReplaceAll(strings.ToLower(s), "-", "_")
	for _, key := range audit.RedactedKeys {
		if strings.Contains(lower, key) {
			return true
		}
	}
	return false
}
