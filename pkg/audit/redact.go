// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package audit

import "strings"

// RedactString replaces the value portion of key=value pairs in s where the key
// matches a sensitive substring from RedactedKeys. Use this on free-form text
// (e.g. stdout/stderr) to catch patterns like password=... or token=... that appear
// inline in script output. This is distinct from RedactMap: RedactString is pattern-
// based over free-form text; RedactMap is key-based over a structured map.
func RedactString(s string) string {
	return redactErrorMessage(s)
}

// RedactMap returns a copy of m with string values replaced by [REDACTED] when the
// lowercased key contains any substring from RedactedKeys. Non-string values are
// copied as-is. Returns nil when m is nil.
func RedactMap(m map[string]interface{}) map[string]interface{} {
	return redactMap(m)
}

// IsSensitiveKey reports whether the value of the field named key must be
// redacted, by the rules RedactMap applies.
func IsSensitiveKey(key string) bool {
	return isSensitiveKey(key)
}

// RedactStringExcept is RedactString for a caller that can tell some matches are
// not secrets. keep receives each match as the key with its separator and the
// value that would be removed; when it returns true the value stays, and is
// itself scanned for further matches.
func RedactStringExcept(s string, keep func(key, value string) bool) string {
	pattern := errorMessageRedactPattern()
	var out strings.Builder
	for {
		m := pattern.FindStringSubmatchIndex(s)
		if m == nil {
			out.WriteString(s)
			return out.String()
		}
		out.WriteString(s[:m[4]])
		if keep(s[m[2]:m[3]], s[m[4]:m[5]]) {
			s = s[m[4]:]
			continue
		}
		out.WriteString(redactedValue)
		s = s[m[1]:]
	}
}
