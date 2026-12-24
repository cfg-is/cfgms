// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logredact

import (
	"regexp"
	"strings"

	"github.com/cfgis/cfgms/pkg/audit"
)

var (
	// An unterminated block (a cut message) is removed to the end.
	pemPrivateKey = regexp.MustCompile(`(?s)-----BEGIN[ A-Z0-9_]*PRIVATE[ _]KEY(?: BLOCK)?-----.*?(?:-----END[ A-Z0-9_]*PRIVATE[ _]KEY(?: BLOCK)?-----|$)`)
	authScheme    = regexp.MustCompile(`(?i)((?:^|[^A-Za-z0-9])(?:bearer|basic|dpop)[ \t]+)([A-Za-z0-9._~+/=-]{6,})`)
	// plainWord tells "basic configuration" from "Basic dXNlcjpwYXNz".
	plainWord = regexp.MustCompile(`^[A-Za-z]?[a-z]*(?:[-./_][a-z]+)*[.]?$`)
	jsonWeb   = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]*){2,4}`)
	urlUser   = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)([^/\s"'<>]+)@`)
	// The credential of features/controller/api's automation grants.
	automationGrant = regexp.MustCompile(`cfgag_[0-9a-f]+_[A-Za-z0-9_-]+`)
)

const (
	// A registration token (pkg/registration) is 16 random bytes in lower-case
	// base32 without padding.
	registrationTokenLength = 26
	// 32 random bytes in URL base64: with its "=" an API key, without it a
	// session, presence, CSRF or terminal ticket token.
	randomTokenLength = 43
	// A user name in a URL without a password is taken for a token from here on.
	urlTokenLength = 20
)

func redactShapes(s string) string {
	if strings.Contains(s, "-----BEGIN") {
		s = pemPrivateKey.ReplaceAllString(s, Placeholder)
	}
	s = redactSchemes(s)
	if strings.Contains(s, "eyJ") {
		s = jsonWeb.ReplaceAllString(s, Placeholder)
	}
	s = redactURLUsers(s)
	if strings.Contains(s, "cfgag_") {
		s = automationGrant.ReplaceAllString(s, Placeholder)
	}
	s = redactRuns(s, isAlphanumeric, registrationTokenAt)
	return redactRuns(s, isURLBase64, randomTokenAt)
}

func redactSchemes(s string) string {
	lower := strings.ToLower(s)
	if !strings.Contains(lower, "bearer") && !strings.Contains(lower, "basic") && !strings.Contains(lower, "dpop") {
		return s
	}
	return authScheme.ReplaceAllStringFunc(s, func(m string) string {
		parts := authScheme.FindStringSubmatch(m)
		if plainWord.MatchString(parts[2]) {
			return m
		}
		return parts[1] + Placeholder
	})
}

func redactURLUsers(s string) string {
	if !strings.Contains(s, "://") || !strings.Contains(s, "@") {
		return s
	}
	return urlUser.ReplaceAllStringFunc(s, func(m string) string {
		parts := urlUser.FindStringSubmatch(m)
		if !strings.Contains(parts[2], ":") && len(parts[2]) < urlTokenLength {
			return m
		}
		return parts[1] + Placeholder + "@"
	})
}

// redactRuns looks at every longest run of bytes in the class. match says how
// much of s from start to redact, given that run ends at end: zero for none,
// else the end of the secret.
func redactRuns(s string, class func(byte) bool, match func(s string, start, end int) (from, to int)) string {
	var out strings.Builder
	copied := 0
	for i := 0; i < len(s); {
		if !class(s[i]) {
			i++
			continue
		}
		end := i + 1
		for end < len(s) && class(s[end]) {
			end++
		}
		if from, to := match(s, i, end); to > 0 {
			out.WriteString(s[copied:from])
			out.WriteString(Placeholder)
			copied = to
		}
		i = end
	}
	if copied == 0 {
		return s
	}
	out.WriteString(s[copied:])
	return out.String()
}

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlphanumeric(c byte) bool { return isLower(c) || isUpper(c) || isDigit(c) }

func isURLBase64(c byte) bool { return isAlphanumeric(c) || c == '_' || c == '-' }

func registrationTokenAt(s string, start, end int) (int, int) {
	if end-start != registrationTokenLength {
		return 0, 0
	}
	for _, c := range []byte(s[start:end]) {
		if !isLower(c) && (c < '2' || c > '7') {
			return 0, 0
		}
	}
	return start, end
}

func randomTokenAt(s string, start, end int) (int, int) {
	start, end = trimUnderscores(s, start, end)
	if end-start != randomTokenLength {
		return 0, 0
	}
	if end < len(s) && s[end] == '=' {
		return start, end + 1
	}
	if hasThreeClasses(s[start:end]) {
		return start, end
	}
	return 0, 0
}

// trimUnderscores narrows a run that is too long by the "_" around it: a
// flattened newline leaves one, which is also one of a token's own characters,
// so a run of the right length is left as it is.
func trimUnderscores(s string, start, end int) (int, int) {
	if end-start == randomTokenLength {
		return start, end
	}
	for start < end && s[start] == '_' {
		start++
	}
	for end-start > randomTokenLength && s[end-1] == '_' {
		end--
	}
	return start, end
}

// hasThreeClasses asks a token without padding for a lower-case letter, an
// upper-case letter and a digit, which a long name rarely has and a random
// token nearly always does.
func hasThreeClasses(s string) bool {
	var lower, upper, digit bool
	for _, c := range []byte(s) {
		lower, upper, digit = lower || isLower(c), upper || isUpper(c), digit || isDigit(c)
	}
	return lower && upper && digit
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

// isErrorText reports that a match of the audit rules is a wrapped error rather
// than a value: an unquoted "key: " followed by the words of an error. Without
// this, "read registration token: open /path: ..." would lose its cause.
func isErrorText(key, value string) bool {
	if strings.ContainsAny(key, `"=`) || !strings.HasSuffix(strings.TrimRight(key, " \t"), ":") ||
		strings.TrimRight(key, " \t") == key {
		return false
	}
	words := strings.Fields(value)
	if len(words) == 1 {
		return words[0] == "EOF"
	}
	return len(words) > 1 && errorStarts[words[0]]
}

// mayHoldKey reports whether the audit pattern can match s at all. Most
// messages name no sensitive key, and the pattern costs far more than this. A
// text outside ASCII always goes to the pattern, whose case folding is wider.
func mayHoldKey(s string) bool {
	if !strings.ContainsAny(s, ":=") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	lower := strings.ToLower(s)
	for _, key := range audit.RedactedKeys {
		if strings.Contains(lower, key) {
			return true
		}
	}
	return false
}

func redactKeyValues(s string) string {
	if !mayHoldKey(s) {
		return s
	}
	return audit.RedactStringExcept(s, isErrorText)
}
