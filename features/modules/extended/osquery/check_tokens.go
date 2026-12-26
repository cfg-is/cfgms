// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"slices"
	"strings"
	"unicode"
)

type tokenKind int

const (
	tokenWord tokenKind = iota
	tokenNumber
	tokenText // a string in single quotes
	tokenSign
)

// token is one part of a query. raw is its exact text; lower is the word, the
// sign, or the value of the string without its quotes, in lower case.
type token struct {
	kind  tokenKind
	raw   string
	lower string
}

// isWord reports whether the token is the given word. A string never is.
func (t token) isWord(word string) bool { return t.kind == tokenWord && t.lower == word }

func (t token) isSign(sign string) bool { return t.kind == tokenSign && t.raw == sign }

// signs lists every sign a query may hold, two-character signs first.
var signs = []string{
	"==", "<>", "!=", "<=", ">=", "||",
	"(", ")", ",", ".", "*", "+", "-", "/", "%", "=", "<", ">",
}

// refusedSigns explains the signs that people are likely to type. Any other
// character that is not in signs is refused with a general sentence.
var refusedSigns = []struct{ sign, reason string }{
	{"--", "comments are not allowed"},
	{"/*", "comments are not allowed"},
	{"->", "the JSON operators are not allowed"},
	{";", "a semicolon is not allowed; send one statement without it"},
	{`"`, "double quotes are not allowed; write text in single quotes and names without quotes"},
	{"`", "backticks are not allowed; write names without quotes"},
	{"[", "square brackets are not allowed; write names without them"},
	{"?", "parameters are not allowed"},
	{":", "parameters are not allowed"},
	{"@", "parameters are not allowed"},
	{"$", "parameters are not allowed"},
}

// tokenize splits a query into tokens. It accepts only what the rules of
// CheckQuery name; every other byte is refused.
func tokenize(query string) ([]token, error) {
	var tokens []token
	for i := 0; i < len(query); {
		if strings.IndexByte(" \t\r\n", query[i]) >= 0 {
			i++
			continue
		}
		t, err := nextToken(query[i:])
		if err != nil {
			return nil, err
		}
		if err := checkAfterDot(tokens, t); err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
		i += len(t.raw)
	}
	return tokens, nil
}

// checkAfterDot refuses a string or a number directly after a dot. SQLite reads
// t.'path' as the column path.
func checkAfterDot(before []token, t token) error {
	if len(before) == 0 || !before[len(before)-1].isSign(".") {
		return nil
	}
	if t.kind == tokenText || t.kind == tokenNumber {
		return refuse("only a name without quotes may follow a dot")
	}
	return nil
}

func nextToken(rest string) (token, error) {
	c := rest[0]
	switch {
	case isLetter(c):
		return wordToken(rest)
	case isDigit(c):
		return numberToken(rest)
	case c == '\'':
		return textToken(rest)
	}
	return signToken(rest)
}

func isLetter(c byte) bool { return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z') }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// digits returns the number of digits at the start of s.
func digits(s string) int {
	n := 0
	for n < len(s) && isDigit(s[n]) {
		n++
	}
	return n
}

func wordToken(rest string) (token, error) {
	n := 1
	for n < len(rest) && (isLetter(rest[n]) || isDigit(rest[n])) {
		n++
	}
	if n < len(rest) && rest[n] == '\'' {
		return token{}, refuse("a quote directly after a word is not allowed")
	}
	return token{kind: tokenWord, raw: rest[:n], lower: strings.ToLower(rest[:n])}, nil
}

func numberToken(rest string) (token, error) {
	n := digits(rest)
	if n < len(rest) && rest[n] == '.' {
		fraction := digits(rest[n+1:])
		if fraction == 0 {
			return token{}, refuse("a number needs digits after its decimal point")
		}
		n += 1 + fraction
	}
	if n < len(rest) && (isLetter(rest[n]) || rest[n] == '.' || rest[n] == '\'') {
		return token{}, refuse("only plain decimal numbers are allowed")
	}
	return token{kind: tokenNumber, raw: rest[:n], lower: rest[:n]}, nil
}

func textToken(rest string) (token, error) {
	var value strings.Builder
	quoted := false // the last rune was a quote that may end the string
	for i, r := range rest[1:] {
		switch {
		case r == '\'' && !quoted:
			quoted = true
			continue
		case quoted && r != '\'':
			return newText(rest[:i+1], value.String()), nil
		case isHiddenRune(r):
			return token{}, refuse("control characters and invisible characters are not allowed in text")
		}
		quoted = false
		value.WriteRune(r)
	}
	if !quoted {
		return token{}, refuse("a text in single quotes has no end")
	}
	return newText(rest, value.String()), nil
}

func newText(raw, value string) token {
	return token{kind: tokenText, raw: raw, lower: strings.ToLower(value)}
}

// isHiddenRune covers control characters, every Unicode line break and the
// characters that change how a logged query looks.
func isHiddenRune(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
}

func signToken(rest string) (token, error) {
	for _, refused := range refusedSigns {
		if strings.HasPrefix(rest, refused.sign) {
			return token{}, refuse("%s", refused.reason)
		}
	}
	i := slices.IndexFunc(signs, func(sign string) bool { return strings.HasPrefix(rest, sign) })
	if i < 0 {
		return token{}, refuse("the query contains a character that is not allowed")
	}
	return token{kind: tokenSign, raw: signs[i], lower: signs[i]}, nil
}

// joinTokens returns the tokens on one line with one space between them. No
// token holds a line break, so the result has none.
func joinTokens(tokens []token) string {
	parts := make([]string, len(tokens))
	for i, t := range tokens {
		parts[i] = t.raw
	}
	return strings.Join(parts, " ")
}
