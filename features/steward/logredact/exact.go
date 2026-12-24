// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logredact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type secret struct {
	value string
	forms []string
}

var percentEscape = regexp.MustCompile(`%[0-9A-F]{2}`)

// forms lists the spellings under which value may appear.
func forms(value string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if len(s) >= MinSecretLength && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}

	// A token read from a file often carries a trailing newline.
	for _, v := range []string{value, strings.TrimSpace(value)} {
		add(v)
		for _, escaped := range []string{url.QueryEscape(v), url.PathEscape(v)} {
			add(escaped)
			add(percentEscape.ReplaceAllStringFunc(escaped, strings.ToLower))
		}
		add(unquote(jsonQuoted(v, false)))
		add(unquote(jsonQuoted(v, true)))
		add(unquote(strconv.Quote(v)))
		add(flattened(v))
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			full := enc.EncodeToString([]byte(v))
			add(full)
			add(full + strings.Repeat("=", (4-len(full)%4)%4))
			// Inside a longer encoded text the value starts at any of three
			// byte offsets. Register the characters that depend on it alone.
			for offset := range 3 {
				shifted := enc.EncodeToString(append(make([]byte, offset), v...))
				start, end := (offset*8+5)/6, (offset+len(v))*8/6
				if end-start >= 8 {
					add(shifted[start:end])
				}
			}
		}
	}
	return out
}

func jsonQuoted(s string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return `""`
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func unquote(quoted string) string {
	return quoted[1 : len(quoted)-1]
}

// flattened is s as a log sanitizer leaves it: control characters become "_".
func flattened(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return '_'
		}
		return r
	}, s)
}

// patternIndex finds the registered spellings by their first two bytes, so that
// the cost of a message hardly depends on how many are registered. It is never
// changed after it is built.
type patternIndex struct {
	byPrefix map[uint16][]string
}

func prefixKey(s string, i int) uint16 {
	return uint16(s[i])<<8 | uint16(s[i+1])
}

func newPatternIndex(secrets []secret) *patternIndex {
	x := &patternIndex{byPrefix: map[uint16][]string{}}
	for _, s := range secrets {
		for _, form := range s.forms {
			key := prefixKey(form, 0)
			x.byPrefix[key] = append(x.byPrefix[key], form)
		}
	}
	return x
}

// minCutSecret is how much of a registered value is recognised where a text was
// cut.
const minCutSecret = 4

// matchLength is how much of s from i on is form: all of it, or the beginning
// that is left right before a cut mark at mark (negative for none).
func matchLength(s string, i, mark int, form string) int {
	if strings.HasPrefix(s[i:], form) {
		return len(form)
	}
	if left := mark - i; left >= minCutSecret && left < len(form) && form[:left] == s[i:mark] {
		return left
	}
	return 0
}

// longestAt is the longest matchLength of any form.
func (x *patternIndex) longestAt(s string, i, mark int) int {
	longest := 0
	for _, form := range x.byPrefix[prefixKey(s, i)] {
		longest = max(longest, matchLength(s, i, mark, form))
	}
	return longest
}

// redact replaces every occurrence. Matches that overlap or touch are removed as
// one, so that no part of either survives.
func (x *patternIndex) redact(s string) string {
	var out strings.Builder
	copied, start, end := 0, -1, -1
	flush := func() {
		if start < 0 {
			return
		}
		out.WriteString(s[copied:start])
		out.WriteString(Placeholder)
		copied, start = end, -1
	}
	mark := nextCut(s, 0)
	for i := 0; i+MinSecretLength <= len(s); i++ {
		if i == mark {
			mark = nextCut(s, i+1)
		}
		length := x.longestAt(s, i, mark)
		if length == 0 {
			continue
		}
		if start >= 0 && i > end {
			flush()
		}
		if start < 0 {
			start = i
		}
		end = max(end, i+length)
	}
	flush()
	if copied == 0 {
		return s
	}
	out.WriteString(s[copied:])
	return out.String()
}
