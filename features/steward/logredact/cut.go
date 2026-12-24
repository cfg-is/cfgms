// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logredact

import (
	"regexp"
	"strings"
)

// cutMark is what logging.SanitizeLogValue and features/steward/logoutbox put
// where they cut a text.
const cutMark = "[truncated]"

const (
	// minCutToken is the shortest run before a cut mark that is taken for the
	// beginning of a token.
	minCutToken = 8
	// maxPlainWord is the longest run of lower-case letters that passes for a
	// word there.
	maxPlainWord = 16
)

var (
	// urlCut is a URL that was cut before the "/" or "@" that would tell a host
	// from a user name.
	urlCut = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)([^/\s"'<>]+?)\[truncated\]`)
	// urlHost is a host name or address, perhaps with a port.
	urlHost = regexp.MustCompile(`^(?:\[[0-9A-Fa-f:.%]*\]?|[^:]*)(?::[0-9]{0,5})?$`)
)

// nextCut is the position of the first cut mark from start on, or -1.
func nextCut(s string, start int) int {
	if i := strings.Index(s[start:], cutMark); i >= 0 {
		return start + i
	}
	return -1
}

// redactCut removes what a cut left of a token or of a URL's credentials, which
// no longer has the shape of the whole.
func redactCut(s string) string {
	mark := nextCut(s, 0)
	if mark < 0 {
		return s
	}
	s = urlCut.ReplaceAllStringFunc(s, func(m string) string {
		parts := urlCut.FindStringSubmatch(m)
		if strings.Contains(parts[2], "@") || urlHost.MatchString(parts[2]) {
			return m
		}
		return parts[1] + Placeholder + cutMark
	})

	var out strings.Builder
	copied := 0
	for mark = nextCut(s, 0); mark >= 0; mark = nextCut(s, mark+len(cutMark)) {
		start := mark
		for start > 0 && isURLBase64(s[start-1]) {
			start--
		}
		if mayBeCutToken(s[start:mark]) {
			out.WriteString(s[copied:start])
			out.WriteString(Placeholder)
			copied = mark
		}
	}
	out.WriteString(s[copied:])
	return out.String()
}

// mayBeCutToken errs towards a token: a wrong guess costs one word at the end of
// a text that is incomplete anyway.
func mayBeCutToken(run string) bool {
	if len(run) < minCutToken || !strings.ContainsFunc(run, isLetter) {
		return false
	}
	if !plainWord.MatchString(run) {
		return true
	}
	for _, word := range strings.FieldsFunc(run, func(r rune) bool { return !isLetter(r) }) {
		if len(word) > maxPlainWord {
			return true
		}
	}
	return false
}

func isLetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}
