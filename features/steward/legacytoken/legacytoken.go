// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package legacytoken recognizes and rewrites the registration token that
// release v0.10.5 (the floor) put on the steward command line.
//
// That release installed the service to run the launcher as
//
//	cfgms-steward-launcher run --root R --child-args "--regtoken TOKEN [--controller-url U]"
//
// The launcher (cmd/cfgms-steward-launcher) drops the pair from the steward
// arguments; the steward's service package (cmd/steward/service) and the
// launcher's Windows service repair replace the value with Placeholder in a
// service definition. Both use the rules here, so they agree on what the
// token value is.
//
// Every function is pure: it never logs, and it never returns the token value
// except inside the argv or text it was given.
package legacytoken

import (
	"strings"
	"unicode"
)

// Placeholder replaces the registration token value in a service definition.
// The flag stays, because a host that falls back to the v0.10.5 steward needs
// --regtoken with some value or it enters interactive mode and exits; that
// steward reconnects from its stored identity and does not use the value.
// Placeholder is not a secret and is never a valid token.
const Placeholder = "legacy-token-removed"

// Flag is the removed token-on-the-command-line steward flag.
const Flag = "--regtoken"

// ChildArgsFlagForms are the spellings of the launcher flag whose value holds
// the steward arguments; the launcher's flag package accepts one or two dashes.
var ChildArgsFlagForms = []string{"--child-args", "-child-args"}

// Outcome is what a rewrite found and did. It never carries the token value.
type Outcome string

const (
	// None: no --regtoken pair; nothing to rewrite.
	None Outcome = "none"
	// AlreadyRemoved: every --regtoken pair already holds Placeholder.
	AlreadyRemoved Outcome = "already-removed"
	// Removed: the token value was replaced by Placeholder.
	Removed Outcome = "removed"
	// Unrecognized: --regtoken appears in a form that is not rewritten; the
	// input is returned unchanged.
	Unrecognized Outcome = "unrecognized"
)

// outcomeRank orders outcomes so the strongest finding wins when the input
// holds more than one pair.
var outcomeRank = map[Outcome]int{
	None:           0,
	AlreadyRemoved: 1,
	Removed:        2,
}

// stronger returns the stronger of a and b.
func stronger(a, b Outcome) Outcome {
	if outcomeRank[b] > outcomeRank[a] {
		return b
	}
	return a
}

// IsFlag reports whether field is --regtoken or --regtoken=VALUE (not
// --regtoken-file).
func IsFlag(field string) bool {
	name, _, _ := strings.Cut(field, "=")
	return name == Flag
}

// ValueFollows reports whether the field after a bare --regtoken at fields[i]
// is its value. It is the one rule for what the token value is: the next field
// is the value unless there is none or it starts with "--".
func ValueFollows(fields []string, i int) bool {
	return i+1 < len(fields) && !strings.HasPrefix(fields[i+1], "--")
}

// ContainsFlag reports whether s holds a --regtoken flag (not --regtoken-file)
// anywhere, as a word delimited by whitespace, quotes, `=` or XML tag brackets.
func ContainsFlag(s string) bool {
	words := strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`"'<>=`, r)
	})
	for _, w := range words {
		if w == Flag {
			return true
		}
	}
	return false
}

// ReplaceValues returns fields with the value of each --regtoken pair
// (`--regtoken VALUE` or `--regtoken=VALUE`) replaced by Placeholder. A
// --regtoken whose value does not follow (ValueFollows) is Unrecognized and
// fields are returned as they are.
func ReplaceValues(fields []string) ([]string, Outcome) {
	out := make([]string, 0, len(fields))
	outcome := None
	for i := 0; i < len(fields); i++ {
		name, value, hasValue := strings.Cut(fields[i], "=")
		if name != Flag {
			out = append(out, fields[i])
			continue
		}
		if !hasValue {
			if !ValueFollows(fields, i) {
				return fields, Unrecognized
			}
			i++
			value = fields[i]
		}
		found := Removed
		if value == Placeholder {
			found = AlreadyRemoved
		}
		outcome = stronger(outcome, found)
		if hasValue {
			out = append(out, Flag+"="+Placeholder)
		} else {
			out = append(out, Flag, Placeholder)
		}
	}
	return out, outcome
}

// RewriteChildArgs rewrites a --child-args value. The launcher splits that
// value on whitespace, so the rewritten value is joined with single spaces. A
// value that needs no rewrite is returned unchanged.
func RewriteChildArgs(value string) (string, Outcome) {
	fields, outcome := ReplaceValues(strings.Fields(value))
	if outcome != Removed {
		return value, outcome
	}
	return strings.Join(fields, " "), outcome
}

// childArgsValue reports where the --child-args value at argv[i] is: at
// argv[valueIdx], after prefix. ok is false when argv[i] is not --child-args
// with a value.
func childArgsValue(argv []string, i int) (valueIdx int, prefix string, ok bool) {
	for _, form := range ChildArgsFlagForms {
		switch {
		case argv[i] == form && i+1 < len(argv):
			return i + 1, "", true
		case strings.HasPrefix(argv[i], form+"="):
			return i, form + "=", true
		}
	}
	return 0, "", false
}

// RewriteLauncherArgv rewrites the launcher arguments of a service definition
// held as an argv (the arguments after the executable). The value of
// --child-args (`--child-args VALUE`, `--child-args=VALUE` or the single-dash
// forms) is rewritten; --regtoken in any other argument makes the argv
// Unrecognized. The input argv is never modified.
func RewriteLauncherArgv(argv []string) ([]string, Outcome) {
	out := append([]string(nil), argv...)
	outcome := None
	for i := 0; i < len(out); i++ {
		valueIdx, prefix, ok := childArgsValue(out, i)
		if !ok {
			if ContainsFlag(out[i]) {
				return argv, Unrecognized
			}
			continue
		}
		value, found := RewriteChildArgs(strings.TrimPrefix(out[valueIdx], prefix))
		if found == Unrecognized {
			return argv, Unrecognized
		}
		out[valueIdx] = prefix + value
		outcome = stronger(outcome, found)
		i = valueIdx
	}
	if outcome != Removed {
		return argv, outcome
	}
	return out, outcome
}
