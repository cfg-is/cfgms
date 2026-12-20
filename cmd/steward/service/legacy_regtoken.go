// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package service

import (
	"strings"
	"unicode"

	"github.com/cfgis/cfgms/features/steward/legacytoken"
)

// Removal of the registration token from a floor-installed service definition.
//
// Release v0.10.5 (the floor) installed the service to run the launcher as
//
//	cfgms-steward-launcher run --root R --child-args "--regtoken TOKEN [--controller-url U]"
//
// so the token value sits in the systemd unit, the launchd plist or the SCM
// binary path. A registered steward does not need it any more. Its value is
// replaced by LegacyTokenPlaceholder; the flag itself stays, because a host that
// falls back to the v0.10.5 steward needs --regtoken with some value or it
// enters interactive mode and exits. That steward reconnects from its stored
// identity and does not use the value.
//
// The functions in this file are pure: they locate the --child-args value in
// the text of a service definition and rewrite it with the rules of package
// legacytoken, which the launcher shares. They never log or return the token
// value.

// LegacyTokenPlaceholder replaces the registration token value of a
// floor-installed service definition. It is not a secret and is never a valid
// token.
const LegacyTokenPlaceholder = legacytoken.Placeholder

// childArgsFlag is the launcher flag whose value holds the steward arguments,
// as v0.10.5 wrote it in a unit file or plist.
const childArgsFlag = "--child-args"

// LegacyTokenOutcome is what RemoveLegacyRegistrationToken found and did. It
// never carries the token value.
type LegacyTokenOutcome = legacytoken.Outcome

const (
	// LegacyTokenNoDefinition: no service definition is installed.
	LegacyTokenNoDefinition LegacyTokenOutcome = "no-definition"
	// LegacyTokenNone: the definition holds no --regtoken pair; nothing written.
	LegacyTokenNone = legacytoken.None
	// LegacyTokenAlreadyRemoved: every --regtoken pair already holds the
	// placeholder; nothing written.
	LegacyTokenAlreadyRemoved = legacytoken.AlreadyRemoved
	// LegacyTokenRemoved: the token value was replaced by the placeholder.
	LegacyTokenRemoved = legacytoken.Removed
	// LegacyTokenUnrecognized: the definition mentions --regtoken in a form this
	// code does not rewrite; nothing written.
	LegacyTokenUnrecognized = legacytoken.Unrecognized
	// LegacyTokenReloaded: the definition already held the placeholder, but the
	// service manager had not loaded it yet (an earlier reload failed or was
	// interrupted); it was reloaded. Nothing written.
	LegacyTokenReloaded LegacyTokenOutcome = "reloaded"
)

// rewriteLegacySpan rewrites the --child-args value at content[start:end]. Any
// --regtoken outside that span makes the definition unrecognized.
func rewriteLegacySpan(content string, start, end int) (string, LegacyTokenOutcome) {
	if legacytoken.ContainsFlag(content[:start]) || legacytoken.ContainsFlag(content[end:]) {
		return content, LegacyTokenUnrecognized
	}
	value, outcome := legacytoken.RewriteChildArgs(content[start:end])
	if outcome != LegacyTokenRemoved {
		return content, outcome
	}
	return content[:start] + value + content[end:], outcome
}

// noSpanOutcome is the outcome for a definition whose --child-args value could
// not be located.
func noSpanOutcome(content string) LegacyTokenOutcome {
	if legacytoken.ContainsFlag(content) {
		return LegacyTokenUnrecognized
	}
	return LegacyTokenNone
}

// rewriteSystemdUnitLegacyToken rewrites a systemd unit whose ExecStart runs
// the launcher with `--child-args "VALUE"` on one line, as v0.10.5 wrote it.
func rewriteSystemdUnitLegacyToken(content string) (string, LegacyTokenOutcome) {
	start, end, ok := systemdChildArgsSpan(content)
	if !ok {
		return content, noSpanOutcome(content)
	}
	return rewriteLegacySpan(content, start, end)
}

// systemdChildArgsSpan locates the quoted --child-args value on the first
// ExecStart= line. A value holding a backslash (systemd escaping) is not located.
func systemdChildArgsSpan(content string) (start, end int, ok bool) {
	const marker = " " + childArgsFlag + ` "`
	offset := 0
	for _, line := range strings.SplitAfter(content, "\n") {
		lineStart := offset
		offset += len(line)
		if !strings.HasPrefix(strings.TrimSpace(line), "ExecStart=") {
			continue
		}
		idx := strings.Index(line, marker)
		if idx < 0 {
			return 0, 0, false
		}
		valueStart := idx + len(marker)
		closing := strings.IndexByte(line[valueStart:], '"')
		if closing < 0 || strings.ContainsRune(line[valueStart:valueStart+closing], '\\') {
			return 0, 0, false
		}
		return lineStart + valueStart, lineStart + valueStart + closing, true
	}
	return 0, 0, false
}

// rewriteLaunchdPlistLegacyToken rewrites a launchd plist whose
// ProgramArguments hold `<string>--child-args</string>` followed by the value
// in the next `<string>` element, as v0.10.5 wrote it.
func rewriteLaunchdPlistLegacyToken(content string) (string, LegacyTokenOutcome) {
	start, end, ok := plistChildArgsSpan(content)
	if !ok {
		return content, noSpanOutcome(content)
	}
	return rewriteLegacySpan(content, start, end)
}

// plistChildArgsSpan locates the text of the <string> element that follows
// `<string>--child-args</string>`.
func plistChildArgsSpan(content string) (start, end int, ok bool) {
	const marker = "<string>" + childArgsFlag + "</string>"
	idx := strings.Index(content, marker)
	if idx < 0 {
		return 0, 0, false
	}
	rest := content[idx+len(marker):]
	trimmed := strings.TrimLeftFunc(rest, unicode.IsSpace)
	if !strings.HasPrefix(trimmed, "<string>") {
		return 0, 0, false
	}
	start = idx + len(marker) + (len(rest) - len(trimmed)) + len("<string>")
	closing := strings.Index(content[start:], "</string>")
	if closing < 0 || strings.ContainsRune(content[start:start+closing], '<') {
		return 0, 0, false
	}
	return start, start + closing, true
}
