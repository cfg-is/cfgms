// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"strings"

	"github.com/cfgis/cfgms/features/steward/legacytoken"
)

// A service definition installed by release v0.10.5 (the floor) still passes
// the removed --regtoken flag in --child-args as `--regtoken TOKEN`. The
// launcher drops that pair: the steward never receives the token on its
// command line, and the value is never logged. A registered steward connects
// with its stored identity; the steward rewrites the service definition so the
// value becomes a fixed placeholder. What counts as the token value is the
// rule package legacytoken shares with that rewrite.

// legacyTokenDroppedMessage is logged when a pair is dropped. It never carries
// the value.
const legacyTokenDroppedMessage = "launcher: dropped the legacy --regtoken argument from the steward arguments (value not logged)"

// holdsLegacyTokenFlag reports whether any whitespace-separated field of arg is
// a legacy --regtoken flag.
func holdsLegacyTokenFlag(arg string) bool {
	for _, field := range strings.Fields(arg) {
		if legacytoken.IsFlag(field) {
			return true
		}
	}
	return false
}

// dropLegacyRegtoken returns args without any `--regtoken VALUE` or
// `--regtoken=VALUE` pair and reports whether one was dropped. An argument
// holding whitespace (a whole --child-args value) is split first, the way the
// launcher splits --child-args. A --regtoken whose value does not follow
// (legacytoken.ValueFollows: nothing follows, or the next field starts with
// "--") is dropped alone.
func dropLegacyRegtoken(args []string) ([]string, bool) {
	var fields []string
	for _, arg := range args {
		if holdsLegacyTokenFlag(arg) {
			fields = append(fields, strings.Fields(arg)...)
		} else {
			fields = append(fields, arg)
		}
	}
	out := make([]string, 0, len(fields))
	dropped := false
	for i := 0; i < len(fields); i++ {
		if !legacytoken.IsFlag(fields[i]) {
			out = append(out, fields[i])
			continue
		}
		dropped = true
		if !strings.Contains(fields[i], "=") && legacytoken.ValueFollows(fields, i) {
			i++
		}
	}
	return out, dropped
}

// inlineChildArgsPrefix returns "--child-args=" (or "-child-args=") when arg
// starts with it, and "" otherwise.
func inlineChildArgsPrefix(arg string) string {
	for _, form := range legacytoken.ChildArgsFlagForms {
		if strings.HasPrefix(arg, form+"=") {
			return form + "="
		}
	}
	return ""
}

// dropLegacyRegtokenFromLauncherArgs returns launcher arguments (as the OS
// service manager passed them) with the legacy pair dropped from every
// argument that holds one: the --child-args value, given as `--child-args
// VALUE`, `--child-args=VALUE` or the single-dash forms. A value left empty
// stays as an empty argument. Arguments without a pair are returned unchanged.
func dropLegacyRegtokenFromLauncherArgs(args []string) []string {
	out := append([]string(nil), args...)
	for i, arg := range out {
		prefix := inlineChildArgsPrefix(arg)
		value := strings.TrimPrefix(arg, prefix)
		if !holdsLegacyTokenFlag(value) {
			continue
		}
		kept, _ := dropLegacyRegtoken(strings.Fields(value))
		out[i] = prefix + strings.Join(kept, " ")
	}
	return out
}

// launcherArgsForRepair returns the launcher arguments a re-created service
// registration is given (the Windows self-repair, service_check_windows.go).
// The token value in --child-args is replaced by legacytoken.Placeholder, as
// the steward's service definition rewrite does: --regtoken stays, so a host
// that falls back to the v0.10.5 steward still starts it from its stored
// identity. Arguments holding --regtoken in a form the rewrite does not handle
// have the pair dropped instead, so a re-created service never carries a token
// value. The steward started by this launcher never sees the pair either way
// (Supervisor.normalize drops it).
func launcherArgsForRepair(args []string) []string {
	rewritten, outcome := legacytoken.RewriteLauncherArgv(args)
	if outcome == legacytoken.Unrecognized {
		return dropLegacyRegtokenFromLauncherArgs(args)
	}
	return rewritten
}
