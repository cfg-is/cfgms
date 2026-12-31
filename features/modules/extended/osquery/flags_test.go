// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"slices"
	"testing"
)

// commonFlags are the flags of the pinned osquery that all three platforms know and the
// Runner uses. "osquery-release bundle" looks up each flag in the binary itself.
var commonFlags = []string{
	"json", "flagfile", "config_plugin", "config_path", "disable_extensions", "extensions_autoload",
	"extensions_socket", "disable_events", "disable_carver", "carver_disable_function",
	"disable_distributed", "disable_enrollment", "disable_database", "database_path", "ephemeral",
	"disable_logging", "logger_path", "disable_watchdog", "enable_tables",
}

// One unknown flag makes every query of a platform fail. A missing disable flag leaves a
// part of osquery switched on.
func TestFlagNames_PerPlatform(t *testing.T) {
	want := map[string][]string{
		"linux":   append(slices.Clone(commonFlags), "disable_audit"),
		"darwin":  append(slices.Clone(commonFlags), "disable_audit"),
		"windows": commonFlags,
	}
	for goos, flags := range want {
		if got := FlagNames(goos); !slices.Equal(got, flags) {
			t.Errorf("%s: flags = %q\nwant %q", goos, got, flags)
		}
	}
}
