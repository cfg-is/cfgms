// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// These launchd tests use POSIX paths and /bin/sh; like launchd_plist.go
// they do not build on Windows.

//go:build !windows

package launcherupdate

import (
	"reflect"
	"strings"
	"testing"
)

func TestRestartServiceArgv(t *testing.T) {
	want := []string{"/bin/launchctl", "kickstart", "-k", "system/com.cfgms.steward"}
	if got := restartServiceArgv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv = %v, want %v", got, want)
	}
}

func TestKickstartArgv(t *testing.T) {
	want := []string{"/bin/launchctl", "kickstart", "-k", "system/com.example.test"}
	if got := kickstartArgv("com.example.test"); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv = %v, want %v", got, want)
	}
}

// TestGuardPlistPath_FixedAndLoadedAtBoot: the guard's plist has a fixed,
// declared path in /Library/LaunchDaemons (loaded at boot) named after the
// fixed label; the legacy path under the launcher root is still known so the
// registration's removal deletes it.
func TestGuardPlistPath_FixedAndLoadedAtBoot(t *testing.T) {
	if guardPlistPath != "/Library/LaunchDaemons/com.cfgms.launcher-guard.plist" {
		t.Fatalf("plist path = %q", guardPlistPath)
	}
	if got := legacyGuardPlistPath("/opt/cfgms"); got != "/opt/cfgms/launchers/guard.plist" {
		t.Fatalf("legacy plist path = %q", got)
	}
}

func TestGuardPlistExactContent(t *testing.T) {
	got, err := guardJob("/opt/cfgms/versions/1.0/cfgms-steward").Plist()
	if err != nil {
		t.Fatal(err)
	}
	want := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.cfgms.launcher-guard</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/cfgms/versions/1.0/cfgms-steward</string>
		<string>launcher-guard</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>60</integer>
</dict>
</plist>
`
	if string(got) != want {
		t.Fatalf("plist mismatch:\n%s", got)
	}
	if strings.Contains(string(got), "LaunchOnlyOnce") {
		t.Fatal("the guard plist must not set LaunchOnlyOnce")
	}
}
