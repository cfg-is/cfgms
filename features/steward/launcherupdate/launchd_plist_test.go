// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// These launchd tests use POSIX paths and /bin/sh; like launchd_plist.go
// they do not build on Windows.

//go:build !windows

package launcherupdate

import (
	"encoding/xml"
	"errors"
	"os/exec"
	"reflect"
	"strconv"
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

func TestBootoutDone(t *testing.T) {
	if !bootoutDone(nil) {
		t.Error("a bootout that succeeded is done")
	}
	if !bootoutDone(exitStatusErr(t, 36)) {
		t.Error("a job still exiting (EINPROGRESS) is done")
	}
	for _, code := range []int{1, 3, 5, 113} {
		if bootoutDone(exitStatusErr(t, code)) {
			t.Errorf("exit %d counted as done; print must decide", code)
		}
	}
	if bootoutDone(errors.New("cannot exec")) {
		t.Error("a launchctl that could not run is not done")
	}
}

func TestGuardPlistExactContent(t *testing.T) {
	got, err := guardPlist("com.cfgms.launcher-guard", "/opt/cfgms/versions/1.0/cfgms-steward")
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

func TestGuardPlistEscapesAndStaysWellFormed(t *testing.T) {
	got, err := guardPlist("l", `/opt/cfgms/versions/a&b<c>"d/cfgms-steward`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "a&b") || strings.Contains(string(got), "<c>") {
		t.Fatalf("value not escaped:\n%s", got)
	}
	d := xml.NewDecoder(strings.NewReader(string(got)))
	d.Strict = true
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("plist not well-formed: %v", err)
			}
			break
		}
	}
}

func exitStatusErr(t *testing.T, code int) error {
	t.Helper()
	err := exec.Command("/bin/sh", "-c", "exit "+strconv.Itoa(code)).Run()
	if err == nil {
		t.Fatalf("exit %d returned no error", code)
	}
	return err
}

func TestJobState(t *testing.T) {
	for in, want := range map[string]string{
		"system/x = {\n\tactive count = 1\n\tstate = running\n}": "running",
		"system/x = {\n\tstate = not running\n}":                 "not running",
		"system/x = {\n\tstate = spawn scheduled\n}":             "spawn scheduled",
		"": "", "nothing here": "",
	} {
		if got := jobState(in); got != want {
			t.Errorf("jobState(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassifyGuardJob(t *testing.T) {
	bootout, err := classifyGuardJob(nil, exitStatusErr(t, 113))
	if bootout || err != nil {
		t.Fatalf("113 = (%v, %v), want not loaded", bootout, err)
	}
	for _, code := range []int{1, 3, 112} {
		if _, err := classifyGuardJob([]byte("boom"), exitStatusErr(t, code)); err == nil || errors.Is(err, ErrGuardRunning) {
			t.Errorf("exit %d = %v, want a plain error", code, err)
		}
	}
	if _, err := classifyGuardJob(nil, errors.New("cannot exec")); err == nil || errors.Is(err, ErrGuardRunning) {
		t.Errorf("non-exit error = %v", err)
	}
	bootout, err = classifyGuardJob([]byte("\tstate = not running\n"), nil)
	if !bootout || err != nil {
		t.Fatalf("not running = (%v, %v), want bootout", bootout, err)
	}
	for _, out := range []string{"\tstate = running\n", "\tstate = spawn scheduled\n", "no state line", ""} {
		if bootout, err := classifyGuardJob([]byte(out), nil); bootout || !errors.Is(err, ErrGuardRunning) {
			t.Errorf("out %q = (%v, %v), want ErrGuardRunning", out, bootout, err)
		}
	}
}
