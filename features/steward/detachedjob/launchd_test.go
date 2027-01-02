// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// These launchd tests use /bin/sh; like launchd.go they do not build on
// Windows.

//go:build !windows

package detachedjob

import (
	"encoding/xml"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPlist_OtherJob: the plist carries the job's own label, executable and
// argument.
func TestPlist_OtherJob(t *testing.T) {
	got, err := otherJob("/opt/acme/releases/2.0/acme-collector").Plist()
	require.NoError(t, err)
	assert.Equal(t, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.acme.collector</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/acme/releases/2.0/acme-collector</string>
		<string>collect-run</string>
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
`, string(got))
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

func TestPlistEscapesAndStaysWellFormed(t *testing.T) {
	got, err := otherJob(`/opt/acme/releases/a&b<c>"d/acme-collector`).Plist()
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

func TestLaunchdJobState(t *testing.T) {
	for in, want := range map[string]string{
		"system/x = {\n\tactive count = 1\n\tstate = running\n}": "running",
		"system/x = {\n\tstate = not running\n}":                 "not running",
		"system/x = {\n\tstate = spawn scheduled\n}":             "spawn scheduled",
		"": "", "nothing here": "",
	} {
		if got := LaunchdJobState(in); got != want {
			t.Errorf("LaunchdJobState(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassifyJob(t *testing.T) {
	bootout, err := classifyJob(nil, exitStatusErr(t, 113))
	if bootout || err != nil {
		t.Fatalf("113 = (%v, %v), want not loaded", bootout, err)
	}
	for _, code := range []int{1, 3, 112} {
		if _, err := classifyJob([]byte("boom"), exitStatusErr(t, code)); err == nil || errors.Is(err, ErrJobRunning) {
			t.Errorf("exit %d = %v, want a plain error", code, err)
		}
	}
	if _, err := classifyJob(nil, errors.New("cannot exec")); err == nil || errors.Is(err, ErrJobRunning) {
		t.Errorf("non-exit error = %v", err)
	}
	bootout, err = classifyJob([]byte("\tstate = not running\n"), nil)
	if !bootout || err != nil {
		t.Fatalf("not running = (%v, %v), want bootout", bootout, err)
	}
	for _, out := range []string{"\tstate = running\n", "\tstate = spawn scheduled\n", "no state line", ""} {
		if bootout, err := classifyJob([]byte(out), nil); bootout || !errors.Is(err, ErrJobRunning) {
			t.Errorf("out %q = (%v, %v), want ErrJobRunning", out, bootout, err)
		}
	}
}
