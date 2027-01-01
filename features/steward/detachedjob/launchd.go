// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The launchd helpers serve the darwin operations; they build on Linux too so
// their tests run there, but not on Windows.

//go:build !windows

package detachedjob

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"
)

// LaunchctlPath is the fixed path of launchctl.
const LaunchctlPath = "/bin/launchctl"

// Plist renders the job's LaunchDaemon plist: run at load (when Start
// bootstraps it and at every boot while the plist is in
// /Library/LaunchDaemons) and started again, at most every
// LaunchdThrottleSeconds, when it exits unsuccessfully (KeepAlive
// SuccessfulExit false). launchd has no list of exit statuses that stop a
// restart, so a job that must not be restarted exits 0. LaunchOnlyOnce is
// deliberately omitted: it would make launchd refuse to run a later job under
// the same label in this boot session.
func (j Job) Plist() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	if err := plistString(&b, "Label", j.LaunchdLabel); err != nil {
		return nil, err
	}
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range []string{j.Exe, j.Subcommand} {
		b.WriteString("\t\t<string>")
		if err := xml.EscapeText(&b, []byte(a)); err != nil {
			return nil, fmt.Errorf("detachedjob: escape plist value: %w", err)
		}
		b.WriteString("</string>\n")
	}
	b.WriteString("\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	fmt.Fprintf(&b, "\t<key>ThrottleInterval</key>\n\t<integer>%d</integer>\n</dict>\n</plist>\n", LaunchdThrottleSeconds)
	return b.Bytes(), nil
}

func plistString(b *bytes.Buffer, key, val string) error {
	b.WriteString("\t<key>" + key + "</key>\n\t<string>")
	if err := xml.EscapeText(b, []byte(val)); err != nil {
		return fmt.Errorf("detachedjob: escape plist value: %w", err)
	}
	b.WriteString("</string>\n")
	return nil
}

// LaunchctlNotFound is the launchctl exit status for a job that is not loaded.
const LaunchctlNotFound = 113

// launchctlIOError is the launchctl exit status (EIO) that bootstrap returns
// while a job with the same label is still being removed.
const launchctlIOError = 5

// launchctlRunner runs launchctl with fixed arguments and returns its combined
// output (RunLaunchctl on macOS).
type launchctlRunner func(ctx context.Context, args ...string) ([]byte, error)

// waitJobGone polls `launchctl print target` until it answers
// LaunchctlNotFound, at most timeout: a bootout returns before launchd has
// unloaded the job, and a bootstrap of the same label fails until it has.
func waitJobGone(ctx context.Context, run launchctlRunner, target string, timeout, poll time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		out, err := run(ctx, "print", target)
		if LaunchctlExitCode(err) == LaunchctlNotFound {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("detachedjob: %s still loaded %s after bootout: %s", target, timeout, strings.TrimSpace(string(out)))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// bootstrapRetrying runs `launchctl bootstrap system path`, retrying up to
// attempts times in all, backoff apart, while it exits launchctlIOError. Any
// other failure, and the last one, is returned.
func bootstrapRetrying(ctx context.Context, run launchctlRunner, path string, attempts int, backoff time.Duration) error {
	for i := 1; ; i++ {
		out, err := run(ctx, "bootstrap", "system", path)
		if err == nil {
			return nil
		}
		if LaunchctlExitCode(err) != launchctlIOError || i >= attempts {
			return fmt.Errorf("detachedjob: launchctl bootstrap %s: %w: %s", path, err, out)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
}

// launchctlInProgress is the launchctl exit status (EINPROGRESS) of a bootout
// whose job is still exiting.
const launchctlInProgress = 36

// bootoutDone reports whether a `launchctl bootout` result means the job is
// gone or going: success, or a job that is still exiting.
func bootoutDone(err error) bool {
	return err == nil || LaunchctlExitCode(err) == launchctlInProgress
}

// LaunchctlExitCode returns the exit status in err, or -1 when err is not an
// exit status (launchctl could not run at all).
func LaunchctlExitCode(err error) int {
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// LaunchdJobState returns the value of the first `state = <value>` line of
// `launchctl print` output, or "" when there is none.
func LaunchdJobState(printOut string) string {
	for _, line := range strings.Split(printOut, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "state = "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// classifyJob decides from `launchctl print system/<label>` what becomes of an
// earlier registration. Only exit status 113 means the job is not loaded. Any
// other failure is an error. A loaded job is booted out only when its state is
// explicitly "not running" (a finished job); every other state, including
// running and an unknown one, is ErrJobRunning.
func classifyJob(out []byte, err error) (bootout bool, _ error) {
	if err != nil {
		if LaunchctlExitCode(err) == LaunchctlNotFound {
			return false, nil
		}
		return false, fmt.Errorf("detachedjob: launchctl print: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if LaunchdJobState(string(out)) == "not running" {
		return true, nil
	}
	return false, ErrJobRunning
}
