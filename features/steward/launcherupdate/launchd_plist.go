// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The launchd helpers serve the darwin mechanism; they build on Linux too so
// their tests run there, but not on Windows.

//go:build !windows

package launcherupdate

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Fixed launchd names and paths. The builders below are pure so they are
// tested on every OS; only mechanism_darwin.go runs launchctl.
const (
	launchctlPath       = "/bin/launchctl"
	stewardServiceLabel = "com.cfgms.steward"
	guardLaunchdLabel   = "com.cfgms.launcher-guard"
	// guardPlistPath is the fixed, declared path of the guard's LaunchDaemon
	// plist. launchd loads /Library/LaunchDaemons at boot, so a guard
	// registered while a change is pending comes back after a reboot
	// (ADR-013 Amendment 1, point 6).
	guardPlistPath = "/Library/LaunchDaemons/" + guardLaunchdLabel + ".plist"
)

// LaunchctlPath is the fixed path of launchctl, for callers that must not
// look it up in PATH.
func LaunchctlPath() string { return launchctlPath }

// restartServiceArgv is the fixed argv that restarts the steward LaunchDaemon.
func restartServiceArgv() []string { return kickstartArgv(stewardServiceLabel) }

// kickstartArgv is the argv that restarts the LaunchDaemon label, killing the
// running instance. Production passes only stewardServiceLabel; the
// real-launchd end-to-end test passes a throwaway label.
func kickstartArgv(label string) []string {
	return []string{launchctlPath, "kickstart", "-k", "system/" + label}
}

// legacyGuardPlistPath is <root>/launchers/guard.plist, where earlier stewards
// wrote a guard plist that launchd did not load at boot. Removing the guard
// registration removes it too.
func legacyGuardPlistPath(root string) string {
	return filepath.Join(Paths{Root: root}.Dir(), "guard.plist")
}

// guardPlist renders the guard job: run at load (when Spawn bootstraps it and
// at every boot while its plist is in /Library/LaunchDaemons) and started
// again, at most every guardRestartThrottle seconds, when it exits
// unsuccessfully (KeepAlive SuccessfulExit false), as the Linux unit's
// Restart=on-failure does. launchd has no RestartPreventExitStatus, so the
// guard command exits 0 for an error that carries ErrGuardCannotRetry on
// macOS (cmd/steward): launchd leaves it alone and the plist brings it back at
// the next boot. The guard removes the plist and boots the job out once no
// change is pending. LaunchOnlyOnce is deliberately omitted: it would make
// launchd refuse to run a later guard under the same label in this boot
// session.
func guardPlist(label, exe string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	if err := plistString(&b, "Label", label); err != nil {
		return nil, err
	}
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range []string{exe, GuardSubcommand} {
		b.WriteString("\t\t<string>")
		if err := xml.EscapeText(&b, []byte(a)); err != nil {
			return nil, fmt.Errorf("launcherupdate: escape plist value: %w", err)
		}
		b.WriteString("</string>\n")
	}
	b.WriteString("\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	fmt.Fprintf(&b, "\t<key>ThrottleInterval</key>\n\t<integer>%d</integer>\n</dict>\n</plist>\n", guardRestartThrottle)
	return b.Bytes(), nil
}

func plistString(b *bytes.Buffer, key, val string) error {
	b.WriteString("\t<key>" + key + "</key>\n\t<string>")
	if err := xml.EscapeText(b, []byte(val)); err != nil {
		return fmt.Errorf("launcherupdate: escape plist value: %w", err)
	}
	b.WriteString("</string>\n")
	return nil
}

// launchctlNotFound is the launchctl exit status for a job that is not loaded.
const launchctlNotFound = 113

// launchctlIOError is the launchctl exit status (EIO) that bootstrap returns
// while a job with the same label is still being removed.
const launchctlIOError = 5

// launchctlRunner runs launchctl with fixed arguments and returns its combined
// output (launchctlRun on macOS).
type launchctlRunner func(ctx context.Context, args ...string) ([]byte, error)

// waitJobGone polls `launchctl print target` until it answers
// launchctlNotFound, at most timeout: a bootout returns before launchd has
// unloaded the job, and a bootstrap of the same label fails until it has.
func waitJobGone(ctx context.Context, run launchctlRunner, target string, timeout, poll time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		out, err := run(ctx, "print", target)
		if launchctlExitCode(err) == launchctlNotFound {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("launcherupdate: %s still loaded %s after bootout: %s", target, timeout, strings.TrimSpace(string(out)))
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
		if launchctlExitCode(err) != launchctlIOError || i >= attempts {
			return fmt.Errorf("launcherupdate: launchctl bootstrap %s: %w: %s", path, err, out)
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
	return err == nil || launchctlExitCode(err) == launchctlInProgress
}

// launchctlExitCode returns the exit status in err, or -1 when err is not an
// exit status (launchctl could not run at all).
func launchctlExitCode(err error) int {
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// jobState returns the value of the first `state = <value>` line of
// `launchctl print` output, or "" when there is none.
func jobState(printOut string) string {
	for _, line := range strings.Split(printOut, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "state = "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// classifyGuardJob decides from `launchctl print system/<guard label>` what
// Spawn does with an earlier registration. Only exit status 113 means the job
// is not loaded. Any other failure is an error. A loaded job is booted out
// only when its state is explicitly "not running" (a finished guard); every
// other state, including running and an unknown one, is ErrGuardRunning.
func classifyGuardJob(out []byte, err error) (bootout bool, _ error) {
	if err != nil {
		if launchctlExitCode(err) == launchctlNotFound {
			return false, nil
		}
		return false, fmt.Errorf("launcherupdate: launchctl print: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if jobState(string(out)) == "not running" {
		return true, nil
	}
	return false, ErrGuardRunning
}
