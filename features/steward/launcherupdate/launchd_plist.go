// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The launchd helpers serve the darwin mechanism; they build on Linux too so
// their tests run there, but not on Windows.

//go:build !windows

package launcherupdate

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Fixed launchd names. The builders below are pure so they are tested on every
// OS; only mechanism_darwin.go runs launchctl.
const (
	launchctlPath       = "/bin/launchctl"
	stewardServiceLabel = "com.cfgms.steward"
	guardLaunchdLabel   = "com.cfgms.launcher-guard"
)

// restartServiceArgv is the fixed argv that restarts the steward LaunchDaemon.
func restartServiceArgv() []string {
	return []string{launchctlPath, "kickstart", "-k", "system/" + stewardServiceLabel}
}

// guardPlistPath is <root>/launchers/guard.plist. The plist lives outside
// /Library/LaunchDaemons on purpose: the guard is one-shot and must be gone at
// reboot (ADR-013 Amendment 1), and launchd loads only that directory at boot.
func guardPlistPath(root string) string {
	return filepath.Join(Paths{Root: root}.Dir(), "guard.plist")
}

// guardPlist renders the one-shot job: run once at load, never restarted.
// LaunchOnlyOnce is deliberately omitted: it would make launchd refuse to
// run a later guard under the same label in this boot session.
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
	b.WriteString("\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n</dict>\n</plist>\n")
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
