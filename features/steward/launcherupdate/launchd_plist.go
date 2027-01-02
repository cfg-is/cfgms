// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The guard's launchd names serve the darwin mechanism; they build on Linux
// too so their tests run there, but not on Windows.

//go:build !windows

package launcherupdate

import (
	"path/filepath"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// Fixed launchd names and paths. The functions below run nothing, so they are
// tested on Linux too; mechanism_darwin.go and detachedjob run launchctl.
const (
	stewardServiceLabel = "com.cfgms.steward"
	// guardPlistPath is the fixed, declared path of the guard's LaunchDaemon
	// plist. launchd loads /Library/LaunchDaemons at boot, so a guard
	// registered while a change is pending comes back after a reboot
	// (ADR-013 Amendment 1, point 6).
	guardPlistPath = "/Library/LaunchDaemons/" + guardLaunchdLabel + ".plist"
)

// LaunchctlPath is the fixed path of launchctl, for callers that must not
// look it up in PATH.
func LaunchctlPath() string { return detachedjob.LaunchctlPath }

// restartServiceArgv is the fixed argv that restarts the steward LaunchDaemon.
func restartServiceArgv() []string { return kickstartArgv(stewardServiceLabel) }

// kickstartArgv is the argv that restarts the LaunchDaemon label, killing the
// running instance. Production passes only stewardServiceLabel; the
// real-launchd end-to-end test passes a throwaway label.
func kickstartArgv(label string) []string {
	return []string{detachedjob.LaunchctlPath, "kickstart", "-k", "system/" + label}
}

// legacyGuardPlistPath is <root>/launchers/guard.plist, where earlier stewards
// wrote a guard plist that launchd did not load at boot. Removing the guard
// registration removes it too.
func legacyGuardPlistPath(root string) string {
	return filepath.Join(Paths{Root: root}.Dir(), "guard.plist")
}
