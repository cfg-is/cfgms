// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api_test

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The launchd part of TestLiveStewardLauncherRollout. The paths are the ones
// cmd/steward/service (manager_darwin.go), features/steward/launcherupdate
// (launchd_plist.go) and the steward's data directories use. The steward daemon
// keeps its identity under its home directory's Library; a daemon launchd starts
// without HOME falls back to /tmp, so both are listed.

const (
	liveStewardLabel = "com.cfgms.steward"
	liveGuardLabel   = "com.cfgms.launcher-guard"
	liveDaemonDir    = "/Library/LaunchDaemons"
)

// liveStewardHomes are the home directories the steward daemon may resolve.
var liveStewardHomes = []string{"/var/root", "/tmp"}

// liveProductionPaths are the paths an install and the steward write.
func liveProductionPaths([]string) []string {
	paths := []string{
		liveDaemonDir + "/" + liveStewardLabel + ".plist",
		liveDaemonDir + "/" + liveGuardLabel + ".plist",
		"/usr/local/bin/cfgms-launcher",
		"/usr/local/bin/cfgms-steward",
		"/opt/cfgms",
		"/etc/cfgms",
		"/usr/local/var/log/cfgms",
		"/var/log/cfgms-steward.log",
		"/var/lib/cfgms",
		"/Library/Application Support/cfgms-script-helpers",
	}
	for _, home := range liveStewardHomes {
		paths = append(paths, home+"/Library/Application Support/cfgms")
	}
	return paths
}

// liveStewardDataDirs hold a steward identity when a steward ran on this host.
func liveStewardDataDirs([]string) []string {
	dirs := make([]string, 0, len(liveStewardHomes))
	for _, home := range liveStewardHomes {
		dirs = append(dirs, home+"/Library/Application Support/cfgms/steward")
	}
	return dirs
}

// liveLogPaths are the daemon's log file and the steward's log directory
// (StandardOutPath and CFGMS_LOG_DIR of the plist).
func liveLogPaths([]string) []string {
	return []string{"/var/log/cfgms-steward.log", "/usr/local/var/log/cfgms"}
}

// livePrepareHost has nothing to prepare on macOS.
func livePrepareHost(*testing.T, *liveHost) {}

// liveForceRemoveServices boots the steward and guard daemons out, for a cleanup
// whose uninstall failed.
func liveForceRemoveServices(t *testing.T) {
	for _, label := range []string{liveStewardLabel, liveGuardLabel} {
		if out, err := exec.Command("launchctl", "bootout", "system/"+label).CombinedOutput(); err != nil { // #nosec G204 -- test: fixed launchctl verb and labels
			t.Logf("cleanup: launchctl bootout system/%s: %v: %s", label, err, strings.TrimSpace(string(out)))
		}
	}
}

// liveAfterRemove has nothing left to do on macOS.
func liveAfterRemove(*testing.T) {}

// liveServiceDiagnostics is launchd's view of the steward and guard daemons and
// the unified log of the cfgms processes, one part each.
func liveServiceDiagnostics() [][2]string {
	return [][2]string{
		{"launchctl steward", liveCommandOutput("launchctl", "print", "system/"+liveStewardLabel)},
		{"launchctl guard", liveCommandOutput("launchctl", "print", "system/"+liveGuardLabel)},
		{"unified log", liveTail(liveCommandOutput("log", "show", "--last", "20m", "--style", "compact", "--predicate", `process BEGINSWITH "cfgms"`))},
	}
}

// liveGuardSettled reports whether the guard daemon is gone: its plist removed
// and its job no longer loaded in the system domain (launchctl print answers
// 113 for a job that is not loaded). The guard deletes its plist before it boots
// itself out, so the plist alone would leave a window in which the next Spawn
// still finds the job.
func liveGuardSettled() (bool, string) {
	if _, err := os.Lstat(liveDaemonDir + "/" + liveGuardLabel + ".plist"); err == nil {
		return false, "the guard plist still exists"
	}
	out, err := exec.Command("launchctl", "print", "system/"+liveGuardLabel).CombinedOutput() // #nosec G204 -- test: fixed launchctl verb and label
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 113 {
		return true, ""
	}
	return false, "the guard job is still loaded: " + strings.TrimSpace(liveTail(string(out)))
}

// liveScanRoots are the folders a full removal is checked in. /Library/Logs is
// left out: macOS writes its own reports about any process there.
func liveScanRoots([]string) []string {
	return []string{"/Library/Application Support", "/Library/LaunchDaemons", "/etc", "/opt", "/usr/local", "/var/root", "/var/lib", "/var/log", "/var/db/receipts", "/tmp"}
}

// liveLeftovers names what a full removal left that is not a path: a daemon
// or a removal job that is still loaded.
func liveLeftovers() []string {
	var left []string
	for _, label := range []string{liveStewardLabel, liveRemovalLabel} {
		if err := exec.Command("launchctl", "print", "system/"+label).Run(); err == nil { // #nosec G204 -- test: fixed launchctl verb and labels
			left = append(left, "launchd job "+label)
		}
	}
	return left
}

// liveRemovalFolder is the folder of the detached removal job, and liveRemovalRemainder
// the folder that a remote removal may leave until the next restart: none on macOS.
const (
	liveRemovalFolder    = "/opt/cfgms-removal"
	liveRemovalRemainder = ""
	liveRemovalLabel     = "com.cfgms.agent-removal"
)

// liveRemovalJobDiagnostics is launchd's view of the removal job.
func liveRemovalJobDiagnostics() [][2]string {
	return [][2]string{{"removal job", liveCommandOutput("launchctl", "print", "system/"+liveRemovalLabel)}}
}
