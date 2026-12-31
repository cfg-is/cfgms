// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api_test

import (
	"os"
	"os/exec"
	"os/user"
	"strings"
	"testing"
)

// The systemd part of TestLiveStewardLauncherRollout. The paths are the ones
// cmd/steward/service (manager_linux.go), features/steward/launcherupdate
// (mechanism_linux.go) and the steward's data, secrets and script-helper
// directories use.

const (
	liveStewardUnit = "cfgms-steward.service"
	liveGuardUnit   = "cfgms-launcher-guard.service"
	liveUnitDir     = "/etc/systemd/system"
	// liveServiceUser owns the steward log directory; install requires it
	// (tier1-bootstrap.sh creates it on a real host).
	liveServiceUser = "cfgms"
)

// liveProductionPaths are the paths an install and the steward write.
func liveProductionPaths([]string) []string {
	return []string{
		liveUnitDir + "/" + liveStewardUnit,
		liveUnitDir + "/" + liveGuardUnit,
		liveUnitDir + "/multi-user.target.wants/" + liveStewardUnit,
		liveUnitDir + "/multi-user.target.wants/" + liveGuardUnit,
		"/usr/local/bin/cfgms-launcher",
		"/usr/local/bin/cfgms-steward",
		"/opt/cfgms",
		"/etc/cfgms",
		"/var/lib/cfgms",
		"/var/lib/cfgms-script-helpers",
		"/var/log/cfgms",
	}
}

// liveStewardDataDirs hold a steward identity when a steward ran on this host.
func liveStewardDataDirs([]string) []string { return []string{"/var/lib/cfgms/steward"} }

// liveLogPaths are the steward's log directory (CFGMS_LOG_DIR of the unit).
func liveLogPaths([]string) []string { return []string{"/var/log/cfgms"} }

// livePrepareHost creates the service user install requires when the runner has
// none, and removes it again at cleanup.
func livePrepareHost(t *testing.T, h *liveHost) {
	t.Helper()
	if _, err := user.Lookup(liveServiceUser); err == nil {
		return
	}
	// #nosec G204 -- test: fixed command and arguments.
	if out, err := exec.Command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", liveServiceUser).CombinedOutput(); err != nil {
		h.fail.fatalf("create the %s service user: %v\n%s", liveServiceUser, err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("userdel", liveServiceUser).CombinedOutput(); err != nil { // #nosec G204 -- test: fixed command
			t.Logf("cleanup: userdel %s: %v\n%s", liveServiceUser, err, out)
		}
	})
}

// liveForceRemoveServices stops and disables the steward and guard units, for a
// cleanup whose uninstall failed.
func liveForceRemoveServices(t *testing.T) {
	for _, args := range [][]string{{"stop", liveStewardUnit, liveGuardUnit}, {"disable", liveStewardUnit, liveGuardUnit}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil { // #nosec G204 -- test: fixed systemctl verbs and unit names
			t.Logf("cleanup: systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
}

// liveAfterRemove makes systemd forget the removed units.
func liveAfterRemove(t *testing.T) {
	for _, args := range [][]string{{"daemon-reload"}, {"reset-failed", liveStewardUnit, liveGuardUnit}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil { // #nosec G204 -- test: fixed systemctl verbs and unit names
			t.Logf("cleanup: systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
}

// liveServiceDiagnostics is systemd's view of the steward and guard units and
// their journal, one part each.
func liveServiceDiagnostics() [][2]string {
	return [][2]string{
		{"systemctl status", liveCommandOutput("systemctl", "status", "--no-pager", "--full", liveStewardUnit, liveGuardUnit)},
		{"journal", liveCommandOutput("journalctl", "-u", "cfgms-steward", "-u", "cfgms-launcher-guard", "--no-pager", "-n", "60")},
	}
}

// liveGuardSettled reports whether the guard unit is gone: its unit file removed
// and the unit no longer running or about to.
func liveGuardSettled() (bool, string) {
	if _, err := os.Lstat(liveUnitDir + "/" + liveGuardUnit); err == nil {
		return false, "the guard unit file still exists"
	}
	out, _ := exec.Command("systemctl", "is-active", liveGuardUnit).Output() // #nosec G204 -- test: fixed systemctl verb and unit name
	switch state := strings.TrimSpace(string(out)); state {
	case "active", "activating", "deactivating", "reloading", "refreshing":
		return false, "the guard unit is " + state
	}
	return true, ""
}

// liveScanRoots are the folders a full removal is checked in. /run is systemd's
// own state of a unit and empties at the next boot.
func liveScanRoots([]string) []string {
	return []string{"/etc", "/opt", "/usr/local", "/usr/lib/systemd", "/var", "/root", "/tmp"}
}

// liveLeftovers names what a full removal left that is not a path.
func liveLeftovers() []string {
	var left []string
	if _, err := user.Lookup(liveServiceUser); err == nil {
		left = append(left, "account "+liveServiceUser)
	}
	if _, err := user.LookupGroup(liveServiceUser); err == nil {
		left = append(left, "group "+liveServiceUser)
	}
	return left
}

// liveRemovalFolder is the folder of the detached removal job, and liveRemovalRemainder
// the folder that a remote removal may leave until the next restart: none on Linux.
const (
	liveRemovalFolder    = "/opt/cfgms-removal"
	liveRemovalRemainder = ""
	liveRemovalUnit      = "cfgms-agent-removal"
)

// liveRemovalJobDiagnostics is systemd's view of the removal job and its journal.
func liveRemovalJobDiagnostics() [][2]string {
	return [][2]string{{"removal job", liveCommandOutput("systemctl", "status", "--no-pager", liveRemovalUnit) +
		liveCommandOutput("journalctl", "--no-pager", "-n", "80", "-u", liveRemovalUnit)}}
}
