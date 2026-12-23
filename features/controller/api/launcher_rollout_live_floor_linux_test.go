// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// The systemd and /proc part of TestLiveFloorStewardFirstLauncherRollout.

// liveFloorDefinitionName is the service definition the floor install writes.
const liveFloorDefinitionName = liveUnitDir + "/" + liveStewardUnit

// liveRestartReloadsDefinition: the steward runs systemctl daemon-reload after it
// rewrote the unit, so the guard's restart starts the launcher with the new
// arguments.
const liveRestartReloadsDefinition = true

// liveServiceDefinition is the content of the steward unit file.
func liveServiceDefinition() (string, error) {
	b, err := os.ReadFile(liveFloorDefinitionName)
	return string(b), err
}

// liveServiceMainPID is the main process of the steward service.
func liveServiceMainPID() (int, error) {
	out, err := exec.Command("systemctl", "show", "--property", "MainPID", "--value", liveStewardUnit).Output() // #nosec G204 -- test: fixed systemctl verb and unit name
	if err != nil {
		return 0, fmt.Errorf("systemctl show MainPID %s: %w", liveStewardUnit, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("%s has no main process (MainPID %q)", liveStewardUnit, strings.TrimSpace(string(out)))
	}
	return pid, nil
}

// liveProcPath is /proc/<pid>/<name>.
func liveProcPath(pid int, name string) string {
	return filepath.Join("/proc", strconv.Itoa(pid), name)
}

// liveInspectProcess reads the process pid; its image is /proc/<pid>/exe, which
// reads the running bytes even after the file was replaced.
func liveInspectProcess(pid int) (liveProc, error) {
	exe, err := os.Readlink(liveProcPath(pid, "exe"))
	if err != nil {
		return liveProc{}, err
	}
	b, err := os.ReadFile(liveProcPath(pid, "cmdline")) //nolint:gosec // test: a /proc file of a process of the service
	if err != nil {
		return liveProc{}, err
	}
	return liveProc{exe: exe, image: liveProcPath(pid, "exe"), args: strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")}, nil
}

// liveChildPIDs returns the processes whose parent is pid.
func liveChildPIDs(pid int) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var children []int
	for _, e := range entries {
		if child, err := strconv.Atoi(e.Name()); err == nil && liveProcParent(child) == pid {
			children = append(children, child)
		}
	}
	return children, nil
}

// liveProcParent is the parent process of pid, or 0 when it cannot be read.
func liveProcParent(pid int) int {
	b, err := os.ReadFile(liveProcPath(pid, "stat")) //nolint:gosec // test: a /proc file
	if err != nil {
		return 0
	}
	// pid (comm) state ppid ...: comm may hold spaces and parentheses.
	s := string(b)
	fields := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(fields) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}
