// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package removal

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/shirou/gopsutil/v3/process"
)

// privileged reports whether p runs as root on this host itself.
func privileged(p *process.Process) bool {
	uids, err := p.Uids()
	if err != nil {
		return false // the process has ended
	}
	return rootUIDs(uids) && (runtime.GOOS != "linux" || samePIDNamespace("/proc", p.Pid))
}

// runsAgentFile reports whether the program file of p is named like an agent's.
// The process name alone does not tell: it follows a link, so any user can give
// it to a set-uid program. A program that cannot be read counts.
func runsAgentFile(p *process.Process) bool {
	exe, err := p.Exe()
	if err != nil || exe == "" {
		return true
	}
	// Linux marks the path of a replaced or removed program.
	return isAgent(filepath.Base(strings.TrimSuffix(exe, " (deleted)")))
}

// rootUIDs reports whether the effective UID is 0. Linux lists real, effective,
// saved and file system UID; macOS only the effective one.
func rootUIDs(uids []int32) bool {
	switch len(uids) {
	case 0:
		return false
	case 1:
		return uids[0] == 0
	default:
		return uids[1] == 0
	}
}

// samePIDNamespace reports whether pid is in this process's PID namespace, so
// that a steward in a container is left alone. A link that cannot be read counts
// as the same.
func samePIDNamespace(proc string, pid int32) bool {
	own, ownErr := os.Readlink(proc + "/self/ns/pid")
	other, otherErr := os.Readlink(proc + "/" + strconv.Itoa(int(pid)) + "/ns/pid")
	return ownErr != nil || otherErr != nil || own == other
}
