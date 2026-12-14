// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build linux

package scriptrelay

import (
	"bytes"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// clockTicksPerSecond is USER_HZ, the unit of the starttime field of
// /proc/<pid>/stat. It is 100 on every architecture the steward ships for
// (amd64, arm64).
const clockTicksPerSecond = 100

// peerCredFromFD reads the process id and user id of the process that
// connected the unix socket fd (SO_PEERCRED; recorded by the kernel at
// connect).
func peerCredFromFD(fd int) (int, int, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	return int(cred.Pid), int(cred.Uid), nil
}

// peerClockNow returns the time since boot (CLOCK_BOOTTIME) in clock ticks, the
// clock and unit of a process's start time in /proc/<pid>/stat. When the clock
// cannot be read it returns 0, which no running process's start time is below,
// so every peer is refused.
func peerClockNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil || ts.Sec < 0 {
		return 0
	}
	return uint64(ts.Sec)*clockTicksPerSecond + uint64(ts.Nsec)/(1e9/clockTicksPerSecond) // #nosec G115 -- checked non-negative
}

// readProcInfo reads the parent process id and start time of pid from
// /proc/<pid>/stat. The command name (field 2) is in parentheses and may itself
// contain spaces and parentheses, so the fields are counted from the last ')'.
func readProcInfo(pid int) (procInfo, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return procInfo{}, err
	}
	return parseProcStat(b)
}

// parseProcStat parses the contents of /proc/<pid>/stat: field 4 is the parent
// process id and field 22 the start time in clock ticks since boot.
func parseProcStat(b []byte) (procInfo, error) {
	end := bytes.LastIndexByte(b, ')')
	if end < 0 {
		return procInfo{}, fmt.Errorf("malformed process stat")
	}
	// After ") " come field 3 (state) onwards.
	fields := bytes.Fields(b[end+1:])
	const ppidIdx, startIdx = 4 - 3, 22 - 3
	if len(fields) <= startIdx {
		return procInfo{}, fmt.Errorf("malformed process stat: %d fields", len(fields))
	}
	ppid, err := strconv.Atoi(string(fields[ppidIdx]))
	if err != nil {
		return procInfo{}, fmt.Errorf("malformed parent process id: %w", err)
	}
	start, err := strconv.ParseUint(string(fields[startIdx]), 10, 64)
	if err != nil {
		return procInfo{}, fmt.Errorf("malformed process start time: %w", err)
	}
	return procInfo{ppid: ppid, start: start}, nil
}
