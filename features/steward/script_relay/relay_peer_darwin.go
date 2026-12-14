// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build darwin

package scriptrelay

import (
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// peerCredFromFD reads the process id (LOCAL_PEERPID) and effective user id
// (LOCAL_PEERCRED) of the process that connected the unix socket fd, both
// recorded by the kernel at connect.
func peerCredFromFD(fd int) (int, int, error) {
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0, 0, err
	}
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	return pid, int(cred.Uid), nil
}

// peerClockNow returns the current time in microseconds since the epoch, the
// unit of a process's start time in kern.proc.pid.
func peerClockNow() uint64 {
	now := time.Now().UnixMicro()
	if now < 0 {
		return 0
	}
	return uint64(now)
}

// readProcInfo reads the parent process id and start time of pid with the
// kern.proc.pid sysctl.
func readProcInfo(pid int) (procInfo, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return procInfo{}, err
	}
	if int(kp.Proc.P_pid) != pid {
		return procInfo{}, fmt.Errorf("process %d not found", pid)
	}
	st := kp.Proc.P_starttime
	if st.Sec < 0 || st.Usec < 0 {
		return procInfo{}, fmt.Errorf("process %d has an invalid start time", pid)
	}
	return procInfo{
		ppid:  int(kp.Eproc.Ppid),
		start: uint64(st.Sec)*1e6 + uint64(st.Usec), // #nosec G115 -- checked non-negative
	}, nil
}
