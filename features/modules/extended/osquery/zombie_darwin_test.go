// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package osquery

import (
	"errors"

	"golang.org/x/sys/unix"
)

// statZombie is SZOMB of <sys/proc.h>: the process ended and nobody collected it.
const statZombie = 5

// isZombie reads the state from the kernel. launchd collects an orphan at once, but
// a process that the runner started stays a zombie until the runner collects it.
// EIO means that there is no record any more: the process is gone.
func isZombie(pid int) bool {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return errors.Is(err, unix.EIO)
	}
	return info.Proc.P_stat == statZombie
}
