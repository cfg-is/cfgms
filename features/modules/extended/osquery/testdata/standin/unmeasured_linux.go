// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"os"
	"syscall"
	"time"
	"unsafe"
)

func init() {
	modes["ending"] = func(string) { closeProc(); time.Sleep(250 * time.Millisecond); endByFileLimit() }
	modes["unmeasured"] = func(string) { closeProc(); time.Sleep(time.Hour) }
}

// closeProc gives /proc/<pid>/io of this process to root. Many kernels do the same
// for every process that ends, some time before they report the end.
func closeProc() {
	_, _, errno := syscall.Syscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0)
	if errno != 0 {
		fatal(errno.Error())
	}
}

// endByFileLimit ends the process as the kernel does for a file over the limit. The
// runtime of Go handles the signal, so the action of the system is set again first.
func endByFileLimit() {
	var systemAction [4]uint64
	// #nosec G103 -- rt_sigaction(2) reads a struct sigaction; all zero is the action of the system
	_, _, errno := syscall.Syscall6(syscall.SYS_RT_SIGACTION, uintptr(syscall.SIGXFSZ),
		uintptr(unsafe.Pointer(&systemAction)), 0, 8, 0, 0)
	if errno != 0 {
		fatal(errno.Error())
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGXFSZ)
	time.Sleep(time.Hour)
}
