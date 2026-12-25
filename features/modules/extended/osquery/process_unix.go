// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package osquery

import (
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// waitid(2) arguments and the size of siginfo_t, equal on Linux and macOS.
const (
	idTypePID   = 1
	siginfoSize = 128
)

// configureProcess puts the process in its own group, so that everything it
// starts is killed with it.
func configureProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func makePrivateDir(workRoot string) (string, error) { return os.MkdirTemp(workRoot, runDirPrefix) }

func platformEnv(d runDir) []string {
	return []string{"HOME=" + d.home(), "TMPDIR=" + d.temp()}
}

// kill ends the whole process group. The process is not reaped before the last
// call, so its id cannot belong to another group.
func (g *processGuard) kill() { _ = unix.Kill(-g.pid, unix.SIGKILL) }

// waitExit blocks until the process ended and does not reap it.
func (g *processGuard) waitExit() { _ = waitEnded(g.pid, unix.WEXITED|unix.WNOWAIT) }

// exited reports whether the process ended.
func (g *processGuard) exited() bool {
	var info [siginfoSize / 8]uint64
	err := waitid(g.pid, &info, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG)
	// With WNOHANG a running process leaves the record empty.
	return err == nil && info[0] != 0
}

func waitEnded(pid, options int) error {
	var info [siginfoSize / 8]uint64
	return waitid(pid, &info, options)
}

func waitid(pid int, info *[siginfoSize / 8]uint64, options int) error {
	for {
		// #nosec G103 -- waitid(2) fills a siginfo_t; x/sys has no wrapper for macOS.
		_, _, errno := unix.Syscall6(unix.SYS_WAITID, idTypePID, uintptr(pid), uintptr(unsafe.Pointer(info)), uintptr(options), 0, 0)
		if errno == 0 {
			return nil
		}
		if errno != unix.EINTR {
			return errno
		}
	}
}

// limitFromExit names the limit whose signal ended the process, or returns nil.
func limitFromExit(state *os.ProcessState) error {
	status, ok := state.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() {
		return nil
	}
	switch status.Signal() {
	case unix.SIGXFSZ:
		return ErrTempLimit
	case unix.SIGXCPU:
		return ErrTimeLimit
	}
	return nil
}
