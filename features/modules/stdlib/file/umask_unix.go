//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file

import (
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
)

// lastUmask is the umask processUmask falls back to when /proc cannot be read.
var lastUmask atomic.Uint32

func init() {
	if _, ok := readProcUmask(); !ok {
		lastUmask.Store(uint32(captureUmask()))
	}
}

// processUmask returns the process umask without changing it, and true because
// this platform has a umask.
func processUmask() (os.FileMode, bool) {
	if umask, ok := readProcUmask(); ok {
		return umask, true
	}
	return os.FileMode(lastUmask.Load()), true
}

func readProcUmask() (os.FileMode, bool) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, false
	}
	umask, ok := parseProcUmask(status)
	if ok {
		lastUmask.Store(uint32(umask))
	}
	return umask, ok
}

// parseProcUmask returns the value of the Umask line of /proc/self/status content.
func parseProcUmask(status []byte) (os.FileMode, bool) {
	for _, line := range strings.Split(string(status), "\n") {
		value, found := strings.CutPrefix(line, "Umask:")
		if !found {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(value), 8, 32)
		if err != nil || n > 0o777 {
			return 0, false
		}
		return os.FileMode(n), true
	}
	return 0, false
}

// captureUmask returns the process umask by setting and restoring it. Only package
// init calls it in production code, because it briefly changes the process umask.
func captureUmask() os.FileMode {
	// 0o077 for the window: a file another goroutine creates meanwhile keeps owner access and gets nothing for group or other.
	old := syscall.Umask(0o077)
	syscall.Umask(old)
	return os.FileMode(old & 0o777)
}
