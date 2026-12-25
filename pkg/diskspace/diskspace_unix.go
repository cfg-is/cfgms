//go:build linux || darwin

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package diskspace

import (
	"fmt"
	"syscall"
)

// Of returns the space of the file system that holds dir.
func Of(dir string) (Usage, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return Usage{}, fmt.Errorf("failed to get filesystem stats: %w", err)
	}
	// Bsize is int64 on Linux and uint32 on macOS. A negative one becomes a value above
	// the limit.
	blockSize := uint64(stat.Bsize) // #nosec G115 -- checked in the next line
	if blockSize == 0 || blockSize > 1<<32 {
		return Usage{}, fmt.Errorf("invalid block size: %d", stat.Bsize)
	}
	u := Usage{Total: stat.Blocks * blockSize, Available: stat.Bavail * blockSize}
	u.Used = u.Total - u.Available
	return u, nil
}

// SameVolume reports whether a and b are on one file system, so that both draw on the
// same free space. Two file systems that share their free space, such as subvolumes, are
// not one.
func SameVolume(a, b string) (bool, error) {
	var statA, statB syscall.Stat_t
	if err := syscall.Stat(a, &statA); err != nil {
		return false, fmt.Errorf("failed to get the filesystem: %w", err)
	}
	if err := syscall.Stat(b, &statB); err != nil {
		return false, fmt.Errorf("failed to get the filesystem: %w", err)
	}
	return statA.Dev == statB.Dev, nil
}
