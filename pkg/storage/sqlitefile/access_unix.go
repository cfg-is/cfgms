//go:build unix

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"io/fs"

	"golang.org/x/sys/unix"
)

// checkReadWrite returns an error if this process may not read and write the existing file
// at path. It asks without a handle on the file, because closing one would drop the locks
// of the pools that have the file open (see the package comment).
//
// The process must run with equal real and effective user and group IDs, as every CFGMS
// binary does. Access answers for the real IDs and an open uses the effective ones, so in a
// program started with a set-user-ID or set-group-ID bit this check could pass for a file
// that SQLite then opens read-only without an error.
func checkReadWrite(path string) error {
	err := unix.Access(path, unix.R_OK|unix.W_OK)
	if err == unix.EACCES {
		// Access leaves out the capabilities of a process that is not root; an open does
		// not. This call is not the first one, because where the kernel lacks it only the
		// mode bits are compared, and a read-only file system would go unnoticed.
		err = unix.Faccessat(unix.AT_FDCWD, path, unix.R_OK|unix.W_OK, unix.AT_EACCESS)
	}
	if err != nil {
		return &fs.PathError{Op: "access", Path: path, Err: err}
	}
	return nil
}
