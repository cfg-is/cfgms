//go:build unix

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"os"

	"golang.org/x/sys/unix"
)

// TempDir returns the directory in which SQLite creates its temporary files, such as the
// copy that VACUUM makes of a database: the first of these that is a writable directory,
// in SQLite's own order (unixTempFileDir in its os_unix.c). It returns "" when there is
// none, and SQLite cannot create a temporary file then.
func TempDir() string {
	for _, dir := range []string{os.Getenv("SQLITE_TMPDIR"), os.Getenv("TMPDIR"), "/var/tmp", "/usr/tmp", "/tmp", "."} {
		if dir == "" {
			continue
		}
		// #nosec G703 -- the directory comes from the environment the controller process was
		// started with, where SQLite itself reads it to place its temporary files. It is
		// only inspected here; nothing in it is opened or written.
		if info, err := os.Stat(dir); err == nil && info.IsDir() && unix.Access(dir, unix.W_OK|unix.X_OK) == nil {
			return dir
		}
	}
	return ""
}
