// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import "golang.org/x/sys/windows"

// TempDir returns the directory in which SQLite creates its temporary files, such as the
// copy that VACUUM makes of a database. SQLite asks GetTempPathW; os.TempDir prefers
// GetTempPath2W, which gives a process of the SYSTEM account another directory. It returns
// "" on an error.
func TempDir() string {
	buf := make([]uint16, windows.MAX_PATH+1)
	n, err := windows.GetTempPath(uint32(len(buf)), &buf[0])
	if err != nil || n == 0 || int(n) > len(buf) {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
