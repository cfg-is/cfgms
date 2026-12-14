// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import "os"

// installAtFixedPath renames src (p.IncomingPath, on the fixed path's volume)
// over p.LauncherPath. Linux and macOS allow renaming over a running
// executable: the running process keeps the old inode.
func installAtFixedPath(p Paths, src string) error {
	return os.Rename(src, p.LauncherPath)
}
