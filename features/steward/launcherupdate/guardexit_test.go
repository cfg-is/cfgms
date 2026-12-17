// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The macOS tests never read exit.txt: the guard's last step boots its own
// job out, which ends it before it writes the file.

//go:build linux || windows

package launcherupdate

import (
	"os"
	"path/filepath"
)

// guardExit returns what the test guard in guard mode wrote to exit.txt, or
// "". It writes it after Run returned, so after the guard removed its
// registration (on Windows, only when deleting its own task did not end it).
func guardExit(exe string) string {
	data, _ := os.ReadFile(filepath.Join(filepath.Dir(exe), "exit.txt")) // #nosec G304 -- test temp path
	return string(data)
}
