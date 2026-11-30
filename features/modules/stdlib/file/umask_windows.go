//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file

import "os"

// processUmask reports that Windows has no process umask.
func processUmask() (os.FileMode, bool) {
	return 0, false
}
