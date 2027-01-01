// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package file

import (
	"io/fs"
	"os"
)

// keepOwner does nothing: a new file gets its access rights from the directory.
func keepOwner(*os.File, fs.FileInfo) error { return nil }

// syncDirectory does nothing: Windows has no sync of a directory.
func syncDirectory(string) {}
