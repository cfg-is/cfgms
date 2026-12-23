// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import "os"

// TempDir returns the directory in which SQLite creates its temporary files, such as the
// copy that VACUUM makes of a database: that of the Windows API, which os.TempDir and
// SQLite both ask.
func TempDir() string { return os.TempDir() }
