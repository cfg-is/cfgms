// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

// SyncDir does nothing: Windows has no sync of a directory.
func SyncDir(string) error { return nil }
