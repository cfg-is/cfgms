// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package osquery

// isZombie returns false: launchd collects orphans at once.
func isZombie(int) bool { return false }
