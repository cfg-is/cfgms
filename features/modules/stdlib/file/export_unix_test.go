//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file

// RefreshUmaskForTest stores the current process umask as the last known value,
// which processUmask falls back to where /proc is unavailable (macOS).
func RefreshUmaskForTest() {
	lastUmask.Store(uint32(captureUmask()))
}
