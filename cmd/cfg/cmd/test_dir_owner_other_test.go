// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package cmd

import "testing"

// ownByCurrentUser does nothing outside Windows: the directory owner check it
// prepares for (see the Windows build of this helper) is Windows-only, and a
// directory a test creates is already owned by the user running it.
func ownByCurrentUser(t *testing.T, _ string) {
	t.Helper()
}
