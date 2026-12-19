// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package script

// OverrideLoggedInUserDetection makes ResolveExecutionUser (and so every
// logged_in_user run) take the console user from detect instead of the host's
// session tools (loginctl, who, stat), and returns a function that restores the
// previous detector.
//
// It is exported, and not in a _test file or behind a build tag, only because
// the end-to-end test that runs a script as a real second account lives in
// another package (features/steward/commands) and must compile in every CI
// build. Production code never calls it. A nil detect is ignored (the current
// detector stays) so a caller cannot leave user detection unset. Not safe for
// concurrent use with a running script.
func OverrideLoggedInUserDetection(detect func() (string, error)) (restore func()) {
	old := unixDetectLoggedInUser
	if detect != nil {
		unixDetectLoggedInUser = detect
	}
	return func() { unixDetectLoggedInUser = old }
}
