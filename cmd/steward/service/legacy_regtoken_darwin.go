// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package service

// legacyPlistPath is the plist RemoveLegacyRegistrationToken rewrites. Tests
// point it at a file in a temp directory.
var legacyPlistPath = darwinPlistPath

// RemoveLegacyRegistrationToken replaces the registration token value in the
// launchd plist of a floor-installed (v0.10.5) steward with
// LegacyTokenPlaceholder, keeping the --regtoken flag. The plist is rewritten
// atomically with its mode and owner kept: v0.10.5 wrote it root-owned 0644,
// which launchd accepts and which exposes nothing once the token is gone.
//
// launchd is not told: there is no launchctl bootout or reload. The loaded job
// keeps the arguments it was loaded with, token included, until launchd next
// loads the plist (normally at reboot). This is an accepted limit; unloading
// the job here would stop the steward that is running this code.
//
// A plist without a legacy pair, or already holding the placeholder, is not
// written. The token value is never logged, returned or written anywhere else.
func RemoveLegacyRegistrationToken() (LegacyTokenOutcome, error) {
	return rewriteDefinitionFile(legacyPlistPath, rewriteLaunchdPlistLegacyToken)
}
