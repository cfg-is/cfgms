// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package security

import "errors"

// EnsureAdminOnlyDir is a no-op outside Windows: Unix mode bits already
// restrict the steward data directories, and callers keep creating them with
// their existing permissions.
func EnsureAdminOnlyDir(path string) error {
	return nil
}

// AdoptAdminOnlyDir is a no-op outside Windows, like EnsureAdminOnlyDir. It
// never adopts anything.
func AdoptAdminOnlyDir(path string) (adopted []string, err error) {
	return nil, nil
}

// VerifyAdminOnlyPath is a no-op outside Windows: it returns nil without
// touching path.
func VerifyAdminOnlyPath(path string) error {
	return nil
}

// VerifyAdminOnlyWritablePath is a no-op outside Windows: it returns nil
// without touching path.
func VerifyAdminOnlyWritablePath(path string) error {
	return nil
}

// EnsureUserReadableBase is a no-op outside Windows, like EnsureAdminOnlyDir:
// Unix staging shares files with the logged-in user through ownership and mode
// bits instead.
func EnsureUserReadableBase(path string) error {
	return nil
}

// GrantUserReadExecute is Windows only. Outside Windows it changes nothing and
// returns an error, so a caller never believes a user was given access.
func GrantUserReadExecute(dir, userSID string) error {
	return errors.New("granting a user read access by SID is supported on Windows only")
}

// AdoptStewardDataDir is a no-op outside Windows, like AdoptAdminOnlyDir.
func AdoptStewardDataDir(path string) (adopted []string, err error) {
	return nil, nil
}

// EnsureAdminOnlyStagingBase is a no-op outside Windows, like
// EnsureAdminOnlyDir.
func EnsureAdminOnlyStagingBase(path string) error {
	return nil
}

// CheckAdminOnlyTree is a no-op outside Windows, like EnsureAdminOnlyDir: Unix
// mode bits already restrict what a staging call creates.
func CheckAdminOnlyTree(path string) error {
	return nil
}
