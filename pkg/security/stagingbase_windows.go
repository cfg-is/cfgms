// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package security

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// EnsureAdminOnlyStagingBase is EnsureAdminOnlyDir for a staging base: a
// directory in which concurrent runs, of this process and of others, each
// create a new entry of their own (with an exclusive create) and remove it when
// they end. It secures the base without opening the entries other runs own,
// so a run that ends, or a directory whose delete is pending, can never fail
// another run's stage.
//
// The base itself is checked on one handle opened without following reparse
// points: a link, junction or other reparse point, or a non-directory, is
// refused, and so is a directory whose owner is neither SYSTEM,
// BUILTIN\Administrators nor the elevated caller (ErrUntrustedDirOwner). When
// its DACL already is the protected admin-only DACL inherited by files and
// directories (baseDACLIsSound), nothing is changed and nothing below it is
// opened: no principal other than SYSTEM and Administrators can create an entry
// in it, rename one into it or replace one, and every entry a run creates in it
// inherits that DACL. Callers check the entry they created with
// CheckAdminOnlyTree.
//
// A base that is missing, or whose DACL is not that DACL (a base an older
// version left, or one an administrator changed), is secured by
// EnsureAdminOnlyDir: created atomically admin-only, or checked entry by entry
// below, locked down and checked again, as that function describes. That full
// walk runs only until the base's DACL is sound; once it is, later calls take
// the check above. The steward's start check of its data directory
// (AdoptStewardDataDir) keeps walking every entry of the staging bases in it.
func EnsureAdminOnlyStagingBase(path string) error {
	path = filepath.Clean(path)
	sound, err := stagingBaseIsSecured(path)
	if err != nil || sound {
		return err
	}
	return EnsureAdminOnlyDir(path)
}

// stagingBaseIsSecured reports whether path is a plain directory owned by a
// trusted principal (ownerIsTrusted) whose DACL passes baseDACLIsSound. It
// returns an error for a reparse point, a non-directory or an untrusted owner,
// which EnsureAdminOnlyDir refuses as well, and false without an error when
// path cannot be opened or its DACL is not sound, for EnsureAdminOnlyDir to
// create, secure or report.
func stagingBaseIsSecured(path string) (bool, error) {
	h, err := openHandleNoFollow(path, windows.READ_CONTROL)
	if err != nil {
		return false, nil
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err := requirePlainDir(h, path); err != nil {
		return false, err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, nil
	}
	trusted, err := ownerIsTrusted(sd)
	if err != nil {
		return false, fmt.Errorf("read owner of %s: %w", path, err)
	}
	if !trusted {
		return false, fmt.Errorf("%s: %w", path, ErrUntrustedDirOwner)
	}
	sound, err := baseDACLIsSound(sd)
	return err == nil && sound, nil
}

// CheckAdminOnlyTree reports whether path, a file or directory a caller just
// created in a base secured by EnsureAdminOnlyStagingBase, and everything below
// it can be trusted: checked without following reparse points, no entry may be
// a reparse point (ErrUntrustedDirEntry), every entry must be owned by SYSTEM,
// BUILTIN\Administrators or the elevated caller (ErrUntrustedDirOwner), and
// every entry's DACL must grant SYSTEM and Administrators only
// (ErrUntrustedDirEntry). It only reads. The caller owns path, so no other run
// removes anything below it while it is checked.
func CheckAdminOnlyTree(path string) error {
	path = filepath.Clean(path)
	isDir, err := checkEntry(path, daclIsAdminOnly)
	if err != nil {
		return err
	}
	if !isDir {
		return nil
	}
	return checkTree(path, daclIsAdminOnly)
}
