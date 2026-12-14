// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/cfgis/cfgms/pkg/security"
)

// NewStagingDir creates a new directory in the script staging base, the same
// base scripts are staged in (platformScriptStagingBase), named from pattern
// as os.MkdirTemp names it, and runs populate on it before returning it. It is
// for files a staged script uses while it runs.
//
// On Unix the directory has mode 0700 and belongs to the steward process user.
// With runAs set (a logged_in_user script) the user must be able to reach the
// base (CheckUserCanReach), and once populate has written the directory it is
// shared with runAs by ShareWithUser.
//
// On Windows the base is first secured with security.EnsureAdminOnlyDir, as for
// a staged script, so the directory and everything populate writes inherit the
// admin-only DACL; if the base cannot be secured nothing is created. Creating,
// populating and removing hold the lock a staged Windows script holds, so
// EnsureAdminOnlyDir's walk of the base never races them. A directory shared
// with runAs is refused on Windows (errStagingShareUnsupported): an entry of the
// base granting the session user access would fail the admin-only check every
// other staging call makes on the whole base.
//
// remove deletes the directory and its contents; it is safe to call more than
// once. On error nothing is left behind and remove is a no-op.
func NewStagingDir(pattern string, runAs *ExecutionUser, populate func(dir string) error) (dir string, remove func(), err error) {
	return newStagingDir(platformScriptStagingBase(), pattern, runAs, populate)
}

func newStagingDir(base, pattern string, runAs *ExecutionUser, populate func(dir string) error) (string, func(), error) {
	noop := func() {}

	windowsStagingMu.Lock()
	defer windowsStagingMu.Unlock()
	if runAs != nil && runtime.GOOS == "windows" {
		return "", noop, errStagingShareUnsupported
	}
	// A no-op off Windows, where the 0700 mode of the new directory protects it.
	if err := security.EnsureAdminOnlyDir(base); err != nil {
		return "", noop, fmt.Errorf("secure script staging directory: %w", err)
	}
	if runAs != nil {
		if err := CheckUserCanReach(base, runAs); err != nil {
			return "", noop, err
		}
	}
	dir, err := os.MkdirTemp(base, pattern)
	if err != nil {
		return "", noop, fmt.Errorf("create staging directory: %w", err)
	}
	if err := populate(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", noop, err
	}
	if runAs != nil {
		if err := ShareWithUser(dir, runAs); err != nil {
			_ = os.RemoveAll(dir)
			return "", noop, err
		}
	}
	remove := func() {
		windowsStagingMu.Lock()
		defer windowsStagingMu.Unlock()
		_ = os.RemoveAll(dir)
	}
	return dir, remove, nil
}

// ShareWithUser makes dir, a new 0700 directory of the steward process user
// that only the steward has written, usable by the logged_in_user account
// runAs without letting it change what the run executes:
//
//   - every directory stays owned by the steward user (root) and gets mode
//     0755: runAs can enter and list it (PowerShell lists PSModulePath entries
//     to find a module) but cannot add, rename or remove an entry, so no file
//     can be replaced;
//   - every regular file is given to runAs's UID (group unchanged, no group or
//     other permission bits) with mode 0400, or 0500 when it has an owner
//     execute bit: only runAs (and root) can read it.
//
// runAs owns its files, so it could chmod one writable and change it; that is
// the same account the script runs as, which the relay's peer rule does not
// fence either. No other account can read or change anything. Files are done
// before their directory and the top directory last, so nothing is reachable
// before it is final. Anything other than plain directories and regular files
// is refused. It is refused on Windows (errStagingShareUnsupported).
func ShareWithUser(dir string, runAs *ExecutionUser) error {
	if runAs == nil || runAs.UID < 0 {
		return errors.New("share staging directory: no user")
	}
	if runtime.GOOS == "windows" {
		return errStagingShareUnsupported
	}
	return shareStagingTree(dir, runAs.UID)
}

// errStagingShareUnsupported is returned by NewStagingDir and ShareWithUser for
// a directory shared with a logged_in_user account on Windows. Staging that the
// session user can read is a later change; until then such a run fails here.
var errStagingShareUnsupported = errors.New("files readable by the logged-in user cannot be staged on Windows yet")

// shareStagingTree applies the ShareWithUser rule to dir and everything below
// it, giving files to uid.
func shareStagingTree(dir string, uid int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("share staging directory: %w", err)
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		switch {
		case e.Type().IsDir():
			if err := shareStagingTree(p, uid); err != nil {
				return err
			}
		case e.Type().IsRegular():
			if err := shareStagingFile(p, e, uid); err != nil {
				return err
			}
		default:
			return fmt.Errorf("share staging directory: %s is not a regular file or directory", p)
		}
	}
	// #nosec G302 -- 0755 on a steward-owned directory: the user may enter and list it, never change it.
	if err := os.Chmod(dir, 0o755); err != nil {
		return fmt.Errorf("chmod staging directory: %w", err)
	}
	return nil
}

// shareStagingFile applies the ShareWithUser rule to the regular file p (the
// directory entry e): mode 0400, or 0500 when it has an owner execute bit, and
// then owner uid.
func shareStagingFile(p string, e os.DirEntry, uid int) error {
	info, err := e.Info()
	if err != nil {
		return fmt.Errorf("share staging file: %w", err)
	}
	mode := os.FileMode(0o400)
	if info.Mode()&0o100 != 0 {
		mode = 0o500
	}
	// Mode first, owner second: the file is never the user's while
	// it is still writable.
	if err := os.Chmod(p, mode); err != nil {
		return fmt.Errorf("chmod staging file: %w", err)
	}
	if err := os.Lchown(p, uid, -1); err != nil {
		return fmt.Errorf("give staging file to the user: %w", err)
	}
	return nil
}
