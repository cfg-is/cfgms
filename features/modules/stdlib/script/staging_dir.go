// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"errors"
	"fmt"
	"os"

	"github.com/cfgis/cfgms/pkg/security"
)

// NewStagingDir creates a new directory in a script staging base, named from
// pattern as os.MkdirTemp names it, and runs populate on it before returning
// it. It is for files a staged script uses while it runs.
//
// For the system context (runAs nil) the base is the one scripts are staged in
// (platformScriptStagingBase). On Unix the directory has mode 0700 and belongs
// to the steward process user. On Windows the base is first secured with
// security.EnsureAdminOnlyStagingBase, as for a staged script, so the directory
// and everything populate writes inherit the admin-only DACL; if the base
// cannot be secured nothing is created. The new directory and everything in it
// are then checked (security.CheckAdminOnlyTree) and removed if they fail.
// Other runs' directories in the base are never opened, so a run that ends, in
// this process or another, cannot fail this one.
//
// With runAs set (a logged_in_user script) the directory is shared with runAs
// once populate has written it (ShareWithUser): the account can read and
// execute everything in it and can create, change, rename or delete nothing.
// The base is platformUserStagingBase. On Unix that is the same base, which
// runAs must be able to reach (CheckUserCanReach). On Windows it is a separate
// base, %ProgramData%\cfgms\script-user-staging, checked with
// security.EnsureUserReadableBase, and the directory is created in this
// process's own subdirectory of it (stagingParent). The admin-only staging base
// keeps refusing any entry that grants a non-administrator access, and the
// steward's start check of %ProgramData%\cfgms judges only this base by the
// user-readable rule (security.AdoptStewardDataDir).
//
// Securing the base, creating and populating hold the staging lock
// (windowsStagingMu), which orders this process's own staging calls and
// removals; it does not cover other processes and does not need to, since no
// stage opens another run's directory (see windowsStagingMu). remove deletes
// the directory and its contents; it is safe to call
// more than once. On error nothing is left behind and remove is a no-op. On
// Windows remove of a shared directory does not take the lock and waits a
// bounded time (sharedDirRemover): the session user can hold a file in it open.
func NewStagingDir(pattern string, runAs *ExecutionUser, populate func(dir string) error) (dir string, remove func(), err error) {
	return newStagingDir(stagingBaseFor(runAs), pattern, runAs, populate)
}

// stagingBaseFor returns the platform staging base for a directory a script
// run as runAs uses: platformUserStagingBase for a logged_in_user script,
// platformScriptStagingBase otherwise.
func stagingBaseFor(runAs *ExecutionUser) string {
	if runAs != nil {
		return platformUserStagingBase()
	}
	return platformScriptStagingBase()
}

func newStagingDir(base, pattern string, runAs *ExecutionUser, populate func(dir string) error) (string, func(), error) {
	noop := func() {}

	windowsStagingMu.Lock()
	defer windowsStagingMu.Unlock()
	parent, err := stagingParent(base, runAs)
	if err != nil {
		return "", noop, err
	}
	dir, err := os.MkdirTemp(parent, pattern)
	if err != nil {
		return "", noop, fmt.Errorf("create staging directory: %w", err)
	}
	if err := populate(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", noop, err
	}
	if runAs == nil {
		if err := security.CheckAdminOnlyTree(dir); err != nil {
			_ = os.RemoveAll(dir)
			return "", noop, fmt.Errorf("secure script staging directory: %w", err)
		}
		return dir, lockedRemover(dir), nil
	}
	if err := ShareWithUser(dir, runAs); err != nil {
		discardShared(dir)
		return "", noop, err
	}
	return dir, sharedDirRemover(dir), nil
}

// lockedRemover returns a function that removes dir and its contents under the
// staging lock.
func lockedRemover(dir string) func() {
	return func() {
		windowsStagingMu.Lock()
		defer windowsStagingMu.Unlock()
		_ = os.RemoveAll(dir)
	}
}

// ShareWithUser makes dir, a new directory in the staging base for runAs that
// only the steward has written, usable by the logged_in_user account runAs
// without letting it change what the run executes: runAs can read, list and
// execute everything below dir, and cannot add, change, rename or remove any
// entry or change who may. No other account gets access.
//
// On Linux and macOS every directory stays owned by the steward user (root)
// with mode 0755, and every regular file is given to runAs's UID with mode
// 0400, or 0500 when it has an owner execute bit (shareStagingTree). runAs owns
// its files, so it could chmod one writable and change it; that is the same
// account the script runs as. Anything other than plain directories and regular
// files is refused.
//
// On Windows dir gets a protected DACL granting SYSTEM and Administrators full
// control and runAs's SID read and execute only, inherited by everything below
// it (security.GrantUserReadExecute); the owner stays SYSTEM or Administrators.
// A reparse point below dir is refused.
func ShareWithUser(dir string, runAs *ExecutionUser) error {
	if runAs == nil {
		return errors.New("share staging directory: no user")
	}
	return shareStagingDir(dir, runAs)
}
