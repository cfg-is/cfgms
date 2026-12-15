// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package script

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cfgis/cfgms/pkg/security"
)

// stagingParent readies base for a new staging directory under the staging
// lock and returns the directory to create it in, base itself on Unix:
// security.EnsureAdminOnlyDir (a no-op outside Windows, where the 0700 mode of
// the new directory protects it) and, for a directory shared with runAs,
// CheckUserCanReach.
func stagingParent(base string, runAs *ExecutionUser) (string, error) {
	if err := security.EnsureAdminOnlyDir(base); err != nil {
		return "", fmt.Errorf("secure script staging directory: %w", err)
	}
	if runAs != nil {
		if err := CheckUserCanReach(base, runAs); err != nil {
			return "", err
		}
	}
	return base, nil
}

// PrepareUserStagingBase is a no-op outside Windows: a directory shared with
// the logged-in user is created in the ordinary staging base.
func PrepareUserStagingBase() error {
	return nil
}

// platformUserStagingBase is platformScriptStagingBase on Unix: a directory
// shared with the logged-in user is made reachable by ownership and mode bits
// in the same base.
func platformUserStagingBase() string {
	return platformScriptStagingBase()
}

// discardShared removes dir, a shared staging directory whose sharing failed,
// at once (under the staging lock the caller holds).
func discardShared(dir string) {
	_ = os.RemoveAll(dir)
}

// sharedDirRemover returns the remove function of a shared staging directory:
// on Unix, removal under the staging lock as for any staging directory.
func sharedDirRemover(dir string) func() {
	return lockedRemover(dir)
}

// shareStagingDir is ShareWithUser on Unix: runAs needs a UID, and
// shareStagingTree gives it the files.
func shareStagingDir(dir string, runAs *ExecutionUser) error {
	if runAs.UID < 0 {
		return errors.New("share staging directory: no user")
	}
	return shareStagingTree(dir, runAs.UID)
}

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
