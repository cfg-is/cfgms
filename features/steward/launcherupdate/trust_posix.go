// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"fmt"
	"os"
	"syscall"
)

// checkTrustedDirs refuses a launcher root whose directories another account
// could change: the root, versions/, launchers/ and launchers/previous must be real
// directories (no symlink), owned by the process's effective uid (root in
// production) and not writable by group or other. The guard checks them
// before it acts, because it copies launchers/previous to the fixed path.
func checkTrustedDirs(p Paths) error {
	for _, dir := range trustedDirList(p) {
		if err := checkTrustedDir(dir); err != nil {
			return err
		}
	}
	return nil
}

func checkTrustedDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUntrustedDir, dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory (mode %s)", ErrUntrustedDir, dir, info.Mode())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: %s: no owner information", ErrUntrustedDir, dir)
	}
	if euid := os.Geteuid(); int64(st.Uid) != int64(euid) {
		return fmt.Errorf("%w: %s is owned by uid %d, not %d", ErrUntrustedDir, dir, st.Uid, euid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by group or other (mode %s)", ErrUntrustedDir, dir, info.Mode().Perm())
	}
	return nil
}

// securePrivateDir needs nothing on POSIX: the directory is created 0755 by
// the root-owned steward, and checkTrustedDirs checks owner and mode.
func securePrivateDir(string) error { return nil }

// openNoFollow makes an open fail on a symlink at the last path element.
const openNoFollow = syscall.O_NOFOLLOW

// accountNameIsSystem is false off Windows: only the SID names SYSTEM.
func accountNameIsSystem(string) bool { return false }
