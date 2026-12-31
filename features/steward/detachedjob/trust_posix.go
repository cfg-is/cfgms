// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package detachedjob

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// CheckTrustedDir refuses a directory another account could change: it must be
// a real directory (no symlink), owned by the process's effective uid (root in
// production) and not writable by group or other.
func CheckTrustedDir(dir string) error {
	return checkTrustedPath(dir, fs.FileInfo.IsDir, "a directory")
}

// CheckPrivateDir is CheckTrustedDir on POSIX: the owner and mode rules are
// the same. On Windows it also refuses read access for other accounts.
func CheckPrivateDir(dir string) error { return CheckTrustedDir(dir) }

// CheckTrustedFile is CheckTrustedDir for a regular file.
func CheckTrustedFile(path string) error {
	return checkTrustedPath(path, func(i fs.FileInfo) bool { return i.Mode().IsRegular() }, "a regular file")
}

// checkTrustedPath refuses path (not followed if it is a symlink) unless it
// is what isKind accepts, is owned by the effective uid and is not writable
// by group or other.
func checkTrustedPath(path string, isKind func(fs.FileInfo) bool, kind string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUntrustedDir, path, err)
	}
	if !isKind(info) {
		return fmt.Errorf("%w: %s is not %s (mode %s)", ErrUntrustedDir, path, kind, info.Mode())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: %s: no owner information", ErrUntrustedDir, path)
	}
	if euid := os.Geteuid(); int64(st.Uid) != int64(euid) {
		return fmt.Errorf("%w: %s is owned by uid %d, not %d", ErrUntrustedDir, path, st.Uid, euid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by group or other (mode %s)", ErrUntrustedDir, path, info.Mode().Perm())
	}
	return nil
}

// SecurePrivateDir needs nothing on POSIX: the directory is created 0755 by
// the root-owned caller, and CheckPrivateDir checks owner and mode.
func SecurePrivateDir(string) error { return nil }

// accountNameIsSystem is false off Windows: only the SID names SYSTEM.
func accountNameIsSystem(string) bool { return false }
