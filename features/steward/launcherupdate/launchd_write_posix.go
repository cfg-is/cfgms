// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// writeGuardPlist writes the plist through a temp file in the same directory
// (mode 0644 set on the open file, synced, renamed into place) so launchd never
// sees a partial or group/world-writable plist, then checks what is at path: a
// regular file, mode 0644, owned by the effective uid (root in production).
func writeGuardPlist(path string, data []byte) error {
	dir := filepath.Dir(path)
	// #nosec G301 -- the launchers directory stays traversable like versions/.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("launcherupdate: create launchers directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".guard-plist-*")
	if err != nil {
		return fmt.Errorf("launcherupdate: create guard plist: %w", err)
	}
	tmpName := tmp.Name()
	if err := fillPlist(tmp, data); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("launcherupdate: place guard plist: %w", err)
	}
	return verifyGuardPlistFile(path)
}

func fillPlist(f *os.File, data []byte) error {
	// #nosec G302 -- launchd needs a readable plist; 0644 is not group or world writable.
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return fmt.Errorf("launcherupdate: chmod guard plist: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("launcherupdate: write guard plist: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("launcherupdate: sync guard plist: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("launcherupdate: close guard plist: %w", err)
	}
	return nil
}

func verifyGuardPlistFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("launcherupdate: check guard plist: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 || int64(st.Uid) != int64(os.Geteuid()) {
		return fmt.Errorf("launcherupdate: guard plist %s is not a regular 0644 file owned by uid %d (mode %s)", path, os.Geteuid(), info.Mode())
	}
	return nil
}
