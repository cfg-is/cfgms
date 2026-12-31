// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package detachedjob

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// writeRegistrationFile writes a registration file (the systemd unit file on
// Linux, the LaunchDaemon plist on macOS) through a temp file in the same
// directory, named with tempPrefix (mode 0644 set on the open file, synced,
// renamed into place), so the service manager never sees a partial or
// group/world-writable file, then checks what is at path: a regular file, mode
// 0644, owned by the effective uid (root in production). tempPrefix starts
// with a dot and the temp name has no unit or plist suffix. The directory is
// synced after the rename, so the new name survives a crash.
func writeRegistrationFile(path, tempPrefix string, data []byte) error {
	dir := filepath.Dir(path)
	// #nosec G301 -- a service manager directory is traversable.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("detachedjob: create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, tempPrefix+"*")
	if err != nil {
		return fmt.Errorf("detachedjob: create registration file: %w", err)
	}
	tmpName := tmp.Name()
	if err := fillRegistrationFile(tmp, data); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("detachedjob: place registration file: %w", err)
	}
	if err := SyncDir(dir); err != nil {
		return err
	}
	return verifyRegistrationFile(path)
}

// SyncDir makes a new or renamed name in the folder dir survive a crash, with a
// plain fsync also on macOS. A file system that does not support syncing a
// directory (EINVAL, ENOTSUP) is not an error. On Windows it does nothing.
func SyncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- a folder of the caller, never of a remote request
	if err != nil {
		return fmt.Errorf("detachedjob: open %s to sync it: %w", dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := syscall.Fsync(int(d.Fd())); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) { // #nosec G115 -- fd fits in int
		return fmt.Errorf("detachedjob: sync %s: %w", dir, err)
	}
	return nil
}

// removeRegistrationTemps removes the temp files (regular files or links named
// with tempPrefix) that an interrupted writeRegistrationFile left in dir. A
// missing dir is not an error, and an empty tempPrefix removes nothing.
func removeRegistrationTemps(dir, tempPrefix string) error {
	if tempPrefix == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("detachedjob: list %s: %w", dir, err)
	}
	var errs []error
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), tempPrefix) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("detachedjob: remove leftover %s: %w", e.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func fillRegistrationFile(f *os.File, data []byte) error {
	// #nosec G302 -- the service manager needs a readable file; 0644 is not group or world writable.
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return fmt.Errorf("detachedjob: chmod registration file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("detachedjob: write registration file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("detachedjob: sync registration file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("detachedjob: close registration file: %w", err)
	}
	return nil
}

func verifyRegistrationFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("detachedjob: check registration file: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 || int64(st.Uid) != int64(os.Geteuid()) {
		return fmt.Errorf("detachedjob: registration file %s is not a regular 0644 file owned by uid %d (mode %s)", path, os.Geteuid(), info.Mode())
	}
	return nil
}
