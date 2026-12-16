// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// registrationTempPrefix starts the name of the temp file a registration
// file is written through; removeRegistrationTemps removes leftovers by it.
const registrationTempPrefix = ".cfgms-launcher-guard-"

// writeRegistrationFile writes the guard's registration file (the systemd unit
// file on Linux, the LaunchDaemon plist on macOS) through a temp file in the
// same directory (mode 0644 set on the open file, synced, renamed into place)
// so the service manager never sees a partial or group/world-writable file,
// then checks what is at path: a regular file, mode 0644, owned by the
// effective uid (root in production). The temp name starts with a dot and has
// no unit or plist suffix. The directory is synced after the rename, so the
// new name survives a crash.
func writeRegistrationFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	// #nosec G301 -- a service manager directory is traversable.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("launcherupdate: create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, registrationTempPrefix+"*")
	if err != nil {
		return fmt.Errorf("launcherupdate: create guard registration file: %w", err)
	}
	tmpName := tmp.Name()
	if err := fillRegistrationFile(tmp, data); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("launcherupdate: place guard registration file: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	return verifyRegistrationFile(path)
}

// syncDir fsyncs the directory dir (plain fsync, also on macOS). A file system
// that does not support syncing a directory (EINVAL, ENOTSUP) is not an error.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the fixed registration directory
	if err != nil {
		return fmt.Errorf("launcherupdate: open %s to sync it: %w", dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := syscall.Fsync(int(d.Fd())); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) { // #nosec G115 -- fd fits in int
		return fmt.Errorf("launcherupdate: sync %s: %w", dir, err)
	}
	return nil
}

// removeRegistrationTemps removes the temp files (regular files or links named
// with registrationTempPrefix) that an interrupted writeRegistrationFile left
// in dir. A missing dir is not an error.
func removeRegistrationTemps(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("launcherupdate: list %s: %w", dir, err)
	}
	var errs []error
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), registrationTempPrefix) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("launcherupdate: remove leftover %s: %w", e.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func fillRegistrationFile(f *os.File, data []byte) error {
	// #nosec G302 -- the service manager needs a readable file; 0644 is not group or world writable.
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return fmt.Errorf("launcherupdate: chmod guard registration file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("launcherupdate: write guard registration file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("launcherupdate: sync guard registration file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("launcherupdate: close guard registration file: %w", err)
	}
	return nil
}

func verifyRegistrationFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("launcherupdate: check guard registration file: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 || int64(st.Uid) != int64(os.Geteuid()) {
		return fmt.Errorf("launcherupdate: guard registration file %s is not a regular 0644 file owned by uid %d (mode %s)", path, os.Geteuid(), info.Mode())
	}
	return nil
}
