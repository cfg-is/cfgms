// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package scriptrelay

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// defaultHelperBase returns the steward-owned directory the per-execution helper
// directories are created in on Linux and macOS. It follows the switch shape of
// the steward's module runtime directory (defaultModuleRuntimeDir in
// features/steward/factory): never the system temporary directory, which is
// often mounted noexec, and from which a newly written, executed file is an
// endpoint-protection signal.
func defaultHelperBase() string {
	if runtime.GOOS == "darwin" {
		home, _ := os.UserHomeDir()
		if home == "" {
			home = "/tmp"
		}
		return filepath.Join(home, "Library", "Application Support", "cfgms", "steward", "script-helpers")
	}
	return "/var/lib/cfgms/steward/script-helpers"
}

// newHelperDir prepares base (defaultHelperBase when empty, see
// ensureHelperBase), creates a new 0700 directory in it named from pattern,
// checks it with checkPrivateDir and runs populate on it. remove deletes that
// directory; on error nothing is left behind and remove is a no-op.
func newHelperDir(base, pattern string, populate func(dir string) error) (string, func(), error) {
	noop := func() {}
	if base == "" {
		base = defaultHelperBase()
	}
	if err := ensureHelperBase(base); err != nil {
		return "", noop, err
	}
	dir, err := os.MkdirTemp(base, pattern)
	if err != nil {
		return "", noop, fmt.Errorf("create helper dir: %w", err)
	}
	if err := checkPrivateDir(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", noop, fmt.Errorf("helper dir: %w", err)
	}
	if err := populate(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", noop, err
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

// ensureHelperBase creates base with mode 0700 when it is missing. It refuses a
// base that is a symlink, not a directory or not owned by the steward process
// user, and sets mode 0700 on one it owns with a looser mode. The checks and the
// chmod act on one handle opened without following a symlink, and the result is
// checked again with checkPrivateDir.
func ensureHelperBase(base string) error {
	if err := os.MkdirAll(base, 0o700); err != nil {
		return fmt.Errorf("create helper base: %w", err)
	}
	f, err := os.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0) // #nosec G304 -- the steward's own helper base, opened without following a symlink
	if err != nil {
		return fmt.Errorf("open helper base (a symlink or not a directory is refused): %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat helper base: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("helper base %q is not owned by the current user", base)
	}
	if info.Mode().Perm() != 0o700 {
		if err := f.Chmod(0o700); err != nil {
			return fmt.Errorf("chmod helper base: %w", err)
		}
	}
	if err := checkPrivateDir(base); err != nil {
		return fmt.Errorf("helper base: %w", err)
	}
	return nil
}
