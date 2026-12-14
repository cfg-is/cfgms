// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package scriptrelay

import (
	"fmt"
	"os"
	"runtime"
	"syscall"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// defaultHelperBase returns the steward-owned directory the per-execution helper
// directories are created in on Linux and macOS: /var/lib/cfgms-script-helpers,
// or /Library/Application Support/cfgms-script-helpers on macOS. It is never the
// system temporary directory, which is often mounted noexec, and from which a
// newly written, executed file is an endpoint-protection signal. It is outside
// the steward's 0700 data directory, so a logged_in_user script can pass through
// its standard system parents to its own per-run directory without that data
// directory being opened up.
func defaultHelperBase() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/cfgms-script-helpers"
	}
	return "/var/lib/cfgms-script-helpers"
}

// helperBaseMode is the mode of the helper base: the steward user owns and
// lists it; anyone may pass through it (0711) but not list it, so a
// logged_in_user script can reach its own per-run directory, whose name it gets
// in its PATH, and nothing else. The mode is the same in every execution
// context, so concurrent runs never change it under each other. Each per-run
// directory is 0700, or 0755 (still the steward's) when shared with a
// logged_in_user account.
const helperBaseMode = 0o711

// newHelperDir prepares base (defaultHelperBase when empty, see
// ensureHelperBase), creates a new 0700 directory in it named from pattern,
// checks it with checkPrivateDir and runs populate on it. For a logged_in_user
// script (runAs set) it first checks the user can reach base
// (script.CheckUserCanReach), and after populate shares the directory with the
// user (script.ShareWithUser: directories stay the steward's with mode 0755,
// files become the user's, read-only 0400 or 0500 for cfgms_api). remove
// deletes the directory; on error nothing is left behind and remove is a no-op.
func newHelperDir(base, pattern string, runAs *script.ExecutionUser, populate func(dir string) error) (string, func(), error) {
	noop := func() {}
	if base == "" {
		base = defaultHelperBase()
	}
	if err := ensureHelperBase(base); err != nil {
		return "", noop, err
	}
	if runAs != nil {
		if err := script.CheckUserCanReach(base, runAs); err != nil {
			return "", noop, fmt.Errorf("helper base: %w", err)
		}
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
	if runAs != nil {
		if err := script.ShareWithUser(dir, runAs); err != nil {
			_ = os.RemoveAll(dir)
			return "", noop, fmt.Errorf("helper dir: %w", err)
		}
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

// ensureHelperBase creates base with mode helperBaseMode (0711) when it is
// missing. It refuses a base that is a symlink, not a directory or not owned by
// the steward process user, and sets mode 0711 on one it owns with another
// mode. The checks and the chmod act on one handle opened without following a
// symlink, and the result is checked again with checkOwnedDir. Its parent is
// never created or changed: the defaults sit in standard system directories
// that already exist, and a missing parent is an error.
func ensureHelperBase(base string) error {
	// #nosec G301 -- 0711: anyone may pass through to a per-run directory named in its environment, never list or write the base.
	if err := os.Mkdir(base, helperBaseMode); err != nil && !os.IsExist(err) {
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
	if info.Mode().Perm() != helperBaseMode {
		// #nosec G302 -- 0711: others may pass through to a per-run directory they were given, never list or write the base.
		if err := f.Chmod(helperBaseMode); err != nil {
			return fmt.Errorf("chmod helper base: %w", err)
		}
	}
	if err := checkOwnedDir(base, helperBaseMode); err != nil {
		return fmt.Errorf("helper base: %w", err)
	}
	return nil
}
