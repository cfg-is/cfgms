// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package scriptrelay

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// checkPrivateDir refuses a directory another local user could have prepared:
// a symlink, a non-directory, a directory owned by someone other than the
// effective user, or one whose mode is not exactly 0700. It uses Lstat so a
// symlink is never followed. It guards the socket directory and the helper
// directories (newHelperDir).
func checkPrivateDir(dir string) error {
	return checkOwnedDir(dir, 0o700)
}

// checkOwnedDir is checkPrivateDir for a directory whose mode must be exactly
// perm (the helper base is 0711).
func checkOwnedDir(dir string, perm os.FileMode) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat private dir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("private dir %q is a symlink", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("private dir %q is not a directory", dir)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("private dir %q: ownership unavailable", dir)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("private dir %q is not owned by the current user", dir)
	}
	if info.Mode().Perm() != perm {
		return fmt.Errorf("private dir %q has mode %o, want %o", dir, info.Mode().Perm(), perm)
	}
	return nil
}

// initSocket creates the per-execution directory (mode 0700) and opens a
// unix socket inside it (mode 0600). The directory is created fresh and
// exclusively with an unpredictable name (os.MkdirTemp:
// "cfgms-<short execID label>-<random>"), so a path planted in the
// world-writable temp tree is never reused. It is verified before binding,
// and is created first so no window exists between bind and chmod where the
// socket is world-accessible.
//
// For a logged_in_user script (r.runAs set) the user must reach the temporary
// directory (script.CheckUserCanReach); the socket is then given to the user's
// UID (group unchanged, mode 0600) and the directory, still the steward's, gets
// 0711: the user can reach the socket by its path (CFGMS_API_SOCKET) but can
// neither list the directory nor replace the socket. No other account can
// connect. Who is served is decided by the peer check (admit).
func initSocket(r *Relay) error {
	sockDir, err := os.MkdirTemp("", "cfgms-"+execIDLabel(r.executionID)+"-")
	if err != nil {
		return fmt.Errorf("create socket dir: %w", err)
	}
	if err := checkPrivateDir(sockDir); err != nil {
		_ = os.Remove(sockDir)
		return err
	}

	sockPath := filepath.Join(sockDir, "api.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return fmt.Errorf("listen unix socket: %w", err)
	}
	fail := func(err error) error {
		_ = ln.Close()
		_ = os.RemoveAll(sockDir)
		return err
	}

	// Enforce 0600 on the socket file; the 0700 directory prevents access
	// during the brief window before chmod.
	if err := os.Chmod(sockPath, 0600); err != nil {
		return fail(fmt.Errorf("chmod socket: %w", err))
	}

	if r.runAs != nil {
		if r.runAs.UID <= 0 {
			return fail(fmt.Errorf("invalid script user %q", r.runAs.Name))
		}
		if err := script.CheckUserCanReach(filepath.Dir(sockDir), r.runAs); err != nil {
			return fail(err)
		}
		// Lchown: the socket is never a symlink, but nothing is followed if
		// the path were ever swapped. The socket stays 0600.
		if err := os.Lchown(sockPath, r.runAs.UID, -1); err != nil {
			return fail(fmt.Errorf("give socket to the script user: %w", err))
		}
		// #nosec G302 -- 0711 on the steward-owned socket directory: the script user may pass through to the socket it owns, never list or change the directory.
		if err := os.Chmod(sockDir, 0o711); err != nil {
			return fail(fmt.Errorf("chmod socket dir: %w", err))
		}
	}

	r.socketPath = sockPath
	r.ln = ln
	return nil
}

// cleanupSocket removes the per-execution socket directory and its contents.
func cleanupSocket(r *Relay) {
	if r.socketPath == "" {
		return
	}
	sockDir := filepath.Dir(r.socketPath)
	_ = os.RemoveAll(sockDir)
}
