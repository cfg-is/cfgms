// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package script

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// CheckUserCanReach returns nil when runAs may search every directory from the
// root down to dir itself (execute permission as owner, as a member of the
// directory's group, or as other), so a file shared with runAs inside dir is
// reachable by it. Callers check it before anything is shared, so a run whose
// files the user could not reach fails before the script starts instead of
// inside it.
func CheckUserCanReach(dir string, runAs *ExecutionUser) error {
	if runAs == nil || runAs.UID < 0 {
		return fmt.Errorf("check reachability of %q: no user", dir)
	}
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("stat %q: %w", p, err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%q: ownership unavailable", p)
		}
		if !userCanSearch(runAs, st, info.Mode().Perm()) {
			return fmt.Errorf("the logged-in user cannot reach %q: %q is not searchable by it", dir, p)
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}

// userCanSearch reports whether runAs (UID checked non-negative by the caller)
// may search a directory owned by st's user and group with permission bits
// mode: the owner execute bit when runAs owns it, else the group execute bit
// when runAs is in its group, else the other execute bit.
func userCanSearch(runAs *ExecutionUser, st *syscall.Stat_t, mode os.FileMode) bool {
	switch {
	case st.Uid == uint32(runAs.UID): // #nosec G115 -- checked non-negative
		return mode&0o100 != 0
	case userInGroup(runAs, st.Gid):
		return mode&0o010 != 0
	default:
		return mode&0o001 != 0
	}
}

// userInGroup reports whether gid is runAs's primary group or one of its
// supplementary groups.
func userInGroup(runAs *ExecutionUser, gid uint32) bool {
	if runAs.GID >= 0 && gid == uint32(runAs.GID) { // #nosec G115 -- checked non-negative
		return true
	}
	for _, g := range runAs.Groups {
		if g == gid {
			return true
		}
	}
	return false
}
