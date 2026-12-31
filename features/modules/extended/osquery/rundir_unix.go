// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package osquery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

var errParentNotProtected = errors.New("another user can change it")

// CheckParents refuses path when one of the folders above it is not owned by root
// or by the user of this process, or when its group or others can write in it. Who
// can write in a folder above can put another folder in the place of path. A sticky
// bit does not help: a missing folder can still be created by anyone.
//
// It follows the path as it is written, which covers the folders that hold a link,
// and the path without links, which covers the folders behind them.
func CheckParents(path string) error {
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return err
	}
	if err := checkUpwards(parent); err != nil {
		return err
	}
	return checkUpwards(resolved)
}

// checkUpwards checks dir and every folder above it.
func checkUpwards(dir string) error {
	for {
		info, err := os.Stat(dir)
		if err != nil {
			return err
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !onlyOwnerWrites(info.Mode(), int(owner.Uid)) {
			return fmt.Errorf("%w: %s", errParentNotProtected, dir)
		}
		above := filepath.Dir(dir)
		if above == dir {
			return nil
		}
		dir = above
	}
}

// onlyOwnerWrites reports whether the owner is root or the user of this process,
// and nobody else can write.
func onlyOwnerWrites(mode os.FileMode, owner int) bool {
	return (owner == 0 || owner == os.Geteuid()) && mode.Perm()&0o022 == 0
}
