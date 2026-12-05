// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// afterValidateHook, when set by a test, runs between path validation and the
// write so a test can swap a path component at the moment an attack would.
var afterValidateHook func()

// beforeLeafOpenHook, when set by a test, runs between the leaf pre-check and the
// leaf open so a test can swap the leaf itself at the moment an attack would.
var beforeLeafOpenHook func()

// beforeLeafRecheckHook, when set by a test, runs after the opened leaf was
// inspected and before its name is looked up again.
var beforeLeafRecheckHook func()

// beforeTruncateHook, when set by a test, runs in an exact-mode write after the
// mode was narrowed and before the old content is truncated.
var beforeTruncateHook func()

// modeBits are the bits an exact-mode write controls; a set-id or sticky bit is
// never part of a requested mode, so one found on the file is a difference.
const modeBits = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky

// writeFileInRoot writes data to validatedPath, creating missing parent
// directories, with every path component resolved relative to an os.Root opened
// on basePath. A directory swapped for a link after validation cannot redirect
// the write outside the base, and a leaf that is a link, or a file with more than
// one hard link, is refused. When exactMode is set the file ends with exactly
// perm, whatever the umask and whether or not it existed.
func writeFileInRoot(basePath, userPath, validatedPath string, data []byte, perm os.FileMode, exactMode bool) error {
	if afterValidateHook != nil {
		afterValidateHook()
	}
	absBase, rootBase, rel, err := resolveInBase(basePath, validatedPath)
	if err != nil {
		return err
	}

	root, err := os.OpenRoot(rootBase)
	if err != nil {
		return fmt.Errorf("failed to open base directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	if dir := filepath.Dir(rel); dir != "." {
		if err := root.MkdirAll(dir, 0750); err != nil {
			return fmt.Errorf("failed to create directory: %w", err)
		}
	}

	before, err := precheckLeaf(root, absBase, userPath, rel)
	if err != nil {
		return err
	}

	// The leaf is opened without O_TRUNC. Before anything is truncated or written,
	// the handle must be a regular file that is the same file as the leaf named rel
	// right now (and as before the open, if it existed), so a leaf swapped for a
	// link during the open is refused with the link target left untouched.
	if beforeLeafOpenHook != nil {
		beforeLeafOpenHook()
	}
	return writeOpenedLeaf(root, rel, before, data, perm, exactMode)
}

// resolveInBase returns the absolute base, the base with links resolved, and
// validatedPath relative to the resolved base, refusing a path outside it.
func resolveInBase(basePath, validatedPath string) (absBase, rootBase, rel string, err error) {
	absBase, err = filepath.Abs(basePath)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to resolve base path: %w", err)
	}
	rootBase, err = filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to resolve base path: %w", err)
	}
	rel, err = filepath.Rel(rootBase, validatedPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", "", fmt.Errorf("path %q escapes the base directory", filepath.Base(validatedPath))
	}
	return absBase, rootBase, rel, nil
}

// precheckLeaf refuses a leaf that is a link, both as the caller named it and as
// rel, and returns the leaf's info, or nil when it does not exist yet.
func precheckLeaf(root *os.Root, absBase, userPath, rel string) (os.FileInfo, error) {
	// ValidateAndCleanPath resolves an in-base leaf link to its target, so the link
	// itself is checked as the caller named it.
	rawAbs := userPath
	if !filepath.IsAbs(rawAbs) {
		rawAbs = filepath.Join(absBase, rawAbs)
	}
	if rawRel, rerr := filepath.Rel(absBase, rawAbs); rerr == nil && filepath.IsLocal(rawRel) {
		if info, lerr := root.Lstat(rawRel); lerr == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, ErrSymlinkInPath
		}
	}

	// Root.OpenFile follows leaf links that stay inside the root, so refuse them here.
	before, err := root.Lstat(rel)
	switch {
	case err == nil:
		if before.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, ErrSymlinkInPath
		}
		return before, nil
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	default:
		return nil, err
	}
}

// writeOpenedLeaf opens the leaf, fills it through the handle and closes it; a
// write error wins over a close error.
func writeOpenedLeaf(root *os.Root, rel string, before os.FileInfo, data []byte, perm os.FileMode, exactMode bool) error {
	f, err := openLeafForWrite(root, rel, perm)
	if err != nil {
		return err
	}
	err = fillVerifiedLeaf(root, rel, f, before, data, perm, exactMode)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// fillVerifiedLeaf verifies the handle f opened at rel and replaces its content
// with data, setting the mode to perm first when exactMode requires a change. A
// file with more than one hard link is refused before anything is changed.
func fillVerifiedLeaf(root *os.Root, rel string, f *os.File, before os.FileInfo, data []byte, perm os.FileMode, exactMode bool) error {
	opened, err := verifyOpenedLeaf(root, rel, f, before)
	if err != nil {
		return err
	}
	if multiplyLinked(opened) {
		return ErrHardLinkedLeaf
	}
	current := opened.Mode() & modeBits
	if !exactMode || current == perm.Perm() {
		return truncateAndWrite(f, data)
	}
	// Narrow, truncate, widen, write: for every open from here on, old content is
	// never readable under bits it did not have and new content never under bits
	// not in perm, and a file we may not chmod fails before it is truncated.
	if err := chmodHandle(f, current&perm); err != nil {
		return err
	}
	if beforeTruncateHook != nil {
		beforeTruncateHook()
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if err := chmodHandle(f, perm); err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

func truncateAndWrite(f *os.File, data []byte) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.Write(data)
	return err
}

// verifyOpenedLeaf checks that f, opened at rel inside root, is a regular file and
// is the file currently linked at rel and, when before is non-nil, the file that
// was there before the open, and that rel is its only name. It returns the
// handle's info.
func verifyOpenedLeaf(root *os.Root, rel string, f *os.File, before os.FileInfo) (os.FileInfo, error) {
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() {
		return nil, ErrSymlinkInPath
	}
	if before != nil && !os.SameFile(before, opened) {
		return nil, ErrSymlinkInPath
	}
	if beforeLeafRecheckHook != nil {
		beforeLeafRecheckHook()
	}
	now, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if now.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !os.SameFile(now, opened) {
		return nil, ErrSymlinkInPath
	}
	// One Lstat reads the name and the link count together, so a single link here
	// proves rel was the file's only name at that moment. The count on the handle
	// cannot: a second name may be removed before f.Stat and put back before this
	// Lstat.
	if multiplyLinked(now) {
		return nil, ErrHardLinkedLeaf
	}
	return opened, nil
}
