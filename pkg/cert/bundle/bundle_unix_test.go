// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build unix

package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWrite_DoesNotWriteThroughEntryAtOldStagingName plants a symbolic link at
// the fixed staging name Write used before (path+".tmp"). The link points
// outside the bundle directory. Write must not send bundle content through it.
func TestWrite_DoesNotWriteThroughEntryAtOldStagingName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin.bundle.yaml")

	outside := filepath.Join(t.TempDir(), "outside.txt")
	const outsideContent = "content that belongs to someone else\n"
	require.NoError(t, os.WriteFile(outside, []byte(outsideContent), 0644))
	outsideBefore, err := os.Stat(outside)
	require.NoError(t, err)

	oldStaging := path + ".tmp"
	require.NoError(t, os.Symlink(outside, oldStaging))

	b := sampleBundle()
	require.NoError(t, Write(path, b))

	got, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, outsideContent, string(got), "the file behind the old staging name must keep its content")
	outsideAfter, err := os.Stat(outside)
	require.NoError(t, err)
	assert.Equal(t, outsideBefore.Mode(), outsideAfter.Mode(), "the file behind the old staging name must keep its mode")

	linkInfo, err := os.Lstat(oldStaging)
	require.NoError(t, err)
	assert.NotZero(t, linkInfo.Mode()&os.ModeSymlink, "the entry at the old staging name must still be a symbolic link")
	target, err := os.Readlink(oldStaging)
	require.NoError(t, err)
	assert.Equal(t, outside, target)

	read, err := Read(path)
	require.NoError(t, err)
	assert.Equal(t, b, read)

	assert.ElementsMatch(t, []string{filepath.Base(path), filepath.Base(oldStaging)}, entryNames(t, dir),
		"Write must leave only the bundle beside the entry that was already there")
}

// TestWrite_RefusesSymlinkTarget covers the decision that a symbolic-link
// target is refused: the link, the file it points to and the directory stay
// as they were.
func TestWrite_RefusesSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.bundle.yaml")
	path := filepath.Join(dir, "admin.bundle.yaml")

	old := &Bundle{AuditSubject: "admin:old", CertSerial: "1"}
	require.NoError(t, Write(realPath, old))
	oldContent, err := os.ReadFile(realPath)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(realPath, path))

	b := sampleBundle()
	err = Write(path, b)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSymlinkTarget)
	assert.Contains(t, err.Error(), path, "the error must name the refused path")
	assert.NotContains(t, err.Error(), b.KeyPEM, "the error must not carry bundle content")

	linkInfo, err := os.Lstat(path)
	require.NoError(t, err)
	assert.NotZero(t, linkInfo.Mode()&os.ModeSymlink, "path must still be a symbolic link")
	target, err := os.Readlink(path)
	require.NoError(t, err)
	assert.Equal(t, realPath, target)

	got, err := os.ReadFile(realPath)
	require.NoError(t, err)
	assert.Equal(t, oldContent, got, "the link target must keep the old bundle")

	assert.ElementsMatch(t, []string{filepath.Base(path), filepath.Base(realPath)}, entryNames(t, dir),
		"a refused write must leave no staging file")
}

// TestWrite_RefusesDanglingSymlinkTarget: a link whose target does not exist is
// refused as well, and Write does not create the missing target.
func TestWrite_RefusesDanglingSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.bundle.yaml")
	path := filepath.Join(dir, "admin.bundle.yaml")
	require.NoError(t, os.Symlink(missing, path))

	err := Write(path, sampleBundle())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSymlinkTarget)

	_, statErr := os.Lstat(missing)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "Write must not create the file a dangling link points to")
	assert.Equal(t, []string{filepath.Base(path)}, entryNames(t, dir))
}

// TestWrite_ModeIs0600UnderNarrowUmask: the process umask can only remove bits
// from the mode a new file is created with. Write must still end with exactly
// 0600, so the owner can read and renew the bundle later.
//
// The umask belongs to the whole process: this test must not run in parallel
// with any other test, and no test in this package calls t.Parallel.
func TestWrite_ModeIs0600UnderNarrowUmask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.bundle.yaml")

	previous := syscall.Umask(0277)
	defer syscall.Umask(previous)

	require.NoError(t, Write(path, sampleBundle()))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

// TestCheckTarget_ReturnsOtherInspectErrors: an error from inspecting the path
// that is not "does not exist" is returned, by CheckTarget and by Write, and
// it is not reported as a symbolic link. A name longer than the file system
// allows gives such an error for every user, root included.
func TestCheckTarget_ReturnsOtherInspectErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, strings.Repeat("n", 300)+".bundle.yaml")

	err := CheckTarget(path)
	require.Error(t, err)
	assert.ErrorIs(t, err, syscall.ENAMETOOLONG)
	assert.NotErrorIs(t, err, ErrSymlinkTarget)

	writeErr := Write(path, sampleBundle())
	require.Error(t, writeErr)
	assert.Equal(t, err.Error(), writeErr.Error(), "Write must return the error of the target check")
	assert.Empty(t, entryNames(t, dir), "nothing is created when the target check fails")
}

// TestCheckTarget_AcceptsMissingAndRegularPaths: a path with nothing at it and
// a path with a regular file are both fine, and the check creates nothing.
func TestCheckTarget_AcceptsMissingAndRegularPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin.bundle.yaml")

	require.NoError(t, CheckTarget(path))
	assert.Empty(t, entryNames(t, dir), "the check must not create the path")

	require.NoError(t, Write(path, sampleBundle()))
	require.NoError(t, CheckTarget(path))
}

// TestCheckTarget_RefusesSymlink: the check alone refuses a link and names it.
func TestCheckTarget_RefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.bundle.yaml")
	path := filepath.Join(dir, "admin.bundle.yaml")
	require.NoError(t, Write(realPath, sampleBundle()))
	require.NoError(t, os.Symlink(realPath, path))

	err := CheckTarget(path)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSymlinkTarget)
	assert.Contains(t, err.Error(), path)
}
