// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build windows

package launcherupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func windowsTestPaths(t *testing.T) Paths {
	t.Helper()
	root := filepath.Join(t.TempDir(), "CFGMS")
	mustNoError(t, os.MkdirAll(root, 0o755))
	return Paths{
		Root:         root,
		LauncherPath: filepath.Join(root, "cfgms-steward-launcher.exe"),
		LauncherName: "cfgms-steward-launcher.exe",
	}
}

// asideFiles returns the rename-aside files of p's launcher.
func asideFiles(t *testing.T, p Paths) []string {
	t.Helper()
	entries, err := os.ReadDir(p.AsideDir())
	if os.IsNotExist(err) {
		return nil
	}
	mustNoError(t, err)
	var out []string
	for _, e := range entries {
		if isAsideName(filepath.Base(p.LauncherPath), e.Name()) {
			out = append(out, filepath.Join(p.AsideDir(), e.Name()))
		}
	}
	return out
}

// TestRealWindowsInstallAtFixedPath_RenamesRunningLauncherAside: the launcher
// at the fixed path is running (a copy of this test binary). Windows refuses to
// overwrite it, but installAtFixedPath renames it aside and the new file into
// the fixed path while it keeps running; a stale aside file from an earlier
// change that no process runs is pruned.
func TestRealWindowsInstallAtFixedPath_RenamesRunningLauncherAside(t *testing.T) {
	ciReportOnFailure(t)
	p := windowsTestPaths(t)
	oldSum := copySelf(t, p.LauncherPath)
	running := startSleeper(t, p.LauncherPath)

	// Premise of the rename-aside design: the running image cannot be opened
	// for writing.
	f, err := os.OpenFile(p.LauncherPath, os.O_WRONLY, 0)
	if err == nil {
		_ = f.Close()
	}
	require.Error(t, err, "Windows must refuse to open a running executable for writing")

	mustNoError(t, os.MkdirAll(p.AsideDir(), 0o755))
	stale := filepath.Join(p.AsideDir(), p.LauncherName+".1.old")
	mustNoError(t, os.WriteFile(stale, []byte("stale"), 0o600))

	newBytes := []byte("new launcher bytes")
	src := p.IncomingPath()
	mustNoError(t, os.WriteFile(src, newBytes, 0o600))

	mustNoError(t, installAtFixedPath(p, src))

	got, err := os.ReadFile(p.LauncherPath)
	mustNoError(t, err)
	assert.Equal(t, newBytes, got, "the fixed path holds the new launcher")
	_, err = os.Stat(src)
	assert.True(t, os.IsNotExist(err), "the incoming file was moved, not copied")

	_, err = os.Stat(stale)
	assert.True(t, os.IsNotExist(err), "a stale aside file no process runs is pruned")
	aside := asideFiles(t, p)
	require.Len(t, aside, 1, "exactly the running launcher sits aside")
	sum, err := FileSHA256(aside[0])
	mustNoError(t, err)
	assert.Equal(t, oldSum, sum, "the aside file holds the old launcher's bytes")
	assert.True(t, strings.HasPrefix(filepath.Base(aside[0]), p.LauncherName+"."))

	assert.True(t, running.alive(), "the running launcher keeps running after the swap")
	assert.Error(t, os.Remove(aside[0]), "the aside file is still the running process's image")
}

// TestRealWindowsInstallAtFixedPath_FailedMoveRestoresRunningLauncher: when
// the new file cannot be renamed into the fixed path, the running launcher
// that was renamed aside is renamed back.
func TestRealWindowsInstallAtFixedPath_FailedMoveRestoresRunningLauncher(t *testing.T) {
	ciReportOnFailure(t)
	p := windowsTestPaths(t)
	oldSum := copySelf(t, p.LauncherPath)
	running := startSleeper(t, p.LauncherPath)

	missing := filepath.Join(t.TempDir(), "no-such-launcher.exe")
	err := installAtFixedPath(p, missing)
	require.Error(t, err)

	sum, err := FileSHA256(p.LauncherPath)
	mustNoError(t, err)
	assert.Equal(t, oldSum, sum, "the running launcher is back at the fixed path")
	assert.Empty(t, asideFiles(t, p), "nothing is left aside after the restore")
	assert.True(t, running.alive())
}

// TestWindowsInstallAtFixedPath_NoExistingLauncher: with nothing at the fixed
// path the new file is renamed straight in and nothing is put aside.
func TestWindowsInstallAtFixedPath_NoExistingLauncher(t *testing.T) {
	ciReportOnFailure(t)
	p := windowsTestPaths(t)
	src := p.IncomingPath()
	mustNoError(t, os.WriteFile(src, []byte("first"), 0o600))

	mustNoError(t, installAtFixedPath(p, src))

	got, err := os.ReadFile(p.LauncherPath)
	mustNoError(t, err)
	assert.Equal(t, "first", string(got))
	assert.Empty(t, asideFiles(t, p))
}

// TestWindowsInstallAtFixedPath_ReplacesIdleLauncher: a launcher no process
// runs is put aside and then pruned on the next change.
func TestWindowsInstallAtFixedPath_ReplacesIdleLauncher(t *testing.T) {
	ciReportOnFailure(t)
	p := windowsTestPaths(t)
	mustNoError(t, os.WriteFile(p.LauncherPath, []byte("v1"), 0o600))

	for _, v := range []string{"v2", "v3"} {
		src := p.IncomingPath()
		mustNoError(t, os.WriteFile(src, []byte(v), 0o600))
		mustNoError(t, installAtFixedPath(p, src))
		got, err := os.ReadFile(p.LauncherPath)
		mustNoError(t, err)
		assert.Equal(t, v, string(got))
	}
	aside := asideFiles(t, p)
	require.Len(t, aside, 1, "only the launcher replaced last stays aside")
	got, err := os.ReadFile(aside[0])
	mustNoError(t, err)
	assert.Equal(t, "v2", string(got))
}

// TestWindowsInstallAtFixedPath_WaitsOutAHeldFile: a process holding the new
// file open without FILE_SHARE_DELETE (as a scanner may) makes the rename
// fail with a sharing violation; the rename is retried until it is released.
func TestWindowsInstallAtFixedPath_WaitsOutAHeldFile(t *testing.T) {
	ciReportOnFailure(t)
	p := windowsTestPaths(t)
	mustNoError(t, os.WriteFile(p.LauncherPath, []byte("old"), 0o600))
	src := p.IncomingPath()
	mustNoError(t, os.WriteFile(src, []byte("new"), 0o600))
	held := holdWithoutShareDelete(t, src)
	go func() {
		time.Sleep(time.Second)
		_ = held.Close()
	}()

	mustNoError(t, installAtFixedPath(p, src))
	got, err := os.ReadFile(p.LauncherPath)
	mustNoError(t, err)
	assert.Equal(t, "new", string(got))
}

// TestWindowsInstallAtFixedPath_HeldPastBudgetRestores: a file held past the
// retry budget fails the move and the launcher that was there is put back.
func TestWindowsInstallAtFixedPath_HeldPastBudgetRestores(t *testing.T) {
	ciReportOnFailure(t)
	orig := renameRetryBudget
	renameRetryBudget = 500 * time.Millisecond
	t.Cleanup(func() { renameRetryBudget = orig })

	p := windowsTestPaths(t)
	mustNoError(t, os.WriteFile(p.LauncherPath, []byte("old"), 0o600))
	src := p.IncomingPath()
	mustNoError(t, os.WriteFile(src, []byte("new"), 0o600))
	held := holdWithoutShareDelete(t, src)
	t.Cleanup(func() { _ = held.Close() })

	err := installAtFixedPath(p, src)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrFixedPathMayBeEmpty)
	got, err := os.ReadFile(p.LauncherPath)
	mustNoError(t, err)
	assert.Equal(t, "old", string(got))
	assert.Empty(t, asideFiles(t, p))
}

// holdWithoutShareDelete opens path for reading without FILE_SHARE_DELETE, so
// a rename of it fails with a sharing violation until the file is closed.
func holdWithoutShareDelete(t *testing.T, path string) *os.File {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	mustNoError(t, err)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	mustNoError(t, err)
	return os.NewFile(uintptr(h), path)
}
