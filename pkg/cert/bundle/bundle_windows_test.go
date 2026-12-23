// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package bundle

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// makeJunctionTarget creates an empty directory and a directory junction to it
// in a fresh temporary directory, and returns that directory, the junction (the
// bundle path under test) and the junction's target. Creating a junction needs
// no privilege; creating a symbolic link on Windows can need one.
func makeJunctionTarget(t *testing.T) (dir, path, target string) {
	t.Helper()
	dir = t.TempDir()
	target = filepath.Join(dir, "elsewhere")
	require.NoError(t, os.Mkdir(target, 0700))
	path = filepath.Join(dir, "admin.bundle.yaml")
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if out, err := exec.Command(cmdExe, "/c", "mklink", "/J", path, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v: %s", err, out)
	}
	return dir, path, target
}

// requireJunction asserts that os.Lstat reports the entry at path as irregular
// and not as a symbolic link, so only the os.ModeIrregular half of the
// CheckTarget mask can refuse it.
func requireJunction(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeIrregular, "a junction must be reported as irregular, got %s", info.Mode())
	require.Zero(t, info.Mode()&os.ModeSymlink, "a junction must not be reported as a symbolic link, got %s", info.Mode())
}

func TestCheckTarget_RefusesJunction(t *testing.T) {
	_, path, _ := makeJunctionTarget(t)
	requireJunction(t, path)

	err := CheckTarget(path)
	require.ErrorIs(t, err, ErrSymlinkTarget)
	assert.Contains(t, err.Error(), path, "the error must name the refused path")
}

func TestWrite_RefusesJunctionTarget(t *testing.T) {
	dir, path, target := makeJunctionTarget(t)
	requireJunction(t, path)

	b := sampleBundle()
	err := Write(path, b)
	require.ErrorIs(t, err, ErrSymlinkTarget)
	assert.NotContains(t, err.Error(), b.KeyPEM, "the error must not carry bundle content")

	requireJunction(t, path)
	assert.Empty(t, entryNames(t, target), "nothing may be written through the junction")
	assert.ElementsMatch(t, []string{filepath.Base(path), filepath.Base(target)}, entryNames(t, dir),
		"a refused write must leave no staging file")
}
