// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package buildinputs

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// writeModule creates a throwaway module with a main package that imports a
// sibling package, the shape of a testdata helper program.
func writeModule(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"go.mod":         "module example.invalid/toy\n\ngo 1.21\n",
		"prog/main.go":   "package main\n\nimport \"example.invalid/toy/lib\"\n\nfunc main() { lib.Hello() }\n",
		"lib/lib.go":     "package lib\n\nfunc Hello() {}\n",
		"lib/notes.txt":  "not Go, still read\n",
		"other/other.go": "package other\n",
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	}
	return root
}

// The toy module has no go.sum (no requirements): a missing go.sum is not an error.
func TestTrackReadsTheBuildClosure(t *testing.T) {
	root := writeModule(t)
	t.Chdir(root)
	require.NoError(t, Track("./prog"))
}

func TestTrackFailsOnAnUnreadableInput(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("mode 000 does not stop reads on Windows or for root; the unreadable-file case cannot be built")
	}
	root := writeModule(t)
	locked := filepath.Join(root, "lib", "notes.txt")
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	t.Chdir(root)
	require.Error(t, Track("./prog"))
}

// The module's go.sum is a tracked input: an unreadable one fails Track, which
// shows Track reads it (the toy module has no requirements, so go list itself
// does not need it).
func TestTrackReadsTheModuleGoSum(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("mode 000 does not stop reads on Windows or for root; the unreadable-file case cannot be built")
	}
	root := writeModule(t)
	gosum := filepath.Join(root, "go.sum")
	require.NoError(t, os.WriteFile(gosum, nil, 0o000))
	t.Cleanup(func() { _ = os.Chmod(gosum, 0o600) })
	t.Chdir(root)
	err := Track("./prog")
	require.Error(t, err)
	require.Contains(t, err.Error(), "go.sum")
}

func TestTrackFailsWhenThePackageDoesNotExist(t *testing.T) {
	root := writeModule(t)
	t.Chdir(root)
	require.Error(t, Track("./missing"))
}

func TestTrackRequiresAPackage(t *testing.T) {
	require.Error(t, Track())
}
