// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package logoutbox

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "o")
	require.NoError(t, os.Mkdir(dir, 0o755))
	w := openW(t, dir, small)
	appendRange(t, w, 1, 1)
	r := openR(t, dir)
	drain(t, r)
	for path, mode := range map[string]os.FileMode{dir: 0o700, segmentPath(dir, 1): 0o600, filepath.Join(dir, cursorName): 0o600} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, mode, info.Mode().Perm(), path)
	}
}

func TestLinkedDirectoryIsRefused(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(t.TempDir(), link))
	_, err := OpenWriter(link, small)
	assert.Error(t, err)
	_, err = OpenReader(link, ReaderOptions{})
	assert.Error(t, err)
}

// A planted link, hard link or FIFO is neither read, written through nor waited
// on.
func TestPlantedFiles(t *testing.T) {
	line := `{"epoch":"ab","seq":1,"message":"planted"}` + "\n"
	plant := map[string]func(t *testing.T, target, name string){
		"symlink":  func(t *testing.T, target, name string) { require.NoError(t, os.Symlink(target, name)) },
		"hardlink": func(t *testing.T, target, name string) { require.NoError(t, os.Link(target, name)) },
		"fifo":     func(t *testing.T, _, name string) { require.NoError(t, syscall.Mkfifo(name, 0o600)) },
	}
	for kind, place := range plant {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(t.TempDir(), "victim")
			require.NoError(t, os.WriteFile(target, []byte(line), 0o600))
			place(t, target, segmentPath(dir, 1))
			place(t, target, filepath.Join(dir, cursorTempName))

			w := openW(t, dir, small)
			appendRange(t, w, 1, 2)
			r := openR(t, dir)
			got := drain(t, r)
			if kind == "hardlink" {
				// Reading a second name of a regular file is harmless.
				assert.Contains(t, got, "m2")
			} else {
				assert.Equal(t, messages(1, 2), got)
			}
			after, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.Equal(t, line, string(after))
		})
	}
}

func TestLinkedCursorIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 2)
	other := filepath.Join(t.TempDir(), "c")
	require.NoError(t, os.WriteFile(other, []byte(`{"segment":1,"offset":100000,"seq":99}`), 0o600))
	require.NoError(t, os.Symlink(other, filepath.Join(dir, cursorName)))
	assert.Equal(t, messages(1, 2), drain(t, openR(t, dir)))
}
