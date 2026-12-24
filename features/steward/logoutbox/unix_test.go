// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package logoutbox

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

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
			place(t, target, filepath.Join(dir, tempName))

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

// Files and directories of another user are refused: that user could change them
// at any time.
func TestForeignOwnerIsRefused(t *testing.T) {
	file, dir := "/etc/passwd", "/etc" // of root
	if os.Geteuid() == 0 {
		dir = t.TempDir()
		file = filepath.Join(dir, "f")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		require.NoError(t, os.Chown(file, 1, 1))
		require.NoError(t, os.Chown(dir, 1, 1))
	}
	_, _, err := openFile(file, openRead)
	assert.ErrorIs(t, err, errUnsafeFile)
	assert.ErrorContains(t, prepareDir(dir), "belongs to another user")
	_, err = OpenReader(dir, ReaderOptions{ReadOnly: true})
	assert.ErrorContains(t, err, "belongs to another user")
}

// What was read before an error is returned beside it. Root can read any file, so
// for root there is no error and nothing is missing.
func TestNextReturnsWhatItReadBeforeAnError(t *testing.T) {
	dir := t.TempDir()
	w, r := openW(t, dir, small), openR(t, dir)
	n := 0
	for len(segments(t, dir)) < 2 {
		n++
		appendRange(t, w, n, n)
	}
	require.NoError(t, os.Chmod(segments(t, dir)[1], 0))
	items, err := next(r, 100)
	var got []string
	for _, it := range items {
		got = append(got, label(it))
	}
	if os.Geteuid() == 0 {
		require.NoError(t, err)
		assert.Equal(t, messages(1, n), got)
		return
	}
	require.ErrorIs(t, err, os.ErrPermission)
	assert.Equal(t, messages(1, n-1), got)
}

// limitFileSize makes every write beyond n bytes of a file fail, the one that
// crosses n after a part of it, until the returned function is called.
func limitFileSize(t *testing.T, n uint64) (restore func()) {
	t.Helper()
	var old syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old))
	low := old
	low.Cur = n
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &low))
	return func() { require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)) }
}

// A write that fails half way is one lost entry, and stays one when more follow.
func TestPartialWriteIsOneLoss(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 2)
	restore := limitFileSize(t, uint64(dirSize(t, dir)-dropsBytes+40))
	err := w.Append(entry(3))
	restore()
	require.ErrorIs(t, err, ErrDropped)
	require.NoError(t, w.Close())

	w = openW(t, dir, small)
	r := openR(t, dir)
	assert.Equal(t, []string{"m1", "m2", "gap:1"}, drain(t, r))
	appendRange(t, w, 4, 4)
	assert.Equal(t, []string{"m4"}, drain(t, r))
}

// Files deleted under a running steward: nothing says that the log is complete,
// what is logged next is stored again, and what is missing is a gap.
func TestStoreDeletedWhileInUse(t *testing.T) {
	for name, all := range map[string]bool{"directory": true, "segment": false} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "o")
			w, r := openW(t, dir, small), openR(t, dir)
			require.NoError(t, r.Bind("a"))
			appendRange(t, w, 1, 3)
			items, err := next(r, 1)
			require.NoError(t, err)
			require.NoError(t, r.Commit(items[0]))
			gone := segments(t, dir)[0]
			if all {
				gone = dir
			}
			require.NoError(t, os.RemoveAll(gone))
			_, err = r.Next(5)
			require.Error(t, err)

			w.checked = w.checked.Add(-time.Second)
			appendRange(t, w, 4, 5)
			items, err = next(r, 5)
			require.NoError(t, err)
			require.Len(t, items, 3)
			assert.Equal(t, uint64(2), items[0].Gap.Count)
			assert.Equal(t, entry(1).Time, items[0].Gap.From)
			assert.Equal(t, "m5", label(items[2]))
			require.NoError(t, r.Commit(items[2]))
			assert.LessOrEqual(t, dirSize(t, dir), small.MaxBytes)

			r = openR(t, dir)
			require.NoError(t, r.Bind("a"))
			assert.Empty(t, drain(t, r), "cursor and owner are there again")
			assert.FileExists(t, filepath.Join(dir, ownerName))
		})
	}
}
