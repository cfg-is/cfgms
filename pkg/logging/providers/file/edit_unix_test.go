// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package file

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

func TestEditStored_KeepsOwner(t *testing.T) {
	dir := t.TempDir()
	path := putFile(t, dir, storedName, oldLine+"\n")
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 12345, 12346
	} else if groups, err := os.Getgroups(); err == nil && len(groups) > 0 {
		gid = groups[len(groups)-1] // another group if the user has one
	}
	require.NoError(t, os.Chown(path, uid, gid))
	setAge(t, path, 2*closedFileAge)

	files := NewStoredFiles(&FileConfig{Directory: dir, FilePrefix: "test"})
	changed, err := files.EditStored((&wordEdit{}).edit())(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, changed)
	stat, ok := fileInfo(t, path).Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.EqualValues(t, uid, stat.Uid)
	assert.EqualValues(t, gid, stat.Gid)
}

// The edit puts a directory in the place of the temporary file, which makes the
// rename over the log file fail for every user. Windows does not allow the
// removal of the open temporary file.
func TestEditStored_FailedReplaceLeavesOriginal(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	path := putFile(t, dir, storedName, oldLine+"\n")
	info := fileInfo(t, path)
	words := &wordEdit{}
	edit := words.edit()
	entry := edit.Entry
	edit.Entry = func(e *interfaces.LogEntry) bool {
		temps, err := filepath.Glob(filepath.Join(dir, ".test-edit-*.tmp"))
		assert.NoError(t, err)
		for _, tmp := range temps {
			assert.NoError(t, os.Remove(tmp))
			assert.NoError(t, os.Mkdir(tmp, 0700))
		}
		return entry(e)
	}
	pass := p.EditStored(edit)
	changed, err := pass(context.Background())
	var linkErr *os.LinkError
	require.ErrorAs(t, err, &linkErr, "the rename is what fails")
	assert.Zero(t, changed)
	assert.EqualValues(t, 2, words.entries.Load())
	requireUntouched(t, path, info)
	requireNoTemp(t, dir)

	_, again := pass(context.Background())
	require.ErrorAs(t, again, &linkErr)
	assert.Equal(t, err.Error(), again.Error(), "the same failure has the same text")
}

func TestFileProvider_WritesTo_ThroughALink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(dir, link))
	assert.True(t, openProvider(t, dir, nil).WritesTo(&FileConfig{Directory: link, FilePrefix: "test"}))
}
