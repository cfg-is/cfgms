// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SQLite deletes a temporary file once it is open, so the open file of this process
// names the directory that SQLite chose.
func TestTempDir_IsWhereSQLitePutsItsFiles(t *testing.T) {
	ctx := testCtx(t)
	conn, err := openForTest(t, filepath.Join(t.TempDir(), "main.db")).Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.ExecContext(ctx, `ATTACH '' AS scratch; CREATE TABLE scratch.t (v BLOB);
		INSERT INTO scratch.t VALUES (zeroblob(8 << 20))`) // more than its cache holds
	require.NoError(t, err)

	files, err := filepath.Glob("/proc/self/fd/*")
	require.NoError(t, err)
	var dirs []string
	for _, file := range files {
		if target, err := os.Readlink(file); err == nil && strings.HasSuffix(target, " (deleted)") {
			dirs = append(dirs, filepath.Dir(target))
		}
	}
	require.NotEmpty(t, dirs, "SQLite has no temporary file open")
	want, err := filepath.EvalSymlinks(TempDir())
	require.NoError(t, err)
	assert.Contains(t, dirs, want)
}

func TestTempDir_SkipsWhatIsNotAWritableDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SQLITE_TMPDIR", filepath.Join(dir, "missing"))
	t.Setenv("TMPDIR", dir)
	assert.Equal(t, dir, TempDir())
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	t.Setenv("SQLITE_TMPDIR", file)
	assert.Equal(t, dir, TempDir())
}
