//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrepare_NewFileOwnerOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "new.db")
	require.NoError(t, Prepare(p))
	fi, err := os.Stat(p)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}

func TestPrepare_ExistingFileKeepsMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "old.db")
	require.NoError(t, os.WriteFile(p, []byte("x"), 0o644))
	require.NoError(t, os.Chmod(p, 0o644))
	require.NoError(t, Prepare(p))
	fi, err := os.Stat(p)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), fi.Mode().Perm())
	b, _ := os.ReadFile(p)
	assert.Equal(t, "x", string(b))
}

func TestPrepare_MemoryCreatesNoFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, dsn := range []string{
		"", ":memory:", "file::memory:?cache=shared",
		"file:mem1?mode=memory&cache=shared", "file:" + filepath.Join(dir, "m.db") + "?mode=memory",
	} {
		require.NoError(t, Prepare(dsn), dsn)
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestPrepare_DSNResolution(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"file-prefix": "file:" + filepath.Join(dir, "a.db"),
		"file-triple": "file://" + filepath.Join(dir, "b.db") + "?x=y",
		"query":       filepath.Join(dir, "c.db") + "?_pragma=busy_timeout(1)",
	}
	want := map[string]string{
		"file-prefix": filepath.Join(dir, "a.db"),
		"file-triple": filepath.Join(dir, "b.db"),
		"query":       filepath.Join(dir, "c.db"),
	}
	for name, dsn := range cases {
		require.NoError(t, Prepare(dsn), name)
		fi, err := os.Stat(want[name])
		require.NoError(t, err, name)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), name)
	}
}

func TestPrepare_MissingDirectoryErrors(t *testing.T) {
	assert.Error(t, Prepare(filepath.Join(t.TempDir(), "nodir", "x.db")))
}

func TestOpen_CreatesOwnerOnlyAndUsable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "open.db")
	db, err := Open(p)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec("CREATE TABLE t (id INTEGER)")
	require.NoError(t, err)
	fi, err := os.Stat(p)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}

func TestOpen_PrepareFailureIsReturned(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "missing-dir", "x.db"))
	require.Error(t, err)
	assert.Nil(t, db)
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestOpen_FileURINameMatchesSQLite(t *testing.T) {
	dir := t.TempDir()
	db, err := Open("file:" + dir + "/a%41b#c.db")
	require.NoError(t, err)
	_, err = db.Exec("CREATE TABLE t (id INTEGER)")
	require.NoError(t, err)
	_, err = db.Exec("INSERT INTO t (id) VALUES (1)")
	require.NoError(t, err)
	require.NoError(t, db.Close())

	assert.Equal(t, []string{"aAb"}, dirEntries(t, dir))
	fi, err := os.Stat(filepath.Join(dir, "aAb"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}

func TestPrepare_FileURIResolution(t *testing.T) {
	cases := []struct {
		name string
		dsn  func(dir string) string
		want string
	}{
		{"percent-escape", func(d string) string { return "file:" + d + "/x%41y.db" }, "xAy.db"},
		{"fragment", func(d string) string { return "file:" + d + "/h.db#frag" }, "h.db"},
		{"fragment-before-query", func(d string) string { return "file:" + d + "/q.db#f?x=y" }, "q.db"},
		{"stray-percent", func(d string) string { return "file:" + d + "/p%2.db" }, "p%2.db"},
		{"escaped-question-mark", func(d string) string { return "file:" + d + "/e%3Fq.db?mode=rwc" }, "e?q.db"},
		{"localhost-authority", func(d string) string { return "file://localhost" + d + "/l.db" }, "l.db"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, Prepare(tc.dsn(dir)))
			assert.Equal(t, []string{tc.want}, dirEntries(t, dir))
			fi, err := os.Stat(filepath.Join(dir, tc.want))
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

			// SQLite itself opens the file Prepare created.
			db, err := sql.Open("sqlite", tc.dsn(dir))
			require.NoError(t, err)
			_, err = db.Exec("CREATE TABLE t (id INTEGER)")
			require.NoError(t, err)
			require.NoError(t, db.Close())
			assert.Equal(t, []string{tc.want}, dirEntries(t, dir))
		})
	}
}

func TestPrepare_FileURIRefused(t *testing.T) {
	cases := map[string]func(dir string) string{
		"other-authority": func(d string) string { return "file://otherhost" + d + "/o.db" },
		"nul-escape":      func(d string) string { return "file:" + d + "/n%00x.db" },
	}
	for name, dsn := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.Error(t, Prepare(dsn(dir)))
			assert.Empty(t, dirEntries(t, dir))
		})
	}
}

func TestPrepareAndOpen_BarePathOpensNameAsWritten(t *testing.T) {
	dir := t.TempDir()
	db, err := PrepareAndOpen(dir + "/b%41r#z.db")
	require.NoError(t, err)
	_, err = db.Exec("CREATE TABLE t (id INTEGER)")
	require.NoError(t, err)
	require.NoError(t, db.Close())

	assert.Equal(t, []string{"b%41r#z.db"}, dirEntries(t, dir))
	fi, err := os.Stat(filepath.Join(dir, "b%41r#z.db"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}
