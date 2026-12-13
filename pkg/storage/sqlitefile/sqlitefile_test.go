//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"os"
	"path/filepath"
	"syscall"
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

// setUmask022 sets the process umask to 022 for the test, so a file SQLite
// creates itself gets 0644 and a missing owner-only pre-create shows.
func setUmask022(t *testing.T) {
	t.Helper()
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
}

func requireMode0600(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), path)
}

func TestOpen_ModeMemoryInDirectoryIsAFile(t *testing.T) {
	setUmask022(t)
	dir := filepath.Join(t.TempDir(), "mode=memory")
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "x.db")

	db, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.Exec("CREATE TABLE t (id INTEGER)")
	require.NoError(t, err)
	_, err = db.Exec("INSERT INTO t (id) VALUES (1)")
	require.NoError(t, err)

	assert.Equal(t, 0, db.Stats().MaxOpenConnections)
	requireMode0600(t, path)
}

func TestOpen_BarePathModeMemoryQueryIsAFile(t *testing.T) {
	setUmask022(t)
	path := filepath.Join(t.TempDir(), "q.db")

	db, err := Open(path + "?mode=memory")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.Exec("CREATE TABLE t (id INTEGER)")
	require.NoError(t, err)

	assert.Equal(t, 0, db.Stats().MaxOpenConnections)
	requireMode0600(t, path)
}

func TestPrepare_ModeMemoryOutsideQueryIsAFile(t *testing.T) {
	setUmask022(t)
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "mode=memory"), 0o700))
	for _, tc := range []struct{ name, dsn, want string }{
		{"directory", "file:" + filepath.Join(dir, "mode=memory", "u.db"), filepath.Join(dir, "mode=memory", "u.db")},
		{"xmode", "file:" + filepath.Join(dir, "v.db") + "?xmode=memory", filepath.Join(dir, "v.db")},
		{"memoryx", "file:" + filepath.Join(dir, "w.db") + "?mode=memoryx", filepath.Join(dir, "w.db")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, Prepare(tc.dsn))
			requireMode0600(t, tc.want)
		})
	}
}

func TestIsMemoryDSN_ReadsTheQueryAsSQLiteDoes(t *testing.T) {
	for dsn, want := range map[string]bool{
		"":                                       true,
		":memory:":                               true,
		"file::memory:":                          true,
		"file::memory:?cache=shared":             true,
		"file:mem1?mode=memory&cache=shared":     true,
		"file:/d/m.db?mode=memory":               true,
		"file:/d/m.db?cache=shared&mode=memory":  true,
		"file:/d/b.db?mode=rwc&mode=memory":      true,
		"file:/d/a.db?mode=memory&mode=rwc":      false,
		"file:/d/c.db#x?mode=memory":             false,
		"file:/d/e.db?cache=shared#&mode=memory": false,
		"file:/d/mode=memory/u.db":               false,
		"file:/d/v.db?xmode=memory":              false,
		"file:/d/w.db?mode=memoryx":              false,
		"file:/d/w.db?mode=Memory":               false,
		"/d/mode=memory/x.db":                    false,
		"/d/q.db?mode=memory":                    false,
		"/d/plain.db":                            false,
	} {
		assert.Equal(t, want, IsMemoryDSN(dsn), dsn)
	}
}

// TestOpen_ModeMemoryAsSQLiteReadsTheURI opens the edge forms with the real
// driver: the last mode= parameter wins, and a "?" after "#" is not a query.
func TestOpen_ModeMemoryAsSQLiteReadsTheURI(t *testing.T) {
	setUmask022(t)

	t.Run("last mode is rwc: a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a.db")
		db := openForTest(t, "file:"+path+"?mode=memory&mode=rwc")
		_, err := db.Exec("CREATE TABLE t (id INTEGER)")
		require.NoError(t, err)
		assert.Equal(t, 0, db.Stats().MaxOpenConnections)
		requireMode0600(t, path)
	})

	t.Run("last mode is memory: in memory", func(t *testing.T) {
		dir := t.TempDir()
		db := openForTest(t, "file:"+filepath.Join(dir, "b.db")+"?mode=rwc&mode=memory")
		_, err := db.Exec("CREATE TABLE t (id INTEGER)")
		require.NoError(t, err)
		assert.Equal(t, 1, db.Stats().MaxOpenConnections)
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries, "an in-memory target must not create a file")
	})

	// The mode check on c.db waits for fileName to cut a "file:" name at "#"
	// (#6725): until then Prepare pre-creates "c.db#x", not c.db.
	t.Run("mode after the fragment mark: a file", func(t *testing.T) {
		ctx := testCtx(t)
		dir := t.TempDir()
		db := openForTest(t, "file:"+filepath.Join(dir, "c.db")+"#x?mode=memory")
		// require, not assert: a pinned pool would block the second
		// connection below until the context times out.
		require.Equal(t, 0, db.Stats().MaxOpenConnections)
		_, err := db.ExecContext(ctx, "CREATE TABLE t (id INTEGER)")
		require.NoError(t, err)

		c1, err := db.Conn(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c1.Close() })
		c2, err := db.Conn(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c2.Close() })
		var n int
		require.NoError(t, c2.QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n))
		assert.Equal(t, 0, n)
		assert.FileExists(t, filepath.Join(dir, "c.db"))
	})
}
