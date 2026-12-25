// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func pragmaInt(t *testing.T, ctx context.Context, q rowQuerier, pragma string) int {
	t.Helper()
	var v int
	require.NoError(t, q.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&v))
	return v
}

func openForTest(t *testing.T, dsnOrPath string) *sql.DB {
	t.Helper()
	db, err := Open(dsnOrPath)
	require.NoError(t, err)
	require.NotNil(t, db)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestOpen_InMemoryPinnedToOneConnection(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	for _, dsn := range []string{"", ":memory:", "file::memory:", "file:open-test?mode=memory"} {
		t.Run(dsn, func(t *testing.T) {
			ctx := testCtx(t)
			db := openForTest(t, dsn)

			assert.Equal(t, 1, db.Stats().MaxOpenConnections)
			assert.Equal(t, int(LockWait.Milliseconds()), pragmaInt(t, ctx, db, "busy_timeout"))

			_, err := db.ExecContext(ctx, "CREATE TABLE t (v TEXT)")
			require.NoError(t, err)
			_, err = db.ExecContext(ctx, "INSERT INTO t (v) VALUES ('kept')")
			require.NoError(t, err)
			var v string
			require.NoError(t, db.QueryRowContext(ctx, "SELECT v FROM t").Scan(&v))
			assert.Equal(t, "kept", v)
		})
	}

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "an in-memory target must not create a file")
}

func TestOpen_FileDSNSetsLockWaitOnEveryConnection(t *testing.T) {
	for name, form := range map[string]func(string) string{
		"bare path":      func(p string) string { return p },
		"file URI":       func(p string) string { return "file:" + p },
		"file URI+query": func(p string) string { return "file:" + p + "?cache=private" },
	} {
		t.Run(name, func(t *testing.T) {
			ctx := testCtx(t)
			path := filepath.Join(t.TempDir(), "pool.db")
			db := openForTest(t, form(path))

			conns := make([]*sql.Conn, 0, 4)
			t.Cleanup(func() {
				for _, c := range conns {
					_ = c.Close()
				}
			})
			for range 4 {
				c, err := db.Conn(ctx)
				require.NoError(t, err)
				conns = append(conns, c)
			}
			for i, c := range conns {
				assert.Equal(t, int(LockWait.Milliseconds()), pragmaInt(t, ctx, c, "busy_timeout"), "connection %d", i)
			}
			assert.Equal(t, 0, db.Stats().MaxOpenConnections)
			assert.FileExists(t, path)
		})
	}
}

func TestOpen_BarePathWithQueryKeepsItsQuery(t *testing.T) {
	ctx := testCtx(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "query.db")
	db := openForTest(t, path+"?_pragma=foreign_keys(1)")

	assert.Equal(t, int(LockWait.Milliseconds()), pragmaInt(t, ctx, db, "busy_timeout"))
	assert.Equal(t, 1, pragmaInt(t, ctx, db, "foreign_keys"))
	assert.FileExists(t, path)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), "?")
	}
}

func TestOpen_BarePathIsNotReadAsURI(t *testing.T) {
	ctx := testCtx(t)
	dir := t.TempDir()
	const name = "a%41b#c.db"
	db := openForTest(t, filepath.Join(dir, name))

	_, err := db.ExecContext(ctx, "CREATE TABLE t (v TEXT)")
	require.NoError(t, err)
	assert.Equal(t, int(LockWait.Milliseconds()), pragmaInt(t, ctx, db, "busy_timeout"))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{name}, names, "the database must be the file Prepare created")
}

func TestOpen_PingFailureIsReturned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vfs.db")
	db, err := Open("file:" + path + "?vfs=no-such-vfs")
	if db != nil {
		t.Cleanup(func() { _ = db.Close() })
	}
	require.Error(t, err)
	assert.Nil(t, db)
	assert.FileExists(t, path, "Prepare must have run before the failing connection")
}
