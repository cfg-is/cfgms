// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockedDatabase returns a pool on a database with table t (one row, n = 1), and a
// connection of another pool that holds the write lock.
func lockedDatabase(t *testing.T) (db *sql.DB, holder *sql.Conn) {
	t.Helper()
	ctx := testCtx(t)
	path := filepath.Join(t.TempDir(), "locked.db")
	db = openForTest(t, path+"?_pragma=journal_mode(WAL)")
	_, err := db.ExecContext(ctx, `CREATE TABLE t (n INTEGER); INSERT INTO t VALUES (1)`)
	require.NoError(t, err)
	holder, err = openForTest(t, path).Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close() })
	_, err = holder.ExecContext(ctx, `BEGIN IMMEDIATE`)
	require.NoError(t, err)
	return db, holder
}

// addOne reads n and writes n + 1.
func addOne(ctx context.Context) func(conn *sql.Conn) error {
	return func(conn *sql.Conn) error {
		var n int
		if err := conn.QueryRowContext(ctx, `SELECT n FROM t`).Scan(&n); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, `UPDATE t SET n = ?`, n+1)
		return err
	}
}

// The transaction waits for the lock before it reads, so it builds on what the holder
// of the lock wrote.
func TestInImmediateTx_WaitsForTheLockBeforeItReads(t *testing.T) {
	ctx := testCtx(t)
	db, holder := lockedDatabase(t)
	done := make(chan error, 1)
	go func() { done <- InImmediateTx(ctx, db, addOne(ctx)) }()

	select {
	case err := <-done:
		t.Fatalf("the transaction did not wait for the lock: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	_, err := holder.ExecContext(ctx, `UPDATE t SET n = 10; COMMIT`)
	require.NoError(t, err)
	require.NoError(t, <-done)
	assert.Equal(t, 11, storedN(t, ctx, db))
}

func storedN(t *testing.T, ctx context.Context, db *sql.DB) (n int) {
	t.Helper()
	require.NoError(t, db.QueryRowContext(ctx, `SELECT n FROM t`).Scan(&n))
	return n
}

// The wait ends with the context, long before LockWait, and the connection goes back to
// the pool without a transaction.
func TestInImmediateTx_EndsAtTheDeadlineOfItsContext(t *testing.T) {
	ctx := testCtx(t)
	db, holder := lockedDatabase(t)
	db.SetMaxOpenConns(1)
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, InImmediateTx(short, db, addOne(short)), context.DeadlineExceeded)

	_, err := holder.ExecContext(ctx, `COMMIT`)
	require.NoError(t, err)
	require.NoError(t, InImmediateTx(ctx, db, addOne(ctx)))
	assert.Equal(t, 2, storedN(t, ctx, db))
}

func TestInImmediateTx_FailureLeavesNothing(t *testing.T) {
	ctx := testCtx(t)
	db, holder := lockedDatabase(t)
	_, err := holder.ExecContext(ctx, `COMMIT`)
	require.NoError(t, err)
	refused := errors.New("refused")
	require.ErrorIs(t, InImmediateTx(ctx, db, func(conn *sql.Conn) error {
		if err := addOne(ctx)(conn); err != nil {
			return err
		}
		return refused
	}), refused)
	assert.Equal(t, 1, storedN(t, ctx, db))
	_, err = holder.ExecContext(ctx, `BEGIN IMMEDIATE; ROLLBACK`)
	require.NoError(t, err, "the write lock is free")
}

// A context that ends during the commit does not make a stored change look failed.
func TestInImmediateTx_ResultIsThatOfTheCommit(t *testing.T) {
	ctx := testCtx(t)
	db := openForTest(t, filepath.Join(t.TempDir(), "commit.db")+"?_pragma=journal_mode(WAL)")
	_, err := db.ExecContext(ctx, `CREATE TABLE t (n INTEGER PRIMARY KEY, b BLOB)`)
	require.NoError(t, err)
	for n := range 100 {
		ending, end := context.WithCancel(ctx)
		err := InImmediateTx(ending, db, func(conn *sql.Conn) error {
			_, err := conn.ExecContext(ctx, `INSERT INTO t VALUES (?, zeroblob(2000000))`, n)
			time.AfterFunc(time.Duration(n)*20*time.Microsecond, end)
			return err
		})
		end()
		var stored int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM t WHERE n = ?`, n).Scan(&stored))
		require.Equal(t, err == nil, stored == 1, "the call returned %v", err)
	}
}
