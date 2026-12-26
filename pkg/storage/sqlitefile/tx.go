// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"context"
	"database/sql"
	"time"
)

// InImmediateTx runs fn inside a BEGIN IMMEDIATE transaction on a dedicated connection
// and commits when fn returns nil; otherwise it rolls back. The write lock is taken
// before fn reads, so no other writer can commit between fn's read and its write, and
// a held lock is waited for (LockWait, or until ctx ends). A deferred transaction that
// has read fails at once when another connection holds the write lock. fn uses conn only:
// on an in-memory database it is the only connection of the pool.
func InImmediateTx(ctx context.Context, db *sql.DB, fn func(conn *sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	committed := false
	// Also after a BEGIN that failed: one that got the lock as ctx ended is reported as
	// failed, and the connection must not go back to the pool with the lock.
	defer func() {
		if !committed {
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, _ = conn.ExecContext(rollbackCtx, `ROLLBACK`)
		}
	}()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	if err := fn(conn); err != nil {
		return err
	}
	// Without the end of ctx: the driver reports a statement during which ctx ends as
	// failed, also a COMMIT that took effect.
	if _, err := conn.ExecContext(context.WithoutCancel(ctx), `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}
