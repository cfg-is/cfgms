// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// createSchemaUnderAdvisoryLock runs create on db while holding the session
// advisory lock lockID on a dedicated connection, so concurrent node startups
// create a store's tables and policies one at a time. name only labels errors.
func createSchemaUnderAdvisoryLock(ctx context.Context, db *sql.DB, lockID int64, name string,
	create func(context.Context, schemaExecutor) error) error {
	return createSchemaUnderAdvisoryLockThenOnline(ctx, db, lockID, 0, name, create, nil)
}

// createSchemaUnderAdvisoryLockThenOnline runs create exactly as
// createSchemaUnderAdvisoryLock does, releases that lock, and then runs online:
// the phase in which a store issues its CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT
// EXISTS statements, each as its own ExecContext call and never in a transaction.
//
// A concurrent index build waits for every session that holds an older snapshot,
// and a session blocked in SELECT pg_advisory_lock holds one. A build issued while
// the create lock is held therefore never returns when another node is waiting on
// that lock, and the holder releases it only after the build returns. So online
// runs only after the create lock is released, and under pg_try_advisory_lock on
// onlineLockID, which never waits: when another node holds it, that node is
// running this store's online phase now, and this call returns nil without
// running online. The index is an online addition the store does not depend on
// for correctness, so returning while another node still builds it is safe.
// onlineLockID must differ from lockID, or a node blocked on the create lock would
// be waiting on a lock held during the build. online receives db wrapped by
// lockSafe, so a valid existing index issues nothing. A nil online skips the
// phase. name only labels errors.
func createSchemaUnderAdvisoryLockThenOnline(ctx context.Context, db *sql.DB, lockID, onlineLockID int64, name string,
	create, online func(context.Context, schemaExecutor) error) error {
	if online != nil && onlineLockID == lockID {
		return fmt.Errorf("database: %s schema online phase must use a lock other than the create lock", name)
	}
	if err := runCreatePhase(ctx, db, lockID, name, create); err != nil {
		return err
	}
	if online == nil {
		return nil
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("database: failed to acquire %s schema online connection: %w", name, err)
	}
	defer func() { _ = conn.Close() }()
	var obtained bool
	if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", onlineLockID).Scan(&obtained); err != nil {
		return fmt.Errorf("database: failed to try %s schema online lock: %w", name, err)
	}
	if !obtained {
		return nil
	}
	defer unlockSession(ctx, conn, onlineLockID)
	if err := online(ctx, lockSafe(db)); err != nil {
		return fmt.Errorf("database: failed to build %s schema online indexes: %w", name, err)
	}
	return nil
}

// runCreatePhase runs create on db while holding the session advisory lock
// lockID on a dedicated connection, and releases the lock and closes that
// connection before it returns.
func runCreatePhase(ctx context.Context, db *sql.DB, lockID int64, name string,
	create func(context.Context, schemaExecutor) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("database: failed to acquire %s schema connection: %w", name, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return fmt.Errorf("database: failed to acquire %s schema lock: %w", name, err)
	}
	defer unlockSession(ctx, conn, lockID)
	return create(ctx, db)
}

// schemaUnlockTimeout bounds the release of a schema advisory lock.
const schemaUnlockTimeout = 10 * time.Second

// unlockSession releases the session advisory lock lockID held on conn. It
// ignores ctx's cancellation, which would fail the unlock while the connection
// stays usable and goes back to the pool still holding the lock, and bounds the
// release by schemaUnlockTimeout instead. A statement that lib/pq cancels marks
// its connection bad, so the pool discards it and closing the session releases
// the lock.
func unlockSession(ctx context.Context, conn *sql.Conn, lockID int64) {
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), schemaUnlockTimeout)
	defer cancel()
	_, _ = conn.ExecContext(unlockCtx, "SELECT pg_advisory_unlock($1)", lockID)
}
