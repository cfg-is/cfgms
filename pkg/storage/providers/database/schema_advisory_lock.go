// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"time"
)

// createSchemaUnderAdvisoryLock runs create on db while holding the store's
// session advisory lock lockID on a dedicated connection, so concurrent node
// startups create a store's tables and policies one at a time. name only labels
// errors.
func createSchemaUnderAdvisoryLock(ctx context.Context, db *sql.DB, lockID int64, name string,
	create func(context.Context, schemaExecutor) error) error {
	return createSchemaUnderAdvisoryLockThenOnline(ctx, db, lockID, 0, name, create, nil)
}

// createSchemaUnderAdvisoryLockThenOnline runs a store's schema in two phases,
// both under the store's schema lock lockID:
//
//  1. create runs while this call holds lockID, which is then released.
//  2. online, the phase in which a store issues its CREATE [UNIQUE] INDEX
//     CONCURRENTLY IF NOT EXISTS statements (each as its own ExecContext call,
//     never in a transaction), runs only on the node that obtains
//     pg_try_advisory_lock(onlineLockID). That node takes lockID again and holds
//     it for the build. A node that does not obtain onlineLockID returns nil
//     without running online: another node is building this store's indexes now,
//     and an index added this way is one the store does not depend on for
//     correctness.
//
// lockID is always taken by polling pg_try_advisory_lock (see pollSessionLock),
// never by a blocking pg_advisory_lock. A concurrent index build waits for every
// session that holds an older snapshot, and a session blocked in
// SELECT pg_advisory_lock holds one, so a blocked waiter would stall a build run
// under the lock it waits for. A polling waiter holds no snapshot between its
// tries, so the build can hold lockID, and holding it keeps every create phase of
// the store, with its DDL, out until the build ends.
//
// onlineLockID must differ from lockID: its try-lock picks the one node that
// runs the online phase. online receives db wrapped by lockSafe, so a valid
// existing index issues nothing. A nil online skips the phase. name only labels
// errors.
func createSchemaUnderAdvisoryLockThenOnline(ctx context.Context, db *sql.DB, lockID, onlineLockID int64, name string,
	create, online func(context.Context, schemaExecutor) error) error {
	if online != nil && onlineLockID == lockID {
		return fmt.Errorf("database: %s schema online phase must use a lock other than the schema lock", name)
	}
	if err := runCreatePhase(ctx, db, lockID, name, create); err != nil {
		return err
	}
	if online == nil {
		return nil
	}
	return runOnlinePhase(ctx, db, lockID, onlineLockID, name, online)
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
	if err := pollSessionLock(ctx, conn, lockID); err != nil {
		discardSession(conn)
		return fmt.Errorf("database: failed to acquire %s schema lock: %w", name, err)
	}
	defer unlockSession(ctx, conn, lockID)
	return create(ctx, db)
}

// runOnlinePhase runs online on db when this node obtains onlineLockID, holding
// onlineLockID and lockID on a dedicated connection for the whole phase. It
// returns nil without running online when another session holds onlineLockID.
func runOnlinePhase(ctx context.Context, db *sql.DB, lockID, onlineLockID int64, name string,
	online func(context.Context, schemaExecutor) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("database: failed to acquire %s schema online connection: %w", name, err)
	}
	defer func() { _ = conn.Close() }()
	obtained, err := trySessionLock(ctx, conn, onlineLockID)
	if err != nil {
		discardSession(conn)
		return fmt.Errorf("database: failed to try %s schema online lock: %w", name, err)
	}
	if !obtained {
		return nil
	}
	defer unlockSession(ctx, conn, onlineLockID)
	if err := pollSessionLock(ctx, conn, lockID); err != nil {
		discardSession(conn)
		return fmt.Errorf("database: failed to acquire %s schema lock for the online phase: %w", name, err)
	}
	defer unlockSession(ctx, conn, lockID)
	if err := online(ctx, lockSafe(db)); err != nil {
		return fmt.Errorf("database: failed to build %s schema online indexes: %w", name, err)
	}
	return nil
}

// schemaLockPollInterval is the sleep between two tries of a schema lock.
const schemaLockPollInterval = 50 * time.Millisecond

// pollSessionLock takes the session advisory lock lockID on conn by calling
// pg_try_advisory_lock every schemaLockPollInterval until it is obtained. It has
// no time limit and returns ctx's error once ctx ends. Between tries the session
// is idle and holds no snapshot, so it never holds back a concurrent index build.
func pollSessionLock(ctx context.Context, conn *sql.Conn, lockID int64) error {
	for {
		obtained, err := trySessionLock(ctx, conn, lockID)
		if err != nil {
			return err
		}
		if obtained {
			return nil
		}
		timer := time.NewTimer(schemaLockPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// trySessionLock tries the session advisory lock lockID on conn once, without
// waiting, and reports whether it was obtained.
func trySessionLock(ctx context.Context, conn *sql.Conn, lockID int64) (bool, error) {
	var obtained bool
	err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", lockID).Scan(&obtained)
	return obtained, err
}

// schemaUnlockTimeout bounds the release of a schema advisory lock.
const schemaUnlockTimeout = 10 * time.Second

// unlockSession releases the session advisory lock lockID held on conn. It
// ignores ctx's cancellation, which would fail the unlock while the connection
// stays usable, and bounds the release by schemaUnlockTimeout instead. When the
// release fails or reports that the lock was not held, the session is discarded
// so that it cannot go back to the pool still holding the lock.
func unlockSession(ctx context.Context, conn *sql.Conn, lockID int64) {
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), schemaUnlockTimeout)
	defer cancel()
	var released bool
	if err := conn.QueryRowContext(unlockCtx, "SELECT pg_advisory_unlock($1)", lockID).Scan(&released); err != nil || !released {
		discardSession(conn)
	}
}

// discardSession makes the pool close conn's session instead of reusing it, so
// any session advisory lock the session holds is released with it. It is used
// when acquiring or releasing a lock failed and whether the session holds the
// lock is unknown: a try-lock the server granted can still return a context
// error to the caller, and lib/pq does not always mark that connection bad.
func discardSession(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}
