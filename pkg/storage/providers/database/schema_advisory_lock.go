// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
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
//
// Each phase holds one connection of db for its locks while create or online run
// their statements on other connections of db, so db must allow at least two open
// connections; with one, the phase waits for a connection it holds itself.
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
// connection before it returns. create receives db wrapped in a createPhaseDB,
// which refuses any CONCURRENTLY statement.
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
	return create(ctx, &createPhaseDB{schemaExecutor: db, name: name})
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

// errConcurrentlyInCreatePhase is the error a create phase gets when it issues
// a CONCURRENTLY statement.
var errConcurrentlyInCreatePhase = errors.New("CONCURRENTLY statement refused in a schema create phase")

// createPhaseDB is the executor runCreatePhase hands to a store's create
// function. A concurrent index build (CREATE [UNIQUE] INDEX CONCURRENTLY, DROP
// INDEX CONCURRENTLY, REINDEX ... CONCURRENTLY, REFRESH MATERIALIZED VIEW
// CONCURRENTLY) issued while the create lock is held never returns when another
// node waits on that lock, so ExecContext and QueryContext refuse any query in
// which the keyword CONCURRENTLY appears as SQL text, with or without
// arguments, and issue nothing for it: a multi-statement query is refused as a
// whole. The keyword inside a comment, a string literal, a quoted identifier or
// a dollar-quoted body is not SQL text and passes. QueryRowContext passes every
// query through unchecked: a *sql.Row cannot carry an error made outside
// database/sql, and the create phases use it for catalog reads only.
//
// lockSafe keeps a createPhaseDB outermost, so the refusal never depends on what
// the catalog holds. name labels the error.
type createPhaseDB struct {
	schemaExecutor
	name string
}

// ExecContext refuses a CONCURRENTLY query and otherwise passes it through.
func (c *createPhaseDB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if err := c.refuse(query); err != nil {
		return nil, err
	}
	return c.schemaExecutor.ExecContext(ctx, query, args...)
}

// QueryContext refuses a CONCURRENTLY query and otherwise passes it through.
func (c *createPhaseDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if err := c.refuse(query); err != nil {
		return nil, err
	}
	return c.schemaExecutor.QueryContext(ctx, query, args...)
}

// refuse returns an error wrapping errConcurrentlyInCreatePhase when query holds
// the keyword CONCURRENTLY as SQL text. The error carries no statement text.
func (c *createPhaseDB) refuse(query string) error {
	if !hasConcurrentlyKeyword(query) {
		return nil
	}
	return fmt.Errorf("database: %s schema create phase refused a CONCURRENTLY statement; "+
		"issue it in the online phase of createSchemaUnderAdvisoryLockThenOnline: %w",
		c.name, errConcurrentlyInCreatePhase)
}

// hasConcurrentlyKeyword reports whether query holds the keyword CONCURRENTLY
// outside comments, string literals, quoted identifiers and dollar-quoted
// bodies. Each stretch of SQL text between such regions is searched on its own;
// a region boundary separates words as whitespace does.
func hasConcurrentlyKeyword(query string) bool {
	start := 0
	for i := 0; i < len(query); {
		end, ok := skipSQLRegion(query, i)
		if !ok {
			i++
			continue
		}
		if containsConcurrentlyWord(query[start:i]) {
			return true
		}
		start, i = end, end
	}
	return containsConcurrentlyWord(query[start:])
}

// concurrentlyKeyword is the keyword the create-phase guard refuses, in the
// lower case containsConcurrentlyWord compares against.
const concurrentlyKeyword = "concurrently"

// containsConcurrentlyWord reports whether text holds CONCURRENTLY, in any ASCII
// case, as a whole word: the bytes on either side are not identifier bytes as
// Postgres lexes them (letters, digits, _, $ and any non-ASCII byte), so a name
// such as concurrently_note or a$concurrently is not the keyword.
func containsConcurrentlyWord(text string) bool {
	n := len(concurrentlyKeyword)
	for i := 0; i+n <= len(text); i++ {
		if !asciiEqualFoldLower(text[i:i+n], concurrentlyKeyword) {
			continue
		}
		if (i == 0 || !isIdentByte(text[i-1])) && (i+n == len(text) || !isIdentByte(text[i+n])) {
			return true
		}
	}
	return false
}

// asciiEqualFoldLower reports whether s equals lower, a lower-case ASCII word,
// when ASCII letters of s are folded to lower case. Postgres folds keywords in
// ASCII only.
func asciiEqualFoldLower(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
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
