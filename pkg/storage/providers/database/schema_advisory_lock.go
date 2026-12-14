// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"errors"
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
// connection before it returns. create receives db wrapped in a createPhaseDB,
// which refuses any CONCURRENTLY statement.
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
	return create(ctx, &createPhaseDB{schemaExecutor: db, name: name})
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
