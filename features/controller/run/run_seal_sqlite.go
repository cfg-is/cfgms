// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// SealedTextAllowed implements business.ScriptRunTextUpgradeStore: one controller owns the database.
func (s *RunStoreSQL) SealedTextAllowed(context.Context) (bool, error) { return true, nil }

// AllowSealedText implements business.ScriptRunTextUpgradeStore.
func (s *RunStoreSQL) AllowSealedText(context.Context) (bool, error) { return true, nil }

// ListUnsealedText implements business.ScriptRunTextUpgradeStore.
func (s *RunStoreSQL) ListUnsealedText(ctx context.Context, afterRunID string, limit int) ([]business.ScriptRunText, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT run_id, tenant_id, inline_content FROM script_runs
		WHERE run_id > ? AND inline_content <> '' AND substr(inline_content, 1, ?) <> ?
		ORDER BY run_id LIMIT ?`, afterRunID, len(business.SealedScriptRunTextPrefix), business.SealedScriptRunTextPrefix, limit)
	if err != nil {
		return nil, fmt.Errorf("run store: list command texts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var texts []business.ScriptRunText
	for rows.Next() {
		var t business.ScriptRunText
		if err := rows.Scan(&t.RunID, &t.TenantID, &t.Text); err != nil {
			return nil, fmt.Errorf("run store: scan command text: %w", err)
		}
		texts = append(texts, t)
	}
	return texts, rows.Err()
}

// ReplaceText implements business.ScriptRunTextUpgradeStore. It records in the
// same transaction that the database file has to be compacted.
func (s *RunStoreSQL) ReplaceText(ctx context.Context, runID, old, sealed string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("run store: replace command text: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE script_runs SET inline_content = ?
		WHERE run_id = ? AND inline_content = ?`, sealed, runID, old); err != nil {
		return fmt.Errorf("run store: replace command text: %w", err)
	}
	for _, statement := range []string{
		`INSERT INTO script_run_text_erase (id, compacted) VALUES (1, 0) ON CONFLICT (id) DO UPDATE SET compacted = 0`,
		`INSERT INTO script_run_text_replaced (id) VALUES (1) ON CONFLICT (id) DO NOTHING`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("run store: record that the database has to be compacted: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("run store: replace command text: %w", err)
	}
	return nil
}

const (
	// defaultCompactMaxBytes is the largest database file that eraseReplaced
	// compacts. SQLite cannot be stopped once it writes the compacted file back, and
	// it holds the write lock until it has: the other connections to the file fail
	// after 15 seconds of waiting (pkg/storage/sqlitefile), and at once in a deferred
	// transaction that has read before. A file of this size takes a small part of
	// that, also on a slow disk.
	defaultCompactMaxBytes = 64 << 20

	// eraseLockWaitMillis is how long eraseReplaced waits for a lock. Other writers
	// wait as long while the write-ahead log is emptied.
	eraseLockWaitMillis = 2000

	// The values of script_run_text_erase.compacted. The previous version of the
	// controller reads the column as a boolean, so it never holds another value. Every
	// replacement sets eraseDueAll, also that of a trigger configuration, which the
	// trigger store of the same file makes at any time (SQLiteTriggerStore.ReplaceConfig
	// in pkg/storage/providers/sqlite). It also adds the row of script_run_text_replaced,
	// which compact removes before it starts and looks for when it is done.
	eraseDueAll    = 0
	eraseCompacted = 1
)

// errReplacedMeanwhile means that a value was replaced while the file was compacted, so
// it has to be compacted again.
var errReplacedMeanwhile = errors.New("run store: another stored value was replaced while the database was compacted")

// eraseReplaced rewrites the database file without its free space, where SQLite
// keeps the bytes of overwritten texts, and empties the write-ahead log.
// script_run_text_erase says whether that is still to be done, so a restarted
// controller finishes it. A file larger than compactMaxBytes is left as it is,
// which is reported once per start.
func (s *RunStoreSQL) eraseReplaced(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("run store: erase replaced command texts: %w", err)
	}
	defer func() { _ = conn.Close() }()
	due, compacted, err := s.eraseDue(ctx, conn)
	if err != nil {
		return fmt.Errorf("run store: read whether the database has to be compacted: %w", err)
	}
	if !due {
		return nil
	}
	restore, err := setLockWait(ctx, conn, eraseLockWaitMillis)
	if err != nil {
		return fmt.Errorf("run store: set the lock wait: %w", err)
	}
	defer restore()
	if !compacted {
		if err := s.compact(ctx, conn); err != nil {
			return err
		}
	}
	if err := truncateWAL(ctx, conn); err != nil {
		return fmt.Errorf("run store: empty the write-ahead log: %w", err)
	}
	return moveErase(ctx, conn, `DELETE FROM script_run_text_erase WHERE compacted = ?`, eraseCompacted)
}

// moveErase runs a statement that changes script_run_text_erase from the state the
// caller left it in. It returns errReplacedMeanwhile when a replacement changed it since.
func moveErase(ctx context.Context, conn *sql.Conn, statement string, args ...any) error {
	res, err := conn.ExecContext(ctx, statement, args...)
	if err != nil {
		return fmt.Errorf("run store: record that the database is compacted: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("run store: record that the database is compacted: %w", err)
	}
	if n == 0 {
		return errReplacedMeanwhile
	}
	return nil
}

// eraseDue reports whether eraseReplaced has work left for this start, and whether
// the file is compacted and only the write-ahead log is left.
func (s *RunStoreSQL) eraseDue(ctx context.Context, conn *sql.Conn) (due, compacted bool, err error) {
	state := eraseDueAll
	err = conn.QueryRowContext(ctx, `SELECT compacted FROM script_run_text_erase`).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	compacted = state == eraseCompacted
	return err == nil && (compacted || !s.tooLargeToCompact), compacted, err
}

// setLockWait changes how long conn waits for a lock until restore is called.
func setLockWait(ctx context.Context, conn *sql.Conn, millis int) (restore func(), err error) {
	var before int
	if err := conn.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&before); err != nil {
		return nil, err
	}
	set := func(ctx context.Context, millis int) error {
		_, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA busy_timeout = %d`, millis))
		return err
	}
	return func() { _ = set(context.WithoutCancel(ctx), before) }, set(ctx, millis)
}

func (s *RunStoreSQL) compact(ctx context.Context, conn *sql.Conn) error {
	var size int64
	if err := conn.QueryRowContext(ctx,
		`SELECT page_count * page_size FROM pragma_page_count, pragma_page_size`).Scan(&size); err != nil {
		return fmt.Errorf("run store: read the size of the database: %w", err)
	}
	if size > s.compactMaxBytes {
		s.tooLargeToCompact = true
		return fmt.Errorf("run store: the command texts are encrypted, but at %d MiB the database file is too large "+
			"to be compacted while the controller runs; its free space may hold older bytes", size>>20)
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM script_run_text_replaced`); err != nil {
		return fmt.Errorf("run store: compact the database: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("run store: compact the database: %w", err)
	}
	return moveErase(ctx, conn, `UPDATE script_run_text_erase SET compacted = ?
		WHERE NOT EXISTS (SELECT 1 FROM script_run_text_replaced)`, eraseCompacted)
}

func truncateWAL(ctx context.Context, conn *sql.Conn) error {
	// The passive checkpoint moves the pages without holding up writers and leaves
	// the other one little to do.
	var busy, pages, moved int
	for _, mode := range []string{"PASSIVE", "TRUNCATE"} {
		if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(`+mode+`)`).Scan(&busy, &pages, &moved); err != nil {
			return err
		}
	}
	if busy != 0 {
		return errors.New("the database is in use")
	}
	return nil
}
