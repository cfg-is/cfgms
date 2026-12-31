// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package tagstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// sqliteBackend keeps the tags of one controller node in a SQLite file.
type sqliteBackend struct {
	db     *sql.DB
	logger logging.Logger
}

// NewFromDSN opens a SQLite database at dsn through sqlitefile.Open and returns a
// Store: every pooled connection waits for a write lock, and an in-memory dsn is
// a single connection. Call Initialize before any other method, and Close when done.
func NewFromDSN(dsn string, logger logging.Logger) (*Store, error) {
	db, err := sqlitefile.Open(dsn)
	if err != nil {
		return nil, fmt.Errorf("tagstore: open sqlite %s: %w", dsn, err)
	}
	return &Store{backend: &sqliteBackend{db: db, logger: logger}, logger: logger}, nil
}

func (b *sqliteBackend) initialize(_ context.Context) error {
	_, err := b.db.Exec(`
CREATE TABLE IF NOT EXISTS steward_tags (
    steward_id  TEXT NOT NULL PRIMARY KEY,
    tags        TEXT NOT NULL DEFAULT '[]',
    updated_at  TEXT NOT NULL
)`)
	if err != nil {
		return fmt.Errorf("tagstore: create steward_tags table: %w", err)
	}
	return nil
}

func (b *sqliteBackend) close() error {
	if b.db != nil {
		return b.db.Close()
	}
	return nil
}

// sqlConn is what a read and a write use of the pool and of a connection in a
// transaction.
type sqlConn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (b *sqliteBackend) set(ctx context.Context, stewardID string, tags []string) error {
	return b.setOn(ctx, b.db, stewardID, tags)
}

// setOn writes validated tags through db.
func (b *sqliteBackend) setOn(ctx context.Context, db sqlConn, stewardID string, tags []string) error {
	encoded, err := marshalTags(tags)
	if err != nil {
		return fmt.Errorf("tagstore: marshal tags: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.ExecContext(ctx, `
INSERT INTO steward_tags (steward_id, tags, updated_at)
VALUES (?, ?, ?)
ON CONFLICT(steward_id) DO UPDATE SET tags = excluded.tags, updated_at = excluded.updated_at`,
		stewardID, encoded, now,
	)
	if err != nil {
		return fmt.Errorf("tagstore: set tags for %s: %w", logging.SanitizeLogValue(stewardID), err)
	}
	b.logger.Debug("Tags updated",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"count", len(tags))
	return nil
}

func (b *sqliteBackend) get(ctx context.Context, stewardID string) ([]string, error) {
	return getOn(ctx, b.db, stewardID)
}

func getOn(ctx context.Context, db sqlConn, stewardID string) ([]string, error) {
	row := db.QueryRowContext(ctx,
		`SELECT tags FROM steward_tags WHERE steward_id = ?`, stewardID)
	var encoded string
	if err := row.Scan(&encoded); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return []string{}, nil
		}
		return nil, fmt.Errorf("tagstore: get tags for %s: %w", logging.SanitizeLogValue(stewardID), err)
	}
	return unmarshalTags(encoded)
}

// update reads and writes in one transaction that takes the write lock before it reads.
func (b *sqliteBackend) update(ctx context.Context, stewardID string, fn func([]string) ([]string, error)) ([]string, error) {
	var updated []string
	err := sqlitefile.InImmediateTx(ctx, b.db, func(conn *sql.Conn) error {
		current, err := getOn(ctx, conn, stewardID)
		if err != nil {
			return fmt.Errorf("tagstore: update read for %s: %w", logging.SanitizeLogValue(stewardID), err)
		}
		if updated, err = fn(current); err != nil {
			return err
		}
		return b.setOn(ctx, conn, stewardID, updated)
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (b *sqliteBackend) delete(ctx context.Context, stewardID string) error {
	_, err := b.db.ExecContext(ctx,
		`DELETE FROM steward_tags WHERE steward_id = ?`, stewardID)
	if err != nil {
		return fmt.Errorf("tagstore: delete tags for %s: %w", logging.SanitizeLogValue(stewardID), err)
	}
	return nil
}

func (b *sqliteBackend) taggedFor(ctx context.Context, stewardIDs []string) (map[string]Tagged, error) {
	// The names go in one JSON parameter, so their number has no SQL limit.
	names, err := json.Marshal(stewardIDs)
	if err != nil {
		return nil, fmt.Errorf("tagstore: marshal steward IDs: %w", err)
	}
	rows, err := b.db.QueryContext(ctx,
		`SELECT steward_id, tags, updated_at FROM steward_tags
		 WHERE steward_id IN (SELECT value FROM json_each(?))`, string(names))
	if err != nil {
		return nil, fmt.Errorf("tagstore: get tagged: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := make(map[string]Tagged)
	for rows.Next() {
		var stewardID, encoded, updatedAt string
		if err := rows.Scan(&stewardID, &encoded, &updatedAt); err != nil {
			return nil, fmt.Errorf("tagstore: scan row: %w", err)
		}
		result[stewardID] = b.decodeTagged(stewardID, encoded, updatedAt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tagstore: iterate rows: %w", err)
	}
	return result, nil
}

func (b *sqliteBackend) decodeTagged(stewardID, encoded, updatedAt string) Tagged {
	tags, tagsErr := unmarshalTags(encoded)
	changedAt, timeErr := time.Parse(time.RFC3339Nano, updatedAt)
	if err := errors.Join(tagsErr, timeErr); err != nil {
		b.logger.Warn("TaggedFor: failed to decode a tag entry",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return Tagged{Tags: tags, Unreadable: true}
	}
	return Tagged{Tags: tags, ChangedAt: changedAt}
}
