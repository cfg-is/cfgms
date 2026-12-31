// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Package database implements business.StewardTagStore using PostgreSQL: the
// operator-assigned steward tags shared by every controller node (Issue #7477).
package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Compile-time assertion.
var _ business.StewardTagStore = (*DatabaseStewardTagStore)(nil)

// stewardTagSchemaLockID is the advisory lock ID unique to the steward tag schema.
const stewardTagSchemaLockID = 71934868

// DatabaseStewardTagStore implements business.StewardTagStore using PostgreSQL. A write
// holds the row lock of the entry from its read to its commit, so writers on every node
// take turns.
type DatabaseStewardTagStore struct {
	db *sql.DB
}

// NewDatabaseStewardTagStore creates the store on the shared connection pool db
// (owned by DatabaseProvider; ADR-031 Decision 6) and ensures its tables exist.
func NewDatabaseStewardTagStore(db *sql.DB, _ map[string]interface{}) (*DatabaseStewardTagStore, error) {
	if err := createSchemaUnderAdvisoryLock(context.Background(), db, stewardTagSchemaLockID, "steward tag",
		NewDatabaseSchemas().CreateStewardTagTables); err != nil {
		return nil, err
	}
	return &DatabaseStewardTagStore{db: db}, nil
}

const stewardTagColumns = `steward_id, tags, changed_at`

// decodeStewardTags reads a stored JSON array. The result is nil only with an error.
func decodeStewardTags(raw []byte) ([]string, error) {
	var tags []string
	if err := json.Unmarshal(raw, &tags); err != nil {
		return nil, fmt.Errorf("database: failed to decode steward tags: %w", err)
	}
	return nonNilStrings(tags), nil
}

// scanStewardTagEntry reads a row. decodeErr says that the row was read and its list cannot
// be decoded; entry is then marked Unreadable.
func scanStewardTagEntry(row rowScanner) (entry business.StewardTagEntry, decodeErr, err error) {
	var raw []byte
	if err := row.Scan(&entry.StewardID, &raw, &entry.ChangedAt); err != nil {
		return business.StewardTagEntry{}, nil, err
	}
	entry.Tags, decodeErr = decodeStewardTags(raw)
	entry.Unreadable = decodeErr != nil
	return entry, decodeErr, nil
}

// GetStewardTags implements business.StewardTagStore.
func (s *DatabaseStewardTagStore) GetStewardTags(ctx context.Context, stewardID string) (*business.StewardTagEntry, error) {
	entry, decodeErr, err := scanStewardTagEntry(s.db.QueryRowContext(ctx,
		`SELECT `+stewardTagColumns+` FROM cfgms_steward_tags WHERE steward_id = $1`, stewardID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err = errors.Join(err, decodeErr); err != nil {
		return nil, fmt.Errorf("database: failed to get steward tags: %w", err)
	}
	return &entry, nil
}

// ListStewardTags implements business.StewardTagStore.
func (s *DatabaseStewardTagStore) ListStewardTags(ctx context.Context, stewardIDs []string) (map[string]business.StewardTagEntry, error) {
	if len(stewardIDs) == 0 {
		return map[string]business.StewardTagEntry{}, nil
	}
	return s.queryStewardTags(ctx,
		`SELECT `+stewardTagColumns+` FROM cfgms_steward_tags WHERE steward_id = ANY($1)`, pq.Array(stewardIDs))
}

func (s *DatabaseStewardTagStore) queryStewardTags(ctx context.Context, query string, args ...any) (map[string]business.StewardTagEntry, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("database: failed to list steward tags: %w", err)
	}
	defer func() { _ = rows.Close() }()
	entries := map[string]business.StewardTagEntry{}
	for rows.Next() {
		entry, _, err := scanStewardTagEntry(rows)
		if err != nil {
			return nil, fmt.Errorf("database: failed to read steward tags: %w", err)
		}
		entries[entry.StewardID] = entry
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: failed to list steward tags: %w", err)
	}
	return entries, nil
}

// UpdateStewardTags implements business.StewardTagStore.
func (s *DatabaseStewardTagStore) UpdateStewardTags(ctx context.Context, stewardID string,
	change func(current []string) ([]string, error)) ([]string, error) {
	tx, err := s.beginStewardTagTx(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	stored, err := updateStewardTagsInTx(ctx, tx, stewardID, change)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("database: failed to commit steward tags: %w", err)
	}
	return stored, nil
}

// CarryOverStewardTags implements business.StewardTagStore. The insert of the source waits
// for another transaction that holds the same source, and inserts nothing when that one
// commits.
func (s *DatabaseStewardTagStore) CarryOverStewardTags(ctx context.Context, entry business.StewardTagCarryOver,
	merge func(current []string, exists bool) ([]string, error)) (bool, error) {
	tx, err := s.beginStewardTagTx(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		INSERT INTO cfgms_steward_tag_carryovers (source, steward_id, carried_at)
		VALUES ($1, $2, clock_timestamp())
		ON CONFLICT (source) DO NOTHING`, entry.Source, entry.StewardID)
	if err != nil {
		return false, fmt.Errorf("database: failed to record steward tag carry-over: %w", err)
	}
	recorded, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("database: failed to record steward tag carry-over: %w", err)
	}
	if recorded == 0 {
		return false, nil
	}
	if err := mergeStewardTagsInTx(ctx, tx, entry, merge); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("database: failed to commit steward tag carry-over: %w", err)
	}
	return true, nil
}

// CarriedOverStewardTagSources implements business.StewardTagStore.
func (s *DatabaseStewardTagStore) CarriedOverStewardTagSources(ctx context.Context, sources []string) (map[string]bool, error) {
	carried := map[string]bool{}
	if len(sources) == 0 {
		return carried, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT source FROM cfgms_steward_tag_carryovers WHERE source = ANY($1)`, pq.Array(sources))
	if err != nil {
		return nil, fmt.Errorf("database: failed to list carried-over steward tag sources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var source string
		if err := rows.Scan(&source); err != nil {
			return nil, fmt.Errorf("database: failed to read a carried-over steward tag source: %w", err)
		}
		carried[source] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: failed to list carried-over steward tag sources: %w", err)
	}
	return carried, nil
}

// DeleteStewardTags implements business.StewardTagStore.
func (s *DatabaseStewardTagStore) DeleteStewardTags(ctx context.Context, stewardID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM cfgms_steward_tags WHERE steward_id = $1`, stewardID); err != nil {
		return fmt.Errorf("database: failed to delete steward tags: %w", err)
	}
	return nil
}

// beginStewardTagTx starts a READ COMMITTED transaction: each statement sees what other
// writers committed before it, including while it waited for them.
func (s *DatabaseStewardTagStore) beginStewardTagTx(ctx context.Context) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("database: failed to begin steward tag tx: %w", err)
	}
	return tx, nil
}

// updateStewardTagsInTx locks the entry of stewardID, creating it empty when there is
// none, and stores what change returns. The caller commits, or rolls back on an error so
// that no empty entry stays.
func updateStewardTagsInTx(ctx context.Context, tx *sql.Tx, stewardID string,
	change func(current []string) ([]string, error)) ([]string, error) {
	current, _, err := lockStewardTags(ctx, tx, stewardID)
	if err != nil {
		return nil, err
	}
	next, err := change(current)
	if err != nil {
		return nil, err
	}
	next = nonNilStrings(next)
	return next, storeStewardTags(ctx, tx, stewardID, next, time.Time{})
}

// mergeStewardTagsInTx is updateStewardTagsInTx for a carry-over: a new entry gets the time
// of the entry it is carried over from, and an unchanged list is not written again.
func mergeStewardTagsInTx(ctx context.Context, tx *sql.Tx, entry business.StewardTagCarryOver,
	merge func(current []string, exists bool) ([]string, error)) error {
	current, exists, err := lockStewardTags(ctx, tx, entry.StewardID)
	if err != nil {
		return err
	}
	next, err := merge(slices.Clone(current), exists)
	if err != nil {
		return err
	}
	if !exists {
		return storeStewardTags(ctx, tx, entry.StewardID, nonNilStrings(next), entry.ChangedAt)
	}
	if slices.Equal(current, next) {
		return nil
	}
	return storeStewardTags(ctx, tx, entry.StewardID, nonNilStrings(next), time.Time{})
}

// storeStewardTags writes tags to the locked entry of stewardID with the time changedAt, or
// the time of the database clock when changedAt is zero.
func storeStewardTags(ctx context.Context, tx *sql.Tx, stewardID string, tags []string, changedAt time.Time) error {
	raw, err := json.Marshal(tags)
	if err != nil {
		return fmt.Errorf("database: failed to encode steward tags: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE cfgms_steward_tags SET tags = $2, changed_at = COALESCE($3, clock_timestamp()) WHERE steward_id = $1`,
		stewardID, raw, sql.NullTime{Time: changedAt, Valid: !changedAt.IsZero()}); err != nil {
		return fmt.Errorf("database: failed to store steward tags: %w", err)
	}
	return nil
}

// lockStewardTags returns the tags of stewardID with its row locked until tx ends, and
// whether the entry existed before this transaction. A delete can remove the row between
// the insert and the locking read; the read then finds nothing and both run again.
func lockStewardTags(ctx context.Context, tx *sql.Tx, stewardID string) ([]string, bool, error) {
	for {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO cfgms_steward_tags (steward_id, tags, changed_at)
			VALUES ($1, '[]', clock_timestamp())
			ON CONFLICT (steward_id) DO NOTHING`, stewardID)
		if err != nil {
			return nil, false, fmt.Errorf("database: failed to create steward tag entry: %w", err)
		}
		inserted, err := res.RowsAffected()
		if err != nil {
			return nil, false, fmt.Errorf("database: failed to create steward tag entry: %w", err)
		}
		var raw []byte
		err = tx.QueryRowContext(ctx,
			`SELECT tags FROM cfgms_steward_tags WHERE steward_id = $1 FOR UPDATE`, stewardID).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, false, fmt.Errorf("database: failed to lock steward tags: %w", err)
		}
		tags, err := decodeStewardTags(raw)
		if err != nil {
			return nil, false, err
		}
		return tags, inserted == 0, nil
	}
}
