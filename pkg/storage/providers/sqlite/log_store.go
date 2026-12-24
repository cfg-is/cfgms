// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/logstore"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// Compile-time assertion.
var _ timeseries.LogStore = (*SQLiteLogStore)(nil)

// SQLiteLogStore is the SQLite-backed implementation of timeseries.LogStore. It owns
// a database file that holds nothing else: SQLite has one writer per file, and the
// logs of a fleet must not make the business data wait.
type SQLiteLogStore struct {
	*logstore.Store
	db *sql.DB
}

// Close closes the log database.
func (s *SQLiteLogStore) Close() error { return s.db.Close() }

// logDatabasePath returns where the logs live for the configured business database:
// next to it, with the ".db" of its name replaced by "-logs.db" ("/data/cfgms.db"
// gives "/data/cfgms-logs.db"). The query and the fragment of the path are kept, so
// both files are opened the same way; openDB ends the name of the file at the first
// "?" or "#" of a bare path too. A database in memory has its logs in memory.
func logDatabasePath(path string) string {
	if sqlitefile.IsMemoryDSN(path) {
		return ":memory:"
	}
	name, rest := path, ""
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		name, rest = path[:i], path[i:]
	}
	return strings.TrimSuffix(name, ".db") + "-logs.db" + rest
}

// logStoreSchema creates the tables of logstore. idx_steward_logs_identity finds a
// record that is sent twice; idx_steward_logs_time, which ends with the row id, is the
// order in which a steward's source is read (backwards) and pruned;
// idx_steward_logs_received finds the expired records of a steward.
var logStoreSchema = []string{
	`CREATE TABLE IF NOT EXISTS cfgms_steward_logs (
    id             INTEGER PRIMARY KEY,
    steward_id     TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    source         TEXT NOT NULL,
    kind           TEXT NOT NULL,
    epoch          TEXT,
    seq            INTEGER NOT NULL,
    time_us        INTEGER NOT NULL,
    received_us    INTEGER NOT NULL,
    level          TEXT NOT NULL,
    component      TEXT NOT NULL,
    message        TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    fields         TEXT NOT NULL,
    size           INTEGER NOT NULL
)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_steward_logs_identity
    ON cfgms_steward_logs(steward_id, source, kind, epoch, seq) WHERE epoch IS NOT NULL`,
	`CREATE INDEX IF NOT EXISTS idx_steward_logs_time ON cfgms_steward_logs(steward_id, source, time_us, seq)`,
	`CREATE INDEX IF NOT EXISTS idx_steward_logs_received ON cfgms_steward_logs(steward_id, received_us)`,
	`CREATE TABLE IF NOT EXISTS cfgms_steward_log_state (
    steward_id         TEXT NOT NULL,
    source             TEXT NOT NULL,
    through_us         INTEGER,
    removed_through_us INTEGER,
    entries            INTEGER NOT NULL DEFAULT 0,
    bytes              INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (steward_id, source)
)`,
}

// openLogStore opens the log database at path and creates its schema, closing the
// handle again when the schema cannot be created.
func openLogStore(ctx context.Context, path string, limits timeseries.LogLimits) (timeseries.LogStore, error) {
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	for _, statement := range logStoreSchema {
		if err := retryOnBusy(ctx, func() error {
			_, err := db.ExecContext(ctx, statement)
			return err
		}); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite: failed to create the steward log schema: %w", err)
		}
	}
	return &SQLiteLogStore{Store: logstore.New(db, logDialect(), limits), db: db}, nil
}

// logDialect is SQLite's side of logstore. A list is a JSON array.
func logDialect() logstore.Dialect {
	listed := func(placeholder string) string { return "json_each(" + placeholder + ") AS listed" }
	return logstore.Dialect{
		Name: "sqlite",
		Strings: func(values []string) any {
			if len(values) == 0 {
				return "[]"
			}
			encoded, _ := json.Marshal(values) // strings always encode
			return string(encoded)
		},
		Listed: listed,
		In: func(column, placeholder string) string {
			return column + " IN (SELECT listed.value FROM " + listed(placeholder) + ")"
		},
		Insert: insertLogRows,
		Retry:  retryOnBusy,
	}
}

// insertLogRows implements logstore.Dialect.Insert with one prepared statement.
func insertLogRows(ctx context.Context, tx *sql.Tx, stewardID, tenantID string, rows []logstore.Row) ([]logstore.Added, error) {
	insert, err := tx.PrepareContext(ctx, `
		INSERT INTO cfgms_steward_logs (steward_id, tenant_id, source, kind, epoch, seq, time_us, received_us,
			level, component, message, correlation_id, fields, size)
		VALUES (?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT DO NOTHING`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = insert.Close() }()
	var added []logstore.Added
	for _, r := range rows {
		result, err := insert.ExecContext(ctx, stewardID, tenantID, r.Source, r.Kind, r.Epoch, r.Seq, r.Time, r.Received,
			r.Level, r.Component, r.Message, r.CorrelationID, r.Fields, r.Size)
		if err != nil {
			return nil, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n == 1 {
			added = append(added, logstore.Added{Source: r.Source, Entries: 1, Bytes: r.Size})
		}
	}
	return added, nil
}
