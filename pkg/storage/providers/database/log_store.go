// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/logstore"
)

// Compile-time assertion.
var _ timeseries.LogStore = (*DatabaseLogStore)(nil)

// logSchemaLockID is the advisory lock ID unique to the steward log schema; it
// serialises concurrent node startups creating the tables and their policies.
const logSchemaLockID = 71934868

// DatabaseLogStore implements timeseries.LogStore using PostgreSQL (Epic #7443). The
// entries have row-level tenant isolation: each write names the tenant of its rows in
// the transaction, one tenant after the other, and reads run without a tenant, which
// the read policy permits (LogQuery.TenantIDs is the caller's filter).
type DatabaseLogStore struct {
	*logstore.Store
}

// NewDatabaseLogStore creates the store on the shared connection pool db (owned by
// DatabaseProvider; ADR-031 Decision 6), with the limits that config carries, and
// ensures its tables exist.
func NewDatabaseLogStore(db *sql.DB, config map[string]interface{}) (*DatabaseLogStore, error) {
	limits, err := timeseries.LogLimitsFromConfig(config)
	if err != nil {
		return nil, fmt.Errorf("invalid log limits: %w", err)
	}
	if err := createSchemaUnderAdvisoryLock(context.Background(), db, logSchemaLockID, "steward log",
		NewDatabaseSchemas().CreateStewardLogTables); err != nil {
		return nil, err
	}
	return newLogStoreOn(db, limits), nil
}

// newLogStoreOn returns a store on db, whose tables must exist.
func newLogStoreOn(db *sql.DB, limits timeseries.LogLimits) *DatabaseLogStore {
	return &DatabaseLogStore{Store: logstore.New(db, logDialect(), limits)}
}

// Close is a no-op: the connection pool is owned and closed by DatabaseProvider
// (ADR-031 Decision 6).
func (s *DatabaseLogStore) Close() error { return nil }

// logDialect is PostgreSQL's side of logstore. A list is a text array.
func logDialect() logstore.Dialect {
	return logstore.Dialect{
		Name:      "database",
		ForUpdate: " FOR UPDATE",
		Strings: func(values []string) any {
			if values == nil {
				values = []string{} // nil would be NULL
			}
			return pq.Array(values)
		},
		Listed:    func(placeholder string) string { return "unnest(" + placeholder + "::text[]) AS listed(value)" },
		In:        func(column, placeholder string) string { return column + " = ANY(" + placeholder + "::text[])" },
		SetTenant: setTenantLocal,
		Insert:    insertLogRows,
	}
}

// logColumn is the array of one column of rows.
func logColumn[T any](rows []logstore.Row, column func(logstore.Row) T) any {
	values := make([]T, len(rows))
	for i, row := range rows {
		values[i] = column(row)
	}
	return pq.Array(values)
}

// logColumns are the parameters of insertLogRows after the first two.
func logColumns(rows []logstore.Row) []any {
	return []any{
		logColumn(rows, func(r logstore.Row) string { return r.Source }),
		logColumn(rows, func(r logstore.Row) string { return r.Kind }),
		logColumn(rows, func(r logstore.Row) string { return r.Epoch }),
		logColumn(rows, func(r logstore.Row) int64 { return r.Seq }),
		logColumn(rows, func(r logstore.Row) int64 { return r.Time }),
		logColumn(rows, func(r logstore.Row) int64 { return r.Received }),
		logColumn(rows, func(r logstore.Row) string { return r.Level }),
		logColumn(rows, func(r logstore.Row) string { return r.Component }),
		logColumn(rows, func(r logstore.Row) string { return r.Message }),
		logColumn(rows, func(r logstore.Row) string { return r.CorrelationID }),
		logColumn(rows, func(r logstore.Row) string { return r.Fields }),
		logColumn(rows, func(r logstore.Row) int64 { return r.Size }),
	}
}

// insertLogRows implements logstore.Dialect.Insert with one statement for any number
// of rows: each parameter is the array of one column.
func insertLogRows(ctx context.Context, tx *sql.Tx, stewardID, tenantID string, rows []logstore.Row) ([]logstore.Added, error) {
	result, err := tx.QueryContext(ctx, `
		WITH added AS (
			INSERT INTO cfgms_steward_logs (steward_id, tenant_id, source, kind, epoch, seq, time_us, received_us,
				level, component, message, correlation_id, fields, size)
			SELECT $1::text, $2::text, r.source, r.kind, NULLIF(r.epoch, ''), r.seq, r.time_us, r.received_us,
				r.level, r.component, r.message, r.correlation_id, r.fields, r.size
			FROM unnest($3::text[], $4::text[], $5::text[], $6::bigint[], $7::bigint[], $8::bigint[],
				$9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::bigint[])
				AS r(source, kind, epoch, seq, time_us, received_us,
					level, component, message, correlation_id, fields, size)
			ON CONFLICT DO NOTHING
			RETURNING source, size)
		SELECT source, COUNT(*), SUM(size)::bigint FROM added GROUP BY source`,
		append([]any{stewardID, tenantID}, logColumns(rows)...)...)
	if err != nil {
		return nil, withoutRowContent(err)
	}
	defer func() { _ = result.Close() }()
	var added []logstore.Added
	for result.Next() {
		var a logstore.Added
		if err := result.Scan(&a.Source, &a.Entries, &a.Bytes); err != nil {
			return nil, err
		}
		added = append(added, a)
	}
	return added, withoutRowContent(result.Err())
}

// withoutRowContent replaces a server error by its code: the detail of a
// *pq.Error can quote the row that was refused, which is a steward's log.
func withoutRowContent(err error) error {
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) {
		return err
	}
	return fmt.Errorf("the server refused the rows (SQLSTATE %s)", pqErr.Code)
}
