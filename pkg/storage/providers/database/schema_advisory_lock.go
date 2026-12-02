// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"fmt"
)

// createSchemaUnderAdvisoryLock runs create on db while holding the session
// advisory lock lockID on a dedicated connection, so concurrent node startups
// create a store's tables and policies one at a time. name only labels errors.
func createSchemaUnderAdvisoryLock(ctx context.Context, db *sql.DB, lockID int64, name string,
	create func(context.Context, schemaExecutor) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("database: failed to acquire %s schema connection: %w", name, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return fmt.Errorf("database: failed to acquire %s schema lock: %w", name, err)
	}
	defer func() { _, _ = conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockID) }()
	return create(ctx, db)
}
