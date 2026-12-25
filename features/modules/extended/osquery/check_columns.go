// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"fmt"
)

// ResultColumns returns the column names of the result of a checked query on a
// platform (a GOOS value). It runs the query against empty tables with the real
// columns, so it reads nothing from a device.
func ResultColumns(platform string, checked *CheckedQuery) ([]string, error) {
	schema, err := pinnedSchema()
	if err != nil {
		return nil, err
	}
	tables := map[string]schemaTable{}
	for _, name := range checked.tables {
		tables[name] = schema[name]
	}
	ctx, cancel := context.WithTimeout(context.Background(), compileTimeout)
	defer cancel()
	db, err := openEmptyTables(ctx, platform, tables)
	if err != nil {
		return nil, fmt.Errorf("osquery: result columns: %w", err)
	}
	defer func() { _ = db.Close() }() // in memory, nothing to lose
	rows, err := db.QueryContext(ctx, checked.sql)
	if err != nil {
		return nil, fmt.Errorf("osquery: result columns: %w", err)
	}
	defer func() { _ = rows.Close() }() // no rows, rows.Err below reports
	columns, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("osquery: result columns: %w", err)
	}
	return columns, rows.Err()
}
