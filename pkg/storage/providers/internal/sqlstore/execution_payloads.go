// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlstore

import (
	"context"
	"database/sql"
	"fmt"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// QueryExecutionPayloads runs query, which is in the SQL dialect of the caller and returns
// tenant ID, execution ID and payload.
func QueryExecutionPayloads(ctx context.Context, db *sql.DB, query string, args ...any) ([]business.WorkflowExecutionPayload, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list workflow execution payloads: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var payloads []business.WorkflowExecutionPayload
	for rows.Next() {
		var p business.WorkflowExecutionPayload
		if err := rows.Scan(&p.Key.TenantID, &p.Key.ExecutionID, &p.Payload); err != nil {
			return nil, fmt.Errorf("scan workflow execution payload: %w", err)
		}
		payloads = append(payloads, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read workflow execution payloads: %w", err)
	}
	return payloads, nil
}
