// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ClaimThrough claims the due times of id through through, as
// business.TriggerScheduleClaimer describes. upsert takes id, through and due, in Unix
// microseconds, and writes one row only while the stored claim is before due; read
// selects the stored claim of id.
func ClaimThrough(ctx context.Context, db *sql.DB, upsert, read, id string, due, through time.Time) (bool, time.Time, error) {
	if id == "" {
		return false, time.Time{}, errors.New("a schedule claim needs an ID")
	}
	res, err := db.ExecContext(ctx, upsert, id, through.UnixMicro(), due.UnixMicro())
	if err != nil {
		return false, time.Time{}, fmt.Errorf("failed to claim a due time of %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, time.Time{}, fmt.Errorf("failed to claim a due time of %s: %w", id, err)
	}
	if n == 1 {
		return true, time.Time{}, nil
	}
	var claimed int64
	if err := db.QueryRowContext(ctx, read, id).Scan(&claimed); err != nil {
		// The upsert showed that a node claimed due, which this read does not change.
		return false, due, nil
	}
	return false, time.UnixMicro(claimed).UTC(), nil
}
