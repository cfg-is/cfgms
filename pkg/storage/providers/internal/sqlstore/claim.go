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
// microseconds, and writes one row only while the trigger exists and the stored claim is
// before due; read selects the stored claim of id.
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
	err = db.QueryRowContext(ctx, read, id).Scan(&claimed)
	if errors.Is(err, sql.ErrNoRows) || err == nil && claimed < due.UnixMicro() {
		// Not claimed, and no claim holds due: the trigger is gone, and with it every due
		// time. A claim before due outlived its trigger (a node of an earlier build
		// deletes a trigger without it); going on from there would only come back here.
		return false, through, nil
	}
	if err != nil {
		// The upsert showed that due is not this node's, which this read does not change.
		return false, due, nil
	}
	return false, time.UnixMicro(claimed).UTC(), nil
}

// DeleteWithClaim deletes the trigger id and its schedule claim in one transaction and
// reports whether the trigger existed. The trigger goes first: once its row is deleted no
// claim can be made (ClaimThrough), and the claim's delete sees one made just before.
func DeleteWithClaim(ctx context.Context, db *sql.DB, deleteTrigger, deleteClaim, id string) (bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("failed to delete trigger %s: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, deleteTrigger, id)
	if err != nil {
		return false, fmt.Errorf("failed to delete trigger %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to delete trigger %s: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, deleteClaim, id); err != nil {
		return false, fmt.Errorf("failed to delete the schedule claim of trigger %s: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to delete trigger %s: %w", id, err)
	}
	return n > 0, nil
}
