// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const selectQuerySetSQL = `SELECT id, tenant_id, name, description, fact_kinds, table_names, allow_raw, version,
	created_at, updated_at, openings FROM rbac_query_sets`

// StoreQuerySet implements business.RBACStore.
func (s *SQLiteRBACStore) StoreQuerySet(ctx context.Context, set *business.QuerySet) error {
	if set == nil || set.Version < 1 {
		return fmt.Errorf("query set needs a version of at least 1")
	}
	kinds, tables, openings, err := marshalQuerySetLists(set)
	if err != nil {
		return err
	}
	var res sql.Result
	if set.Version == 1 {
		res, err = s.db.ExecContext(ctx, `
			INSERT INTO rbac_query_sets
				(id, tenant_id, name, description, fact_kinds, table_names, allow_raw, version, created_at, updated_at,
				 openings)
			VALUES (?,?,?,?,?,?,?,1,?,?,?)
			ON CONFLICT(id) DO NOTHING`,
			set.ID, set.TenantID, set.Name, set.Description, kinds, tables, boolToInt(set.AllowRaw),
			set.CreatedAt.UnixNano(), set.UpdatedAt.UnixNano(), openings)
	} else {
		res, err = s.db.ExecContext(ctx, `
			UPDATE rbac_query_sets
			SET name = ?, description = ?, fact_kinds = ?, table_names = ?, allow_raw = ?, version = ?, updated_at = ?,
				openings = ?
			WHERE id = ? AND tenant_id = ? AND version < ?`,
			set.Name, set.Description, kinds, tables, boolToInt(set.AllowRaw), set.Version, set.UpdatedAt.UnixNano(),
			openings, set.ID, set.TenantID, set.Version)
	}
	if isUniqueConstraintError(err) {
		// The ID is handled by ON CONFLICT, so this is the name index.
		return business.ErrQuerySetNameTaken
	}
	if err != nil {
		return wrapErr(err, "store query set")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return wrapErr(err, "store query set")
	}
	if n == 0 {
		return business.ErrQuerySetVersionConflict
	}
	return nil
}

// marshalQuerySetLists returns the JSON columns of the lists of set.
func marshalQuerySetLists(set *business.QuerySet) (kinds, tables, openings string, err error) {
	if kinds, err = marshalJSONSlice(set.FactKinds); err != nil {
		return "", "", "", err
	}
	if tables, err = marshalJSONSlice(set.Tables); err != nil {
		return "", "", "", err
	}
	openings, err = marshalOpenings(set.Openings)
	return kinds, tables, openings, err
}

// GetQuerySet implements business.RBACStore.
func (s *SQLiteRBACStore) GetQuerySet(ctx context.Context, id string) (*business.QuerySet, error) {
	set, err := scanQuerySet(s.db.QueryRowContext(ctx, selectQuerySetSQL+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, business.ErrQuerySetNotFound
	}
	if err != nil {
		return nil, wrapErr(err, "get query set")
	}
	return set, nil
}

// ListQuerySets implements business.RBACStore.
func (s *SQLiteRBACStore) ListQuerySets(ctx context.Context, tenantID string) ([]*business.QuerySet, error) {
	rows, err := s.db.QueryContext(ctx, selectQuerySetSQL+` WHERE ? = '' OR tenant_id = ? ORDER BY name, id`,
		tenantID, tenantID)
	if err != nil {
		return nil, wrapErr(err, "list query sets")
	}
	defer func() { _ = rows.Close() }() // rows.Err below reports a read error
	var sets []*business.QuerySet
	for rows.Next() {
		set, err := scanQuerySet(rows)
		if err != nil {
			return nil, wrapErr(err, "scan query set")
		}
		sets = append(sets, set)
	}
	return sets, rows.Err()
}

// DeleteQuerySet implements business.RBACStore.
func (s *SQLiteRBACStore) DeleteQuerySet(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM rbac_query_sets WHERE id = ?`, id)
	if err != nil {
		return wrapErr(err, "delete query set")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return wrapErr(err, "delete query set")
	}
	if n == 0 {
		return business.ErrQuerySetNotFound
	}
	return nil
}

func scanQuerySet(row interface{ Scan(...any) error }) (*business.QuerySet, error) {
	set := &business.QuerySet{}
	var kinds, tables, openings string
	var allowRaw int
	var created, updated int64
	err := row.Scan(&set.ID, &set.TenantID, &set.Name, &set.Description, &kinds, &tables, &allowRaw,
		&set.Version, &created, &updated, &openings)
	if err != nil {
		return nil, err
	}
	if set.FactKinds, err = unmarshalJSONSlice(kinds); err != nil {
		return nil, err
	}
	if set.Tables, err = unmarshalJSONSlice(tables); err != nil {
		return nil, err
	}
	if set.Openings, err = unmarshalOpenings(openings); err != nil {
		return nil, err
	}
	set.AllowRaw = allowRaw != 0
	set.CreatedAt, set.UpdatedAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return set, nil
}

// marshalOpenings writes no opening as an empty JSON array.
func marshalOpenings(openings []business.QuerySetOpening) (string, error) {
	if len(openings) == 0 {
		return "[]", nil
	}
	data, err := json.Marshal(openings)
	if err != nil {
		return "", fmt.Errorf("failed to serialize openings: %w", err)
	}
	return string(data), nil
}

// unmarshalOpenings reads an empty array as nil. Any other value that is not a list
// of openings is an error.
func unmarshalOpenings(data string) ([]business.QuerySetOpening, error) {
	var openings []business.QuerySetOpening
	if err := json.Unmarshal([]byte(data), &openings); err != nil {
		return nil, fmt.Errorf("failed to deserialize openings: %w", err)
	}
	if len(openings) == 0 {
		return nil, nil
	}
	return openings, nil
}
