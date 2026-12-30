// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lib/pq"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Query sets carry no caller restriction here: a role of a child tenant reads a
// set of its parent, and the API layer decides which tenants a caller reaches.
// Writes run with app.current_tenant set to the owner of the set, which the
// row-level write policies require.

const selectQuerySetSQL = `SELECT id, tenant_id, name, description, fact_kinds, table_names, allow_raw, version,
	created_at, updated_at, openings FROM rbac_query_sets`

// StoreQuerySet implements business.RBACStore.
func (s *DatabaseRBACStore) StoreQuerySet(ctx context.Context, set *business.QuerySet) error {
	if set == nil || set.Version < 1 {
		return fmt.Errorf("query set needs a version of at least 1")
	}
	kinds, err := json.Marshal(set.FactKinds)
	if err != nil {
		return fmt.Errorf("failed to serialize fact kinds: %w", err)
	}
	tables, err := json.Marshal(set.Tables)
	if err != nil {
		return fmt.Errorf("failed to serialize tables: %w", err)
	}
	// An empty list is stored as [], not as the JSON null of a nil slice.
	openings := []byte("[]")
	if len(set.Openings) > 0 {
		if openings, err = json.Marshal(set.Openings); err != nil {
			return fmt.Errorf("failed to serialize openings: %w", err)
		}
	}
	query := `
		INSERT INTO rbac_query_sets
			(id, tenant_id, name, description, fact_kinds, table_names, allow_raw, version, created_at, updated_at,
			 openings)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (id) DO NOTHING`
	args := []any{set.ID, set.TenantID, set.Name, set.Description, kinds, tables, set.AllowRaw, set.Version,
		set.CreatedAt, set.UpdatedAt, openings}
	if set.Version > 1 {
		query = `
			UPDATE rbac_query_sets
			SET name = $3, description = $4, fact_kinds = $5, table_names = $6, allow_raw = $7, version = $8,
				updated_at = $9, openings = $10
			WHERE id = $1 AND tenant_id = $2 AND version < $8`
		args = []any{set.ID, set.TenantID, set.Name, set.Description, kinds, tables, set.AllowRaw, set.Version,
			set.UpdatedAt, openings}
	}
	n, err := s.execAsTenant(ctx, set.TenantID, query, args...)
	if err != nil {
		return querySetStoreError(err)
	}
	if n == 0 {
		return business.ErrQuerySetVersionConflict
	}
	return nil
}

// querySetStoreError tells a taken name from every other failure of a write.
func querySetStoreError(err error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == pgUniqueViolation && pqErr.Constraint == "idx_rbac_query_sets_tenant_name" {
		return business.ErrQuerySetNameTaken
	}
	return fmt.Errorf("failed to store query set: %w", err)
}

// execAsTenant runs one write in a transaction with app.current_tenant set and
// returns the number of rows it changed.
func (s *DatabaseRBACStore) execAsTenant(ctx context.Context, tenantID, query string, args ...any) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setTenantLocal(ctx, tx, tenantID); err != nil {
		return 0, fmt.Errorf("failed to set tenant context: %w", err)
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("failed to get rows affected: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit transaction: %w", err)
	}
	return n, nil
}

// GetQuerySet implements business.RBACStore.
func (s *DatabaseRBACStore) GetQuerySet(ctx context.Context, id string) (*business.QuerySet, error) {
	set, err := scanQuerySet(s.db.QueryRowContext(ctx, selectQuerySetSQL+` WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, business.ErrQuerySetNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get query set: %w", err)
	}
	return set, nil
}

// ListQuerySets implements business.RBACStore.
func (s *DatabaseRBACStore) ListQuerySets(ctx context.Context, tenantID string) ([]*business.QuerySet, error) {
	rows, err := s.db.QueryContext(ctx, selectQuerySetSQL+` WHERE $1 = '' OR tenant_id = $1 ORDER BY name, id`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to list query sets: %w", err)
	}
	defer func() { _ = rows.Close() }() // rows.Err below reports a read error
	var sets []*business.QuerySet
	for rows.Next() {
		set, err := scanQuerySet(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan query set: %w", err)
		}
		sets = append(sets, set)
	}
	return sets, rows.Err()
}

// DeleteQuerySet implements business.RBACStore.
func (s *DatabaseRBACStore) DeleteQuerySet(ctx context.Context, id string) error {
	set, err := s.GetQuerySet(ctx, id)
	if err != nil {
		return err
	}
	n, err := s.execAsTenant(ctx, set.TenantID, `DELETE FROM rbac_query_sets WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("failed to delete query set: %w", err)
	}
	if n == 0 {
		return business.ErrQuerySetNotFound
	}
	return nil
}

func scanQuerySet(row interface{ Scan(...any) error }) (*business.QuerySet, error) {
	set := &business.QuerySet{}
	var kinds, tables, openings []byte
	err := row.Scan(&set.ID, &set.TenantID, &set.Name, &set.Description, &kinds, &tables, &set.AllowRaw,
		&set.Version, &set.CreatedAt, &set.UpdatedAt, &openings)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(kinds, &set.FactKinds); err != nil {
		return nil, fmt.Errorf("failed to deserialize fact kinds: %w", err)
	}
	if err := json.Unmarshal(tables, &set.Tables); err != nil {
		return nil, fmt.Errorf("failed to deserialize tables: %w", err)
	}
	if err := json.Unmarshal(openings, &set.Openings); err != nil {
		return nil, fmt.Errorf("failed to deserialize openings: %w", err)
	}
	if len(set.Openings) == 0 {
		set.Openings = nil
	}
	return set, nil
}
