// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/cfgis/cfgms/api/proto/common"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Role management

// StoreRole implements RBACStore.StoreRole
func (s *DatabaseRBACStore) StoreRole(ctx context.Context, role *common.Role) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// H-TENANT-1: Validate tenant access before storing role (security audit finding)
	if err := s.validateTenantAccess(ctx, role.TenantId, role.IsSystemRole); err != nil {
		return err
	}

	// Begin transaction
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := upsertRole(ctx, tx, role); err != nil {
		return err
	}

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// upsertRole writes the whole role; one that names no query set or query limit
// keeps the stored one.
func upsertRole(ctx context.Context, tx *sql.Tx, role *common.Role) error {
	if err := business.CheckNamedQueryLimit(role.QueryLimit); err != nil {
		return err
	}
	// Serialize permission IDs array to JSON
	permissionIDsJSON, err := json.Marshal(role.PermissionIds)
	if err != nil {
		return fmt.Errorf("failed to serialize permission IDs: %w", err)
	}

	query := `
		INSERT INTO rbac_roles (id, name, description, permission_ids, is_system_role, tenant_id, parent_role_id, inheritance_type, query_set_id, query_limit)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE(NULLIF($9::text, ''), $10::text),
			COALESCE(NULLIF($11::integer, 0), $12::integer))
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			permission_ids = EXCLUDED.permission_ids,
			is_system_role = EXCLUDED.is_system_role,
			tenant_id = EXCLUDED.tenant_id,
			parent_role_id = EXCLUDED.parent_role_id,
			inheritance_type = EXCLUDED.inheritance_type,
			query_set_id = COALESCE(NULLIF($9::text, ''), rbac_roles.query_set_id),
			query_limit = COALESCE(NULLIF($11::integer, 0), rbac_roles.query_limit),
			updated_at = NOW()
	`

	_, err = tx.ExecContext(ctx, query, roleUpsertArgs(role, permissionIDsJSON)...)

	if err != nil {
		return fmt.Errorf("failed to store role: %w", err)
	}
	return nil
}

// roleUpsertArgs are the parameters of the role upserts of StoreRole and
// StoreBulkRoles.
func roleUpsertArgs(role *common.Role, permissionIDsJSON []byte) []any {
	return []any{
		role.Id,
		role.Name,
		role.Description,
		permissionIDsJSON,
		role.IsSystemRole,
		role.TenantId,
		nullStringOrEmpty(role.ParentRoleId), // empty means "no parent"; the column has a self-referential FK, so "" must become NULL, not a literal empty-string match
		int32(role.InheritanceType),
		role.QuerySetId,
		business.DefaultQuerySetID,
		role.QueryLimit,
		business.DefaultQueryLimit,
	}
}

// GetRole implements RBACStore.GetRole
func (s *DatabaseRBACStore) GetRole(ctx context.Context, id string) (*common.Role, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	return s.getRoleLocked(ctx, id)
}

// getRoleLocked performs the GetRole query and tenant-access check without
// acquiring s.mutex. Callers must already hold either the read or write lock
// (Issue #4322: DeleteRole holds the write lock and cannot call the exported
// GetRole, which re-acquires a read lock on the same non-reentrant sync.RWMutex).
func (s *DatabaseRBACStore) getRoleLocked(ctx context.Context, id string) (*common.Role, error) {
	query := `
		SELECT id, name, description, permission_ids, is_system_role, tenant_id, parent_role_id, inheritance_type, query_set_id, query_limit,
				EXTRACT(EPOCH FROM created_at)::bigint, EXTRACT(EPOCH FROM updated_at)::bigint
		FROM rbac_roles
		WHERE id = $1
	`

	row := s.db.QueryRowContext(ctx, query, id)

	role := &common.Role{}
	var permissionIDsJSON []byte
	var parentRoleID sql.NullString
	var inheritanceType sql.NullInt32

	err := row.Scan(
		&role.Id,
		&role.Name,
		&role.Description,
		&permissionIDsJSON,
		&role.IsSystemRole,
		&role.TenantId,
		&parentRoleID,
		&inheritanceType,
		&role.QuerySetId,
		&role.QueryLimit,
		&role.CreatedAt,
		&role.UpdatedAt,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("role not found: %s", id)
		}
		return nil, fmt.Errorf("failed to get role: %w", err)
	}

	// H-TENANT-1: Validate tenant access before returning role (security audit finding)
	if err := s.validateTenantAccess(ctx, role.TenantId, role.IsSystemRole); err != nil {
		return nil, err
	}

	// Deserialize permission IDs from JSON
	if err := json.Unmarshal(permissionIDsJSON, &role.PermissionIds); err != nil {
		return nil, fmt.Errorf("failed to deserialize permission IDs: %w", err)
	}

	// Handle nullable fields
	if parentRoleID.Valid {
		role.ParentRoleId = parentRoleID.String
	}
	if inheritanceType.Valid {
		role.InheritanceType = common.RoleInheritanceType(inheritanceType.Int32)
	}

	return role, nil
}

// ListRoles implements RBACStore.ListRoles
func (s *DatabaseRBACStore) ListRoles(ctx context.Context, tenantID string) ([]*common.Role, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	var query string
	var args []interface{}

	if tenantID == "" {
		query = `
			SELECT id, name, description, permission_ids, is_system_role, tenant_id, parent_role_id, inheritance_type, query_set_id, query_limit,
				EXTRACT(EPOCH FROM created_at)::bigint, EXTRACT(EPOCH FROM updated_at)::bigint
			FROM rbac_roles
			ORDER BY is_system_role DESC, tenant_id, name
		`
	} else {
		query = `
			SELECT id, name, description, permission_ids, is_system_role, tenant_id, parent_role_id, inheritance_type, query_set_id, query_limit,
				EXTRACT(EPOCH FROM created_at)::bigint, EXTRACT(EPOCH FROM updated_at)::bigint
			FROM rbac_roles
			WHERE tenant_id = $1 OR is_system_role = true
			ORDER BY is_system_role DESC, name
		`
		args = []interface{}{tenantID}
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list roles: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return scanRoleRows(rows)
}

// scanRoleRows reads the rows of a role query that selects id, name,
// description, permission_ids, is_system_role, tenant_id, parent_role_id,
// inheritance_type, query_set_id, query_limit, and created_at and updated_at in Unix
// seconds.
func scanRoleRows(rows *sql.Rows) ([]*common.Role, error) {
	var roles []*common.Role

	for rows.Next() {
		role := &common.Role{}
		var permissionIDsJSON []byte
		var parentRoleID sql.NullString
		var inheritanceType sql.NullInt32

		err := rows.Scan(
			&role.Id,
			&role.Name,
			&role.Description,
			&permissionIDsJSON,
			&role.IsSystemRole,
			&role.TenantId,
			&parentRoleID,
			&inheritanceType,
			&role.QuerySetId,
			&role.QueryLimit,
			&role.CreatedAt,
			&role.UpdatedAt,
		)

		if err != nil {
			return nil, fmt.Errorf("failed to scan role: %w", err)
		}

		// Deserialize permission IDs from JSON
		if err := json.Unmarshal(permissionIDsJSON, &role.PermissionIds); err != nil {
			return nil, fmt.Errorf("failed to deserialize permission IDs: %w", err)
		}

		// Handle nullable fields
		if parentRoleID.Valid {
			role.ParentRoleId = parentRoleID.String
		}
		if inheritanceType.Valid {
			role.InheritanceType = common.RoleInheritanceType(inheritanceType.Int32)
		}

		roles = append(roles, role)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating roles: %w", err)
	}

	return roles, nil
}

// UpdateRole implements RBACStore.UpdateRole
func (s *DatabaseRBACStore) UpdateRole(ctx context.Context, role *common.Role) error {
	// Same implementation as StoreRole due to ON CONFLICT DO UPDATE
	return s.StoreRole(ctx, role)
}

// SetRoleQuerySet implements business.RBACStore.
func (s *DatabaseRBACStore) SetRoleQuerySet(ctx context.Context, roleID, previous, next string) error {
	return s.setRoleQuerySet(ctx, roleID, previous, next, nil)
}

// UpdateRoleAndQuerySet implements business.RBACStore.
func (s *DatabaseRBACStore) UpdateRoleAndQuerySet(ctx context.Context, role *common.Role, previous string) error {
	if role == nil {
		return fmt.Errorf("role cannot be nil")
	}
	// The stored tenant is checked below; the role may not be moved to another one.
	if err := s.validateTenantAccess(ctx, role.TenantId, role.IsSystemRole); err != nil {
		return err
	}
	return s.setRoleQuerySet(ctx, role.Id, previous, role.QuerySetId, role)
}

// setRoleQuerySet changes the set of a role that holds previous and, when role is
// not nil, writes the rest of the role in the same transaction.
func (s *DatabaseRBACStore) setRoleQuerySet(ctx context.Context, roleID, previous, next string, role *common.Role) error {
	if next == "" {
		return fmt.Errorf("query set ID cannot be empty")
	}
	return s.compareAndSetRole(ctx,
		`UPDATE rbac_roles SET query_set_id = $2, updated_at = NOW() WHERE id = $1 AND query_set_id = $3`,
		roleID, previous, next, business.ErrRoleQuerySetChanged, role)
}

// SetRoleQueryLimit implements business.RBACStore.
func (s *DatabaseRBACStore) SetRoleQueryLimit(ctx context.Context, roleID string, previous, next int32) error {
	if !business.ValidQueryLimit(next) {
		return fmt.Errorf("query limit %d is not between 1 and %d", next, business.MaxQueryLimit)
	}
	return s.compareAndSetRole(ctx,
		`UPDATE rbac_roles SET query_limit = $2, updated_at = NOW() WHERE id = $1 AND query_limit = $3`,
		roleID, previous, next, business.ErrRoleQueryLimitChanged, nil)
}

// compareAndSetRole runs update, which sets one column of a role that holds
// previous, and, when role is not nil, writes the rest of the role in the same
// transaction. changed is the error for a role that does not hold previous.
func (s *DatabaseRBACStore) compareAndSetRole(ctx context.Context, update, roleID string, previous, next any, changed error, role *common.Role) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// Validates the caller's tenant access, as DeleteRole does.
	if _, err := s.getRoleLocked(ctx, roleID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, update, roleID, next, previous)
	if err != nil {
		return fmt.Errorf("failed to change role: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rows == 0 {
		return changed
	}
	if role != nil {
		if err := upsertRole(ctx, tx, role); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}
	return nil
}

// DeleteRole implements RBACStore.DeleteRole
func (s *DatabaseRBACStore) DeleteRole(ctx context.Context, id string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// H-TENANT-1: Fetch role first to validate tenant access (security audit finding).
	// Uses getRoleLocked, not GetRole: GetRole takes a read lock, and this method
	// already holds the write lock above — sync.RWMutex is not reentrant, so calling
	// GetRole here deadlocked every DeleteRole call (Issue #4322).
	_, err := s.getRoleLocked(ctx, id)
	if err != nil {
		return err
	}

	// Tenant validation already performed in getRoleLocked
	// Proceed with deletion

	return s.deleteByIDLocked(ctx, `DELETE FROM rbac_roles WHERE id = $1`, "role", id)
}

// deleteByIDLocked runs a single-id DELETE query inside a transaction. kind names the
// entity in error text. The caller holds s.mutex and has already validated tenant access.
func (s *DatabaseRBACStore) deleteByIDLocked(ctx context.Context, query, kind, id string) error {
	// Begin transaction
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to delete %s: %w", kind, err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return fmt.Errorf("%s not found: %s", kind, id)
	}

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}
