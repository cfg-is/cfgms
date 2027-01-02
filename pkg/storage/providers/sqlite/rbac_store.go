// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package sqlite implements RBACStore using SQLite
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cfgis/cfgms/api/proto/common"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// SQLiteRBACStore implements business.RBACStore using SQLite.
type SQLiteRBACStore struct {
	db *sql.DB
}

// Initialize is a no-op; schema is applied in openAndInit.
func (s *SQLiteRBACStore) Initialize(_ context.Context) error { return nil }

// Close closes the database connection.
func (s *SQLiteRBACStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// ---- Permissions ------------------------------------------------------------

func (s *SQLiteRBACStore) StorePermission(ctx context.Context, perm *common.Permission) error {
	if perm == nil {
		return fmt.Errorf("permission cannot be nil")
	}
	actions, err := marshalJSONSlice(perm.Actions)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO rbac_permissions (id, name, description, resource_type, actions, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name          = excluded.name,
			description   = excluded.description,
			resource_type = excluded.resource_type,
			actions       = excluded.actions,
			updated_at    = excluded.updated_at`,
		perm.Id, perm.Name, perm.Description, perm.ResourceType, actions, now, now,
	)
	return wrapErr(err, "store permission")
}

func (s *SQLiteRBACStore) GetPermission(ctx context.Context, id string) (*common.Permission, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, description, resource_type, actions FROM rbac_permissions WHERE id = ?`, id)
	p := &common.Permission{}
	var actionsStr string
	if err := row.Scan(&p.Id, &p.Name, &p.Description, &p.ResourceType, &actionsStr); err == sql.ErrNoRows {
		return nil, fmt.Errorf("permission %s not found", id)
	} else if err != nil {
		return nil, wrapErr(err, "get permission")
	}
	acts, err := unmarshalJSONSlice(actionsStr)
	if err != nil {
		return nil, err
	}
	p.Actions = acts
	return p, nil
}

func (s *SQLiteRBACStore) ListPermissions(ctx context.Context, resourceType string) ([]*common.Permission, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if resourceType == "" {
		rows, err = s.db.QueryContext(ctx, `SELECT id, name, description, resource_type, actions FROM rbac_permissions ORDER BY name`)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT id, name, description, resource_type, actions FROM rbac_permissions WHERE resource_type = ? ORDER BY name`, resourceType)
	}
	if err != nil {
		return nil, wrapErr(err, "list permissions")
	}
	defer func() { _ = rows.Close() }()

	var perms []*common.Permission
	for rows.Next() {
		p := &common.Permission{}
		var actionsStr string
		if err := rows.Scan(&p.Id, &p.Name, &p.Description, &p.ResourceType, &actionsStr); err != nil {
			return nil, wrapErr(err, "scan permission row")
		}
		acts, _ := unmarshalJSONSlice(actionsStr)
		p.Actions = acts
		perms = append(perms, p)
	}
	return perms, rows.Err()
}

func (s *SQLiteRBACStore) UpdatePermission(ctx context.Context, perm *common.Permission) error {
	return s.StorePermission(ctx, perm)
}

func (s *SQLiteRBACStore) DeletePermission(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM rbac_permissions WHERE id = ?`, id)
	if err != nil {
		return wrapErr(err, "delete permission")
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("permission %s not found", id)
	}
	return nil
}

// ---- Roles ------------------------------------------------------------------

func (s *SQLiteRBACStore) StoreRole(ctx context.Context, role *common.Role) error {
	return storeRole(ctx, s.db, role)
}

// roleExecutor is a *sql.DB or a *sql.Tx.
type roleExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func storeRole(ctx context.Context, db roleExecutor, role *common.Role) error {
	if role == nil {
		return fmt.Errorf("role cannot be nil")
	}
	permIDs, childIDs, err := roleColumns(role)
	if err != nil {
		return err
	}
	now := time.Now().UTC().UnixNano()
	createdAt := role.CreatedAt
	if createdAt == 0 {
		createdAt = now
	}
	_, err = db.ExecContext(ctx, `
		INSERT INTO rbac_roles
			(id, name, description, permission_ids, is_system_role, tenant_id,
			 parent_role_id, child_role_ids, inheritance_type, created_at, updated_at, query_set_id, query_limit)
		VALUES (?,?,?,?,?,?,?,?,?,?,?, COALESCE(NULLIF(?, ''), ?), COALESCE(NULLIF(?, 0), ?))
		ON CONFLICT(id) DO UPDATE SET
			name             = excluded.name,
			description      = excluded.description,
			permission_ids   = excluded.permission_ids,
			is_system_role   = excluded.is_system_role,
			tenant_id        = excluded.tenant_id,
			parent_role_id   = excluded.parent_role_id,
			child_role_ids   = excluded.child_role_ids,
			inheritance_type = excluded.inheritance_type,
			updated_at       = excluded.updated_at,
			query_set_id     = COALESCE(NULLIF(?, ''), rbac_roles.query_set_id),
			query_limit      = COALESCE(NULLIF(?, 0), rbac_roles.query_limit)`,
		role.Id, role.Name, role.Description, permIDs,
		boolToInt(role.IsSystemRole), role.TenantId,
		role.ParentRoleId, childIDs, int32(role.InheritanceType),
		createdAt, now,
		role.QuerySetId, business.DefaultQuerySetID, role.QueryLimit, business.DefaultQueryLimit,
		role.QuerySetId, role.QueryLimit,
	)
	return wrapErr(err, "store role")
}

// roleColumns checks the query limit of a role that is written whole and returns
// its permission IDs and child role IDs as they are stored.
func roleColumns(role *common.Role) (permIDs, childIDs string, err error) {
	if err := business.CheckNamedQueryLimit(role.QueryLimit); err != nil {
		return "", "", err
	}
	if permIDs, err = marshalJSONSlice(role.PermissionIds); err != nil {
		return "", "", err
	}
	childIDs, err = marshalJSONSlice(role.ChildRoleIds)
	return permIDs, childIDs, err
}

const selectRoleSQL = `
	SELECT id, name, description, permission_ids, is_system_role, tenant_id,
	       parent_role_id, child_role_ids, inheritance_type, created_at, updated_at, query_set_id, query_limit
	FROM rbac_roles WHERE id = ?`

func (s *SQLiteRBACStore) GetRole(ctx context.Context, id string) (*common.Role, error) {
	return scanRole(s.db.QueryRowContext(ctx, selectRoleSQL, id))
}

func (s *SQLiteRBACStore) ListRoles(ctx context.Context, tenantID string) ([]*common.Role, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if tenantID == "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, name, description, permission_ids, is_system_role, tenant_id,
			       parent_role_id, child_role_ids, inheritance_type, created_at, updated_at, query_set_id, query_limit
			FROM rbac_roles ORDER BY name`)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, name, description, permission_ids, is_system_role, tenant_id,
			       parent_role_id, child_role_ids, inheritance_type, created_at, updated_at, query_set_id, query_limit
			FROM rbac_roles WHERE tenant_id = ? OR is_system_role = 1 ORDER BY name`, tenantID)
	}
	if err != nil {
		return nil, wrapErr(err, "list roles")
	}
	defer func() { _ = rows.Close() }()

	var roles []*common.Role
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	return roles, rows.Err()
}

func (s *SQLiteRBACStore) UpdateRole(ctx context.Context, role *common.Role) error {
	return s.StoreRole(ctx, role)
}

// SetRoleQuerySet implements business.RBACStore.
func (s *SQLiteRBACStore) SetRoleQuerySet(ctx context.Context, roleID, previous, next string) error {
	return s.setRoleQuerySet(ctx, roleID, previous, next, nil)
}

// UpdateRoleAndQuerySet implements business.RBACStore.
func (s *SQLiteRBACStore) UpdateRoleAndQuerySet(ctx context.Context, role *common.Role, previous string) error {
	if role == nil {
		return fmt.Errorf("role cannot be nil")
	}
	return s.setRoleQuerySet(ctx, role.Id, previous, role.QuerySetId, role)
}

// setRoleQuerySet changes the set of a role that holds previous and, when role is
// not nil, writes the rest of the role in the same transaction.
func (s *SQLiteRBACStore) setRoleQuerySet(ctx context.Context, roleID, previous, next string, role *common.Role) error {
	if next == "" {
		return fmt.Errorf("query set ID cannot be empty")
	}
	return s.compareAndSetRole(ctx,
		`UPDATE rbac_roles SET query_set_id = ?, updated_at = ? WHERE id = ? AND query_set_id = ?`,
		roleID, previous, next, business.ErrRoleQuerySetChanged, role)
}

// SetRoleQueryLimit implements business.RBACStore.
func (s *SQLiteRBACStore) SetRoleQueryLimit(ctx context.Context, roleID string, previous, next int32) error {
	if !business.ValidQueryLimit(next) {
		return fmt.Errorf("query limit %d is not between 1 and %d", next, business.MaxQueryLimit)
	}
	return s.compareAndSetRole(ctx,
		`UPDATE rbac_roles SET query_limit = ?, updated_at = ? WHERE id = ? AND query_limit = ?`,
		roleID, previous, next, business.ErrRoleQueryLimitChanged, nil)
}

// compareAndSetRole runs update, which sets one column of a role that holds
// previous, and, when role is not nil, writes the rest of the role in the same
// transaction. changed is the error for a role that does not hold previous.
func (s *SQLiteRBACStore) compareAndSetRole(ctx context.Context, update, roleID string, previous, next any, changed error, role *common.Role) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapErr(err, "begin role change tx")
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, update, next, time.Now().UTC().UnixNano(), roleID, previous)
	if err != nil {
		return wrapErr(err, "change role")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return wrapErr(err, "change role")
	}
	if n == 0 {
		if _, err := scanRole(tx.QueryRowContext(ctx, selectRoleSQL, roleID)); err != nil {
			return err
		}
		return changed
	}
	if role != nil {
		if err := storeRole(ctx, tx, role); err != nil {
			return err
		}
	}
	return wrapErr(tx.Commit(), "commit role change")
}

func (s *SQLiteRBACStore) DeleteRole(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM rbac_roles WHERE id = ?`, id)
	if err != nil {
		return wrapErr(err, "delete role")
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("role %s not found", id)
	}
	return nil
}

// ---- Subjects ---------------------------------------------------------------

func (s *SQLiteRBACStore) StoreSubject(ctx context.Context, subj *common.Subject) error {
	if subj == nil {
		return fmt.Errorf("subject cannot be nil")
	}
	roleIDs, err := marshalJSONSlice(subj.RoleIds)
	if err != nil {
		return err
	}
	attrsJSON, err := json.Marshal(subj.Attributes)
	if err != nil {
		return fmt.Errorf("failed to marshal subject attributes: %w", err)
	}
	now := time.Now().UTC().UnixNano()
	createdAt := subj.CreatedAt
	if createdAt == 0 {
		createdAt = now
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO rbac_subjects
			(id, type, display_name, tenant_id, role_ids, attributes, is_active, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			type         = excluded.type,
			display_name = excluded.display_name,
			tenant_id    = excluded.tenant_id,
			role_ids     = excluded.role_ids,
			attributes   = excluded.attributes,
			is_active    = excluded.is_active,
			updated_at   = excluded.updated_at`,
		subj.Id, int32(subj.Type), subj.DisplayName, subj.TenantId,
		roleIDs, string(attrsJSON), boolToInt(subj.IsActive),
		createdAt, now,
	)
	return wrapErr(err, "store subject")
}

func (s *SQLiteRBACStore) GetSubject(ctx context.Context, id string) (*common.Subject, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, type, display_name, tenant_id, role_ids, attributes, is_active, created_at, updated_at
		FROM rbac_subjects WHERE id = ?`, id)
	return scanSubject(row)
}

func (s *SQLiteRBACStore) ListSubjects(ctx context.Context, tenantID string, subjectType common.SubjectType) ([]*common.Subject, error) {
	var (
		rows *sql.Rows
		err  error
	)
	switch {
	case tenantID != "" && subjectType != common.SubjectType_SUBJECT_TYPE_UNSPECIFIED:
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, type, display_name, tenant_id, role_ids, attributes, is_active, created_at, updated_at
			FROM rbac_subjects WHERE tenant_id = ? AND type = ? ORDER BY display_name`,
			tenantID, int32(subjectType))
	case tenantID != "":
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, type, display_name, tenant_id, role_ids, attributes, is_active, created_at, updated_at
			FROM rbac_subjects WHERE tenant_id = ? ORDER BY display_name`, tenantID)
	case subjectType != common.SubjectType_SUBJECT_TYPE_UNSPECIFIED:
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, type, display_name, tenant_id, role_ids, attributes, is_active, created_at, updated_at
			FROM rbac_subjects WHERE type = ? ORDER BY display_name`, int32(subjectType))
	default:
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, type, display_name, tenant_id, role_ids, attributes, is_active, created_at, updated_at
			FROM rbac_subjects ORDER BY display_name`)
	}
	if err != nil {
		return nil, wrapErr(err, "list subjects")
	}
	defer func() { _ = rows.Close() }()

	var subjects []*common.Subject
	for rows.Next() {
		subj, err := scanSubjectRow(rows)
		if err != nil {
			return nil, err
		}
		subjects = append(subjects, subj)
	}
	return subjects, rows.Err()
}

func (s *SQLiteRBACStore) UpdateSubject(ctx context.Context, subj *common.Subject) error {
	return s.StoreSubject(ctx, subj)
}

func (s *SQLiteRBACStore) DeleteSubject(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM rbac_subjects WHERE id = ?`, id)
	if err != nil {
		return wrapErr(err, "delete subject")
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("subject %s not found", id)
	}
	return nil
}

// ---- Role Assignments -------------------------------------------------------

func (s *SQLiteRBACStore) StoreRoleAssignment(ctx context.Context, a *common.RoleAssignment) error {
	if a == nil {
		return fmt.Errorf("role assignment cannot be nil")
	}
	conds, err := marshalJSONSlice(a.Conditions)
	if err != nil {
		return err
	}
	now := time.Now().UTC().UnixNano()
	assignedAt := a.AssignedAt
	if assignedAt == 0 {
		assignedAt = now
	}
	var expiresAt sql.NullInt64
	if a.ExpiresAt != 0 {
		expiresAt = sql.NullInt64{Int64: a.ExpiresAt, Valid: true}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO rbac_role_assignments
			(id, subject_id, role_id, tenant_id, conditions, expires_at, assigned_at, assigned_by)
		VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			subject_id  = excluded.subject_id,
			role_id     = excluded.role_id,
			tenant_id   = excluded.tenant_id,
			conditions  = excluded.conditions,
			expires_at  = excluded.expires_at,
			assigned_at = excluded.assigned_at,
			assigned_by = excluded.assigned_by`,
		a.Id, a.SubjectId, a.RoleId, a.TenantId,
		conds, expiresAt, assignedAt, a.AssignedBy,
	)
	return wrapErr(err, "store role assignment")
}

func (s *SQLiteRBACStore) GetRoleAssignment(ctx context.Context, id string) (*common.RoleAssignment, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, subject_id, role_id, tenant_id, conditions, expires_at, assigned_at, assigned_by
		FROM rbac_role_assignments WHERE id = ?`, id)
	return scanRoleAssignment(row)
}

func (s *SQLiteRBACStore) ListRoleAssignments(ctx context.Context, subjectID, roleID, tenantID string) ([]*common.RoleAssignment, error) {
	conditions := []string{}
	args := []interface{}{}

	if subjectID != "" {
		conditions = append(conditions, "subject_id = ?")
		args = append(args, subjectID)
	}
	if roleID != "" {
		conditions = append(conditions, "role_id = ?")
		args = append(args, roleID)
	}
	if tenantID != "" {
		conditions = append(conditions, "tenant_id = ?")
		args = append(args, tenantID)
	}

	query := `SELECT id, subject_id, role_id, tenant_id, conditions, expires_at, assigned_at, assigned_by FROM rbac_role_assignments`
	if len(conditions) > 0 {
		// #nosec G202 -- conditions contains only the three fixed column=?
		// literals above; all subject/role/tenant values remain bound args.
		query += ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	query += ` ORDER BY assigned_at DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrapErr(err, "list role assignments")
	}
	defer func() { _ = rows.Close() }()

	var assignments []*common.RoleAssignment
	for rows.Next() {
		a, err := scanRoleAssignmentRow(rows)
		if err != nil {
			return nil, err
		}
		assignments = append(assignments, a)
	}
	return assignments, rows.Err()
}

func (s *SQLiteRBACStore) DeleteRoleAssignment(ctx context.Context, subjectID, roleID, tenantID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM rbac_role_assignments WHERE subject_id = ? AND role_id = ? AND tenant_id = ?`,
		subjectID, roleID, tenantID)
	return wrapErr(err, "delete role assignment")
}

// ---- Bulk operations --------------------------------------------------------

// StoreBulkPermissions upserts every permission in one transaction using a single
// prepared statement.
//
// The statement is prepared once and re-executed per row rather than passing the
// SQL text to tx.ExecContext in the loop: database/sql compiles a fresh statement
// for every parameterised Exec, so the loop form re-parses and re-plans the same
// upsert once per permission. That parse dominates the call — seeding the 39
// default permissions cost ~90ms of SQL compilation versus ~9ms when the plan is
// reused (measured under -race with modernc.org/sqlite). Controller start-up and
// every RBAC-backed test pay this on each boot, so the cost is worth removing at
// the source. Parameter binding is unchanged: values still travel as bound
// arguments, never concatenated into SQL.
func (s *SQLiteRBACStore) StoreBulkPermissions(ctx context.Context, perms []*common.Permission) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rbac_permissions (id, name, description, resource_type, actions, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				name          = excluded.name,
				description   = excluded.description,
				resource_type = excluded.resource_type,
				actions       = excluded.actions,
				updated_at    = excluded.updated_at`)
	if err != nil {
		return wrapErr(err, "prepare bulk permission upsert")
	}
	defer func() { _ = stmt.Close() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, p := range perms {
		if p == nil {
			continue
		}
		actions, err := marshalJSONSlice(p.Actions)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx,
			p.Id, p.Name, p.Description, p.ResourceType, actions, now, now); err != nil {
			return wrapErr(err, "bulk store permission")
		}
	}
	if err := stmt.Close(); err != nil {
		return wrapErr(err, "close bulk permission statement")
	}
	return tx.Commit()
}

// StoreBulkRoles upserts every role in one transaction using a single prepared
// statement, for the same reason as StoreBulkPermissions: one SQL compilation
// instead of one per role.
func (s *SQLiteRBACStore) StoreBulkRoles(ctx context.Context, roles []*common.Role) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rbac_roles
				(id, name, description, permission_ids, is_system_role, tenant_id,
				 parent_role_id, child_role_ids, inheritance_type, created_at, updated_at, query_set_id, query_limit)
			VALUES (?,?,?,?,?,?,?,?,?,?,?, COALESCE(NULLIF(?, ''), ?), COALESCE(NULLIF(?, 0), ?))
			ON CONFLICT(id) DO UPDATE SET
				name             = excluded.name,
				description      = excluded.description,
				permission_ids   = excluded.permission_ids,
				is_system_role   = excluded.is_system_role,
				tenant_id        = excluded.tenant_id,
				parent_role_id   = excluded.parent_role_id,
				child_role_ids   = excluded.child_role_ids,
				inheritance_type = excluded.inheritance_type,
				updated_at       = excluded.updated_at`)
	if err != nil {
		return wrapErr(err, "prepare bulk role upsert")
	}
	defer func() { _ = stmt.Close() }()

	now := time.Now().UTC().UnixNano()
	for _, r := range roles {
		if r == nil {
			continue
		}
		permIDs, childIDs, err := roleColumns(r)
		if err != nil {
			return err
		}
		createdAt := r.CreatedAt
		if createdAt == 0 {
			createdAt = now
		}
		if _, err := stmt.ExecContext(ctx,
			r.Id, r.Name, r.Description, permIDs,
			boolToInt(r.IsSystemRole), r.TenantId,
			r.ParentRoleId, childIDs, int32(r.InheritanceType),
			createdAt, now, r.QuerySetId, business.DefaultQuerySetID,
			r.QueryLimit, business.DefaultQueryLimit); err != nil {
			return wrapErr(err, "bulk store role")
		}
	}
	if err := stmt.Close(); err != nil {
		return wrapErr(err, "close bulk role statement")
	}
	return tx.Commit()
}

// StoreBulkSubjects upserts every subject in one transaction using a single
// prepared statement, for the same reason as StoreBulkPermissions.
func (s *SQLiteRBACStore) StoreBulkSubjects(ctx context.Context, subjects []*common.Subject) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rbac_subjects
				(id, type, display_name, tenant_id, role_ids, attributes, is_active, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET
				type         = excluded.type,
				display_name = excluded.display_name,
				tenant_id    = excluded.tenant_id,
				role_ids     = excluded.role_ids,
				attributes   = excluded.attributes,
				is_active    = excluded.is_active,
				updated_at   = excluded.updated_at`)
	if err != nil {
		return wrapErr(err, "prepare bulk subject upsert")
	}
	defer func() { _ = stmt.Close() }()

	now := time.Now().UTC().UnixNano()
	for _, subj := range subjects {
		if subj == nil {
			continue
		}
		roleIDs, err := marshalJSONSlice(subj.RoleIds)
		if err != nil {
			return err
		}
		attrsJSON, err := json.Marshal(subj.Attributes)
		if err != nil {
			return fmt.Errorf("failed to marshal subject attributes: %w", err)
		}
		createdAt := subj.CreatedAt
		if createdAt == 0 {
			createdAt = now
		}
		if _, err := stmt.ExecContext(ctx,
			subj.Id, int32(subj.Type), subj.DisplayName, subj.TenantId,
			roleIDs, string(attrsJSON), boolToInt(subj.IsActive),
			createdAt, now); err != nil {
			return wrapErr(err, "bulk store subject")
		}
	}
	if err := stmt.Close(); err != nil {
		return wrapErr(err, "close bulk subject statement")
	}
	return tx.Commit()
}

// ---- Query helpers ----------------------------------------------------------

func (s *SQLiteRBACStore) GetSubjectRoles(ctx context.Context, subjectID, tenantID string) ([]*common.Role, error) {
	assignments, err := s.ListRoleAssignments(ctx, subjectID, "", tenantID)
	if err != nil {
		return nil, err
	}
	var roles []*common.Role
	for _, a := range assignments {
		r, err := s.GetRole(ctx, a.RoleId)
		if err != nil {
			continue // role may have been deleted
		}
		roles = append(roles, r)
	}
	return roles, nil
}

func (s *SQLiteRBACStore) GetRolePermissions(ctx context.Context, roleID string) ([]*common.Permission, error) {
	role, err := s.GetRole(ctx, roleID)
	if err != nil {
		return nil, err
	}
	var perms []*common.Permission
	for _, pid := range role.PermissionIds {
		p, err := s.GetPermission(ctx, pid)
		if err != nil {
			continue // permission may have been deleted
		}
		perms = append(perms, p)
	}
	return perms, nil
}

func (s *SQLiteRBACStore) GetSubjectAssignments(ctx context.Context, subjectID, tenantID string) ([]*common.RoleAssignment, error) {
	return s.ListRoleAssignments(ctx, subjectID, "", tenantID)
}

// ---- scan helpers -----------------------------------------------------------

func scanRole(row interface{ Scan(dest ...any) error }) (*common.Role, error) {
	r := &common.Role{}
	var permIDsStr, childIDsStr string
	var isSystem int
	var inheritType int32

	err := row.Scan(
		&r.Id, &r.Name, &r.Description, &permIDsStr,
		&isSystem, &r.TenantId, &r.ParentRoleId, &childIDsStr,
		&inheritType, &r.CreatedAt, &r.UpdatedAt, &r.QuerySetId, &r.QueryLimit,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("role not found")
	}
	if err != nil {
		return nil, wrapErr(err, "scan role")
	}
	r.CreatedAt, r.UpdatedAt = unixSeconds(r.CreatedAt), unixSeconds(r.UpdatedAt)
	r.IsSystemRole = isSystem != 0
	r.InheritanceType = common.RoleInheritanceType(inheritType)
	r.PermissionIds, _ = unmarshalJSONSlice(permIDsStr)
	r.ChildRoleIds, _ = unmarshalJSONSlice(childIDsStr)
	return r, nil
}

// unixSeconds is a stored role time in seconds, the unit of common.Role. The columns
// hold nanoseconds where this store set the time and seconds where its caller did.
func unixSeconds(stored int64) int64 {
	const latestSeconds = 253402300799 // the end of year 9999
	if stored > latestSeconds {
		return stored / int64(time.Second)
	}
	return stored
}

func scanSubject(row *sql.Row) (*common.Subject, error) {
	subj := &common.Subject{}
	var roleIDsStr, attrsStr string
	var isActive int
	var subjType int32

	err := row.Scan(
		&subj.Id, &subjType, &subj.DisplayName, &subj.TenantId,
		&roleIDsStr, &attrsStr, &isActive, &subj.CreatedAt, &subj.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("subject not found")
	}
	if err != nil {
		return nil, wrapErr(err, "scan subject")
	}
	subj.Type = common.SubjectType(subjType)
	subj.IsActive = isActive != 0
	subj.RoleIds, _ = unmarshalJSONSlice(roleIDsStr)
	attrs, _ := unmarshalJSONStringMap(attrsStr)
	subj.Attributes = attrs
	return subj, nil
}

func scanSubjectRow(rows *sql.Rows) (*common.Subject, error) {
	subj := &common.Subject{}
	var roleIDsStr, attrsStr string
	var isActive int
	var subjType int32

	if err := rows.Scan(
		&subj.Id, &subjType, &subj.DisplayName, &subj.TenantId,
		&roleIDsStr, &attrsStr, &isActive, &subj.CreatedAt, &subj.UpdatedAt,
	); err != nil {
		return nil, wrapErr(err, "scan subject row")
	}
	subj.Type = common.SubjectType(subjType)
	subj.IsActive = isActive != 0
	subj.RoleIds, _ = unmarshalJSONSlice(roleIDsStr)
	attrs, _ := unmarshalJSONStringMap(attrsStr)
	subj.Attributes = attrs
	return subj, nil
}

func scanRoleAssignment(row *sql.Row) (*common.RoleAssignment, error) {
	a := &common.RoleAssignment{}
	var condsStr string
	var expiresAt sql.NullInt64

	err := row.Scan(
		&a.Id, &a.SubjectId, &a.RoleId, &a.TenantId,
		&condsStr, &expiresAt, &a.AssignedAt, &a.AssignedBy,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("role assignment not found")
	}
	if err != nil {
		return nil, wrapErr(err, "scan role assignment")
	}
	a.Conditions, _ = unmarshalJSONSlice(condsStr)
	if expiresAt.Valid {
		a.ExpiresAt = expiresAt.Int64
	}
	return a, nil
}

func scanRoleAssignmentRow(rows *sql.Rows) (*common.RoleAssignment, error) {
	a := &common.RoleAssignment{}
	var condsStr string
	var expiresAt sql.NullInt64

	if err := rows.Scan(
		&a.Id, &a.SubjectId, &a.RoleId, &a.TenantId,
		&condsStr, &expiresAt, &a.AssignedAt, &a.AssignedBy,
	); err != nil {
		return nil, wrapErr(err, "scan role assignment row")
	}
	a.Conditions, _ = unmarshalJSONSlice(condsStr)
	if expiresAt.Valid {
		a.ExpiresAt = expiresAt.Int64
	}
	return a, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func wrapErr(err error, op string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("sqlite rbac %s: %w", op, err)
}

// ensure SQLiteRBACStore satisfies the interface at compile time
var _ business.RBACStore = (*SQLiteRBACStore)(nil)
