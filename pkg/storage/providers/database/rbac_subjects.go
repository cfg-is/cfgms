// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/api/proto/common"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Subject management

// StoreSubject implements RBACStore.StoreSubject
func (s *DatabaseRBACStore) StoreSubject(ctx context.Context, subject *common.Subject) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// H-TENANT-1: Validate tenant access before storing subject (security audit finding)
	// Subjects are never system-wide, always tenant-specific
	if err := s.validateTenantAccess(ctx, subject.TenantId, false); err != nil {
		return err
	}

	// Begin transaction
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	args, err := subjectUpsertArgs(subject)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, upsertSubjectSQL, args...); err != nil {
		return fmt.Errorf("failed to store subject: %w", err)
	}

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// upsertSubjectSQL writes a subject. query_set_id is written by an insert alone:
// SetSubjectQuerySet is the one change of it on a stored subject.
const upsertSubjectSQL = `
	INSERT INTO rbac_subjects (id, type, display_name, tenant_id, role_ids, is_active, attributes, query_set_id)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	ON CONFLICT (id) DO UPDATE SET
		type = EXCLUDED.type,
		display_name = EXCLUDED.display_name,
		tenant_id = EXCLUDED.tenant_id,
		role_ids = EXCLUDED.role_ids,
		is_active = EXCLUDED.is_active,
		attributes = EXCLUDED.attributes,
		updated_at = NOW()
`

// subjectUpsertArgs are the arguments of upsertSubjectSQL.
func subjectUpsertArgs(subject *common.Subject) ([]any, error) {
	roleIDsJSON, err := json.Marshal(subject.RoleIds)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize role IDs for subject %s: %w", subject.Id, err)
	}
	attributesJSON, err := json.Marshal(subject.Attributes)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize attributes for subject %s: %w", subject.Id, err)
	}
	return []any{subject.Id, int32(subject.Type), subject.DisplayName, subject.TenantId,
		roleIDsJSON, subject.IsActive, attributesJSON, subject.QuerySetId}, nil
}

const selectSubjectsSQL = `SELECT id, type, display_name, tenant_id, role_ids, is_active, attributes, query_set_id FROM rbac_subjects`

// scanSubject reads one row of selectSubjectsSQL.
func scanSubject(row interface{ Scan(dest ...any) error }) (*common.Subject, error) {
	subject := &common.Subject{}
	var subjectType int32
	var roleIDsJSON, attributesJSON []byte
	if err := row.Scan(&subject.Id, &subjectType, &subject.DisplayName, &subject.TenantId,
		&roleIDsJSON, &subject.IsActive, &attributesJSON, &subject.QuerySetId); err != nil {
		return nil, err
	}
	subject.Type = common.SubjectType(subjectType)
	if err := json.Unmarshal(roleIDsJSON, &subject.RoleIds); err != nil {
		return nil, fmt.Errorf("failed to deserialize role IDs: %w", err)
	}
	if err := json.Unmarshal(attributesJSON, &subject.Attributes); err != nil {
		return nil, fmt.Errorf("failed to deserialize attributes: %w", err)
	}
	return subject, nil
}

// GetSubject implements RBACStore.GetSubject
func (s *DatabaseRBACStore) GetSubject(ctx context.Context, id string) (*common.Subject, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	return s.getSubjectLocked(ctx, id)
}

// getSubjectLocked performs the GetSubject query and tenant-access check
// without acquiring s.mutex. Callers must already hold either the read or
// write lock (Issue #4351: DeleteSubject holds the write lock and cannot call
// the exported GetSubject, which re-acquires a read lock on the same
// non-reentrant sync.RWMutex).
func (s *DatabaseRBACStore) getSubjectLocked(ctx context.Context, id string) (*common.Subject, error) {
	subject, err := scanSubject(s.db.QueryRowContext(ctx, selectSubjectsSQL+` WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("subject not found: %s", id)
		}
		return nil, fmt.Errorf("failed to get subject: %w", err)
	}

	// H-TENANT-1: Validate tenant access before returning subject (security audit finding)
	// Subjects are never system-wide, always tenant-specific
	if err := s.validateTenantAccess(ctx, subject.TenantId, false); err != nil {
		return nil, err
	}

	return subject, nil
}

// listSubjectsQuery is the listing of the subjects of tenantID and subjectType, each
// of which is left out of the filter when empty.
func listSubjectsQuery(tenantID string, subjectType common.SubjectType) (string, []any) {
	switch {
	case tenantID != "" && subjectType != common.SubjectType_SUBJECT_TYPE_UNSPECIFIED:
		return selectSubjectsSQL + ` WHERE tenant_id = $1 AND type = $2 ORDER BY display_name`,
			[]any{tenantID, int32(subjectType)}
	case tenantID != "":
		return selectSubjectsSQL + ` WHERE tenant_id = $1 ORDER BY type, display_name`, []any{tenantID}
	case subjectType != common.SubjectType_SUBJECT_TYPE_UNSPECIFIED:
		return selectSubjectsSQL + ` WHERE type = $1 ORDER BY tenant_id, display_name`, []any{int32(subjectType)}
	}
	return selectSubjectsSQL + ` ORDER BY tenant_id, type, display_name`, nil
}

// ListSubjects implements RBACStore.ListSubjects
func (s *DatabaseRBACStore) ListSubjects(ctx context.Context, tenantID string, subjectType common.SubjectType) ([]*common.Subject, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	query, args := listSubjectsQuery(tenantID, subjectType)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list subjects: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var subjects []*common.Subject

	for rows.Next() {
		subject, err := scanSubject(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan subject: %w", err)
		}
		subjects = append(subjects, subject)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating subjects: %w", err)
	}

	return subjects, nil
}

// SetSubjectQuerySet implements business.RBACStore.
func (s *DatabaseRBACStore) SetSubjectQuerySet(ctx context.Context, subjectID, tenantID, previous, next string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// The UPDATE writes a subject of tenantID only, so this validates the caller.
	if err := s.validateTenantAccess(ctx, tenantID, false); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx,
		`UPDATE rbac_subjects SET query_set_id = $3, updated_at = NOW() WHERE id = $1 AND tenant_id = $2 AND query_set_id = $4`,
		subjectID, tenantID, next, previous)
	if err != nil {
		return fmt.Errorf("failed to change subject: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rows == 0 {
		return unchangedSubject(ctx, tx, subjectID)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}
	return nil
}

// unchangedSubject says why SetSubjectQuerySet wrote nothing.
func unchangedSubject(ctx context.Context, tx *sql.Tx, subjectID string) error {
	var found int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM rbac_subjects WHERE id = $1`, subjectID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("subject not found: %s", subjectID)
	}
	if err != nil {
		return fmt.Errorf("failed to get subject: %w", err)
	}
	return business.ErrSubjectQuerySetChanged
}

// UpdateSubject implements RBACStore.UpdateSubject
func (s *DatabaseRBACStore) UpdateSubject(ctx context.Context, subject *common.Subject) error {
	// Same implementation as StoreSubject due to ON CONFLICT DO UPDATE
	return s.StoreSubject(ctx, subject)
}

// DeleteSubject implements RBACStore.DeleteSubject
func (s *DatabaseRBACStore) DeleteSubject(ctx context.Context, id string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// H-TENANT-1: Fetch subject first to validate tenant access (security audit finding).
	// Uses getSubjectLocked, not GetSubject: GetSubject takes a read lock, and this
	// method already holds the write lock above — sync.RWMutex is not reentrant, so
	// calling GetSubject here deadlocked every DeleteSubject call (Issue #4351).
	_, err := s.getSubjectLocked(ctx, id)
	if err != nil {
		return err
	}

	// Tenant validation already performed in getSubjectLocked
	// Proceed with deletion

	return s.deleteByIDLocked(ctx, `DELETE FROM rbac_subjects WHERE id = $1`, "subject", id)
}
