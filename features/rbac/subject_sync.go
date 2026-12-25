// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package rbac

import (
	"context"
	"fmt"
	"slices"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
)

// Every controller node loads RBAC records into memory once, at start. The methods in
// this file bring single records up to date from the durable store, which all nodes
// share. They read with a system context: the refresh is internal to the controller,
// and the caller's own tenant scope is checked on the record afterwards.

// ReloadSubject replaces the in-memory copy of one subject, its role assignments and
// the roles they name with what the durable store holds. A subject that is gone from
// the durable store is dropped. It fails, and changes nothing, when the durable store
// cannot be read. Permission checks do not call it.
func (m *Manager) ReloadSubject(ctx context.Context, subjectID string) error {
	// syncMu keeps a local write from landing between the read and the replace.
	m.syncMu.Lock()
	defer m.syncMu.Unlock()

	return m.reloadSubjectLocked(ctx, subjectID)
}

// HoldsRole reports whether the subject already holds the assignment's role in its
// tenant with no expiry and no condition.
func (m *Manager) HoldsRole(ctx context.Context, assignment *common.RoleAssignment) bool {
	return m.holdsPermanentAssignment(ctx, assignment)
}

// reloadSubjectLocked is ReloadSubject for a caller that holds syncMu.
func (m *Manager) reloadSubjectLocked(ctx context.Context, subjectID string) error {
	if m.rbacStore == nil {
		return nil
	}
	ctx = ctxkeys.WithSystem(ctx)

	subject, err := m.durableSubject(ctx, subjectID)
	if err != nil {
		return fmt.Errorf("failed to read subject: %w", err)
	}
	if subject == nil {
		m.store.ReplaceSubject(subjectID, nil, nil, nil)
		return nil
	}
	assignments, err := m.rbacStore.ListRoleAssignments(ctx, subjectID, "", "")
	if err != nil {
		return fmt.Errorf("failed to read role assignments: %w", err)
	}
	// An assignment made in a tenant the subject has left never counts.
	assignments = slices.DeleteFunc(assignments, func(a *common.RoleAssignment) bool {
		return a.TenantId != subject.TenantId
	})
	roles := make(map[string]*common.Role, len(assignments))
	for _, a := range assignments {
		if roles[a.RoleId], err = m.durableRole(ctx, a.RoleId); err != nil {
			return fmt.Errorf("failed to read role: %w", err)
		}
	}
	m.store.ReplaceSubject(subjectID, subject, assignments, roles)
	return nil
}

// ReloadRole brings one role in line with the durable store: a role created or changed
// on another node is loaded, and one the store no longer holds is dropped (never a system
// role, which the memory store does not delete).
func (m *Manager) ReloadRole(ctx context.Context, roleID string) error {
	if m.rbacStore == nil {
		return nil
	}
	m.syncMu.Lock()
	defer m.syncMu.Unlock()

	role, err := m.durableRole(ctxkeys.WithSystem(ctx), roleID)
	if err != nil {
		return fmt.Errorf("failed to read role: %w", err)
	}
	if role != nil {
		m.store.ReplaceRole(role)
		return nil
	}
	if held, err := m.store.GetRole(ctx, roleID); err == nil && !held.IsSystemRole {
		return m.store.DeleteRole(ctx, roleID)
	}
	return nil
}

// durableRecord returns the stored record, or nil when the store holds none. The
// providers report a missing row with a plain error, so a failed read is confirmed by a
// listing: only a listing that succeeds without the ID means "absent".
func durableRecord[T interface {
	comparable
	GetId() string
}](id string, get func() (T, error), list func() ([]T, error)) (T, error) {
	var none T
	record, err := get()
	if err == nil {
		return record, nil
	}
	all, listErr := list()
	if listErr != nil {
		return none, listErr
	}
	for _, r := range all {
		if r.GetId() == id {
			return none, err
		}
	}
	return none, nil
}

func (m *Manager) durableSubject(ctx context.Context, id string) (*common.Subject, error) {
	return durableRecord(id,
		func() (*common.Subject, error) { return m.rbacStore.GetSubject(ctx, id) },
		func() ([]*common.Subject, error) {
			return m.rbacStore.ListSubjects(ctx, "", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
		})
}

func (m *Manager) durableRole(ctx context.Context, id string) (*common.Role, error) {
	return durableRecord(id,
		func() (*common.Role, error) { return m.rbacStore.GetRole(ctx, id) },
		func() ([]*common.Role, error) { return m.rbacStore.ListRoles(ctx, "") })
}

// removeDurableSubject deletes the stored role assignments of a subject and then the
// subject itself, and reports whether the store held the subject. Rows that are
// already gone are the desired state, not an error.
func (m *Manager) removeDurableSubject(ctx context.Context, id string) (bool, error) {
	if m.rbacStore == nil {
		return false, nil
	}
	if err := m.removeDurableAssignments(ctx, id); err != nil {
		return false, err
	}
	subject, err := m.durableSubject(ctx, id)
	if err != nil || subject == nil {
		return false, err
	}
	if err := m.rbacStore.DeleteSubject(ctx, id); err != nil {
		if left, readErr := m.durableSubject(ctx, id); readErr != nil || left != nil {
			return true, err
		}
	}
	return true, nil
}

func (m *Manager) removeDurableAssignments(ctx context.Context, subjectID string) error {
	assignments, err := m.rbacStore.ListRoleAssignments(ctx, subjectID, "", "")
	if err != nil {
		return err
	}
	// One delete removes every row of a role and tenant.
	done := make(map[[2]string]bool, len(assignments))
	for _, a := range assignments {
		key := [2]string{a.RoleId, a.TenantId}
		if done[key] {
			continue
		}
		done[key] = true
		if err := m.rbacStore.DeleteRoleAssignment(ctx, subjectID, a.RoleId, a.TenantId); err != nil {
			left, readErr := m.rbacStore.ListRoleAssignments(ctx, subjectID, a.RoleId, a.TenantId)
			if readErr != nil || len(left) > 0 {
				return err
			}
		}
	}
	return nil
}

// holdsPermanentAssignment reports whether the subject already holds the assignment's
// role in its tenant with no expiry and no condition, so that another assignment
// would add nothing.
func (m *Manager) holdsPermanentAssignment(ctx context.Context, assignment *common.RoleAssignment) bool {
	held, err := m.store.GetSubjectAssignments(ctx, assignment.SubjectId, assignment.TenantId)
	if err != nil {
		return false
	}
	for _, a := range held {
		if a.RoleId == assignment.RoleId && a.ExpiresAt == 0 && len(a.Conditions) == 0 {
			return true
		}
	}
	return false
}
