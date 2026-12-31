// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package rbac

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/cfgis/cfgms/api/proto/common"
)

// AuthEngine implements the AuthorizationEngine interface
type AuthEngine struct {
	permissionStore PermissionStore
	roleStore       RoleStore
	subjectStore    SubjectStore
	assignmentStore RoleAssignmentStore
	hierarchyEngine *HierarchyEngine
}

// NewAuthEngine creates a new authorization engine
func NewAuthEngine(
	permissionStore PermissionStore,
	roleStore RoleStore,
	subjectStore SubjectStore,
	assignmentStore RoleAssignmentStore,
) *AuthEngine {
	return &AuthEngine{
		permissionStore: permissionStore,
		roleStore:       roleStore,
		subjectStore:    subjectStore,
		assignmentStore: assignmentStore,
	}
}

// SetHierarchyEngine wires a HierarchyEngine into this AuthEngine so that
// GetEffectivePermissions can traverse role inheritance chains.
func (e *AuthEngine) SetHierarchyEngine(he *HierarchyEngine) {
	e.hierarchyEngine = he
}

// isNotFoundError reports whether err is a "resource not found" error from the
// memory store. The memory store consistently includes "not found" in such errors.
func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "not found")
}

// accountAttribute marks the subject of an account.
const accountAttribute = "cfgms.account"

// MarkAccountSubject marks subject as the subject of an account. Its roles are
// recorded and listed, but give it no permission: the permissions of an account come
// from the account's own list.
func MarkAccountSubject(subject *common.Subject) {
	if subject.Attributes == nil {
		subject.Attributes = make(map[string]string, 1)
	}
	subject.Attributes[accountAttribute] = "true"
}

// IsAccountSubject reports whether subject was marked by MarkAccountSubject.
func IsAccountSubject(subject *common.Subject) bool {
	return subject.GetAttributes()[accountAttribute] == "true"
}

func (e *AuthEngine) isAccount(ctx context.Context, subjectID string) bool {
	subject, err := e.subjectStore.GetSubject(ctx, subjectID)
	return err == nil && IsAccountSubject(subject)
}

// noPermissionReason says why subject has no permission whatever its roles are, or "".
func noPermissionReason(subject *common.Subject) string {
	switch {
	case IsAccountSubject(subject):
		return "An account's permissions come from its own list, not from its roles"
	case !subject.IsActive:
		return "Subject is inactive"
	}
	return ""
}

// heldRoles returns the roles a subject holds in a tenant through an assignment that is
// valid now, or the reason why they could not be read. GetSubjectAssignments leaves out
// expired entries, which enforces ExpiresAt on break-glass and other time-limited ones.
func (e *AuthEngine) heldRoles(ctx context.Context, subjectID, tenantID string) ([]*common.Role, string) {
	assignments, err := e.assignmentStore.GetSubjectAssignments(ctx, subjectID, tenantID)
	if err != nil {
		return nil, fmt.Sprintf("Failed to get subject assignments: %v", err)
	}
	valid := make(map[string]bool, len(assignments))
	for _, a := range assignments {
		valid[a.RoleId] = true
	}
	roles, err := e.subjectStore.GetSubjectRoles(ctx, subjectID, tenantID)
	if err != nil {
		return nil, fmt.Sprintf("Failed to get subject roles: %v", err)
	}
	held := make([]*common.Role, 0, len(roles))
	for _, role := range roles {
		if valid[role.Id] {
			held = append(held, role)
		}
	}
	return held, ""
}

// CheckPermission checks if a subject has a specific permission. The subject of an
// account has none (MarkAccountSubject).
func (e *AuthEngine) CheckPermission(ctx context.Context, request *common.AccessRequest) (*common.AccessResponse, error) {
	// Get subject
	subject, err := e.subjectStore.GetSubject(ctx, request.SubjectId)
	if err != nil {
		return &common.AccessResponse{
			Granted: false,
			Reason:  fmt.Sprintf("Subject not found: %v", err),
		}, nil
	}

	if reason := noPermissionReason(subject); reason != "" {
		return &common.AccessResponse{Granted: false, Reason: reason}, nil
	}

	roles, reason := e.heldRoles(ctx, request.SubjectId, request.TenantId)
	if reason != "" {
		return &common.AccessResponse{Granted: false, Reason: reason}, nil
	}

	var appliedRoles []string
	var appliedPermissions []string

	// Check each role for the required permission
	for _, role := range roles {
		appliedRoles = append(appliedRoles, role.Name)

		// Get role permissions
		permissions, err := e.roleStore.GetRolePermissions(ctx, role.Id)
		if err != nil {
			if isNotFoundError(err) {
				continue // Role may have been deleted; skip and keep evaluating
			}
			return nil, fmt.Errorf("failed to get permissions for role %s: %w", role.Id, err)
		}

		// Check if any permission matches the request
		for _, perm := range permissions {
			if e.permissionMatches(perm, request.PermissionId) {
				appliedPermissions = append(appliedPermissions, perm.Name)
				return &common.AccessResponse{
					Granted:            true,
					Reason:             fmt.Sprintf("Access granted via role '%s' with permission '%s'", role.Name, perm.Name),
					AppliedRoles:       appliedRoles,
					AppliedPermissions: appliedPermissions,
				}, nil
			}
		}
	}

	return &common.AccessResponse{
		Granted: false,
		Reason:  fmt.Sprintf("No role grants permission '%s' for tenant '%s'", request.PermissionId, request.TenantId),
	}, nil
}

// GetSubjectPermissions retrieves all permissions for a subject in a tenant context
func (e *AuthEngine) GetSubjectPermissions(ctx context.Context, subjectID, tenantID string) ([]*common.Permission, error) {
	if e.isAccount(ctx, subjectID) {
		return nil, nil
	}

	// Get subject's roles
	roles, err := e.subjectStore.GetSubjectRoles(ctx, subjectID, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to get subject roles: %w", err)
	}

	// Collect all permissions from all roles (deduplicating)
	permissionMap := make(map[string]*common.Permission)

	for _, role := range roles {
		permissions, err := e.roleStore.GetRolePermissions(ctx, role.Id)
		if err != nil {
			if isNotFoundError(err) {
				continue // Role may have been deleted; skip and keep collecting
			}
			return nil, fmt.Errorf("failed to get permissions for role %s: %w", role.Id, err)
		}

		for _, perm := range permissions {
			permissionMap[perm.Id] = perm
		}
	}

	// Convert map to slice
	var permissions []*common.Permission
	for _, perm := range permissionMap {
		permissions = append(permissions, perm)
	}

	return permissions, nil
}

// ValidateAccess performs comprehensive access validation with context
func (e *AuthEngine) ValidateAccess(ctx context.Context, authContext *common.AuthorizationContext, requiredPermission string) (*common.AccessResponse, error) {
	request := &common.AccessRequest{
		SubjectId:    authContext.SubjectId,
		PermissionId: requiredPermission,
		TenantId:     authContext.TenantId,
		Context:      authContext.Environment,
	}

	// Add resource attributes to context if available
	if authContext.ResourceAttributes != nil {
		if request.Context == nil {
			request.Context = make(map[string]string)
		}
		for k, v := range authContext.ResourceAttributes {
			request.Context["resource."+k] = v
		}
	}

	return e.CheckPermission(ctx, request)
}

// permissionMatches checks if a permission matches the requested permission ID
// Supports exact matches and wildcard patterns
func (e *AuthEngine) permissionMatches(permission *common.Permission, requestedPermission string) bool {
	// Literal "*" is not a wildcard match; use "prefix.*" syntax for namespace wildcards.
	if permission.Id == "*" {
		return false
	}

	// Exact match
	if permission.Id == requestedPermission {
		return true
	}

	// Wildcard pattern matching (simple implementation)
	// For example: "steward.*" matches "steward.register", "steward.heartbeat", etc.
	if strings.HasSuffix(permission.Id, ".*") {
		prefix := strings.TrimSuffix(permission.Id, ".*")
		return strings.HasPrefix(requestedPermission, prefix+".")
	}

	// System admin has access to everything
	if permission.Id == "system.admin" {
		return true
	}

	return false
}

// GetEffectivePermissions gets all effective permissions for a subject considering role hierarchy.
// When a HierarchyEngine is wired, it calls ComputeEffectivePermissions for each role the
// subject holds, merges direct and inherited permissions, and deduplicates by permission ID.
// Falls back to GetSubjectPermissions when no HierarchyEngine is available.
func (e *AuthEngine) GetEffectivePermissions(ctx context.Context, subjectID, tenantID string) ([]*common.Permission, error) {
	if e.hierarchyEngine == nil {
		return e.GetSubjectPermissions(ctx, subjectID, tenantID)
	}
	if e.isAccount(ctx, subjectID) {
		return nil, nil
	}

	roles, err := e.subjectStore.GetSubjectRoles(ctx, subjectID, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to get subject roles: %w", err)
	}

	permissionMap := make(map[string]*common.Permission)

	for _, role := range roles {
		effective, err := e.hierarchyEngine.ComputeEffectivePermissions(ctx, role.Id)
		if err != nil {
			// Role may have been deleted between GetSubjectRoles and hierarchy computation; skip.
			slog.Warn("rbac: skipping role in GetEffectivePermissions", "role_id", role.Id, "error", err)
			continue
		}

		for _, perm := range effective.DirectPermissions {
			permissionMap[perm.Id] = perm
		}
		for _, perms := range effective.InheritedPermissions {
			for _, perm := range perms {
				permissionMap[perm.Id] = perm
			}
		}
	}

	permissions := make([]*common.Permission, 0, len(permissionMap))
	for _, perm := range permissionMap {
		permissions = append(permissions, perm)
	}

	return permissions, nil
}

// Verify that AuthEngine implements the AuthorizationEngine interface
var _ AuthorizationEngine = (*AuthEngine)(nil)
