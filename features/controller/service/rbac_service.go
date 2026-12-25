// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"fmt"

	"google.golang.org/grpc/metadata"

	"github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/rbac"
)

// injectJustification extracts a sensitive-operation justification from gRPC incoming
// metadata (key "x-justification") and adds it to the context via
// rbac.WithSensitiveOperationJustification. Callers that already carry justification
// in ctx (e.g. test helpers) are unaffected — the context value set by the caller
// takes precedence because rbac.GetSensitiveOperationJustification reads it directly.
func injectJustification(ctx context.Context) context.Context {
	// Already has justification — don't overwrite.
	if rbac.GetSensitiveOperationJustification(ctx) != "" {
		return ctx
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx
	}
	vals := md.Get("x-justification")
	if len(vals) == 0 {
		return ctx
	}
	return rbac.WithSensitiveOperationJustification(ctx, vals[0])
}

// RBACService implements the RBAC service
type RBACService struct {
	rbacManager rbac.RBACManager
}

// NewRBACService creates a new RBAC service
func NewRBACService(rbacManager rbac.RBACManager) *RBACService {
	return &RBACService{
		rbacManager: rbacManager,
	}
}

// Permission Management

func (s *RBACService) GetPermission(ctx context.Context, req *controller.GetPermissionRequest) (*controller.GetPermissionResponse, error) {
	if req.PermissionId == "" {
		return nil, fmt.Errorf("permission_id is required")
	}

	permission, err := s.rbacManager.GetPermission(ctx, req.PermissionId)
	if err != nil {
		return nil, fmt.Errorf("permission not found: %w", err)
	}

	return &controller.GetPermissionResponse{
		Permission: permission,
	}, nil
}

func (s *RBACService) ListPermissions(ctx context.Context, req *controller.ListPermissionsRequest) (*controller.ListPermissionsResponse, error) {
	permissions, err := s.rbacManager.ListPermissions(ctx, req.ResourceType)
	if err != nil {
		return nil, fmt.Errorf("failed to list permissions: %w", err)
	}

	return &controller.ListPermissionsResponse{
		Permissions: permissions,
	}, nil
}

// Role Management

func (s *RBACService) CreateRole(ctx context.Context, req *controller.CreateRoleRequest) (*controller.CreateRoleResponse, error) {
	if req.Role == nil {
		return nil, fmt.Errorf("role is required")
	}

	if req.Role.Id == "" {
		return nil, fmt.Errorf("role.id is required")
	}

	// M-AUTH-2: surface justification from gRPC metadata when not already in ctx.
	ctx = injectJustification(ctx)
	err := s.rbacManager.CreateRole(ctx, req.Role)
	if err != nil {
		return nil, fmt.Errorf("failed to create role: %w", err)
	}

	return &controller.CreateRoleResponse{
		Role: req.Role,
	}, nil
}

func (s *RBACService) GetRole(ctx context.Context, req *controller.GetRoleRequest) (*controller.GetRoleResponse, error) {
	if req.RoleId == "" {
		return nil, fmt.Errorf("role_id is required")
	}

	role, err := s.rbacManager.GetRole(ctx, req.RoleId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.GetRoleResponse{
		Role: role,
	}, nil
}

func (s *RBACService) ListRoles(ctx context.Context, req *controller.ListRolesRequest) (*controller.ListRolesResponse, error) {
	roles, err := s.rbacManager.ListRoles(ctx, req.TenantId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.ListRolesResponse{
		Roles: roles,
	}, nil
}

func (s *RBACService) UpdateRole(ctx context.Context, req *controller.UpdateRoleRequest) (*controller.UpdateRoleResponse, error) {
	if req.Role == nil {
		return nil, fmt.Errorf("role is required")
	}

	if req.Role.Id == "" {
		return nil, fmt.Errorf("role.id is required")
	}

	// M-AUTH-2: surface justification from gRPC metadata when not already in ctx.
	ctx = injectJustification(ctx)
	err := s.rbacManager.UpdateRole(ctx, req.Role)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.UpdateRoleResponse{
		Role: req.Role,
	}, nil
}

func (s *RBACService) DeleteRole(ctx context.Context, req *controller.DeleteRoleRequest) (*controller.DeleteRoleResponse, error) {
	if req.RoleId == "" {
		return nil, fmt.Errorf("role_id is required")
	}

	// M-AUTH-2: Add justification to context for sensitive operation
	if req.Justification != "" {
		ctx = rbac.WithSensitiveOperationJustification(ctx, req.Justification)
	}

	err := s.rbacManager.DeleteRole(ctx, req.RoleId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.DeleteRoleResponse{
		Success: true,
	}, nil
}

// Subject Management

func (s *RBACService) CreateSubject(ctx context.Context, req *controller.CreateSubjectRequest) (*controller.CreateSubjectResponse, error) {
	if req.Subject == nil {
		return nil, fmt.Errorf("subject is required")
	}

	if req.Subject.Id == "" {
		return nil, fmt.Errorf("subject.id is required")
	}

	err := s.rbacManager.CreateSubject(ctx, req.Subject)
	if err != nil {
		return nil, fmt.Errorf("subject already exists: %w", err)
	}

	return &controller.CreateSubjectResponse{
		Subject: req.Subject,
	}, nil
}

func (s *RBACService) GetSubject(ctx context.Context, req *controller.GetSubjectRequest) (*controller.GetSubjectResponse, error) {
	if req.SubjectId == "" {
		return nil, fmt.Errorf("subject_id is required")
	}

	subject, err := s.rbacManager.GetSubject(ctx, req.SubjectId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.GetSubjectResponse{
		Subject: subject,
	}, nil
}

func (s *RBACService) ListSubjects(ctx context.Context, req *controller.ListSubjectsRequest) (*controller.ListSubjectsResponse, error) {
	subjects, err := s.rbacManager.ListSubjects(ctx, req.TenantId, req.Type)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.ListSubjectsResponse{
		Subjects: subjects,
	}, nil
}

func (s *RBACService) UpdateSubject(ctx context.Context, req *controller.UpdateSubjectRequest) (*controller.UpdateSubjectResponse, error) {
	if req.Subject == nil {
		return nil, fmt.Errorf("subject is required")
	}

	if req.Subject.Id == "" {
		return nil, fmt.Errorf("subject.id is required")
	}

	err := s.rbacManager.UpdateSubject(ctx, req.Subject)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.UpdateSubjectResponse{
		Subject: req.Subject,
	}, nil
}

func (s *RBACService) DeleteSubject(ctx context.Context, req *controller.DeleteSubjectRequest) (*controller.DeleteSubjectResponse, error) {
	if req.SubjectId == "" {
		return nil, fmt.Errorf("subject_id is required")
	}

	err := s.rbacManager.DeleteSubject(ctx, req.SubjectId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.DeleteSubjectResponse{
		Success: true,
	}, nil
}

// Role Assignment

func (s *RBACService) AssignRole(ctx context.Context, req *controller.AssignRoleRequest) (*controller.AssignRoleResponse, error) {
	if req.Assignment == nil {
		return nil, fmt.Errorf("assignment is required")
	}

	if req.Assignment.SubjectId == "" {
		return nil, fmt.Errorf("assignment.subject_id is required")
	}

	if req.Assignment.RoleId == "" {
		return nil, fmt.Errorf("assignment.role_id is required")
	}

	// M-AUTH-2: surface justification from gRPC metadata when not already in ctx.
	ctx = injectJustification(ctx)
	err := s.rbacManager.AssignRole(ctx, req.Assignment)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.AssignRoleResponse{
		Assignment: req.Assignment,
	}, nil
}

func (s *RBACService) RevokeRole(ctx context.Context, req *controller.RevokeRoleRequest) (*controller.RevokeRoleResponse, error) {
	if req.SubjectId == "" {
		return nil, fmt.Errorf("subject_id is required")
	}

	if req.RoleId == "" {
		return nil, fmt.Errorf("role_id is required")
	}

	// M-AUTH-2: surface justification from gRPC metadata when not already in ctx.
	ctx = injectJustification(ctx)
	err := s.rbacManager.RevokeRole(ctx, req.SubjectId, req.RoleId, req.TenantId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.RevokeRoleResponse{
		Success: true,
	}, nil
}

func (s *RBACService) GetSubjectRoles(ctx context.Context, req *controller.GetSubjectRolesRequest) (*controller.GetSubjectRolesResponse, error) {
	if req.SubjectId == "" {
		return nil, fmt.Errorf("subject_id is required")
	}

	roles, err := s.rbacManager.GetSubjectRoles(ctx, req.SubjectId, req.TenantId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.GetSubjectRolesResponse{
		Roles: roles,
	}, nil
}

// Permission Checking

func (s *RBACService) CheckPermission(ctx context.Context, req *controller.CheckPermissionRequest) (*controller.CheckPermissionResponse, error) {
	if req.Request == nil {
		return nil, fmt.Errorf("request is required")
	}

	if req.Request.SubjectId == "" {
		return nil, fmt.Errorf("request.subject_id is required")
	}

	if req.Request.PermissionId == "" {
		return nil, fmt.Errorf("request.permission_id is required")
	}

	response, err := s.rbacManager.CheckPermission(ctx, req.Request)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.CheckPermissionResponse{
		Response: response,
	}, nil
}

func (s *RBACService) GetSubjectPermissions(ctx context.Context, req *controller.GetSubjectPermissionsRequest) (*controller.GetSubjectPermissionsResponse, error) {
	if req.SubjectId == "" {
		return nil, fmt.Errorf("subject_id is required")
	}

	permissions, err := s.rbacManager.GetSubjectPermissions(ctx, req.SubjectId, req.TenantId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.GetSubjectPermissionsResponse{
		Permissions: permissions,
	}, nil
}

// Role Hierarchy Management

func (s *RBACService) CreateRoleWithParent(ctx context.Context, req *controller.CreateRoleWithParentRequest) (*controller.CreateRoleWithParentResponse, error) {
	if req.Role == nil {
		return nil, fmt.Errorf("role is required")
	}

	if req.Role.Id == "" {
		return nil, fmt.Errorf("role.id is required")
	}

	// M-AUTH-2: surface justification from gRPC metadata when not already in ctx.
	ctx = injectJustification(ctx)
	err := s.rbacManager.CreateRoleWithParent(ctx, req.Role, req.ParentRoleId, req.InheritanceType)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.CreateRoleWithParentResponse{
		Role: req.Role,
	}, nil
}

func (s *RBACService) GetRoleHierarchy(ctx context.Context, req *controller.GetRoleHierarchyRequest) (*controller.GetRoleHierarchyResponse, error) {
	if req.RoleId == "" {
		return nil, fmt.Errorf("role_id is required")
	}

	hierarchy, err := s.rbacManager.GetRoleHierarchy(ctx, req.RoleId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	// Convert to protobuf hierarchy
	protoHierarchy := s.convertToProtoHierarchy(hierarchy)

	return &controller.GetRoleHierarchyResponse{
		Hierarchy: protoHierarchy,
	}, nil
}

func (s *RBACService) SetRoleParent(ctx context.Context, req *controller.SetRoleParentRequest) (*controller.SetRoleParentResponse, error) {
	if req.RoleId == "" {
		return nil, fmt.Errorf("role_id is required")
	}

	err := s.rbacManager.SetRoleParent(ctx, req.RoleId, req.ParentRoleId, req.InheritanceType)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.SetRoleParentResponse{
		Success: true,
	}, nil
}

func (s *RBACService) RemoveRoleParent(ctx context.Context, req *controller.RemoveRoleParentRequest) (*controller.RemoveRoleParentResponse, error) {
	if req.RoleId == "" {
		return nil, fmt.Errorf("role_id is required")
	}

	err := s.rbacManager.RemoveRoleParent(ctx, req.RoleId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	return &controller.RemoveRoleParentResponse{
		Success: true,
	}, nil
}

func (s *RBACService) ComputeEffectivePermissions(ctx context.Context, req *controller.ComputeEffectivePermissionsRequest) (*controller.ComputeEffectivePermissionsResponse, error) {
	if req.RoleId == "" {
		return nil, fmt.Errorf("role_id is required")
	}

	effectivePerms, err := s.rbacManager.ComputeRolePermissions(ctx, req.RoleId)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}

	// Convert to protobuf format
	protoEffectivePerms := s.convertToProtoEffectivePermissions(effectivePerms)

	return &controller.ComputeEffectivePermissionsResponse{
		EffectivePermissions: protoEffectivePerms,
	}, nil
}

func (s *RBACService) ValidateRoleHierarchy(ctx context.Context, req *controller.ValidateRoleHierarchyRequest) (*controller.ValidateRoleHierarchyResponse, error) {
	if req.RoleId == "" {
		return nil, fmt.Errorf("role_id is required")
	}

	err := s.rbacManager.ValidateRoleHierarchy(ctx, req.RoleId)
	if err != nil {
		return &controller.ValidateRoleHierarchyResponse{
			Valid:            false,
			ValidationErrors: []string{err.Error()},
		}, nil
	}

	return &controller.ValidateRoleHierarchyResponse{
		Valid:            true,
		ValidationErrors: []string{},
	}, nil
}

// Helper methods for type conversion

func (s *RBACService) convertToProtoHierarchy(hierarchy *rbac.RoleHierarchy) *controller.RoleHierarchy {
	if hierarchy == nil {
		return nil
	}

	// Validate role hierarchy depth is within reasonable bounds
	if hierarchy.Depth < 0 || hierarchy.Depth > 2147483647 {
		hierarchy.Depth = 0 // Default to root level for invalid depth
	}

	protoHierarchy := &controller.RoleHierarchy{
		Role: hierarchy.Role,
		// #nosec G115 -- the immediately preceding check bounds Depth to int32.
		Depth: int32(hierarchy.Depth), // Safe: bounds validated above
	}

	if hierarchy.Parent != nil {
		protoHierarchy.Parent = s.convertToProtoHierarchy(hierarchy.Parent)
	}

	for _, child := range hierarchy.Children {
		protoHierarchy.Children = append(protoHierarchy.Children, s.convertToProtoHierarchy(child))
	}

	return protoHierarchy
}

func (s *RBACService) convertToProtoEffectivePermissions(effectivePerms *rbac.EffectivePermissions) *controller.EffectivePermissions {
	if effectivePerms == nil {
		return nil
	}

	protoEffective := &controller.EffectivePermissions{
		RoleId:               effectivePerms.RoleID,
		DirectPermissions:    effectivePerms.DirectPermissions,
		InheritedPermissions: make(map[string]*controller.PermissionList),
		ConflictResolution:   make(map[string]*controller.ConflictResult),
		ComputedAt:           effectivePerms.ComputedAt.Unix(),
	}

	// Convert inherited permissions
	for roleID, permissions := range effectivePerms.InheritedPermissions {
		protoEffective.InheritedPermissions[roleID] = &controller.PermissionList{
			Permissions: permissions,
		}
	}

	// Convert conflict resolution
	for permID, conflict := range effectivePerms.ConflictResolution {
		protoEffective.ConflictResolution[permID] = &controller.ConflictResult{
			Permission:     conflict.Permission,
			SourceRoleId:   conflict.SourceRoleID,
			Resolution:     conflict.Resolution,
			ConflictedWith: conflict.ConflictedWith,
		}
	}

	return protoEffective
}
