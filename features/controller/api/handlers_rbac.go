// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/api/proto/common"
	controller "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// isWithinTenantScope is defined in middleware.go and shared across RBAC and
// tenant handlers.

// Role field bounds enforced at the API boundary. Role names and descriptions are
// operator-supplied free text that is rendered in the web UI and written to audit
// events, so both are length-bounded and rejected when they carry control
// characters (log/audit-record injection).
const (
	maxRoleNameLength        = 128
	maxRoleDescriptionLength = 512
)

// Role validation errors. Each message is caller-facing and discloses nothing
// about controller internals.
var (
	errRoleNameRequired       = errors.New("role name is required")
	errRoleNameTooLong        = fmt.Errorf("role name must be at most %d characters", maxRoleNameLength)
	errRoleDescriptionTooLong = fmt.Errorf("role description must be at most %d characters", maxRoleDescriptionLength)
	errRoleControlCharacters  = errors.New("role name and description must not contain control characters")
)

// validateRoleFields validates operator-supplied role fields and returns the
// trimmed name and description. The error message is safe to return to the caller.
func validateRoleFields(name, description string) (string, string, error) {
	trimmedName := strings.TrimSpace(name)
	trimmedDescription := strings.TrimSpace(description)
	if trimmedName == "" {
		return "", "", errRoleNameRequired
	}
	if len(trimmedName) > maxRoleNameLength {
		return "", "", errRoleNameTooLong
	}
	if len(trimmedDescription) > maxRoleDescriptionLength {
		return "", "", errRoleDescriptionTooLong
	}
	if strings.ContainsFunc(trimmedName, isControlRune) || strings.ContainsFunc(trimmedDescription, isControlRune) {
		return "", "", errRoleControlCharacters
	}
	return trimmedName, trimmedDescription, nil
}

// isControlRune reports whether r is a C0/C1 control character.
func isControlRune(r rune) bool {
	return r < 0x20 || (r >= 0x7F && r <= 0x9F)
}

// roleReadableByTenant reports whether callerTenant may read role. The rule matches
// the visibility ListRoles applies (own-subtree roles plus system roles), extended
// with subtree scope and the unscoped ("") admin mTLS path, so a role can never be
// fetched by ID that the same caller cannot see in the list.
func (s *Server) roleReadableByTenant(ctx context.Context, role *common.Role, callerTenant string) bool {
	return role != nil && (role.IsSystemRole || callerTenant == "" || s.isWithinTenantScope(ctx, callerTenant, role.TenantId)) //architecture:allow-root-scope -- unrestricted callers keep global scope; a boundary-subject root caller is decided by authorizeCrossingRead at the read site
}

// getStoredRole reads a role as the durable store holds it now, so that a change or a
// delete made on another node is seen. storeErr reports a store that could not be read.
func (s *Server) getStoredRole(ctx context.Context, roleID string) (resp *controller.GetRoleResponse, err, storeErr error) {
	if s.rbacManager != nil {
		if storeErr = s.rbacManager.ReloadRole(ctx, roleID); storeErr != nil {
			return nil, nil, storeErr
		}
	}
	resp, err = s.rbacService.GetRole(ctx, &controller.GetRoleRequest{RoleId: roleID})
	return resp, err, nil
}

// loadRoleForWrite loads roleID and confirms callerTenant may act on it, writing the
// HTTP error response and returning false when it does not.
//
// A role outside callerTenant's subtree is reported as 404: confirming its existence
// to a caller outside that subtree is itself a disclosure. System roles are 403 —
// they are visible to every tenant but owned by none, so no tenant operator may
// edit or delete them (the store rejects system-role deletion as well).
func (s *Server) loadRoleForWrite(w http.ResponseWriter, r *http.Request, roleID, callerTenant, action string) (*common.Role, bool) {
	resp, err, storeErr := s.getStoredRole(r.Context(), roleID)
	if storeErr != nil {
		s.logger.Error("Failed to read the role from the store", "role_id", logging.SanitizeLogValue(roleID),
			"action", action, "error", logging.SanitizeLogValue(storeErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up role", "STORE_ERROR")
		return nil, false
	}
	if err != nil || resp.Role == nil {
		errText := ""
		if err != nil {
			errText = err.Error()
		}
		s.logger.Error("Failed to get role", "role_id", logging.SanitizeLogValue(roleID),
			"action", action, "error", logging.SanitizeLogValue(errText))
		s.writeErrorResponse(w, http.StatusNotFound, "Role not found", "ROLE_NOT_FOUND")
		return nil, false
	}

	if resp.Role.IsSystemRole {
		s.writeErrorResponse(w, http.StatusForbidden, "System roles cannot be "+action, "SYSTEM_ROLE_IMMUTABLE")
		return nil, false
	}

	// tenantAccessForScope also holds a root caller subject to the ADR-025
	// crossing boundary to a crossing for a role owned by a tenant below root
	// (Issue #4665).
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, resp.Role.TenantId, "role "+action); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, resp.Role.TenantId) {
			s.logger.Warn("Blocked cross-tenant role write",
				"role_id", logging.SanitizeLogValue(roleID),
				"caller_tenant", logging.SanitizeLogValue(callerTenant),
				"action", action)
			s.writeErrorResponse(w, http.StatusNotFound, "Role not found", "ROLE_NOT_FOUND")
		}
		return nil, false
	}

	return resp.Role, true
}

// permissionsListed reports whether the controller lists every ID in permissionIDs, the
// catalog of handleListPermissions. It answers 400 with the first ID that is not listed.
func (s *Server) permissionsListed(w http.ResponseWriter, r *http.Request, permissionIDs []string) bool {
	// The validation middleware sees only the exact key of a JSON content type.
	if len(permissionIDs) > maxRolePermissions {
		s.writeErrorResponse(w, http.StatusBadRequest,
			fmt.Sprintf("A role holds at most %d permissions", maxRolePermissions), "VALIDATION_ERROR")
		return false
	}
	resp, err := s.rbacService.ListPermissions(r.Context(), &controller.ListPermissionsRequest{})
	if err != nil {
		s.logger.Error("Failed to list permissions", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to check the permissions", "INTERNAL_ERROR")
		return false
	}
	listed := make(map[string]bool, len(resp.Permissions))
	for _, perm := range resp.Permissions {
		listed[perm.Id] = true
	}
	for _, id := range permissionIDs {
		if !listed[id] {
			s.writeErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("Unknown permission ID %q", id[:min(len(id), maxPermissionIDBytes)]), "UNKNOWN_PERMISSION")
			return false
		}
	}
	return true
}

// roleWriteContext is the context of a role write in tenantID, which the handler has
// authorised for the caller. It carries the M-AUTH-2 justification of the request.
func roleWriteContext(r *http.Request, tenantID string) context.Context {
	ctx := rbac.WithRoleTenant(r.Context(), tenantID)
	if justification := r.Header.Get("X-Justification"); justification != "" {
		ctx = rbac.WithSensitiveOperationJustification(ctx, justification)
	}
	return ctx
}

// writeRoleWriteError answers a role create, update or delete the RBAC service refused
// or failed: 409 when the role's query set or query limit was changed in between.
func (s *Server) writeRoleWriteError(w http.ResponseWriter, message, roleID string, err error) {
	if errors.Is(err, business.ErrRoleQuerySetChanged) {
		s.writeErrorResponse(w, http.StatusConflict, "The query set of the role was changed; read the role again", "VERSION_CONFLICT")
		return
	}
	if errors.Is(err, business.ErrRoleQueryLimitChanged) {
		s.writeErrorResponse(w, http.StatusConflict, "The query limit of the role was changed; read the role again", "QUERY_LIMIT_CONFLICT")
		return
	}
	s.logger.Error(message, "role_id", logging.SanitizeLogValue(roleID), "error", logging.SanitizeLogValue(err.Error()))
	if errors.Is(err, rbac.ErrJustificationRequired) || errors.Is(err, rbac.ErrJustificationLength) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"The X-Justification header is required (10-1000 bytes)", "JUSTIFICATION_REQUIRED")
		return
	}
	s.writeErrorResponse(w, http.StatusInternalServerError, message, "INTERNAL_ERROR")
}

// handleListPermissions handles GET /api/v1/rbac/permissions
//
// Permissions are a fixed, controller-wide catalog (features/rbac's permission
// registry), not a tenant-owned resource: no PermissionInfo carries a TenantID and
// none of the RBAC service's list/get calls take a tenant filter. There is no
// owning tenant to scope this read against (same reasoning as
// handlers_modules_list.go's module catalog, Issue #4335).
//
//architecture:allow-unscoped-tenant-read -- controller-wide permission catalog, no owning tenant (Issue #4336)
func (s *Server) handleListPermissions(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	// Get resource_type filter from query params
	resourceType := r.URL.Query().Get("resource_type")

	// Create gRPC request
	req := &controller.ListPermissionsRequest{
		ResourceType: resourceType,
	}

	// Call gRPC service
	resp, err := s.rbacService.ListPermissions(r.Context(), req)
	if err != nil {
		s.logger.Error("Failed to list permissions", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list permissions", "INTERNAL_ERROR")
		return
	}

	// Convert to API response
	var permissions []PermissionInfo
	for _, perm := range resp.Permissions {
		permissions = append(permissions, PermissionInfo{
			ID:           perm.Id,
			Name:         perm.Name,
			Description:  perm.Description,
			ResourceType: perm.ResourceType,
			Actions:      perm.Actions,
		})
	}

	s.writeSuccessResponse(w, permissions)
}

// handleGetPermission handles GET /api/v1/rbac/permissions/{id}
//
// Same controller-wide permission catalog as handleListPermissions above; {id}
// names a permission definition, not a tenant-owned resource.
//
//architecture:allow-unscoped-tenant-read -- controller-wide permission catalog, no owning tenant (Issue #4336)
func (s *Server) handleGetPermission(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	vars := mux.Vars(r)
	permissionID := vars["id"]

	if permissionID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Permission ID is required", "MISSING_PERMISSION_ID")
		return
	}

	// Create gRPC request
	req := &controller.GetPermissionRequest{
		PermissionId: permissionID,
	}

	// Call gRPC service
	resp, err := s.rbacService.GetPermission(r.Context(), req)
	if err != nil {
		s.logger.Error("Failed to get permission", "permission_id", logging.SanitizeLogValue(permissionID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusNotFound, "Permission not found", "PERMISSION_NOT_FOUND")
		return
	}

	// Convert to API response
	permission := PermissionInfo{
		ID:           resp.Permission.Id,
		Name:         resp.Permission.Name,
		Description:  resp.Permission.Description,
		ResourceType: resp.Permission.ResourceType,
		Actions:      resp.Permission.Actions,
	}

	s.writeSuccessResponse(w, permission)
}

// handleListRoles handles GET /api/v1/rbac/roles
func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}

	// A boundary-subject root caller sees system roles, root's own roles and those
	// of tenants under a crossing, so each crossing tenant is listed as well.
	readScope := s.tenantReadScope(r, "GET /api/v1/rbac/roles")
	defer readScope.LogSummary()
	listTenants := []string{tenantID}
	for _, crossed := range readScope.CrossingTenants() {
		if crossed != tenantID {
			listTenants = append(listTenants, crossed)
		}
	}

	listed, err := s.listRolesOfTenants(r.Context(), listTenants)
	if err != nil {
		s.logger.Error("Failed to list roles", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list roles", "INTERNAL_ERROR")
		return
	}

	// Convert to API response
	var roles []RoleInfo
	for _, role := range listed {
		if !role.IsSystemRole && readScope.Skips(role.TenantId) {
			continue
		}
		roles = append(roles, roleInfoOf(role, role.QuerySetId))
	}

	s.writeSuccessResponse(w, roles)
}

// listRolesOfTenants returns the roles of the tenants, each once, as the durable store
// holds them now: this node's memory misses what another node changed.
func (s *Server) listRolesOfTenants(ctx context.Context, tenants []string) ([]*common.Role, error) {
	if s.rbacManager == nil {
		return nil, errors.New("no RBAC manager")
	}
	var listed []*common.Role
	seen := make(map[string]struct{})
	for _, tenantID := range tenants {
		roles, err := s.rbacManager.ListStoredRoles(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		for _, role := range roles {
			if _, dup := seen[role.Id]; dup {
				continue
			}
			seen[role.Id] = struct{}{}
			listed = append(listed, role)
		}
	}
	return listed, nil
}

// roleInfoOf is a role as the API shows it, with the query set it holds now and the
// query limit of role.
func roleInfoOf(role *common.Role, querySetID string) RoleInfo {
	return RoleInfo{
		ID:          role.Id,
		Name:        role.Name,
		Description: role.Description,
		Permissions: role.PermissionIds, // Use permission_ids
		TenantID:    role.TenantId,
		QuerySetID:  querySetID,
		QueryLimit:  role.QueryLimit,
		CreatedAt:   time.Unix(role.CreatedAt, 0),
		UpdatedAt:   time.Unix(role.UpdatedAt, 0),
	}
}

// decodeRole reads the body of a role create or update, limited in size, and checks
// and trims its name and description. It writes 400 and returns false otherwise.
func (s *Server) decodeRole(w http.ResponseWriter, r *http.Request) (RoleInfo, bool) {
	var role RoleInfo
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, querySetMaxBody)).Decode(&role); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return role, false
	}
	var err error
	if role.Name, role.Description, err = validateRoleFields(role.Name, role.Description); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_ROLE")
		return role, false
	}
	return role, true
}

// newRoleTenant is the tenant of a new role that names requested: a tenant caller that
// names no tenant means its own.
func newRoleTenant(scope ctxkeys.TenantScope, requested string) string {
	if requested == "" && scope.IsTenant() {
		return scope.Path()
	}
	return requested
}

// newRoleQueryLimit checks the limit a new role names and returns the one the audit
// trail records: 0 for none and for the default, which a role gets without naming it.
func (s *Server) newRoleQueryLimit(w http.ResponseWriter, limit int32) (int32, bool) {
	if business.CheckNamedQueryLimit(limit) != nil {
		s.writeInvalidQueryLimit(w, queryLimitRangeText)
		return 0, false
	}
	if limit == business.DefaultQueryLimit {
		return 0, true
	}
	return limit, true
}

// handleCreateRole handles POST /api/v1/rbac/roles
func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	roleInfo, ok := s.decodeRole(w, r)
	if !ok {
		return
	}

	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	roleInfo.TenantID = newRoleTenant(scope, roleInfo.TenantID)

	// Validate that the request body's TenantId is within the caller's subtree.
	// 400 (not 404): there is no existing resource whose existence to conceal.
	// A root caller subject to the ADR-025 boundary needs a crossing to create a
	// role in a tenant below root (Issue #4665).
	callerTenant := callerTenantFilter(r.Context())
	if access := s.tenantAccessForScope(r.Context(), scope, roleInfo.TenantID, "POST /api/v1/rbac/roles"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, roleInfo.TenantID) {
			s.logger.Info("Cross-tenant role create refused",
				"requested_tenant", logging.SanitizeLogValue(roleInfo.TenantID),
				"caller_tenant", logging.SanitizeLogValue(callerTenant))
			s.writeErrorResponse(w, http.StatusBadRequest, "TenantId is outside caller's scope", "TENANT_SCOPE_VIOLATION")
		}
		return
	}

	if !s.permissionsListed(w, r, roleInfo.Permissions) {
		return
	}

	// Role IDs are a global primary key with no tenant binding, so a client-chosen ID
	// leaks and reserves state across tenant boundaries: a duplicate-ID rejection tells
	// the caller that ID exists in *some* tenant (an existence oracle that defeats the
	// 404-instead-of-403 concealment on the read/update/delete paths), and a caller can
	// squat IDs inside another tenant's naming space to permanently deny them. The REST
	// contract assigns IDs server-side, so any client-supplied "id" is ignored.
	roleID := uuid.New().String()

	if !s.authorizeRoleQuerySet(w, r, roleInfo.QuerySetID, roleInfo.TenantID) {
		return
	}

	namedLimit, ok := s.newRoleQueryLimit(w, roleInfo.QueryLimit)
	if !ok {
		return
	}

	// Create gRPC request
	req := &controller.CreateRoleRequest{
		Role: &common.Role{
			Id:            roleID,
			Name:          roleInfo.Name,
			Description:   roleInfo.Description,
			PermissionIds: roleInfo.Permissions, // Use permission_ids
			TenantId:      roleInfo.TenantID,
			QuerySetId:    roleInfo.QuerySetID,
			QueryLimit:    roleInfo.QueryLimit,
		},
	}

	// Call gRPC service
	var resp *controller.CreateRoleResponse
	made, err := s.writeRoleWithQuerySet(w, r, roleInfo.TenantID, roleID, "", roleInfo.QuerySetID, namedLimit, func(ctx context.Context) error {
		var createErr error
		resp, createErr = s.rbacService.CreateRole(ctx, req)
		return createErr
	})
	if !made {
		return
	}
	if err != nil {
		s.writeRoleWriteError(w, "Failed to create role", roleID, err)
		return
	}

	s.writeResponse(w, http.StatusCreated, roleInfoOf(resp.Role, resp.Role.QuerySetId))
}

// handleGetRole handles GET /api/v1/rbac/roles/{id}
func (s *Server) handleGetRole(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	vars := mux.Vars(r)
	roleID := vars["id"]

	if roleID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Role ID is required", "MISSING_ROLE_ID")
		return
	}

	resp, err, storeErr := s.getStoredRole(r.Context(), roleID)
	if storeErr != nil {
		s.logger.Error("Failed to read the role from the store", "role_id", logging.SanitizeLogValue(roleID),
			"error", logging.SanitizeLogValue(storeErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up role", "STORE_ERROR")
		return
	}
	if err != nil {
		s.logger.Error("Failed to get role", "role_id", logging.SanitizeLogValue(roleID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusNotFound, "Role not found", "ROLE_NOT_FOUND")
		return
	}

	// Tenant scoping: a role outside the caller's subtree must not be readable by ID
	// unless it is a system role (visible to every tenant, matching ListRoles).
	// Reported as 404 so the response does not confirm that the role exists.
	// A boundary-subject root caller needs a crossing for a client tenant's role;
	// system roles belong to no tenant and stay readable.
	if resp.Role != nil && !resp.Role.IsSystemRole {
		if !s.authorizeCrossingRead(w, r, resp.Role.TenantId, "GET /api/v1/rbac/roles/{id}", func() {
			s.writeErrorResponse(w, http.StatusNotFound, "Role not found", "ROLE_NOT_FOUND")
		}) {
			return
		}
	}
	callerTenant := callerTenantFilter(r.Context())
	if !s.roleReadableByTenant(r.Context(), resp.Role, callerTenant) {
		s.logger.Warn("Blocked cross-tenant role read",
			"role_id", logging.SanitizeLogValue(roleID),
			"caller_tenant", logging.SanitizeLogValue(callerTenant))
		s.writeErrorResponse(w, http.StatusNotFound, "Role not found", "ROLE_NOT_FOUND")
		return
	}

	s.writeSuccessResponse(w, roleInfoOf(resp.Role, resp.Role.QuerySetId))
}

// refuseRoleTenantChange writes 400 and reports true when a role update names
// another tenant than the role's own.
func (s *Server) refuseRoleTenantChange(w http.ResponseWriter, current, requested string) bool {
	if requested == "" || requested == current {
		return false
	}
	s.logger.Info("Role tenant relocation refused",
		"role_tenant", logging.SanitizeLogValue(current),
		"requested_tenant", logging.SanitizeLogValue(requested))
	s.writeErrorResponse(w, http.StatusBadRequest, "TenantId cannot be changed", "TENANT_IMMUTABLE")
	return true
}

// authorizeRoleSetChange returns the set of role, which the caller read from the
// store (loadRoleForWrite), and reports whether
// the role may be given next: empty or the same set keeps it.
func (s *Server) authorizeRoleSetChange(w http.ResponseWriter, r *http.Request, role *common.Role, next string) (string, bool) {
	previous := role.QuerySetId
	return previous, next == previous || s.authorizeRoleQuerySet(w, r, next, role.TenantId)
}

// authorizeRoleUpdate checks the permissions, the query set and the query limit an update
// gives role; an update does not change the limit. It returns the set role has and the one
// to write: empty when that is the same, because the store keeps the one it holds.
func (s *Server) authorizeRoleUpdate(w http.ResponseWriter, r *http.Request, role *common.Role, update RoleInfo) (previous, next string, ok bool) {
	if !s.permissionsListed(w, r, update.Permissions) {
		return "", "", false
	}
	if update.QueryLimit != 0 && update.QueryLimit != role.QueryLimit {
		s.writeInvalidQueryLimit(w, "A role update does not change the query limit; use PUT /api/v1/rbac/roles/{id}/query-limit")
		return "", "", false
	}
	previous, ok = s.authorizeRoleSetChange(w, r, role, update.QuerySetID)
	if update.QuerySetID != previous {
		next = update.QuerySetID
	}
	return previous, next, ok
}

// handleUpdateRole handles PUT /api/v1/rbac/roles/{id}
func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	vars := mux.Vars(r)
	roleID := vars["id"]

	if roleID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Role ID is required", "MISSING_ROLE_ID")
		return
	}

	roleInfo, ok := s.decodeRole(w, r)
	if !ok {
		return
	}

	// Tenant scoping: the role must exist inside the caller's subtree (or the caller
	// is an unscoped admin) and must not be a system role before any field is written.
	callerTenant := callerTenantFilter(r.Context())
	existing, ok := s.loadRoleForWrite(w, r, roleID, callerTenant, "modified")
	if !ok {
		return
	}

	// A role's tenant is immutable through update. Every layer below this handler
	// (manager, memory store, SQLite upsert) overwrites the stored tenant with the
	// request value, so honouring the body's TenantId would relocate the role — with
	// caller-chosen permission IDs — into another tenant's namespace, and an omitted
	// TenantId would blank it out of every ListRoles result. Reject an explicit
	// relocation attempt; otherwise carry the stored tenant forward.
	if s.refuseRoleTenantChange(w, existing.TenantId, roleInfo.TenantID) {
		return
	}

	previousSet, newSet, ok := s.authorizeRoleUpdate(w, r, existing, roleInfo)
	if !ok {
		return
	}

	// UpdateRole is a whole-record replacement, so every field the API does not
	// expose is carried over from the stored role: tenant scope, system-role status,
	// hierarchy links and creation time would otherwise be silently cleared.
	req := &controller.UpdateRoleRequest{
		Role: &common.Role{
			Id:              roleID,
			Name:            roleInfo.Name,
			Description:     roleInfo.Description,
			PermissionIds:   roleInfo.Permissions, // Use permission_ids
			TenantId:        existing.TenantId,
			IsSystemRole:    existing.IsSystemRole,
			ParentRoleId:    existing.ParentRoleId,
			ChildRoleIds:    existing.ChildRoleIds,
			InheritanceType: existing.InheritanceType,
			CreatedAt:       existing.CreatedAt,
			// Empty keeps the stored set.
			QuerySetId: newSet,
		},
	}

	if !s.changeRole(w, r, "Failed to update role", existing, previousSet, newSet, func(ctx context.Context) error {
		if newSet != "" {
			return s.rbacManager.UpdateRoleAndQuerySet(ctx, req.Role, previousSet)
		}
		_, updateErr := s.rbacService.UpdateRole(ctx, req)
		return updateErr
	}) {
		return
	}

	updated := roleInfoOf(req.Role, cmp.Or(newSet, previousSet))
	updated.QueryLimit = existing.QueryLimit // the write names none, so the stored one is kept
	s.writeSuccessResponse(w, updated)
}

// handleDeleteRole handles DELETE /api/v1/rbac/roles/{id}
func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	vars := mux.Vars(r)
	roleID := vars["id"]

	if roleID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Role ID is required", "MISSING_ROLE_ID")
		return
	}

	// Tenant scoping: only a role inside the caller's subtree (or an unscoped admin)
	// may be deleted, and system roles may never be deleted.
	callerTenant := callerTenantFilter(r.Context())
	existing, ok := s.loadRoleForWrite(w, r, roleID, callerTenant, "deleted")
	if !ok {
		return
	}

	// Create gRPC request
	req := &controller.DeleteRoleRequest{
		RoleId: roleID,
	}

	// Call gRPC service. RBACService.DeleteRole signals failure exclusively through
	// its error return; DeleteRoleResponse.Success is set to true on every non-error
	// path (features/controller/service/rbac_service.go). A `!resp.Success` branch
	// here would therefore be unreachable, so the error return is the only outcome
	// this handler distinguishes.
	if _, err := s.rbacService.DeleteRole(roleWriteContext(r, existing.TenantId), req); err != nil {
		s.writeRoleWriteError(w, "Failed to delete role", roleID, err)
		return
	}

	s.writeSuccessResponse(w, map[string]interface{}{
		"id":      roleID,
		"deleted": true,
	})
}
