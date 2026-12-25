// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/api/proto/common"
	controller "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// isEscalationError reports whether err originated from the escalation prevention
// manager. Used to surface escalation rejections as 403 rather than 500.
func isEscalationError(err error) bool {
	return strings.Contains(err.Error(), "escalation protection")
}

// subjectInCallerScope looks up subjectID and confirms that its tenant is within
// the caller's scope (tenantAccessForScope): a tenant caller's subtree, and for a
// root caller subject to the ADR-025 boundary, the root tenant or a tenant it holds
// a crossing for (Issue #4665). On failure it writes the HTTP error response — the
// crossing challenge when only a crossing is missing — and returns ("", false). On
// success it returns the subject's tenant and true.
func (s *Server) subjectInCallerScope(w http.ResponseWriter, r *http.Request, subjectID, callerTenant string) (string, bool) {
	subject, _, ok := s.subjectRecordInCallerScope(w, r, subjectID, callerTenant)
	if !ok {
		return "", false
	}
	return subject.TenantId, true
}

// subjectRecordInCallerScope is subjectInCallerScope returning the subject record and,
// for the subject of an account, the account. For an account the account record decides
// the tenant: the caller's scope is checked on it before anything is read again or
// written, and a subject stored in another tenant is repaired or refused, never served.
func (s *Server) subjectRecordInCallerScope(w http.ResponseWriter, r *http.Request, subjectID, callerTenant string) (*common.Subject, *account, bool) {
	acct, err := s.subjectAccount(r.Context(), subjectID)
	if err != nil {
		s.writeSubjectStoreError(w, subjectID, err)
		return nil, nil, false
	}
	if acct != nil && !s.subjectTenantAllowed(w, r, subjectID, acct.TenantID, callerTenant) {
		return nil, nil, false
	}

	// The choke point of the subject routes: read what the durable store holds now, so
	// that a write made on another node is seen. When it cannot be read, refuse.
	current, err := s.refreshSubject(r.Context(), subjectID, acct)
	if err != nil {
		s.writeSubjectStoreError(w, subjectID, err)
		return nil, nil, false
	}

	subjectResp, err := s.rbacService.GetSubject(r.Context(), &controller.GetSubjectRequest{
		SubjectId: subjectID,
	})
	if err != nil || subjectResp == nil || subjectResp.Subject == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "Subject not found", "SUBJECT_NOT_FOUND")
		return nil, nil, false
	}
	subject := subjectResp.Subject

	tenantID, err := s.subjectDecidingTenant(r.Context(), subject, current)
	if err != nil {
		s.writeSubjectStoreError(w, subjectID, err)
		return nil, nil, false
	}
	if !s.subjectTenantAllowed(w, r, subjectID, tenantID, callerTenant) {
		return nil, nil, false
	}
	return subject, current, true
}

// subjectDecidingTenant is the tenant the caller's scope is checked on: the account's for
// an account's subject, which must be stored in that tenant, and the subject's own without
// an account.
func (s *Server) subjectDecidingTenant(ctx context.Context, subject *common.Subject, acct *account) (string, error) {
	if acct == nil {
		return subject.TenantId, nil
	}
	if subject.TenantId != s.accountPrincipalTenant(ctx, acct) {
		return "", errAccountSubjectNotSettled
	}
	return acct.TenantID, nil
}

func (s *Server) writeSubjectStoreError(w http.ResponseWriter, subjectID string, err error) {
	if errors.Is(err, errAccountSubjectGone) {
		s.writeErrorResponse(w, http.StatusNotFound, "Subject not found", "SUBJECT_NOT_FOUND")
		return
	}
	s.logger.Error("Failed to read the subject from the store",
		"subject_id", logging.SanitizeLogValue(subjectID),
		"error", logging.SanitizeLogValue(err.Error()))
	s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up subject", "STORE_ERROR")
}

// subjectTenantAllowed checks the caller's scope on tenantID and writes the refusal (the
// crossing challenge or 404) when it is outside.
func (s *Server) subjectTenantAllowed(w http.ResponseWriter, r *http.Request, subjectID, tenantID, callerTenant string) bool {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	access := s.tenantAccessForScope(r.Context(), scope, tenantID, "rbac subject")
	if access == tenantAuthAllowed {
		return true
	}
	if !s.writeTenantCrossingIfNeeded(w, access, tenantID) {
		s.logger.Warn("Blocked cross-tenant subject operation",
			"subject_id", logging.SanitizeLogValue(subjectID),
			"subject_tenant", logging.SanitizeLogValue(tenantID),
			"caller_tenant", logging.SanitizeLogValue(callerTenant))
		// 404: do not confirm the subject's existence to out-of-scope callers.
		s.writeErrorResponse(w, http.StatusNotFound, "Subject not found", "SUBJECT_NOT_FOUND")
	}
	return false
}

// handleGetSubjectRoles handles GET /api/v1/rbac/subjects/{id}/roles
func (s *Server) handleGetSubjectRoles(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	vars := mux.Vars(r)
	subjectID := vars["id"]
	if subjectID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Subject ID is required", "MISSING_SUBJECT_ID")
		return
	}

	callerTenant := callerTenantFilter(r.Context())
	subjectTenant, ok := s.subjectInCallerScope(w, r, subjectID, callerTenant)
	if !ok {
		return
	}

	resp, err := s.rbacService.GetSubjectRoles(r.Context(), &controller.GetSubjectRolesRequest{
		SubjectId: subjectID,
		TenantId:  subjectTenant,
	})
	if err != nil {
		s.logger.Error("Failed to get subject roles",
			"subject_id", logging.SanitizeLogValue(subjectID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to get subject roles", "INTERNAL_ERROR")
		return
	}

	var roles []RoleInfo
	for _, role := range resp.Roles {
		roles = append(roles, RoleInfo{
			ID:          role.Id,
			Name:        role.Name,
			Description: role.Description,
			Permissions: role.PermissionIds,
			TenantID:    role.TenantId,
		})
	}

	s.writeSuccessResponse(w, roles)
}

// handleAssignSubjectRole handles POST /api/v1/rbac/subjects/{id}/roles
func (s *Server) handleAssignSubjectRole(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	vars := mux.Vars(r)
	subjectID := vars["id"]
	if subjectID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Subject ID is required", "MISSING_SUBJECT_ID")
		return
	}

	callerTenant := callerTenantFilter(r.Context())
	subject, acct, ok := s.subjectRecordInCallerScope(w, r, subjectID, callerTenant)
	if !ok {
		return
	}
	subjectTenant := subject.TenantId

	var req RoleAssignmentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return
	}

	if req.RoleID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "role_id is required", "MISSING_ROLE_ID")
		return
	}

	// The role being granted must itself be in the caller's scope. Nothing below this
	// handler enforces that: the assignment's tenant is derived from the subject, so the
	// escalation manager's cross-tenant check compares the subject's tenant against
	// itself, and the store validates only that the role exists. Without this guard a
	// caller scoped to one subtree could grant a subject a system role (system.admin's
	// TenantId is "", and system roles bypass the store's tenant filter when effective
	// permissions are resolved) and escalate beyond that subtree. Same guard as role
	// CRUD: 403 for system roles, 404 for roles outside the caller's subtree.
	role, inScope := s.loadRoleForWrite(w, r, req.RoleID, callerTenant, "assigned")
	if !inScope || !s.roleFitsAccount(w, r, role, acct) {
		return
	}

	// M-AUTH-2: Inject justification from X-Justification header when present.
	ctx := r.Context()
	if justification := r.Header.Get("X-Justification"); justification != "" {
		ctx = rbac.WithSensitiveOperationJustification(ctx, justification)
	}

	assignment := &common.RoleAssignment{
		SubjectId: subjectID,
		RoleId:    req.RoleID,
		TenantId:  subjectTenant,
	}

	// Assigning a role already held changes nothing and is not an event.
	held := s.holdsRole(ctx, assignment)

	_, err := s.rbacService.AssignRole(ctx, &controller.AssignRoleRequest{
		Assignment: assignment,
	})
	if err != nil {
		s.writeAssignRoleError(w, subjectID, req.RoleID, err)
		return
	}

	s.auditAccountRoleAssigned(ctx, acct, req.RoleID, held)

	s.writeResponse(w, http.StatusCreated, map[string]interface{}{
		"subject_id": subjectID,
		"role_id":    req.RoleID,
		"tenant_id":  subjectTenant,
		"assigned":   true,
	})
}

// roleFitsAccount refuses, before any write, a role of another tenant than the
// account's: an account holds roles of its own tenant only, and a role of another one
// would be stored and never listed. It applies to accounts only.
func (s *Server) roleFitsAccount(w http.ResponseWriter, r *http.Request, role *common.Role, acct *account) bool {
	if acct == nil || role.TenantId == s.accountPrincipalTenant(r.Context(), acct) {
		return true
	}
	s.writeErrorResponse(w, http.StatusConflict, "The role belongs to another tenant than the account", "ROLE_TENANT_MISMATCH")
	return false
}

// writeAssignRoleError answers a role assignment the RBAC service refused or failed.
func (s *Server) writeAssignRoleError(w http.ResponseWriter, subjectID, roleID string, err error) {
	if errors.Is(err, rbac.ErrJustificationRequired) {
		s.writeErrorResponse(w, http.StatusForbidden, "Justification required for this sensitive operation", "JUSTIFICATION_REQUIRED")
		return
	}
	if isEscalationError(err) {
		s.logger.Warn("Role assignment blocked by escalation prevention",
			"subject_id", logging.SanitizeLogValue(subjectID),
			"role_id", logging.SanitizeLogValue(roleID))
		s.writeErrorResponse(w, http.StatusForbidden, "Role assignment blocked by privilege escalation prevention", "ESCALATION_BLOCKED")
		return
	}
	s.logger.Error("Failed to assign role",
		"subject_id", logging.SanitizeLogValue(subjectID),
		"role_id", logging.SanitizeLogValue(roleID),
		"error", logging.SanitizeLogValue(err.Error()))
	s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to assign role", "INTERNAL_ERROR")
}

// holdsRole reports whether the assignment would add nothing.
func (s *Server) holdsRole(ctx context.Context, assignment *common.RoleAssignment) bool {
	return s.rbacManager != nil && s.rbacManager.HoldsRole(ctx, assignment)
}

// auditAccountRoleAssigned records account.role_assigned when the subject a role was
// assigned to is an account that did not hold the role before.
func (s *Server) auditAccountRoleAssigned(ctx context.Context, acct *account, roleID string, held bool) {
	if acct == nil || held {
		return
	}
	s.emitAccountAudit(ctx, "account.role_assigned", acct.TenantID, auditActorID(ctx), acct.Username,
		map[string]interface{}{"role_id": logging.SanitizeLogValue(roleID)})
}

// handleRevokeSubjectRole handles DELETE /api/v1/rbac/subjects/{id}/roles/{role_id}
func (s *Server) handleRevokeSubjectRole(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}

	vars := mux.Vars(r)
	subjectID := vars["id"]
	roleID := vars["role_id"]

	if subjectID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Subject ID is required", "MISSING_SUBJECT_ID")
		return
	}
	if roleID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Role ID is required", "MISSING_ROLE_ID")
		return
	}

	callerTenant := callerTenantFilter(r.Context())
	// tenantID for the revoke call is derived from the subject's tenant (from GetSubject),
	// never from a client-supplied body field (issue #3128 implementation note).
	subject, _, ok := s.subjectRecordInCallerScope(w, r, subjectID, callerTenant)
	if !ok {
		return
	}
	subjectTenant := subject.TenantId
	// A request that also revokes what the subject set up is decided whole before the
	// role is revoked, so nothing half-happens.
	setUpAcct, ok := s.subjectSetUpRevokeTarget(w, r, subject)
	if !ok {
		return
	}

	// M-AUTH-2: Inject justification from X-Justification header when present.
	ctx := r.Context()
	if justification := r.Header.Get("X-Justification"); justification != "" {
		ctx = rbac.WithSensitiveOperationJustification(ctx, justification)
	}

	_, err := s.rbacService.RevokeRole(ctx, &controller.RevokeRoleRequest{
		SubjectId: subjectID,
		RoleId:    roleID,
		TenantId:  subjectTenant,
	})
	if err != nil {
		if errors.Is(err, rbac.ErrJustificationRequired) {
			s.writeErrorResponse(w, http.StatusForbidden, "Justification required for this sensitive operation", "JUSTIFICATION_REQUIRED")
			return
		}
		s.logger.Error("Failed to revoke role",
			"subject_id", logging.SanitizeLogValue(subjectID),
			"role_id", logging.SanitizeLogValue(roleID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to revoke role", "INTERNAL_ERROR")
		return
	}

	revoked := s.revokeSubjectSetUp(ctx, subjectID, roleID, setUpAcct)
	s.writeSuccessResponse(w, struct {
		SubjectID string `json:"subject_id"`
		RoleID    string `json:"role_id"`
		Revoked   bool   `json:"revoked"`
		SetUpRevocation
	}{SubjectID: subjectID, RoleID: roleID, Revoked: true, SetUpRevocation: revoked})
}

// revokeSetUpRoute names the role revoke for the revoke-set-up checks and logs.
const revokeSetUpRoute = "DELETE /api/v1/rbac/subjects/{id}/roles/{role_id}"

// subjectSetUpRevokeTarget decides, before the role is revoked, a request that also asks
// to revoke what the subject set up (?revoke_set_up=true). It returns the subject's
// account, or nil when the request does not ask. Asking is allowed only for a user
// subject that is an account of the subject's own tenant, inside the caller's tenant
// scope, and only to a caller who also holds account:update (the account update gate's
// permission for revoking a person's set-up); anything else refuses the whole request
// with 403 REVOKE_SET_UP_NOT_PERMITTED, and nothing is revoked.
func (s *Server) subjectSetUpRevokeTarget(w http.ResponseWriter, r *http.Request, subject *common.Subject) (*account, bool) {
	if !revokeSetUpRequested(r) {
		return nil, true
	}
	refuse := func() (*account, bool) {
		s.writeErrorResponse(w, http.StatusForbidden,
			"Revoking what this subject set up is not permitted", "REVOKE_SET_UP_NOT_PERMITTED")
		return nil, false
	}
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if subject.Type != common.SubjectType_SUBJECT_TYPE_USER || !s.hasPermission(principal, "account:update") {
		return refuse()
	}
	acct, err := s.loadAccountByIDFresh(r.Context(), subject.Id)
	if err != nil {
		s.logger.Error("Revoke set-up: the subject's account could not be read",
			"subject_id", logging.SanitizeLogValue(subject.Id), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, false
	}
	if acct == nil || s.accountPrincipalTenant(r.Context(), acct) != subject.TenantId {
		return refuse()
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if s.tenantAccessForScope(r.Context(), scope, acct.TenantID, revokeSetUpRoute) != tenantAuthAllowed {
		return refuse()
	}
	return acct, true
}

// revokeSubjectSetUp runs after a role was revoked from subjectID. When the request
// asked to revoke what the subject set up, acct is the subject's account (decided by
// subjectSetUpRevokeTarget) and what it set up is revoked. Any account subject gets an
// account.role_revoked event with the administrator's choice and its outcome; a subject
// that is not an account sets nothing up.
func (s *Server) revokeSubjectSetUp(ctx context.Context, subjectID, roleID string, acct *account) SetUpRevocation {
	requested := acct != nil
	if acct == nil {
		var err error
		if acct, err = s.loadAccountByIDFresh(ctx, subjectID); err != nil || acct == nil {
			if err != nil {
				s.logger.Warn("Role revoked; its subject's account could not be read, so no account.role_revoked event was written",
					"subject_id", logging.SanitizeLogValue(subjectID), "error", logging.SanitizeLogValue(err.Error()))
			}
			return s.revokeSetUpIf(ctx, false, "", "", revokeSetUpRoute)
		}
	}
	actorID := ""
	if actor, _ := ctx.Value(principalContextKey).(*Principal); actor != nil {
		actorID = actor.ID
	}
	revoked := s.revokeSetUpIf(ctx, requested, acct.ID, actorID, revokeSetUpRoute)
	s.emitAccountAudit(ctx, "account.role_revoked", acct.TenantID, actorID, acct.Username,
		revoked.auditDetails(map[string]interface{}{"role_id": logging.SanitizeLogValue(roleID)}))
	return revoked
}
