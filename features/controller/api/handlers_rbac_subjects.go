// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/gorilla/mux"
	"google.golang.org/protobuf/proto"

	"github.com/cfgis/cfgms/api/proto/common"
	controller "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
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
	for _, assigned := range resp.Roles {
		// The assigned roles come from this node's memory, which misses a set or a limit
		// that another node changed: each is shown as the store holds it now.
		stored, err, storeErr := s.getStoredRole(r.Context(), assigned.Id)
		if storeErr != nil {
			s.logger.Error("Failed to read a role of the subject from the store",
				"role_id", logging.SanitizeLogValue(assigned.Id),
				"error", logging.SanitizeLogValue(storeErr.Error()))
			s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to get subject roles", "STORE_ERROR")
			return
		}
		if err != nil || stored.Role == nil {
			continue // deleted since the assignments were read
		}
		roles = append(roles, roleInfoOf(stored.Role, stored.Role.QuerySetId))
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

	assigned, err := s.rbacService.AssignRole(ctx, &controller.AssignRoleRequest{
		Assignment: assignment,
	})
	if err != nil {
		s.writeAssignRoleError(w, subjectID, req.RoleID, err)
		return
	}

	s.auditAccountRoleAssigned(ctx, acct, assigned.Assignment)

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

// auditAccountRoleAssigned records account.role_assigned when the subject a role was
// assigned to is an account.
func (s *Server) auditAccountRoleAssigned(ctx context.Context, acct *account, assigned *common.RoleAssignment) {
	// Assigning a role already held stores nothing, gives no ID and is not an event.
	if acct == nil || assigned.GetId() == "" {
		return
	}
	s.emitAccountAudit(ctx, "account.role_assigned", acct.TenantID, auditActorID(ctx), acct.Username,
		map[string]interface{}{"role_id": logging.SanitizeLogValue(assigned.GetRoleId())})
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

// An account and its RBAC subject. Every account has a subject whose ID is the account
// ID, so that roles can be assigned to it. The account is the authority on the tenant;
// the subject follows it. Permissions of an account come from its own list, never from
// the subject's roles: hasPermission does not read them, and the subject is marked
// (rbac.MarkAccountSubject) so that the RBAC manager answers no permission for it.

// errAccountSubjectNoTenant refuses a subject with an empty tenant: a root-scope
// account's subject needs the deployment's root tenant to be resolved.
var errAccountSubjectNoTenant = errors.New("the account's tenant could not be resolved")

// ensureAccountSubject stores the RBAC subject of acct, or brings it in line with acct,
// and reports whether it created a subject that did not exist. It is idempotent and
// gives no role to anybody.
//
// A subject in another tenant (a reset can move an account) is removed with all its
// role assignments and stored again in the account's tenant: an assignment never
// follows an account into another tenant.
//
// The writes use a system context: the caller was authorized for the account by the
// route that changes it.
func (s *Server) ensureAccountSubject(ctx context.Context, acct *account) (bool, error) {
	if s.rbacManager == nil {
		return false, nil
	}
	tenantID := s.accountPrincipalTenant(ctx, acct)
	if tenantID == "" {
		return false, errAccountSubjectNoTenant
	}
	ctx = ctxkeys.WithSystem(ctx)
	if err := s.rbacManager.ReloadSubject(ctx, acct.ID); err != nil {
		return false, err
	}
	record := accountSubjectRecord(acct, tenantID)
	current, err := s.rbacManager.GetSubject(ctx, acct.ID)
	if err != nil {
		if err := s.rbacManager.CreateSubject(ctx, record); err != nil {
			return false, err
		}
		return true, nil
	}
	if current.TenantId != tenantID {
		return false, s.moveAccountSubject(ctx, acct, current, record)
	}
	return false, s.renameAccountSubject(ctx, current, acct.Username)
}

// moveAccountSubject stores the subject in the account's tenant without the role
// assignments it held in the previous one and without its own query set, and records
// what was removed, also when a later step of the move fails. previous is the subject
// as it is stored before the move.
func (s *Server) moveAccountSubject(ctx context.Context, acct *account, previous, record *common.Subject) error {
	held, err := s.rbacManager.GetRBACStore().ListRoleAssignments(ctx, record.Id, "", "")
	if err != nil {
		return fmt.Errorf("failed to read the role assignments of the previous tenant: %w", err)
	}
	err = s.rbacManager.DeleteSubject(ctx, record.Id)
	s.auditRemovedRoles(ctx, acct, previous, record.TenantId, held)
	if err != nil {
		return fmt.Errorf("failed to remove the subject of the previous tenant: %w", err)
	}
	return s.rbacManager.CreateSubject(ctx, record)
}

// auditRemovedRoles records account.roles_removed for what a move removed: the
// assignments of held that the store no longer holds, and the own query set of previous
// when the subject of the previous tenant is gone. When the store cannot be read, all of
// it is recorded and the event says that the removal is unconfirmed.
func (s *Server) auditRemovedRoles(ctx context.Context, acct *account, previous *common.Subject, to string, held []*common.RoleAssignment) {
	roleIDs, rolesRead := s.removedRoleIDs(ctx, acct.ID, held)
	querySet, subjectRead := s.removedQuerySet(ctx, previous)
	if len(roleIDs) == 0 && querySet == "" {
		return
	}
	details := map[string]interface{}{"from_tenant": previous.TenantId, "to_tenant": to}
	if !rolesRead || !subjectRead {
		details["removal_unconfirmed"] = true
	}
	if len(roleIDs) > 0 {
		details["role_ids"] = roleIDs
	}
	if querySet != "" {
		details["removed_query_set"] = logging.SanitizeLogValue(querySet)
	}
	s.emitAccountAudit(ctx, "account.roles_removed", previous.TenantId, auditActorID(ctx), acct.Username, details)
}

// removedRoleIDs returns the roles of the assignments of held that the store no longer
// holds, all of held and false when the store cannot be read.
func (s *Server) removedRoleIDs(ctx context.Context, subjectID string, held []*common.RoleAssignment) ([]string, bool) {
	left, err := s.rbacManager.GetRBACStore().ListRoleAssignments(ctx, subjectID, "", "")
	if err != nil {
		left = nil
	}
	kept := make(map[string]bool, len(left))
	for _, a := range left {
		kept[a.Id] = true
	}
	var roleIDs []string
	for _, a := range held {
		if !kept[a.Id] {
			roleIDs = append(roleIDs, logging.SanitizeLogValue(a.RoleId))
		}
	}
	return roleIDs, err == nil
}

// removedQuerySet returns the own set of previous, or "" when it had none or the store
// still holds the subject in that tenant. It returns false when the store cannot be read.
func (s *Server) removedQuerySet(ctx context.Context, previous *common.Subject) (string, bool) {
	if previous.QuerySetId == "" {
		return "", true
	}
	left, err := s.rbacManager.GetRBACStore().ListSubjects(ctx, previous.TenantId, common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	if err != nil {
		return previous.QuerySetId, false
	}
	if slices.ContainsFunc(left, func(subject *common.Subject) bool { return subject.Id == previous.Id }) {
		return "", true
	}
	return previous.QuerySetId, true
}

// auditActorID is the ID of the request's principal. Work the controller does without a
// request (the start step) is recorded as the system user.
func auditActorID(ctx context.Context) string {
	if actor, _ := ctx.Value(principalContextKey).(*Principal); actor != nil {
		return actor.ID
	}
	return audit.SystemUserID
}

func accountSubjectRecord(acct *account, tenantID string) *common.Subject {
	subject := &common.Subject{
		Id:          acct.ID,
		Type:        common.SubjectType_SUBJECT_TYPE_USER,
		DisplayName: acct.Username,
		TenantId:    tenantID,
		IsActive:    true,
	}
	rbac.MarkAccountSubject(subject)
	return subject
}

// renameAccountSubject updates the display name and the account mark of a subject when
// they differ.
func (s *Server) renameAccountSubject(ctx context.Context, current *common.Subject, username string) error {
	if current.DisplayName == username && rbac.IsAccountSubject(current) {
		return nil
	}
	renamed, ok := proto.Clone(current).(*common.Subject)
	if !ok {
		return fmt.Errorf("failed to copy subject %s", current.Id)
	}
	renamed.DisplayName = username
	rbac.MarkAccountSubject(renamed)
	return s.rbacManager.UpdateSubject(ctx, renamed)
}

// removeAccountSubject removes the subject of an account and all its role assignments.
// An account without a subject is not an error.
func (s *Server) removeAccountSubject(ctx context.Context, accountID string) error {
	if s.rbacManager == nil {
		return nil
	}
	ctx = ctxkeys.WithSystem(ctx)
	if err := s.rbacManager.ReloadSubject(ctx, accountID); err != nil {
		return err
	}
	if _, err := s.rbacManager.GetSubject(ctx, accountID); err != nil {
		return nil // already gone
	}
	return s.rbacManager.DeleteSubject(ctx, accountID)
}

// persistAccountWithSubject is persistAccountCAS for a write that creates or re-creates
// an account record: the RBAC subject is stored first. For a tenant move this also
// removes the old tenant's role assignments before the record is written: a failure after
// that leaves the account with fewer roles, never with a role that followed it into
// another tenant. existing is the account the request started from, nil for a new one.
//
// For a new account and for a tenant move, a subject that cannot be stored fails the
// write. A reset that keeps the tenant contains a takeover, so it goes on: the failure is
// logged and subjectFailed is true, and the subject routes and the start step repair it.
func (s *Server) persistAccountWithSubject(ctx context.Context, acct, existing *account, by string) (version int, swapped, subjectFailed bool, err error) {
	created, err := s.ensureAccountSubject(ctx, acct)
	if err != nil {
		if !s.sameAccountTenant(ctx, existing, acct) {
			s.undoAccountSubject(ctx, acct, existing, created)
			return 0, false, true, fmt.Errorf("failed to store the account's RBAC subject: %w", err)
		}
		s.logger.Error("Account reset goes on; its RBAC subject could not be stored",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		subjectFailed = true
	}
	version, swapped, err = s.persistAccountCAS(ctx, acct, by)
	if !subjectFailed && (err != nil || !swapped) {
		s.undoAccountSubject(ctx, acct, existing, created)
	}
	return version, swapped, subjectFailed, err
}

// sameAccountTenant reports whether acct re-creates existing in the same tenant.
func (s *Server) sameAccountTenant(ctx context.Context, existing, acct *account) bool {
	return existing != nil && s.accountPrincipalTenant(ctx, existing) == s.accountPrincipalTenant(ctx, acct)
}

// noteSubjectStoreFailure marks an account event whose write could not store the subject.
func noteSubjectStoreFailure(failed bool, details map[string]interface{}) map[string]interface{} {
	if !failed {
		return details
	}
	if details == nil {
		details = map[string]interface{}{}
	}
	details["rbac_subject_store_failed"] = true
	return details
}

// undoAccountSubject runs when the account write that followed ensureAccountSubject
// failed or lost its compare-and-swap. existing is the account the request
// started from, nil for a new one. A new account's subject, when this request created
// it, is removed. An existing account's subject follows the account as it is stored
// now; role assignments already removed for a tenant move stay removed. Failures are
// logged: the request has already failed.
func (s *Server) undoAccountSubject(ctx context.Context, acct, existing *account, created bool) {
	err := func() error {
		if existing == nil {
			if !created {
				return nil
			}
			return s.removeAccountSubject(ctx, acct.ID)
		}
		stored, err := s.loadAccountByIDFresh(ctx, existing.ID)
		if err != nil {
			return err
		}
		if stored == nil {
			return s.removeAccountSubject(ctx, existing.ID)
		}
		_, err = s.ensureAccountSubject(ctx, stored)
		return err
	}()
	if err != nil {
		s.logger.Error("Failed to restore the RBAC subject after a failed account write",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// removeDeletedAccountSubject removes the subject of a deleted account and returns the
// details of the delete's audit event. A failure does not turn the finished delete into
// an error; it is logged and the details say so.
func (s *Server) removeDeletedAccountSubject(ctx context.Context, accountID string, details map[string]interface{}) map[string]interface{} {
	err := s.removeAccountSubject(ctx, accountID)
	if err == nil {
		return details
	}
	s.logger.Error("Account deleted; its RBAC subject and role assignments could not be removed",
		"account_id", logging.SanitizeLogValue(accountID),
		"error", logging.SanitizeLogValue(err.Error()))
	if details == nil {
		details = map[string]interface{}{}
	}
	details["rbac_subject_removal_failed"] = true
	return details
}

// subjectAccount is the account whose subject subjectID is, read from the durable store;
// nil when subjectID is not an account.
func (s *Server) subjectAccount(ctx context.Context, subjectID string) (*account, error) {
	if s.secretStore == nil {
		return nil, nil
	}
	return s.loadAccountByIDFresh(ctx, subjectID)
}

// refreshSubject brings subjectID up to date before a subject route serves it, and
// returns the account it then belongs to. acct is the account as the route read it,
// nil when there is none. An ID this node does not know and that is no account is left
// alone: there is nothing to read again. The subject of a deleted account is not served
// (errAccountSubjectGone); a request never removes it, the start step does.
func (s *Server) refreshSubject(ctx context.Context, subjectID string, acct *account) (*account, error) {
	if s.rbacManager == nil {
		return acct, nil
	}
	if acct != nil {
		return s.settleAccountSubject(ctx, subjectID)
	}
	if _, err := s.rbacManager.GetSubject(ctx, subjectID); err != nil {
		return nil, nil
	}
	if err := s.rbacManager.ReloadSubject(ctx, subjectID); err != nil {
		return nil, err
	}
	if s.secretStore == nil {
		return nil, nil
	}
	deleted, err := s.deletedAccountByID(ctx, subjectID)
	if err == nil && deleted != nil {
		err = errAccountSubjectGone
	}
	return nil, err
}

// errAccountSubjectGone: the account of the subject is deleted.
var errAccountSubjectGone = errors.New("the subject's account is deleted")

// errAccountSubjectNotSettled refuses a subject that does not follow its account.
var errAccountSubjectNotSettled = errors.New("the subject is not in its account's tenant")

// settleAccountSubject brings the subject of accountID in line with the stored account
// and reads the account again after the write: an account that moved in the meantime is
// followed, and the subject of one deleted in the meantime is removed. It returns the
// account, or errAccountSubjectGone when the store no longer holds it.
func (s *Server) settleAccountSubject(ctx context.Context, accountID string) (*account, error) {
	acct, err := s.loadAccountByIDFresh(ctx, accountID)
	if err == nil && acct == nil {
		return nil, errAccountSubjectGone
	}
	for attempt := 0; attempt < 3 && err == nil; attempt++ {
		var again *account
		if again, err = s.ensureAndReread(ctx, acct); err != nil {
			break
		}
		if s.accountPrincipalTenant(ctx, again) == s.accountPrincipalTenant(ctx, acct) {
			return again, nil
		}
		acct = again
	}
	if err == nil {
		err = errAccountSubjectNotSettled
	}
	return nil, err
}

// ensureAndReread stores the subject of acct and reads the account again. When the
// account was deleted meanwhile, the subject just stored is removed.
func (s *Server) ensureAndReread(ctx context.Context, acct *account) (*account, error) {
	if _, err := s.ensureAccountSubject(ctx, acct); err != nil {
		return nil, err
	}
	again, err := s.loadAccountByIDFresh(ctx, acct.ID)
	if err != nil || again != nil {
		return again, err
	}
	if err := s.removeAccountSubject(ctx, acct.ID); err != nil {
		return nil, err
	}
	return nil, errAccountSubjectGone
}

// settleAfterAccountWrite runs when an account write that may have moved the account is
// done. The write stands; a failure here is logged, and the subject routes and the start
// step repair it.
func (s *Server) settleAfterAccountWrite(ctx context.Context, accountID string) {
	if s.rbacManager == nil || s.secretStore == nil {
		return
	}
	if _, err := s.settleAccountSubject(ctx, accountID); err != nil && !errors.Is(err, errAccountSubjectGone) {
		s.logger.Error("Failed to check the RBAC subject after an account write",
			"account_id", logging.SanitizeLogValue(accountID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// ensureStoredAccountSubjects brings the RBAC subjects in line with the stored accounts,
// disabled accounts and all tenants included: an account without a subject gets one, a
// subject in another tenant than its account is moved, and the subject a deleted account
// left behind is removed. It runs at controller start. It is safe when several nodes
// start together, gives no role to anybody, and one account that fails does not stop
// the others.
func (s *Server) ensureStoredAccountSubjects(ctx context.Context) {
	if s.secretStore == nil || s.rbacManager == nil || s.rbacManager.GetRBACStore() == nil {
		return
	}
	ctx = ctxkeys.WithSystem(ctx)
	// A second pass reads the accounts again after the writes of the first.
	for pass := 0; pass < 2; pass++ {
		written, failed, err := s.syncAccountSubjects(ctx)
		if err != nil {
			s.logger.Warn("Failed to list; RBAC subjects were not brought in line with the accounts",
				"error", logging.SanitizeLogValue(err.Error()))
			return
		}
		if written == 0 && failed == 0 {
			return
		}
		s.logger.Info("Brought RBAC subjects in line with accounts", "written", written, "failed", failed)
		if written == 0 {
			return
		}
	}
}

// syncAccountSubjects is one pass of the start step over one listing of the accounts
// and one of the subjects.
func (s *Server) syncAccountSubjects(ctx context.Context) (written, failed int, err error) {
	metas, err := s.listAccountSecrets(ctx)
	if err != nil {
		return 0, 0, err
	}
	all, err := s.rbacManager.GetRBACStore().ListSubjects(ctx, "", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	if err != nil {
		return 0, 0, err
	}
	subjects := make(map[string]*common.Subject, len(all))
	for _, subject := range all {
		subjects[subject.Id] = subject
	}
	count := func(id string, made bool, err error) {
		if err != nil {
			failed++
			s.logger.Warn("Failed to bring the RBAC subject of an account in line",
				"account_id", logging.SanitizeLogValue(id),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		if made {
			written++
		}
	}
	for _, meta := range metas {
		id := meta.Metadata["id"]
		made, err := s.syncListedAccountSubject(ctx, meta, subjects[id])
		count(id, made, err)
	}
	deleted, _, err := s.storedDeletedAccounts(ctx)
	if err != nil {
		return written, failed, err
	}
	for _, rec := range deleted {
		if subjects[rec.ID] != nil {
			err := s.removeAccountSubject(ctx, rec.ID)
			count(rec.ID, err == nil, err)
		}
	}
	return written, failed, nil
}

// syncListedAccountSubject handles one listed account, whose stored subject is subject
// (nil when it has none). The listing's metadata says enough to create a subject.
func (s *Server) syncListedAccountSubject(ctx context.Context, meta *secretsif.SecretMetadata, subject *common.Subject) (bool, error) {
	acct := &account{ID: meta.Metadata["id"], Username: meta.Metadata["username"],
		TenantID: meta.TenantID, RootScope: meta.Metadata["root_scope"] == "true"}
	tenantID := s.accountPrincipalTenant(ctx, acct)
	if tenantID == "" {
		return false, errAccountSubjectNoTenant
	}
	if subject != nil && subject.TenantId == tenantID && rbac.IsAccountSubject(subject) {
		return false, nil
	}
	if subject == nil && s.rbacManager.CreateSubject(ctx, accountSubjectRecord(acct, tenantID)) == nil {
		return true, nil
	}
	// A subject to move, or one another node just stored: decide on the account itself.
	_, err := s.settleAccountSubject(ctx, acct.ID)
	if errors.Is(err, errAccountSubjectGone) {
		return false, nil
	}
	return err == nil, err
}
