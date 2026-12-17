// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #6141: the route that sets the software-authenticator account flag
// (ADR-021 Amendment 10).
//
// The flag is the account half of the software-authenticator policy (Issue #6140);
// the tenant list in controller.cfg is the other half and has no API writer. Setting
// the flag is a tap-gated human act held by root scope: it widens what the account
// may enrol. Clearing it only narrows, so a tenant administrator who may manage the
// account's tenant may clear it. Neither ordinary account write path can set it.

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const softwareAuthenticatorFlagAuditAction = "account.software_authenticator_flag_changed"

// SoftwareAuthenticatorFlagResponse is the PUT /accounts/{username}/software-authenticator
// result. The flag only takes effect for a tenant listed in controller.cfg.
type SoftwareAuthenticatorFlagResponse struct {
	Username                   string `json:"username"`
	TenantID                   string `json:"tenant_id"`
	AllowSoftwareAuthenticator bool   `json:"allow_software_authenticator"`
}

// handlePutSoftwareAuthenticatorFlag handles PUT /api/v1/accounts/{username}/software-authenticator
// with body {"enabled": bool}.
//
// Like the unattended rollout setting, the change is audited before it is made: if
// the audit event cannot be recorded the flag is left as it was. Setting the value
// the account already has goes through the same permission, tap and audit.
func (s *Server) handlePutSoftwareAuthenticatorFlag(w http.ResponseWriter, r *http.Request) {
	principal, acct, enabled, ok := s.resolveSoftwareAuthenticatorFlagRequest(w, r)
	if !ok {
		return
	}
	if enabled && !s.authorizeSoftwareAuthenticatorEnable(w, r, acct) {
		return
	}
	s.applySoftwareAuthenticatorFlag(w, r, principal, acct, enabled)
}

// resolveSoftwareAuthenticatorFlagRequest validates the request, loads the target
// account and applies the tenant-scope decision of account:update: a caller outside
// the account's tenant gets 404, not 403, so the route does not disclose that the
// account exists. It writes the response and returns false when the request cannot
// proceed.
func (s *Server) resolveSoftwareAuthenticatorFlagRequest(w http.ResponseWriter, r *http.Request) (principal *Principal, acct *account, enabled, ok bool) {
	username := mux.Vars(r)["username"]
	if err := validateUsername(username); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_USERNAME")
		return nil, nil, false, false
	}
	principal, _ = r.Context().Value(principalContextKey).(*Principal)
	if principal == nil || principal.ID == "" {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return nil, nil, false, false
	}
	// The body is the same strict {"enabled": bool} shape as the rollout setting.
	enabled, ok = s.decodeUnattendedRolloutRequest(w, r)
	if !ok {
		return nil, nil, false, false
	}
	acct, err := s.getAccount(r.Context(), username)
	if err != nil {
		s.logger.Error("Failed to look up account", "error", logging.SanitizeLogValue(err.Error()),
			"username", logging.SanitizeLogValue(username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, nil, false, false
	}
	if acct == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "Account not found", "ACCOUNT_NOT_FOUND")
		return nil, nil, false, false
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, acct.TenantID, "PUT /api/v1/accounts/{username}/software-authenticator"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, acct.TenantID) {
			s.writeErrorResponse(w, http.StatusNotFound, "Account not found", "ACCOUNT_NOT_FOUND")
		}
		return nil, nil, false, false
	}
	return principal, acct, enabled, true
}

// callerMayEnableSoftwareAuthenticator reports whether the caller has the scope that
// enabling the flag needs: root scope. Holding account:set-software-authenticator is
// checked separately (by requirePermission on the PUT route).
func callerMayEnableSoftwareAuthenticator(r *http.Request) bool {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	return scope.IsRoot() //architecture:allow-root-scope -- narrows: only root may enable; the tenant decision for the account (including a boundary-subject root caller's crossing) is made by tenantAccessForScope in each caller
}

// authorizeSoftwareAuthenticatorEnable applies the extra rules for setting the flag:
// a root-scope caller, and an account that is not one of the refused root shapes. It
// writes the response and returns false when the flag may not be set.
func (s *Server) authorizeSoftwareAuthenticatorEnable(w http.ResponseWriter, r *http.Request, acct *account) bool {
	if !callerMayEnableSoftwareAuthenticator(r) {
		s.writeErrorResponse(w, http.StatusForbidden,
			"Only a root-scope administrator may enable a software authenticator", "ROOT_SCOPE_REQUIRED")
		return false
	}
	if status, code, msg := s.softwareAuthenticatorFlagRefusal(r.Context(), acct); status != 0 {
		s.writeErrorResponse(w, status, msg, code)
		return false
	}
	return true
}

// applySoftwareAuthenticatorFlag records the audit event, then writes the flag through
// the compare-and-swap path so a concurrent credential change is not clobbered. With
// no audit event nothing is written. Enabling the flag also revokes an enrollment link
// the account still holds, in the same write (flagRevokesEnrollmentLink).
func (s *Server) applySoftwareAuthenticatorFlag(w http.ResponseWriter, r *http.Request, principal *Principal, acct *account, enabled bool) {
	if s.auditManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Audit trail not available", "SERVICE_UNAVAILABLE")
		return
	}
	if err := s.recordSoftwareAuthenticatorFlagAudit(r, principal, acct, enabled, business.AuditResultSuccess); err != nil {
		s.logger.Error("Software authenticator flag change refused: audit event not recorded",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Audit trail unavailable; flag not changed", "AUDIT_UNAVAILABLE")
		return
	}

	updated := *acct
	updated.AllowSoftwareAuthenticator = enabled
	if flagRevokesEnrollmentLink(acct, enabled) {
		updated.EnrollmentLinkRevoked = true
	}
	newVersion, swapped, persistErr := s.persistAccountCAS(r.Context(), &updated, principal.ID)
	if persistErr != nil || !swapped {
		s.failSoftwareAuthenticatorFlagWrite(w, r, principal, acct, enabled, persistErr)
		return
	}
	updated.Version = newVersion
	s.cacheAccount(&updated)

	s.logger.Info("Software authenticator flag changed",
		"username", logging.SanitizeLogValue(updated.Username),
		"tenant_id", logging.SanitizeLogValue(updated.TenantID),
		"principal_id", logging.SanitizeLogValue(principal.ID))
	s.writeSuccessResponse(w, SoftwareAuthenticatorFlagResponse{
		Username:                   updated.Username,
		TenantID:                   s.accountPrincipalTenant(r.Context(), &updated),
		AllowSoftwareAuthenticator: updated.AllowSoftwareAuthenticator,
	})
}

// failSoftwareAuthenticatorFlagWrite answers a write that did not land: a store error
// is 500, a lost compare-and-swap (nil persistErr) is 409. The success event is already
// recorded, so a failure event corrects it.
func (s *Server) failSoftwareAuthenticatorFlagWrite(w http.ResponseWriter, r *http.Request, principal *Principal, acct *account, enabled bool, persistErr error) {
	status, code, msg := http.StatusConflict, "ACCOUNT_MODIFIED", "Account was concurrently modified; retry the update"
	if persistErr != nil {
		s.logger.Error("Failed to persist software authenticator flag",
			"error", logging.SanitizeLogValue(persistErr.Error()),
			"username", logging.SanitizeLogValue(acct.Username))
		status, code, msg = http.StatusInternalServerError, "STORE_ERROR", "Failed to update account"
	}
	if aerr := s.recordSoftwareAuthenticatorFlagAudit(r, principal, acct, enabled, business.AuditResultFailure); aerr != nil {
		s.logger.Warn("Failed to record software authenticator flag failure audit",
			"error", logging.SanitizeLogValue(aerr.Error()))
	}
	s.writeErrorResponse(w, status, msg, code)
}

// softwareAuthenticatorFlagRefusal decides whether the flag may be set on acct. A
// non-zero status means refuse with that status. It applies the shape rules of
// softwareAuthenticatorPermitted (software_authenticator_policy.go) but not its
// tenant-list test: the flag may be set ahead of the tenant being listed, and has no
// effect until it is.
//
//   - A root-scope account (Issue #6225) is refused with 400 unless the root-agent
//     setting is on, the account is not cfgms-admin and it holds no bound admin
//     certificate. Its credentials need not be software-only here (a zero-credential
//     account is the normal state before enrolment); that rule is enforced at
//     registration and at every use.
//   - An account with an empty TenantID, or in the root tenant, is refused with 400,
//     and an unresolvable root tenant fails closed with 503.
func (s *Server) softwareAuthenticatorFlagRefusal(ctx context.Context, acct *account) (status int, code, msg string) {
	if acct.RootScope {
		return s.rootAgentFlagRefusal(acct)
	}
	if acct.TenantID == "" {
		return http.StatusBadRequest, errCodeSoftwareAuthenticatorNotAllowed,
			"A software authenticator cannot be allowed for an account with no tenant"
	}
	root := s.rootTenantID(ctx)
	if root == "" {
		return http.StatusServiceUnavailable, "SOFTWARE_AUTHENTICATOR_POLICY_UNAVAILABLE",
			"Software authenticator policy cannot be evaluated"
	}
	if acct.TenantID == root {
		return http.StatusBadRequest, errCodeSoftwareAuthenticatorNotAllowed,
			"A software authenticator cannot be allowed for an account in the root tenant"
	}
	return 0, "", ""
}

// rootAgentFlagRefusal is the root-scope branch of softwareAuthenticatorFlagRefusal.
func (s *Server) rootAgentFlagRefusal(acct *account) (status int, code, msg string) {
	switch {
	case !s.SoftwareAuthenticatorRootAgentAccounts():
		return http.StatusBadRequest, errCodeSoftwareAuthenticatorNotAllowed,
			"A software authenticator cannot be allowed for a root-scope account unless root agent accounts are enabled in controller.cfg"
	case acct.Username == systemAdminAccountName:
		return http.StatusBadRequest, errCodeSoftwareAuthenticatorNotAllowed,
			"A software authenticator cannot be allowed for the system admin account"
	case len(acct.CertBindings) > 0:
		return http.StatusBadRequest, errCodeSoftwareAuthenticatorNotAllowed,
			"A software authenticator cannot be allowed for an account with a bound admin certificate"
	}
	return 0, "", ""
}

// flagRevokesEnrollmentLink reports whether setting the flag on acct to enabled revokes
// an enrollment link: an account with the flag set enrolls only by an approved key, and
// the link route refuses it (checkEnrollmentLinkPreconditions), so a link it still holds
// is revoked with the write that sets the flag rather than left to answer a bearer.
func flagRevokesEnrollmentLink(acct *account, enabled bool) bool {
	return enabled && acct.EnrollmentLinkHash != "" && !acct.EnrollmentLinkRevoked
}

// recordSoftwareAuthenticatorFlagAudit records one account.software_authenticator_flag_changed
// event naming the account, its tenant, the old and new value, the acting principal and
// whether the change revokes an enrollment link (enrollment_link_revoked; the key avoids
// the audit redactor's deny-list terms). It returns the error: the caller must not change
// the flag without it.
func (s *Server) recordSoftwareAuthenticatorFlagAudit(r *http.Request, principal *Principal, acct *account, next bool, result business.AuditResult) error {
	tenantID := acct.TenantID
	if tenantID == "" {
		tenantID = audit.SystemTenantID
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventConfiguration).
		Action(softwareAuthenticatorFlagAuditAction).
		User(principal.ID, principalAuditUserType(principal)).
		Resource("account", logging.SanitizeLogValue(acct.Username), "").
		Result(result).
		Severity(business.AuditSeverityHigh).
		Detail("account", acct.Username).
		Detail("account_id", acct.ID).
		Detail("tenant", acct.TenantID).
		Detail("principal", principal.ID).
		Detail("previous", acct.AllowSoftwareAuthenticator).
		Detail("new", next).
		Detail("enrollment_link_revoked", flagRevokesEnrollmentLink(acct, next))
	auditCtx, cancel := detachedAuditContext(r.Context())
	defer cancel()
	return s.auditManager.RecordEvent(auditCtx, b)
}

// SoftwareAuthenticatorEligibilityResponse is the GET /software-authenticator/eligibility
// result (Epic #6825): whether a new agent account of one shape could hold a CFGMS
// software authenticator, and whether this caller could set its flag. It describes
// policy and the caller only; it names no account.
type SoftwareAuthenticatorEligibilityResponse struct {
	// TenantID is the tenant asked about, or the root tenant for root_scope.
	TenantID  string `json:"tenant_id"`
	RootScope bool   `json:"root_scope"`
	// SoftwareAuthenticatorAllowed is the controller.cfg half of the policy: the tenant
	// is listed, or for root scope the root agent setting is on.
	SoftwareAuthenticatorAllowed bool `json:"software_authenticator_allowed"`
	// CallerMaySetFlag: the caller is root scope, holds account:set-software-authenticator
	// and meets that permission's assurance floor now (the floor requirePermission
	// applies to the PUT route; the presence tap is not asked for here).
	CallerMaySetFlag bool `json:"caller_may_set_flag"`
	// FlagRefusalCode is the code PUT /accounts/{username}/software-authenticator would
	// refuse a new account of this shape with, or "".
	FlagRefusalCode string `json:"flag_refusal_code"`
	// TPMRequired: the account would be a root agent account, which registers only a
	// TPM-held key.
	TPMRequired bool `json:"tpm_required"`
}

// handleGetSoftwareAuthenticatorEligibility handles
// GET /api/v1/software-authenticator/eligibility?tenant_id=<T> or ?root_scope=true.
//
// It lets one cfg run refuse before it creates anything when the account it would
// create could not be given a software authenticator. It is a read (account:list, no
// tap) and it decides nothing the write routes do not decide again. The answer comes
// from the same functions those routes use, applied to a transient account of the
// asked-for shape with the flag set. The tenant gets the decision account create
// applies to it: for a tenant-scoped caller a tenant out of its reach answers 404
// exactly as an unknown tenant does, and a root-scope caller at the ADR-025 boundary
// gets the crossing challenge for an existing client tenant, as ADR-025 intends.
func (s *Server) handleGetSoftwareAuthenticatorEligibility(w http.ResponseWriter, r *http.Request) {
	tenantID, rootScope, ok := s.parseSoftwareAuthenticatorEligibilityQuery(w, r)
	if !ok {
		return
	}
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if principal == nil || principal.ID == "" {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}
	if !s.authorizeSoftwareAuthenticatorEligibilityScope(w, r, tenantID, rootScope) {
		return
	}

	shape := &account{TenantID: tenantID, RootScope: rootScope, AllowSoftwareAuthenticator: true}
	allowed, _, err := s.softwareAuthenticatorDecision(r.Context(), shape)
	status, code, _ := s.softwareAuthenticatorFlagRefusal(r.Context(), shape)
	if err != nil || status == http.StatusServiceUnavailable {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Software authenticator policy cannot be evaluated", "SOFTWARE_AUTHENTICATOR_POLICY_UNAVAILABLE")
		return
	}
	maySet, err := s.callerMaySetSoftwareAuthenticatorFlag(r, principal)
	if err != nil {
		s.logger.Error("Failed to resolve assurance requirement for the software authenticator pre-check",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Authorization data is temporarily unavailable", "SERVICE_UNAVAILABLE")
		return
	}
	s.writeSuccessResponse(w, SoftwareAuthenticatorEligibilityResponse{
		TenantID:                     s.accountPrincipalTenant(r.Context(), shape),
		RootScope:                    rootScope,
		SoftwareAuthenticatorAllowed: allowed,
		CallerMaySetFlag:             maySet,
		FlagRefusalCode:              code,
		TPMRequired:                  rootAgentSession(shape),
	})
}

// callerMaySetSoftwareAuthenticatorFlag reports whether the caller would get past
// everything but the presence tap of PUT /accounts/{username}/software-authenticator
// with {"enabled": true}: root scope, account:set-software-authenticator, and that
// permission's assurance floor as requirePermission resolves it for the caller's tenant
// (assuranceFloorMet). A caller below the floor would be challenged to step up, which a
// cfg run cannot answer, so it is reported as unable.
func (s *Server) callerMaySetSoftwareAuthenticatorFlag(r *http.Request, principal *Principal) (bool, error) {
	permissionID := s.buildPermissionID("account", "set-software-authenticator")
	if !callerMayEnableSoftwareAuthenticator(r) || !s.hasPermission(principal, permissionID) {
		return false, nil
	}
	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
	pr := &permissionRequest{principal: principal, tenantID: tenantID, permissionID: permissionID}
	if err := s.loadAssuranceRequirement(r.Context(), pr); err != nil {
		return false, err
	}
	return assuranceFloorMet(pr), nil
}

// parseSoftwareAuthenticatorEligibilityQuery reads exactly one of tenant_id=<T> and
// root_scope=true, each at most once. It writes 400 and returns false otherwise. The
// tenant ID comes back with CR/LF stripped, as account create strips it.
func (s *Server) parseSoftwareAuthenticatorEligibilityQuery(w http.ResponseWriter, r *http.Request) (tenantID string, rootScope, ok bool) {
	q := r.URL.Query()
	tenants, roots := q["tenant_id"], q["root_scope"]
	switch {
	case len(tenants) > 1 || len(roots) > 1:
		s.writeErrorResponse(w, http.StatusBadRequest, "tenant_id and root_scope may each be given once", "INVALID_SCOPE")
		return "", false, false
	case len(tenants) == len(roots):
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Exactly one of tenant_id and root_scope=true is required", "INVALID_SCOPE")
		return "", false, false
	case len(roots) == 1:
		if roots[0] != "true" {
			s.writeErrorResponse(w, http.StatusBadRequest, "root_scope must be true when given", "INVALID_SCOPE")
			return "", false, false
		}
		return "", true, true
	case tenants[0] == "":
		s.writeErrorResponse(w, http.StatusBadRequest, "tenant_id must not be empty", "INVALID_SCOPE")
		return "", false, false
	}
	return strings.ReplaceAll(strings.ReplaceAll(tenants[0], "\n", ""), "\r", ""), false, true
}

// authorizeSoftwareAuthenticatorEligibilityScope applies account create's tenant decision
// to the asked-for scope. For a tenant-scoped caller, a tenant out of its reach and an
// unknown tenant both answer the same 404, so the route is no existence oracle for it.
// A root-scope caller at the ADR-025 boundary gets the crossing challenge for a client
// tenant, as every boundary route answers it. A tenant store that cannot be read answers
// 503, not 404. For root scope a denial answers 403, as account create does. It writes
// the response and returns false when the request cannot proceed.
func (s *Server) authorizeSoftwareAuthenticatorEligibilityScope(w http.ResponseWriter, r *http.Request, tenantID string, rootScope bool) bool {
	const route = "GET /api/v1/software-authenticator/eligibility"
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	access := s.tenantAccessForScope(r.Context(), scope, tenantID, route)
	if rootScope {
		if access != tenantAuthAllowed {
			s.writeErrorResponse(w, http.StatusForbidden, "Access to this scope is not permitted", "FORBIDDEN")
			return false
		}
		return true
	}
	if access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, tenantID) {
			s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
		}
		return false
	}
	return s.eligibilityTenantExists(w, r, tenantID)
}

// eligibilityTenantExists writes 404 for a tenant that does not exist and 503 when the
// tenant store is missing or cannot be read, and returns false in both cases.
func (s *Server) eligibilityTenantExists(w http.ResponseWriter, r *http.Request, tenantID string) bool {
	if s.tenantManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Tenant store not available", "SERVICE_UNAVAILABLE")
		return false
	}
	stored, err := s.tenantManager.GetTenant(r.Context(), tenantID)
	if err != nil && !errors.Is(err, business.ErrTenantDoesNotExist) {
		s.logger.Error("Failed to look up tenant for the software authenticator pre-check",
			"tenant_id", logging.SanitizeLogValue(tenantID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Tenant store not available", "SERVICE_UNAVAILABLE")
		return false
	}
	if err != nil || stored == nil || stored.ID == "" {
		s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
		return false
	}
	return true
}
