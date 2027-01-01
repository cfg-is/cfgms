// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/service"
	pkgconfig "github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// RoleConfig is the stored + returned shape for a role config object.
// Selector selects matching stewards; Fragment is merged during resolution (S4).
type RoleConfig struct {
	Name      string                     `json:"name"`
	TenantID  string                     `json:"tenant_id"`
	Selector  string                     `json:"selector"`
	Fragment  stewardtypes.StewardConfig `json:"fragment"`
	CreatedAt time.Time                  `json:"created_at,omitempty"`
	CreatedBy string                     `json:"created_by,omitempty"`
}

// roleConfigView is a role config as the read routes return it. NotApplied is computed
// on read and says why the role reaches no steward; it is absent when the role applies.
type roleConfigView struct {
	*RoleConfig
	NotApplied string `json:"not_applied,omitempty"`
}

// roleOtherTenantReason is the fixed not_applied reason for a stored role config whose
// selector names a tenant other than the role's own.
const roleOtherTenantReason = "the selector names a tenant other than the role's tenant; " +
	"create the role again with a selector without a tenant path"

// roleSelectorUnparseableReason is the fixed not_applied reason for a stored role config
// whose selector does not parse. It holds no part of the stored selector.
const roleSelectorUnparseableReason = "the selector does not parse; the usual cause is a term that takes one value " +
	"(name, os, platform, arch or the same dna.<key>) given more than once; " +
	"create the role again with a corrected selector"

// newRoleConfigView returns the read view of rc, a role config stored in tenantID.
func newRoleConfigView(rc *RoleConfig, tenantID string) roleConfigView {
	return roleConfigView{RoleConfig: rc, NotApplied: roleNotAppliedReason(rc.Selector, tenantID)}
}

// roleNotAppliedReason returns the fixed reason why a role config stored in tenantID with
// selector expr applies to no steward, or "" when it applies.
func roleNotAppliedReason(expr, tenantID string) string {
	_, err := service.ParseRoleSelector(expr, tenantID)
	switch {
	case errors.Is(err, service.ErrRoleSelectorOtherTenant):
		return roleOtherTenantReason
	case err != nil:
		return roleSelectorUnparseableReason
	default:
		return ""
	}
}

// createRoleConfigRequest is the body for POST /api/v1/roles.
type createRoleConfigRequest struct {
	Name     string                     `json:"name"`
	Selector string                     `json:"selector"`
	Fragment stewardtypes.StewardConfig `json:"fragment"`
}

// roleTenantFromRequest resolves the target tenant for a role-config request from
// the caller's ctxkeys.TenantScope (Issue #4336). Role configs are stored per
// tenant (the selector-driven resolver lists role-policies under each steward's own
// tenant), so every role operation needs a concrete tenant.
//
//   - A tenant-scoped caller is always pinned to its own tenant subtree — any
//     ?tenant= the caller supplies is ignored, matching the pre-existing behavior
//     (Issue #2548).
//   - A root-scoped caller selects the target tenant explicitly via ?tenant=;
//     without it there is no way to author into a named tenant and every store call
//     fails "tenant ID is required".
//   - An unset scope (a plumbing bug that lost the caller's tenant) is refused
//     outright (allowed=false), rather than falling through to the root-scoped
//     ?tenant= path the way comparing an empty principal.TenantID string used to:
//     that comparison could not tell a genuine root admin apart from a caller whose
//     scope was never established, letting the latter select an arbitrary tenant's
//     role configs via ?tenant=.
func roleTenantFromRequest(r *http.Request, scope ctxkeys.TenantScope) (tenantID string, allowed bool) {
	switch {
	case scope.IsTenant() && scope.Path() != "":
		return scope.Path(), true
	case scope.IsRoot(): //architecture:allow-root-scope -- root selects the tenant explicitly and the selection passes the ADR-025 crossing (resolveRoleTenant applies authorizeSelectedTenant)
		return strings.TrimSpace(r.URL.Query().Get("tenant")), true
	default:
		return "", false
	}
}

// resolveRoleTenant resolves the target tenant for a role request, or writes an
// error response and returns ok=false when none can be determined: 403 for a
// caller whose tenant scope is unset (Issue #4336), 400 TENANT_REQUIRED for a
// root-scoped admin that omitted ?tenant=. Every role operation — create, get,
// list, delete — needs a concrete tenant: role configs are stored per tenant, and
// an empty tenant reaching the store is not harmless. On the default flatfile
// backend a get/delete with an empty tenant 500s (the key validator rejects it, so
// it never surfaces as a clean not-found), and a list with an empty tenant filter
// omits the tenant predicate entirely and returns roles across ALL tenants.
// Guarding here keeps all four handlers consistent and closes that cross-tenant list.
func (s *Server) resolveRoleTenant(w http.ResponseWriter, r *http.Request) (string, bool) {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	tenantID, allowed := roleTenantFromRequest(r, scope)
	if !allowed {
		s.writeErrorResponse(w, http.StatusForbidden, "Tenant scope required", "FORBIDDEN")
		return "", false
	}
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"tenant is required: a global admin must pass ?tenant=<id> (role configs are stored per tenant)", "TENANT_REQUIRED")
		return "", false
	}
	// A role config injects resources into every matching steward in the tenant,
	// so selecting a client tenant needs a crossing (Issue #4571).
	if !s.authorizeSelectedTenant(w, r, tenantID) {
		return "", false
	}
	return tenantID, true
}

// refuseRoleFragment writes the refusal and returns true when fragment may not be a
// role fragment. A role fragment is inherited by every steward its selector matches, so
// it is not a device-level document: directory declarations and credential fields are
// rejected exactly as on the device save paths. A launcher declaration is written only
// through the launcher rollout API, so a fragment that sets one is refused too.
func (s *Server) refuseRoleFragment(w http.ResponseWriter, fragment *stewardtypes.StewardConfig) bool {
	if errs := service.CheckDirectoryDeclarations(pkgconfig.LevelGroup, fragment); len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Field + ": " + e.Message
		}
		s.writeErrorResponse(w, http.StatusBadRequest, "configuration validation failed: "+strings.Join(msgs, "; "), "VALIDATION_ERROR")
		return true
	}
	if service.LauncherDeclarationSet(fragment) {
		s.writeLauncherDeclarationManaged(w)
		return true
	}
	return false
}

// noteRetiredFragmentKeys is noteRetiredKeys for the fragment of a role upload.
func (s *Server) noteRetiredFragmentKeys(body []byte, roleForLog string) {
	var uploaded struct {
		Fragment uploadedSettings `json:"fragment"`
	}
	if json.NewDecoder(bytes.NewReader(body)).Decode(&uploaded) == nil {
		s.logRetiredKeys(uploaded.Fragment, roleForLog)
	}
}

// refuseRoleSelector writes the refusal and returns true when expr may not be a role
// selector: it carries a tenant path, or it does not parse. The tenant path is judged
// first and its refusal is one fixed message, so the answer says nothing about whether
// the named tenant exists.
func (s *Server) refuseRoleSelector(w http.ResponseWriter, expr string) bool {
	_, err := service.ParseNewRoleSelector(expr)
	if errors.Is(err, service.ErrRoleSelectorTenantPath) {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_SELECTOR")
		return true
	}
	if err != nil {
		safeSelector := logging.SanitizeLogValue(strings.ReplaceAll(strings.ReplaceAll(expr, "\n", ""), "\r", ""))
		s.logger.Info("Invalid role selector", "selector", safeSelector, "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("invalid selector: %s", err.Error()), "INVALID_SELECTOR")
		return true
	}
	return false
}

// handleCreateRoleConfig implements POST /api/v1/roles.
func (s *Server) handleCreateRoleConfig(w http.ResponseWriter, r *http.Request) {
	if s.roleConfigStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Role config store not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	tenantID, ok := s.resolveRoleTenant(w, r)
	if !ok {
		return
	}

	var req createRoleConfigRequest
	var body bytes.Buffer
	if err := json.NewDecoder(io.TeeReader(r.Body, &body)).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return
	}

	if err := validateRoleConfigName(req.Name); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_NAME")
		return
	}

	if s.refuseRoleSelector(w, req.Selector) {
		return
	}

	if s.refuseRoleFragment(w, &req.Fragment) {
		return
	}
	s.noteRetiredFragmentKeys(body.Bytes(), logging.SanitizeLogValue(req.Name))

	now := time.Now().UTC()
	rc := &RoleConfig{
		Name:      req.Name,
		TenantID:  tenantID,
		Selector:  req.Selector,
		Fragment:  req.Fragment,
		CreatedAt: now,
		CreatedBy: principal.ID,
	}

	data, err := json.Marshal(rc)
	if err != nil {
		s.logger.Error("Failed to marshal role config", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to store role config", "INTERNAL_ERROR")
		return
	}

	checksum := fmt.Sprintf("%x", sha256.Sum256(data))
	entry := &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{
			TenantID:  tenantID,
			Namespace: "role-policies",
			Name:      req.Name,
		},
		Data:      data,
		Format:    cfgconfig.ConfigFormatJSON,
		Checksum:  checksum,
		CreatedAt: now,
		UpdatedAt: now,
		CreatedBy: principal.ID,
		UpdatedBy: principal.ID,
		Source:    "role-admin",
	}

	// A create over an existing role is an update: stewards that matched the
	// replaced selector also see their effective config change.
	previousSelector := s.storedRoleSelector(r.Context(), entry.Key)

	if err := s.roleConfigStore.StoreConfig(r.Context(), entry); err != nil {
		s.logger.Error("Failed to store role config", "name", logging.SanitizeLogValue(req.Name), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to store role config", "INTERNAL_ERROR")
		return
	}

	s.logger.Info("Role config created", "name", logging.SanitizeLogValue(req.Name), "tenant_id", logging.SanitizeLogValue(tenantID))
	s.syncStewardsMatchingRoleSelectors(r.Context(), tenantID, principal.ID, req.Selector, previousSelector)
	s.writeResponse(w, http.StatusCreated, rc)
}

// handleGetRoleConfig implements GET /api/v1/roles/{name}.
func (s *Server) handleGetRoleConfig(w http.ResponseWriter, r *http.Request) {
	if s.roleConfigStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Role config store not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, ok := r.Context().Value(principalContextKey).(*Principal)
	if !ok || principal == nil {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}
	tenantID, ok := s.resolveRoleTenant(w, r)
	if !ok {
		return
	}

	name := mux.Vars(r)["name"]
	if name == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Role name is required", "MISSING_NAME")
		return
	}

	entry, err := s.roleConfigStore.GetConfig(r.Context(), &cfgconfig.ConfigKey{
		TenantID:  tenantID,
		Namespace: "role-policies",
		Name:      name,
	})
	if err != nil {
		if errors.Is(err, cfgconfig.ErrConfigNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, "Role config not found", "NOT_FOUND")
			return
		}
		s.logger.Error("Failed to get role config", "name", logging.SanitizeLogValue(name), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to get role config", "INTERNAL_ERROR")
		return
	}

	rc, err := unmarshalRoleConfig(entry)
	if err != nil {
		s.logger.Error("Failed to decode role config", "name", logging.SanitizeLogValue(name), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to decode role config", "INTERNAL_ERROR")
		return
	}

	s.writeSuccessResponse(w, newRoleConfigView(rc, tenantID))
}

// handleListRoleConfigs implements GET /api/v1/roles.
func (s *Server) handleListRoleConfigs(w http.ResponseWriter, r *http.Request) {
	if s.roleConfigStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Role config store not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, ok := r.Context().Value(principalContextKey).(*Principal)
	if !ok || principal == nil {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}
	tenantID, ok := s.resolveRoleTenant(w, r)
	if !ok {
		return
	}

	entries, err := s.roleConfigStore.ListConfigs(r.Context(), &cfgconfig.ConfigFilter{
		TenantID:  tenantID,
		Namespace: "role-policies",
	})
	if err != nil {
		s.logger.Error("Failed to list role configs", "tenant_id", logging.SanitizeLogValue(tenantID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list role configs", "INTERNAL_ERROR")
		return
	}

	roles := make([]roleConfigView, 0, len(entries))
	var failures []roleListError
	for _, entry := range entries {
		rc, err := unmarshalRoleConfig(entry)
		if err != nil {
			s.logger.Warn("Malformed role config entry reported in listing",
				"name", logging.SanitizeLogValue(entry.Key.Name),
				"error", logging.SanitizeLogValue(err.Error()))
			failures = append(failures, roleListError{Name: entry.Key.Name, Reason: roleMalformedReason})
			continue
		}
		roles = append(roles, newRoleConfigView(rc, tenantID))
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	s.encodeJSONBody(w, roleListResponse{Data: roles, Errors: failures, Timestamp: time.Now().UTC()}, "success")
}

// roleMalformedReason is the fixed, sanitized reason reported for a role config
// that cannot be read or parsed; the raw parse error is only logged.
const roleMalformedReason = "malformed role config"

// roleListError names a role config that could not be listed.
type roleListError struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// roleListResponse is the GET /api/v1/roles body: APIResponse plus a sibling
// errors array so unreadable roles are reported rather than silently omitted.
type roleListResponse struct {
	Data      []roleConfigView `json:"data"`
	Errors    []roleListError  `json:"errors,omitempty"`
	Timestamp time.Time        `json:"timestamp"`
}

// handleDeleteRoleConfig implements DELETE /api/v1/roles/{name}.
func (s *Server) handleDeleteRoleConfig(w http.ResponseWriter, r *http.Request) {
	if s.roleConfigStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Role config store not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	tenantID, ok := s.resolveRoleTenant(w, r)
	if !ok {
		return
	}

	name := mux.Vars(r)["name"]
	if name == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Role name is required", "MISSING_NAME")
		return
	}

	roleKey := &cfgconfig.ConfigKey{
		TenantID:  tenantID,
		Namespace: "role-policies",
		Name:      name,
	}
	deletedSelector := s.storedRoleSelector(r.Context(), roleKey)

	err := s.roleConfigStore.DeleteConfig(r.Context(), roleKey)
	if err != nil {
		if errors.Is(err, cfgconfig.ErrConfigNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, "Role config not found", "NOT_FOUND")
			return
		}
		s.logger.Error("Failed to delete role config", "name", logging.SanitizeLogValue(name), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to delete role config", "INTERNAL_ERROR")
		return
	}

	s.logger.Info("Role config deleted", "name", logging.SanitizeLogValue(name), "tenant_id", logging.SanitizeLogValue(tenantID))
	s.syncStewardsMatchingRoleSelectors(r.Context(), tenantID, principal.ID, deletedSelector)
	s.writeSuccessResponse(w, map[string]string{"deleted": name})
}

// storedRoleSelector returns the selector of the role config stored under key, or ""
// when there is none or it cannot be read.
func (s *Server) storedRoleSelector(ctx context.Context, key *cfgconfig.ConfigKey) string {
	entry, err := s.roleConfigStore.GetConfig(ctx, key)
	if err != nil {
		return ""
	}
	rc, err := unmarshalRoleConfig(entry)
	if err != nil {
		return ""
	}
	return rc.Selector
}

// unmarshalRoleConfig decodes a ConfigEntry into a RoleConfig.
func unmarshalRoleConfig(entry *cfgconfig.ConfigEntry) (*RoleConfig, error) {
	var rc RoleConfig
	if err := json.Unmarshal(entry.Data, &rc); err != nil {
		return nil, fmt.Errorf("unmarshal role config: %w", err)
	}
	return &rc, nil
}

// validateRoleConfigName returns an error if name is empty or contains illegal characters.
// A valid name contains only alphanumerics, hyphens, underscores, and dots.
func validateRoleConfigName(name string) error {
	if name == "" {
		return fmt.Errorf("role name is required")
	}
	for _, c := range name {
		if !isValidRoleNameChar(c) {
			return fmt.Errorf("role name contains invalid character %q: use alphanumerics, hyphens, underscores, or dots", c)
		}
	}
	return nil
}

func isValidRoleNameChar(c rune) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.'
}
