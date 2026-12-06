// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
)

// rootSeamCaller reports whether principal is an ordinary (not GlobalScope)
// principal whose tenant is the deployment's root tenant: an API key a root operator
// minted with no tenant, or a non-root account created in the root tenant.
// authorizeTenantAccess treats such a caller as tenant-scoped, and every tenant is in
// the subtree of the root tenant, so without this check it would reach every MSP's
// client tenant with no ADR-025 crossing.
func (s *Server) rootSeamCaller(ctx context.Context, principal *Principal) bool {
	if principal == nil || principal.GlobalScope || principal.TenantID == "" {
		return false
	}
	root := s.rootTenantID(ctx)
	return root != "" && principal.TenantID == root
}

// requireRootResolved fails closed for a caller that is not GlobalScope when the root
// tenant cannot be resolved. rootSeamCaller compares the caller's tenant with the root
// tenant, and Manager.RootTenantID returns "" on any store error, so without this a
// transient error would send a root-tenant caller down the ordinary path, where the
// root tenant is an ancestor of every tenant. It writes a 503 and returns false in
// that case, before the handler touches any store.
func (s *Server) requireRootResolved(w http.ResponseWriter, r *http.Request, principal *Principal) bool {
	if principal != nil && principal.GlobalScope {
		return true
	}
	if s.rootTenantID(r.Context()) == "" {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Tenant hierarchy not available", "SERVICE_UNAVAILABLE")
		return false
	}
	return true
}

// authorizeTenantTargetAcrossRootSeam decides whether principal may act on target. A
// root-seam caller (see rootSeamCaller) is judged like a root-scoped caller for every
// tenant but the root tenant: authorizeRootScopedTenantAccess answers with the crossing
// challenge or a 404, exactly what a root-scoped caller gets. Any other caller is
// judged as authorizeGrantTenant judges it. It writes the response and returns false
// when the target is refused. notFound and notFoundCode name what the 404 reports.
//
// Only the routes that call it are strict. authorizeGrantTenant, which the grant routes
// use, is unchanged.
func (s *Server) authorizeTenantTargetAcrossRootSeam(w http.ResponseWriter, r *http.Request, principal *Principal, target, notFound, notFoundCode string) bool {
	ctx := r.Context()
	if !s.rootSeamCaller(ctx, principal) || target == s.rootTenantID(ctx) {
		return s.authorizeGrantTenant(w, r, principal, target, notFound, notFoundCode)
	}
	if target == "" {
		s.writeErrorResponse(w, http.StatusNotFound, notFound, notFoundCode)
		return false
	}
	switch s.authorizeRootScopedTenantAccess(ctx, principal.ID, target) {
	case tenantAuthAllowed:
		return true
	case tenantAuthNeedsCrossing:
		s.writeTenantCrossingChallenge(w, target)
	default:
		s.writeErrorResponse(w, http.StatusNotFound, notFound, notFoundCode)
	}
	return false
}

// listScopeAcrossRootSeam is automationListScope for a route that is strict about the
// root seam: a root-seam caller lists the one tenant it selects with ?tenant= (default
// the root tenant), through authorizeTenantTargetAcrossRootSeam, like a root-scoped
// caller. Any other caller gets automationListScope. It writes the response and
// returns false when the selected tenant is refused.
func (s *Server) listScopeAcrossRootSeam(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if !s.rootSeamCaller(r.Context(), principal) {
		return s.automationListScope(w, r)
	}
	selected := r.URL.Query().Get("tenant")
	if selected == "" {
		selected = s.rootTenantID(r.Context())
	}
	if !s.authorizeTenantTargetAcrossRootSeam(w, r, principal, selected, "Tenant not found", "TENANT_NOT_FOUND") {
		return nil, false
	}
	stored, err := s.tenantManager.GetTenant(r.Context(), selected)
	if err != nil || stored == nil || stored.ID == "" {
		s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
		return nil, false
	}
	return []string{stored.ID}, true
}
