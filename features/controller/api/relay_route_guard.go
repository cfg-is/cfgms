// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// relayRouteGuard is the router-level default deny for script relay requests
// (ADR-036 Amendment 3 point 5). It sits on the main router, after gorilla/mux has
// matched the route, so it covers the public routes of the base router as well as
// the authenticated api subrouter. A request that is not a relay request passes
// through untouched. A relay request is refused with 403 unless the matched route's
// registered handler is a permission gate (requirePermission's permissionGate), so
// a route that only its handler authorizes is never reached by a script. A relay
// request that names a tenant other than its locked tenant in the query, a
// {tenant_id} path variable or a top-level JSON body key is refused too.
func (s *Server) relayRouteGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isRelayRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if reason := relayRouteRefusal(r); reason != "" {
			s.refuseRelayRequest(w, r, reason, "Script relay requests cannot access this route", "RELAY_ROUTE_DENIED")
			return
		}
		if reason := s.relayTenantRefusal(r); reason != "" {
			s.refuseRelayTenant(w, r, reason)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isRelayRequest reports whether r was built by RelayHandler: its principal is a
// relay principal, or its context carries the exact-tenant lock only RelayHandler sets.
func isRelayRequest(r *http.Request) bool {
	ctx := r.Context()
	for _, key := range []interface{}{principalContextKey, relayPrincipalKey} {
		if p, _ := ctx.Value(key).(*Principal); p != nil && p.Channel == AuthChannelRelay {
			return true
		}
	}
	_, locked := ctxkeys.ExactTenantLock(ctx)
	return locked
}

// relayRouteRefusal returns a reason when the matched route is not one a relay
// request may reach: there is no matched route, or its handler is not a permission gate.
func relayRouteRefusal(r *http.Request) string {
	route := mux.CurrentRoute(r)
	if route == nil {
		return "no_matched_route"
	}
	if _, gated := route.GetHandler().(permissionGate); !gated {
		return "route_not_permission_gated"
	}
	return ""
}

// relayTenantRefusal returns a reason when r is not locked to a tenant or names a
// tenant other than the locked one.
func (s *Server) relayTenantRefusal(r *http.Request) string {
	locked, ok := ctxkeys.ExactTenantLock(r.Context())
	if !ok || locked == "" {
		return "no_tenant_lock"
	}
	vars := mux.Vars(r)
	for _, key := range relayTenantPathVars {
		if v, named := vars[key]; named && v != locked {
			return "path_names_another_tenant"
		}
	}
	return s.conflictingTenantReason(r, locked)
}

// relayTenantPathVars are the mux path variables that name a tenant.
var relayTenantPathVars = []string{"tenant_id", "tenant_path", "tenant"}

// refuseRelayTenant answers a relay request refused by relayTenantRefusal: 413 for a
// body too large to inspect, 403 for a request that names another tenant.
func (s *Server) refuseRelayTenant(w http.ResponseWriter, r *http.Request, reason string) {
	if reason == bodyUnreadableReason {
		s.refuseRelayRequestWith(w, r, reason, http.StatusRequestEntityTooLarge,
			"Script relay request body is too large", "RELAY_BODY_TOO_LARGE")
		return
	}
	s.refuseRelayRequest(w, r, reason, "Script relay requests act only in the run's tenant", "RELAY_TENANT_DENIED")
}

// refuseRelayRequest logs the refusal with the route template (never a raw path)
// and answers 403 with code.
func (s *Server) refuseRelayRequest(w http.ResponseWriter, r *http.Request, reason, message, code string) {
	s.refuseRelayRequestWith(w, r, reason, http.StatusForbidden, message, code)
}

// refuseRelayRequestWith is refuseRelayRequest with the given status.
func (s *Server) refuseRelayRequestWith(w http.ResponseWriter, r *http.Request, reason string, status int, message, code string) {
	principalID := ""
	if p, _ := r.Context().Value(principalContextKey).(*Principal); p != nil {
		principalID = p.ID
	}
	s.logger.Info("Script relay request refused",
		"principal_id", logging.SanitizeLogValue(principalID),
		"method", logging.SanitizeLogValue(r.Method),
		"route", logging.SanitizeLogValue(matchedRouteTemplate(r)),
		"reason", reason)
	s.writeErrorResponse(w, status, message, code)
}
