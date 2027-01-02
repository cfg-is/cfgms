// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() { RegisterRoutes(registerFleetQueryRoutes) }

// registerFleetQueryRoutes registers POST /query, POST /query/raw and GET /query/kinds:
// questions about the fleet over fact kinds, and raw queries (Issue #6542). The roles of
// the account decide what it may ask.
func registerFleetQueryRoutes(s *Server, api *mux.Router) {
	api.Handle("/query",
		s.requirePermission("osquery", "execute")(http.HandlerFunc(s.handleFleetQuery))).Methods("POST")
	api.Handle("/query/raw",
		s.requirePermission("osquery", "execute")(http.HandlerFunc(s.handleFleetRawQuery))).Methods("POST")
	api.Handle("/query/kinds",
		s.requirePermission("osquery", "list-catalog")(http.HandlerFunc(s.handleFleetQueryKinds))).Methods("GET")
}
