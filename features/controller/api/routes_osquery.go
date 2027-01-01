// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() { RegisterRoutes(registerOsqueryRoutes) }

func registerOsqueryRoutes(s *Server, api *mux.Router) {
	// POST /osquery/query — dispatch an ad-hoc catalog query to targeted stewards (Issue #3569).
	// Gated by osquery:execute (AssuranceStrong + RequireUserPresence).
	osquery := api.PathPrefix("/osquery").Subrouter()
	osquery.Handle("/query",
		s.requirePermission("osquery", "execute")(http.HandlerFunc(s.handleOsqueryQuery))).Methods("POST")
	// GET /osquery/catalog — list catalog ids and parameter schemas (Issue #5449).
	osquery.Handle("/catalog",
		s.requirePermission("osquery", "list-catalog")(http.HandlerFunc(s.handleOsqueryCatalog))).Methods("GET")

	// POST /query, POST /query/raw and GET /query/kinds — questions about the fleet over
	// fact kinds, and raw queries (Issue #6542). The roles of the account decide what it
	// may ask.
	api.Handle("/query",
		s.requirePermission("osquery", "execute")(http.HandlerFunc(s.handleFleetQuery))).Methods("POST")
	api.Handle("/query/raw",
		s.requirePermission("osquery", "execute")(http.HandlerFunc(s.handleFleetRawQuery))).Methods("POST")
	api.Handle("/query/kinds",
		s.requirePermission("osquery", "list-catalog")(http.HandlerFunc(s.handleFleetQueryKinds))).Methods("GET")
}
