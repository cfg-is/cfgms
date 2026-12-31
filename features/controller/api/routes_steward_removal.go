// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() { RegisterRoutes(registerStewardRemovalRoutes) }

// registerStewardRemovalRoutes registers the removal of the agent from a steward's
// device. It needs steward:decommission (AssuranceStrong). The handler resolves the
// steward from its durable record and applies the tenant scope and the ADR-025
// crossing boundary itself, because a removal also serves a steward that is not
// connected to this node. A request for many stewards names them in its body, and the
// handler checks each of them the same way. The report the device sends back is on the
// base router (setupRouter).
func registerStewardRemovalRoutes(s *Server, api *mux.Router) {
	api.Handle("/stewards/{id}/removal",
		s.requirePermission("steward", "decommission")(http.HandlerFunc(s.handleRequestStewardRemoval))).Methods("POST")
	api.Handle("/stewards/removals",
		s.requirePermission("steward", "decommission")(http.HandlerFunc(s.handleRequestStewardRemovals))).Methods("POST")
	api.Handle("/stewards/removals/prepare",
		s.requirePermission("steward", "decommission")(http.HandlerFunc(s.handlePrepareStewardRemovals))).Methods("POST")
}
