// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() {
	RegisterRoutes(registerRolloutRoutes)
	RegisterRoutes(registerRolloutCredentialRoutes)
	RegisterRoutes(registerUnattendedRolloutRoutes)
}

func registerRolloutRoutes(s *Server, api *mux.Router) {
	// Rollout endpoints (Issue #2340). Always registered — handlers return 503 when
	// rolloutStore is nil (nil-safe by design).
	rollout := api.PathPrefix("/rollout").Subrouter()
	rollout.Handle("",
		s.requirePermission("installer", "dispatch:steward")(http.HandlerFunc(s.handleStartRollout))).Methods("POST")
	rollout.Handle("/{rollout_id}",
		s.requirePermission("installer", "read")(http.HandlerFunc(s.handleGetRollout))).Methods("GET")
	rollout.Handle("/{rollout_id}/halt",
		s.requirePermission("installer", "dispatch:steward")(http.HandlerFunc(s.handleHaltRollout))).Methods("POST")
}

// registerRolloutCredentialRoutes wires the one route that mints the scoped rollout
// credential (Issue #6066). It is gated by rollout-credential:create (Strong with a
// presence tap, no machine access, in permissionAssurance), so no API key can mint
// one. There is deliberately no other route that writes the credential kind.
func registerRolloutCredentialRoutes(s *Server, api *mux.Router) {
	api.Handle("/rollout-credentials",
		s.requirePermission("rollout-credential", "create")(http.HandlerFunc(s.handleCreateRolloutCredential))).Methods("POST")
}

// registerUnattendedRolloutRoutes wires the cell's unattended rollout setting
// (Issue #6065). The path sits outside /rollout because GET /rollout/{rollout_id}
// would match "unattended". PUT is gated by rollout-automation:set (Strong with a
// presence tap, no machine access, in permissionAssurance); GET by
// rollout-automation:read, which is outside the assurance surface. There is
// deliberately no other route that writes the setting.
func registerUnattendedRolloutRoutes(s *Server, api *mux.Router) {
	api.Handle("/rollout-settings/unattended",
		s.requirePermission("rollout-automation", "read")(http.HandlerFunc(s.handleGetUnattendedRollout))).Methods("GET")
	api.Handle("/rollout-settings/unattended",
		s.requirePermission("rollout-automation", "set")(http.HandlerFunc(s.handlePutUnattendedRollout))).Methods("PUT")
}
