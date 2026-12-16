// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() { RegisterRoutes(registerSoftwareAuthenticatorFlagRoutes) }

// registerSoftwareAuthenticatorFlagRoutes wires the route that sets the account's
// software-authenticator flag (Issue #6141). It is gated by
// account:set-software-authenticator (Strong with a presence tap, no machine access,
// in permissionAssurance). Enabling additionally needs a root-scope caller; clearing
// needs the same tenant scope as account:update. There is deliberately no other route
// that can set the flag: the account create/update bodies do not carry it.
//
// The eligibility pre-check (Epic #6825) is a read gated by account:list, the permission
// of GET /accounts: no tap. It sets nothing; the write routes decide everything again.
func registerSoftwareAuthenticatorFlagRoutes(s *Server, api *mux.Router) {
	api.Handle("/accounts/{username}/software-authenticator",
		s.requirePermission("account", "set-software-authenticator")(http.HandlerFunc(s.handlePutSoftwareAuthenticatorFlag))).Methods("PUT")
	api.Handle("/software-authenticator/eligibility",
		s.requirePermission("account", "list")(http.HandlerFunc(s.handleGetSoftwareAuthenticatorEligibility))).Methods("GET")
}
