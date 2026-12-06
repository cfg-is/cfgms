// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() { RegisterRoutes(registerNotifyChannelRoutes) }

// registerNotifyChannelRoutes wires the tenant notify channel registry (ADR-036
// section 3): create, list and delete. Create is gated by notify-channel:create
// (Strong with a presence tap), delete by notify-channel:delete (Strong, no tap: it
// only removes power) and list by notify-channel:read, which is outside the
// assurance surface. None allows machine access. Like the grant routes these are
// deliberately not registered through registerAutomationRoute, so
// automationRouteGuard refuses a grant principal on them.
//
// Tenant-crossing classification: create authorizes the channel tenant through
// authorizeTenantTargetAcrossRootSeam in the handler, delete through it on the stored
// channel's tenant, and list through listScopeAcrossRootSeam. That check is the grant
// routes' plus one rule: a caller that is not GlobalScope but whose tenant is the root
// tenant needs a crossing for every other tenant, like a root-scoped caller.
func registerNotifyChannelRoutes(s *Server, api *mux.Router) {
	channels := api.PathPrefix("/automation/notify-channels").Subrouter()
	channels.Handle("", s.requirePermission("notify-channel", "create")(http.HandlerFunc(s.handleCreateNotifyChannel))).Methods("POST")
	channels.Handle("", s.requirePermission("notify-channel", "read")(http.HandlerFunc(s.handleListNotifyChannels))).Methods("GET")
	channels.Handle("/{id}", s.requirePermission("notify-channel", "delete")(http.HandlerFunc(s.handleDeleteNotifyChannel))).Methods("DELETE")
}
