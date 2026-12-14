// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() { RegisterRoutes(registerLauncherRoutes) }

// handlePublishLauncher handles POST /api/v1/installer/launchers/{version}/{platform}/{arch}.
func (s *Server) handlePublishLauncher(w http.ResponseWriter, r *http.Request) {
	s.publishBinaryArtifact(w, r, launcherKind)
}

// handleApproveLauncher handles POST /api/v1/installer/launchers/{version}/{platform}/{arch}/approve.
func (s *Server) handleApproveLauncher(w http.ResponseWriter, r *http.Request) {
	s.approveBinaryArtifactRoute(w, r, launcherKind)
}

// handleGetLauncher handles GET /api/v1/installer/launchers/{version}/{platform}/{arch}.
func (s *Server) handleGetLauncher(w http.ResponseWriter, r *http.Request) {
	s.getBinaryArtifact(w, r, launcherKind)
}

// handleGetLauncherAuthenticated handles
// GET /api/v1/public/launchers-authenticated/{version}/{platform}/{arch}?tenant=<tenantID>.
// It sits on the base router like the steward binary's authenticated route and serves
// approved launchers only. There is no anonymous launcher route.
//
//architecture:allow-unscoped-tenant-read -- caller is an authenticated steward and the query-selected namespace holds only publisher-signed, approved launchers
func (s *Server) handleGetLauncherAuthenticated(w http.ResponseWriter, r *http.Request) {
	s.serveAuthenticatedBinary(w, r, launcherKind)
}

func registerLauncherRoutes(s *Server, api *mux.Router) {
	// Launcher publish/approve/get endpoints (ADR-013 Amendment 1). They use the steward
	// binary's permissions; blobs live under the "launchers" namespace.
	launchers := api.PathPrefix("/installer/launchers").Subrouter()
	launchers.Handle("/{version}/{platform}/{arch}",
		s.requirePermission("installer", "publish:steward")(http.HandlerFunc(s.handlePublishLauncher))).Methods("POST")
	launchers.Handle("/{version}/{platform}/{arch}/approve",
		s.requirePermission("installer", "approve:steward")(http.HandlerFunc(s.handleApproveLauncher))).Methods("POST")
	launchers.Handle("/{version}/{platform}/{arch}",
		s.requirePermission("installer", "read")(http.HandlerFunc(s.handleGetLauncher))).Methods("GET")
}
