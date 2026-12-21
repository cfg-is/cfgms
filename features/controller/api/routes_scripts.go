// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() { RegisterRoutes(registerScriptRoutes) }

func registerScriptRoutes(s *Server, api *mux.Router) {
	// Script library endpoints (Issue #1670)
	scripts := api.PathPrefix("/scripts").Subrouter()
	scripts.Handle("", s.requireScriptLibraryRead()(http.HandlerFunc(s.handleListScripts))).Methods("GET")
	publish := s.requirePermission("script", "publish")(http.HandlerFunc(s.handlePublishScript))
	scripts.Handle("", publish).Methods("POST")
	scripts.Handle("/{id}/versions", publish).Methods("POST")
	scripts.Handle("/{id}", s.requireScriptLibraryRead()(http.HandlerFunc(s.handleGetScriptLibraryItem))).Methods("GET")
	scripts.Handle("/{id}/privilege", s.requirePermission("script", "admin")(http.HandlerFunc(s.handlePutScriptPrivilege))).Methods("PUT")
	// Per-version permission list (Issue #6900): the read is tap-free, the write takes a tap.
	scripts.Handle("/{id}/versions/{version}/permissions",
		s.requirePermission("script", "admin")(http.HandlerFunc(s.handleGetScriptVersionPermissions))).Methods("GET")
	scripts.Handle("/{id}/versions/{version}/permissions",
		s.requirePermission("script", "admin")(http.HandlerFunc(s.handlePutScriptVersionPermissions))).Methods("PUT")
	// Whether the script version runs now as its one-step workflow (Epic #6900): it
	// tells what POST /workflows/script-run-<id>/execute tells, so it takes the
	// permission of that execute and nothing else. The one-step workflow is derived from
	// the library, never saved or published.
	scripts.Handle("/{id}/versions/{version}/run-workflow", s.requirePermission("workflow", "execute")(
		http.HandlerFunc(s.handleGetScriptRunWorkflow))).Methods("GET")
}
