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
	scripts.Handle("", s.requirePermission("script", "admin")(http.HandlerFunc(s.handleListScripts))).Methods("GET")
	publish := s.requirePermission("script", "publish")(http.HandlerFunc(s.handlePublishScript))
	scripts.Handle("", publish).Methods("POST")
	scripts.Handle("/{id}/versions", publish).Methods("POST")
	scripts.Handle("/{id}", s.requirePermission("script", "admin")(http.HandlerFunc(s.handleGetScriptLibraryItem))).Methods("GET")
	scripts.Handle("/{id}/privilege", s.requirePermission("script", "admin")(http.HandlerFunc(s.handlePutScriptPrivilege))).Methods("PUT")
	// Per-version permission list (Issue #6900): the read is tap-free, the write takes a tap.
	scripts.Handle("/{id}/versions/{version}/permissions",
		s.requirePermission("script", "admin")(http.HandlerFunc(s.handleGetScriptVersionPermissions))).Methods("GET")
	scripts.Handle("/{id}/versions/{version}/permissions",
		s.requirePermission("script", "admin")(http.HandlerFunc(s.handlePutScriptVersionPermissions))).Methods("PUT")
	// The script version's one-step workflow (Epic #6900): its state is a workflow
	// read that also reads the script library (script:admin, as GET /scripts/{id});
	// saving it is a workflow write, with a tap. Publishing it is the workflow publish
	// ceremony and its permission list the workflow version permissions PUT.
	scripts.Handle("/{id}/versions/{version}/run-workflow", s.requirePermission("workflow", "read")(
		s.requirePermission("script", "admin")(http.HandlerFunc(s.handleGetScriptRunWorkflow)))).Methods("GET")
	scripts.Handle("/{id}/versions/{version}/run-workflow",
		s.requirePermission("workflow", "write")(http.HandlerFunc(s.handlePostScriptRunWorkflow))).Methods("POST")
}
