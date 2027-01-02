// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"io"
	"net/http"

	"github.com/gorilla/mux"
)

func init() {
	RegisterRoutes(registerStewardActionRoutes)
	RegisterRoutes(registerStewardRemovalRoutes)
	RegisterRoutes(registerStewardTamperRoutes)
}

// registerStewardActionRoutes registers the steward service and process action
// endpoints (Issue #4628). Each is gated by its own AssuranceStrong permission and
// wrapped in tenantScopedTerminalWrapper, so the {id} steward is resolved against the
// caller's tenant scope (404 across tenants) and the ADR-025 crossing boundary before
// the handler runs. The permission check is outermost: a caller without the grant
// learns nothing about whether the steward exists.
//
// POST /stewards/{id}/actions/prepare serves every kind from one path, so it picks
// the permission from the body's target_kind (see handlePrepareStewardAction) and
// then applies the same gate as the endpoint of that kind. The kind "steward" is the
// removal of the agent (registerStewardRemovalRoutes).
func registerStewardActionRoutes(s *Server, api *mux.Router) {
	serviceHandler := s.tenantScopedStewardActionWrapper(s.handlePostStewardAction(stewardActionKindService))
	processHandler := s.tenantScopedStewardActionWrapper(s.handlePostStewardAction(stewardActionKindProcess))

	api.Handle("/stewards/{id}/services/{name}/actions",
		s.requirePermission("steward", "service-control")(serviceHandler)).Methods("POST")
	api.Handle("/stewards/{id}/processes/{pid}/actions",
		s.requirePermission("steward", "process-control")(processHandler)).Methods("POST")

	prepareService := s.requirePermission("steward", "service-control")(s.tenantScopedStewardActionWrapper(http.HandlerFunc(s.handlePrepareStewardAction)))
	prepareProcess := s.requirePermission("steward", "process-control")(s.tenantScopedStewardActionWrapper(http.HandlerFunc(s.handlePrepareStewardAction)))
	prepareRemoval := s.requirePermission("steward", "decommission")(s.recordScopedStewardWrapper(
		"POST /api/v1/stewards/{id}/actions/prepare", http.HandlerFunc(s.handlePrepareStewardAction)))
	api.Handle("/stewards/{id}/actions/prepare", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, stewardActionMaxBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		kind, _ := peekStewardActionKind(raw)
		switch kind {
		case stewardActionKindService:
			prepareService.ServeHTTP(w, r)
		case stewardActionKindProcess:
			prepareProcess.ServeHTTP(w, r)
		case stewardActionKindSteward:
			prepareRemoval.ServeHTTP(w, r)
		default:
			s.writeErrorResponse(w, http.StatusBadRequest, "target_kind must be service, process or steward", "INVALID_ACTION")
		}
	})).Methods("POST")
}

// tenantScopedStewardActionWrapper is tenantScopedTerminalWrapper for the action
// routes, whose steward path variable is {id} rather than {steward_id}: it
// resolves the steward's tenant and enforces tenant scope and the ADR-025
// crossing boundary with the same decisions.
func (s *Server) tenantScopedStewardActionWrapper(next http.Handler) http.Handler {
	scoped := s.tenantScopedTerminalWrapper(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vars := mux.Vars(r)
		aliased := make(map[string]string, len(vars)+1)
		for k, v := range vars {
			aliased[k] = v
		}
		aliased["steward_id"] = vars["id"]
		scoped.ServeHTTP(w, mux.SetURLVars(r, aliased))
	})
}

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

// registerStewardTamperRoutes registers the operator verbs that end a tampered
// steward's state. All require AssuranceStrong via permissionAssurance.
func registerStewardTamperRoutes(s *Server, api *mux.Router) {
	api.Handle("/stewards/{id}/tamper/restore", s.requirePermission("steward", "tamper-restore")(http.HandlerFunc(s.handleRestoreTamperedSteward))).Methods("POST")
	api.Handle("/stewards/{id}/tamper/ban", s.requirePermission("steward", "tamper-ban")(http.HandlerFunc(s.handleBanTamperedSteward))).Methods("POST")
	api.Handle("/stewards/{id}/tamper/repair", s.requirePermission("steward", "tamper-repair")(http.HandlerFunc(s.handleRepairTamperedSteward))).Methods("POST")
	api.Handle("/stewards/{id}/tamper/repair", s.requirePermission("steward", "tamper-repair")(http.HandlerFunc(s.handleGetTamperRepair))).Methods("GET")
}
