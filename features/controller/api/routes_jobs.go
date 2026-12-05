// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

func init() { RegisterRoutes(registerJobRoutes) }

func registerJobRoutes(s *Server, api *mux.Router) {
	// Batch job endpoints (Issue #2296). Always registered — every route
	// answers 503 when batchJobStore is nil, and POST /jobs and
	// POST /jobs/{id}/resume also when batchJobExecutor is nil. Pause and cancel
	// need only the store. jobs:write carries no assurance or presence
	// requirement, so a cancel stays as reachable as a submit.
	jobs := api.PathPrefix("/jobs").Subrouter()
	jobs.Handle("", s.requirePermission("jobs", "write")(http.HandlerFunc(s.handleListJobs))).Methods("GET")
	jobs.Handle("", s.requirePermission("jobs", "write")(http.HandlerFunc(s.handleCreateJob))).Methods("POST")
	jobs.Handle("/{id}", s.requirePermission("jobs", "write")(http.HandlerFunc(s.handleGetJob))).Methods("GET")
	jobs.Handle("/{id}/pause", s.requirePermission("jobs", "write")(s.jobControlHandler(jobActionPause))).Methods("POST")
	jobs.Handle("/{id}/resume", s.requirePermission("jobs", "write")(s.jobControlHandler(jobActionResume))).Methods("POST")
	jobs.Handle("/{id}/cancel", s.requirePermission("jobs", "write")(s.jobControlHandler(jobActionCancel))).Methods("POST")
}
