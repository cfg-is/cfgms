// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/batchjob"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// jobControlAction describes one operator control action on a batch job.
type jobControlAction struct {
	name        string
	route       string
	auditAction string
	conflictMsg string
	sends       bool
}

var (
	jobActionPause = jobControlAction{
		name: "pause", route: "POST /api/v1/jobs/{id}/pause", auditAction: "batch_job.paused",
		conflictMsg: "The job's current state does not allow a pause",
	}
	jobActionResume = jobControlAction{
		name: "resume", route: "POST /api/v1/jobs/{id}/resume", auditAction: "batch_job.resumed",
		conflictMsg: "The job's current state does not allow a resume", sends: true,
	}
	jobActionCancel = jobControlAction{
		name: "cancel", route: "POST /api/v1/jobs/{id}/cancel", auditAction: "batch_job.cancelled",
		conflictMsg: "The job's current state does not allow a cancel",
	}
)

// jobControlHandler returns the handler for POST /api/v1/jobs/{id}/{pause,resume,cancel}.
//
// The caller is authorized for a write on the job's tenant before anything is
// changed. A job of another tenant answers 404, with the same body as an unknown
// ID, so the route does not disclose that the ID exists; a root caller that needs
// a crossing gets the crossing challenge. A job with no tenant is reachable by a
// root caller only.
func (s *Server) jobControlHandler(action jobControlAction) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.batchJobStore == nil {
			s.writeJobServiceUnavailable(w)
			return
		}
		principal, _, ok := s.authRunAccess(w, r)
		if !ok {
			return
		}
		if action.sends && !s.jobSendServicesAvailable(w) {
			return
		}
		jobID := mux.Vars(r)["id"]
		authorized, ok := s.authorizeJobWrite(w, r, jobID, action.route)
		if !ok || (action.sends && !s.authorizeJobTargets(w, r, authorized, action.route)) {
			return
		}
		job, run, err := s.applyJobControl(r.Context(), action, jobID, principal.ID)
		if err != nil {
			s.writeJobControlError(w, action, jobID, err)
			return
		}
		s.logger.Info("Batch job control action applied",
			"job_id", logging.SanitizeLogValue(jobID), "action", action.name)
		s.emitOperatorAudit(r, principal, auditTenantOrSystem(job.TenantID), business.AuditEventConfiguration,
			action.auditAction, "batch_job", job.ID,
			business.AuditResultSuccess, business.AuditSeverityHigh,
			map[string]interface{}{
				"job_id": job.ID,
				"actor":  principal.ID,
				"status": string(job.Status),
			})
		if run != nil {
			s.startBatchJobRun(job.ID, run)
		}
		s.writeSuccessResponse(w, job)
	}
}

func (s *Server) writeJobServiceUnavailable(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusServiceUnavailable, "Batch job service not available", "SERVICE_UNAVAILABLE")
}

// jobSendServicesAvailable writes 503 and returns false unless the executor and the
// fleet query, which an action that makes the controller send needs, are set.
func (s *Server) jobSendServicesAvailable(w http.ResponseWriter) bool {
	if s.batchJobExecutor == nil {
		s.writeJobServiceUnavailable(w)
		return false
	}
	if s.fleetQuery == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return false
	}
	return true
}

// authorizeJobTargets applies the creation-time rule to the job's targets: the
// caller must be allowed to write to the tenant of every steward the job sends to.
// job.TenantID is not enough, because a root caller's job carries no tenant
// whatever tenant its selector named. A target the fleet no longer returns cannot
// be authorized and is refused like a steward with no tenant.
func (s *Server) authorizeJobTargets(w http.ResponseWriter, r *http.Request, job *business.BatchJob, route string) bool {
	want := make(map[string]bool, len(job.Targets))
	for _, id := range job.Targets {
		if id != "" {
			want[id] = true
		}
	}
	if len(want) == 0 {
		return true
	}
	results, err := s.fleetQuery.Search(r.Context(), fleet.Filter{IDs: job.Targets})
	if err != nil {
		s.logger.Error("Fleet query failed during job resume",
			"job_id", logging.SanitizeLogValue(job.ID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to query fleet", "INTERNAL_ERROR")
		return false
	}
	for _, res := range results {
		delete(want, res.ID)
	}
	if len(want) > 0 {
		s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
		return false
	}
	return s.authorizeFleetTargets(w, r, results, route)
}

func (s *Server) writeJobNotFound(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusNotFound, "Job not found", "NOT_FOUND")
}

// authorizeJobWrite reads the job and decides the caller's tenant access for a
// write to it. It returns the job, or writes the refusal and returns false.
func (s *Server) authorizeJobWrite(w http.ResponseWriter, r *http.Request, jobID, route string) (*business.BatchJob, bool) {
	job, ok := s.readJobOrRefuse(w, r, jobID)
	if !ok {
		return nil, false
	}
	access := s.tenantAccessForScope(r.Context(), callerTenantScope(r), job.TenantID, route)
	if access == tenantAuthAllowed {
		return job, true
	}
	if !s.writeTenantCrossingIfNeeded(w, access, job.TenantID) {
		s.writeJobNotFound(w)
	}
	return nil, false
}

// applyJobControl applies action to the job. run is non-nil for a resume: the run
// the caller must start.
func (s *Server) applyJobControl(ctx context.Context, action jobControlAction, jobID, actor string) (*business.BatchJob, func(context.Context) error, error) {
	switch action.name {
	case jobActionResume.name:
		return s.batchJobExecutor.Resume(ctx, jobID, actor)
	case jobActionPause.name:
		job, err := batchjob.Pause(ctx, s.batchJobStore, jobID, actor)
		return job, nil, err
	default:
		job, err := batchjob.Cancel(ctx, s.batchJobStore, jobID, actor)
		return job, nil, err
	}
}

func (s *Server) writeJobControlError(w http.ResponseWriter, action jobControlAction, jobID string, err error) {
	switch {
	case errors.Is(err, batchjob.ErrActionNotAllowed):
		s.writeErrorResponse(w, http.StatusConflict, action.conflictMsg, "JOB_STATE_CONFLICT")
	case errors.Is(err, batchjob.ErrActionConflict):
		s.writeErrorResponse(w, http.StatusConflict,
			"The job changed state while the action was being applied; send the request again", "JOB_STATE_CONFLICT")
	case errors.Is(err, business.ErrBatchJobNotFound):
		s.writeJobNotFound(w)
	default:
		s.logger.Error("Failed to apply batch job control action",
			"job_id", logging.SanitizeLogValue(jobID), "action", action.name,
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to apply job action", "INTERNAL_ERROR")
	}
}
