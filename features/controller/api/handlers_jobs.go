// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// jobExecutor is the minimal interface satisfied by *batchjob.RollingBatchExecutor.
// Defined here (not in batchjob) to keep the api package self-contained and to let
// test components inject a controlled executor without depending on the concrete type.
type jobExecutor interface {
	Execute(ctx context.Context, job *business.BatchJob) error
	Resume(ctx context.Context, jobID, actor string) (*business.BatchJob, func(context.Context) error, error)
}

// createJobRequest is the JSON body for POST /api/v1/jobs.
type createJobRequest struct {
	Selector          string `json:"selector"`
	BatchSize         int    `json:"batch_size"`
	PreviousConfigRef string `json:"previous_config_ref,omitempty"`
}

// createJobResponse is the JSON body returned on 202 Accepted.
type createJobResponse struct {
	JobID       string `json:"job_id"`
	Status      string `json:"status"`
	TargetCount int    `json:"target_count"`
}

// handleCreateJob handles POST /api/v1/jobs.
//
// Accepts a fleet selector and batch size, resolves the selector to a steward
// set, persists an initial BatchJob record, starts the rolling-batch executor
// asynchronously, and returns 202 Accepted with the job ID and target count.
//
// It answers 503 SERVICE_UNAVAILABLE when no batch job store is set, and also
// when no executor is set (the controller has no command publisher). The
// no-executor check runs after authentication, body, selector and tenant
// checks and before the job is built, so a refused request stores no job and
// emits no batch_job.created audit event.
func (s *Server) handleCreateJob(w http.ResponseWriter, r *http.Request) {
	if s.batchJobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Batch job service not available", "SERVICE_UNAVAILABLE")
		return
	}

	// Reject non-admin callers with no tenant — mirrors authRunAccess (Issue #1990).
	principal, tenantID, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	var req createJobRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return
	}

	if req.Selector == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"selector is required: use 'all' to match all stewards", "MISSING_SELECTOR")
		return
	}

	batchSize := req.BatchSize
	if batchSize <= 0 {
		batchSize = 10
	}

	// safeSelector strips control characters for safe log inclusion. SanitizeLogValue
	// handles the full control-character set; the sequential strings.ReplaceAll pair is
	// required additionally because CodeQL's ReplaceSanitizer only recognises top-level
	// variable re-assignments with literal "\n"/"\r", not function-call boundaries.
	safeSelector := logging.SanitizeLogValue(req.Selector)
	safeSelector = strings.ReplaceAll(safeSelector, "\n", "_")
	safeSelector = strings.ReplaceAll(safeSelector, "\r", "_")

	targetIDs, ok := s.resolveJobTargets(w, r, req.Selector, safeSelector, tenantID)
	if !ok {
		return
	}

	if s.batchJobExecutor == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Batch job service not available", "SERVICE_UNAVAILABLE")
		return
	}

	// jobID is captured before the struct so log calls in this handler and the
	// goroutine reference a local that CodeQL does not taint via job.Selector.
	jobID := uuid.New().String()
	now := time.Now().UTC()
	job := &business.BatchJob{
		ID:          jobID,
		TenantID:    tenantID,
		Selector:    req.Selector,
		InitiatedBy: principal.ID,
		Config: business.BatchJobConfig{
			BatchSize:         batchSize,
			PreviousConfigRef: req.PreviousConfigRef,
		},
		Targets:   targetIDs,
		Status:    business.BatchJobStatusPending,
		CreatedAt: now,
		UpdatedAt: now,
	}

	if err := s.batchJobStore.CreateBatchJob(r.Context(), job); err != nil {
		s.logger.Error("Failed to persist batch job", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to create job", "INTERNAL_ERROR")
		return
	}

	s.logger.Info("Batch job created",
		"job_id", jobID,
		"selector", safeSelector,
		"target_count", len(targetIDs),
		"batch_size", strings.ReplaceAll(strconv.Itoa(batchSize), "\n", ""))

	s.emitOperatorAudit(r, principal, auditTenantOrSystem(tenantID), business.AuditEventConfiguration,
		"batch_job.created", "batch_job", jobID,
		business.AuditResultSuccess, business.AuditSeverityHigh,
		map[string]interface{}{
			"job_id":       jobID,
			"selector":     safeSelector,
			"target_count": len(targetIDs),
		})

	// Build the response from the job as persisted, before the executor goroutine
	// takes ownership of job. Execute mutates job (e.g. job.Status) concurrently,
	// so the handler must not read job after the goroutine starts.
	resp := createJobResponse{
		JobID:       job.ID,
		Status:      string(job.Status),
		TargetCount: len(targetIDs),
	}

	// Start the executor asynchronously — the HTTP response returns immediately.
	executor := s.batchJobExecutor
	s.startBatchJobRun(jobID, func(ctx context.Context) error { return executor.Execute(ctx, job) })

	s.writeResponse(w, http.StatusAccepted, resp)
}

// resolveJobTargets parses the job selector, scopes it to the caller's subtree,
// resolves it against the fleet and authorizes every matched steward. It writes
// the error response and returns ok=false on any failure. safeSelector is the
// log-safe form of rawSelector.
func (s *Server) resolveJobTargets(w http.ResponseWriter, r *http.Request, rawSelector, safeSelector, tenantID string) ([]string, bool) {
	filter, parsedTenantPath, err := selector.Parse(rawSelector)
	if err != nil {
		// err embeds rawSelector via selector.Parse format strings — sanitize before logging.
		safeParseErr := logging.SanitizeLogValue(err.Error())
		safeParseErr = strings.ReplaceAll(safeParseErr, "\n", "_")
		safeParseErr = strings.ReplaceAll(safeParseErr, "\r", "_")
		s.logger.Info("Invalid selector expression",
			"selector", safeSelector, "error", safeParseErr)
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_SELECTOR")
		return nil, false
	}

	// Scope to the caller's subtree. An explicit selector prefix must be within
	// the caller's subtree; absent prefix defaults to tenantID and all descendants.
	// Global-scope callers (empty tenantID) are unrestricted.
	if parsedTenantPath != "" {
		if access := s.tenantAccessForScope(r.Context(), callerTenantScope(r), parsedTenantPath, "POST /api/v1/jobs"); access != tenantAuthAllowed {
			if !s.writeTenantCrossingIfNeeded(w, access, parsedTenantPath) {
				s.writeErrorResponse(w, http.StatusForbidden,
					"Target tenant is outside the caller's authorized subtree", "CROSS_TENANT")
			}
			return nil, false
		}
		filter.TenantSubtree = parsedTenantPath
	} else if tenantID != "" { //architecture:allow-root-scope -- selector narrowing for tenant callers; the matched stewards then pass authorizeFleetTargets
		s.scopeFilterToTenantSubtree(r.Context(), &filter, tenantID)
	}

	results, err := s.fleetQuery.Search(r.Context(), filter)
	if err != nil {
		s.logger.Error("Fleet query failed during job creation", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to query fleet", "INTERNAL_ERROR")
		return nil, false
	}
	// A batch job writes to every matched steward: each one's tenant must pass the
	// caller's tenant decision, crossing included (Issue #4665).
	if !s.authorizeFleetTargets(w, r, results, "POST /api/v1/jobs") {
		return nil, false
	}

	targetIDs := make([]string, 0, len(results))
	for _, res := range results {
		targetIDs = append(targetIDs, res.ID)
	}
	return targetIDs, true
}

// startBatchJobRun runs one executor run asynchronously; the HTTP response does
// not wait for it. jobID is passed separately so the log call references a
// local that CodeQL does not taint via job.Selector.
func (s *Server) startBatchJobRun(jobID string, run func(context.Context) error) {
	// #nosec G118 -- the persisted batch job intentionally outlives the HTTP
	// request and the executor applies its own batch/concurrency lifecycle.
	go func() {
		if execErr := run(context.Background()); execErr != nil {
			// execErr may embed job.Selector (user-tainted) via executor error messages.
			// Sanitize with the sequential-reassignment form that CodeQL's ReplaceSanitizer
			// recognises; logging.SanitizeLogValue alone is not recognised at call sites.
			safeExecErr := logging.SanitizeLogValue(execErr.Error())
			safeExecErr = strings.ReplaceAll(safeExecErr, "\n", "_")
			safeExecErr = strings.ReplaceAll(safeExecErr, "\r", "_")
			s.logger.Error("Batch job execution failed",
				"job_id", logging.SanitizeLogValue(jobID), "error", safeExecErr)
		}
	}()
}

// handleListJobs handles GET /api/v1/jobs.
// Returns a tenant-scoped, paginated list of batch jobs. TenantID is always sourced
// from the authenticated principal's context — any tenant_id query param supplied
// by the caller is silently discarded. Global-scope (admin mTLS) principals
// receive jobs across all tenants.
func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	if s.batchJobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Batch job service not available", "SERVICE_UNAVAILABLE")
		return
	}

	_, _, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	// The tenant filter passed to the store is derived from ctxkeys.TenantScope, not
	// the raw ctxkeys.TenantID authRunAccess returns (Issue #4335): an unset scope
	// must be refused, not silently pass "" through to the store — which the store
	// treats as "no filter, all tenants" for a genuine root caller. A raw-string
	// comparison cannot tell a plumbing bug (context lost the caller's tenant) apart
	// from a real unscoped admin, and either state reaching the store as "" would
	// leak every tenant's batch jobs to a caller who was never actually root-scoped.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	var tenantFilter string
	switch {
	case scope.IsRoot(): //architecture:allow-root-scope -- selects the unfiltered store read; boundary-subject callers are filtered per record below
		tenantFilter = ""
	case scope.IsTenant() && scope.Path() != "":
		tenantFilter = scope.Path()
	default:
		s.writeErrorResponse(w, http.StatusForbidden, "Tenant scope required", "FORBIDDEN")
		return
	}

	limit, offset := parseJobListPaging(r.URL.Query())

	readScope := s.tenantReadScope(r, "GET /api/v1/jobs")
	var jobs []*business.BatchJob
	var err error
	if readScope.boundarySubject() {
		jobs, err = s.listReadableBatchJobs(r.Context(), readScope, limit, offset)
		readScope.LogSummary()
	} else {
		jobs, err = s.batchJobStore.ListBatchJobs(r.Context(), tenantFilter, limit, offset)
	}
	if err != nil {
		s.logger.Error("Failed to list batch jobs",
			"tenant_id", logging.SanitizeLogValue(tenantFilter),
			"error", logging.SanitizeLogValue(err.Error()),
		)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list jobs", "INTERNAL_ERROR")
		return
	}

	if jobs == nil {
		jobs = []*business.BatchJob{}
	}
	s.writeSuccessResponse(w, jobs)
}

// parseJobListPaging reads the lenient paging parameters of GET /api/v1/jobs.
// limit defaults to 50 when absent or not an integer, and is otherwise clamped to
// 1..500. offset defaults to 0 when absent, not an integer, or negative. A bad
// value is ignored rather than refused, unlike the strict steward pagination.
func parseJobListPaging(q url.Values) (limit, offset int) {
	limit = 50
	if limitStr := q.Get("limit"); limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil {
			if l < 1 {
				l = 1
			}
			if l > 500 {
				l = 500
			}
			limit = l
		}
	}

	if offsetStr := q.Get("offset"); offsetStr != "" {
		if o, err := strconv.Atoi(offsetStr); err == nil && o >= 0 {
			offset = o
		}
	}
	return limit, offset
}

// readJobOrRefuse reads the job. It writes 404 NOT_FOUND for an unknown ID, or a
// logged 500 INTERNAL_ERROR, and returns false.
func (s *Server) readJobOrRefuse(w http.ResponseWriter, r *http.Request, jobID string) (*business.BatchJob, bool) {
	job, err := s.batchJobStore.GetBatchJob(r.Context(), jobID)
	if err == nil {
		return job, true
	}
	if errors.Is(err, business.ErrBatchJobNotFound) {
		s.writeErrorResponse(w, http.StatusNotFound, "Job not found", "NOT_FOUND")
		return nil, false
	}
	s.logger.Error("Failed to retrieve batch job",
		"job_id", logging.SanitizeLogValue(jobID), "error", logging.SanitizeLogValue(err.Error()))
	s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to retrieve job", "INTERNAL_ERROR")
	return nil, false
}

// handleGetJob handles GET /api/v1/jobs/{id}.
//
// Returns the full BatchJob JSON for the caller's tenant. Returns 404, with the
// same body and error code, both when the job does not exist and when it belongs
// to a different tenant — a 403 on the cross-tenant case would let any authenticated
// caller learn that a given job ID exists somewhere in the fleet (Issue #4091).
func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	if s.batchJobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Batch job service not available", "SERVICE_UNAVAILABLE")
		return
	}

	// Reject non-admin callers with no tenant — mirrors authRunAccess (Issue #1990).
	_, _, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	jobID := vars["id"]

	job, ok := s.readJobOrRefuse(w, r, jobID)
	if !ok {
		return
	}

	// 404 instead of 403 to avoid disclosing job existence across tenants
	// (Issue #4091) — mirrors the genuine not-found response above so a caller
	// cannot distinguish "absent" from "exists in another tenant". A root caller
	// with no crossing for a client tenant's job gets the crossing challenge.
	if !s.authorizeRecordRead(w, r, job.TenantID, "GET /api/v1/jobs/{id}", func() {
		s.writeErrorResponse(w, http.StatusNotFound, "Job not found", "NOT_FOUND")
	}) {
		return
	}

	s.writeSuccessResponse(w, job)
}

// listReadableBatchJobs pages through every batch job and keeps those the
// boundary-subject root caller may read: root's own plus those under a crossing.
// The filter runs before offset/limit so a page is never short because rows were
// dropped after the store paged them.
func (s *Server) listReadableBatchJobs(ctx context.Context, readScope *tenantReadScope, limit, offset int) ([]*business.BatchJob, error) {
	const pageSize = 500
	// Bound the limit here as well as in the caller so a page never exceeds
	// pageSize. The slice grows by append rather than being pre-sized from the
	// request-supplied limit, so no allocation size derives from user input.
	if limit < 1 {
		limit = 1
	}
	if limit > pageSize {
		limit = pageSize
	}
	out := make([]*business.BatchJob, 0)
	skip := offset
	for storeOffset := 0; ; storeOffset += pageSize {
		page, err := s.batchJobStore.ListBatchJobs(ctx, "", pageSize, storeOffset)
		if err != nil {
			return nil, err
		}
		for _, job := range page {
			if !readScope.Allows(job.TenantID) {
				continue
			}
			if skip > 0 {
				skip--
				continue
			}
			out = append(out, job)
			if len(out) == limit {
				return out, nil
			}
		}
		if len(page) < pageSize {
			return out, nil
		}
	}
}
