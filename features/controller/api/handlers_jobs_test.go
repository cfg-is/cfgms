// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/controller/batchjob"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestBatchJobStoreForAPI returns a memory-backed BatchJobStore for handler tests.
// The concrete provider import lives in providers_test.go (allowlisted */providers_test.go file).
func newTestBatchJobStoreForAPI() business.BatchJobStore {
	return newTestAPIBatchJobStore()
}

// adminPrincipal returns a global-admin principal with no tenant scope,
// mirroring the mTLS admin certificate path in authenticationMiddleware.
func adminPrincipal() *Principal {
	return &Principal{ID: "cfgms-admin", Assurance: session.AssuranceBasic, GlobalScope: true, TenantID: ""}
}

// tenantPrincipal returns a machine-assurance principal scoped to the given tenant,
// mirroring an API-key caller authenticated by authenticationMiddleware.
func tenantPrincipal(tenantID string) *Principal {
	return &Principal{ID: "api-key-" + tenantID, Assurance: session.AssuranceMachine, TenantID: tenantID}
}

// postCreateJobAs sends POST /api/v1/jobs as the given principal.
// withPrincipal is defined in handlers_runs_test.go (same package).
func postCreateJobAs(server *Server, principal *Principal, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/jobs",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, principal)
	rec := httptest.NewRecorder()
	server.handleCreateJob(rec, req)
	return rec
}

// postCreateJob sends POST /api/v1/jobs as a global admin (for simple cases).
func postCreateJob(server *Server, body string) *httptest.ResponseRecorder {
	return postCreateJobAs(server, adminPrincipal(), body)
}

// postCreateJobWithTenant sends POST /api/v1/jobs as a non-admin tenant-scoped caller.
func postCreateJobWithTenant(server *Server, body, tenantID string) *httptest.ResponseRecorder {
	return postCreateJobAs(server, tenantPrincipal(tenantID), body)
}

// getJobAs sends GET /api/v1/jobs/{id} as the given principal.
func getJobAs(server *Server, principal *Principal, jobID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+jobID, nil)
	req = withPrincipal(req, principal)
	req = mux.SetURLVars(req, map[string]string{"id": jobID})
	rec := httptest.NewRecorder()
	server.handleGetJob(rec, req)
	return rec
}

// getJobWithTenant sends GET /api/v1/jobs/{id} as a non-admin tenant-scoped caller.
// An empty tenantID simulates an admin mTLS caller.
func getJobWithTenant(server *Server, jobID, tenantID string) *httptest.ResponseRecorder {
	var p *Principal
	if tenantID == "" {
		p = adminPrincipal()
	} else {
		p = tenantPrincipal(tenantID)
	}
	return getJobAs(server, p, jobID)
}

// setRealJobExecutor gives server a real RollingBatchExecutor over store, whose
// publisher reports every command completed, so handleCreateJob accepts jobs.
// The executor runs in the background after the 202: a test must not assert on
// fields it mutates (status, steps, UpdatedAt) without waiting for them.
func setRealJobExecutor(server *Server, store business.BatchJobStore) {
	server.batchJobExecutor = batchjob.NewRollingBatchExecutor(store, &wholeFleetQuery{}, &recordingJobPublisher{}, nil, logging.NewNoopLogger())
}

// ── handleCreateJob: service-unavailable guard ────────────────────────────────

func TestHandleCreateJob_NilStore_Returns503(t *testing.T) {
	server := setupTestServer(t)
	// batchJobStore is nil by default — handler must return 503.
	rec := postCreateJob(server, `{"selector":"all","batch_size":3}`)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "SERVICE_UNAVAILABLE", resp.Error.Code)
}

// TestHandleCreateJob_NoExecutor_Returns503AndStoresNothing: a server with a
// batch job store but no executor (the controller has no command publisher)
// refuses a valid job with 503 SERVICE_UNAVAILABLE and stores nothing.
func TestHandleCreateJob_NoExecutor_Returns503AndStoresNothing(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	// batchJobExecutor is nil by default.

	rec := postCreateJobAs(server, adminPrincipal(), `{"selector":"all","batch_size":3}`)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, "body: %s", rec.Body.String())

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "SERVICE_UNAVAILABLE", resp.Error.Code)

	jobs, err := store.ListBatchJobs(context.Background(), "", 100, 0)
	require.NoError(t, err)
	assert.Empty(t, jobs, "no job may be stored without an executor")
}

// ── handleCreateJob: auth guard ───────────────────────────────────────────────

// TestHandleCreateJob_NoPrincipal_Returns401 verifies that a request with no
// authenticated principal is rejected before reaching business logic.
func TestHandleCreateJob_NoPrincipal_Returns401(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	// No principal in context — authRunAccess must return 401.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/jobs",
		bytes.NewBufferString(`{"selector":"all","batch_size":3}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleCreateJob(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleCreateJob_NonAdminEmptyTenant_Returns401 verifies that a non-admin
// caller with no tenant is rejected (cannot claim global scope — Issue #1990).
func TestHandleCreateJob_NonAdminEmptyTenant_Returns401(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	nonAdminNoTenant := &Principal{ID: "bad-key", Assurance: session.AssuranceMachine, TenantID: ""}
	rec := postCreateJobAs(server, nonAdminNoTenant, `{"selector":"all","batch_size":3}`)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

// ── handleCreateJob: input validation ────────────────────────────────────────

func TestHandleCreateJob_InvalidJSON_Returns400(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	rec := postCreateJob(server, `not json`)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "INVALID_JSON", resp.Error.Code)
}

func TestHandleCreateJob_MissingSelector_Returns400(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	rec := postCreateJob(server, `{"selector":"","batch_size":3}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "MISSING_SELECTOR", resp.Error.Code)
}

func TestHandleCreateJob_InvalidSelector_Returns400(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	rec := postCreateJob(server, `{"selector":"typo:value","batch_size":3}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "INVALID_SELECTOR", resp.Error.Code)
}

// ── handleCreateJob: required acceptance-criteria test ───────────────────────

// TestHandleCreateJob_AllSelector_Returns202AndPersists is the REQUIRED test from
// the story acceptance criteria:
//
//	POST /api/v1/jobs with selector="all" and batch_size=3; assert response 202
//	and store.GetBatchJob returns a record with Config.BatchSize==3.
func TestHandleCreateJob_AllSelector_Returns202AndPersists(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)

	rec := postCreateJob(server, `{"selector":"all","batch_size":3}`)
	require.Equal(t, http.StatusAccepted, rec.Code, "expected 202 Accepted")

	// Unmarshal the response to extract the job ID.
	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))

	dataMap, ok := apiResp.Data.(map[string]interface{})
	require.True(t, ok, "response data must be a JSON object")
	jobID, ok := dataMap["job_id"].(string)
	require.True(t, ok, "response must contain a non-empty job_id")
	assert.NotEmpty(t, jobID)
	// The response is built from the job as persisted, before the executor starts.
	assert.Equal(t, string(business.BatchJobStatusPending), dataMap["status"])

	// Verify the persisted record. Its status is not asserted: the executor
	// moves it on in the background.
	job, err := store.GetBatchJob(context.Background(), jobID)
	require.NoError(t, err, "GetBatchJob must find the persisted record")
	assert.Equal(t, 3, job.Config.BatchSize, "Config.BatchSize must equal the requested batch_size")
	assert.Equal(t, "all", job.Selector)
}

// TestHandleCreateJob_PreviousConfigRef_Passthrough verifies that previous_config_ref
// is wired from the JSON request body through to BatchJobConfig.PreviousConfigRef.
func TestHandleCreateJob_PreviousConfigRef_Passthrough(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)

	rec := postCreateJob(server, `{"selector":"all","batch_size":1,"previous_config_ref":"v1"}`)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))
	dataMap, ok := apiResp.Data.(map[string]interface{})
	require.True(t, ok, "response data must be a JSON object")
	jobID, ok := dataMap["job_id"].(string)
	require.True(t, ok, "response must contain a non-empty job_id")

	job, err := store.GetBatchJob(context.Background(), jobID)
	require.NoError(t, err, "GetBatchJob must find the persisted record")
	assert.Equal(t, "v1", job.Config.PreviousConfigRef,
		"Config.PreviousConfigRef must equal the requested previous_config_ref")
}

// TestHandleCreateJob_DefaultBatchSize uses batch_size 0 (omitted) and verifies
// the handler applies the default of 10.
func TestHandleCreateJob_DefaultBatchSize(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)

	rec := postCreateJob(server, `{"selector":"all"}`)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))
	dataMap := apiResp.Data.(map[string]interface{})
	jobID := dataMap["job_id"].(string)

	job, err := store.GetBatchJob(context.Background(), jobID)
	require.NoError(t, err)
	assert.Equal(t, 10, job.Config.BatchSize, "batch_size 0 must fall back to the default of 10")
}

// TestHandleCreateJob_TenantScoped verifies that the job is created with the
// caller's tenant ID from the request context.
func TestHandleCreateJob_TenantScoped(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)

	rec := postCreateJobWithTenant(server, `{"selector":"all","batch_size":5}`, "tenant-x")
	require.Equal(t, http.StatusAccepted, rec.Code)

	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))
	dataMap := apiResp.Data.(map[string]interface{})
	jobID := dataMap["job_id"].(string)

	job, err := store.GetBatchJob(context.Background(), jobID)
	require.NoError(t, err)
	assert.Equal(t, "tenant-x", job.TenantID)
}

// ── handleCreateJob: explicit tenant-path-prefix selectors ───────────────────

// TestHandleCreateJob_ExplicitTenantPrefix_CrossTenantRejected verifies that a
// non-admin caller whose selector carries an explicit tenant-path prefix outside
// their authorized subtree is rejected with 403 CROSS_TENANT before any fleet
// query runs (handlers_jobs.go:85-92). The existing bare-selector tests never
// exercise this branch because they carry no leading tenant prefix.
func TestHandleCreateJob_ExplicitTenantPrefix_CrossTenantRejected(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	// Caller is scoped to tenant-a but the selector prefix targets tenant-b.
	rec := postCreateJobWithTenant(server, `{"selector":"tenant-b/all","batch_size":3}`, "tenant-a")
	require.Equal(t, http.StatusForbidden, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "CROSS_TENANT", resp.Error.Code)
}

// TestHandleCreateJob_ExplicitTenantPrefix_ScopesToSubtree verifies that a valid
// in-subtree tenant-path prefix drives filter.TenantSubtree = parsedTenantPath
// (handlers_jobs.go:93): the resolved target set is scoped to the prefixed
// sub-tenant, excluding sibling sub-tenants under the same caller tenant.
func TestHandleCreateJob_ExplicitTenantPrefix_ScopesToSubtree(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)

	// Real tenant tree: msp-a > {client-1, client-2}.
	seedTenantTree(t, server)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "client-2", ParentID: "msp-a"})
	require.NoError(t, err)

	// Two stewards under sibling sub-tenants of msp-a.
	inScope := registerActiveSteward(t, server.controllerService, "job-prefix-c1", "client-1")
	registerActiveSteward(t, server.controllerService, "job-prefix-c2", "client-2")

	// Caller msp-a targets only the client-1 subtree via an explicit prefix.
	rec := postCreateJobWithTenant(server, `{"selector":"client-1/all","batch_size":2}`, "msp-a")
	require.Equal(t, http.StatusAccepted, rec.Code, "body: %s", rec.Body.String())

	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))
	dataMap, ok := apiResp.Data.(map[string]interface{})
	require.True(t, ok)
	jobID, ok := dataMap["job_id"].(string)
	require.True(t, ok)

	job, err := store.GetBatchJob(context.Background(), jobID)
	require.NoError(t, err)
	assert.Equal(t, []string{inScope}, job.Targets,
		"explicit prefix must scope targets to client-1, excluding sibling client-2")
}

// recordingJobPublisher is a real batchjob.CommandPublisher that records the
// stewards it is asked to dispatch to and reports each command as completed.
type recordingJobPublisher struct {
	mu   sync.Mutex
	sent []string
}

func (p *recordingJobPublisher) PublishCommandWithCallback(
	_ context.Context, stewardID string, _ controlplaneTypes.CommandType,
	_ map[string]interface{}, _ time.Duration,
	onComplete func(event *controlplaneTypes.Event), _ func(),
) (string, error) {
	p.mu.Lock()
	p.sent = append(p.sent, stewardID)
	p.mu.Unlock()
	onComplete(&controlplaneTypes.Event{Type: controlplaneTypes.EventCommandCompleted, StewardID: stewardID})
	return "cmd-" + stewardID, nil
}

func (p *recordingJobPublisher) stewards() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := append([]string(nil), p.sent...)
	sort.Strings(out)
	return out
}

// wholeFleetQuery is a batchjob.FleetQuery that ignores the requested IDs and
// returns every steward in the fleet, to prove the executor does not widen the
// authorized set from what a fleet query hands back.
type wholeFleetQuery struct{ ids []string }

func (q *wholeFleetQuery) Lookup(_ context.Context, _ []string) ([]batchjob.StewardMeta, error) {
	out := make([]batchjob.StewardMeta, len(q.ids))
	for i, id := range q.ids {
		out[i] = batchjob.StewardMeta{ID: id}
	}
	return out, nil
}

// TestHandleCreateJob_RealExecutor_DispatchesOnlyAuthorizedTargets runs the real
// RollingBatchExecutor behind the handler. A root-scoped job whose selector names
// one tenant prefix must dispatch to that tenant's stewards only, even though the
// fleet also holds stewards in tenants outside the selector.
func TestHandleCreateJob_RealExecutor_DispatchesOnlyAuthorizedTargets(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	seedTenantTree(t, server)

	authorized := registerActiveSteward(t, server.controllerService, "job-auth-c1", "client-1")
	outsideB := registerActiveSteward(t, server.controllerService, "job-auth-b", "msp-b")
	outsideAB := registerActiveSteward(t, server.controllerService, "job-auth-ab", "msp-ab")

	pub := &recordingJobPublisher{}
	fleetIDs := []string{authorized, outsideB, outsideAB}
	exec := batchjob.NewRollingBatchExecutor(store, &wholeFleetQuery{ids: fleetIDs}, pub, nil, logging.NewNoopLogger())
	server.batchJobExecutor = exec

	rec := postCreateJobAs(server, adminPrincipal(), `{"selector":"client-1/all","batch_size":10}`)
	require.Equal(t, http.StatusAccepted, rec.Code, "body: %s", rec.Body.String())

	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))
	dataMap, ok := apiResp.Data.(map[string]interface{})
	require.True(t, ok)
	jobID, ok := dataMap["job_id"].(string)
	require.True(t, ok)

	require.Eventually(t, func() bool {
		job, err := store.GetBatchJob(context.Background(), jobID)
		return err == nil && job.Status == business.BatchJobStatusCompleted
	}, 5*time.Second, 10*time.Millisecond, "job must complete")

	assert.Equal(t, []string{authorized}, pub.stewards(),
		"only the steward the handler authorized may receive a command")
	job, err := store.GetBatchJob(context.Background(), jobID)
	require.NoError(t, err)
	assert.Equal(t, []string{authorized}, job.Targets)
}

// ── handleGetJob: auth guard ──────────────────────────────────────────────────

// TestHandleGetJob_NoPrincipal_Returns401 verifies that GET without a principal is rejected.
func TestHandleGetJob_NoPrincipal_Returns401(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/any-id", nil)
	req = mux.SetURLVars(req, map[string]string{"id": "any-id"})
	rec := httptest.NewRecorder()
	server.handleGetJob(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleGetJob_NonAdminEmptyTenant_Returns401 verifies the Issue #1990
// isolation fix: a non-admin key with no tenant cannot claim global scope.
func TestHandleGetJob_NonAdminEmptyTenant_Returns401(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store

	seedJob := &business.BatchJob{
		ID:       "job-any-tenant",
		TenantID: "tenant-z",
		Selector: "all",
		Config:   business.BatchJobConfig{BatchSize: 2},
		Status:   business.BatchJobStatusPending,
	}
	require.NoError(t, store.CreateBatchJob(context.Background(), seedJob))

	nonAdminNoTenant := &Principal{ID: "bad-key", Assurance: session.AssuranceMachine, TenantID: ""}
	rec := getJobAs(server, nonAdminNoTenant, "job-any-tenant")
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

// ── handleGetJob: not-found and tenant isolation ──────────────────────────────

// TestHandleGetJob_UnknownID_Returns404 is the AC test: GET /api/v1/jobs/{id}
// must return 404 for an unknown ID.
func TestHandleGetJob_UnknownID_Returns404(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	rec := getJobWithTenant(server, "nonexistent-id", "tenant-a")
	require.Equal(t, http.StatusNotFound, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "NOT_FOUND", resp.Error.Code)
}

// TestHandleGetJob_WrongTenant_Returns404 is the AC test: GET /api/v1/jobs/{id}
// must return 404 — not 403 — when the caller's tenant does not match the job's
// tenant, indistinguishable from the genuine not-found response (Issue #4091 AC4/AC5).
// A 403 here would let any authenticated caller learn that a given job ID exists
// somewhere in the fleet.
func TestHandleGetJob_WrongTenant_Returns404(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store

	// Seed a job for tenant-a.
	seedJob := &business.BatchJob{
		ID:       "job-owned-by-tenant-a",
		TenantID: "tenant-a",
		Selector: "all",
		Config:   business.BatchJobConfig{BatchSize: 5},
		Status:   business.BatchJobStatusPending,
	}
	require.NoError(t, store.CreateBatchJob(context.Background(), seedJob))

	// Caller is authenticated as tenant-b.
	rec := getJobWithTenant(server, "job-owned-by-tenant-a", "tenant-b")
	require.Equal(t, http.StatusNotFound, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "NOT_FOUND", resp.Error.Code)
	assert.Equal(t, "Job not found", resp.Error.Message)
}

// TestHandleGetJob_SameTenant_Returns200 verifies that a caller with the correct
// tenant receives the full job record.
func TestHandleGetJob_SameTenant_Returns200(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store

	seedJob := &business.BatchJob{
		ID:       "job-for-tenant-a",
		TenantID: "tenant-a",
		Selector: "os:linux",
		Config:   business.BatchJobConfig{BatchSize: 7},
		Status:   business.BatchJobStatusRunning,
	}
	require.NoError(t, store.CreateBatchJob(context.Background(), seedJob))

	rec := getJobWithTenant(server, "job-for-tenant-a", "tenant-a")
	require.Equal(t, http.StatusOK, rec.Code)

	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))
	dataMap, ok := apiResp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "job-for-tenant-a", dataMap["ID"])
	assert.Equal(t, "tenant-a", dataMap["TenantID"])
}

// TestHandleGetJob_AdminCallerNoTenant_Returns200 verifies that a global admin
// (mTLS with empty tenant) can read any tenant's job.
func TestHandleGetJob_AdminCallerNoTenant_Returns200(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store

	seedJob := &business.BatchJob{
		ID:       "job-any-tenant",
		TenantID: "tenant-z",
		Selector: "all",
		Config:   business.BatchJobConfig{BatchSize: 2},
		Status:   business.BatchJobStatusCompleted,
	}
	require.NoError(t, store.CreateBatchJob(context.Background(), seedJob))

	// Empty tenantID simulates an admin mTLS caller.
	rec := getJobWithTenant(server, "job-any-tenant", "")
	require.Equal(t, http.StatusOK, rec.Code)
}

// TestHandleGetJob_NilStore_Returns503 verifies the nil-store guard.
func TestHandleGetJob_NilStore_Returns503(t *testing.T) {
	server := setupTestServer(t)
	// batchJobStore is nil by default.
	rec := getJobWithTenant(server, "any-id", "tenant-a")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// ── [REQUIRED TEST] Session-principal cross-tenant isolation (Issue #3143) ───────

// TestHandleGetJob_SessionPrincipal_CrossTenantBlocked is the required AC test from
// Issue #3143: a web-session caller (GlobalScope=true set by middleware, TenantID="tenant-a")
// must not be able to read a job belonging to "tenant-b". Before the fix, GlobalScope=true
// caused the cross-tenant guard to be bypassed for every session-authenticated caller.
// Issue #4091: the block is now a 404 (existence-disclosure closed), not a 403.
func TestHandleGetJob_SessionPrincipal_CrossTenantBlocked(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store

	// Seed a job owned by tenant-b.
	victimJob := &business.BatchJob{
		ID:       "job-owned-by-tenant-b",
		TenantID: "tenant-b",
		Selector: "all",
		Config:   business.BatchJobConfig{BatchSize: 1},
		Status:   business.BatchJobStatusPending,
	}
	require.NoError(t, store.CreateBatchJob(context.Background(), victimJob))

	// Build a session principal exactly as authenticationMiddleware does: GlobalScope=true
	// is hardcoded regardless of the account's actual tenant scope (middleware.go:429).
	sessionCaller := &Principal{
		ID:          "web-acct-xyz",
		GlobalScope: true, // the middleware bug — scoped accounts should not be global
		TenantID:    "tenant-a",
		Assurance:   session.AssuranceBasic,
	}

	rec := getJobAs(server, sessionCaller, "job-owned-by-tenant-b")
	require.Equal(t, http.StatusNotFound, rec.Code,
		"session principal scoped to tenant-a must not access tenant-b's job (body: %s)", rec.Body.String())

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "NOT_FOUND", resp.Error.Code)
}

// TestHandleGetJob_SessionPrincipal_OwnTenantAllowed verifies that the fix does not
// over-restrict: a session principal scoped to tenant-a can still read their own jobs.
func TestHandleGetJob_SessionPrincipal_OwnTenantAllowed(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store

	ownJob := &business.BatchJob{
		ID:       "job-owned-by-tenant-a",
		TenantID: "tenant-a",
		Selector: "all",
		Config:   business.BatchJobConfig{BatchSize: 2},
		Status:   business.BatchJobStatusPending,
	}
	require.NoError(t, store.CreateBatchJob(context.Background(), ownJob))

	sessionCaller := &Principal{
		ID:          "web-acct-xyz",
		GlobalScope: true,
		TenantID:    "tenant-a",
		Assurance:   session.AssuranceBasic,
	}

	rec := getJobAs(server, sessionCaller, "job-owned-by-tenant-a")
	require.Equal(t, http.StatusOK, rec.Code,
		"session principal scoped to tenant-a must be able to read their own tenant's job (body: %s)", rec.Body.String())
}

// ── Tenant isolation regression tests — Issue #2781 ──────────────────────────

// TestJobsTenantIsolation_AssuranceBoundary is a table-driven regression test
// verifying that the Assurance-based tenant-isolation gates in handlers_jobs.go
// are byte-for-byte equivalent to the deleted IsAdmin-based checks:
//   - AssuranceBasic (admin) principal gets global access regardless of the job's tenant.
//   - AssuranceMachine (API key) principal is confined to its own tenant.
func TestJobsTenantIsolation_AssuranceBoundary(t *testing.T) {
	cases := []struct {
		name       string
		principal  *Principal
		jobTenant  string
		wantStatus int
	}{
		{
			name:       "admin_AssuranceBasic_any_tenant",
			principal:  &Principal{ID: "mTLS-admin", Assurance: session.AssuranceBasic, GlobalScope: true, TenantID: ""},
			jobTenant:  "tenant-z",
			wantStatus: http.StatusOK,
		},
		{
			name:       "machine_AssuranceMachine_same_tenant",
			principal:  &Principal{ID: "api-key-a", Assurance: session.AssuranceMachine, TenantID: "tenant-a"},
			jobTenant:  "tenant-a",
			wantStatus: http.StatusOK,
		},
		{
			// Issue #4091: cross-tenant reads are now 404, not 403 — the 403 shape
			// disclosed job existence across tenants.
			name:       "machine_AssuranceMachine_cross_tenant_blocked",
			principal:  &Principal{ID: "api-key-a", Assurance: session.AssuranceMachine, TenantID: "tenant-a"},
			jobTenant:  "tenant-b",
			wantStatus: http.StatusNotFound,
		},
		{
			// Relay-grant principals carry AssuranceMachine; this case confirms that even
			// a relay-grant principal with tenant-a scoping cannot access tenant-b's jobs —
			// the handler's Assurance check is the defense-in-depth barrier. Issue #4091:
			// the block is 404, not 403, to avoid existence disclosure.
			name: "relay_grant_AssuranceMachine_cross_tenant_blocked",
			principal: &Principal{
				ID:        "relay:device-1:exec-001",
				Name:      "relay-script:device-1",
				Assurance: session.AssuranceMachine,
				TenantID:  "tenant-a",
			},
			jobTenant:  "tenant-b",
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			server := setupTestServer(t)
			store := newTestBatchJobStoreForAPI()
			server.batchJobStore = store

			jobID := "job-iso-" + tc.name
			require.NoError(t, store.CreateBatchJob(context.Background(), &business.BatchJob{
				ID:       jobID,
				TenantID: tc.jobTenant,
				Selector: "all",
				Config:   business.BatchJobConfig{BatchSize: 1},
				Status:   business.BatchJobStatusPending,
			}))

			req := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+jobID, nil)
			req = mux.SetURLVars(req, map[string]string{"id": jobID})
			req = withPrincipal(req, tc.principal)
			rec := httptest.NewRecorder()
			server.handleGetJob(rec, req)

			assert.Equal(t, tc.wantStatus, rec.Code, "principal %+v accessing job in %q", tc.principal, tc.jobTenant)
		})
	}
}

// ── log-injection sanitization (AC: CodeQL go/log-injection) ─────────────────

// errorCapturingLogger records Error-level log calls; all other levels are no-ops.
// It is a real log-buffer implementation — not a mock of any CFGMS component —
// following the same pattern as auditCapturingLogger in middleware_test.go.
//
// errCalledCh, if non-nil, is closed exactly once when the first Error call arrives.
// Tests that need to synchronize with an asynchronous goroutine's Error call should
// set this field and select on it rather than relying on a separate executor signal,
// because the executor signal fires when Execute returns — before the caller's log
// statement runs in the goroutine.
type errorCapturingLogger struct {
	logging.NoopLogger
	mu      sync.Mutex
	entries []struct {
		msg string
		kvs []interface{}
	}
	errCalledCh chan struct{}
	errOnce     sync.Once
}

func (l *errorCapturingLogger) Error(msg string, kvs ...interface{}) {
	l.mu.Lock()
	l.entries = append(l.entries, struct {
		msg string
		kvs []interface{}
	}{msg: msg, kvs: kvs})
	ch := l.errCalledCh
	l.mu.Unlock()
	if ch != nil {
		l.errOnce.Do(func() { close(ch) })
	}
}

// kvValue returns the first value for key across all captured Error entries, or nil.
func (l *errorCapturingLogger) kvValue(key string) interface{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.entries {
		for i := 0; i+1 < len(e.kvs); i += 2 {
			if k, ok := e.kvs[i].(string); ok && k == key {
				return e.kvs[i+1]
			}
		}
	}
	return nil
}

// errBatchJobExecutor is a real test component (not a mock) that returns a
// pre-configured error from Execute. The done channel is closed when Execute
// is called so tests can synchronize with the asynchronous handler goroutine.
type errBatchJobExecutor struct {
	err  error
	done chan struct{}
}

func (e *errBatchJobExecutor) Execute(_ context.Context, _ *business.BatchJob) error {
	defer close(e.done)
	return e.err
}

// TestHandleCreateJob_ExecutorError_LogValueSanitized is the required AC test for
// the CodeQL go/log-injection fix at handlers_jobs.go:146.
//
// It asserts that an execErr containing \n/\r is stripped in the logged "error"
// field (preventing log-line forgery), and that a normal error message with no
// control characters passes through unchanged.
func TestHandleCreateJob_ExecutorError_LogValueSanitized(t *testing.T) {
	t.Run("newlines_stripped", func(t *testing.T) {
		// errCalledCh lets us wait until s.logger.Error is called in the goroutine,
		// not just until executor.Execute returns — the two are not synchronised.
		capLog := &errorCapturingLogger{errCalledCh: make(chan struct{})}
		server := setupTestServerWithLogger(t, capLog)
		store := newTestBatchJobStoreForAPI()
		server.batchJobStore = store

		dirtyErr := errors.New("device sync failed\nforged log line\r\nalso forged")
		exec := &errBatchJobExecutor{err: dirtyErr, done: make(chan struct{})}
		server.batchJobExecutor = exec

		rec := postCreateJob(server, `{"selector":"all","batch_size":3}`)
		require.Equal(t, http.StatusAccepted, rec.Code)

		select {
		case <-capLog.errCalledCh:
		case <-time.After(5 * time.Second):
			t.Fatal("executor goroutine did not log error within timeout")
		}

		loggedErr := capLog.kvValue("error")
		require.NotNil(t, loggedErr, "expected 'error' key in logged Error entries")
		loggedStr, ok := loggedErr.(string)
		require.True(t, ok, "sanitized error must be logged as a string")
		assert.NotContains(t, loggedStr, "\n", "\\n must be stripped from logged error")
		assert.NotContains(t, loggedStr, "\r", "\\r must be stripped from logged error")
		assert.Contains(t, loggedStr, "device sync failed", "error message text must be preserved")
	})

	t.Run("clean_error_passes_through", func(t *testing.T) {
		capLog := &errorCapturingLogger{errCalledCh: make(chan struct{})}
		server := setupTestServerWithLogger(t, capLog)
		store := newTestBatchJobStoreForAPI()
		server.batchJobStore = store

		cleanErr := errors.New("normal execution failure")
		exec := &errBatchJobExecutor{err: cleanErr, done: make(chan struct{})}
		server.batchJobExecutor = exec

		rec := postCreateJob(server, `{"selector":"all","batch_size":3}`)
		require.Equal(t, http.StatusAccepted, rec.Code)

		select {
		case <-capLog.errCalledCh:
		case <-time.After(5 * time.Second):
			t.Fatal("executor goroutine did not log error within timeout")
		}

		loggedErr := capLog.kvValue("error")
		require.NotNil(t, loggedErr)
		loggedStr, ok := loggedErr.(string)
		require.True(t, ok)
		assert.Equal(t, "normal execution failure", loggedStr,
			"clean error message must pass through unchanged")
	})
}

// ── handleListJobs tests ──────────────────────────────────────────────────────

// listJobsAs sends GET /api/v1/jobs with the given principal and optional query string.
func listJobsAs(server *Server, principal *Principal, query string) *httptest.ResponseRecorder {
	url := "/api/v1/jobs"
	if query != "" {
		url += "?" + query
	}
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req = withPrincipal(req, principal)
	rec := httptest.NewRecorder()
	server.handleListJobs(rec, req)
	return rec
}

// TestHandleListJobs_UnsetTenantScope_Refused is the [REQUIRED TEST] for Issue #4335:
// a request whose ctxkeys.TenantScope was never established (the plumbing-bug
// signature — a dropped context, or a wrong context key) must be refused rather than
// silently treated as unrestricted, even though a non-machine principal with an empty
// ctxkeys.TenantID would otherwise be allowed through authRunAccess. This proves
// handleListJobs derives its store filter from TenantScope, not the raw tenantID
// authRunAccess returns.
func TestHandleListJobs_UnsetTenantScope_Refused(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	p := &Principal{ID: "session-acct", Assurance: session.AssuranceBasic, GlobalScope: true, TenantID: ""}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/jobs", nil)
	ctx := context.WithValue(req.Context(), principalContextKey, p)
	ctx = context.WithValue(ctx, ctxkeys.TenantID, p.TenantID)
	// Deliberately no ctxkeys.TenantScopeKey — simulates the plumbing bug.
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	server.handleListJobs(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code,
		"an unset tenant scope must be refused, not treated as unrestricted: %s", rec.Body.String())
}

// TestHandleListJobs_NilStore_Returns503 verifies the service-unavailable guard.
func TestHandleListJobs_NilStore_Returns503(t *testing.T) {
	server := setupTestServer(t)
	// batchJobStore is nil by default.
	rec := listJobsAs(server, adminPrincipal(), "")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "SERVICE_UNAVAILABLE", resp.Error.Code)
}

// TestHandleListJobs_NoPrincipal_Returns401 verifies the auth guard.
func TestHandleListJobs_NoPrincipal_Returns401(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/jobs", nil)
	rec := httptest.NewRecorder()
	server.handleListJobs(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleListJobs_EmptyList_NeverNull verifies that an empty store returns [] not null.
func TestHandleListJobs_EmptyList_NeverNull(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	rec := listJobsAs(server, adminPrincipal(), "")
	require.Equal(t, http.StatusOK, rec.Code)

	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	assert.Equal(t, json.RawMessage("[]"), raw["data"], "empty job list must serialize as [] not null")
}

// TestHandleListJobs_CrossTenantIsolation is the [REQUIRED TEST] verifying that a
// principal in tenant A cannot see tenant B's jobs.
func TestHandleListJobs_CrossTenantIsolation(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)

	// Create a job under tenant-a.
	recA := postCreateJobAs(server, tenantPrincipal("tenant-a"), `{"selector":"all","batch_size":1}`)
	require.Equal(t, http.StatusAccepted, recA.Code, "create job for tenant-a: %s", recA.Body.String())

	// Create a job under tenant-b.
	recB := postCreateJobAs(server, tenantPrincipal("tenant-b"), `{"selector":"all","batch_size":1}`)
	require.Equal(t, http.StatusAccepted, recB.Code, "create job for tenant-b: %s", recB.Body.String())

	// List as tenant-a: must see exactly 1 job belonging to tenant-a.
	recList := listJobsAs(server, tenantPrincipal("tenant-a"), "")
	require.Equal(t, http.StatusOK, recList.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(recList.Body.Bytes(), &resp))
	jobs, ok := resp.Data.([]interface{})
	require.True(t, ok, "data must be an array")
	require.Len(t, jobs, 1, "tenant-a must see exactly 1 job, not tenant-b's")

	jobMap, ok := jobs[0].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "tenant-a", jobMap["TenantID"], "the visible job must belong to tenant-a")

	// List as tenant-b: must see exactly 1 job belonging to tenant-b.
	recListB := listJobsAs(server, tenantPrincipal("tenant-b"), "")
	require.Equal(t, http.StatusOK, recListB.Code)

	var respB APIResponse
	require.NoError(t, json.Unmarshal(recListB.Body.Bytes(), &respB))
	jobsB, ok := respB.Data.([]interface{})
	require.True(t, ok, "data must be an array")
	require.Len(t, jobsB, 1, "tenant-b must see exactly 1 job, not tenant-a's")

	jobMapB, ok := jobsB[0].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "tenant-b", jobMapB["TenantID"])
}

// [REQUIRED TEST] TestHandleListJobs_PaginationClamping verifies that limit/offset
// clamping mirrors the convention in handlers_audit.go.
func TestHandleListJobs_PaginationClamping(t *testing.T) {
	server := setupTestServer(t)
	server.batchJobStore = newTestBatchJobStoreForAPI()

	// limit > 500 is silently clamped; request must succeed.
	rec := listJobsAs(server, adminPrincipal(), "limit=9999")
	assert.Equal(t, http.StatusOK, rec.Code, "limit=9999 must be clamped to 500, not error")

	// limit=0 is clamped to 1; request must succeed.
	rec = listJobsAs(server, adminPrincipal(), "limit=0")
	assert.Equal(t, http.StatusOK, rec.Code, "limit=0 must be clamped to 1, not error")

	// Non-numeric params are silently ignored; defaults apply.
	rec = listJobsAs(server, adminPrincipal(), "limit=notanumber&offset=bad")
	assert.Equal(t, http.StatusOK, rec.Code, "invalid params must be silently ignored")

	// Valid offset with no data returns empty list.
	rec = listJobsAs(server, adminPrincipal(), "offset=100&limit=10")
	assert.Equal(t, http.StatusOK, rec.Code)
}

// TestHandleListJobs_PaginationOffsetLimit verifies that offset and limit correctly
// slice the result set.
func TestHandleListJobs_PaginationOffsetLimit(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)
	p := tenantPrincipal("tenant-pg")

	// Create 3 jobs.
	for i := 0; i < 3; i++ {
		rec := postCreateJobAs(server, p, `{"selector":"all","batch_size":1}`)
		require.Equal(t, http.StatusAccepted, rec.Code)
	}

	// Fetch all 3 with a generous limit.
	rec := listJobsAs(server, p, "limit=10")
	require.Equal(t, http.StatusOK, rec.Code)
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	all, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Len(t, all, 3, "limit=10 must return all 3 jobs")

	// Fetch with limit=2: should return exactly 2.
	rec = listJobsAs(server, p, "limit=2")
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	page1, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Len(t, page1, 2, "limit=2 must return exactly 2 jobs")

	// Fetch with offset=2 and limit=10: should return exactly 1.
	rec = listJobsAs(server, p, "limit=10&offset=2")
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	page2, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Len(t, page2, 1, "offset=2 must return the remaining 1 job")
}

// TestHandleCreateJob_TenantlessSteward_Returns404 guards Issue #5344: a selector
// that matches a steward with no tenant is refused with 404 and creates no job.
func TestHandleCreateJob_TenantlessSteward_Returns404(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	// Registration requires a tenant; clear it afterwards to model a record that has none.
	stewardID := registerActiveSteward(t, server.controllerService, "job-tenantless", "client-1")
	require.NoError(t, server.controllerService.UpdateStewardTenant(stewardID, ""))

	rec := postCreateJob(server, `{"selector":"all","batch_size":3}`)
	require.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "STEWARD_NOT_FOUND")

	jobs, err := store.ListBatchJobs(context.Background(), "", 100, 0)
	require.NoError(t, err)
	assert.Empty(t, jobs, "no job may be created")
}

func TestHandleCreateJob_RecordsInitiatedBy(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)

	principal := tenantPrincipal("")
	principal.Assurance = session.AssuranceBasic
	principal.ID = "admin-alice"
	rec := postCreateJobAs(server, principal, `{"selector":"all"}`)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))
	jobID := apiResp.Data.(map[string]interface{})["job_id"].(string)

	job, err := store.GetBatchJob(context.Background(), jobID)
	require.NoError(t, err)
	assert.Equal(t, "admin-alice", job.InitiatedBy)
}

func TestHandleCreateJob_AuditsCreationOnlyWhenAccepted(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr

	principal := &Principal{ID: "admin-alice", Assurance: session.AssuranceBasic, GlobalScope: true}
	query := func() []*business.AuditEntry {
		ctx := context.Background()
		require.NoError(t, auditMgr.Flush(ctx))
		entries, qerr := auditMgr.QueryEntries(ctx, &business.AuditFilter{Actions: []string{"batch_job.created"}})
		require.NoError(t, qerr)
		return entries
	}

	rejected := postCreateJobAs(server, principal, `{"selector":"typo:value"}`)
	require.Equal(t, http.StatusBadRequest, rejected.Code)
	assert.Empty(t, query(), "a rejected request must record no event")

	// No executor yet: a valid request is refused, not accepted, so it records no event.
	refused := postCreateJobAs(server, principal, `{"selector":"all"}`)
	require.Equal(t, http.StatusServiceUnavailable, refused.Code)
	assert.Empty(t, query(), "a request refused for want of an executor must record no event")

	setRealJobExecutor(server, store)
	rec := postCreateJobAs(server, principal, `{"selector":"all"}`)
	require.Equal(t, http.StatusAccepted, rec.Code)
	var apiResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &apiResp))
	jobID := apiResp.Data.(map[string]interface{})["job_id"].(string)

	entries := query()
	require.Len(t, entries, 1)
	assert.Equal(t, "admin-alice", entries[0].UserID)
	assert.Equal(t, jobID, entries[0].ResourceID)
	assert.Equal(t, jobID, entries[0].Details["job_id"])
	assert.Equal(t, "all", entries[0].Details["selector"])
	assert.Equal(t, audit.SystemTenantID, entries[0].TenantID)
}

// withActorInScopeOf returns req carrying the tenant context scope's tenant gives and
// actor as the authenticated principal, or no principal when actor is nil. The scope
// stays that of a complete request, so the actor is the only reason a handler refuses it.
func withActorInScopeOf(req *http.Request, scope, actor *Principal) *http.Request {
	ctx := context.WithValue(req.Context(), ctxkeys.TenantID, fixtureCallerTenant(scope.TenantID))
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(scope.TenantID))
	return req.WithContext(withActor(ctx, actor))
}

// TestHandleCreateJob_NoActor_Returns401: with no principal, or one with an empty ID, a
// job request is refused with 401 before any job is created: the store holds no job and
// nothing is audited. The same request from a principal with an ID creates the job,
// records that principal as its initiator and audits it.
func TestHandleCreateJob_NoActor_Returns401(t *testing.T) {
	server := setupTestServer(t)
	store := newTestBatchJobStoreForAPI()
	server.batchJobStore = store
	setRealJobExecutor(server, store)
	scope := tenantPrincipal("tenant-a")

	create := func(actor *Principal) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/jobs", bytes.NewBufferString(`{"selector":"all","batch_size":3}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.handleCreateJob(rec, withActorInScopeOf(req, scope, actor))
		return rec
	}

	for _, tc := range noActorCases("tenant-a") {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticationRequired(t, create(tc.principal))
			jobs, err := store.ListBatchJobsByTenant(context.Background(), "tenant-a")
			require.NoError(t, err)
			assert.Empty(t, jobs, "no job may be created")
			assert.Empty(t, auditEntriesByAction(t, server, "batch_job.created"))
		})
	}

	rec := create(scope)
	require.Equal(t, http.StatusAccepted, rec.Code, "the same request from an authenticated principal succeeds: %s", rec.Body.String())
	jobs, err := store.ListBatchJobsByTenant(context.Background(), "tenant-a")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, scope.ID, jobs[0].InitiatedBy)
	events := auditEntriesByAction(t, server, "batch_job.created")
	require.Len(t, events, 1)
	assert.Equal(t, scope.ID, events[0].UserID)
}
