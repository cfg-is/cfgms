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
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	approvalTenant  = "tenant-a"
	approvalStarter = "starter-user"
	approvalDecider = "decider-user"
)

// approvalFixture is a real engine over a real approval store and the secret store that the
// controller opens (NewSecretStore), behind a real WorkflowHandler.
type approvalFixture struct {
	t       *testing.T
	handler *WorkflowHandler
	engine  *workflow.Engine
	secrets secretsif.SecretStore
	store   business.ApprovalStore
	runs    business.WorkflowExecutionStore
	audit   *audit.Manager
	router  *mux.Router
}

func newApprovalFixture(t *testing.T) *approvalFixture {
	t.Helper()
	return newApprovalFixtureOver(t, func(store business.ApprovalStore) business.ApprovalStore { return store })
}

// newApprovalFixtureOver is newApprovalFixture whose engine and handler use the approval store
// that wrap returns for the real one.
func newApprovalFixtureOver(t *testing.T, wrap func(business.ApprovalStore) business.ApprovalStore) *approvalFixture {
	t.Helper()
	sm := pkgtesting.SetupTestStorage(t)
	require.NotNil(t, sm.GetApprovalStore())
	store := wrap(sm.GetApprovalStore())
	setTestSecretsEnv(t)
	secrets := newGrantSecretStore(t)

	logger := logging.NewNoopLogger()
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logger, secrets, nil, nil, nil, nil,
		workflow.WithApprovalStore(store), workflow.WithExecutionStore(sm.GetWorkflowExecutionStore()), workflow.WithContentPermissionLookup(workflowStepPermissionsIn(sm.GetConfigStore())))
	t.Cleanup(engine.Shutdown)

	auditMgr, err := audit.NewManager(sm.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })

	h := NewWorkflowHandler(engine, sm.GetConfigStore(), nil, logger)
	h.SetAuditManager(auditMgr)
	h.SetPermissionCheck(func(r *http.Request, perm string) bool {
		p, _ := r.Context().Value(principalContextKey).(*Principal)
		return (&Server{}).hasPermission(p, perm)
	})
	return &approvalFixture{t: t, handler: h, engine: engine, secrets: secrets, store: store, runs: sm.GetWorkflowExecutionStore(), audit: auditMgr, router: newWorkflowRouter(h)}
}

// status reports the current status of execution id. Resume rebuilds the execution
// under the same ID, so the pointer from the original run goes stale.
func (f *approvalFixture) status(id string) workflow.ExecutionStatus {
	e, err := f.engine.GetExecution(context.Background(), approvalTenant, id)
	if err != nil || e == nil {
		return ""
	}
	return e.GetStatus()
}

// startGatedRun starts a run as approvalStarter in approvalTenant and waits for it
// to suspend at its approval gate.
func (f *approvalFixture) startGatedRun(approverPermission string) (*workflow.WorkflowExecution, *business.WorkflowApproval) {
	f.t.Helper()
	return f.startGatedRunIn(approvalTenant, approverPermission)
}

// startGatedRunIn is startGatedRun in tenant.
func (f *approvalFixture) startGatedRunIn(tenant, approverPermission string) (*workflow.WorkflowExecution, *business.WorkflowApproval) {
	f.t.Helper()
	wf := workflow.Workflow{
		Name: "gated",
		Steps: []workflow.Step{
			{Name: "gate", Type: workflow.StepTypeApproval, Approval: &workflow.ApprovalConfig{
				Message: "ship it?", ApproverPermission: approverPermission, Timeout: time.Hour,
			}},
			{Name: "after", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Millisecond}},
		},
	}
	// A stored version with a list a person set: an approval step runs only then.
	vw := storeEditedVersion(f.t, f.handler.configStore, tenant, wf, "workflow:create-approval")
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenant)
	ctx = context.WithValue(ctx, ctxkeys.UserIDKey, approvalStarter)
	exec, err := f.engine.ExecuteWorkflow(workflow.WithExecutingVersion(ctx, vw), vw.Workflow, nil)
	require.NoError(f.t, err)
	require.Eventually(f.t, func() bool { return exec.GetStatus() == workflow.StatusAwaitingApproval },
		5*time.Second, 10*time.Millisecond, "run must suspend at the gate; error: %s", exec.GetError())
	pending, err := f.store.ListPending(context.Background(), tenant)
	require.NoError(f.t, err)
	for _, p := range pending {
		if p.ExecutionID == exec.ID {
			return exec, p
		}
	}
	f.t.Fatalf("no pending approval for execution %s", exec.ID)
	return nil, nil
}

func (f *approvalFixture) decide(tenant, userID, approvalID, decision string, perms ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	body, err := json.Marshal(ApprovalDecisionRequest{Decision: decision, Justification: "because"})
	require.NoError(f.t, err)
	req := httptest.NewRequest(http.MethodPost, "/workflows/approvals/"+approvalID+"/decision", bytes.NewReader(body))
	req = withTenantContext(req, tenant)
	ctx := context.WithValue(req.Context(), ctxkeys.UserIDKey, userID)
	ctx = context.WithValue(ctx, principalContextKey, &Principal{ID: userID, Permissions: perms, Assurance: session.AssuranceStrong})
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

func TestWorkflowApproval_ApproveResumesRun(t *testing.T) {
	f := newApprovalFixture(t)
	exec, rec := f.startGatedRun("workflow:approve")

	resp := f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "approve", "workflow:approve")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	require.Eventually(t, func() bool { return f.status(exec.ID) == workflow.StatusCompleted },
		10*time.Second, 10*time.Millisecond, "approved run must complete")

	got, err := f.store.GetApproval(context.Background(), approvalTenant, rec.ApprovalID)
	require.NoError(t, err)
	assert.Equal(t, business.ApprovalStatusApproved, got.Status)
	assert.Equal(t, approvalDecider, got.DecidedBy)
	assert.Equal(t, "because", got.Justification)
}

// The checkpoint of a waiting run is in the controller's secret store under the tenant of the
// run, also a tenant below others. The reference reads it as an earlier release does. It is gone
// after the approved run has ended, and after a cancel.
func TestWorkflowApproval_CheckpointIsKeptInTheControllersSecretStore(t *testing.T) {
	ctx := context.Background()
	for _, tenant := range []string{approvalTenant, "root/msp-a/client-1"} {
		for _, end := range []string{"approve", "cancel"} {
			t.Run(tenant+" "+end, func(t *testing.T) {
				f := newApprovalFixture(t)
				run, rec := f.startGatedRunIn(tenant, "")
				checkpoint, err := f.secrets.GetSecret(ctx, rec.CheckpointRef)
				require.NoError(t, err, "an earlier release reads the reference as it is")
				assert.Equal(t, tenant, checkpoint.TenantID)
				assert.Contains(t, checkpoint.Value, `"gate_step_id":"s0"`)

				want := workflow.StatusCancelled
				if end == "approve" {
					want = workflow.StatusCompleted
					require.NoError(t, f.store.DecideApproval(ctx, tenant, rec.ApprovalID, business.ApprovalStatusApproved, approvalDecider, "", time.Now()))
					_, err = f.engine.ResumeFromApproval(ctx, tenant, rec.ApprovalID)
					require.NoError(t, err)
				} else {
					require.NoError(t, f.engine.CancelExecution(run.ID))
				}
				require.Eventually(t, func() bool {
					stored, err := f.runs.Get(ctx, tenant, run.ID)
					return err == nil && stored.Status == string(want)
				}, 10*time.Second, 10*time.Millisecond)
				require.Eventually(t, func() bool {
					_, err := f.secrets.(secretsif.TenantSecretAccessor).GetTenantSecret(ctx, tenant, checkpoint.Key)
					return errors.Is(err, secretsif.ErrSecretNotFound)
				}, 10*time.Second, 10*time.Millisecond, "the checkpoint is deleted")
			})
		}
	}
}

func TestWorkflowApproval_RejectFailsRun(t *testing.T) {
	f := newApprovalFixture(t)
	exec, rec := f.startGatedRun("workflow:approve")

	resp := f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "reject", "workflow:approve")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	require.Eventually(t, func() bool { return f.status(exec.ID) == workflow.StatusFailed },
		10*time.Second, 10*time.Millisecond, "rejected run must fail")
}

// A run cancelled while it waits for its approval has no approval to decide any more, and an
// approver who still has it on the screen is refused.
func TestWorkflowApproval_CancelledRunTakesNoDecision(t *testing.T) {
	f := newApprovalFixture(t)
	exec, rec := f.startGatedRun("workflow:approve")
	do := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, withTenantContext(httptest.NewRequest(method, path, nil), approvalTenant))
		return w
	}
	resp := do(http.MethodPost, "/workflows/gated/executions/"+exec.ID+"/cancel")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	resp = do(http.MethodGet, "/workflows/approvals")
	require.Equal(t, http.StatusOK, resp.Code)
	assert.NotContains(t, resp.Body.String(), rec.ApprovalID)
	for _, decision := range []string{"approve", "reject"} {
		resp = f.decide(approvalTenant, approvalDecider, rec.ApprovalID, decision, "workflow:approve")
		assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	}
	assert.Equal(t, workflow.StatusCancelled, f.status(exec.ID))
}

// A controller of an earlier release left the approval pending when it cancelled the run. A
// decision on it is answered with the reason that nothing resumes, not with a later resume.
func TestWorkflowApproval_DecisionOnARunCancelledEarlierIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, decision := range []string{"approve", "reject"} {
		t.Run(decision, func(t *testing.T) {
			f := newApprovalFixture(t)
			exec, rec := f.startGatedRun("workflow:approve")
			stored, err := f.runs.Get(ctx, approvalTenant, exec.ID)
			require.NoError(t, err)
			stored.Status = string(workflow.StatusCancelled)
			require.NoError(t, f.runs.Save(ctx, stored))

			resp := f.decide(approvalTenant, approvalDecider, rec.ApprovalID, decision, "workflow:approve")
			assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
			assert.Contains(t, resp.Body.String(), "the run of this approval was cancelled or has ended")
			assert.Equal(t, workflow.StatusCancelled, f.status(exec.ID))
			unresumed, err := f.store.ListUnresumed(ctx, time.Now().Add(time.Hour), time.Minute)
			require.NoError(t, err)
			assert.Empty(t, unresumed, "recovery has nothing to resume")
		})
	}
}

// A cancel that comes after the decision is refused and says so: the run goes on.
func TestWorkflowApproval_CancelAfterTheDecisionIsRefused(t *testing.T) {
	f := newApprovalFixture(t)
	exec, rec := f.startGatedRun("workflow:approve")
	require.NoError(t, f.store.DecideApproval(context.Background(), approvalTenant, rec.ApprovalID,
		business.ApprovalStatusApproved, approvalDecider, "", time.Now()))
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, withTenantContext(httptest.NewRequest(http.MethodPost, "/workflows/gated/executions/"+exec.ID+"/cancel", nil), approvalTenant))
	assert.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), "EXECUTION_NOT_WAITING")

	resumed, err := f.engine.ResumeFromApproval(context.Background(), approvalTenant, rec.ApprovalID)
	require.NoError(t, err)
	<-resumed.Done
	assert.Equal(t, workflow.StatusCompleted, resumed.GetStatus())
}

// approvalStoreDown is a real approval store whose DecideApproval fails while down is set, and
// answers an error to a write that landed while lost is set.
type approvalStoreDown struct {
	business.ApprovalStore
	down, lost atomic.Bool
}

func (s *approvalStoreDown) DecideApproval(ctx context.Context, tenantID, approvalID, status, principal, justification string, at time.Time) error {
	if s.down.Load() {
		return errors.New("injected approval store outage")
	}
	err := s.ApprovalStore.DecideApproval(ctx, tenantID, approvalID, status, principal, justification, at)
	if err == nil && s.lost.Load() {
		return errors.New("injected lost answer")
	}
	return err
}

// A decision that the store wrote is answered and audited as made, also when the answer of the
// store was an error: the run goes by it.
func TestWorkflowApproval_ADecisionWhoseAnswerWasLostIsMade(t *testing.T) {
	ctx := context.Background()
	f := newApprovalFixtureOver(t, func(real business.ApprovalStore) business.ApprovalStore {
		store := &approvalStoreDown{ApprovalStore: real}
		store.lost.Store(true)
		return store
	})
	run, rec := f.startGatedRun("workflow:approve")
	resp := f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "approve", "workflow:approve")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.Eventually(t, func() bool { return f.status(run.ID) == workflow.StatusCompleted }, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, http.StatusConflict, f.decide(approvalTenant, "second-user", rec.ApprovalID, "approve", "workflow:approve").Code)

	require.NoError(t, f.audit.Flush(ctx))
	entries, err := f.audit.QueryEntries(ctx, &business.AuditFilter{TenantID: approvalTenant})
	require.NoError(t, err)
	var decided []string
	for _, e := range entries {
		if e.Action == "workflow.approval_decided" {
			decided = append(decided, e.UserID)
		}
	}
	assert.Equal(t, []string{approvalDecider}, decided)
}

// While the approval store is down, a cancel and a decision both answer 500, and the run waits
// on. Both work when the store works again.
func TestWorkflowApproval_AnOutageOfTheStoreLeavesTheRunWaiting(t *testing.T) {
	var store *approvalStoreDown
	f := newApprovalFixtureOver(t, func(real business.ApprovalStore) business.ApprovalStore {
		store = &approvalStoreDown{ApprovalStore: real}
		return store
	})
	cancel := func(execID string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, withTenantContext(httptest.NewRequest(http.MethodPost, "/workflows/gated/executions/"+execID+"/cancel", nil), approvalTenant))
		return w
	}
	toCancel, _ := f.startGatedRun("workflow:approve")
	toDecide, rec := f.startGatedRun("workflow:approve")

	store.down.Store(true)
	resp := cancel(toCancel.ID)
	assert.Equal(t, http.StatusInternalServerError, resp.Code)
	assert.Contains(t, resp.Body.String(), "failed to cancel execution")
	assert.NotContains(t, resp.Body.String(), "injected", "the cause goes to the log only")
	resp = f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "approve", "workflow:approve")
	assert.Equal(t, http.StatusInternalServerError, resp.Code)
	assert.Contains(t, resp.Body.String(), "failed to record decision")
	assert.Equal(t, workflow.StatusAwaitingApproval, f.status(toCancel.ID))
	assert.Equal(t, workflow.StatusAwaitingApproval, f.status(toDecide.ID))

	store.down.Store(false)
	assert.Equal(t, http.StatusOK, cancel(toCancel.ID).Code)
	assert.Equal(t, workflow.StatusCancelled, f.status(toCancel.ID))
	assert.Equal(t, http.StatusOK, f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "approve", "workflow:approve").Code)
	require.Eventually(t, func() bool { return f.status(toDecide.ID) == workflow.StatusCompleted }, 10*time.Second, 10*time.Millisecond)
}

func TestWorkflowApproval_ListPendingScopedToTenant(t *testing.T) {
	f := newApprovalFixture(t)
	_, rec := f.startGatedRun("")

	list := func(tenant string) []approvalView {
		req := withTenantContext(httptest.NewRequest(http.MethodGet, "/workflows/approvals", nil), tenant)
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			Approvals []approvalView `json:"approvals"`
		}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&body))
		return body.Approvals
	}
	own := list(approvalTenant)
	require.Len(t, own, 1)
	assert.Equal(t, rec.ApprovalID, own[0].ApprovalID)
	assert.Equal(t, approvalStarter, own[0].RequestedBy)
	assert.Empty(t, list("tenant-b"), "another tenant must not see the approval")
}

func TestWorkflowApproval_ForeignTenantGets404AndCannotDecide(t *testing.T) {
	f := newApprovalFixture(t)
	exec, rec := f.startGatedRun("")

	resp := f.decide("tenant-b", approvalDecider, rec.ApprovalID, "approve", "workflow:approve")
	assert.Equal(t, http.StatusNotFound, resp.Code)

	got, err := f.store.GetApproval(context.Background(), approvalTenant, rec.ApprovalID)
	require.NoError(t, err)
	assert.Equal(t, business.ApprovalStatusPending, got.Status, "foreign decision must not land")
	assert.Equal(t, workflow.StatusAwaitingApproval, exec.GetStatus())
}

func TestWorkflowApproval_SecondDecisionIs409(t *testing.T) {
	f := newApprovalFixture(t)
	_, rec := f.startGatedRun("")

	require.Equal(t, http.StatusOK, f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "approve").Code)
	resp := f.decide(approvalTenant, "other-decider", rec.ApprovalID, "reject")
	assert.Equal(t, http.StatusConflict, resp.Code)
}

func TestWorkflowApproval_InitiatorCannotApproveOwnRun(t *testing.T) {
	f := newApprovalFixture(t)
	_, rec := f.startGatedRun("")

	resp := f.decide(approvalTenant, approvalStarter, rec.ApprovalID, "approve")
	require.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "SELF_APPROVAL")

	got, err := f.store.GetApproval(context.Background(), approvalTenant, rec.ApprovalID)
	require.NoError(t, err)
	assert.Equal(t, business.ApprovalStatusPending, got.Status)
}

func TestWorkflowApproval_ApproverPermissionEnforced(t *testing.T) {
	f := newApprovalFixture(t)
	_, rec := f.startGatedRun("deploy:approve")

	resp := f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "approve", "workflow:approve")
	assert.Equal(t, http.StatusForbidden, resp.Code, "workflow:approve alone does not satisfy the gate's approver_permission")

	resp = f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "approve", "workflow:approve", "deploy:approve")
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
}

func TestWorkflowApproval_InvalidDecisionIs400(t *testing.T) {
	f := newApprovalFixture(t)
	_, rec := f.startGatedRun("")
	resp := f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "maybe")
	assert.Equal(t, http.StatusBadRequest, resp.Code)
}

func TestWorkflowApproval_DecisionIsAudited(t *testing.T) {
	f := newApprovalFixture(t)
	_, rec := f.startGatedRun("")
	require.Equal(t, http.StatusOK, f.decide(approvalTenant, approvalDecider, rec.ApprovalID, "reject").Code)
	require.NoError(t, f.audit.Flush(context.Background()))

	entries, err := f.audit.QueryEntries(context.Background(), &business.AuditFilter{TenantID: approvalTenant})
	require.NoError(t, err)
	var found *business.AuditEntry
	for _, e := range entries {
		if e.Action == "workflow.approval_decided" {
			found = e
		}
	}
	require.NotNil(t, found, "decision must write an audit event")
	assert.Equal(t, approvalDecider, found.UserID)
	assert.Equal(t, rec.ApprovalID, found.ResourceID)
	assert.Equal(t, "reject", found.Details["decision"])
	assert.Equal(t, "because", found.Details["justification"])
	assert.Equal(t, rec.ApprovalID, found.Details["approval_id"])
}

func TestWorkflowApproval_RouteRequiresStrongAssurance(t *testing.T) {
	f := newApprovalFixture(t)
	_, rec := f.startGatedRun("")

	server := setupTestServer(t)
	f.handler.SetRequirePermFn(server.requirePermission)
	router := newWorkflowRouter(f.handler)

	basic := &Principal{ID: approvalDecider, Name: approvalDecider, Assurance: session.AssuranceBasic, ImplicitAdmin: true}
	req := httptest.NewRequest(http.MethodPost, "/workflows/approvals/"+rec.ApprovalID+"/decision",
		bytes.NewReader([]byte(`{"decision":"approve"}`)))
	req = withTenantContext(req, approvalTenant)
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, basic))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Header().Get("WWW-Authenticate"), "CFGMS-StepUp")
	got, err := f.store.GetApproval(context.Background(), approvalTenant, rec.ApprovalID)
	require.NoError(t, err)
	assert.Equal(t, business.ApprovalStatusPending, got.Status)
}

func TestWorkflowApproval_PermissionRegistered(t *testing.T) {
	req, ok := permissionAssurance["workflow:approve"]
	require.True(t, ok)
	assert.Equal(t, session.AssuranceStrong, req.Min)
	assert.True(t, knownPermissions["workflow:approve"])
}

func TestWorkflowApproval_UnidentifiedPrincipalRefused(t *testing.T) {
	f := newApprovalFixture(t)
	_, rec := f.startGatedRun("")
	resp := f.decide(approvalTenant, "", rec.ApprovalID, "approve")
	assert.Equal(t, http.StatusForbidden, resp.Code)
	got, err := f.store.GetApproval(context.Background(), approvalTenant, rec.ApprovalID)
	require.NoError(t, err)
	assert.Equal(t, business.ApprovalStatusPending, got.Status)
}

func TestWorkflowApproval_LapsedApprovalCannotBeDecided(t *testing.T) {
	f := newApprovalFixture(t)
	lapsed := &business.WorkflowApproval{
		ApprovalID: "appr-lapsed", TenantID: approvalTenant, WorkflowName: "gated", ExecutionID: "exec-lapsed",
		StepID: "gate", Status: business.ApprovalStatusPending, RequestedBy: approvalStarter,
		RequestedAt: time.Now().Add(-2 * time.Hour), ExpiresAt: time.Now().Add(-time.Hour),
	}
	require.NoError(t, f.store.CreateApproval(context.Background(), lapsed))

	resp := f.decide(approvalTenant, approvalDecider, lapsed.ApprovalID, "approve")
	assert.Equal(t, http.StatusConflict, resp.Code)
	got, err := f.store.GetApproval(context.Background(), approvalTenant, lapsed.ApprovalID)
	require.NoError(t, err)
	assert.Equal(t, business.ApprovalStatusPending, got.Status, "lapsed approval must not be decided")
}
