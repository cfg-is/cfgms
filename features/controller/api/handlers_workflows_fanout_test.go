// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/secrets/providers/steward"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// MSP-wide runs (ADR-036 Amendment 3 point 6, Epic #6490): one run per target tenant,
// each locked to its tenant, recorded and audited separately. The tenant tree is
// newManualRunFixture's: root -> msp-a (client-1 -> site-a, client-2), msp-b (client-b1).

// newFanoutFixture is newManualRunFixture with a real encrypted secret store on the
// engine, so a run can stop at an approval gate.
func newFanoutFixture(t *testing.T) *manualRunFixture {
	t.Helper()
	secrets, err := (&steward.StewardProvider{}).CreateSecretStore(map[string]interface{}{"secrets_dir": filepath.Join(t.TempDir(), "secrets")})
	require.NoError(t, err)
	t.Cleanup(func() { _ = secrets.Close() })
	return newManualRunFixtureWithSecrets(t, secrets)
}

// doAs is do with the principal also named as the request's user, as the
// authentication middleware does: an approval names who started the run, and a decision
// who decided it.
func (f *manualRunFixture) doAs(t *testing.T, method, path string, p *Principal, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := requestAsPrincipal(t, method, path, "", p, body)
	req = req.WithContext(context.WithValue(req.Context(), ctxkeys.UserIDKey, p.ID))
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func fanoutBody(t *testing.T, tenants ...string) []byte {
	t.Helper()
	if tenants == nil {
		tenants = []string{}
	}
	return mustMarshal(map[string]interface{}{"tenants": tenants})
}

// fanoutAccepted decodes a 202 fan-out answer.
func fanoutAccepted(t *testing.T, rec *httptest.ResponseRecorder) fanoutStartResponse {
	t.Helper()
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var out fanoutStartResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.True(t, workflow.ValidRunFanoutID(out.FanoutID), out.FanoutID)
	return out
}

func targetTenants(targets []workflow.RunFanoutTarget) []string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		out = append(out, t.TenantID)
	}
	return out
}

// auditOf returns the audit entries of action under tenantID.
func (f *manualRunFixture) auditOf(t *testing.T, tenantID, action string) []*business.AuditEntry {
	t.Helper()
	require.NoError(t, f.srv.auditManager.Flush(context.Background()))
	entries, err := f.srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, e := range entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// noExecutions asserts that nothing ran in any tenant of the fixture.
func (f *manualRunFixture) noExecutions(t *testing.T, why string) {
	t.Helper()
	for _, tenantID := range []string{testRootTenantID, mrMSP, mrClient1, mrClient2, mrSite, mrOtherMSP, mrOtherClient} {
		all, err := f.engine.ListExecutions(context.Background(), tenantID)
		require.NoError(t, err)
		assert.Empty(t, all, "%s: nothing ran in %s", why, tenantID)
	}
}

// followView is the follow route's answer.
type followView struct {
	ID           string `json:"fanout_id"`
	WorkflowName string `json:"workflow_name"`
	Version      string `json:"version"`
	OriginTenant string `json:"origin_tenant"`
	State        string `json:"state"`
	StartedBy    struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"started_by"`
	Targets []struct {
		TenantID    string               `json:"tenant_id"`
		Status      string               `json:"status"`
		ExecutionID string               `json:"execution_id"`
		Reason      string               `json:"reason"`
		Execution   *fanoutExecutionView `json:"execution"`
	} `json:"targets"`
}

func (f *manualRunFixture) follow(t *testing.T, router http.Handler, id string, p *Principal) followView {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, requestAsPrincipal(t, http.MethodGet, "/workflows/fanouts/"+id, "", p, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out followView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// liveStatus is the live execution status the follow route shows per target tenant.
func (v followView) liveStatus() map[string]workflow.ExecutionStatus {
	out := map[string]workflow.ExecutionStatus{}
	for _, t := range v.Targets {
		if t.Execution != nil {
			out[t.TenantID] = t.Execution.Status
		}
	}
	return out
}

func gatedSteps() []workflow.Step {
	return []workflow.Step{
		{Name: "gate", Type: workflow.StepTypeApproval, Approval: &workflow.ApprovalConfig{Message: "patch this client?", Timeout: time.Hour}},
		delayStep("after", time.Millisecond),
	}
}

// pendingApproval lists the approvals of tenantID as p (?tenant=) and returns the one of
// execution execID.
func (f *manualRunFixture) pendingApproval(t *testing.T, p *Principal, tenantID, execID string) approvalView {
	t.Helper()
	var found *approvalView
	require.Eventually(t, func() bool {
		rec := f.doAs(t, http.MethodGet, "/workflows/approvals?tenant="+tenantID, p, nil)
		if rec.Code != http.StatusOK {
			return false
		}
		var list struct {
			Approvals []approvalView `json:"approvals"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &list) != nil {
			return false
		}
		for i := range list.Approvals {
			if list.Approvals[i].ExecutionID == execID {
				found = &list.Approvals[i]
				return true
			}
		}
		return false
	}, 10*time.Second, 10*time.Millisecond, "the run in %s stops at its gate", tenantID)
	return *found
}

// [REQUIRED] An MSP-scoped caller fans one workflow out over two clients: two executions,
// each stored under its own tenant with its own run record (same fan-out ID, different
// tenant) and its own workflow.run audit event, one workflow.fanout event under the MSP.
// The MSP operator lists and decides each run's approval in its client tenant: one client
// is approved and completes, the other is rejected and fails, and the follow route shows
// both outcomes side by side.
func TestFanout_MSPRunsOneWorkflowAcrossTwoClients(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0", gatedSteps()...)
	// The approval gate runs only in a version the owner (the MSP) set a list on; that
	// list governs the runs in every client.
	setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, "patch", "1.0.0"), "workflow:create-approval")
	starter := mrOperator("msp-starter", mrMSP)
	approver := mrOperator("msp-approver", mrMSP)
	approver.Permissions = append(approver.Permissions, "workflow:approve")

	got := fanoutAccepted(t, f.doAs(t, http.MethodPost, "/workflows/patch/fanout", starter, fanoutBody(t, mrClient1, mrClient2)))
	assert.Equal(t, "patch", got.WorkflowName)
	assert.Equal(t, "1.0.0", got.Version)
	assert.Equal(t, mrMSP, got.OriginTenant)
	require.Equal(t, []string{mrClient1, mrClient2}, targetTenants(got.Targets), "request order")
	execIDs := map[string]string{}
	for _, target := range got.Targets {
		assert.Equal(t, workflow.RunFanoutTargetStarted, target.Status)
		assert.Empty(t, target.Reason)
		require.NotEmpty(t, target.ExecutionID)
		execIDs[target.TenantID] = target.ExecutionID
	}
	assert.NotEqual(t, execIDs[mrClient1], execIDs[mrClient2])

	for tenantID, id := range execIDs {
		ex, err := f.engine.GetExecution(context.Background(), tenantID, id)
		require.NoError(t, err)
		assert.Equal(t, tenantID, ex.TenantID, "each run is stored under its own tenant")
		require.NotNil(t, ex.Record)
		assert.Equal(t, workflow.RunRecord{
			StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: starter.ID},
			Authority: workflow.RunAuthorityCaller, Version: "1.0.0", OwnerTenant: mrMSP, FanoutID: got.FanoutID,
		}, *ex.Record)
		for _, other := range []string{mrMSP, mrClient1, mrClient2} {
			if other == tenantID {
				continue
			}
			_, err := f.engine.GetExecution(context.Background(), other, id)
			assert.ErrorIs(t, err, workflow.ErrExecutionNotFound, "run of %s is not readable in %s", tenantID, other)
		}
	}

	// Each client's run stops at its gate; the MSP operator sees each approval only with
	// ?tenant= naming that client.
	approvals := map[string]approvalView{}
	for tenantID, id := range execIDs {
		approvals[tenantID] = f.pendingApproval(t, approver, tenantID, id)
		assert.Equal(t, starter.ID, approvals[tenantID].RequestedBy)
	}
	rec := f.doAs(t, http.MethodGet, "/workflows/approvals", approver, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.EqualValues(t, 0, decodeMap(t, rec)["total"], "without ?tenant= the MSP's own tenant holds no approval")
	assert.Equal(t, map[string]workflow.ExecutionStatus{mrClient1: workflow.StatusAwaitingApproval, mrClient2: workflow.StatusAwaitingApproval},
		f.follow(t, f.router, got.FanoutID, starter).liveStatus())

	decide := func(tenantID, decision string) {
		body := mustMarshal(ApprovalDecisionRequest{Decision: decision, Justification: "change window"})
		rec := f.doAs(t, http.MethodPost, "/workflows/approvals/"+approvals[tenantID].ApprovalID+"/decision?tenant="+tenantID, approver, body)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}
	// The other client's tenant holds no such approval: the decision is looked up in the
	// tenant ?tenant= names only.
	rec = f.doAs(t, http.MethodPost, "/workflows/approvals/"+approvals[mrClient1].ApprovalID+"/decision?tenant="+mrClient2, approver,
		mustMarshal(ApprovalDecisionRequest{Decision: "approve"}))
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	decide(mrClient1, "approve")
	decide(mrClient2, "reject")
	assert.Equal(t, workflow.StatusCompleted, f.waitTerminal(t, f.engine, mrClient1, execIDs[mrClient1]).Status)
	failed := f.waitTerminal(t, f.engine, mrClient2, execIDs[mrClient2])
	assert.Equal(t, workflow.StatusFailed, failed.Status, "one failure does not hide the other")

	view := f.follow(t, f.router, got.FanoutID, starter)
	assert.Equal(t, map[string]workflow.ExecutionStatus{mrClient1: workflow.StatusCompleted, mrClient2: workflow.StatusFailed}, view.liveStatus())
	assert.Equal(t, string(workflow.RunFanoutComplete), view.State)
	for _, target := range view.Targets {
		require.NotNil(t, target.Execution)
		assert.NotNil(t, target.Execution.EndTime)
		if target.TenantID == mrClient2 {
			assert.NotEmpty(t, target.Execution.Error, "the failed run's error is shown")
		} else {
			assert.Empty(t, target.Execution.Error)
		}
	}

	// Audit: one workflow.run per client under that client, none under the MSP, and one
	// workflow.fanout under the MSP naming both targets.
	for tenantID, id := range execIDs {
		runs := f.auditOf(t, tenantID, workflowRunAuditAction)
		require.Len(t, runs, 1, tenantID)
		assert.Equal(t, business.AuditResultSuccess, runs[0].Result)
		assert.Equal(t, starter.ID, runs[0].UserID)
		assert.Equal(t, id, runs[0].Details["execution_id"])
		assert.Equal(t, got.FanoutID, runs[0].Details["fanout_id"])
		assert.Equal(t, mrMSP, runs[0].Details["owner_tenant"])
		assert.Empty(t, f.auditOf(t, tenantID, workflowFanoutAuditAction))
	}
	assert.Empty(t, f.auditOf(t, mrMSP, workflowRunAuditAction), "no run acts in the MSP tenant")
	fanouts := f.auditOf(t, mrMSP, workflowFanoutAuditAction)
	require.Len(t, fanouts, 1)
	e := fanouts[0]
	assert.Equal(t, business.AuditResultSuccess, e.Result)
	assert.Equal(t, starter.ID, e.UserID)
	assert.Equal(t, got.FanoutID, e.Details["fanout_id"])
	assert.Equal(t, "patch", e.Details["workflow_name"])
	assert.Equal(t, "1.0.0", e.Details["workflow_version"])
	assert.Equal(t, []interface{}{
		map[string]interface{}{"tenant_id": mrClient1, "status": "started", "execution_id": execIDs[mrClient1]},
		map[string]interface{}{"tenant_id": mrClient2, "status": "started", "execution_id": execIDs[mrClient2]},
	}, e.Details["targets"])

	// Each run's outcome is audited under its own tenant once it is stored:
	// workflow.run.finished, completed for the approved client, failed for the rejected one.
	for tenantID, want := range map[string]struct {
		status string
		result business.AuditResult
	}{mrClient1: {"completed", business.AuditResultSuccess}, mrClient2: {"failed", business.AuditResultFailure}} {
		var finished []*business.AuditEntry
		require.Eventually(t, func() bool {
			finished = f.auditOf(t, tenantID, workflowRunFinishedAuditAction)
			return len(finished) > 0
		}, 10*time.Second, 10*time.Millisecond, tenantID)
		require.Len(t, finished, 1, tenantID)
		assert.Equal(t, want.result, finished[0].Result, tenantID)
		assert.Equal(t, starter.ID, finished[0].UserID)
		assert.Equal(t, map[string]interface{}{
			"workflow_name": "patch", "workflow_version": "1.0.0", "execution_id": execIDs[tenantID], "status": want.status,
			"permissions_of": "caller", "started_by_kind": "user", "owner_tenant": mrMSP, "fanout_id": got.FanoutID,
		}, finished[0].Details, tenantID)
	}
	assert.Empty(t, f.auditOf(t, mrMSP, workflowRunFinishedAuditAction))
}

// [REQUIRED] A fan-out naming a sibling MSP's tenant among valid targets is refused as a
// whole with the identical 404 an unknown tenant gets, nothing starts in any tenant, and
// one denied workflow.fanout is recorded under the caller's tenant. So is every other
// refused target list: an unknown tenant, the parent, a list of only one refused tenant
// repeated. A malformed target list is a 400 and starts nothing either.
func TestFanout_SiblingMSPTenantRefusesTheWholeRequest(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	want := f.unknownTenantBody(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	refused := [][]string{
		{mrClient1, mrOtherMSP},
		{mrClient1, mrOtherClient, mrClient2},
		{mrOtherClient, mrClient1},
		{mrClient1, "no-such-tenant"},
		{mrClient1, testRootTenantID},
		{mrOtherMSP, mrOtherMSP},
		{mrClient1, ""},
		{mrClient1, "evil\nforged"},
	}
	for _, tenants := range refused {
		rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", op, fanoutBody(t, tenants...))
		assert.Equal(t, http.StatusNotFound, rec.Code, "%q", tenants)
		assert.Equal(t, want, normalizedBody(rec), "%q answers exactly like an unknown tenant", tenants)
	}

	tooMany := make([]string, 0, workflow.MaxRunFanoutTargets+1)
	for i := 0; i <= workflow.MaxRunFanoutTargets; i++ {
		tooMany = append(tooMany, fmt.Sprintf("tenant-%03d", i))
	}
	invalid := map[string][]byte{
		"empty list":             fanoutBody(t),
		"both":                   []byte(`{"tenants":["` + mrClient1 + `"],"all_clients":true}`),
		"neither":                []byte(`{"inputs":{}}`),
		"all_clients false":      []byte(`{"all_clients":false}`),
		"201 targets":            fanoutBody(t, tooMany...),
		"tenants null and false": []byte(`{"tenants":null,"all_clients":false}`),
	}
	for name, body := range invalid {
		rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", op, body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, errCodeInvalidFanoutTarget, decodeMap(t, rec)["code"], name)
	}
	for name, body := range map[string][]byte{
		"unknown field": []byte(`{"tenants":["` + mrClient1 + `"],"tenant":"x"}`),
		"two values":    []byte(`{"tenants":["` + mrClient1 + `"]}{}`),
		"not json":      []byte(`tenants`),
	} {
		rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", op, body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		assert.Equal(t, `{"error":"invalid JSON payload"}`+"\n", rec.Body.String(), name)
	}
	f.noExecutions(t, "refused fan-outs")
	list, err := workflow.NewRunFanoutStore(f.cs, nil).List(context.Background(), mrMSP, 0)
	require.NoError(t, err)
	assert.Empty(t, list, "a refused fan-out stores no record")

	denied := f.auditOf(t, mrMSP, workflowFanoutAuditAction)
	require.Len(t, denied, len(refused)+len(invalid))
	byReason := map[string]int{}
	tooManySeen := false
	var mspB, unknown *business.AuditEntry
	for _, d := range denied {
		assert.Equal(t, business.AuditResultDenied, d.Result)
		assert.Equal(t, op.ID, d.UserID)
		reason, _ := d.Details["reason"].(string)
		byReason[reason]++
		requested, _ := d.Details["requested_tenants"].([]interface{})
		count := numberOf(d.Details["requested_count"])
		if count > workflow.MaxRunFanoutTargets {
			assert.Len(t, requested, maxFanoutAuditRequested, "at most 50 requested values are recorded")
			assert.EqualValues(t, workflow.MaxRunFanoutTargets+1, count, "with the full count")
			tooManySeen = true
		} else {
			assert.Len(t, requested, count)
		}
		for _, v := range requested {
			assert.NotContains(t, v, "\n", "requested values are sanitized")
		}
		switch fmt.Sprint(requested) {
		case fmt.Sprint([]interface{}{mrClient1, mrOtherMSP}):
			mspB = d
		case fmt.Sprint([]interface{}{mrClient1, "no-such-tenant"}):
			unknown = d
		}
	}
	assert.Equal(t, map[string]int{"target_tenant_refused": len(refused), "invalid_targets": len(invalid)}, byReason)
	assert.True(t, tooManySeen, "the 201-target refusal is recorded with a capped list")
	require.NotNil(t, mspB)
	require.NotNil(t, unknown)
	strip := func(e *business.AuditEntry) map[string]interface{} {
		m := map[string]interface{}{}
		for k, v := range e.Details {
			if k != "requested_tenants" {
				m[k] = v
			}
		}
		return m
	}
	assert.Equal(t, strip(mspB), strip(unknown), "an existing and an unknown tenant are refused alike")
	for _, tenantID := range []string{mrOtherMSP, mrOtherClient, mrClient1} {
		assert.Empty(t, f.auditOf(t, tenantID, workflowFanoutAuditAction), "nothing is filed under %s", tenantID)
		assert.Empty(t, f.auditOf(t, tenantID, workflowRunAuditAction), "nothing is filed under %s", tenantID)
	}

	// A valid tenant named twice runs once.
	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", op, fanoutBody(t, mrClient1, mrClient1)))
	assert.Equal(t, []string{mrClient1}, targetTenants(got.Targets))
}

// all_clients is every ACTIVE direct child of the caller's tenant at the time of the
// request, sorted by tenant ID: not a suspended client (here one whose ID sorts first), not
// a grandchild, not another MSP's client. A client created after the others but whose ID
// sorts first leads the list, so the order is by ID, not by creation. A suspended client
// named explicitly is run as a single ?tenant= run would be.
func TestFanout_AllClientsIsTheActiveDirectChildren(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	ctx := context.Background()
	for _, id := range []string{"a-suspended", "client-0"} {
		_, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: id, ParentID: mrMSP})
		require.NoError(t, err)
	}
	_, err := f.srv.tenantManager.SuspendTenant(ctx, "a-suspended")
	require.NoError(t, err)
	f.store(t, mrMSP, "patch", "1.0.0")
	f.store(t, mrClient1, "site-patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", op, []byte(`{"all_clients":true}`)))
	assert.Equal(t, []string{"client-0", mrClient1, mrClient2}, targetTenants(got.Targets))
	for _, target := range got.Targets {
		f.waitTerminal(t, f.engine, target.TenantID, target.ExecutionID)
	}
	for _, tenantID := range []string{"a-suspended", mrMSP, mrSite, mrOtherMSP, mrOtherClient, testRootTenantID} {
		all, err := f.engine.ListExecutions(context.Background(), tenantID)
		require.NoError(t, err)
		assert.Empty(t, all, "no run in %s", tenantID)
	}

	got = fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/site-patch/fanout", mrOperator("client-operator", mrClient1), []byte(`{"all_clients":true}`)))
	assert.Equal(t, []string{mrSite}, targetTenants(got.Targets), "a client's direct children are its sites")

	got = fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", op, fanoutBody(t, "a-suspended")))
	assert.Equal(t, workflow.RunFanoutTargetStarted, got.Targets[0].Status, "a suspended tenant named explicitly keeps the single-run behaviour")
}

// A client-scoped caller fans out over its own tenant and sites only; naming its sibling
// or its MSP is refused as a whole.
func TestFanout_ClientCallerStaysInItsSubtree(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	want := f.unknownTenantBody(t)
	f.store(t, mrClient1, "patch", "1.0.0")
	client := mrOperator("client-operator", mrClient1)

	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", client, fanoutBody(t, mrSite, mrClient1)))
	assert.Equal(t, []string{mrSite, mrClient1}, targetTenants(got.Targets))
	for _, target := range got.Targets {
		ex := f.waitTerminal(t, f.engine, target.TenantID, target.ExecutionID)
		assert.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)
	}
	owned := map[string]string{}
	for _, target := range got.Targets {
		ex, err := f.engine.GetExecution(context.Background(), target.TenantID, target.ExecutionID)
		require.NoError(t, err)
		owned[target.TenantID] = ex.Record.OwnerTenant
	}
	assert.Equal(t, map[string]string{mrSite: mrClient1, mrClient1: ""}, owned, "the owner tenant is recorded only where it differs from the run tenant")

	for _, tenants := range [][]string{{mrSite, mrClient2}, {mrMSP}, {mrSite, mrOtherClient}} {
		rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", client, fanoutBody(t, tenants...))
		assert.Equal(t, http.StatusNotFound, rec.Code, "%q", tenants)
		assert.Equal(t, want, normalizedBody(rec), "%q", tenants)
	}
	for _, tenantID := range []string{mrClient2, mrMSP, mrOtherClient} {
		all, err := f.engine.ListExecutions(context.Background(), tenantID)
		require.NoError(t, err)
		assert.Empty(t, all, tenantID)
	}
}

// A root-scoped caller and a caller living in the root tenant cannot fan out, with or
// without a crossing; when the root question cannot be decided the answer is 503.
func TestFanout_RootCallersCannotFanOut(t *testing.T) {
	f := newFanoutFixture(t)
	f.store(t, testRootTenantID, "patch", "1.0.0")
	f.store(t, mrMSP, "patch", "1.0.0")
	now := time.Now()
	require.NoError(t, f.srv.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-fo-msp-a", TenantID: mrMSP, Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	callers := append(rootTenantCallers(), rootScopedPrincipal("root-operator-fo"))
	for _, caller := range callers {
		for _, body := range [][]byte{fanoutBody(t, mrMSP), fanoutBody(t, mrClient1), []byte(`{"all_clients":true}`)} {
			rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", caller, body)
			assert.Equal(t, http.StatusConflict, rec.Code, "%s %s: %s", caller.ID, body, rec.Body.String())
			assert.Equal(t, errCodeFanoutUnavailable, decodeMap(t, rec)["code"])
		}
	}
	f.noExecutions(t, "root callers")
}

// When the root tenant cannot be confirmed, a caller in the root tenant gets 503 and
// nothing starts; an MSP caller needs no root lookup for named targets, and its
// all_clients fan-out fails closed with 503 when the client tenants cannot be listed.
func TestFanout_FailsClosedWhenTenantLookupsFail(t *testing.T) {
	t.Parallel()
	for name, wrap := range map[string]*failingTenantStore{
		"tenant listing fails":       {failList: true},
		"caller tenant lookup fails": {failGet: testRootTenantID},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFanoutFixture(t)
			f.store(t, mrMSP, "patch", "1.0.0")
			f.withFailingTenantStore(t, wrap)
			for _, caller := range rootTenantCallers() {
				rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", caller, fanoutBody(t, mrClient1))
				assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s: %s", caller.ID, rec.Body.String())
				assert.Equal(t, "SERVICE_UNAVAILABLE", codeOf(t, rec))
			}
			op := mrOperator("msp-operator", mrMSP)
			rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", op, []byte(`{"all_clients":true}`))
			if wrap.failList {
				assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
				f.noExecutions(t, "unlisted clients")
			} else {
				assert.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
			}
			got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", op, fanoutBody(t, mrClient2)))
			assert.Equal(t, []string{mrClient2}, targetTenants(got.Targets))
		})
	}
}

// The workflow is the caller's own tenant's latest version: a name only a client holds,
// only a sharing ancestor holds, or nobody holds answers like an unknown workflow, and
// starts nothing.
func TestFanout_SourceIsTheCallersOwnWorkflow(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	f.store(t, mrMSP, "patch", "1.3.0")
	f.store(t, mrClient1, "client-only", "1.0.0")
	f.store(t, mrMSP, "shared-above", "1.0.0")
	require.NoError(t, workflow.NewWorkflowShareStore(f.cs, nil).Put(context.Background(), &workflow.WorkflowShare{
		OwnerTenant: mrMSP, Name: "shared-above", Version: "1.0.0", ContentHash: "hash", SharedBy: "msp-admin", SharedAt: time.Now().UTC(),
	}))
	msp := mrOperator("msp-operator", mrMSP)
	client := mrOperator("client-operator", mrClient1)

	for _, tc := range []struct {
		caller *Principal
		name   string
	}{{msp, "client-only"}, {msp, "nobody"}, {client, "shared-above"}} {
		rec := f.do(t, http.MethodPost, "/workflows/"+tc.name+"/fanout", tc.caller, fanoutBody(t, mrSite))
		assert.Equal(t, http.StatusNotFound, rec.Code, tc.name)
		assert.Equal(t, `{"error":"workflow \"`+tc.name+`\" not found"}`+"\n", rec.Body.String())
	}
	f.noExecutions(t, "unknown workflows")

	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", msp, fanoutBody(t, mrSite)))
	assert.Equal(t, "1.3.0", got.Version, "the latest version")
	ex := f.waitTerminal(t, f.engine, mrSite, got.Targets[0].ExecutionID)
	assert.Equal(t, "1.3.0", ex.Record.Version)
	assert.Equal(t, mrMSP, ex.Record.OwnerTenant)
}

// fanoutRequest builds a fan-out request for the handler directly (serveFanout), with the
// route's variables set as the router sets them.
func fanoutRequest(t *testing.T, name string, p *Principal, body []byte) *http.Request {
	t.Helper()
	req := requestAsPrincipal(t, http.MethodPost, "/workflows/"+name+"/fanout", name, p, body)
	return mux.SetURLVars(req, map[string]string{"id": name})
}

// The partial-attempt bookkeeping, with an injected refused start: production validates
// the inputs once for every target, so the test makes the engine refuse one target's start
// by handing that one start invalid inputs. The refused target is recorded as refused with
// start_refused and the failed execution the engine recorded; the other targets still
// start, and each is audited under its own tenant. Inputs invalid for every run are a 400
// before anything starts. (The real-behaviour proof that one refused target does not stop
// the others is TestFanout_TargetRemovedBeforeItsStartIsRefused.)
func TestFanout_InjectedRefusedStartKeepsPartialAttemptBookkeeping(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	sv, err := workflow.ParseSemanticVersion("1.0.0")
	require.NoError(t, err)
	require.NoError(t, workflow.NewWorkflowStore(f.cs, mrMSP).StoreWorkflow(context.Background(), &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "patch", Version: "1.0.0", Steps: []workflow.Step{delayStep("only", time.Millisecond)},
			Inputs: []workflow.InputSpec{{Name: "ring", Type: workflow.InputTypeEnum, Options: []string{"early", "late"}, Required: true}}},
		SemanticVersion: *sv,
	}))
	op := mrOperator("msp-operator", mrMSP)

	rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", op, []byte(`{"tenants":["`+mrClient1+`"],"inputs":{"ring":"never"}}`))
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"fields"`)
	f.noExecutions(t, "inputs invalid for every run")

	// The engine refuses client-1's start for its inputs (a real engine refusal); the
	// others are started unchanged.
	start := func(ctx context.Context, p *Principal, run manualRun, values map[string]interface{}) (*workflow.WorkflowExecution, error) {
		if run.scope.tenant == mrClient1 {
			values["ring"] = "never"
		}
		return f.handler.launchManualRun(ctx, p, run, values)
	}
	out := httptest.NewRecorder()
	f.handler.serveFanout(out, fanoutRequest(t, "patch", op, []byte(`{"tenants":["`+mrClient1+`","`+mrClient2+`","`+mrSite+`"],"inputs":{"ring":"early"}}`)), start)
	got := fanoutAccepted(t, out)
	require.Equal(t, []string{mrClient1, mrClient2, mrSite}, targetTenants(got.Targets))
	assert.Equal(t, workflow.RunFanoutTargetRefused, got.Targets[0].Status)
	assert.Equal(t, fanoutReasonStartRefused, got.Targets[0].Reason)
	require.NotEmpty(t, got.Targets[0].ExecutionID, "the engine recorded the refused start")
	for _, target := range got.Targets[1:] {
		assert.Equal(t, workflow.RunFanoutTargetStarted, target.Status)
		assert.Equal(t, workflow.StatusCompleted, f.waitTerminal(t, f.engine, target.TenantID, target.ExecutionID).Status)
	}

	view := f.follow(t, f.router, got.FanoutID, op)
	assert.Equal(t, map[string]workflow.ExecutionStatus{mrClient1: workflow.StatusFailed, mrClient2: workflow.StatusCompleted, mrSite: workflow.StatusCompleted},
		view.liveStatus())
	runs := f.auditOf(t, mrClient1, workflowRunAuditAction)
	require.Len(t, runs, 1)
	assert.Equal(t, business.AuditResultFailure, runs[0].Result)
	assert.Equal(t, got.FanoutID, runs[0].Details["fanout_id"])
	assert.Equal(t, "start_refused", runs[0].Details["reason"])
	for _, tenantID := range []string{mrClient2, mrSite} {
		runs := f.auditOf(t, tenantID, workflowRunAuditAction)
		require.Len(t, runs, 1, tenantID)
		assert.Equal(t, business.AuditResultSuccess, runs[0].Result)
	}
	var fanouts []*business.AuditEntry
	for _, e := range f.auditOf(t, mrMSP, workflowFanoutAuditAction) {
		if e.Result != business.AuditResultDenied { // the invalid-inputs request above is a denied one
			fanouts = append(fanouts, e)
		}
	}
	require.Len(t, fanouts, 1)
	assert.Equal(t, business.AuditResultFailure, fanouts[0].Result, "not every target started")
	targets, _ := fanouts[0].Details["targets"].([]interface{})
	require.Len(t, targets, 3)
	assert.Equal(t, map[string]interface{}{"tenant_id": mrClient1, "status": "refused", "reason": fanoutReasonStartRefused,
		"execution_id": got.Targets[0].ExecutionID}, targets[0])
}

// The record is written before the first run starts and after each attempt: when the
// controller stops while starting the second target, the record still lists the first as
// started and the rest as pending. A new engine and handler over the same stores serve it.
func TestFanout_RecordIsWrittenFirstAndSurvivesARestart(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)
	store := workflow.NewRunFanoutStore(f.cs, nil)

	attempts := 0
	start := func(ctx context.Context, p *Principal, run manualRun, values map[string]interface{}) (*workflow.WorkflowExecution, error) {
		attempts++
		if attempts == 1 {
			stored, err := store.Get(ctx, mrMSP, run.fanoutID)
			require.NoError(t, err, "the record exists before the first start")
			assert.Equal(t, workflow.RunFanoutStarting, stored.State)
			for _, target := range stored.Targets {
				assert.Equal(t, workflow.RunFanoutTargetPending, target.Status)
			}
		}
		if attempts == 2 {
			panic("controller stopped")
		}
		return f.handler.launchManualRun(ctx, p, run, values)
	}
	func() {
		defer func() { assert.Equal(t, "controller stopped", recover()) }()
		f.handler.serveFanout(httptest.NewRecorder(), fanoutRequest(t, "patch", op, fanoutBody(t, mrClient1, mrClient2, mrSite)), start)
	}()

	list, err := store.List(context.Background(), mrMSP, 0)
	require.NoError(t, err)
	require.Len(t, list, 1)
	record := list[0]
	assert.Equal(t, workflow.RunFanoutStarting, record.State)
	require.Len(t, record.Targets, 3)
	assert.Equal(t, workflow.RunFanoutTargetStarted, record.Targets[0].Status)
	require.NotEmpty(t, record.Targets[0].ExecutionID)
	assert.Equal(t, []workflow.RunFanoutTarget{
		{TenantID: mrClient2, Status: workflow.RunFanoutTargetPending},
		{TenantID: mrSite, Status: workflow.RunFanoutTargetPending},
	}, record.Targets[1:], "unattempted targets stay pending")
	f.waitTerminal(t, f.engine, mrClient1, record.Targets[0].ExecutionID)
	f.engine.Shutdown()

	restarted := NewWorkflowHandler(f.newEngine(t), f.cs, nil, logging.NewNoopLogger())
	restarted.SetFanoutTargetResolution(f.srv.selectFanoutTargets, f.srv.fanoutTargetStillAllowed)
	router := newWorkflowRouter(restarted)
	view := f.follow(t, router, record.ID, op)
	assert.Equal(t, record.ID, view.ID)
	assert.Equal(t, "starting", view.State)
	assert.Equal(t, map[string]workflow.ExecutionStatus{mrClient1: workflow.StatusCompleted}, view.liveStatus())
	assert.Equal(t, "msp-operator", view.StartedBy.ID)
	assert.Equal(t, "user", view.StartedBy.Kind)
}

// Only the tenant that started a fan-out reads it: another MSP, a client of the MSP, a
// root-scoped caller, an unknown ID and a malformed ID all get the same 404. The list
// shows the caller tenant's fan-outs only. The live status follows the run.
func TestFanout_FollowRouteIsTheOwnerTenantsOnly(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "slow", "1.0.0", delayStep("wait", 30*time.Second))
	op := mrOperator("msp-operator", mrMSP)
	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/slow/fanout", op, fanoutBody(t, mrClient1, mrClient2)))
	for _, target := range got.Targets {
		id := target.ExecutionID
		t.Cleanup(func() { _ = f.engine.CancelExecution(id) })
	}

	running := f.follow(t, f.router, got.FanoutID, op).liveStatus()
	for _, tenantID := range []string{mrClient1, mrClient2} {
		assert.Contains(t, []workflow.ExecutionStatus{workflow.StatusPending, workflow.StatusRunning}, running[tenantID], tenantID)
	}
	rec := f.do(t, http.MethodPost, "/workflows/slow/executions/"+got.Targets[0].ExecutionID+"/cancel?tenant="+mrClient1, op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	f.waitTerminal(t, f.engine, mrClient1, got.Targets[0].ExecutionID)
	after := f.follow(t, f.router, got.FanoutID, op).liveStatus()
	assert.Equal(t, workflow.StatusCancelled, after[mrClient1])
	require.Eventually(t, func() bool { return len(f.auditOf(t, mrClient1, workflowRunFinishedAuditAction)) == 1 }, 10*time.Second, 10*time.Millisecond)
	cancelled := f.auditOf(t, mrClient1, workflowRunFinishedAuditAction)[0]
	assert.Equal(t, "cancelled", cancelled.Details["status"])
	assert.Equal(t, business.AuditResultFailure, cancelled.Result)
	assert.NotEqual(t, workflow.StatusCancelled, after[mrClient2], "the other run is unaffected")

	notFound := `{"error":"workflow fan-out not found"}` + "\n"
	for _, tc := range []struct {
		caller *Principal
		id     string
	}{
		{mrOperator("other-msp", mrOtherMSP), got.FanoutID},
		{mrOperator("client-operator", mrClient1), got.FanoutID},
		{rootScopedPrincipal("root-operator-fo"), got.FanoutID},
		{op, "fo_" + strings.Repeat("0", 32)},
		{op, "not-an-id"},
		{op, strings.ToUpper(got.FanoutID)},
	} {
		rec := f.do(t, http.MethodGet, "/workflows/fanouts/"+tc.id, tc.caller, nil)
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s %s", tc.caller.ID, tc.id)
		assert.Equal(t, notFound, rec.Body.String(), "%s %s", tc.caller.ID, tc.id)
	}

	second := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/slow/fanout", op, fanoutBody(t, mrSite)))
	t.Cleanup(func() { _ = f.engine.CancelExecution(second.Targets[0].ExecutionID) })
	rec = f.do(t, http.MethodGet, "/workflows/fanouts", op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list struct {
		Fanouts []workflow.RunFanout `json:"fanouts"`
		Count   int                  `json:"count"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Equal(t, 2, list.Count)
	ids := []string{list.Fanouts[0].ID, list.Fanouts[1].ID}
	sort.Strings(ids)
	want := []string{got.FanoutID, second.FanoutID}
	sort.Strings(want)
	assert.Equal(t, want, ids)
	assert.NotContains(t, rec.Body.String(), `"execution":`, "the list carries no live status")
	for _, caller := range []*Principal{mrOperator("client-operator", mrClient1), mrOperator("other-msp", mrOtherMSP), rootScopedPrincipal("root-operator-fo")} {
		rec := f.do(t, http.MethodGet, "/workflows/fanouts", caller, nil)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.EqualValues(t, 0, decodeMap(t, rec)["count"], caller.ID)
	}
}

// An API key starts a fan-out as it starts a run (workflow:execute's machine allowance),
// and the run records and the fan-out record name it as an API key.
func TestFanout_APIKeyIsRecordedAsAPIKey(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	key := mrAPIKey("msp-key", mrMSP)
	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", key, fanoutBody(t, mrClient1)))
	ex := f.waitTerminal(t, f.engine, mrClient1, got.Targets[0].ExecutionID)
	assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorAPIKey, ID: key.ID}, ex.Record.StartedBy)
	view := f.follow(t, f.router, got.FanoutID, key)
	assert.Equal(t, "api_key", view.StartedBy.Kind)
	fanouts := f.auditOf(t, mrMSP, workflowFanoutAuditAction)
	require.Len(t, fanouts, 1)
	assert.Equal(t, business.AuditUserTypeAPI, fanouts[0].UserType)
	assert.Equal(t, "api_key", fanouts[0].Details["started_by_kind"])
}

// The approval routes take ?tenant= with the read and run routes' decision: a client
// cannot reach its MSP's or a sibling's approvals (the unknown-tenant 404, audited under
// the client), a caller in the root tenant needs a crossing, and without the parameter
// nothing changes.
func TestFanout_ApprovalRoutesTargetOneTenant(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	want := f.unknownTenantBody(t)
	f.store(t, mrMSP, "patch", "1.0.0", gatedSteps()...)
	// The approval gate runs only in a version the owner (the MSP) set a list on; that
	// list governs the runs in every client.
	setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, "patch", "1.0.0"), "workflow:create-approval")
	starter := mrOperator("msp-starter", mrMSP)
	got := fanoutAccepted(t, f.doAs(t, http.MethodPost, "/workflows/patch/fanout", starter, fanoutBody(t, mrClient2)))
	approver := mrOperator("msp-approver", mrMSP)
	pending := f.pendingApproval(t, approver, mrClient2, got.Targets[0].ExecutionID)

	client := mrOperator("client-operator", mrClient1)
	client.Permissions = append(client.Permissions, "workflow:approve")
	decision := mustMarshal(ApprovalDecisionRequest{Decision: "approve"})
	for _, target := range []string{mrMSP, mrClient2, mrOtherClient, "no-such-tenant"} {
		rec := f.doAs(t, http.MethodGet, "/workflows/approvals?tenant="+target, client, nil)
		assert.Equal(t, http.StatusNotFound, rec.Code, target)
		assert.Equal(t, want, normalizedBody(rec), target)
		rec = f.doAs(t, http.MethodPost, "/workflows/approvals/"+pending.ApprovalID+"/decision?tenant="+target, client, decision)
		assert.Equal(t, http.StatusNotFound, rec.Code, target)
		assert.Equal(t, want, normalizedBody(rec), target)
	}
	refusals := f.auditOf(t, mrClient1, workflowTargetRefusedAuditAction)
	require.Len(t, refusals, 8)
	for _, e := range refusals {
		assert.Equal(t, business.AuditResultDenied, e.Result)
		assert.Equal(t, "target_tenant_refused", e.Details["reason"])
	}
	rec := f.doAs(t, http.MethodPost, "/workflows/approvals/"+pending.ApprovalID+"/decision", client, decision)
	assert.Equal(t, http.StatusNotFound, rec.Code, "without ?tenant= the client's own tenant: %s", rec.Body.String())
	rec = f.doAs(t, http.MethodGet, "/workflows/approvals", client, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.EqualValues(t, 0, decodeMap(t, rec)["total"])

	for _, caller := range rootTenantCallers() {
		rec := f.doAs(t, http.MethodGet, "/workflows/approvals?tenant="+mrClient2, caller, nil)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, caller.ID)
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
	}
	ex, err := f.engine.GetExecution(context.Background(), mrClient2, got.Targets[0].ExecutionID)
	require.NoError(t, err)
	assert.Equal(t, workflow.StatusAwaitingApproval, ex.GetStatus(), "no refused decision reached the run")
}

// An automation-grant principal is refused on every new route by the closed route table.
func TestFanout_AutomationGrantRefusedOnFanoutRoutes(t *testing.T) {
	f := newRunFixture(t)
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	f.srv.SetWorkflowHandler(NewWorkflowHandler(engine, nil, nil, logging.NewNoopLogger()))
	routes := []struct{ method, template, path string }{
		{http.MethodPost, "/api/v1/workflows/{id}/fanout", "/api/v1/workflows/wf-1/fanout"},
		{http.MethodGet, "/api/v1/workflows/fanouts", "/api/v1/workflows/fanouts"},
		{http.MethodGet, "/api/v1/workflows/fanouts/{fanout_id}", "/api/v1/workflows/fanouts/fo_" + strings.Repeat("0", 32)},
		{http.MethodGet, "/api/v1/workflows/approvals", "/api/v1/workflows/approvals?tenant=" + runClient1},
		{http.MethodPost, "/api/v1/workflows/approvals/{approval_id}/decision", "/api/v1/workflows/approvals/a1/decision?tenant=" + runClient1},
	}
	for i, rt := range routes {
		assert.False(t, automationRouteAllowed(rt.method, rt.template), "%s %s is not in the automation route table", rt.method, rt.template)
		matched, ok := f.matchedTemplate(rt.method, strings.SplitN(rt.path, "?", 2)[0])
		require.True(t, ok, "%s %s must be a registered route", rt.method, rt.path)
		require.Equal(t, rt.template, matched)
		req := httptest.NewRequest(rt.method, rt.path, bytes.NewReader([]byte(`{"tenants":["`+runClient1+`"]}`)))
		req.RemoteAddr = fmt.Sprintf("10.9.1.%d:5000", i+1)
		req.Header.Set("Authorization", "Bearer "+f.cred)
		rec := httptest.NewRecorder()
		f.srv.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s", rt.method, rt.template)
		assert.Equal(t, "AUTOMATION_ROUTE_DENIED", codeOf(t, rec), "%s %s", rt.method, rt.template)
	}
}

// The fan-out route is gated by workflow:execute on the real router, with its machine
// allowance: an API key holding only workflow:read is refused naming workflow:execute;
// one holding workflow:execute reaches the handler. The fan-out reads are workflow:read.
func TestFanout_RealRouteGate(t *testing.T) {
	server := setupTestServer(t)
	server.SetWorkflowHandler(NewWorkflowHandler(nil, nil, nil, logging.NewNoopLogger()))
	serve := func(i int, key, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader([]byte(`{"all_clients":true}`)))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = fmt.Sprintf("198.51.200.%d:40000", i)
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		return rec
	}
	reader := NewTestKey(t, server, []string{"workflow:read"})
	rec := serve(1, reader, http.MethodPost, "/api/v1/workflows/wf-1/fanout")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "workflow:execute", permissionDetail(t, rec))
	for i, path := range []string{"/api/v1/workflows/fanouts", "/api/v1/workflows/fanouts/fo_" + strings.Repeat("0", 32)} {
		rec := serve(2+i, reader, http.MethodGet, path)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "workflow:read reaches the handler (no engine wired): %s", rec.Body.String())
	}

	executor := NewTestKey(t, server, []string{"workflow:execute"})
	rec = serve(9, executor, http.MethodPost, "/api/v1/workflows/wf-1/fanout")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "an API key with workflow:execute reaches the handler: %s", rec.Body.String())
}

// [REVIEW] Each target is decided again when its turn to start comes: a client removed
// after the request was decided gets no run and no workflow.run event under its ID (a
// single ?tenant= run would get the unknown-tenant 404 for it), is recorded refused with
// target_unavailable, and the targets after it still start. The follow route decides each
// target again too: a target the caller can no longer act in shows its stored outcome but
// no live execution data.
func TestFanout_TargetRemovedBeforeItsStartIsRefused(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	var started []string
	start := func(ctx context.Context, p *Principal, run manualRun, values map[string]interface{}) (*workflow.WorkflowExecution, error) {
		started = append(started, run.scope.tenant)
		if run.scope.tenant == mrClient1 {
			require.NoError(t, f.srv.tenantManager.DeleteTenant(ctx, mrClient2), "client-2 is removed after the request was decided")
		}
		return f.handler.launchManualRun(ctx, p, run, values)
	}
	out := httptest.NewRecorder()
	f.handler.serveFanout(out, fanoutRequest(t, "patch", op, fanoutBody(t, mrClient1, mrClient2, mrSite)), start)
	got := fanoutAccepted(t, out)
	assert.Equal(t, []string{mrClient1, mrSite}, started, "no start is attempted for the removed tenant")
	require.Equal(t, []string{mrClient1, mrClient2, mrSite}, targetTenants(got.Targets))
	assert.Equal(t, workflow.RunFanoutTarget{TenantID: mrClient2, Status: workflow.RunFanoutTargetRefused, Reason: fanoutReasonTargetUnavailable}, got.Targets[1])
	for _, target := range []workflow.RunFanoutTarget{got.Targets[0], got.Targets[2]} {
		assert.Equal(t, workflow.RunFanoutTargetStarted, target.Status, target.TenantID)
		assert.Equal(t, workflow.StatusCompleted, f.waitTerminal(t, f.engine, target.TenantID, target.ExecutionID).Status)
	}
	all, err := f.engine.ListExecutions(context.Background(), mrClient2)
	require.NoError(t, err)
	assert.Empty(t, all, "nothing ran under the removed tenant's ID")
	assert.Empty(t, f.auditOf(t, mrClient2, workflowRunAuditAction), "no workflow.run under the removed tenant's ID")
	fanouts := f.auditOf(t, mrMSP, workflowFanoutAuditAction)
	require.Len(t, fanouts, 1)
	targets, _ := fanouts[0].Details["targets"].([]interface{})
	require.Len(t, targets, 3)
	assert.Equal(t, map[string]interface{}{"tenant_id": mrClient2, "status": "refused", "reason": fanoutReasonTargetUnavailable}, targets[1])

	// The follow route: site-a is removed after its run; its stored outcome stays, its
	// live execution data is no longer read.
	require.NoError(t, f.srv.tenantManager.DeleteTenant(context.Background(), mrSite))
	view := f.follow(t, f.router, got.FanoutID, op)
	assert.Equal(t, map[string]workflow.ExecutionStatus{mrClient1: workflow.StatusCompleted}, view.liveStatus())
	require.Len(t, view.Targets, 3)
	assert.Equal(t, "started", view.Targets[2].Status)
	assert.Equal(t, got.Targets[2].ExecutionID, view.Targets[2].ExecutionID)
	assert.Nil(t, view.Targets[2].Execution)
}

// numberOf reads a number from audit details, whichever numeric type the store returns.
func numberOf(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return -1
}

// [REVIEW] The request body is capped at 256 KiB: a larger one answers 413 and starts
// nothing; inputs just under the cap are accepted.
func TestFanout_BodyIsCappedAt256KiB(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)
	body := func(size int) []byte {
		return mustMarshal(map[string]interface{}{"tenants": []string{mrClient1}, "variables": map[string]interface{}{"blob": strings.Repeat("x", size)}})
	}
	rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", op, body(maxWorkflowFanoutBody))
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code, rec.Body.String())
	f.noExecutions(t, "an oversized body")
	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", op, body(maxWorkflowFanoutBody-1024)))
	f.waitTerminal(t, f.engine, mrClient1, got.Targets[0].ExecutionID)
}

// [REVIEW] At most one fan-out is being started per caller tenant in one process: a second
// request of the same tenant while one is starting answers 409 FANOUT_IN_PROGRESS, is
// audited as denied and starts nothing; another tenant's fan-out is not held up, and the
// tenant can fan out again once the first has answered.
func TestFanout_OneFanoutStartingPerTenant(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	f.store(t, mrClient1, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	entered, release := make(chan struct{}), make(chan struct{})
	start := func(ctx context.Context, p *Principal, run manualRun, values map[string]interface{}) (*workflow.WorkflowExecution, error) {
		close(entered)
		<-release
		return f.handler.launchManualRun(ctx, p, run, values)
	}
	first := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.handler.serveFanout(first, fanoutRequest(t, "patch", op, fanoutBody(t, mrClient1)), start)
	}()
	<-entered

	rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", mrOperator("msp-operator-2", mrMSP), fanoutBody(t, mrClient2))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, errCodeFanoutInProgress, decodeMap(t, rec)["code"])
	other := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", mrOperator("client-operator", mrClient1), fanoutBody(t, mrSite)))
	assert.Equal(t, []string{mrSite}, targetTenants(other.Targets), "another tenant is not held up")

	close(release)
	<-done
	got := fanoutAccepted(t, first)
	all, err := f.engine.ListExecutions(context.Background(), mrClient2)
	require.NoError(t, err)
	assert.Empty(t, all, "the refused request started nothing")
	denied := 0
	for _, e := range f.auditOf(t, mrMSP, workflowFanoutAuditAction) {
		if e.Result == business.AuditResultDenied {
			denied++
			assert.Equal(t, "fanout_in_progress", e.Details["reason"])
			assert.Equal(t, "msp-operator-2", e.UserID)
		}
	}
	assert.Equal(t, 1, denied)
	list, err := workflow.NewRunFanoutStore(f.cs, nil).List(context.Background(), mrMSP, 0)
	require.NoError(t, err)
	require.Len(t, list, 1, "the refused request stored no record")
	assert.Equal(t, got.FanoutID, list[0].ID)

	again := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/patch/fanout", op, fanoutBody(t, mrClient2)))
	assert.Equal(t, workflow.RunFanoutTargetStarted, again.Targets[0].Status)
}

// [REVIEW] Each run gets a deep copy of the inputs and variables: a nested object handed
// to one run is never the object another run holds, so runs that change their values at
// the same time do not race (run with -race).
func TestFanout_EachRunGetsItsOwnNestedValues(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	var writers sync.WaitGroup
	seen := map[string]map[string]interface{}{}
	start := func(ctx context.Context, p *Principal, run manualRun, values map[string]interface{}) (*workflow.WorkflowExecution, error) {
		nested, ok := values["window"].(map[string]interface{})
		require.True(t, ok, "the nested variable reaches the run")
		hosts, ok := nested["hosts"].([]interface{})
		require.True(t, ok)
		seen[run.scope.tenant] = nested
		// The engine gets its own copy, made here before this run's writer starts, so the
		// writers below race only if the handler handed two runs the same nested object.
		raw, err := json.Marshal(values)
		require.NoError(t, err)
		var forEngine map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &forEngine))
		writers.Add(1)
		go func(tenantID string) {
			defer writers.Done()
			for i := 0; i < 200; i++ {
				nested["changed_by"] = tenantID
				hosts[0] = tenantID
			}
		}(run.scope.tenant)
		return f.handler.launchManualRun(ctx, p, run, forEngine)
	}
	body := []byte(`{"tenants":["` + mrClient1 + `","` + mrClient2 + `","` + mrSite + `"],"variables":{"window":{"day":"sat","hosts":["h1","h2"]}}}`)
	out := httptest.NewRecorder()
	f.handler.serveFanout(out, fanoutRequest(t, "patch", op, body), start)
	got := fanoutAccepted(t, out)
	writers.Wait()
	require.Len(t, seen, 3)
	for tenantID, nested := range seen {
		assert.Equal(t, tenantID, nested["changed_by"], "each run's nested object is its own")
		assert.Equal(t, tenantID, nested["hosts"].([]interface{})[0])
		assert.Equal(t, "sat", nested["day"])
	}
	for _, target := range got.Targets {
		f.waitTerminal(t, f.engine, target.TenantID, target.ExecutionID)
	}
}

// [REVIEW] Refusals that start nothing are each audited as a denied workflow.fanout under
// the caller's tenant: a caller that cannot fan out (409 FANOUT_UNAVAILABLE; a root-scoped
// caller's refusal is filed under the root tenant) and inputs invalid for every run (400).
func TestFanout_UnavailableAndInvalidInputRefusalsAreAudited(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	sv, err := workflow.ParseSemanticVersion("1.0.0")
	require.NoError(t, err)
	require.NoError(t, workflow.NewWorkflowStore(f.cs, mrMSP).StoreWorkflow(context.Background(), &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "patch", Version: "1.0.0", Steps: []workflow.Step{delayStep("only", time.Millisecond)},
			Inputs: []workflow.InputSpec{{Name: "ring", Type: workflow.InputTypeEnum, Options: []string{"early", "late"}, Required: true}}},
		SemanticVersion: *sv,
	}))
	callers := append(rootTenantCallers(), rootScopedPrincipal("root-operator-fo"))
	for _, caller := range callers {
		rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", caller, fanoutBody(t, mrClient1))
		require.Equal(t, http.StatusConflict, rec.Code)
	}
	unavailable := f.auditOf(t, testRootTenantID, workflowFanoutAuditAction)
	require.Len(t, unavailable, len(callers))
	ids := []string{}
	for _, e := range unavailable {
		assert.Equal(t, business.AuditResultDenied, e.Result)
		assert.Equal(t, "fanout_unavailable", e.Details["reason"])
		ids = append(ids, e.UserID)
	}
	sort.Strings(ids)
	want := []string{"root-operator-fo", "root-tenant-account", "root-tenant-key"}
	assert.Equal(t, want, ids)

	op := mrOperator("msp-operator", mrMSP)
	rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", op, []byte(`{"tenants":["`+mrClient1+`","`+mrClient2+`"],"inputs":{"ring":"never"}}`))
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	denied := f.auditOf(t, mrMSP, workflowFanoutAuditAction)
	require.Len(t, denied, 1)
	assert.Equal(t, business.AuditResultDenied, denied[0].Result)
	assert.Equal(t, "invalid_inputs", denied[0].Details["reason"])
	assert.Equal(t, []interface{}{mrClient1, mrClient2}, denied[0].Details["requested_tenants"])
	f.noExecutions(t, "refused fan-outs")
}

// [REVIEW] The runs start inside the request, so the fan-out moves its own write deadline
// past the server-wide one: behind the real response wrapper, a fan-out that takes longer
// than the server's write timeout still delivers its 202, where a handler that does not
// move its deadline is cut.
func TestFanout_ResponseOutlastsTheServerWriteTimeout(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)
	const writeTimeout = 300 * time.Millisecond

	slow := func(ctx context.Context, p *Principal, run manualRun, values map[string]interface{}) (*workflow.WorkflowExecution, error) {
		time.Sleep(3 * writeTimeout)
		return f.handler.launchManualRun(ctx, p, run, values)
	}
	router := mux.NewRouter()
	router.Handle("/workflows/{id}/fanout", f.srv.loggingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		template := fanoutRequest(t, "patch", op, nil)
		f.handler.serveFanout(w, r.WithContext(mergeContext(r, template)), slow)
	})))
	router.Handle("/slow", f.srv.loggingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(3 * writeTimeout)
		f.handler.sendJSON(w, http.StatusOK, map[string]string{"ok": "late"})
	})))
	srv := httptest.NewUnstartedServer(router)
	srv.Config.WriteTimeout = writeTimeout
	srv.Start()
	t.Cleanup(srv.Close)
	client := &http.Client{Timeout: 30 * time.Second}

	resp, err := client.Get(srv.URL + "/slow")
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	require.Error(t, err, "a handler that does not move its deadline is cut by the write timeout")

	resp, err = client.Post(srv.URL+"/workflows/patch/fanout", "application/json", bytes.NewReader(fanoutBody(t, mrClient1, mrClient2)))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "the fan-out's answer is delivered")
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(raw))
	var got fanoutStartResponse
	require.NoError(t, json.Unmarshal(raw, &got))
	assert.Equal(t, []string{mrClient1, mrClient2}, targetTenants(got.Targets))
	for _, target := range got.Targets {
		f.waitTerminal(t, f.engine, target.TenantID, target.ExecutionID)
	}
}

// mergeContext is r's context carrying the principal, tenant scope and route variables of
// template (a request built by requestAsPrincipal), so a request that arrives over a real
// connection is served as that principal.
func mergeContext(r *http.Request, template *http.Request) context.Context {
	ctx := r.Context()
	for _, key := range []interface{}{principalContextKey, ctxkeys.TenantID, ctxkeys.TenantScopeKey} {
		ctx = context.WithValue(ctx, key, template.Context().Value(key))
	}
	return mux.SetURLVars(r.WithContext(ctx), mux.Vars(template)).Context()
}

// [REVIEW] The path segment "fanouts" is reserved for reads: a workflow named "fanouts"
// can still be created, updated, run and deleted, but GET /workflows/fanouts lists
// fan-outs and GET /workflows/fanouts/<x> (also /workflows/fanouts/executions) reads a
// fan-out record, so neither reaches the workflow.
func TestFanout_WorkflowNamedFanouts(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	op := mrOperator("msp-operator", mrMSP)

	rec := f.do(t, http.MethodPost, "/workflows", op, minimalWorkflowBody("fanouts"))
	require.Equal(t, http.StatusCreated, rec.Code, "create does not refuse the name: %s", rec.Body.String())
	rec = f.do(t, http.MethodGet, "/workflows/fanouts", op, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, map[string]interface{}{"fanouts": []interface{}{}, "count": float64(0)}, decodeMap(t, rec), "GET lists fan-outs, not the workflow")
	rec = f.do(t, http.MethodGet, "/workflows/fanouts/executions", op, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, `{"error":"workflow fan-out not found"}`+"\n", rec.Body.String(), "the workflow's execution list is not reachable")

	rec = f.do(t, http.MethodPut, "/workflows/fanouts", op, mustMarshal(CreateWorkflowRequest{
		Version: "1.1.0", Steps: []workflow.Step{delayStep("only", time.Millisecond)},
	}))
	require.Equal(t, http.StatusOK, rec.Code, "update reaches the workflow: %s", rec.Body.String())
	id := f.executeOK(t, "/workflows/fanouts/execute", op)
	ex := f.waitTerminal(t, f.engine, mrMSP, id)
	assert.Equal(t, "fanouts", ex.WorkflowName, "execute reaches the workflow")
	rec = f.do(t, http.MethodGet, "/workflows/fanouts/executions/"+id, op, nil)
	assert.Equal(t, http.StatusOK, rec.Code, "an execution of it is read by ID: %s", rec.Body.String())
	rec = f.do(t, http.MethodDelete, "/workflows/fanouts", op, nil)
	require.Equal(t, http.StatusOK, rec.Code, "delete reaches the workflow: %s", rec.Body.String())
	assert.False(t, f.held(t, mrMSP, "fanouts"))
}

// blockingWriter is a response writer whose body Write blocks until release is closed: a
// client that stops reading the 202.
type blockingWriter struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.writing) })
	<-b.release
	return b.ResponseRecorder.Write(p)
}

// [REVIEW] The per-tenant guard is released once the starts are done and the record is
// stored, before the response is written: a client that stalls on reading its 202 does not
// hold its colleagues off with FANOUT_IN_PROGRESS.
func TestFanout_GuardReleasedBeforeTheResponseIsWritten(t *testing.T) {
	t.Parallel()
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	stalled := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), writing: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.handler.serveFanout(stalled, fanoutRequest(t, "patch", mrOperator("msp-operator", mrMSP), fanoutBody(t, mrClient1)), f.handler.launchManualRun)
	}()
	<-stalled.writing
	rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", mrOperator("msp-operator-2", mrMSP), fanoutBody(t, mrClient2))
	assert.Equal(t, http.StatusAccepted, rec.Code, "the stalled response holds no guard: %s", rec.Body.String())
	close(stalled.release)
	<-done
	assert.Equal(t, http.StatusAccepted, stalled.Code)
}

// [REVIEW] The denied workflow.fanout audit is bounded: at most 50 requested values, each
// cut to 128 bytes on a rune boundary and marked, plus requested_count.
func TestFanout_DeniedAuditIsBounded(t *testing.T) {
	f := newFanoutFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	values := make([]string, 0, workflow.MaxRunFanoutTargets)
	for i := 0; i < workflow.MaxRunFanoutTargets; i++ {
		values = append(values, fmt.Sprintf("%03d", i)+strings.Repeat("é", 511)) // 1025 bytes each
	}
	rec := f.do(t, http.MethodPost, "/workflows/patch/fanout", mrOperator("msp-operator", mrMSP), fanoutBody(t, values...))
	require.Equal(t, http.StatusNotFound, rec.Code)
	denied := f.auditOf(t, mrMSP, workflowFanoutAuditAction)
	require.Len(t, denied, 1)
	requested, _ := denied[0].Details["requested_tenants"].([]interface{})
	assert.Len(t, requested, maxFanoutAuditRequested)
	assert.Equal(t, workflow.MaxRunFanoutTargets, numberOf(denied[0].Details["requested_count"]))
	for _, v := range requested {
		s, _ := v.(string)
		assert.LessOrEqual(t, len(s), maxFanoutAuditValueBytes)
		assert.True(t, utf8.ValidString(s), "cut on a rune boundary")
		assert.True(t, strings.HasSuffix(s, fanoutAuditTruncatedMark), "truncation is marked")
	}
	raw, err := json.Marshal(denied[0].Details)
	require.NoError(t, err)
	assert.Less(t, len(raw), 8*1024, "the details of one refused request stay small")
}
