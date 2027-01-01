// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// An approval renewed after its approver's set-up was revoked now counts. A stored
// approval that no longer counts (approvalStands, the decision the run check makes) is
// replaced by a fresh approval of a person whose own approval counts; one that still
// counts is kept, and the answer names it. Scripts and workflows share the one store step
// (storeTappedApproval, ContentApprovalStore.StoreApprovalIfUnchanged). These tests drive the real
// approve handlers, the real account and set-up revocation records and the real run
// paths over the real durable stores.

// approverAccount creates an account of tenantID through the real account route and
// returns a person principal bound to it, as a web session of that person is.
func approverAccount(t *testing.T, srv *Server, username, tenantID string) *Principal {
	t.Helper()
	rec := postAccount(t, srv, testAdminPrincipal(), AccountRequest{Username: username, TenantID: tenantID,
		Permissions: []string{"content-approval:approve"}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	return &Principal{ID: testAccountID(t, srv, username), Name: username, Channel: AuthChannelWebCookie,
		Assurance: session.AssuranceStrong, TenantID: tenantID, AccountBound: true,
		Permissions: []string{"content-approval:approve"}}
}

// approveScriptAs serves the script approve handler as p for version of the fixture
// script with hash.
func approveScriptAs(srv *Server, p *Principal, version, hash string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(ApproveScriptRequest{ScriptID: rwScriptID, Version: version, ApprovalHash: hash})
	req := withPrincipal(httptest.NewRequest(http.MethodPost, approvalsPath, bytes.NewReader(body)), p)
	rec := httptest.NewRecorder()
	srv.handleApproveScript(rec, req)
	return rec
}

// approveWorkflowAs serves the workflow approve handler as p for vw held by owner.
func approveWorkflowAs(t *testing.T, srv *Server, p *Principal, owner string, vw *workflow.VersionedWorkflow) *httptest.ResponseRecorder {
	t.Helper()
	_, hash := workflowApprovalHashOf(owner, vw)
	body, err := json.Marshal(ApproveWorkflowRequest{WorkflowID: vw.Name, Version: vw.SemanticVersion.String(), ApprovalHash: hash})
	require.NoError(t, err)
	req := withPrincipal(httptest.NewRequest(http.MethodPost, workflowApprovalsPath, bytes.NewReader(body)), p)
	rec := httptest.NewRecorder()
	srv.handleApproveWorkflow(rec, req)
	return rec
}

func scriptApproveAnswer(t *testing.T, rec *httptest.ResponseRecorder) ScriptApprovalEntry {
	t.Helper()
	return dataOf[ScriptApprovalEntry](t, rec)
}

// approveEvents returns the content_approval.approve audit events of tenantID once there
// are want of them.
func approveEvents(t *testing.T, srv *Server, tenantID string, want int) []*business.AuditEntry {
	t.Helper()
	var got []*business.AuditEntry
	require.Eventually(t, func() bool {
		entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
		if err != nil {
			return false
		}
		got = got[:0]
		for _, e := range entries {
			if e.Action == auditActionContentApprovalApprove {
				got = append(got, e)
			}
		}
		return len(got) >= want
	}, 5*time.Second, 10*time.Millisecond)
	require.Len(t, got, want)
	return got
}

// approveEventBy is the approve event events holds of actor.
func approveEventBy(t *testing.T, events []*business.AuditEntry, actor string) *business.AuditEntry {
	t.Helper()
	for _, e := range events {
		if e.Details["actor"] == actor {
			return e
		}
	}
	require.Failf(t, "no approve event", "actor %s", actor)
	return nil
}

// srgRenewalVersion stores version 1.1.0 of the fixture script in publishTenant as git
// sync does (no person published it) with the header that requests pre-approval, in
// approve mode, and returns its approval hash.
func srgRenewalVersion(t *testing.T, f *srgFixture) string {
	t.Helper()
	f.setMode(t, ApprovalModeApprove)
	f.receive(t, publishTenant, "1.1.0", "#!/bin/bash\n"+srgHeader+"echo probe\n")
	return script.ScriptApprovalHash(publishTenant, f.libraryVersion(t, publishTenant, "1.1.0"))
}

// Script: the approval of a version whose approver's set-up was later revoked no longer
// counts, so the grant's trigger fire is refused. Another person approving the version
// again replaces it: the record names the new approver, the next fire under the grant
// starts and queues, and the audit keeps both approve events, the new one naming the
// approval it replaced.
func TestApproveScript_ApprovalRenewedAfterApproverSetUpRevokedCounts(t *testing.T) {
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	alice := approverAccount(t, f.srv, "renew-alice", publishTenant)

	first := approveScriptAs(f.srv, alice, "1.1.0", hash)
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
	assert.Equal(t, approveOutcomeApproved, scriptApproveAnswer(t, first).Outcome)
	tr := f.created(t, f.body("1.1.0"))
	aliceRecord, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)
	require.NotNil(t, aliceRecord)

	recordRevocation(t, f.srv, alice.ID, "admin", time.Now())
	assert.Equal(t, trigger.FireReasonVersionNotVerified, f.fireRefusedFor(t, tr), "the approval no longer counts")

	renewed := approveScriptAs(f.srv, f.person, "1.1.0", hash)
	require.Equal(t, http.StatusCreated, renewed.Code, renewed.Body.String())
	answer := scriptApproveAnswer(t, renewed)
	assert.Equal(t, approveOutcomeRenewed, answer.Outcome)
	require.NotNil(t, answer.Approval)
	assert.Equal(t, f.person.ID, answer.Approval.ApprovedBy)
	require.NotNil(t, answer.Replaced)
	assert.Equal(t, alice.ID, answer.Replaced.ApprovedBy)
	assert.Equal(t, aliceRecord.ApprovedAt.UTC().Format(time.RFC3339), answer.Replaced.ApprovedAt)

	stored, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, f.person.ID, stored.ApprovedBy, "the record names the new approver")
	assert.Equal(t, answer.Approval.ApprovedAt, stored.ApprovedAt.UTC().Format(time.RFC3339))

	exec, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.NoError(t, err, "the run under the grant starts")
	f.assertGrantQueued(t, exec.ID)

	events := approveEvents(t, f.srv, publishTenant, 2)
	earlier := approveEventBy(t, events, alice.ID)
	assert.NotContains(t, earlier.Details, "replaced_approved_by")
	later := approveEventBy(t, events, f.person.ID)
	assert.Equal(t, alice.ID, later.Details["replaced_approved_by"])
	assert.Equal(t, aliceRecord.ApprovedAt.UTC().Format(time.RFC3339Nano), later.Details["replaced_approved_at"])
}

// Workflow: the same approve step. The run check counts a workflow approval while it is
// stored, whoever made it (evaluateWorkflowApprove), so a revocation of what its approver
// set up does not stop it counting: the grant run starts, a second person's approval
// keeps it, and the answer names the stored approver.
func TestApproveWorkflow_ApprovalAfterApproverSetUpRevokedStillCountsAndIsKept(t *testing.T) {
	f := newWorkflowRunFixture(t)
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	vw := f.putWorkflow(t, runMSP, versionedWorkflow(t, "renew-wf", "1.0.0", nil, delayStep("renew-step", time.Millisecond)))
	alice := approverAccount(t, f.srv, "renew-wf-alice", runMSP)
	bob := approverAccount(t, f.srv, "renew-wf-bob", runMSP)

	first := approveWorkflowAs(t, f.srv, alice, runMSP, vw)
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
	recordRevocation(t, f.srv, alice.ID, "admin", time.Now())
	runID := f.beginOK(t, f.cred, runClient1, "ticket-renew")
	f.startOK(t, runID, "renew-wf", "1.0.0", nil)

	second := approveWorkflowAs(t, f.srv, bob, runMSP, vw)
	require.Equal(t, http.StatusOK, second.Code, second.Body.String())
	answer := dataOf[WorkflowApprovalEntry](t, second)
	assert.Equal(t, approveOutcomeAlreadyApproved, answer.Outcome)
	require.NotNil(t, answer.Approval)
	assert.Equal(t, alice.ID, answer.Approval.ApprovedBy, "the answer names the stored approver")
	assert.Nil(t, answer.Replaced)
	_, hash := workflowApprovalHashOf(runMSP, vw)
	stored, err := f.approvals.GetApproval(context.Background(), runMSP, LibraryKindWorkflow, "renew-wf", "1.0.0", hash)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, alice.ID, stored.ApprovedBy)
	f.startOK(t, runID, "renew-wf", "1.0.0", nil)
	approveEvents(t, f.srv, runMSP, 1)
}

// A stored script approval that still counts is never replaced by a second approver: the
// record is unchanged, the answer (200, already_approved) names the stored approver and
// time, and no approve event is recorded for the approval that was not stored.
func TestApproveScript_StandingApprovalIsKeptAndNamed(t *testing.T) {
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	alice := approverAccount(t, f.srv, "keep-alice", publishTenant)
	bob := approverAccount(t, f.srv, "keep-bob", publishTenant)

	require.Equal(t, http.StatusCreated, approveScriptAs(f.srv, alice, "1.1.0", hash).Code)
	before, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)
	require.NotNil(t, before)

	rec := approveScriptAs(f.srv, bob, "1.1.0", hash)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	answer := scriptApproveAnswer(t, rec)
	assert.Equal(t, approveOutcomeAlreadyApproved, answer.Outcome)
	require.NotNil(t, answer.Approval)
	assert.Equal(t, alice.ID, answer.Approval.ApprovedBy)
	assert.Equal(t, before.ApprovedAt.UTC().Format(time.RFC3339), answer.Approval.ApprovedAt)
	assert.Nil(t, answer.Replaced)

	after, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the record is unchanged")
	approveEvents(t, f.srv, publishTenant, 1)
}

// Approvals by several people at the same time end in one stored record that counts: one
// answer stores it, every other answer names it as already approved.
func TestApproveScript_ConcurrentApprovalsLeaveOneStandingRecord(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	const n = 6
	approvers := make([]*Principal, n)
	for i := range approvers {
		approvers[i] = approverAccount(t, f.srv, fmt.Sprintf("race-approver-%d", i), publishTenant)
	}

	start := make(chan struct{})
	var ready, done sync.WaitGroup
	answers := make([]*httptest.ResponseRecorder, n)
	for i, p := range approvers {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			answers[i] = approveScriptAs(f.srv, p, "1.1.0", hash)
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()

	list, err := f.approvals.ListApprovals(context.Background(), publishTenant, LibraryKindScript)
	require.NoError(t, err)
	require.Len(t, list, 1, "one stored record")
	stored := list[0]
	stands, err := f.srv.approvalStands(context.Background(), stored)
	require.NoError(t, err)
	assert.True(t, stands, "the stored record counts")

	approved := 0
	for i, rec := range answers {
		answer := scriptApproveAnswer(t, rec)
		require.NotNil(t, answer.Approval, "answer %d", i)
		assert.Equal(t, stored.ApprovedBy, answer.Approval.ApprovedBy, "every answer names the stored approver")
		switch answer.Outcome {
		case approveOutcomeApproved:
			approved++
			assert.Equal(t, http.StatusCreated, rec.Code)
		case approveOutcomeAlreadyApproved:
			assert.Equal(t, http.StatusOK, rec.Code)
		default:
			t.Errorf("answer %d: unexpected outcome %q", i, answer.Outcome)
		}
	}
	assert.Equal(t, 1, approved, "exactly one approval was stored")
	// Each request that decided to write wrote its approve event first; each of those
	// whose write lost to the stored one followed it with approve_not_stored.
	written := len(approveEventsNow(t, f.srv, publishTenant))
	notStored := len(auditEventsNow(t, f.srv, publishTenant, auditActionContentApprovalNotStored))
	assert.Equal(t, 1, written-notStored, "one approve event is not followed by approve_not_stored: the stored one")
}

// listScriptApprovalAs serves the script approval list as p and returns the entry of the
// fixture script at version.
func listScriptApprovalAs(t *testing.T, srv *Server, p *Principal, version string) ScriptApprovalEntry {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.handleListScriptApprovals(rec, withPrincipal(httptest.NewRequest(http.MethodGet, approvalsPath, nil), p))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	for _, e := range dataOf[ScriptApprovalListResponse](t, rec).Scripts {
		if e.ScriptID == rwScriptID && e.Version == version {
			return e
		}
	}
	require.Failf(t, "not listed", "version %s", version)
	return ScriptApprovalEntry{}
}

// The approval list says, from the controller's approvalStands rule, when a stored
// script approval no longer counts as a person's tap for run now, in one sentence that
// names no account state; another person approving the version again renews it and
// the list shows it counting, with the new approver. A version with no approval carries
// no counts field.
func TestListScriptApprovals_SaysWhenAnApprovalNoLongerCounts(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	alice := approverAccount(t, f.srv, "list-alice", publishTenant)

	pending := listScriptApprovalAs(t, f.srv, f.person, "1.1.0")
	assert.Equal(t, ScriptApprovalPending, pending.State)
	assert.Nil(t, pending.CountsForRunNow, "no approval, nothing to count")

	require.Equal(t, http.StatusCreated, approveScriptAs(f.srv, alice, "1.1.0", hash).Code)
	counting := listScriptApprovalAs(t, f.srv, f.person, "1.1.0")
	require.NotNil(t, counting.CountsForRunNow)
	assert.True(t, *counting.CountsForRunNow)
	assert.Empty(t, counting.RunNowReason)

	recordRevocation(t, f.srv, alice.ID, "admin", time.Now())
	lapsed := listScriptApprovalAs(t, f.srv, f.person, "1.1.0")
	assert.Equal(t, ScriptApprovalApproved, lapsed.State, "the record is still stored")
	require.NotNil(t, lapsed.CountsForRunNow)
	assert.False(t, *lapsed.CountsForRunNow)
	assert.Equal(t, "its approver's tap no longer counts", lapsed.RunNowReason)
	require.NotNil(t, lapsed.Approval)
	assert.Equal(t, alice.ID, lapsed.Approval.ApprovedBy)

	require.Equal(t, http.StatusCreated, approveScriptAs(f.srv, f.person, "1.1.0", hash).Code)
	renewed := listScriptApprovalAs(t, f.srv, f.person, "1.1.0")
	require.NotNil(t, renewed.CountsForRunNow)
	assert.True(t, *renewed.CountsForRunNow)
	assert.Equal(t, f.person.ID, renewed.Approval.ApprovedBy)

	// A set-up revocation record that cannot be read is shown as not counting.
	recordRevocation(t, f.srv, f.person.ID, "admin", time.Now())
	f.srv.secretStore = &unreadableSetUpRevocations{SecretStore: f.srv.secretStore}
	unknown := listScriptApprovalAs(t, f.srv, f.person, "1.1.0")
	require.NotNil(t, unknown.CountsForRunNow)
	assert.False(t, *unknown.CountsForRunNow)
	assert.Equal(t, "whether its approver's tap counts could not be decided", unknown.RunNowReason)
}
