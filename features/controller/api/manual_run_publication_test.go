// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A person's manual run of a version that carries a Publication verifies it at the start,
// also when the workflow has no script step (Epic #6490): "verified" means the same for
// a manual run, a trigger fire and a grant run. These tests use the real server, config
// store, engine, execution store and audit manager, and versions published through the
// real publish ceremony with a synthetic authenticator (shareFixture).

// mutateSharePublisher changes the stored account of tenantID's publisher.
func (f *shareFixture) mutateSharePublisher(t *testing.T, tenantID string, fn func(*account)) {
	t.Helper()
	acct, err := f.srv.getAccount(context.Background(), f.publisher(t, tenantID).username)
	require.NoError(t, err)
	fn(acct)
	require.NoError(t, f.srv.persistAccount(context.Background(), acct, "test-mutator"))
	f.srv.cacheAccount(acct)
}

// publishedReport stores report@1.0.0 in the MSP tenant with one delay step and no
// script step, and publishes it.
func (f *shareFixture) publishedReport(t *testing.T) {
	t.Helper()
	f.store(t, mrMSP, "report", "1.0.0", delayStep("report-step", time.Millisecond))
	f.publish(t, mrMSP, "report", "1.0.0")
}

// executionsIn counts the executions stored under tenantID.
func (f *shareFixture) executionsIn(t *testing.T, tenantID string) int {
	t.Helper()
	all, err := f.engine.ListExecutions(context.Background(), tenantID)
	require.NoError(t, err)
	return len(all)
}

// manualRunCase is one way a person starts the MSP's report: in the MSP tenant itself by a
// technician who may only run workflows, or by an MSP operator in a client tenant.
type manualRunCase struct {
	caller    *Principal
	path      string
	runTenant string
}

func manualRunCases() map[string]manualRunCase {
	return map[string]manualRunCase{
		"own tenant, run permission only": {caller: shareClient("tech", mrMSP), path: "/workflows/report/execute", runTenant: mrMSP},
		"targeted client tenant":          {caller: mrOperator("op", mrMSP), path: "/workflows/report/execute?tenant=" + mrClient1, runTenant: mrClient1},
	}
}

// TestManualRun_PublicationThatNoLongerVerifiesIsRefused: a version with no script step
// whose publication stops verifying (what its signer set up revoked, its signing passkey
// removed, its content changed under the publication) is refused before anything starts,
// with 409 WORKFLOW_PUBLICATION_NOT_VERIFIED and a denied workflow.run under the run
// tenant naming version_not_verified.
func TestManualRun_PublicationThatNoLongerVerifiesIsRefused(t *testing.T) {
	t.Parallel()
	breaks := map[string]func(t *testing.T, f *shareFixture){
		"signer's set-up revoked": func(t *testing.T, f *shareFixture) {
			revokeSetUpOf(t, f.srv, f.publisher(t, mrMSP).username)
		},
		"signer's passkey removed": func(t *testing.T, f *shareFixture) {
			f.mutateSharePublisher(t, mrMSP, func(a *account) { a.Credentials = nil })
		},
		"content changed under the publication": func(t *testing.T, f *shareFixture) {
			ws := workflow.NewWorkflowStore(f.cs, mrMSP)
			vw, err := ws.GetWorkflow(context.Background(), "report", workflow.SemanticVersion{Major: 1})
			require.NoError(t, err)
			require.NotNil(t, vw.Publication)
			vw.Steps = []workflow.Step{delayStep("swapped", time.Millisecond)}
			require.NoError(t, ws.StoreWorkflow(context.Background(), vw))
		},
	}
	for breakName, breakIt := range breaks {
		for runName, rc := range manualRunCases() {
			t.Run(breakName+"/"+runName, func(t *testing.T) {
				f := newShareFixture(t)
				f.publishedReport(t)
				before := f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
				require.Equal(t, workflow.StatusCompleted, before.GetStatus(), "precondition: the published version runs")
				started := f.executionsIn(t, rc.runTenant)

				breakIt(t, f)
				rec := f.do(t, http.MethodPost, rc.path, rc.caller, []byte("{}"))
				require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
				assert.Equal(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"])
				assert.Equal(t, started, f.executionsIn(t, rc.runTenant), "nothing started")

				runs := f.runAudit(t, rc.runTenant)
				require.NotEmpty(t, runs)
				var denied []*business.AuditEntry
				for _, e := range runs {
					if e.Result == business.AuditResultDenied {
						denied = append(denied, e)
					}
				}
				require.Len(t, denied, 1)
				assert.Equal(t, rc.caller.ID, denied[0].UserID)
				assert.Equal(t, trigger.FireReasonVersionNotVerified, denied[0].Details["reason"])
				assert.Equal(t, "1.0.0", denied[0].Details["workflow_version"])
			})
		}
	}
}

// TestManualRun_PublisherAccessChangeKeepsTheVersionRunnable: the publisher disabled and
// without workflow:publish leaves a published version with no script step runnable by
// hand; revoking what the publisher set up refuses the next manual run; a later version
// stored without a publication (a person runs it with their own tap) still runs, as an
// unpublished version always has.
func TestManualRun_PublisherAccessChangeKeepsTheVersionRunnable(t *testing.T) {
	t.Parallel()
	for runName, rc := range manualRunCases() {
		t.Run(runName, func(t *testing.T) {
			f := newShareFixture(t)
			f.publishedReport(t)
			f.mutateSharePublisher(t, mrMSP, func(a *account) { a.Disabled, a.Permissions = true, nil })

			ex := f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
			assert.Equal(t, workflow.StatusCompleted, ex.GetStatus(), "an access change does not stop the version")

			revokeSetUpOf(t, f.srv, f.publisher(t, mrMSP).username)
			rec := f.do(t, http.MethodPost, rc.path, rc.caller, []byte("{}"))
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, errCodePublicationNotVerified, decodeMap(t, rec)["code"])

			f.store(t, mrMSP, "report", "1.1.0", delayStep("draft-step", time.Millisecond))
			ex = f.waitTerminal(t, f.engine, rc.runTenant, f.executeOK(t, rc.path, rc.caller))
			assert.Equal(t, workflow.StatusCompleted, ex.GetStatus(), "an unpublished version still runs by hand")
			require.NotNil(t, ex.Record)
			assert.Equal(t, "1.1.0", ex.Record.Version)
		})
	}
}

// TestManualStartRefusal_SharedAndOwnVersionAnswerApart: version_not_verified answers
// SHARED_VERSION_NOT_VERIFIED for a run through a share and WORKFLOW_PUBLICATION_NOT_VERIFIED
// for a version of the caller's chain; both are 409.
func TestManualStartRefusal_SharedAndOwnVersionAnswerApart(t *testing.T) {
	status, body := manualStartRefusal(&runStartRefusedError{reason: trigger.FireReasonVersionNotVerified, shared: true})
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, errCodeSharedVersionNotVerified, body["code"])

	status, body = manualStartRefusal(&runStartRefusedError{reason: trigger.FireReasonVersionNotVerified})
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, errCodePublicationNotVerified, body["code"])
}

// TestFanout_PublicationThatNoLongerVerifiesRefusesEveryTarget: a fan-out of a version
// with no script step whose signer's set-up was revoked starts no run: each target is
// refused (start_refused) by the start check, with no execution, and each target tenant
// records a denied workflow.run naming version_not_verified.
func TestFanout_PublicationThatNoLongerVerifiesRefusesEveryTarget(t *testing.T) {
	t.Parallel()
	f := newShareFixture(t)
	f.publishedReport(t)
	op := mrOperator("op", mrMSP)
	revokeSetUpOf(t, f.srv, f.publisher(t, mrMSP).username)

	got := fanoutAccepted(t, f.do(t, http.MethodPost, "/workflows/report/fanout", op, fanoutBody(t, mrClient1, mrClient2)))
	require.Len(t, got.Targets, 2)
	for _, target := range got.Targets {
		assert.Equal(t, workflow.RunFanoutTargetRefused, target.Status, target.TenantID)
		assert.Equal(t, fanoutReasonStartRefused, target.Reason, target.TenantID)
		assert.Empty(t, target.ExecutionID, "the start check refused it before the engine")
		assert.Zero(t, f.executionsIn(t, target.TenantID), "nothing started in %s", target.TenantID)

		runs := f.runAudit(t, target.TenantID)
		require.Len(t, runs, 1, target.TenantID)
		assert.Equal(t, business.AuditResultDenied, runs[0].Result)
		assert.Equal(t, trigger.FireReasonVersionNotVerified, runs[0].Details["reason"])
		assert.Equal(t, got.FanoutID, runs[0].Details["fanout_id"])
	}
}
