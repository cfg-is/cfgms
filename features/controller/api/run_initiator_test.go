// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"net/http"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestRunInitiatorFor_NamesTheChannel proves a run's record names what started it: a
// workflow a script run starts through the steward relay is recorded as a relay start,
// never as a person (Epic #6900), so its finished audit event is not a human's.
func TestRunInitiatorFor_NamesTheChannel(t *testing.T) {
	for _, tc := range []struct {
		name    string
		channel AuthChannel
		want    workflow.RunInitiatorKind
	}{
		{"relay principal", AuthChannelRelay, workflow.RunInitiatorRelay},
		{"api key", AuthChannelAPIKey, workflow.RunInitiatorAPIKey},
		{"cfg session", AuthChannelCfgBearer, workflow.RunInitiatorUser},
		{"web session", AuthChannelWebCookie, workflow.RunInitiatorUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runInitiatorFor(&Principal{Channel: tc.channel, ID: "p-1"})
			assert.Equal(t, workflow.RunInitiator{Kind: tc.want, ID: "p-1"}, got)
		})
	}
}

// TestRunFinishedAudit_RelayStartIsNotAHuman proves the finished audit event of a
// workflow a script run started through the relay names the relay principal as a
// machine, not a person.
func TestRunFinishedAudit_RelayStartIsNotAHuman(t *testing.T) {
	srv := setupTestServer(t)
	am := srv.auditManager
	require.NotNil(t, am)
	relay := &Principal{Channel: AuthChannelRelay, ID: "relay:dev-a:exec-1", TenantID: "msp-a"}

	RunFinishedAuditHook(am, logging.NewNoopLogger())(workflow.FinishedRun{
		TenantID: "msp-a", ExecutionID: "exec-relay-1", WorkflowName: "wf-1",
		Status: workflow.StatusCompleted,
		Record: workflow.RunRecord{StartedBy: runInitiatorFor(relay), Authority: workflow.RunAuthorityCaller, Version: "1.0.0"},
	})

	var finished *business.AuditEntry
	require.Eventually(t, func() bool {
		if !assert.NoError(t, am.Flush(context.Background())) {
			return false
		}
		entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "msp-a"})
		if !assert.NoError(t, err) {
			return false
		}
		for _, e := range entries {
			if e.Action == workflowRunFinishedAuditAction && e.Details["execution_id"] == "exec-relay-1" {
				finished = e
			}
		}
		return finished != nil
	}, 10*time.Second, 20*time.Millisecond)
	assert.Equal(t, business.AuditUserTypeAPI, finished.UserType)
	assert.Equal(t, relay.ID, finished.UserID)
	assert.Equal(t, string(workflow.RunInitiatorRelay), finished.Details["started_by_kind"])
}

// relayRunner is a relay principal of tenant mrMSP that serves the grant of a run
// started by the person account username, as the relay handler builds it.
func (f *manualRunFixture) relayRunner(t *testing.T, username string) (*Principal, string) {
	t.Helper()
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{
		Username: username, TenantID: mrMSP, Permissions: []string{"workflow:execute"},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id := testAccountID(t, f.srv, username)
	return &Principal{
		Channel: AuthChannelRelay, ID: "relay:dev-1:exec-1", Name: "relay-script:dev-1", Assurance: session.AssuranceMachine,
		TenantID: mrMSP, Permissions: []string{"workflow:execute"},
		RunOrigin: &business.RunOrigin{Kind: business.RunOriginPerson, ID: id, StartedAt: time.Now().Add(-time.Minute).UTC()},
	}, id
}

// A workflow a script starts through the relay is recorded as a relay start and
// carries the origin of the run whose grant the script holds, StartedAt included.
func TestRelayStartedWorkflow_RecordsTheRelayAndTheParentOrigin(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.srv.SetPrivilegeStore(f.cs)
	f.engine.SetRunOriginCheck(f.srv.RunOriginLive)
	f.store(t, mrMSP, "child", "1.0.0")
	relay, accountID := f.relayRunner(t, "relay-parent")
	parent := *relay.RunOrigin

	id := f.executeOK(t, "/workflows/child/execute", relay)
	ex := f.waitTerminal(t, f.engine, mrMSP, id)
	assert.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)
	require.NotNil(t, ex.Record)
	assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorRelay, ID: relay.ID}, ex.Record.StartedBy)
	require.NotNil(t, ex.Record.Origin, "the child run is re-checked against the parent's origin")
	assert.Equal(t, parent, *ex.Record.Origin)
	assert.Equal(t, accountID, ex.Record.Origin.ID)

	rec := f.do(t, http.MethodGet, "/workflows/child/executions/"+id, relay, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	started, _ := decodeMap(t, rec)["run_record"].(map[string]interface{})["started_by"].(map[string]interface{})
	assert.Equal(t, "relay", started["kind"])
}

// The parent run's origin is revoked while the child runs: its next step does not
// run.
func TestRelayStartedWorkflow_StopsWhenTheParentOriginIsRevoked(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.srv.SetPrivilegeStore(f.cs)
	f.engine.SetRunOriginCheck(f.srv.RunOriginLive)
	f.store(t, mrMSP, "child", "1.0.0", delayStep("first", 500*time.Millisecond), delayStep("second", time.Millisecond))
	relay, _ := f.relayRunner(t, "relay-revoked")

	id := f.executeOK(t, "/workflows/child/execute", relay)
	acct, err := f.srv.getAccount(context.Background(), "relay-revoked")
	require.NoError(t, err)
	acct.Disabled = true
	require.NoError(t, f.srv.persistAccount(context.Background(), acct, "test-mutator"))
	f.srv.cacheAccount(acct)

	ex := f.waitTerminal(t, f.engine, mrMSP, id)
	assert.Equal(t, workflow.StatusCancelled, ex.Status, ex.Error)
	second, ok := ex.GetStepResult("s1")
	assert.False(t, ok && second.Status == workflow.StatusCompleted, "the next step did not run")
}

// A relay principal without an origin, or with a nested one, is an origin that is not
// known: the run fails closed.
func TestRelayOrigin_FailsClosedWithoutAKnownOrigin(t *testing.T) {
	none := &Principal{Channel: AuthChannelRelay, ID: "relay:d:e"}
	assert.Equal(t, &business.RunOrigin{Kind: business.RunOriginPerson}, manualRunOrigin(none, "t", time.Now()))

	nested := &Principal{Channel: AuthChannelRelay, ID: "relay:d:e", RunOrigin: &business.RunOrigin{
		Kind: business.RunOriginTrigger, ID: "t-1", By: &business.RunOrigin{Kind: business.RunOriginPerson, ID: "p-1"}}}
	copied := cloneRunOrigin(nested.RunOrigin)
	assert.Equal(t, nested.RunOrigin, copied)
	assert.NotSame(t, nested.RunOrigin, copied)
	assert.NotSame(t, nested.RunOrigin.By, copied.By, "the nested origin is copied too, never shared")
	assert.Equal(t, &business.RunOrigin{Kind: business.RunOriginPerson}, runNowByOrigin(nested, &trigger.Trigger{Owner: "alice"}))

	plain := &Principal{Channel: AuthChannelRelay, ID: "relay:d:e", RunOrigin: &business.RunOrigin{Kind: business.RunOriginPerson, ID: "p-1"}}
	got := manualRunOrigin(plain, "t", time.Now())
	require.NotNil(t, got)
	assert.Equal(t, "p-1", got.ID)
	assert.NotSame(t, plain.RunOrigin, got, "a copy, never shared")

	gotNested := manualRunOrigin(nested, "t", time.Now())
	require.NotNil(t, gotNested)
	require.NotNil(t, gotNested.By)
	assert.NotSame(t, nested.RunOrigin.By, gotNested.By, "the copy's By is not the source's By")
}
