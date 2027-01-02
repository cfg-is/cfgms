// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// fireScoped runs the trigger now as caller and returns the refusal reason ("" when a
// run started) and the trigger as stored after the fire.
func (f *triggerFireFixture) fireScoped(t *testing.T, caller *Principal, id string, data map[string]interface{}) (string, *trigger.Trigger) {
	t.Helper()
	_, err := f.mgr.ExecuteTrigger(ctxFor(caller, tsMSPA), id, data)
	reason := trigger.FireRefusalReason(err)
	if reason == "" {
		require.NoError(t, err)
	}
	return reason, f.stored(t, caller, id)
}

// executionTenant reads execution id in tenant and returns its tenant.
func (f *triggerFireFixture) executionTenant(t *testing.T, tenantID, id string) string {
	t.Helper()
	exec, err := f.engine.GetExecution(context.Background(), tenantID, id)
	require.NoError(t, err)
	return exec.TenantID
}

// addClient creates an active client tenant under parent. Its ID must have the form that
// assertNamesNoOtherClient looks for.
func (f *triggerSetupFixture) addClient(t *testing.T, id, parent string) {
	t.Helper()
	require.Equal(t, id, fixtureClientID.FindString(id), "the ID of a client tenant of the fixture")
	if _, err := f.server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: id, ParentID: parent}); err != nil && !errors.Is(err, tenant.ErrTenantExists) {
		require.NoError(t, err)
	}
}

// reparent moves tenant id under parent through the tenant store (the manager offers no
// move), as a data repair would.
func (f *triggerSetupFixture) reparent(t *testing.T, id, parent string) {
	t.Helper()
	v, ok := testTenantStores.Load(f.server.tenantManager)
	require.True(t, ok)
	data, err := f.server.tenantManager.GetTenant(context.Background(), id)
	require.NoError(t, err)
	moved := *data
	moved.ParentID = parent
	require.NoError(t, v.(tenant.Store).UpdateTenant(context.Background(), &moved))
}

// moveAccount moves username's account record to tenantID.
func (f *triggerSetupFixture) moveAccount(t *testing.T, username, tenantID string) {
	t.Helper()
	ctx := context.Background()
	acct, err := f.server.getAccount(ctx, username)
	require.NoError(t, err)
	require.NoError(t, f.server.secretStore.DeleteSecret(ctx, accountStorageTenant(acct.TenantID)+"/"+accountStoreKey(username)))
	acct.TenantID = tenantID
	acct.Version = 0
	require.NoError(t, f.server.persistAccount(ctx, acct, "test-mover"))
	f.server.cacheAccount(acct)
}

func dropped(last *trigger.FireRecord) map[string]string {
	out := map[string]string{}
	for _, d := range last.Dropped {
		out[d.Tenant] = d.Reason
	}
	return out
}

// TestTriggerScopeFire_Clients: clients runs in every active direct child, never in the
// trigger's own tenant, drops a suspended client and includes a client added later.
func TestTriggerScopeFire_Clients(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.addSuspendedClient3(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("cl", "1.0.0", clientsScope())))

	reason, got := f.fireScoped(t, alice, "cl", nil)
	require.Empty(t, reason)
	last := got.LastFire
	assert.Equal(t, []string{scClient1, scClient2}, last.Targets, "not msp-a itself, not suspended client-3")
	assert.Equal(t, map[string]string{scClient3: trigger.FireReasonTenantUnavailable}, dropped(last))
	require.Len(t, last.ExecutionIDs, 2)
	assert.Equal(t, scClient1, f.executionTenant(t, scClient1, last.ExecutionIDs[0]))
	assert.Equal(t, scClient2, f.executionTenant(t, scClient2, last.ExecutionIDs[1]))

	f.addClient(t, "ts-client-1d", tsMSPA)
	reason, got = f.fireScoped(t, alice, "cl", nil)
	require.Empty(t, reason)
	assert.Equal(t, []string{scClient1, scClient2, "ts-client-1d"}, got.LastFire.Targets, "a client added after set-up runs at the next fire")
}

// TestTriggerScopeFire_OwnerReachShrinks: the owner's own reach shrinking (the account
// moved to another tenant) drops no tenant of the scope and never stops the trigger.
func TestTriggerScopeFire_OwnerReachShrinks(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("reach", "1.0.0", tenantsScope(scClient1, scClient2))))

	// The owner's account moves below the trigger's tenant, then out of it: a person's
	// access change keeps the trigger running in every tenant of its scope.
	f.moveAccount(t, "ts-alice", scClient1)
	reason, got := f.fireScoped(t, alice, "reach", nil)
	require.Empty(t, reason)
	assert.ElementsMatch(t, []string{scClient1, scClient2}, got.LastFire.Targets)
	assert.Empty(t, got.LastFire.Dropped)
	assert.Nil(t, got.Stopped)

	f.moveAccount(t, "ts-alice", scClient9)
	reason, got = f.fireScoped(t, alice, "reach", nil)
	require.Empty(t, reason)
	assert.ElementsMatch(t, []string{scClient1, scClient2}, got.LastFire.Targets)
	assert.Nil(t, got.Stopped)
	assert.Equal(t, trigger.TriggerStatusActive, got.Status)
}

// TestTriggerScopeFire_TenantDeletedOrMoved: a named tenant deleted, or moved under
// another MSP, after set-up is dropped and never run.
func TestTriggerScopeFire_TenantDeletedOrMoved(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.addClient(t, "ts-client-1e", tsMSPA)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("gone", "1.0.0", tenantsScope(scClient1, scClient2, "ts-client-1e"))))

	require.NoError(t, f.server.tenantManager.DeleteTenant(context.Background(), scClient2))
	f.reparent(t, "ts-client-1e", tsMSPB)
	reason, got := f.fireScoped(t, alice, "gone", nil)
	require.Empty(t, reason)
	assert.Equal(t, []string{scClient1}, got.LastFire.Targets)
	assert.Equal(t, map[string]string{scClient2: trigger.FireReasonTenantUnavailable, "ts-client-1e": trigger.FireReasonTenantUnavailable}, dropped(got.LastFire))

	// Every target unavailable, not for owner_lost_access: no_target, not a stop.
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("none", "1.0.0", tenantsScope(scClient1))))
	f.reparent(t, scClient1, tsMSPB)
	reason, got = f.fireScoped(t, alice, "none", nil)
	assert.Equal(t, trigger.FireReasonNoTarget, reason)
	assert.Nil(t, got.Stopped)
}

// TestTriggerScopeFire_ClientsWithNoClientIsNoTarget: a clients scope whose tenant has no
// client left at fire refuses with no_target, never with an owner reason, and is not
// stopped.
func TestTriggerScopeFire_ClientsWithNoClientIsNoTarget(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("empty", "1.0.0", clientsScope())))

	f.reparent(t, scClient1, tsMSPB)
	f.reparent(t, scClient2, tsMSPB)
	reason, got := f.fireScoped(t, alice, "empty", nil)
	assert.Equal(t, trigger.FireReasonNoTarget, reason)
	assert.Empty(t, got.LastFire.Targets)
	assert.Empty(t, got.LastFire.Dropped)
	assert.Nil(t, got.Stopped)
	assert.Equal(t, trigger.TriggerStatusActive, got.Status)
}

// TestTriggerScopeFire_PayloadCannotWidenTheSet: tenants, scope and tenant_id keys in the
// event data or the trigger's variables change nothing.
func TestTriggerScopeFire_PayloadCannotWidenTheSet(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	tr := setupTrigger("pl", "1.0.0", tenantsScope(scClient1))
	tr.Variables = map[string]interface{}{"tenants": []interface{}{scClient2, scClient9}, "scope": "clients", "tenant_id": scClient9}
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), tr))

	reason, got := f.fireScoped(t, alice, "pl", map[string]interface{}{
		"tenants": []interface{}{scClient2, scClient9, tsMSPB}, "scope": map[string]interface{}{"mode": "clients"}, "tenant_id": scClient9,
	})
	require.Empty(t, reason)
	assert.Equal(t, []string{scClient1}, got.LastFire.Targets)
	assert.Empty(t, got.LastFire.Dropped)
	assert.Equal(t, scClient1, f.executionTenant(t, scClient1, got.LastFire.ExecutionIDs[0]))
}

// TestTriggerScopeFire_RenamedModeIsNotRun: a stored scope mode this release does not
// know (the old name descendants) is refused, shown as stored, and never run as clients.
func TestTriggerScopeFire_RenamedModeIsNotRun(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	f.storeRaw(t, "old-mode", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q,"scope":{"mode":"descendants"}`,
		alice.ID, f.pinnedHash(t, "1.0.0")))
	before := f.executionCount(t)
	reason, got := f.fireScoped(t, alice, "old-mode", nil)
	assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	assert.Equal(t, trigger.TriggerScopeMode("descendants"), got.Scope.Mode)
	assert.Equal(t, before, f.executionCount(t))
}

// TestTriggerScopeFire_ChildListingErrorRefuses: a clients scope whose children cannot be
// listed refuses with authorization_unavailable and does not stop.
func TestTriggerScopeFire_ChildListingErrorRefuses(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("cl", "1.0.0", clientsScope())))
	v, ok := testTenantStores.Load(f.server.tenantManager)
	require.True(t, ok)
	f.server.tenantManager = tenant.NewManager(&failingTenantStore{Store: v.(tenant.Store), failList: true}, nil)
	reason, got := f.fireScoped(t, alice, "cl", nil)
	assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	assert.Nil(t, got.Stopped)
}

// TestTriggerScopeFire_TenantsFanOut: a tenants scope starts one run per tenant, each in
// its own tenant with its own run record sharing one fan-out id, and a complete fan-out
// record readable through RunFanoutStore.
func TestTriggerScopeFire_TenantsFanOut(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("fan", "1.0.0", tenantsScope(scClient1, scClient2))))

	reason, got := f.fireScoped(t, alice, "fan", nil)
	require.Empty(t, reason)
	last := got.LastFire
	require.NotEmpty(t, last.FanoutID)
	require.Len(t, last.Runs, 2)
	for i, tenantID := range []string{scClient1, scClient2} {
		run := last.Runs[i]
		assert.Equal(t, tenantID, run.Tenant)
		assert.Empty(t, run.ErrorReason)
		exec := waitDoneIn(t, f.engine, tenantID, run.ExecutionID)
		assert.Equal(t, tenantID, exec.TenantID)
		require.NotNil(t, exec.Record)
		assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: "fan"}, exec.Record.StartedBy)
		assert.Equal(t, workflow.RunAuthorityOwner, exec.Record.Authority)
		assert.Equal(t, "1.0.0", exec.Record.Version)
		assert.Equal(t, tsMSPA, exec.Record.OwnerTenant)
		assert.Equal(t, last.FanoutID, exec.Record.FanoutID)
	}
	assert.Equal(t, []string{last.Runs[0].ExecutionID, last.Runs[1].ExecutionID}, last.ExecutionIDs)

	rec, err := workflow.NewRunFanoutStore(f.server.workflowHandler.configStore, nil).Get(context.Background(), tsMSPA, last.FanoutID)
	require.NoError(t, err)
	assert.Equal(t, workflow.RunFanoutComplete, rec.State)
	assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: "fan"}, rec.StartedBy)
	require.Len(t, rec.Targets, 2)
	for i, target := range rec.Targets {
		assert.Equal(t, workflow.RunFanoutTargetStarted, target.Status)
		assert.Equal(t, last.Runs[i].ExecutionID, target.ExecutionID)
	}
}

// waitDoneIn waits for execution id in tenantID to end and returns it.
func waitDoneIn(t *testing.T, engine *workflow.Engine, tenantID, id string) *workflow.WorkflowExecution {
	t.Helper()
	var exec *workflow.WorkflowExecution
	require.Eventually(t, func() bool {
		var err error
		exec, err = engine.GetExecution(context.Background(), tenantID, id)
		require.NoError(t, err)
		s := exec.GetStatus()
		return s == workflow.StatusCompleted || s == workflow.StatusFailed || s == workflow.StatusCancelled
	}, 10*time.Second, 10*time.Millisecond)
	return exec
}

// oneTenantRefusingEngine is the real engine, except that a start in refuse fails. The
// engine has no per-tenant start condition (its start checks are the script-step
// publication, verified in the owner tenant, and the declared inputs, both the same for
// every target), so the failure of one target among several is injected here.
type oneTenantRefusingEngine struct {
	*workflow.Engine
	refuse string
}

func (e oneTenantRefusingEngine) ExecuteWorkflow(ctx context.Context, wf workflow.Workflow, vars map[string]interface{}) (*workflow.WorkflowExecution, error) {
	if tenantID, _ := ctx.Value(ctxkeys.TenantID).(string); tenantID == e.refuse {
		return nil, errors.New("start refused for this tenant")
	}
	return e.Engine.ExecuteWorkflow(ctx, wf, vars)
}

// TestTriggerScopeFire_OneFailedStartDoesNotStopTheOthers: a failed start in one target
// leaves the other running; the fire record and the fan-out record show both outcomes.
func TestTriggerScopeFire_OneFailedStartDoesNotStopTheOthers(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	f.firer.Engine = oneTenantRefusingEngine{Engine: f.engine, refuse: scClient1}
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("iso", "1.0.0", tenantsScope(scClient1, scClient2))))

	reason, got := f.fireScoped(t, alice, "iso", nil)
	require.Empty(t, reason)
	last := got.LastFire
	assert.Equal(t, trigger.FireOutcomeStarted, last.Outcome)
	require.Len(t, last.Runs, 2)
	assert.Equal(t, trigger.FireRun{Tenant: scClient1, ErrorReason: trigger.FireReasonStartFailed}, last.Runs[0])
	assert.Equal(t, scClient2, last.Runs[1].Tenant)
	assert.Empty(t, last.Runs[1].ErrorReason)
	waitDoneIn(t, f.engine, scClient2, last.Runs[1].ExecutionID)
	assert.Equal(t, []string{last.Runs[1].ExecutionID}, last.ExecutionIDs)

	rec, err := workflow.NewRunFanoutStore(f.server.workflowHandler.configStore, nil).Get(context.Background(), tsMSPA, last.FanoutID)
	require.NoError(t, err)
	assert.Equal(t, workflow.RunFanoutTargetRefused, rec.Targets[0].Status)
	assert.Equal(t, trigger.FireReasonStartFailed, rec.Targets[0].Reason)
	assert.Equal(t, workflow.RunFanoutTargetStarted, rec.Targets[1].Status)
}

// TestTriggerScopeFire_AuditPerTargetAndDropped: trigger.fire under the trigger's tenant
// and under each target, each with the fan-out id; a dropped tenant gets a denied
// trigger.fire under the trigger's tenant and under its own; each client run reports
// workflow.run.finished under its own tenant.
func TestTriggerScopeFire_AuditPerTargetAndDropped(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.addSuspendedClient3(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("aud", "1.0.0", tenantsScope(scClient1, scClient2, scClient3))))
	reason, got := f.fireScoped(t, alice, "aud", nil)
	require.Empty(t, reason)
	fanoutID := got.LastFire.FanoutID
	require.NotEmpty(t, fanoutID)

	am := f.server.auditManager
	entries := func(tenantID, action string) []*business.AuditEntry {
		require.NoError(t, am.Flush(context.Background()))
		all, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
		require.NoError(t, err)
		var out []*business.AuditEntry
		for _, e := range all {
			if e.Action == action {
				out = append(out, e)
			}
		}
		return out
	}

	var main, droppedEvent *business.AuditEntry
	for _, e := range entries(tsMSPA, "trigger.fire") {
		if e.Details["tenant"] != nil {
			droppedEvent = e
		} else {
			main = e
		}
	}
	require.NotNil(t, main)
	assert.Equal(t, business.AuditResultSuccess, main.Result)
	assert.Equal(t, fanoutID, main.Details["fanout_id"])
	require.NotNil(t, droppedEvent, "the dropped tenant is audited under the trigger's tenant")
	assert.Equal(t, business.AuditResultDenied, droppedEvent.Result)
	assert.Equal(t, scClient3, droppedEvent.Details["tenant"])
	assert.Equal(t, trigger.FireReasonTenantUnavailable, droppedEvent.Details["reason"])
	left := entries(scClient3, "trigger.fire")
	require.Len(t, left, 1, "the dropped tenant sees that the trigger left it out")
	assert.Equal(t, business.AuditResultDenied, left[0].Result)
	assert.Equal(t, trigger.FireReasonTenantUnavailable, left[0].Details["reason"])

	for _, client := range []string{scClient1, scClient2} {
		events := entries(client, "trigger.fire")
		require.Len(t, events, 1, client)
		assert.Equal(t, fanoutID, events[0].Details["fanout_id"])
		assert.Equal(t, business.AuditResultSuccess, events[0].Result)
	}
	require.Eventually(t, func() bool {
		return len(entries(scClient1, "workflow.run.finished")) == 1 && len(entries(scClient2, "workflow.run.finished")) == 1
	}, 10*time.Second, 20*time.Millisecond, "each client run reports workflow.run.finished under its own tenant")
	finished := entries(scClient1, "workflow.run.finished")[0]
	assert.Equal(t, fanoutID, finished.Details["fanout_id"])
}

// TestTriggerScopeFire_AuditCopiesNameOnlyTheirTenant: after a set-up and a fire over
// client-1 and client-2, client-1's audit entries mention neither client-2 nor client-2's
// execution; the full event is under the trigger's tenant.
func TestTriggerScopeFire_AuditCopiesNameOnlyTheirTenant(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("leak", "1.0.0", tenantsScope(scClient1, scClient2))))
	reason, got := f.fireScoped(t, alice, "leak", nil)
	require.Empty(t, reason)
	require.Len(t, got.LastFire.Runs, 2)
	client2Exec := got.LastFire.Runs[1].ExecutionID
	require.NotEmpty(t, client2Exec)
	waitDoneIn(t, f.engine, scClient1, got.LastFire.Runs[0].ExecutionID)
	waitDoneIn(t, f.engine, scClient2, client2Exec)

	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: scClient1})
	require.NoError(t, err)
	var seen []string
	for _, e := range entries {
		raw, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), scClient2, "client-1's %s entry names client-2", e.Action)
		assert.NotContains(t, string(raw), client2Exec, "client-1's %s entry names client-2's execution", e.Action)
		seen = append(seen, e.Action)
	}
	assert.Contains(t, seen, "trigger.create")
	assert.Contains(t, seen, "trigger.fire")

	full, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tsMSPA})
	require.NoError(t, err)
	found := false
	for _, e := range full {
		if e.Action == "trigger.fire" {
			found = true
			assert.Contains(t, e.Details["targets"], scClient2, "the full event is under the trigger's tenant")
		}
	}
	assert.True(t, found)
}

// TestTriggerScopeFire_FanoutRecordFailsClosed: a fan-out fire whose record has no store,
// or whose first write fails, is refused with record_unavailable and starts nothing.
func TestTriggerScopeFire_FanoutRecordFailsClosed(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("rec", "1.0.0", tenantsScope(scClient1, scClient2))))
	count := func() int {
		n := 0
		for _, tenantID := range []string{scClient1, scClient2} {
			execs, err := f.engine.ListExecutions(context.Background(), tenantID)
			require.NoError(t, err)
			n += len(execs)
		}
		return n
	}

	f.firer.Fanouts = nil
	reason, got := f.fireScoped(t, alice, "rec", nil)
	assert.Equal(t, trigger.FireReasonRecordUnavailable, reason)
	assert.Zero(t, count(), "nothing started without a fan-out store")
	assert.Nil(t, got.Stopped)

	// A real flat-file config store where a plain file sits at the path of the trigger
	// tenant's directory: the first write of the record fails on every platform.
	dir := t.TempDir()
	sm, err := interfaces.CreateOSSStorageManager(dir, filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	require.NoError(t, os.WriteFile(filepath.Join(dir, tsMSPA), []byte("not a directory"), 0o600))
	f.firer.Fanouts = workflow.NewRunFanoutStore(sm.GetConfigStore(), nil)
	reason, got = f.fireScoped(t, alice, "rec", nil)
	assert.Equal(t, trigger.FireReasonRecordUnavailable, reason)
	assert.Zero(t, count(), "nothing started when the record could not be stored")
	assert.Nil(t, got.Stopped)
}

// panickingTenantEngine is the real engine, except that a start in panicIn panics. The
// engine offers no real cause of a panic at start, so it is injected here.
type panickingTenantEngine struct {
	*workflow.Engine
	panicIn string
}

func (e panickingTenantEngine) ExecuteWorkflow(ctx context.Context, wf workflow.Workflow, vars map[string]interface{}) (*workflow.WorkflowExecution, error) {
	if tenantID, _ := ctx.Value(ctxkeys.TenantID).(string); tenantID == e.panicIn {
		panic("start panicked for this tenant")
	}
	return e.Engine.ExecuteWorkflow(ctx, wf, vars)
}

// TestTriggerScopeFire_PanicInOneStartIsAFailedTarget: a start that panics is recorded
// as that target's failure; the other target runs and the records and audit complete.
func TestTriggerScopeFire_PanicInOneStartIsAFailedTarget(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	f.firer.Engine = panickingTenantEngine{Engine: f.engine, panicIn: scClient1}
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("pan", "1.0.0", tenantsScope(scClient1, scClient2))))

	reason, got := f.fireScoped(t, alice, "pan", nil)
	require.Empty(t, reason)
	last := got.LastFire
	assert.Equal(t, trigger.FireOutcomeStarted, last.Outcome)
	assert.Equal(t, trigger.FireRun{Tenant: scClient1, ErrorReason: trigger.FireReasonStartFailed}, last.Runs[0])
	waitDoneIn(t, f.engine, scClient2, last.Runs[1].ExecutionID)
	rec, err := workflow.NewRunFanoutStore(f.server.workflowHandler.configStore, nil).Get(context.Background(), tsMSPA, last.FanoutID)
	require.NoError(t, err)
	assert.Equal(t, workflow.RunFanoutComplete, rec.State)
	assert.Equal(t, workflow.RunFanoutTargetRefused, rec.Targets[0].Status)
	assert.Equal(t, workflow.RunFanoutTargetStarted, rec.Targets[1].Status)

	require.NoError(t, f.server.auditManager.Flush(context.Background()))
	entries, err := f.server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: scClient1})
	require.NoError(t, err)
	var failed bool
	for _, e := range entries {
		if e.Action == "trigger.fire" && e.Details["outcome"] == trigger.FireOutcomeFailed {
			failed = true
		}
	}
	assert.True(t, failed, "the failed target is audited under its tenant")
}

// ancestryFailingStore is the real tenant store whose ancestry lookup fails.
type ancestryFailingStore struct{ tenant.Store }

func (ancestryFailingStore) IsTenantAncestor(context.Context, string, string) (bool, error) {
	return false, errors.New("tenant ancestry unavailable")
}

// TestTriggerScopeFire_TreeReadErrorRefusesTheFire: a tenant lookup or ancestry read that
// fails refuses the whole fire (authorization_unavailable, no stop) instead of dropping
// the tenant; nothing starts.
func TestTriggerScopeFire_TreeReadErrorRefusesTheFire(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("tree", "1.0.0", tenantsScope(scClient1, scClient2))))
	v, ok := testTenantStores.Load(f.server.tenantManager)
	require.True(t, ok)
	real := v.(tenant.Store)
	healthy := f.server.tenantManager
	t.Cleanup(func() { f.server.tenantManager = healthy })

	for name, store := range map[string]tenant.Store{
		"tenant lookup fails":   &failingTenantStore{Store: real, failGet: scClient2},
		"ancestry lookup fails": ancestryFailingStore{Store: real},
	} {
		f.server.tenantManager = tenant.NewManager(store, nil)
		reason, got := f.fireScoped(t, alice, "tree", nil)
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason, name)
		assert.Nil(t, got.Stopped, name)
		assert.Empty(t, got.LastFire.Dropped, "%s: a read error is not a drop", name)
		for _, tenantID := range []string{scClient1, scClient2} {
			execs, err := f.engine.ListExecutions(context.Background(), tenantID)
			require.NoError(t, err)
			assert.Empty(t, execs, "%s: nothing started", name)
		}
	}
}
