// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// switchAuthorizer allows every fire with plan, or refuses it with reason while refuse
// is set.
type switchAuthorizer struct {
	plan   *FirePlan
	refuse *atomic.Bool
	reason string
}

func (a switchAuthorizer) AuthorizeTriggerFire(context.Context, *Trigger) (*FirePlan, *FireRefusal) {
	if a.refuse.Load() {
		return nil, &FireRefusal{Reason: a.reason}
	}
	return a.plan, nil
}

// historyRig is a store-backed manager whose workflow starts go through a real Firer and
// engine, as the controller wires them.
type historyRig struct {
	mgr    *TriggerManagerImpl
	store  business.TriggerStore
	engine *workflow.Engine
	refuse *atomic.Bool
}

func newHistoryRig(t *testing.T) *historyRig {
	t.Helper()
	mgr, store := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	plan := &FirePlan{Version: delayVersion(t, "wf", time.Millisecond), OwnerTenant: "tenant-a", Targets: []string{"tenant-a"}}
	refuse := &atomic.Bool{}
	f := &Firer{Authorizer: switchAuthorizer{plan: plan, refuse: refuse, reason: FireReasonOwnerDisabled}, Recorder: mgr, Engine: engine}
	mgr.workflowTrigger = firerAdapter{f: f}
	return &historyRig{mgr: mgr, store: store, engine: engine, refuse: refuse}
}

func historyCtx() context.Context { return contextWithTenantAndPrincipal("tenant-a", "alice") }

// TestTriggerExecutions_ScheduleFireIsListed: a schedule firing (the scheduler's own
// due-trigger path) appears in the trigger's executions with its workflow execution id.
func TestTriggerExecutions_ScheduleFireIsListed(t *testing.T) {
	rig := newHistoryRig(t)
	ctx := historyCtx()
	require.NoError(t, rig.mgr.CreateTrigger(ctx, scheduleTrigger("sch-1")))
	trig, err := rig.mgr.GetTrigger(ctx, "sch-1")
	require.NoError(t, err)

	cs := NewCronScheduler(rig.mgr, firerAdapter{f: rig.mgr.workflowTrigger.(firerAdapter).f})
	sched, err := cs.parseCronExpression("0 2 * * *", "")
	require.NoError(t, err)
	now := time.Now()
	cs.executeDueTrigger(ctx, &scheduledTrigger{trigger: trig, nextRun: now, cronSchedule: sched, enabled: true}, now)

	var got []*TriggerExecution
	require.Eventually(t, func() bool {
		got, err = rig.mgr.GetTriggerExecutions(ctx, "sch-1", 0)
		return err == nil && len(got) == 1
	}, 5*time.Second, 20*time.Millisecond)
	e := got[0]
	assert.Equal(t, TriggerExecutionStatusSuccess, e.Status)
	assert.NotEmpty(t, e.WorkflowExecutionID)
	assert.Equal(t, e.WorkflowExecutionID, e.ID)
	assert.Equal(t, "tenant-a", e.TenantID)
	assert.Equal(t, "schedule", e.TriggerData["trigger_type"])
	assert.Equal(t, "sch-1", e.TriggerID)
	run, err := rig.engine.GetExecution(context.Background(), "tenant-a", e.WorkflowExecutionID)
	require.NoError(t, err)
	assert.NotNil(t, run, "the listed id is a real run")
}

// TestTriggerExecutions_RunNowAndRefusedFire: a run now is listed as manual and a refused
// fire as skipped with its reason code, newest first.
func TestTriggerExecutions_RunNowAndRefusedFire(t *testing.T) {
	rig := newHistoryRig(t)
	ctx := historyCtx()
	require.NoError(t, rig.mgr.CreateTrigger(ctx, manualTrigger("rn-1")))

	started, err := rig.mgr.ExecuteTrigger(ctx, "rn-1", nil)
	require.NoError(t, err)
	rig.refuse.Store(true)
	_, err = rig.mgr.ExecuteTrigger(ctx, "rn-1", nil)
	require.Error(t, err)

	got, err := rig.mgr.GetTriggerExecutions(ctx, "rn-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, TriggerExecutionStatusSkipped, got[0].Status, "newest first")
	assert.Equal(t, FireReasonOwnerDisabled, got[0].Error)
	assert.Empty(t, got[0].WorkflowExecutionID)
	assert.Equal(t, TriggerExecutionStatusSuccess, got[1].Status)
	assert.Equal(t, started.WorkflowExecutionID, got[1].WorkflowExecutionID)
	assert.Equal(t, "manual", got[1].TriggerData["trigger_type"])

	again, err := rig.mgr.GetTriggerExecutions(ctx, "rn-1", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{got[0].ID, got[1].ID}, []string{again[0].ID, again[1].ID}, "ids are stable across reads")
}

// TestTriggerExecutions_DurableAcrossManagers: a manager over the same store (another
// node, or a restart) lists the same history, including fires it did not make.
func TestTriggerExecutions_DurableAcrossManagers(t *testing.T) {
	rig := newHistoryRig(t)
	ctx := historyCtx()
	require.NoError(t, rig.mgr.CreateTrigger(ctx, manualTrigger("du-1")))
	_, err := rig.mgr.ExecuteTrigger(ctx, "du-1", nil)
	require.NoError(t, err)

	other := restartedManager(t, rig.store)
	got, err := other.GetTriggerExecutions(ctx, "du-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, TriggerExecutionStatusSuccess, got[0].Status)

	// A fire made after the other manager loaded its copy is still listed: a fire record
	// does not change updated_at, so the list reads the store, not the copy.
	_, err = rig.mgr.ExecuteTrigger(ctx, "du-1", nil)
	require.NoError(t, err)
	got, err = other.GetTriggerExecutions(ctx, "du-1", 0)
	require.NoError(t, err)
	assert.Len(t, got, 2)
}

// TestTriggerExecutions_CapAndLimit: only the newest MaxRecentFires fires are kept and
// limit trims the listing.
func TestTriggerExecutions_CapAndLimit(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := historyCtx()
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("cap-1")))
	base := time.Now().UTC().Truncate(time.Second)
	total := MaxRecentFires + 5
	for i := 0; i < total; i++ {
		rec := FireRecord{At: base.Add(time.Duration(i) * time.Second), Outcome: FireOutcomeStarted, Kind: "schedule",
			Runs: []FireRun{{Tenant: "tenant-a", ExecutionID: fmt.Sprintf("run-%03d", i)}}}
		require.NoError(t, mgr.RecordTriggerFire(context.Background(), "cap-1", rec, nil))
	}
	got, err := mgr.GetTriggerExecutions(ctx, "cap-1", 0)
	require.NoError(t, err)
	require.Len(t, got, MaxRecentFires)
	assert.Equal(t, fmt.Sprintf("run-%03d", total-1), got[0].ID, "newest first")
	assert.Equal(t, fmt.Sprintf("run-%03d", total-MaxRecentFires), got[len(got)-1].ID, "older fires are dropped")

	got, err = mgr.GetTriggerExecutions(ctx, "cap-1", 3)
	require.NoError(t, err)
	assert.Len(t, got, 3)
}

// TestTriggerExecutions_FailedTargetAndFanout: every target of a fire is one entry; a
// target whose start failed is failed with its reason.
func TestTriggerExecutions_FailedTargetAndFanout(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := historyCtx()
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("fan-1")))
	rec := FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Kind: "schedule", Runs: []FireRun{
		{Tenant: "client-1", ExecutionID: "run-a"},
		{Tenant: "client-2", ErrorReason: FireReasonStartFailed},
	}}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "fan-1", rec, nil))
	got, err := mgr.GetTriggerExecutions(ctx, "fan-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "client-1", got[0].TenantID)
	assert.Equal(t, TriggerExecutionStatusSuccess, got[0].Status)
	assert.Equal(t, "client-2", got[1].TenantID)
	assert.Equal(t, TriggerExecutionStatusFailed, got[1].Status)
	assert.Equal(t, FireReasonStartFailed, got[1].Error)
	assert.NotEqual(t, got[0].ID, got[1].ID)
}

// TestTriggerExecutions_BodyCannotSetHistoryAndUpdateKeepsIt: a create or update body
// carrying recent_fires does not set it; an update keeps the stored history.
func TestTriggerExecutions_BodyCannotSetHistoryAndUpdateKeepsIt(t *testing.T) {
	mgr, store := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := historyCtx()
	forged := []FireRecord{{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Runs: []FireRun{{Tenant: "x", ExecutionID: "forged"}}}}

	body := scheduleTrigger("body-1")
	body.RecentFires = forged
	require.NoError(t, mgr.CreateTrigger(ctx, body))
	got, err := mgr.GetTriggerExecutions(ctx, "body-1", 0)
	require.NoError(t, err)
	assert.Empty(t, got, "a create body cannot set the history")

	real := FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Kind: "schedule", Runs: []FireRun{{Tenant: "tenant-a", ExecutionID: "real-1"}}}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "body-1", real, nil))

	upd := scheduleTrigger("body-1")
	upd.Description = "changed"
	upd.RecentFires = forged
	require.NoError(t, mgr.UpdateTrigger(ctx, upd))

	rec, err := store.GetTrigger(ctx, "body-1")
	require.NoError(t, err)
	stored, err := triggerFromRecord(rec)
	require.NoError(t, err)
	assert.Equal(t, "changed", stored.Description)
	require.Len(t, stored.RecentFires, 1)
	assert.Equal(t, "real-1", stored.RecentFires[0].Runs[0].ExecutionID, "the update keeps the stored history")

	read, err := mgr.GetTrigger(ctx, "body-1")
	require.NoError(t, err)
	assert.Nil(t, read.RecentFires, "trigger responses carry last_fire only")
	require.NotNil(t, read.LastFire)
}

// TestTriggerExecutions_TenantIsolation: another tenant's caller gets not found, as does
// an unknown trigger.
func TestTriggerExecutions_TenantIsolation(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, mgr.CreateTrigger(historyCtx(), scheduleTrigger("iso-1")))
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "iso-1", fireRec(), nil))

	_, err := mgr.GetTriggerExecutions(contextWithTenantAndPrincipal("tenant-b", "eve"), "iso-1", 0)
	assert.ErrorIs(t, err, ErrTriggerNotFound)
	_, err = mgr.GetTriggerExecutions(historyCtx(), "missing", 0)
	assert.ErrorIs(t, err, ErrTriggerNotFound)
}

// TestTriggerExecutions_WithoutStoreKeepsHistoryInMemory: a manager with no durable
// store keeps the same history on this node.
func TestTriggerExecutions_WithoutStoreKeepsHistoryInMemory(t *testing.T) {
	mgr := NewControllerTriggerManager(nil, NewTestWorkflowTrigger())
	ctx := historyCtx()
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("mem-1")))
	rec := FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Kind: "schedule", Runs: []FireRun{{Tenant: "tenant-a", ExecutionID: "m-1"}}}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "mem-1", rec, nil))
	got, err := mgr.GetTriggerExecutions(ctx, "mem-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "m-1", got[0].WorkflowExecutionID)
}

// TestTriggerExecutions_OtherWritesKeepFiresOfOtherNodes: manager B records fires; manager
// A, whose copy is stale (a fire does not change updated_at), then updates, disables,
// enables and claims the trigger. After each write both managers list B's fires.
func TestTriggerExecutions_OtherWritesKeepFiresOfOtherNodes(t *testing.T) {
	a, b, _, store, _ := twoNodesWithStores(t, time.Hour)
	a.SetSetupAuthorizer(allowAllAuthorizer{})
	b.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := historyCtx()
	require.NoError(t, a.CreateTrigger(ctx, scheduleTrigger("w-1")))
	_, err := b.GetTrigger(ctx, "w-1")
	require.NoError(t, err)

	rec := FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Kind: "schedule", Runs: []FireRun{{Tenant: "tenant-a", ExecutionID: "b-run-1"}}}
	require.NoError(t, b.RecordTriggerFire(context.Background(), "w-1", rec, nil))

	check := func(step string) {
		for name, m := range map[string]*TriggerManagerImpl{"a": a, "b": b} {
			got, err := m.GetTriggerExecutions(ctx, "w-1", 0)
			require.NoError(t, err, step)
			require.Len(t, got, 1, "%s: manager %s after %s", step, name, step)
			assert.Equal(t, "b-run-1", got[0].WorkflowExecutionID, step)
		}
		rec, err := store.GetTrigger(ctx, "w-1")
		require.NoError(t, err)
		stored, err := triggerFromRecord(rec)
		require.NoError(t, err)
		assert.NotNil(t, stored.LastFire, "last_fire is kept after %s", step)
	}

	upd := scheduleTrigger("w-1")
	upd.Description = "changed"
	require.NoError(t, a.UpdateTrigger(ctx, upd))
	check("update")
	require.NoError(t, a.DisableTrigger(ctx, "w-1"))
	check("disable")
	require.NoError(t, a.EnableTrigger(ctx, "w-1"))
	check("enable")
	_, err = a.ClaimTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), "w-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	check("claim")
}

// TestTriggerHistory_RepeatedRefusalsCollapse: consecutive refusals with the same reason
// are one entry that keeps the first time as since, so they cannot evict run history; a
// different reason or a started fire is a new entry. Entries drop the plain target and
// execution id lists.
func TestTriggerHistory_RepeatedRefusalsCollapse(t *testing.T) {
	mgr, store := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := historyCtx()
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("col-1")))
	base := time.Now().UTC().Truncate(time.Second)
	at := func(i int) time.Time { return base.Add(time.Duration(i) * time.Second) }
	record := func(r FireRecord) {
		require.NoError(t, mgr.RecordTriggerFire(context.Background(), "col-1", r, nil))
	}
	record(FireRecord{At: at(0), Outcome: FireOutcomeStarted, Kind: "schedule", Targets: []string{"tenant-a"},
		ExecutionIDs: []string{"r1"}, Runs: []FireRun{{Tenant: "tenant-a", ExecutionID: "r1"}}})
	for i := 1; i <= 30; i++ {
		record(FireRecord{At: at(i), Outcome: FireOutcomeRefused, Reason: FireReasonOwnerDisabled, Kind: "schedule"})
	}
	record(FireRecord{At: at(40), Outcome: FireOutcomeRefused, Reason: FireReasonOwnerDeleted, Kind: "schedule"})

	rec, err := store.GetTrigger(ctx, "col-1")
	require.NoError(t, err)
	stored, err := triggerFromRecord(rec)
	require.NoError(t, err)
	require.Len(t, stored.RecentFires, 3)
	assert.Equal(t, FireReasonOwnerDeleted, stored.RecentFires[0].Reason)
	collapsed := stored.RecentFires[1]
	assert.Equal(t, FireReasonOwnerDisabled, collapsed.Reason)
	assert.True(t, collapsed.At.Equal(at(30)), "the entry is the latest refusal")
	assert.True(t, collapsed.Since.Equal(at(1)), "since keeps the first refusal")
	assert.Equal(t, "r1", stored.RecentFires[2].Runs[0].ExecutionID, "run history survives")
	assert.Empty(t, stored.RecentFires[2].Targets)
	assert.Empty(t, stored.RecentFires[2].ExecutionIDs)
	require.NotNil(t, stored.LastFire)
	assert.Equal(t, FireReasonOwnerDeleted, stored.LastFire.Reason)

	got, err := mgr.GetTriggerExecutions(ctx, "col-1", 0)
	require.NoError(t, err)
	assert.Len(t, got, 3)
}

// failOnceStore wraps the real store: its first GetTrigger fails once, as a transient
// read error would.
type failOnceStore struct {
	business.TriggerStore
	failed atomic.Bool
	armed  atomic.Bool
}

func (s *failOnceStore) GetTrigger(ctx context.Context, id string) (*business.TriggerRecord, error) {
	if s.armed.Load() && !s.failed.Swap(true) {
		return nil, errors.New("store unavailable")
	}
	return s.TriggerStore.GetTrigger(ctx, id)
}

func (s *failOnceStore) UpdateTriggerState(ctx context.Context, id string, readAt business.TriggerVersion, status string, payload []byte, newUpdatedAt time.Time) (bool, error) {
	return s.TriggerStore.(business.TriggerStateUpdater).UpdateTriggerState(ctx, id, readAt, status, payload, newUpdatedAt)
}

// TestSaveTrigger_FailedHistoryReadFailsTheWrite: a write that cannot read the stored fire
// history is refused, never written with this node's stale copy.
func TestSaveTrigger_FailedHistoryReadFailsTheWrite(t *testing.T) {
	_, real := sqliteSetupManager(t)
	store := &failOnceStore{TriggerStore: real}
	mgr := NewControllerTriggerManager(nil, NewTestWorkflowTrigger())
	mgr.SetPersistence(store, newTestSecretStore(t))
	require.NoError(t, mgr.Start(context.Background()))
	t.Cleanup(func() { _ = mgr.Stop(context.Background()) })
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := historyCtx()
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("fo-1")))
	rec := FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Kind: "schedule", Runs: []FireRun{{Tenant: "tenant-a", ExecutionID: "keep-1"}}}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "fo-1", rec, nil))

	store.armed.Store(true)
	upd := scheduleTrigger("fo-1")
	upd.Description = "changed"
	require.Error(t, mgr.UpdateTrigger(ctx, upd), "the failed read fails the write")
	got, err := mgr.GetTriggerExecutions(ctx, "fo-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "keep-1", got[0].WorkflowExecutionID)

	require.NoError(t, mgr.UpdateTrigger(ctx, upd), "the next write succeeds")
	got, err = mgr.GetTriggerExecutions(ctx, "fo-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 1)
}

// TestTriggerHistory_WideFanOutIsBounded: a 500-target fire keeps the cap of runs in its
// history entry and the count left out; LastFire keeps all of them.
func TestTriggerHistory_WideFanOutIsBounded(t *testing.T) {
	mgr, store := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := historyCtx()
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("wide-1")))
	rec := FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Kind: "schedule",
		Dropped: []FireDroppedTenant{{Tenant: "gone", Reason: "x"}}}
	for i := 0; i < 500; i++ {
		tn := fmt.Sprintf("client-%03d", i)
		rec.Targets = append(rec.Targets, tn)
		rec.ExecutionIDs = append(rec.ExecutionIDs, "r-"+tn)
		rec.Runs = append(rec.Runs, FireRun{Tenant: tn, ExecutionID: "r-" + tn})
	}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "wide-1", rec, nil))
	raw, err := store.GetTrigger(ctx, "wide-1")
	require.NoError(t, err)
	stored, err := triggerFromRecord(raw)
	require.NoError(t, err)
	require.Len(t, stored.RecentFires, 1)
	entry := stored.RecentFires[0]
	assert.Len(t, entry.Runs, MaxRunsPerHistoryEntry)
	assert.Equal(t, 500-MaxRunsPerHistoryEntry, entry.RunsOmitted)
	assert.Empty(t, entry.Dropped)
	assert.Len(t, stored.LastFire.Runs, 500, "last_fire keeps every run")
	got, err := mgr.GetTriggerExecutions(ctx, "wide-1", 0)
	require.NoError(t, err)
	assert.Len(t, got, MaxRunsPerHistoryEntry)
}

// TestTriggerHistory_RefusalsOfDifferentKindDoNotCollapse: a schedule refusal and a run
// now refusal with the same reason are two entries, alternating or not.
func TestTriggerHistory_RefusalsOfDifferentKindDoNotCollapse(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := historyCtx()
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("alt-1")))
	base := time.Now().UTC()
	for i, r := range []FireRecord{
		{Kind: "schedule"}, {Kind: FireKindManual, RunNowBy: "alice"}, {Kind: FireKindManual, RunNowBy: "bob"},
		{Kind: FireKindManual, RunNowBy: "bob"}, {Kind: "schedule"},
	} {
		r.At, r.Outcome, r.Reason = base.Add(time.Duration(i)*time.Second), FireOutcomeRefused, FireReasonOwnerDisabled
		require.NoError(t, mgr.RecordTriggerFire(context.Background(), "alt-1", r, nil))
	}
	got, err := mgr.GetTriggerExecutions(ctx, "alt-1", 0)
	require.NoError(t, err)
	assert.Len(t, got, 4, "only the identical consecutive run-now refusals collapse")
}

// TestTriggerHistory_NotPersistedWithoutConditionalUpdate: a store without the conditional
// update gets no RecentFires in its payload; the history stays on this node.
func TestTriggerHistory_NotPersistedWithoutConditionalUpdate(t *testing.T) {
	h := newTriggerHarness(t)
	_, hasUpdater := interface{}(h.manager.triggerStore).(business.TriggerStateUpdater)
	require.False(t, hasUpdater, "the in-memory test store has no conditional update")
	ctx := contextWithTenant("tenant-test")
	require.NoError(t, h.manager.CreateTrigger(ctx, &Trigger{ID: "np-1", Name: "np", Type: TriggerTypeManual, WorkflowName: "wf"}))
	rec := FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeStarted, Kind: "manual", Runs: []FireRun{{Tenant: "tenant-test", ExecutionID: "np-run"}}}
	require.NoError(t, h.manager.RecordTriggerFire(context.Background(), "np-1", rec, nil))
	require.NoError(t, h.manager.UpdateTrigger(ctx, &Trigger{ID: "np-1", Name: "np2", Type: TriggerTypeManual, WorkflowName: "wf"}))

	raw, err := h.triggerStore.GetTrigger(ctx, "np-1")
	require.NoError(t, err)
	assert.NotContains(t, string(raw.ConfigPayload), "recent_fires")
	got, err := h.manager.GetTriggerExecutions(ctx, "np-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 1, "this node keeps its history across an update")
}

// TestTriggerExecutions_RunNowEndToEnd: a run now through a real Firer and engine is
// listed with its workflow execution id and kind manual.
func TestTriggerExecutions_RunNowEndToEnd(t *testing.T) {
	rig := newHistoryRig(t)
	ctx := historyCtx()
	require.NoError(t, rig.mgr.CreateTrigger(ctx, manualTrigger("e2e-1")))
	te, err := rig.mgr.ExecuteTrigger(ctx, "e2e-1", nil)
	require.NoError(t, err)
	got, err := rig.mgr.GetTriggerExecutions(ctx, "e2e-1", 0)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, te.WorkflowExecutionID, got[0].WorkflowExecutionID)
	assert.NotEmpty(t, got[0].WorkflowExecutionID)
	assert.Equal(t, "manual", got[0].TriggerData["trigger_type"])
	assert.Equal(t, "alice", got[0].TriggerData["run_now_by"])
}
