// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// firingNode is a started controller node over a shared trigger store whose fires go through a
// Firer and an engine, as the controller wires them. Its fires fail while refuse is set.
type firingNode struct {
	*TriggerManagerImpl
	refuse *atomic.Bool
}

func newFiringNode(t *testing.T, ts business.TriggerStore) firingNode {
	t.Helper()
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	refuse := &atomic.Bool{}
	plan := &FirePlan{Version: delayVersion(t, "wf", time.Millisecond), OwnerTenant: testTenantID, Targets: []string{testTenantID}}
	f := &Firer{Authorizer: switchAuthorizer{plan: plan, refuse: refuse, reason: FireReasonNoTarget}, Engine: engine}
	m := NewControllerTriggerManager(nil, firerWorkflowTrigger{f: f})
	f.Recorder = m
	m.SetPersistence(ts, nil)
	m.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, m.Start(context.Background()))
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return firingNode{TriggerManagerImpl: m, refuse: refuse}
}

// due makes this node the one that runs due schedules, day days from now, and waits for the
// starts. A daily schedule is due once between two days.
func (n firingNode) due(t *testing.T, day int, fail bool) {
	t.Helper()
	cs, ok := n.scheduler.(*CronScheduler)
	require.True(t, ok)
	n.refuse.Store(fail)
	cs.checkAndExecuteDueTriggers(context.Background(), time.Now().AddDate(0, 0, day))
	cs.fires.Wait()
}

// fires is how many runs the trigger's history lists.
func (n firingNode) fires(t *testing.T, id string) int {
	t.Helper()
	listed, err := n.GetTriggerExecutions(ownerCtx(), id, 0)
	require.NoError(t, err)
	return len(listed)
}

func ownerCtx() context.Context { return contextWithTenantAndPrincipal(testTenantID, "alice") }

func createFailing(t *testing.T, n firingNode, handling *TriggerErrorHandling) {
	t.Helper()
	trig := scheduleTrigger("t1")
	trig.ErrorHandling = handling
	require.NoError(t, n.CreateTrigger(ownerCtx(), trig))
}

// assertStopped checks what a read and the attention list of n answer about the schedule of
// t1, whose starts failed count times in a row.
func assertStopped(t *testing.T, n firingNode, count int, stopped bool) {
	t.Helper()
	code, answer := apiCall(t, n.TriggerManagerImpl, "GET", "/triggers/t1", "")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "active", answer["status"])
	assert.NotContains(t, answer, "schedule_failures")
	if handling, ok := answer["error_handling"].(map[string]any); ok {
		if count == 0 {
			assert.NotContains(t, handling, "current_consecutive_failures")
		} else {
			assert.Equal(t, float64(count), handling["current_consecutive_failures"])
		}
	}
	listed, err := n.ListTriggers(ownerCtx(), &TriggerFilter{Attention: AttentionStopped})
	require.NoError(t, err)
	if stopped {
		assert.Nil(t, nextExecution(t, n.TriggerManagerImpl, "t1"))
		assert.Contains(t, answer["attention"], AttentionStopped)
		assert.NotContains(t, answer["attention"], AttentionCannotRun)
		assert.Contains(t, answer["status_reason"], "error_handling stopped the schedule")
		assert.Len(t, listed, 1)
		return
	}
	assert.NotNil(t, nextExecution(t, n.TriggerManagerImpl, "t1"))
	assert.NotContains(t, answer, "status_reason")
	assert.Empty(t, listed)
}

// TestErrorHandling_StopsTheScheduleOnEveryNode: a stop is answered the same by the node that
// ran the schedule, by another and by one that starts later, and no node that takes over the
// scheduler starts the schedule again.
func TestErrorHandling_StopsTheScheduleOnEveryNode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		handling *TriggerErrorHandling
		stopsAt  int // the failure that stops the schedule, 0 when none does
	}{
		{"pause", &TriggerErrorHandling{OnError: TriggerErrorActionPause}, 1},
		{"disable", &TriggerErrorHandling{OnError: TriggerErrorActionDisable}, 1},
		{"continue", &TriggerErrorHandling{OnError: TriggerErrorActionContinue}, 0},
		{"a limit", &TriggerErrorHandling{OnError: TriggerErrorActionContinue, MaxConsecutiveFailures: 2}, 2},
		{"none", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := sqliteTriggers(t)
			a, b := newFiringNode(t, ts), newFiringNode(t, ts)
			createFailing(t, a, tc.handling)
			b.due(t, 0, false) // takes the trigger over from the store
			assertStopped(t, b, 0, false)

			for day := 1; day <= 3; day++ {
				a.due(t, day, true)
				count := day
				if tc.stopsAt > 0 {
					count = min(day, tc.stopsAt)
				}
				stopped := tc.stopsAt > 0 && day >= tc.stopsAt
				assertStopped(t, a, count, stopped)
				assertStopped(t, b, count, stopped)
			}

			before := b.fires(t, "t1")
			b.due(t, 4, false)
			restarted := newFiringNode(t, ts)
			restarted.due(t, 5, false)
			if tc.stopsAt == 0 {
				assert.Greater(t, restarted.fires(t, "t1"), before, "it goes on")
				assertStopped(t, restarted, 0, false)
				return
			}
			assert.Equal(t, before, restarted.fires(t, "t1"), "nothing starts while it is stopped")
			for _, n := range []firingNode{a, b, restarted} {
				assertStopped(t, n, tc.stopsAt, true)
			}
		})
	}
}

// TestErrorHandling_TheNodeThatRunsItReadsTheStop: a node that takes over the scheduler before
// it read the stop from the store starts nothing.
func TestErrorHandling_TheNodeThatRunsItReadsTheStop(t *testing.T) {
	ts := sqliteTriggers(t)
	a, b := newFiringNode(t, ts), newFiringNode(t, ts)
	createFailing(t, a, &TriggerErrorHandling{OnError: TriggerErrorActionPause})
	require.NoError(t, b.reconcileFromStore(context.Background()))
	a.due(t, 1, true)
	require.Nil(t, b.triggers["t1"].ScheduleFailures)
	b.due(t, 2, false)
	require.Nil(t, b.triggers["t1"].ScheduleFailures, "node b has not read the store")
	assert.Equal(t, 1, b.fires(t, "t1"))
	assertStopped(t, b, 1, true)
}

// TestErrorHandling_AChangeLiftsTheStop: after each change to a stopped trigger, made through
// another node, every node answers a next run and the schedule starts again.
func TestErrorHandling_AChangeLiftsTheStop(t *testing.T) {
	for name, change := range map[string]func(*testing.T, firingNode){
		"an update that sends back what was read": func(t *testing.T, n firingNode) {
			_, read := apiCall(t, n.TriggerManagerImpl, "GET", "/triggers/t1", "")
			body, err := json.Marshal(read)
			require.NoError(t, err)
			code, answer := apiCall(t, n.TriggerManagerImpl, "PUT", "/triggers/t1", string(body))
			require.Equal(t, http.StatusOK, code, "%v", answer)
			assert.NotContains(t, answer, "status_reason")
		},
		"a claim": func(t *testing.T, n firingNode) {
			claimed, err := n.ClaimTrigger(ownerCtx(), "t1", &ClaimRequest{WorkflowVersion: "1.0.0"})
			require.NoError(t, err)
			assert.Empty(t, claimed.StatusReason)
		},
		"a disable and an enable": func(t *testing.T, n firingNode) {
			require.NoError(t, n.DisableTrigger(ownerCtx(), "t1"))
			got, err := n.GetTrigger(ownerCtx(), "t1")
			require.NoError(t, err)
			assert.NotContains(t, got.Attention, AttentionStopped)
			require.NoError(t, n.EnableTrigger(ownerCtx(), "t1"))
		},
		"an enable": func(t *testing.T, n firingNode) {
			require.NoError(t, n.EnableTrigger(ownerCtx(), "t1"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			ts := sqliteTriggers(t)
			a, b := newFiringNode(t, ts), newFiringNode(t, ts)
			createFailing(t, a, &TriggerErrorHandling{OnError: TriggerErrorActionPause})
			a.due(t, 1, true)
			assertStopped(t, b, 1, true)
			before := a.fires(t, "t1")

			change(t, b)
			assertStopped(t, a, 0, false)
			assertStopped(t, b, 0, false)
			a.due(t, 2, false)
			assert.Equal(t, before+1, a.fires(t, "t1"))
			assertStopped(t, b, 0, false)
		})
	}
}

// TestErrorHandling_CountsFailuresInARow: the failures count on whichever node runs the
// schedule. A start and a change begin the count again; a run now and a body do not touch it.
// The stored error_handling never holds the count: it is computed on a read.
func TestErrorHandling_CountsFailuresInARow(t *testing.T) {
	ts := sqliteTriggers(t)
	assertNoCountInErrorHandling := func(when string) {
		t.Helper()
		record, err := ts.GetTrigger(context.Background(), "t1")
		require.NoError(t, err)
		var payload struct {
			Trigger struct {
				ErrorHandling map[string]any `json:"error_handling"`
			} `json:"trigger"`
		}
		require.NoError(t, json.Unmarshal(record.ConfigPayload, &payload))
		assert.Equal(t, map[string]any{"on_error": "continue", "max_consecutive_failures": 3.0},
			payload.Trigger.ErrorHandling, when)
	}
	a, b := newFiringNode(t, ts), newFiringNode(t, ts)
	body := definition(t, "t1", "schedule", map[string]any{
		"schedule":          map[string]any{"cron_expression": "0 2 * * *", "enabled": true},
		"error_handling":    map[string]any{"on_error": "continue", "max_consecutive_failures": 3, "current_consecutive_failures": 2},
		"schedule_failures": map[string]any{"count": 2, "stopped_at": "2026-01-01T00:00:00Z"},
	})
	code, answer := apiCall(t, a.TriggerManagerImpl, "POST", "/triggers", body)
	require.Equal(t, http.StatusCreated, code, "%v", answer)
	assertNoCountInErrorHandling("after a create that sends one")
	assertStopped(t, a, 0, false)
	require.NoError(t, b.reconcileFromStore(context.Background()))

	a.due(t, 1, true)
	b.due(t, 2, true)
	assertStopped(t, a, 2, false)
	assertNoCountInErrorHandling("after two failed starts")
	b.refuse.Store(false)
	_, err := b.ExecuteTrigger(ownerCtx(), "t1", nil)
	require.NoError(t, err)
	assertStopped(t, a, 2, false)

	a.due(t, 3, false)
	assertStopped(t, b, 0, false)
	b.due(t, 4, true)
	a.due(t, 5, true)
	assertStopped(t, b, 2, false)

	code, answer = apiCall(t, b.TriggerManagerImpl, "PUT", "/triggers/t1", body)
	require.Equal(t, http.StatusOK, code, "%v", answer)
	assertNoCountInErrorHandling("after an update that sends one")
	assertStopped(t, a, 0, false)
	for day := 6; day <= 8; day++ {
		assertStopped(t, a, day-6, false)
		a.due(t, day, true)
	}
	assertStopped(t, b, 3, true)
	b.refuse.Store(false)
	_, err = b.ExecuteTrigger(ownerCtx(), "t1", nil)
	require.NoError(t, err, "a run now starts also while the schedule is stopped")
	assertStopped(t, a, 3, true)
}

// TestErrorHandling_AnOverlappingRunNowKeepsTheStop: a run now whose record was read before the
// schedule stopped and is written after it keeps the stop, and both runs stay listed.
func TestErrorHandling_AnOverlappingRunNowKeepsTheStop(t *testing.T) {
	ts := sqliteTriggers(t)
	hooked := &hookedStore{TriggerStore: ts}
	a, b := newFiringNode(t, hooked), newFiringNode(t, ts)
	createFailing(t, a, &TriggerErrorHandling{OnError: TriggerErrorActionPause})
	require.NoError(t, b.reconcileFromStore(context.Background()))

	writes := 0
	hooked.beforeState = func() {
		if writes++; writes == 1 {
			b.due(t, 1, true)
		}
	}
	_, err := a.ExecuteTrigger(ownerCtx(), "t1", nil)
	require.NoError(t, err)
	assert.Equal(t, 2, writes, "the first write lost its compare")
	assert.Equal(t, 2, a.fires(t, "t1"))
	assertStopped(t, a, 1, true)
	assertStopped(t, b, 1, true)
}

// TestErrorHandling_ALiftedStopRunsNoTimeOfBefore: a due time that came while the schedule was
// stopped, and that its jitter still held back, is not run after the stop is lifted. The
// schedule counts from the change, on the node that made it and on another.
func TestErrorHandling_ALiftedStopRunsNoTimeOfBefore(t *testing.T) {
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	jittered := func() *Trigger {
		trig := everyMinute("t1")
		trig.Schedule.Jitter = 3600
		trig.ErrorHandling = &TriggerErrorHandling{OnError: TriggerErrorActionPause}
		return trig
	}
	for name, change := range map[string]func(*TriggerManagerImpl) error{
		"an enable": func(m *TriggerManagerImpl) error { return m.EnableTrigger(alice, "t1") },
		"an update": func(m *TriggerManagerImpl) error { return m.UpdateTrigger(alice, jittered()) },
		"a claim": func(m *TriggerManagerImpl) error {
			_, err := m.ClaimTrigger(alice, "t1", &ClaimRequest{WorkflowVersion: "1.0.0"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			ma, mb, ts := armedEarlier(t, jittered())
			failed := FireRecord{At: time.Now(), Kind: string(TriggerTypeSchedule), Outcome: FireOutcomeFailed,
				decidedOn: storedTrigger(t, ts, "t1").UpdatedAt}
			require.NoError(t, ma.RecordTriggerFire(context.Background(), "t1", failed, nil))
			require.NoError(t, mb.reconcileFromStore(context.Background()))
			for _, m := range []*TriggerManagerImpl{ma, mb} {
				require.True(t, m.triggers["t1"].scheduleStopped())
			}

			before := time.Now()
			require.NoError(t, change(ma))
			for _, m := range []*TriggerManagerImpl{ma, mb} {
				require.NoError(t, m.reconcileFromStore(context.Background()))
				armed := m.scheduler.(*CronScheduler).scheduledTriggers["t1"]
				require.NotNil(t, armed)
				assert.True(t, armed.due.After(before), "due %s, changed %s", armed.due, before)
			}
		})
	}
}

// TestErrorHandling_AnUndoneChangeKeepsTheStop: a change that cannot be audited is undone, and
// the schedule is stopped as before.
func TestErrorHandling_AnUndoneChangeKeepsTheStop(t *testing.T) {
	ts := sqliteTriggers(t)
	a, b := newFiringNode(t, ts), newFiringNode(t, ts)
	createFailing(t, a, &TriggerErrorHandling{OnError: TriggerErrorActionPause})
	a.due(t, 1, true)
	a.SetSetupAuditor(&recordingAuditor{fail: true})
	_, err := a.ClaimTrigger(ownerCtx(), "t1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.ErrorIs(t, err, ErrSetupAuditUnavailable)
	assertStopped(t, a, 1, true)
	assertStopped(t, b, 1, true)
}

// TestCountScheduledStart: which fires count, and what a start does to a stop.
func TestCountScheduledStart(t *testing.T) {
	changed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := changed.Add(time.Hour)
	pause := &TriggerErrorHandling{OnError: TriggerErrorActionPause}
	carryOn := &TriggerErrorHandling{OnError: TriggerErrorActionContinue}
	stopped := &ScheduleFailures{Count: 1, StoppedAt: changed}
	for name, tc := range map[string]struct {
		handling  *TriggerErrorHandling
		before    *ScheduleFailures
		kind      string
		outcome   string
		decidedOn time.Time
		want      *ScheduleFailures
	}{
		"a refused fire":                    {pause, nil, "schedule", FireOutcomeRefused, changed, &ScheduleFailures{Count: 1, StoppedAt: at}},
		"a fire that started no run":        {pause, nil, "schedule", FireOutcomeFailed, changed, &ScheduleFailures{Count: 1, StoppedAt: at}},
		"one more":                          {carryOn, &ScheduleFailures{Count: 1}, "schedule", FireOutcomeFailed, changed, &ScheduleFailures{Count: 2}},
		"a start":                           {carryOn, &ScheduleFailures{Count: 1}, "schedule", FireOutcomeStarted, changed, nil},
		"a failed run now":                  {pause, nil, FireKindManual, FireOutcomeRefused, changed, nil},
		"no error handling":                 {nil, nil, "schedule", FireOutcomeFailed, changed, nil},
		"a fire from before a change":       {pause, nil, "schedule", FireOutcomeFailed, changed.Add(-time.Second), nil},
		"a start under way when it stopped": {pause, stopped, "schedule", FireOutcomeStarted, changed, stopped},
		"a failure under way when stopped":  {pause, stopped, "schedule", FireOutcomeFailed, changed, stopped},
	} {
		t.Run(name, func(t *testing.T) {
			stored := scheduleTrigger("t1")
			stored.Status, stored.UpdatedAt = TriggerStatusActive, changed
			stored.ErrorHandling, stored.ScheduleFailures = tc.handling, tc.before
			applyFireRecord(stored, FireRecord{At: at, Kind: tc.kind, Outcome: tc.outcome, decidedOn: tc.decidedOn}, nil)
			assert.Equal(t, tc.want, stored.ScheduleFailures)
			assert.Zero(t, stored.LastFire.decidedOn)
		})
	}
	assert.Contains(t, stopped.stopSentence(), "at 2026-01-02T03:04:05Z after 1 failed start;")
	assert.Contains(t, (&ScheduleFailures{Count: 3, StoppedAt: at}).stopSentence(), "after 3 failed starts in a row;")
}

// A fire refused because a check could not be made neither adds to the failures in a row nor
// ends them.
func TestCountScheduledStart_ACheckThatCouldNotBeMadeDoesNotCount(t *testing.T) {
	stored := scheduleTrigger("t1")
	stored.Status = TriggerStatusActive
	stored.ErrorHandling = &TriggerErrorHandling{OnError: TriggerErrorActionContinue, MaxConsecutiveFailures: 2}
	fire := func(outcome, reason string) {
		countScheduledStart(stored, FireRecord{At: time.Now(), Kind: string(TriggerTypeSchedule),
			Outcome: outcome, Reason: reason, decidedOn: stored.UpdatedAt})
	}
	fire(FireOutcomeRefused, FireReasonAuthorizationUnavailable)
	assert.Zero(t, stored.ScheduleFailures.inARow())
	fire(FireOutcomeRefused, FireReasonVersionNotFound)
	fire(FireOutcomeRefused, FireReasonAuthorizationUnavailable)
	assert.Equal(t, 1, stored.ScheduleFailures.inARow())
	assert.False(t, stored.scheduleStopped())
	fire(FireOutcomeRefused, FireReasonVersionNotFound)
	assert.True(t, stored.scheduleStopped())
}
