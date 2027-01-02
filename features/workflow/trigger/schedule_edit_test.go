// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// at sets m's clock to now. The store stamps each write with the real time.
func at(m *TriggerManagerImpl, now time.Time) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.clock = func() time.Time { return now }
}

func everyMinute(id string) *Trigger {
	trig := scheduleTrigger(id)
	trig.Schedule.CronExpression = "* * * * *"
	return trig
}

// inAnHour names one minute of the day, an hour after now.
func inAnHour(now time.Time) string { return now.UTC().Add(time.Hour).Format("4 15 * * *") }

// storedEdit is when the stored trigger was last written.
func storedEdit(t *testing.T, store business.TriggerStore, id string) time.Time {
	t.Helper()
	rec, err := store.GetTrigger(context.Background(), id)
	require.NoError(t, err)
	return rec.UpdatedAt
}

// countsFrom is when the stored trigger's schedule was set or it was last made active, so no
// time after it has passed there, also when the store's stamp is in the next minute.
func countsFrom(t *testing.T, store business.TriggerStore, id string) time.Time {
	t.Helper()
	stored := storedTrigger(t, store, id)
	if stored.LastDisabledAt.After(stored.ScheduledAt) {
		return stored.LastDisabledAt
	}
	return stored.ScheduledAt
}

// armedEarlier is two nodes that armed trig three minutes ago and have not fired it since,
// so times it is due every minute have passed.
func armedEarlier(t *testing.T, trig *Trigger) (ma, mb *TriggerManagerImpl, store business.TriggerStore) {
	t.Helper()
	ma, mb, _, store, _ = twoNodesWithStores(t, time.Hour)
	for _, m := range []*TriggerManagerImpl{ma, mb} {
		m.SetSetupAuthorizer(allowAllAuthorizer{})
		at(m, time.Now().Add(-3*time.Minute))
	}
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, ma.CreateTrigger(ctx, trig))
	_, err := mb.GetTrigger(ctx, trig.ID)
	require.NoError(t, err)
	for _, m := range []*TriggerManagerImpl{ma, mb} {
		m.mutex.Lock()
		m.clock = nil
		m.mutex.Unlock()
	}
	return ma, mb, store
}

// TestSchedule_AnEditKeepsADueTimeThatHasPassed: a time that was due before an edit and that
// the scheduler has not looked at yet is fired once, by the node that took the edit and by
// one that takes it over from the store, whether or not the edit changes the schedule.
func TestSchedule_AnEditKeepsADueTimeThatHasPassed(t *testing.T) {
	for _, changed := range []bool{false, true} {
		for _, first := range []string{"the node of the edit", "another node"} {
			name := first + ", schedule kept"
			if changed {
				name = first + ", schedule changed"
			}
			t.Run(name, func(t *testing.T) {
				ma, mb, store := armedEarlier(t, everyMinute("e-1"))
				edit := everyMinute("e-1")
				edit.Description = "edited"
				if changed {
					edit.Schedule.CronExpression = inAnHour(time.Now())
				}
				require.NoError(t, ma.UpdateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), edit))
				edited := storedEdit(t, store, "e-1")
				require.NoError(t, mb.reconcileFromStore(context.Background()))

				fires, other := nodeOf(t, ma), nodeOf(t, mb)
				if first == "another node" {
					fires, other = other, fires
				}
				fires.tick(t, edited, 1, "the due time from before the edit")
				fires.tick(t, edited, 1, "once")
				other.tick(t, edited, 0, "and on one node only")
			})
		}
	}
}

// TestSchedule_AnEditJustBeforeADueTimeKeepsIt: the node that fires can take an edit over
// from the store after a due time that came after the edit.
func TestSchedule_AnEditJustBeforeADueTimeKeepsIt(t *testing.T) {
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	due := time.Now().Truncate(time.Minute).Add(2 * time.Minute)
	atDue := due.UTC().Format("4 15 * * *")
	for _, tc := range []struct {
		name          string
		before, after string // the schedule before and after the edit; no before: it is created
		inactive      bool   // it was inactive before
		runs          int
	}{
		{"schedule kept", atDue, atDue, false, 1},
		{"the edit adds the due time", inAnHour(due), atDue, false, 1},
		{"the edit drops the due time", atDue, inAnHour(due), false, 0},
		{"made active", atDue, atDue, true, 1},
		{"created", "", atDue, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ma, mb, _, _, _ := twoNodesWithStores(t, time.Hour)
			ma.SetSetupAuthorizer(allowAllAuthorizer{})
			edited := func(cron string, status TriggerStatus) *Trigger {
				trig := scheduleTrigger("e-1")
				trig.Status, trig.Schedule.CronExpression = status, cron
				return trig
			}
			if tc.before == "" {
				require.NoError(t, ma.CreateTrigger(ctx, edited(tc.after, TriggerStatusActive)))
			} else {
				status := TriggerStatusActive
				if tc.inactive {
					status = TriggerStatusInactive
				}
				require.NoError(t, ma.CreateTrigger(ctx, edited(tc.before, status)))
				require.NoError(t, mb.reconcileFromStore(ctx))
				require.NoError(t, ma.UpdateTrigger(ctx, edited(tc.after, TriggerStatusActive)))
			}

			late := due.Add(8 * time.Second)
			at(mb, late)
			require.NoError(t, mb.reconcileFromStore(ctx))
			a, b := nodeOf(t, ma), nodeOf(t, mb)
			b.tick(t, late, tc.runs, "the node that took the edit over late")
			b.tick(t, late.Add(time.Second), tc.runs, "once")
			a.tick(t, late.Add(time.Second), 0, "the node of the edit does not fire it again")
		})
	}
}

// nodeAfterScheduledAt stores that the trigger's schedule was set at at, which the store holds
// as now, and is a node that starts after that.
func nodeAfterScheduledAt(t *testing.T, store business.TriggerStore, id string, at time.Time) *TriggerManagerImpl {
	t.Helper()
	stored := storedTrigger(t, store, id)
	require.False(t, stored.ScheduledAt.IsZero())
	stored.ScheduledAt = at
	payload, err := marshalTriggerConfig(stored)
	require.NoError(t, err)
	written, err := store.(business.TriggerStateUpdater).UpdateTriggerState(context.Background(), id, business.TriggerVersion{UpdatedAt: stored.UpdatedAt}, string(stored.Status), payload, time.Time{})
	require.NoError(t, err)
	require.True(t, written)
	m := restartedManager(t, store)
	m.SetSetupAuthorizer(allowAllAuthorizer{})
	return m
}

// TestSchedule_TwoEditsReadAsOne: a node can read two edits at once, with a due time between
// them. When the second is of something else, the schedule counts from its own edit. When both
// are of the schedule, the node cannot see the first, and the due time follows the schedule it
// had armed.
func TestSchedule_TwoEditsReadAsOne(t *testing.T) {
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	due := time.Now().Truncate(time.Minute)
	atDue, later, evenLater := due.UTC().Format("4 15 * * *"), inAnHour(due), inAnHour(due.Add(time.Hour))
	const off = "" // the schedule is not enabled
	for _, tc := range []struct {
		name                  string
		before, first, second string
		runs                  int
	}{
		{"the first adds the due time", later, atDue, atDue, 1},
		{"the first drops the due time", atDue, later, later, 0},
		{"the first adds the due time and the second drops it", later, atDue, evenLater, 0},
		{"the first drops the due time and the second is of the schedule too", atDue, later, evenLater, 1},
		{"the first turns the schedule off and the second on", atDue, off, atDue, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheduled := func(cron string) *Trigger {
				trig := scheduleTrigger("e-1")
				if trig.Schedule.Enabled = cron != off; trig.Schedule.Enabled {
					trig.Schedule.CronExpression = cron
				}
				return trig
			}
			ma, mb, _, store, _ := twoNodesWithStores(t, time.Hour)
			ma.SetSetupAuthorizer(allowAllAuthorizer{})
			at(mb, due.Add(-10*time.Second))
			require.NoError(t, ma.CreateTrigger(ctx, scheduled(tc.before)))
			require.NoError(t, mb.reconcileFromStore(ctx))

			firstAt := due.Add(-5 * time.Second)
			require.NoError(t, ma.UpdateTrigger(ctx, scheduled(tc.first)))
			mc := nodeAfterScheduledAt(t, store, "e-1", firstAt)
			second := scheduled(tc.second)
			second.Description = "edited"
			require.NoError(t, mc.UpdateTrigger(ctx, second))
			assert.Equal(t, tc.first == tc.second, firstAt.Equal(storedTrigger(t, store, "e-1").ScheduledAt),
				"scheduled_at changes with the schedule only")

			edited := storedEdit(t, store, "e-1")
			at(mb, edited)
			require.NoError(t, mb.reconcileFromStore(ctx))
			nodeOf(t, mb).tick(t, edited, tc.runs, "")
		})
	}
}

// TestSchedule_AChangeThroughANodeThatCannotListTheStore: a node whose copy of the trigger is
// current keeps the due time as always. A node that has not taken over another node's change
// decides on the stored record, and gives up its own copy with the due time that was left in
// it: an update arms the schedule again, a claim leaves that to when the node can list the
// store. Both count from when the node last listed it, so a due time that passed since is
// fired, once, and late after a claim; one from before that, or from before a change of the
// schedule itself, is not.
func TestSchedule_AChangeThroughANodeThatCannotListTheStore(t *testing.T) {
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	due := time.Now().Truncate(time.Minute) // the store and the edits have the real time, after it
	atDue, later := due.UTC().Format("4 15 * * *"), inAnHour(due)
	const claim = "" // the change is a claim, not an update to a cron expression
	const before, after = -10 * time.Second, 10 * time.Second
	type runs struct{ during, then int } // started while the node cannot list the store, and in all by the node that then can
	for _, tc := range []struct {
		name            string
		listed, changed time.Duration // from the due time
		change          string
		restart         bool
		current, stale  runs // by the node's copy when the change is made
	}{
		{"claimed before the due time", -20 * time.Second, before, claim, false, runs{1, 1}, runs{0, 1}},
		{"claimed after the due time", -20 * time.Second, after, claim, false, runs{1, 1}, runs{0, 1}},
		{"claimed, and listed after the due time", 5 * time.Second, after, claim, false, runs{1, 1}, runs{0, 0}},
		{"claimed, and restarted after the due time", -20 * time.Second, before, claim, true, runs{1, 0}, runs{0, 0}},
		{"updated before the due time", -20 * time.Second, before, atDue, false, runs{1, 1}, runs{1, 1}},
		{"updated after the due time", -20 * time.Second, after, atDue, false, runs{1, 1}, runs{1, 1}},
		{"updated, and listed after the due time", 5 * time.Second, after, atDue, false, runs{1, 1}, runs{0, 0}},
		{"updated to another time after the due time", -20 * time.Second, after, later, false, runs{1, 1}, runs{0, 0}},
	} {
		for copyIs, want := range map[string]runs{"current": tc.current, "stale": tc.stale} {
			t.Run(tc.name+", copy "+copyIs, func(t *testing.T) {
				ma, mb, _, store, _ := twoNodesWithStores(t, time.Hour)
				listing := &listFailingStore{hookedStore: &hookedStore{TriggerStore: store}}
				mb.triggerStore = listing
				for _, m := range []*TriggerManagerImpl{ma, mb} {
					m.SetSetupAuthorizer(allowAllAuthorizer{})
				}
				scheduled := func(cron, description string) *Trigger {
					trig := scheduleTrigger("e-1")
					trig.Schedule.CronExpression, trig.Description = cron, description
					return trig
				}
				require.NoError(t, ma.CreateTrigger(ctx, scheduled(atDue, "")))
				other := nodeAfterScheduledAt(t, store, "e-1", due.Add(-time.Hour))
				for _, listed := range []time.Duration{-30 * time.Second, tc.listed} { // armed by the first
					at(mb, due.Add(listed))
					require.NoError(t, mb.reconcileFromStore(ctx))
				}
				require.True(t, due.Equal(nodeOf(t, mb).cs.scheduledTriggers["e-1"].due), "node b holds the due time")

				if copyIs == "stale" {
					require.NoError(t, other.UpdateTrigger(ctx, scheduled(atDue, "changed through another node")))
				}
				listing.failList = true
				at(mb, due.Add(tc.changed))
				if tc.change == claim {
					_, err := mb.ClaimTrigger(ctx, "e-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
					require.NoError(t, err)
				} else {
					require.NoError(t, mb.UpdateTrigger(ctx, scheduled(tc.change, "edited")))
				}
				if tc.change == later {
					require.False(t, storedTrigger(t, store, "e-1").ScheduledAt.Before(due), "set after the due time")
				}
				nodeOf(t, mb).tick(t, due.Add(15*time.Second), want.during, "while the node cannot list the store")

				listing.failList = false
				at(mb, due.Add(40*time.Second))
				if tc.restart {
					mb = restartedAt(t, store, due.Add(40*time.Second))
				}
				require.NoError(t, mb.reconcileFromStore(ctx))
				b := nodeOf(t, mb)
				b.tick(t, due.Add(45*time.Second), want.then, "when it can again")
				b.tick(t, due.Add(105*time.Second), want.then, "once")
			})
		}
	}
}

// TestSchedule_AChangeThatANodeThatCannotListTheStoreMisses: the node keeps to the schedule it
// last took over, and runs a time that only the changed schedule names when it can list again.
func TestSchedule_AChangeThatANodeThatCannotListTheStoreMisses(t *testing.T) {
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	due := time.Now().Truncate(time.Minute)
	atDue, later := due.UTC().Format("4 15 * * *"), inAnHour(due)
	for _, tc := range []struct {
		name          string
		before, after string
		during, then  int // runs started while the node cannot list the store, and in all when it can
	}{
		{"the change adds the due time", later, atDue, 0, 1},
		{"the change removes the due time", atDue, later, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ma, mb, _, store, _ := twoNodesWithStores(t, time.Hour)
			listing := &listFailingStore{hookedStore: &hookedStore{TriggerStore: store}}
			mb.triggerStore = listing
			ma.SetSetupAuthorizer(allowAllAuthorizer{})
			trig := scheduleTrigger("e-1")
			trig.Schedule.CronExpression = tc.before
			require.NoError(t, ma.CreateTrigger(ctx, trig))
			at(mb, due.Add(-20*time.Second))
			require.NoError(t, mb.reconcileFromStore(ctx))

			listing.failList = true
			changed := scheduleTrigger("e-1")
			changed.Schedule.CronExpression = tc.after
			require.NoError(t, ma.UpdateTrigger(ctx, changed))
			nodeAfterScheduledAt(t, store, "e-1", due.Add(-10*time.Second))
			b := nodeOf(t, mb)
			at(mb, due.Add(15*time.Second))
			require.Error(t, mb.reconcileFromStore(ctx))
			b.tick(t, due.Add(15*time.Second), tc.during, "while the node cannot list the store")

			listing.failList = false
			at(mb, due.Add(40*time.Second))
			require.NoError(t, mb.reconcileFromStore(ctx))
			b.tick(t, due.Add(45*time.Second), tc.then, "when it can again")
			b.tick(t, due.Add(105*time.Second), tc.then, "once")
		})
	}
}

// restartedAt is a node that starts at now.
func restartedAt(t *testing.T, store business.TriggerStore, now time.Time) *TriggerManagerImpl {
	t.Helper()
	m := NewControllerTriggerManager(nil, NewTestWorkflowTrigger())
	m.SetPersistence(store, newTestSecretStore(t))
	at(m, now)
	require.NoError(t, m.Start(context.Background()))
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m
}

// TestSchedule_AnEditFiresNothingThatWasNotDue: what an edit must not bring back.
func TestSchedule_AnEditFiresNothingThatWasNotDue(t *testing.T) {
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")

	t.Run("a time only the edited schedule names, from before the edit", func(t *testing.T) {
		// Due once, a minute or two ago; node a fired it and node b still holds it.
		once := time.Now().Truncate(time.Minute).Add(-time.Minute)
		trig := scheduleTrigger("e-1")
		trig.Schedule.CronExpression = once.UTC().Format("4 15 * * *")
		ma, mb, store := armedEarlier(t, trig)
		nodeOf(t, ma).tick(t, once.Add(5*time.Second), 1, "node a fires")
		require.NoError(t, ma.UpdateTrigger(ctx, everyMinute("e-1"))) // it names the minute after that too
		require.NoError(t, mb.reconcileFromStore(ctx))
		nodeOf(t, mb).tick(t, countsFrom(t, store, "e-1"), 0, "that minute is from before the edit")
	})

	t.Run("a due time from before the trigger was disabled", func(t *testing.T) {
		ma, mb, store := armedEarlier(t, everyMinute("e-1"))
		require.NoError(t, ma.DisableTrigger(ctx, "e-1"))
		require.NoError(t, ma.EnableTrigger(ctx, "e-1"))
		require.NoError(t, mb.reconcileFromStore(ctx))
		enabled := countsFrom(t, store, "e-1")
		nodeOf(t, ma).tick(t, enabled, 0, "the node of the change")
		nodeOf(t, mb).tick(t, enabled, 0, "a node that saw both changes at once")
	})

	t.Run("a due time from while the trigger was disabled", func(t *testing.T) {
		_, mb, store := armedEarlier(t, everyMinute("e-1"))
		mc := nodeAfterScheduledAt(t, store, "e-1", time.Now().Add(-time.Hour))
		require.NoError(t, mc.DisableTrigger(ctx, "e-1"))
		require.NoError(t, mc.EnableTrigger(ctx, "e-1"))
		require.NoError(t, mb.reconcileFromStore(ctx))
		nodeOf(t, mb).tick(t, countsFrom(t, store, "e-1"), 0, "it starts from the enable")
	})

	t.Run("a due time of a deleted trigger with the same ID", func(t *testing.T) {
		ma, mb, store := armedEarlier(t, everyMinute("e-1"))
		nodeOf(t, ma).tick(t, time.Now(), 1, "fired before the delete")
		require.NoError(t, ma.DeleteTrigger(ctx, "e-1"))
		require.NoError(t, ma.CreateTrigger(ctx, everyMinute("e-1")))
		require.NoError(t, mb.reconcileFromStore(ctx))
		nodeOf(t, mb).tick(t, countsFrom(t, store, "e-1"), 0, "the new trigger has not been due")
	})

	t.Run("a due time of a schedule that had ended", func(t *testing.T) {
		ended := everyMinute("e-1")
		end := time.Now().Add(-time.Second)
		ended.Schedule.EndTime = &end
		ma, _, store := armedEarlier(t, ended)
		require.NoError(t, ma.UpdateTrigger(ctx, everyMinute("e-1")))
		nodeOf(t, ma).tick(t, countsFrom(t, store, "e-1"), 0, "the edit starts it again from now")
	})

	t.Run("a trigger whose edit found it revoked", func(t *testing.T) {
		ma, mb, store := armedEarlier(t, everyMinute("e-1"))
		_, err := mb.RevokeTriggersOwnedBy(ctx, "alice", "admin")
		require.NoError(t, err)
		require.NoError(t, ma.UpdateTrigger(ctx, everyMinute("e-1")))
		assert.Empty(t, scheduledOn(t, ma))
		nodeOf(t, ma).tick(t, countsFrom(t, store, "e-1"), 0, "it stays inactive")
	})
}

// TestSchedule_ANodeThatStartsFiresNothingFromBeforeItsStart: only an edit made while a node
// runs counts from when it was made.
func TestSchedule_ANodeThatStartsFiresNothingFromBeforeItsStart(t *testing.T) {
	ma, _, _, store, _ := twoNodesWithStores(t, time.Hour)
	ma.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, ma.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), everyMinute("e-1")))

	started := storedEdit(t, store, "e-1").Add(2 * time.Hour)
	node := nodeOf(t, restartedAt(t, store, started))
	node.tick(t, started, 0, "two hours of due times passed before the start")
	node.tick(t, started.Add(time.Minute), 1, "the first one after it")
}

// revokingAuthorizer accepts every set-up, and another node revokes the trigger meanwhile.
type revokingAuthorizer struct{ revoke func() }

func (a revokingAuthorizer) AuthorizeTriggerSetup(_ context.Context, action SetupAction, _, _ *Trigger) error {
	if action == SetupActionUpdate {
		a.revoke()
	}
	return nil
}

// TestSchedule_AnEditThatMeetsARevocationIsNotArmed: with a store that has no conditional
// write, an edit can be stored over a revocation it had not seen, which it keeps.
func TestSchedule_AnEditThatMeetsARevocationIsNotArmed(t *testing.T) {
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	ma, mb, store := armedEarlier(t, everyMinute("e-1"))
	ma.triggerStore = struct{ business.TriggerStore }{store}
	ma.SetSetupAuthorizer(revokingAuthorizer{revoke: func() {
		_, err := mb.RevokeTriggersOwnedBy(ctx, "alice", "admin")
		assert.NoError(t, err)
	}})
	edit := everyMinute("e-1")
	require.NoError(t, ma.UpdateTrigger(ctx, edit))
	assert.Equal(t, TriggerStatusInactive, edit.Status)
	assert.Empty(t, scheduledOn(t, ma))
}

// TestSchedule_AFailedEditKeepsADueTimeThatHasPassed: an edit that is not stored, or is
// undone because it could not be audited, changes nothing about when the trigger fires.
func TestSchedule_AFailedEditKeepsADueTimeThatHasPassed(t *testing.T) {
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	edits := map[string]func(*Trigger){
		"another schedule": func(e *Trigger) { e.Schedule.CronExpression = inAnHour(time.Now()) },
		"inactive":         func(e *Trigger) { e.Status = TriggerStatusInactive },
		"not enabled":      func(e *Trigger) { e.Schedule.Enabled = false },
		"an event": func(e *Trigger) {
			e.Type, e.Schedule, e.Webhook = TriggerTypeWebhook, nil, &WebhookConfig{Path: "/hooks/e-1", Enabled: true}
		},
	}
	for name, fail := range map[string]func(m *TriggerManagerImpl, store business.TriggerStore){
		"not stored": func(m *TriggerManagerImpl, store business.TriggerStore) {
			m.triggerStore = failingWriteStore{store}
		},
		"undone": func(m *TriggerManagerImpl, _ business.TriggerStore) {
			m.SetSetupAuditor(&recordingAuditor{fail: true})
		},
	} {
		for to, change := range edits {
			t.Run(name+" "+to, func(t *testing.T) {
				ma, _, store := armedEarlier(t, everyMinute("e-1"))
				fail(ma, store)
				edit := everyMinute("e-1")
				change(edit)
				require.Error(t, ma.UpdateTrigger(ctx, edit))
				nodeOf(t, ma).tick(t, time.Now(), 1, "the due time from before the edit")
				next, err := nodeOf(t, ma).cs.GetNextExecutionTime("e-1")
				require.NoError(t, err)
				assert.LessOrEqual(t, time.Until(*next), time.Minute, "and it still runs every minute")
			})
		}
	}
}

// failingWriteStore is a trigger store whose conditional writes fail.
type failingWriteStore struct{ business.TriggerStore }

func (failingWriteStore) StoreTriggerIfUnchanged(context.Context, *business.TriggerRecord, time.Time) (bool, error) {
	return false, errors.New("the store is not reachable")
}

func (s failingWriteStore) ClaimScheduleDue(ctx context.Context, triggerID string, due, through time.Time) (bool, time.Time, error) {
	return s.TriggerStore.(business.TriggerScheduleClaimer).ClaimScheduleDue(ctx, triggerID, due, through)
}

// TestSchedule_AnEditKeepsTheJitterItDrew: a due time that an edit does not move stays at
// the moment the node drew for it, also when it has passed.
func TestSchedule_AnEditKeepsTheJitterItDrew(t *testing.T) {
	cs := NewCronScheduler(nil, NewTestWorkflowTrigger())
	ctx := context.Background()
	trig := scheduleTrigger("e-1") // 02:00
	trig.Schedule.Jitter = 3600
	day := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	due := day.Add(2 * time.Hour)
	for _, edited := range []time.Time{day.Add(time.Hour), due.Add(time.Minute)} {
		require.NoError(t, cs.ScheduleWorkflow(ctx, trig, day))
		drawn := due.Add(1234 * time.Second)
		cs.scheduledTriggers["e-1"].nextRun = drawn
		require.NoError(t, cs.ScheduleWorkflow(ctx, trig, edited))
		got := cs.scheduledTriggers["e-1"]
		assert.True(t, due.Equal(got.due), "%s", got.due)
		assert.True(t, drawn.Equal(got.nextRun), "%s", got.nextRun)
	}
}

// TestSchedule_TheLastDueTimeLeft: a node that has not fired a schedule for long leaves only
// its last due time, whatever the schedule names.
func TestSchedule_TheLastDueTimeLeft(t *testing.T) {
	cs := NewCronScheduler(nil, NewTestWorkflowTrigger())
	armed := time.Date(2025, 1, 1, 0, 0, 30, 0, time.UTC)
	edited := time.Date(2026, 3, 1, 12, 34, 56, 0, time.UTC)
	for cron, want := range map[string]time.Time{
		"* * * * *":      time.Date(2026, 3, 1, 12, 34, 0, 0, time.UTC),
		"*/20 * * * * *": time.Date(2026, 3, 1, 12, 34, 40, 0, time.UTC),
		"0 13 * * *":     time.Date(2026, 2, 28, 13, 0, 0, 0, time.UTC),
		"0 0 2 1 *":      time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
		"0 0 29 2 *":     {}, // 2028: nothing has passed
	} {
		trig := scheduleTrigger("e-1")
		trig.Schedule.CronExpression = cron
		require.NoError(t, cs.ScheduleWorkflow(context.Background(), trig, armed))
		got := cs.dueLeftBy(cs.scheduledTriggers["e-1"], edited)
		assert.True(t, want.Equal(got), "%s: want %s, got %s", cron, want, got)
	}
}
