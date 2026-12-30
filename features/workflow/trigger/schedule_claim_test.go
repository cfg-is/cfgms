// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// schedulerNode is one controller node: its scheduler and the workflows it started.
type schedulerNode struct {
	cs      *CronScheduler
	started *TestWorkflowTrigger
}

func nodeOf(t *testing.T, m *TriggerManagerImpl) schedulerNode {
	t.Helper()
	cs, ok := m.scheduler.(*CronScheduler)
	require.True(t, ok)
	started, ok := m.workflowTrigger.(*TestWorkflowTrigger)
	require.True(t, ok)
	return schedulerNode{cs: cs, started: started}
}

// tick is what the scheduler loop runs at now on the node that holds the lease. total is
// how many runs the node has started by then.
func (n schedulerNode) tick(t *testing.T, now time.Time, total int, why string) {
	t.Helper()
	n.cs.checkAndExecuteDueTriggers(context.Background(), now)
	n.cs.fires.Wait()
	require.Len(t, n.started.GetExecutions(), total, why)
}

// TestSchedule_ANodeThatTakesTheLeaseDoesNotFireAgain: a schedule fires once for each due
// time, whichever nodes hold the lease in turn, and a due time no node fired is fired by
// the next node that takes the lease.
func TestSchedule_ANodeThatTakesTheLeaseDoesNotFireAgain(t *testing.T) {
	ma, mb, _, _, _ := twoNodesWithStores(t, time.Hour)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, ma.CreateTrigger(ctx, scheduleTrigger("n-1")))
	got, err := mb.GetTrigger(ctx, "n-1")
	require.NoError(t, err)
	due := *got.Schedule.NextExecution
	a, b := nodeOf(t, ma), nodeOf(t, mb)

	a.tick(t, due.Add(30*time.Second), 1, "the leader fires the due time")
	b.tick(t, due.Add(10*time.Hour), 0, "the next leader does not fire it again")
	b.tick(t, due.Add(24*time.Hour), 1, "it fires the next due time")
	a.tick(t, due.Add(25*time.Hour), 1, "the first node takes the lease back and fires nothing")
	a.tick(t, due.Add(50*time.Hour), 2, "a due time no node fired is fired late, once")
	b.tick(t, due.Add(51*time.Hour), 1, "and only once")
	assert.Len(t, scheduledOn(t, mb), 1)
}

// TestSchedule_ClaimIgnoresJitter: each node draws its own jitter, so a node whose fire
// time is later than the other node's still knows the due time was fired.
func TestSchedule_ClaimIgnoresJitter(t *testing.T) {
	ma, mb, _, _, _ := twoNodesWithStores(t, time.Hour)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, ma.CreateTrigger(ctx, scheduleTrigger("n-1")))
	got, err := mb.GetTrigger(ctx, "n-1")
	require.NoError(t, err)
	due := *got.Schedule.NextExecution
	a, b := nodeOf(t, ma), nodeOf(t, mb)
	b.cs.mutex.Lock()
	b.cs.scheduledTriggers["n-1"].nextRun = due.Add(20 * time.Minute)
	b.cs.mutex.Unlock()

	a.tick(t, due.Add(time.Minute), 1, "the leader drew no jitter")
	b.tick(t, due.Add(30*time.Minute), 0, "the next leader drew 20 minutes")
}

// TestSchedule_TheClaimSurvivesWritesOfTheTrigger: a fire record or an update written from
// a read made before the claim does not undo it, and a trigger created again under a
// deleted one's ID starts without a claim.
func TestSchedule_TheClaimSurvivesWritesOfTheTrigger(t *testing.T) {
	ma, mb, _, store, _ := twoNodesWithStores(t, time.Hour)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, ma.CreateTrigger(ctx, scheduleTrigger("n-1")))
	due := time.Now().UTC().Truncate(time.Minute)
	updater := store.(business.TriggerStateUpdater)

	read, err := store.GetTrigger(ctx, "n-1")
	require.NoError(t, err)
	claimed, _, err := ma.ClaimDue(ctx, "n-1", due, due.Add(time.Second))
	require.NoError(t, err)
	require.True(t, claimed)
	written, err := updater.UpdateTriggerState(ctx, "n-1", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, read.Status, read.ConfigPayload, time.Time{})
	require.NoError(t, err)
	require.True(t, written)
	require.NoError(t, mb.UpdateTrigger(ctx, scheduleTrigger("n-1")))

	claimed, through, err := mb.ClaimDue(ctx, "n-1", due, due.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, claimed)
	assert.True(t, due.Add(time.Second).Equal(through), "%s", through)

	require.NoError(t, mb.DeleteTrigger(ctx, "n-1"))
	require.NoError(t, mb.CreateTrigger(ctx, scheduleTrigger("n-1")))
	claimed, _, err = mb.ClaimDue(ctx, "n-1", due, due)
	require.NoError(t, err)
	assert.True(t, claimed)
}

// claimFailingStore is a trigger store whose claims fail.
type claimFailingStore struct{ *hookedStore }

func (claimFailingStore) ClaimScheduleDue(context.Context, string, time.Time, time.Time) (bool, time.Time, error) {
	return false, time.Time{}, errors.New("claims unavailable")
}

// TestSchedule_FiresWithoutAClaimItCannotMake: a claim the store cannot write does not
// lose the fire (the fire-time check decides), but a node whose lease is gone fires
// nothing and leaves the due time.
func TestSchedule_FiresWithoutAClaimItCannotMake(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	m := restartedManager(t, claimFailingStore{&hookedStore{TriggerStore: ts}})
	m.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, m.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("n-1")))
	node := nodeOf(t, m)
	next, err := node.cs.GetNextExecutionTime("n-1")
	require.NoError(t, err)
	due := *next

	lost, cancel := context.WithCancel(context.Background())
	cancel()
	node.cs.checkAndExecuteDueTriggers(lost, due.Add(time.Second))
	node.cs.fires.Wait()
	require.Empty(t, node.started.GetExecutions(), "the lease is lost")

	node.tick(t, due.Add(2*time.Second), 1, "the due time was left, and fires without a claim")
	node.tick(t, due.Add(time.Hour), 1, "once")
}

// TestSchedule_ALeaseLostDuringTheClaimStillFires: a claim that was begun is finished and
// its due time fired, so no due time is left claimed and not fired.
func TestSchedule_ALeaseLostDuringTheClaimStillFires(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	ctx, loseLease := context.WithCancel(context.Background())
	m := restartedManager(t, leaseLosingStore{TriggerStore: ts, loseLease: loseLease})
	m.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, m.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("n-1")))
	node := nodeOf(t, m)
	due, err := node.cs.GetNextExecutionTime("n-1")
	require.NoError(t, err)
	now := due.Add(time.Second)

	node.cs.checkAndExecuteDueTriggers(ctx, now)
	node.cs.fires.Wait()
	require.Error(t, ctx.Err())
	assert.Len(t, node.started.GetExecutions(), 1)
	node.tick(t, now.Add(time.Hour), 1, "once")
}

// leaseLosingStore is a trigger store during whose claim the scheduler lease is lost.
type leaseLosingStore struct {
	business.TriggerStore
	loseLease context.CancelFunc
}

func (s leaseLosingStore) ClaimScheduleDue(ctx context.Context, triggerID string, due, through time.Time) (bool, time.Time, error) {
	s.loseLease()
	return s.TriggerStore.(business.TriggerScheduleClaimer).ClaimScheduleDue(ctx, triggerID, due, through)
}

// TestSchedule_IsDueOnlyAtTimesItNames: a schedule whose next date is more than a year
// away is due then, not before; one whose date never comes is refused.
func TestSchedule_IsDueOnlyAtTimesItNames(t *testing.T) {
	cs := NewCronScheduler(nil, NewTestWorkflowTrigger())
	now := time.Date(2026, 3, 1, 12, 34, 56, 0, time.UTC)
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	require.NoError(t, err)
	newYork, err := time.LoadLocation("America/New_York")
	require.NoError(t, err)
	for _, tc := range []struct {
		cron, zone string
		from, want time.Time
	}{
		{"0 0 29 2 *", "", now, time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC)},
		{"30 1 29 2 1", "", now, time.Date(2044, 2, 29, 1, 30, 0, 0, time.UTC)}, // a Monday
		{"35 12 1 3 *", "", now, time.Date(2026, 3, 1, 12, 35, 0, 0, time.UTC)},
		{"34 12 1 3 *", "", now, time.Date(2027, 3, 1, 12, 34, 0, 0, time.UTC)},
		{"57 34 12 * * *", "", now, time.Date(2026, 3, 1, 12, 34, 57, 0, time.UTC)},
		{"56 34 12 * * *", "", now, time.Date(2026, 3, 2, 12, 34, 56, 0, time.UTC)},
		{"* 34 12 * * *", "", now, time.Date(2026, 3, 2, 12, 34, 0, 0, time.UTC)},
		{"0 2 * * *", "Asia/Kolkata", now, time.Date(2026, 3, 2, 2, 0, 0, 0, kolkata)},
		// 8 March 2026 has no 02:30 in New York.
		{"30 2 * * *", "America/New_York", time.Date(2026, 3, 8, 0, 0, 0, 0, newYork), time.Date(2026, 3, 9, 2, 30, 0, 0, newYork)},
	} {
		schedule, err := cs.parseCronExpression(tc.cron, tc.zone)
		require.NoError(t, err)
		got := cs.calculateNextRun(schedule, tc.from)
		assert.True(t, tc.want.Equal(got), "%s %s: want %s, got %s", tc.cron, tc.zone, tc.want, got)
	}

	never := scheduleTrigger("never")
	never.Schedule.CronExpression = "0 0 31 2 *"
	require.ErrorContains(t, cs.ScheduleWorkflow(context.Background(), never, time.Now()), "never comes")
	assert.Empty(t, cs.GetScheduledTriggers())
}

// TestSchedule_StartTimeAfterATakeover: a node that takes the lease after the start time
// fires no due time from before it.
func TestSchedule_StartTimeAfterATakeover(t *testing.T) {
	ma, _, _, _, _ := twoNodesWithStores(t, time.Hour)
	trig := scheduleTrigger("n-1")
	start := time.Now().UTC().Truncate(24 * time.Hour).Add(10*24*time.Hour + 12*time.Hour)
	trig.Schedule.StartTime = &start
	require.NoError(t, ma.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), trig))

	node := nodeOf(t, ma)
	node.tick(t, start.Add(time.Hour), 0, "02:00 has not come since the start")
	node.tick(t, start.Add(14*time.Hour), 1, "the first due time after the start")
}

// claimCountingStore is a trigger store that counts the claims asked of it.
type claimCountingStore struct {
	business.TriggerStore
	claims *int
}

func (s claimCountingStore) ClaimScheduleDue(ctx context.Context, triggerID string, due, through time.Time) (bool, time.Time, error) {
	*s.claims++
	return s.TriggerStore.(business.TriggerScheduleClaimer).ClaimScheduleDue(ctx, triggerID, due, through)
}

// TestSchedule_ADeletedTriggerIsPassedInOneStep: a node that has not seen a trigger's delete
// and still holds a due time from long ago asks for one claim, fires nothing and holds no
// due time from before now, also when an earlier claim outlived the trigger.
func TestSchedule_ADeletedTriggerIsPassedInOneStep(t *testing.T) {
	for _, claimLeft := range []bool{false, true} {
		t.Run(fmt.Sprintf("claim left %t", claimLeft), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "triggers.db")
			sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = sm.Close() })
			ts, claims := sm.GetTriggerStore(), 0
			m := restartedManager(t, claimCountingStore{TriggerStore: ts, claims: &claims})
			m.SetSetupAuthorizer(allowAllAuthorizer{})
			require.NoError(t, m.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("n-1")))
			node := nodeOf(t, m)
			due, err := node.cs.GetNextExecutionTime("n-1")
			require.NoError(t, err)
			now := due.Add(30*24*time.Hour + time.Minute)
			require.NoError(t, ts.DeleteTrigger(context.Background(), "n-1"))
			if claimLeft { // as by a node of an earlier build, whose delete does not know claims
				db, err := sql.Open("sqlite", path)
				require.NoError(t, err)
				_, err = db.Exec(`INSERT INTO trigger_schedule_claims VALUES ('n-1', ?)`, due.Add(-24*time.Hour).UnixMicro())
				require.NoError(t, err)
				require.NoError(t, db.Close())
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			node.cs.checkAndExecuteDueTriggers(ctx, now)
			node.cs.fires.Wait()
			require.NoError(t, ctx.Err(), "the tick ends by itself")
			assert.Empty(t, node.started.GetExecutions())
			assert.Equal(t, 1, claims)
			next, err := node.cs.GetNextExecutionTime("n-1")
			require.NoError(t, err)
			assert.True(t, next.After(now), "%s", next)
		})
	}
}
