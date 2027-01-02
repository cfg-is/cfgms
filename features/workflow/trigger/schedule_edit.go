// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"time"
)

// An edit of an active schedule trigger replaces its armed schedule on every node, each
// when it takes the edit over from the store, which can be before or after a due time.
// Every node arms the schedule from when the edit set it (Trigger.ScheduledAt), not from when
// it takes the edit over, so the outcome is the same on all of them:
//
//   - a due time from before the edit that no node has fired is still fired, once, with the
//     trigger as edited, unless the edited schedule may not run now (it is not enabled, its
//     start_time or end_time excludes now, or max_runs is reached);
//   - after the edit only the times the edited schedule names are due.
//
// No due time is fired twice: a fire claims it in the store (claimDue).
//
// A node that takes over two changes of the schedule at once sees only the later one: the
// store keeps no earlier version. A due time between the two follows the schedule the node
// had armed, so it can fire one that the first change removed, as a node does that has not
// taken over a change yet. The fire passes the same check of its authority as any other.

// keepDue gives next, which takes the place of replaced (nil when nothing was armed), the
// due time that replaced left. A due time that stays the same keeps its jitter.
func (cs *CronScheduler) keepDue(next, replaced *scheduledTrigger) {
	if replaced == nil || !next.enabled {
		return
	}
	if left := cs.dueLeftBy(replaced, next.since); !left.IsZero() {
		next.due, next.nextRun = left, left
	}
	if next.due.Equal(replaced.due) && next.timing.Jitter == replaced.timing.Jitter {
		next.nextRun = replaced.nextRun
	}
}

// dueLeftBy is the last due time of scheduled up to when it was replaced, the zero time
// when it left none. One is enough: a fire claims every due time before it too, and a claim
// of a later time means that this one was fired. This node may never have fired the
// schedule, so what is left can have been fired by another; the claim tells.
func (cs *CronScheduler) dueLeftBy(scheduled *scheduledTrigger, replaced time.Time) time.Time {
	ended := scheduled.timing.EndTime != nil && replaced.After(*scheduled.timing.EndTime)
	if !scheduled.enabled || ended || scheduled.due.After(replaced) {
		return time.Time{}
	}
	first := scheduled.due
	if first.Before(scheduled.since) {
		first = scheduled.since // due was itself left by an earlier schedule
	}
	// From the end, in spans that double, so a time from long ago costs no long walk.
	for span := time.Minute; replaced.Add(-span).After(first); span *= 2 {
		if last := cs.lastDue(scheduled, replaced.Add(-span), replaced); !last.IsZero() {
			return last
		}
	}
	if last := cs.lastDue(scheduled, first, replaced); !last.IsZero() {
		return last
	}
	return scheduled.due
}

// lastDue is the last time after from, up to end, that scheduled is due; the zero time when
// it is not.
func (cs *CronScheduler) lastDue(scheduled *scheduledTrigger, from, end time.Time) (last time.Time) {
	for {
		due := cs.nextDueAfter(scheduled.cronSchedule, &scheduled.timing, from)
		if due.IsZero() || due.After(end) {
			return last
		}
		last, from = due, due
	}
}

// replacesArmed reports whether the scheduler puts next in place of old itself, so that old
// is not unregistered first and its due time is kept: both are active schedules of one
// trigger, which was not inactive in between, nor deleted and created again under its ID (a
// store can round the time it was created). A schedule that error_handling stopped leaves no
// due time: none runs that came while it was stopped. A node that takes over the stop and the
// change that lifts it at once sees only the change, as with two changes of the schedule (above).
func replacesArmed(old, next *Trigger) bool {
	return old.CreatedAt.Sub(next.CreatedAt).Abs() < time.Millisecond &&
		old.Type == TriggerTypeSchedule && next.Type == TriggerTypeSchedule &&
		old.Status == TriggerStatusActive && next.Status == TriggerStatusActive &&
		old.LastDisabledAt.Equal(next.LastDisabledAt) && !old.scheduleStopped()
}

// unregisterForLocked unregisters old, which next takes the place of, unless the scheduler
// replaces it itself. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) unregisterForLocked(ctx context.Context, old, next *Trigger, msg string) {
	if !replacesArmed(old, next) {
		tm.unregisterActiveLocked(ctx, old, msg)
	}
}

// KeepArmed implements Scheduler.
func (cs *CronScheduler) KeepArmed(triggerID string) func() {
	cs.mutex.RLock()
	defer cs.mutex.RUnlock()
	armed := cs.scheduledTriggers[triggerID]
	return func() {
		cs.mutex.Lock()
		defer cs.mutex.Unlock()
		if armed != nil {
			cs.scheduledTriggers[triggerID] = armed
		}
	}
}

// keepArmedLocked is Scheduler.KeepArmed for a write over base; nothing for a base that is
// not this node's active schedule. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) keepArmedLocked(base writeBase) func() {
	if base.fromStore || base.t.Type != TriggerTypeSchedule || base.t.Status != TriggerStatusActive || tm.scheduler == nil {
		return func() {}
	}
	return tm.scheduler.KeepArmed(base.t.ID)
}

// sameTimes reports whether a and b are due at the same times: everything but the jitter and
// the run limit is the same.
func sameTimes(a, b *ScheduleConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.CronExpression == b.CronExpression && a.Timezone == b.Timezone && a.Enabled == b.Enabled &&
		sameTime(a.StartTime, b.StartTime) && sameTime(a.EndTime, b.EndTime)
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// carryScheduledAt keeps next's server-set ScheduledAt from existing, and records it now
// (next.UpdatedAt) when the change is to when the trigger is due, or starts a schedule again
// that error_handling stopped; zero without a schedule.
func carryScheduledAt(next, existing *Trigger) {
	switch {
	case next.Schedule == nil:
		next.ScheduledAt = time.Time{}
	case sameTimes(next.Schedule, existing.Schedule) && !existing.scheduleStopped():
		next.ScheduledAt = existing.ScheduledAt
	default:
		next.ScheduledAt = next.UpdatedAt.UTC()
	}
}

// armedSinceLocked is the time t's schedule counts from: when it was set or t was last made
// active, whatever was changed after that. A trigger stored by an earlier release does not
// say, and counts from its last write. It is not before this node last read the store, since
// what it did not see then was written later (a node that starts fires nothing from before
// its start), and not after now. Both bounds also hold when the clock of the node that wrote
// t is wrong. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) armedSinceLocked(t *Trigger) time.Time {
	since, now := t.ScheduledAt, tm.now()
	if since.IsZero() {
		since = t.UpdatedAt
	}
	for _, floor := range []time.Time{t.LastDisabledAt, tm.storeReadAt} {
		if since.Before(floor) {
			since = floor
		}
	}
	if since.After(now) {
		since = now
	}
	return since
}

// now is the time on this node's clock.
func (tm *TriggerManagerImpl) now() time.Time {
	if tm.clock != nil {
		return tm.clock()
	}
	return time.Now()
}
