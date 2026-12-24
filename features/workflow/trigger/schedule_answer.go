// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import "time"

// answeredCopy is readCopy of t with its schedule as every node answers it: when it is due
// next (Scheduler.AnsweredSchedule) and when it last started a run, read from the stored
// fire history. A trigger with no such fire in its history keeps the time it carries.
func (tm *TriggerManagerImpl) answeredCopy(t *Trigger) *Trigger {
	c := readCopy(t)
	if t.Schedule == nil || tm.scheduler == nil {
		return c
	}
	c.Schedule = tm.scheduler.AnsweredSchedule(t, time.Now())
	if at := lastScheduledStart(t.RecentFires); at != nil {
		c.Schedule.LastExecution = at
	}
	return c
}

// lastScheduledStart is when the schedule last started a run by fires, newest first; nil
// when it lists none.
func lastScheduledStart(fires []FireRecord) *time.Time {
	for _, fire := range fires {
		if fire.Kind == string(TriggerTypeSchedule) && fire.Outcome == FireOutcomeStarted {
			at := fire.At
			return &at
		}
	}
	return nil
}

// AnsweredSchedule is a copy of trigger's schedule, taken under the lock its run
// statistics are written under, with NextExecution the next time after now it is due. That
// is nil when this node has not armed the schedule (the trigger is not active), it is
// disabled, or its end time or run limit leaves no further run. Jitter is not included:
// each node draws its own.
func (cs *CronScheduler) AnsweredSchedule(trigger *Trigger, now time.Time) *ScheduleConfig {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()
	answered := *trigger.Schedule
	answered.NextExecution = nil
	if scheduled, armed := cs.scheduledTriggers[trigger.ID]; armed && scheduled.enabled {
		answered.NextExecution = cs.nextDueLocked(scheduled, now)
	}
	return &answered
}

// nextDueLocked is the next time after now scheduled is due, nil when there is none. It
// keeps the time until it has passed, so a read does not search the calendar again.
// Caller holds cs.mutex for writing.
func (cs *CronScheduler) nextDueLocked(scheduled *scheduledTrigger, now time.Time) *time.Time {
	config := scheduled.trigger.Schedule
	if config.MaxRuns > 0 && config.CurrentRuns >= config.MaxRuns {
		return nil
	}
	if config.StartTime != nil && now.Before(*config.StartTime) {
		now = config.StartTime.Add(-time.Nanosecond) // a schedule due at its start time runs
	}
	if !scheduled.nextDue.After(now) {
		scheduled.nextDue = cs.calculateNextRun(scheduled.cronSchedule, now)
	}
	next := scheduled.nextDue.UTC()
	if config.EndTime != nil && next.After(*config.EndTime) {
		return nil
	}
	return &next
}
