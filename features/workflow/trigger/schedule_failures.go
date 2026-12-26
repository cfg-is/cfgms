// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"errors"
	"fmt"
	"time"
)

// ScheduleFailures is the starts of a schedule that failed in a row since the trigger was
// last changed. It is stored with the fire record, so every node answers the same, and a
// restart or a takeover of the scheduler does not start a stopped schedule again. Every
// change to the trigger (update, claim, enable, disable) removes it.
type ScheduleFailures struct {
	Count int `json:"count"`
	// StoppedAt is when error_handling stopped the schedule, zero while it runs.
	StoppedAt time.Time `json:"stopped_at,omitzero"`
}

// errScheduleStopped: a due time came while the schedule is stopped; nothing was started.
var errScheduleStopped = errors.New("the schedule is stopped by its error handling")

// scheduleStopped reports whether error_handling stopped the schedule of t, which is active.
func (t *Trigger) scheduleStopped() bool {
	return t.Status == TriggerStatusActive && t.ScheduleFailures != nil && !t.ScheduleFailures.StoppedAt.IsZero()
}

func (f *ScheduleFailures) inARow() int {
	if f == nil {
		return 0
	}
	return f.Count
}

// stopSentence is the Trigger.StatusReason of a stopped schedule.
func (f *ScheduleFailures) stopSentence() string {
	starts := "1 failed start"
	if f.Count > 1 {
		starts = fmt.Sprintf("%d failed starts in a row", f.Count)
	}
	return fmt.Sprintf("error_handling stopped the schedule at %s after %s; change the trigger, or disable and enable it, to start the schedule again",
		f.StoppedAt.UTC().Format(time.RFC3339), starts)
}

// countScheduledStart counts rec, a fire of stored's schedule, in stored.ScheduleFailures: a
// start ends the failures in a row, a failed one adds to them and stops the schedule when
// error_handling says so. A fire decided on the trigger as it was before a change does not
// count, and a start that was already under way does not lift a stop.
func countScheduledStart(stored *Trigger, rec FireRecord) {
	handling := stored.ErrorHandling
	if rec.Kind != string(TriggerTypeSchedule) || handling == nil || !rec.decidedOn.Equal(stored.UpdatedAt) {
		return
	}
	if stored.scheduleStopped() {
		return
	}
	if rec.Outcome == FireOutcomeStarted {
		stored.ScheduleFailures = nil
		return
	}
	next := ScheduleFailures{Count: stored.ScheduleFailures.inARow() + 1}
	limit := handling.MaxConsecutiveFailures
	if handling.OnError == TriggerErrorActionPause || handling.OnError == TriggerErrorActionDisable || (limit > 0 && next.Count >= limit) {
		next.StoppedAt = rec.At
	}
	stored.ScheduleFailures = &next
}
