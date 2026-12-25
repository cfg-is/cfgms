// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/lease"
	"github.com/cfgis/cfgms/pkg/logging"
)

// CronScheduler implements the Scheduler interface for cron-based scheduling
type CronScheduler struct {
	logger            *logging.ModuleLogger
	triggerManager    TriggerManager
	workflowTrigger   WorkflowTrigger
	scheduledTriggers map[string]*scheduledTrigger
	mutex             sync.RWMutex
	running           bool
	stopChan          chan struct{}
	tickerInterval    time.Duration
	leaseJob          lease.SingletonJob
	fires             sync.WaitGroup // the starts of due triggers still running
}

// scheduledTrigger represents a scheduled trigger with its next execution time
type scheduledTrigger struct {
	trigger *Trigger
	// nextRun is when this node fires next: due, plus the jitter it drew when it armed
	// the schedule. due is a time the schedule names, so it is the same on every node.
	nextRun time.Time
	due     time.Time
	// since is when this schedule was set: due is after it, except for the one time that a
	// schedule it replaced left (dueLeftBy).
	since        time.Time
	timing       ScheduleConfig // the configuration it was armed with
	cronSchedule *CronSchedule
	enabled      bool
	// nextDue is the next due time last answered (nextDueLocked). nextRun is not that: it
	// moves only on the node that fires.
	nextDue time.Time
}

// CronSchedule represents a parsed cron expression
type CronSchedule struct {
	second   CronField
	minute   CronField
	hour     CronField
	day      CronField
	month    CronField
	weekday  CronField
	timezone *time.Location
}

// CronField represents a single field in a cron expression
type CronField struct {
	values   []int
	wildcard bool
	step     int
	rangeMin int
	rangeMax int
}

// NewCronScheduler creates a new cron-based scheduler
func NewCronScheduler(triggerManager TriggerManager, workflowTrigger WorkflowTrigger) *CronScheduler {
	logger := logging.ForModule("workflow.trigger.scheduler").WithField("component", "cron_scheduler")

	return &CronScheduler{
		logger:            logger,
		triggerManager:    triggerManager,
		workflowTrigger:   workflowTrigger,
		scheduledTriggers: make(map[string]*scheduledTrigger),
		stopChan:          make(chan struct{}),
		tickerInterval:    time.Minute, // Check every minute for due executions
	}
}

// SetTickerInterval sets the scheduler check interval (useful for testing)
func (cs *CronScheduler) SetTickerInterval(interval time.Duration) {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()
	cs.tickerInterval = interval
}

// SetLeaseJob wires the cluster-singleton lease claim (ADR-031 Decision 4)
// checkAndExecuteDueTriggers runs behind each tick. Safe to call at any time,
// including after Start (the next tick reads the newly set value) — Start may
// run before a caller can wire this. A never-set (zero-value) lease job runs
// every cycle unconditionally, the correct behavior for a single-node
// deployment.
func (cs *CronScheduler) SetLeaseJob(job lease.SingletonJob) {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()
	cs.leaseJob = job
}

func (cs *CronScheduler) getLeaseJob() lease.SingletonJob {
	cs.mutex.RLock()
	defer cs.mutex.RUnlock()
	return cs.leaseJob
}

// Start starts the cron scheduler
func (cs *CronScheduler) Start(ctx context.Context) error {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()

	if cs.running {
		return fmt.Errorf("scheduler is already running")
	}

	tenantID := extractTenantFromContext(ctx)
	logger := cs.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Starting cron scheduler")

	cs.running = true
	cs.stopChan = make(chan struct{}) // Reinitialize for restartability after Stop()
	go cs.schedulerLoop(ctx)

	logger.InfoCtx(ctx, "Cron scheduler started successfully")
	return nil
}

// Stop stops the cron scheduler
func (cs *CronScheduler) Stop(ctx context.Context) error {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()

	if !cs.running {
		return fmt.Errorf("scheduler is not running")
	}

	tenantID := extractTenantFromContext(ctx)
	logger := cs.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Stopping cron scheduler")

	cs.running = false
	close(cs.stopChan)

	logger.InfoCtx(ctx, "Cron scheduler stopped successfully")
	return nil
}

// ScheduleWorkflow arms trigger's schedule from since, in place of the schedule armed for it
// (keepDue). One that cannot run is refused and leaves the trigger with none.
func (cs *CronScheduler) ScheduleWorkflow(ctx context.Context, trigger *Trigger, since time.Time) error {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()
	replaced := cs.scheduledTriggers[trigger.ID]
	delete(cs.scheduledTriggers, trigger.ID)

	if trigger.Type != TriggerTypeSchedule || trigger.Schedule == nil {
		return fmt.Errorf("trigger %s is not a schedule trigger", trigger.ID)
	}

	tenantID := extractTenantFromContext(ctx)
	logger := cs.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Scheduling workflow trigger",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName),
		"cron_expression", logging.SanitizeLogValue(trigger.Schedule.CronExpression))

	cronSchedule, due, err := cs.firstDue(trigger.Schedule, since)
	if err != nil {
		logger.WarnCtx(ctx, "Schedule cannot run",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"cron_expression", logging.SanitizeLogValue(trigger.Schedule.CronExpression),
			"error", logging.SanitizeLogValue(err.Error()))
		return err
	}
	// Create scheduled trigger. The *Trigger is shared with the trigger manager (the
	// scheduler updates its schedule statistics in place); the fire path never reads it
	// beyond the ID: trigger.Firer re-reads the trigger from the store at every fire.
	scheduledTrig := &scheduledTrigger{
		trigger:      trigger,
		nextRun:      due.Add(cs.drawJitter(trigger.Schedule.Jitter)),
		due:          due,
		since:        since,
		timing:       *trigger.Schedule,
		cronSchedule: cronSchedule,
		enabled:      trigger.Schedule.Enabled,
	}
	cs.keepDue(scheduledTrig, replaced)

	cs.scheduledTriggers[trigger.ID] = scheduledTrig

	logger.InfoCtx(ctx, "Workflow trigger scheduled successfully",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"next_run", logging.SanitizeLogValue(scheduledTrig.nextRun.Format(time.RFC3339)),
		"timezone", logging.SanitizeLogValue(cronSchedule.timezone.String()))

	return nil
}

// drawJitter is a random delay below jitter seconds, none when jitter is not set.
func (cs *CronScheduler) drawJitter(jitter int) time.Duration {
	if jitter <= 0 {
		return 0
	}
	seconds, err := rand.Int(rand.Reader, big.NewInt(int64(jitter)))
	if err != nil {
		cs.logger.Warn("Failed to generate secure random for jitter, skipping jitter", "error", logging.SanitizeLogValue(err.Error()))
		return 0
	}
	return time.Duration(seconds.Int64()) * time.Second
}

// UnscheduleWorkflow removes a scheduled workflow
func (cs *CronScheduler) UnscheduleWorkflow(ctx context.Context, triggerID string) error {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()

	tenantID := extractTenantFromContext(ctx)
	logger := cs.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	if _, exists := cs.scheduledTriggers[triggerID]; !exists {
		logger.WarnCtx(ctx, "Attempted to unschedule non-existent trigger",
			"trigger_id", logging.RedactedID(triggerID))
		return fmt.Errorf("trigger %s is not scheduled", triggerID)
	}

	delete(cs.scheduledTriggers, triggerID)

	logger.InfoCtx(ctx, "Workflow trigger unscheduled successfully",
		"trigger_id", logging.RedactedID(triggerID))

	return nil
}

// schedulerLoop is the main scheduler loop that checks for due executions
func (cs *CronScheduler) schedulerLoop(ctx context.Context) {
	ticker := time.NewTicker(cs.tickerInterval)
	defer ticker.Stop()

	tenantID := extractTenantFromContext(ctx)
	logger := cs.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Scheduler loop started",
		"check_interval", cs.tickerInterval.String())

	for {
		select {
		case <-ctx.Done():
			logger.InfoCtx(ctx, "Scheduler loop stopped due to context cancellation")
			return
		case <-cs.stopChan:
			logger.InfoCtx(ctx, "Scheduler loop stopped due to stop signal")
			return
		case now := <-ticker.C:
			cs.getLeaseJob().RunIfLeader(ctx, func(ctx context.Context) {
				cs.checkAndExecuteDueTriggers(ctx, now)
			})
		}
	}
}

// checkAndExecuteDueTriggers checks for due triggers and executes them
func (cs *CronScheduler) checkAndExecuteDueTriggers(ctx context.Context, now time.Time) {
	cs.mutex.RLock()
	dueTriggers := make([]*scheduledTrigger, 0)

	for _, scheduled := range cs.scheduledTriggers {
		// A disabled entry never fires, whether its time has passed or is exactly now.
		if scheduled.enabled && !scheduled.nextRun.After(now) {
			dueTriggers = append(dueTriggers, scheduled)
		}
	}
	cs.mutex.RUnlock()

	if len(dueTriggers) == 0 {
		return
	}

	tenantID := extractTenantFromContext(ctx)
	logger := cs.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Found due triggers for execution",
		"count", len(dueTriggers),
		"check_time", now.Format(time.RFC3339))

	for _, scheduled := range dueTriggers {
		cs.executeDueTrigger(ctx, scheduled, now)
	}
}

// executeDueTrigger executes a single due trigger
func (cs *CronScheduler) executeDueTrigger(ctx context.Context, scheduled *scheduledTrigger, now time.Time) {
	trigger := scheduled.trigger

	tenantID := extractTenantFromContext(ctx)
	logger := cs.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Executing scheduled trigger",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName),
		"scheduled_time", scheduled.nextRun.Format(time.RFC3339),
		"actual_time", now.Format(time.RFC3339))

	// Check if trigger should still run (max runs limit)
	if trigger.Schedule.MaxRuns > 0 && trigger.Schedule.CurrentRuns >= trigger.Schedule.MaxRuns {
		logger.InfoCtx(ctx, "Trigger has reached maximum runs limit",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"current_runs", trigger.Schedule.CurrentRuns,
			"max_runs", trigger.Schedule.MaxRuns)

		// Disable the trigger
		cs.disableTrigger(trigger.ID)
		return
	}

	// Check if trigger is within valid time window
	if !cs.isWithinTimeWindow(trigger.Schedule, now) {
		logger.InfoCtx(ctx, "Trigger execution outside valid time window",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"current_time", now.Format(time.RFC3339))

		// Calculate next run and continue
		cs.advance(scheduled, now)
		return
	}

	if !cs.claimDue(ctx, scheduled, now) {
		return
	}

	// Prepare trigger data
	triggerData := map[string]interface{}{
		"trigger_type":    "schedule",
		"trigger_id":      trigger.ID,
		"scheduled_time":  scheduled.nextRun,
		"execution_time":  now,
		"cron_expression": trigger.Schedule.CronExpression,
	}

	// Execute the workflow
	// #nosec G118 -- scheduled workflow execution intentionally outlives this
	// scheduler tick and applies the trigger's configured timeout when present.
	cs.fires.Go(func() {
		// The triggered execution belongs to the trigger's own tenant, not whatever
		// (usually absent) tenant the scheduler's own long-lived Start(ctx) carried —
		// the caller who owns this trigger is who debug_engine.StartDebugSession
		// must match against later (Issue #4326).
		execCtx := context.WithValue(context.Background(), ctxkeys.TenantID, trigger.TenantID)
		// trigger.Timeout is applied by the WorkflowTrigger as the execution's own
		// timeout: a context timeout here, cancelled when this goroutine returns,
		// ended the asynchronous execution almost as soon as it started (Issue #4658).

		execution, err := cs.workflowTrigger.TriggerWorkflow(execCtx, trigger, triggerData)
		if err != nil {
			logger.ErrorCtx(execCtx, "Failed to trigger workflow",
				"trigger_id", logging.SanitizeLogValue(trigger.ID),
				"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName),
				"error", logging.SanitizeLogValue(err.Error()))

			// Handle trigger error based on error handling configuration
			cs.handleTriggerError(execCtx, trigger, err)
			return
		}

		logger.InfoCtx(execCtx, "Workflow triggered successfully",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName),
			"execution_id", logging.SanitizeLogValue(execution.ID))

		// Update trigger statistics
		cs.updateTriggerStatistics(trigger.ID)
	})

	// Calculate next run time
	cs.advance(scheduled, now)

	logger.InfoCtx(ctx, "Next execution scheduled",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"next_run", scheduled.nextRun.Format(time.RFC3339))
}

// firstDue reads config and finds the first time after now it is due. A schedule that
// cannot run is refused with a SetupError whose message says why.
func (cs *CronScheduler) firstDue(config *ScheduleConfig, now time.Time) (*CronSchedule, time.Time, error) {
	schedule, err := cs.parseCronExpression(config.CronExpression, config.Timezone)
	if err != nil {
		return nil, time.Time{}, scheduleRefusal(err.Error())
	}
	due := cs.nextDueAfter(schedule, config, now)
	if due.IsZero() {
		return nil, time.Time{}, scheduleRefusal("it names a date that never comes")
	}
	return schedule, due, nil
}

// scheduleRefusal refuses a schedule that cannot run because of why.
func scheduleRefusal(why string) *SetupError {
	return NewSetupError(ErrSetupInvalid, ReasonScheduleInvalid, capDetail("the schedule cannot run: "+why))
}

// cronFields are the fields of a cron expression in order, with the values each takes.
var cronFields = [...]struct {
	name     string
	min, max int
}{{"second", 0, 59}, {"minute", 0, 59}, {"hour", 0, 23}, {"day", 1, 31}, {"month", 1, 12}, {"weekday", 0, 6}}

// parseCronExpression parses a cron expression into a CronSchedule. Its errors are shown to
// the person who set the schedule up.
func (cs *CronScheduler) parseCronExpression(expression, timezone string) (*CronSchedule, error) {
	fields := strings.Fields(expression)
	switch len(fields) {
	case len(cronFields):
	case len(cronFields) - 1:
		fields = append([]string{"0"}, fields...) // without seconds: due at second 0
	case 0:
		return nil, fmt.Errorf("the cron expression is missing")
	default:
		return nil, fmt.Errorf("a cron expression has 5 or 6 fields, this one has %d", len(fields))
	}

	tz, err := time.LoadLocation(timezone) // "" is UTC
	if err != nil {
		return nil, fmt.Errorf("time zone %q is not known", timezone)
	}

	var parsed [len(cronFields)]CronField
	for i, f := range cronFields {
		if parsed[i], err = parseCronField(fields[i], f.min, f.max); err != nil {
			return nil, fmt.Errorf("%s field: %w", f.name, err)
		}
	}
	return &CronSchedule{
		second:   parsed[0],
		minute:   parsed[1],
		hour:     parsed[2],
		day:      parsed[3],
		month:    parsed[4],
		weekday:  parsed[5],
		timezone: tz,
	}, nil
}

// parseCronField parses a single cron field: *, or a comma list of values and ranges, with
// an optional step for * and the ranges (*/5, 1-10/2).
func parseCronField(field string, min, max int) (CronField, error) {
	if field == "*" {
		return CronField{wildcard: true, rangeMin: min, rangeMax: max}, nil
	}
	items, stepText, stepped := strings.Cut(field, "/")
	step := 1
	if stepped {
		var err error
		if step, err = strconv.Atoi(stepText); err != nil || step <= 0 {
			return CronField{}, fmt.Errorf("step %q is not a number above 0", stepText)
		}
	}
	if items == "*" {
		items = fmt.Sprintf("%d-%d", min, max)
	}

	var values []int
	for _, item := range strings.Split(items, ",") {
		start, end, err := parseCronItem(item, min, max)
		if err != nil {
			return CronField{}, err
		}
		for i := start; i <= end; i += step {
			values = append(values, i)
		}
	}
	return CronField{values: values, step: step, rangeMin: min, rangeMax: max}, nil
}

// parseCronItem parses one value, or a range of them, inside min-max.
func parseCronItem(item string, min, max int) (start, end int, err error) {
	first, last, isRange := strings.Cut(item, "-")
	if start, err = strconv.Atoi(first); err != nil {
		return 0, 0, fmt.Errorf("%q is not a number", first)
	}
	end = start
	if isRange {
		if end, err = strconv.Atoi(last); err != nil || last[0] == '-' {
			return 0, 0, fmt.Errorf("%q is not a number", last)
		}
	}
	if start < min || end > max || start > end {
		return 0, 0, fmt.Errorf("%s is not inside %d-%d", item, min, max)
	}
	return start, end, nil
}

// cronSearchYears bounds the search for a schedule's next time. The rarest date a cron
// expression can name, 29 February on a given weekday, comes back within 40 years.
const cronSearchYears = 40

// calculateNextRun is the first time after from that schedule names; the zero time when
// it names none (31 February, for example).
func (cs *CronScheduler) calculateNextRun(schedule *CronSchedule, from time.Time) time.Time {
	unit := time.Second
	if schedule.second.wildcard {
		unit = time.Minute // any second: the schedule is due once in a minute it names
	}
	next := from.In(schedule.timezone).Truncate(unit).Add(unit)
	limit := next.AddDate(cronSearchYears, 0, 0)
	for next.Before(limit) {
		switch {
		case !cs.hourMatches(schedule, next):
			// To the next hour of the clock on the wall, which a time zone can start at any minute.
			next = next.Add(time.Hour - time.Duration(next.Minute())*time.Minute - time.Duration(next.Second())*time.Second)
		case !cs.fieldMatches(schedule.minute, next.Minute()):
			next = next.Add(time.Minute - time.Duration(next.Second())*time.Second)
		case !cs.fieldMatches(schedule.second, next.Second()):
			next = next.Add(time.Second)
		default:
			return next
		}
	}
	return time.Time{}
}

// hourMatches checks if the date and hour of t match the cron schedule
func (cs *CronScheduler) hourMatches(schedule *CronSchedule, t time.Time) bool {
	return cs.fieldMatches(schedule.hour, t.Hour()) &&
		cs.fieldMatches(schedule.day, t.Day()) &&
		cs.fieldMatches(schedule.month, int(t.Month())) &&
		cs.fieldMatches(schedule.weekday, int(t.Weekday()))
}

// nextDueAfter is the first due time of a schedule after from, none before its start time.
func (cs *CronScheduler) nextDueAfter(schedule *CronSchedule, config *ScheduleConfig, from time.Time) time.Time {
	if config.StartTime != nil && from.Before(*config.StartTime) {
		from = config.StartTime.Add(-time.Nanosecond) // a schedule due at its start time runs
	}
	return cs.calculateNextRun(schedule, from)
}

// fieldMatches checks if a value matches a cron field
func (cs *CronScheduler) fieldMatches(field CronField, value int) bool {
	if field.wildcard {
		return true
	}

	for _, v := range field.values {
		if v == value {
			return true
		}
	}

	return false
}

// isWithinTimeWindow checks if the current time is within the trigger's valid time window
func (cs *CronScheduler) isWithinTimeWindow(schedule *ScheduleConfig, now time.Time) bool {
	if schedule.StartTime != nil && now.Before(*schedule.StartTime) {
		return false
	}

	if schedule.EndTime != nil && now.After(*schedule.EndTime) {
		return false
	}

	return true
}

// disableTrigger disables a trigger
func (cs *CronScheduler) disableTrigger(triggerID string) {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()

	if scheduled, exists := cs.scheduledTriggers[triggerID]; exists {
		scheduled.enabled = false
	}
}

// updateTriggerStatistics updates execution statistics for a trigger
func (cs *CronScheduler) updateTriggerStatistics(triggerID string) {
	cs.mutex.Lock()
	defer cs.mutex.Unlock()

	if scheduled, exists := cs.scheduledTriggers[triggerID]; exists {
		scheduled.trigger.Schedule.CurrentRuns++
		scheduled.trigger.Schedule.LastExecution = &time.Time{}
		*scheduled.trigger.Schedule.LastExecution = time.Now()
	}
}

// handleTriggerError handles errors that occur during trigger execution
func (cs *CronScheduler) handleTriggerError(ctx context.Context, trigger *Trigger, err error) {
	tenantID := extractTenantFromContext(ctx)
	logger := cs.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	if trigger.ErrorHandling == nil {
		logger.ErrorCtx(ctx, "Trigger error with no error handling configured",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}

	// Increment consecutive failure count
	trigger.ErrorHandling.CurrentConsecutiveFailures++

	logger.ErrorCtx(ctx, "Handling trigger error",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"consecutive_failures", trigger.ErrorHandling.CurrentConsecutiveFailures,
		"max_failures", trigger.ErrorHandling.MaxConsecutiveFailures,
		"action", logging.SanitizeLogValue(string(trigger.ErrorHandling.OnError)),
		"error", logging.SanitizeLogValue(err.Error()))

	// Check if we should disable the trigger
	if trigger.ErrorHandling.MaxConsecutiveFailures > 0 &&
		trigger.ErrorHandling.CurrentConsecutiveFailures >= trigger.ErrorHandling.MaxConsecutiveFailures {

		logger.WarnCtx(ctx, "Disabling trigger due to consecutive failures",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"consecutive_failures", trigger.ErrorHandling.CurrentConsecutiveFailures)

		cs.disableTrigger(trigger.ID)
		return
	}

	// Handle based on configured action
	switch trigger.ErrorHandling.OnError {
	case TriggerErrorActionPause:
		logger.InfoCtx(ctx, "Pausing trigger due to error",
			"trigger_id", logging.SanitizeLogValue(trigger.ID))
		cs.disableTrigger(trigger.ID)

	case TriggerErrorActionDisable:
		logger.InfoCtx(ctx, "Disabling trigger due to error",
			"trigger_id", logging.SanitizeLogValue(trigger.ID))
		cs.disableTrigger(trigger.ID)

	case TriggerErrorActionNotify:
		// TODO: Implement notification system integration
		logger.InfoCtx(ctx, "Sending error notification for trigger",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"channels", sanitizedLogValues(trigger.ErrorHandling.NotificationChannels))

	case TriggerErrorActionContinue:
		logger.InfoCtx(ctx, "Continuing trigger operation despite error",
			"trigger_id", logging.SanitizeLogValue(trigger.ID))
	}
}

// GetScheduledTriggers returns a copy of all scheduled triggers (for testing/monitoring)
func (cs *CronScheduler) GetScheduledTriggers() map[string]*Trigger {
	cs.mutex.RLock()
	defer cs.mutex.RUnlock()

	result := make(map[string]*Trigger)
	for id, scheduled := range cs.scheduledTriggers {
		result[id] = scheduled.trigger
	}

	return result
}

// GetNextExecutionTime returns the next execution time for a trigger (for testing/monitoring)
func (cs *CronScheduler) GetNextExecutionTime(triggerID string) (*time.Time, error) {
	cs.mutex.RLock()
	defer cs.mutex.RUnlock()

	scheduled, exists := cs.scheduledTriggers[triggerID]
	if !exists {
		return nil, fmt.Errorf("trigger %s is not scheduled", triggerID)
	}

	return &scheduled.nextRun, nil
}

// sanitizedLogValues is values with each element passed through logging.SanitizeLogValue, so a
// list field keeps its []string type in the log entry.
func sanitizedLogValues(values []string) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = logging.SanitizeLogValue(v)
	}
	return out
}
