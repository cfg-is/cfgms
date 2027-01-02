// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// LogEntry represents a log entry for SIEM analysis
type LogEntry struct {
	Timestamp time.Time              `json:"timestamp"`
	Level     string                 `json:"level"`
	Message   string                 `json:"message"`
	Fields    map[string]interface{} `json:"fields"`
	Source    string                 `json:"source"`
	TenantID  string                 `json:"tenant_id,omitempty"`
}

// SIEMProcessor implements the SIEMIntegration interface
type SIEMProcessor struct {
	logger             *logging.ModuleLogger
	triggerManager     TriggerManager
	workflowTrigger    WorkflowTrigger
	siemTriggers       map[string]*Trigger
	aggregationData    map[string]*AggregationData
	triggerConditions  map[string][]*SIEMCondition
	mutex              sync.RWMutex
	running            bool
	stopChan           chan struct{}
	logBuffer          chan LogEntry
	bufferSize         int
	cleanupInterval    time.Duration
	aggregationWindows map[string]time.Time
}

// AggregationData holds aggregated data for SIEM analysis
type AggregationData struct {
	Count         int                `json:"count"`
	Sum           map[string]float64 `json:"sum"`
	Average       map[string]float64 `json:"average"`
	GroupedCounts map[string]int     `json:"grouped_counts"`
	LastUpdated   time.Time          `json:"last_updated"`
	WindowStart   time.Time          `json:"window_start"`
	Entries       []LogEntry         `json:"entries"`
	TriggerID     string             `json:"trigger_id"`
}

// NewSIEMProcessor creates a new SIEM integration processor
func NewSIEMProcessor(triggerManager TriggerManager, workflowTrigger WorkflowTrigger) *SIEMProcessor {
	logger := logging.ForModule("workflow.trigger.siem").WithField("component", "processor")

	return &SIEMProcessor{
		logger:             logger,
		triggerManager:     triggerManager,
		workflowTrigger:    workflowTrigger,
		siemTriggers:       make(map[string]*Trigger),
		aggregationData:    make(map[string]*AggregationData),
		triggerConditions:  make(map[string][]*SIEMCondition),
		stopChan:           make(chan struct{}),
		bufferSize:         10000,
		cleanupInterval:    5 * time.Minute,
		aggregationWindows: make(map[string]time.Time),
	}
}

// Start starts the SIEM integration processor
func (sp *SIEMProcessor) Start(ctx context.Context) error {
	sp.mutex.Lock()
	defer sp.mutex.Unlock()

	if sp.running {
		return fmt.Errorf("SIEM processor is already running")
	}

	tenantID := extractTenantFromContext(ctx)
	logger := sp.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Starting SIEM processor",
		"buffer_size", sp.bufferSize,
		"cleanup_interval", sp.cleanupInterval.String())

	// Recreate stopChan so that a processor which was previously stopped (which
	// closes stopChan) can be started again with a fresh signal channel.
	sp.stopChan = make(chan struct{})
	sp.logBuffer = make(chan LogEntry, sp.bufferSize)
	sp.running = true

	// Capture the freshly created channels as locals and hand them to the
	// worker goroutines. The goroutines must not read sp.logBuffer / sp.stopChan
	// directly: a subsequent Start would reassign those fields under the mutex
	// while these goroutines read them without the lock, which is a data race.
	logBuffer := sp.logBuffer
	stopChan := sp.stopChan

	// Start log processing goroutine
	go sp.processLogEntries(ctx, logBuffer, stopChan)

	// Start cleanup goroutine
	go sp.cleanupAggregationData(ctx, stopChan)

	logger.InfoCtx(ctx, "SIEM processor started successfully")
	return nil
}

// Stop stops the SIEM integration processor
func (sp *SIEMProcessor) Stop(ctx context.Context) error {
	sp.mutex.Lock()
	defer sp.mutex.Unlock()

	if !sp.running {
		return fmt.Errorf("SIEM processor is not running")
	}

	tenantID := extractTenantFromContext(ctx)
	logger := sp.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Stopping SIEM processor")

	sp.running = false

	// Close channels only if they haven't been closed already
	select {
	case <-sp.stopChan:
		// Channel already closed
	default:
		close(sp.stopChan)
	}

	// For logBuffer, we need a different approach since it's a buffered channel
	defer func() {
		if r := recover(); r != nil {
			// Channel was already closed, ignore the panic
			// This is expected behavior during shutdown
			_ = r // explicitly ignore the recovered value
		}
	}()
	close(sp.logBuffer)

	logger.InfoCtx(ctx, "SIEM processor stopped successfully")
	return nil
}

// RegisterSIEMTrigger registers a SIEM-based trigger
func (sp *SIEMProcessor) RegisterSIEMTrigger(ctx context.Context, trigger *Trigger) error {
	sp.mutex.Lock()
	defer sp.mutex.Unlock()

	if trigger.Type != TriggerTypeSIEM || trigger.SIEM == nil {
		return fmt.Errorf("trigger %s is not a SIEM trigger", trigger.ID)
	}

	tenantID := extractTenantFromContext(ctx)
	logger := sp.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Registering SIEM trigger",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"event_types", logging.SanitizeLogValue(strings.Join(trigger.SIEM.EventTypes, ",")),
		"window_size", trigger.SIEM.WindowSize.String())

	// Validate SIEM configuration
	if err := validateSIEMConfig(trigger.SIEM); err != nil {
		logger.ErrorCtx(ctx, "Invalid SIEM configuration",
			"trigger_id", logging.SanitizeLogValue(trigger.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("invalid SIEM configuration: %w", err)
	}

	// Store trigger configuration
	// Keep a private copy so Status is not read racily against the manager's
	// trigger; status changes take effect through re-registration.
	registered := *trigger
	trigger = &registered
	sp.siemTriggers[trigger.ID] = trigger
	sp.triggerConditions[trigger.ID] = trigger.SIEM.Conditions

	// Initialize aggregation data
	sp.aggregationData[trigger.ID] = &AggregationData{
		Count:         0,
		Sum:           make(map[string]float64),
		Average:       make(map[string]float64),
		GroupedCounts: make(map[string]int),
		LastUpdated:   time.Now(),
		WindowStart:   time.Now(),
		Entries:       make([]LogEntry, 0),
		TriggerID:     trigger.ID,
	}

	logger.InfoCtx(ctx, "SIEM trigger registered successfully",
		"trigger_id", logging.SanitizeLogValue(trigger.ID))

	return nil
}

// UnregisterSIEMTrigger removes a SIEM-based trigger
func (sp *SIEMProcessor) UnregisterSIEMTrigger(ctx context.Context, triggerID string) error {
	sp.mutex.Lock()
	defer sp.mutex.Unlock()

	tenantID := extractTenantFromContext(ctx)
	logger := sp.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	if _, exists := sp.siemTriggers[triggerID]; !exists {
		logger.WarnCtx(ctx, "Attempted to unregister non-existent SIEM trigger",
			"trigger_id", logging.RedactedID(triggerID))
		return fmt.Errorf("SIEM trigger %s is not registered", triggerID)
	}

	delete(sp.siemTriggers, triggerID)
	delete(sp.triggerConditions, triggerID)
	delete(sp.aggregationData, triggerID)
	delete(sp.aggregationWindows, triggerID)

	logger.InfoCtx(ctx, "SIEM trigger unregistered successfully",
		"trigger_id", logging.RedactedID(triggerID))

	return nil
}

// ProcessLogEntry processes a log entry for SIEM triggers
func (sp *SIEMProcessor) ProcessLogEntry(ctx context.Context, logEntry map[string]interface{}) error {
	if !sp.running {
		return fmt.Errorf("SIEM processor is not running")
	}

	// The entry's tenant is the caller's authenticated tenant and nothing else.
	// An empty tenant never means "all tenants", so a tenantless call is refused.
	tenantID := extractTenantFromContext(ctx)
	if tenantID == "" {
		sp.logger.WarnCtx(ctx, "Refusing SIEM log entry with no tenant in context")
		return fmt.Errorf("log entry refused: no tenant in context")
	}

	// Convert map to LogEntry struct
	entry, err := sp.mapToLogEntry(logEntry)
	if err != nil {
		return fmt.Errorf("failed to convert log entry: %w", err)
	}

	// Stamp the tenant before the entry crosses the buffer: processLogEntry runs
	// later under the Start context, not the caller's.
	entry.TenantID = tenantID

	// Send to buffer for processing
	select {
	case sp.logBuffer <- entry:
		return nil
	default:
		// Buffer is full, drop the log entry
		logger := sp.logger.WithTenant(logging.SanitizeLogValue(tenantID))
		logger.WarnCtx(ctx, "Log buffer full, dropping log entry",
			"source", logging.SanitizeLogValue(entry.Source),
			"message", logging.SanitizeLogValue(entry.Message))
		return fmt.Errorf("log buffer full")
	}
}

// processLogEntries processes log entries from the buffer. The logBuffer and stopChan
// channels are passed in by Start rather than read from the receiver so that a subsequent
// Start reassigning sp.logBuffer / sp.stopChan cannot race with this goroutine.
func (sp *SIEMProcessor) processLogEntries(ctx context.Context, logBuffer <-chan LogEntry, stopChan <-chan struct{}) {
	tenantID := extractTenantFromContext(ctx)
	logger := sp.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Started log entry processing loop")

	for {
		select {
		case <-ctx.Done():
			logger.InfoCtx(ctx, "Log entry processing stopped due to context cancellation")
			return
		case <-stopChan:
			logger.InfoCtx(ctx, "Log entry processing stopped due to stop signal")
			return
		case entry, ok := <-logBuffer:
			if !ok {
				logger.InfoCtx(ctx, "Log buffer closed, stopping processing")
				return
			}
			sp.safeProcessLogEntry(ctx, logger, entry)
		}
	}
}

// safeProcessLogEntry handles one entry and recovers from a panic so a single bad
// entry or trigger cannot end the processing goroutine (and with it the controller).
func (sp *SIEMProcessor) safeProcessLogEntry(ctx context.Context, logger *logging.ModuleLogger, entry LogEntry) {
	defer recoverSIEMPanic(ctx, logger, "Recovered from panic processing SIEM log entry")
	sp.processLogEntry(ctx, entry)
}

// recoverSIEMPanic must be deferred directly. It logs the panic message only; stack
// contents and log entry data are deliberately not logged.
func recoverSIEMPanic(ctx context.Context, logger *logging.ModuleLogger, msg string) {
	if r := recover(); r != nil {
		logger.ErrorCtx(ctx, msg, "panic", logging.SanitizeLogValue(fmt.Sprint(r)))
	}
}

// processLogEntry processes a single log entry against all SIEM triggers
func (sp *SIEMProcessor) processLogEntry(ctx context.Context, entry LogEntry) {
	sp.mutex.RLock()
	triggers := make(map[string]*Trigger)
	for id, trigger := range sp.siemTriggers {
		triggers[id] = trigger
	}
	sp.mutex.RUnlock()

	for triggerID, trigger := range triggers {
		// Tenant scoping comes first: a trigger only ever sees its own tenant's
		// entries. An empty trigger tenant matches nothing.
		if trigger.TenantID == "" || trigger.TenantID != entry.TenantID {
			continue
		}

		if trigger.Status != TriggerStatusActive || !trigger.SIEM.Enabled {
			continue
		}

		// Check if log entry matches trigger's event types
		if !sp.matchesEventTypes(trigger.SIEM.EventTypes, entry) {
			continue
		}

		// Check if log entry matches trigger conditions
		if !sp.matchesConditions(trigger.SIEM.Conditions, entry) {
			continue
		}

		// Add to aggregation data
		sp.addToAggregation(triggerID, entry)

		// Check if threshold is met
		if sp.thresholdMet(triggerID, trigger.SIEM) {
			sp.fireTrigger(ctx, triggerID, trigger)
		}
	}
}

// matchesEventTypes checks if log entry matches any of the specified event types
func (sp *SIEMProcessor) matchesEventTypes(eventTypes []string, entry LogEntry) bool {
	if len(eventTypes) == 0 {
		return true // No filter means accept all
	}

	for _, eventType := range eventTypes {
		// Check against log level
		if strings.EqualFold(eventType, entry.Level) {
			return true
		}

		// Check against source
		if strings.EqualFold(eventType, entry.Source) {
			return true
		}

		// Check against message patterns
		if matched, _ := regexp.MatchString(eventType, entry.Message); matched {
			return true
		}

		// Check against custom fields
		if eventTypeField, exists := entry.Fields["event_type"]; exists {
			if eventTypeStr, ok := eventTypeField.(string); ok {
				if strings.EqualFold(eventType, eventTypeStr) {
					return true
				}
			}
		}
	}

	return false
}

// matchesConditions checks if log entry matches all specified conditions
func (sp *SIEMProcessor) matchesConditions(conditions []*SIEMCondition, entry LogEntry) bool {
	if len(conditions) == 0 {
		return true // No conditions means accept all
	}

	for _, condition := range conditions {
		if !sp.evaluateCondition(condition, entry) {
			return false
		}
	}

	return true
}

// evaluateCondition evaluates a single SIEM condition against a log entry
func (sp *SIEMProcessor) evaluateCondition(condition *SIEMCondition, entry LogEntry) bool {
	var fieldValue interface{}
	var exists bool

	// Get field value
	switch condition.Field {
	case "timestamp":
		fieldValue = entry.Timestamp
	case "level":
		fieldValue = entry.Level
	case "message":
		fieldValue = entry.Message
	case "source":
		fieldValue = entry.Source
	case "tenant_id":
		fieldValue = entry.TenantID
	default:
		// Handle dotted field notation (e.g., "fields.user_id")
		if strings.HasPrefix(condition.Field, "fields.") {
			fieldName := strings.TrimPrefix(condition.Field, "fields.")
			fieldValue, exists = entry.Fields[fieldName]
		} else {
			fieldValue, exists = entry.Fields[condition.Field]
		}
		if !exists && condition.Operator != SIEMOperatorNotExists {
			return false
		}
	}

	// Apply operator
	return sp.applyOperator(condition.Operator, fieldValue, condition.Value, condition.CaseSensitive)
}

// applyOperator applies a SIEM operator to compare field value with condition value
func (sp *SIEMProcessor) applyOperator(operator SIEMOperator, fieldValue, conditionValue interface{}, caseSensitive bool) bool {
	switch operator {
	case SIEMOperatorExists:
		return fieldValue != nil

	case SIEMOperatorNotExists:
		return fieldValue == nil

	case SIEMOperatorEquals:
		return sp.compareValues(fieldValue, conditionValue, caseSensitive) == 0

	case SIEMOperatorNotEquals:
		return sp.compareValues(fieldValue, conditionValue, caseSensitive) != 0

	case SIEMOperatorGreaterThan:
		return sp.compareValues(fieldValue, conditionValue, caseSensitive) > 0

	case SIEMOperatorLessThan:
		return sp.compareValues(fieldValue, conditionValue, caseSensitive) < 0

	case SIEMOperatorContains:
		fieldStr := sp.toString(fieldValue)
		conditionStr := sp.toString(conditionValue)
		if !caseSensitive {
			fieldStr = strings.ToLower(fieldStr)
			conditionStr = strings.ToLower(conditionStr)
		}
		return strings.Contains(fieldStr, conditionStr)

	case SIEMOperatorNotContains:
		fieldStr := sp.toString(fieldValue)
		conditionStr := sp.toString(conditionValue)
		if !caseSensitive {
			fieldStr = strings.ToLower(fieldStr)
			conditionStr = strings.ToLower(conditionStr)
		}
		return !strings.Contains(fieldStr, conditionStr)

	case SIEMOperatorStartsWith:
		fieldStr := sp.toString(fieldValue)
		conditionStr := sp.toString(conditionValue)
		if !caseSensitive {
			fieldStr = strings.ToLower(fieldStr)
			conditionStr = strings.ToLower(conditionStr)
		}
		return strings.HasPrefix(fieldStr, conditionStr)

	case SIEMOperatorEndsWith:
		fieldStr := sp.toString(fieldValue)
		conditionStr := sp.toString(conditionValue)
		if !caseSensitive {
			fieldStr = strings.ToLower(fieldStr)
			conditionStr = strings.ToLower(conditionStr)
		}
		return strings.HasSuffix(fieldStr, conditionStr)

	case SIEMOperatorRegex:
		fieldStr := sp.toString(fieldValue)
		matched, err := regexp.MatchString(regexPattern(conditionValue, caseSensitive), fieldStr)
		return err == nil && matched

	default:
		return false
	}
}

// regexPattern is the expression a regex condition with value matches a field against.
func regexPattern(value interface{}, caseSensitive bool) string {
	pattern := (*SIEMProcessor)(nil).toString(value)
	if caseSensitive {
		return pattern
	}
	return "(?i)" + pattern
}

// compareValues compares two values considering their types
func (sp *SIEMProcessor) compareValues(a, b interface{}, caseSensitive bool) int {
	// Handle nil values
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}

	// Try numeric comparison first
	if aNum, aOk := sp.toFloat64(a); aOk {
		if bNum, bOk := sp.toFloat64(b); bOk {
			if aNum < bNum {
				return -1
			} else if aNum > bNum {
				return 1
			}
			return 0
		}
	}

	// Fall back to string comparison
	aStr := sp.toString(a)
	bStr := sp.toString(b)

	if !caseSensitive {
		aStr = strings.ToLower(aStr)
		bStr = strings.ToLower(bStr)
	}

	return strings.Compare(aStr, bStr)
}

// toString converts any value to string
func (sp *SIEMProcessor) toString(value interface{}) string {
	if value == nil {
		return ""
	}
	if str, ok := value.(string); ok {
		return str
	}
	return fmt.Sprintf("%v", value)
}

// toFloat64 converts a value to float64 if possible
func (sp *SIEMProcessor) toFloat64(value interface{}) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int32:
		return float64(v), true
	case int64:
		return float64(v), true
	case string:
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f, true
		}
	}
	return 0, false
}

// addToAggregation adds a log entry to aggregation data
func (sp *SIEMProcessor) addToAggregation(triggerID string, entry LogEntry) {
	sp.mutex.Lock()
	defer sp.mutex.Unlock()

	aggData, exists := sp.aggregationData[triggerID]
	if !exists {
		return
	}

	trigger := sp.siemTriggers[triggerID]
	if trigger == nil {
		return
	}

	// Check if we need to reset the window
	if time.Since(aggData.WindowStart) > trigger.SIEM.WindowSize {
		sp.resetAggregationWindow(triggerID)
		aggData = sp.aggregationData[triggerID]
	}

	// Add to count
	aggData.Count++

	// Add entry to entries list
	aggData.Entries = append(aggData.Entries, entry)

	// Update aggregation based on configuration
	if trigger.SIEM.Aggregation != nil {
		sp.updateAggregation(aggData, trigger.SIEM.Aggregation, entry)
	}

	aggData.LastUpdated = time.Now()
}

// updateAggregation updates aggregation data based on aggregation rules
func (sp *SIEMProcessor) updateAggregation(aggData *AggregationData, aggregation *SIEMAggregation, entry LogEntry) {
	// Handle grouping
	if len(aggregation.GroupBy) > 0 {
		groupKey := sp.buildGroupKey(aggregation.GroupBy, entry)
		aggData.GroupedCounts[groupKey]++
	}

	// Handle sum aggregation
	if len(aggregation.SumBy) > 0 {
		for _, field := range aggregation.SumBy {
			if value, exists := entry.Fields[field]; exists {
				if numValue, ok := sp.toFloat64(value); ok {
					aggData.Sum[field] += numValue
				}
			}
		}
	}

	// Handle average aggregation (calculated on the fly)
	if len(aggregation.AverageBy) > 0 {
		for _, field := range aggregation.AverageBy {
			if value, exists := entry.Fields[field]; exists {
				if numValue, ok := sp.toFloat64(value); ok {
					currentSum := aggData.Sum[field+"_sum"]
					currentCount := aggData.Sum[field+"_count"]
					aggData.Sum[field+"_sum"] = currentSum + numValue
					aggData.Sum[field+"_count"] = currentCount + 1
					aggData.Average[field] = aggData.Sum[field+"_sum"] / aggData.Sum[field+"_count"]
				}
			}
		}
	}
}

// buildGroupKey builds a group key from specified fields
func (sp *SIEMProcessor) buildGroupKey(groupBy []string, entry LogEntry) string {
	var keyParts []string

	for _, field := range groupBy {
		var value string
		switch field {
		case "level":
			value = entry.Level
		case "source":
			value = entry.Source
		case "tenant_id":
			value = entry.TenantID
		default:
			if fieldValue, exists := entry.Fields[field]; exists {
				value = sp.toString(fieldValue)
			}
		}
		keyParts = append(keyParts, fmt.Sprintf("%s:%s", field, value))
	}

	return strings.Join(keyParts, "|")
}

// thresholdMet checks if the trigger threshold has been met
func (sp *SIEMProcessor) thresholdMet(triggerID string, siemConfig *SIEMConfig) bool {
	sp.mutex.RLock()
	defer sp.mutex.RUnlock()

	aggData, exists := sp.aggregationData[triggerID]
	if !exists || siemConfig.Threshold == nil {
		return false
	}

	threshold := siemConfig.Threshold

	// Check count threshold
	if threshold.Count > 0 && aggData.Count >= threshold.Count {
		return true
	}

	// Check rate threshold (entries per minute)
	if threshold.Rate > 0 {
		duration := time.Since(aggData.WindowStart)
		if duration > 0 {
			rate := float64(aggData.Count) / duration.Minutes()
			if rate >= threshold.Rate {
				return true
			}
		}
	}

	// Check sum threshold
	if threshold.Sum > 0 {
		for _, sum := range aggData.Sum {
			if sum >= threshold.Sum {
				return true
			}
		}
	}

	// Check average threshold
	if threshold.Average > 0 {
		for _, avg := range aggData.Average {
			if avg >= threshold.Average {
				return true
			}
		}
	}

	return false
}

// fireTrigger fires a SIEM trigger
func (sp *SIEMProcessor) fireTrigger(ctx context.Context, triggerID string, trigger *Trigger) {
	tenantID := extractTenantFromContext(ctx)
	logger := sp.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	// Copy the aggregation data under the lock: the entry can be removed by
	// UnregisterSIEMTrigger, and addToAggregation / window resets write these fields.
	sp.mutex.RLock()
	aggData, exists := sp.aggregationData[triggerID]
	if !exists {
		sp.mutex.RUnlock()
		logger.DebugCtx(ctx, "SIEM trigger removed before firing, skipping",
			"trigger_id", logging.SanitizeLogValue(triggerID))
		return
	}
	count := aggData.Count
	windowStart := aggData.WindowStart
	entries := append([]LogEntry(nil), aggData.Entries...)
	groupedCounts := make(map[string]int, len(aggData.GroupedCounts))
	for k, v := range aggData.GroupedCounts {
		groupedCounts[k] = v
	}
	sums := make(map[string]float64, len(aggData.Sum))
	for k, v := range aggData.Sum {
		sums[k] = v
	}
	averages := make(map[string]float64, len(aggData.Average))
	for k, v := range aggData.Average {
		averages[k] = v
	}
	sp.mutex.RUnlock()

	logger.InfoCtx(ctx, "Firing SIEM trigger",
		"trigger_id", logging.SanitizeLogValue(triggerID),
		"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName))

	// Prepare trigger data
	triggerData := map[string]interface{}{
		"trigger_type":      "siem",
		"trigger_id":        triggerID,
		"aggregation_count": count,
		"window_start":      windowStart,
		"window_end":        time.Now(),
		"log_entries":       entries,
		"grouped_counts":    groupedCounts,
		"sum_values":        sums,
		"average_values":    averages,
	}

	// Merge with trigger variables
	for k, v := range trigger.Variables {
		triggerData[k] = v
	}

	// Execute workflow asynchronously
	// #nosec G118 -- SIEM-triggered execution intentionally outlives event
	// ingestion and applies the trigger's configured timeout when present.
	go func() {
		defer recoverSIEMPanic(ctx, logger, "Recovered from panic triggering workflow from SIEM")
		// The triggered execution belongs to the trigger's own tenant, not whatever
		// (usually absent) tenant the SIEM ingestion request carried — the caller
		// who owns this trigger is who debug_engine.StartDebugSession must match
		// against later (Issue #4326).
		execCtx := context.WithValue(context.Background(), ctxkeys.TenantID, trigger.TenantID)
		// trigger.Timeout is applied by the WorkflowTrigger as the execution's own
		// timeout: a context timeout here, cancelled when this goroutine returns,
		// ended the asynchronous execution almost as soon as it started (Issue #4658).

		execution, err := sp.workflowTrigger.TriggerWorkflow(execCtx, trigger, triggerData)
		if err != nil {
			logger.ErrorCtx(execCtx, "Failed to trigger workflow from SIEM",
				"trigger_id", logging.SanitizeLogValue(triggerID),
				"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName),
				"error", logging.SanitizeLogValue(err.Error()))
			return
		}

		logger.InfoCtx(execCtx, "Workflow triggered successfully from SIEM",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"workflow_name", logging.SanitizeLogValue(trigger.WorkflowName),
			"execution_id", logging.SanitizeLogValue(execution.ID))
	}()

	// Reset aggregation window after firing
	sp.mutex.Lock()
	sp.resetAggregationWindow(triggerID)
	sp.mutex.Unlock()
}

// resetAggregationWindow resets the aggregation window for a trigger
// Note: Caller must hold sp.mutex
func (sp *SIEMProcessor) resetAggregationWindow(triggerID string) {
	aggData := sp.aggregationData[triggerID]
	if aggData == nil {
		return
	}

	aggData.Count = 0
	aggData.Sum = make(map[string]float64)
	aggData.Average = make(map[string]float64)
	aggData.GroupedCounts = make(map[string]int)
	aggData.WindowStart = time.Now()
	aggData.Entries = make([]LogEntry, 0)
	aggData.LastUpdated = time.Now()
}

// cleanupAggregationData periodically cleans up old aggregation data. stopChan is passed
// in by Start rather than read from the receiver so a subsequent Start reassigning
// sp.stopChan cannot race with this goroutine.
func (sp *SIEMProcessor) cleanupAggregationData(ctx context.Context, stopChan <-chan struct{}) {
	ticker := time.NewTicker(sp.cleanupInterval)
	defer ticker.Stop()

	tenantID := extractTenantFromContext(ctx)
	logger := sp.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	for {
		select {
		case <-ctx.Done():
			return
		case <-stopChan:
			return
		case <-ticker.C:
			sp.performCleanup(ctx, logger)
		}
	}
}

// performCleanup performs cleanup of old aggregation data
func (sp *SIEMProcessor) performCleanup(ctx context.Context, logger *logging.ModuleLogger) {
	sp.mutex.Lock()
	defer sp.mutex.Unlock()

	now := time.Now()
	cleaned := 0

	for triggerID, aggData := range sp.aggregationData {
		trigger := sp.siemTriggers[triggerID]
		if trigger == nil {
			continue
		}

		// Reset windows that are older than the configured window size
		if now.Sub(aggData.WindowStart) > trigger.SIEM.WindowSize {
			sp.resetAggregationWindow(triggerID)
			cleaned++
		}
	}

	if cleaned > 0 {
		logger.InfoCtx(ctx, "Cleaned up aggregation data",
			"cleaned_windows", cleaned)
	}
}

// validateSIEMConditions refuses a condition with no field or no operator.
func validateSIEMConditions(conditions []*SIEMCondition) error {
	for i, condition := range conditions {
		if condition == nil || condition.Field == "" {
			return fmt.Errorf("condition %d: field is required", i)
		}
		if condition.Operator == "" {
			return fmt.Errorf("condition %d: operator is required", i)
		}
	}
	return nil
}

// validateSIEMConfig validates SIEM trigger configuration
func validateSIEMConfig(config *SIEMConfig) error {
	if config.WindowSize <= 0 {
		return fmt.Errorf("window_size must be greater than 0")
	}

	if config.WindowSize > 24*time.Hour {
		return fmt.Errorf("window_size cannot exceed 24 hours")
	}

	if err := validateSIEMConditions(config.Conditions); err != nil {
		return err
	}

	// Validate threshold
	if config.Threshold != nil {
		threshold := config.Threshold
		if threshold.Count <= 0 && threshold.Rate <= 0 && threshold.Sum <= 0 && threshold.Average <= 0 {
			return fmt.Errorf("at least one threshold value must be greater than 0")
		}
	}

	return nil
}

// mapToLogEntry converts a map to LogEntry struct
func (sp *SIEMProcessor) mapToLogEntry(logEntry map[string]interface{}) (LogEntry, error) {
	entry := LogEntry{
		Fields: make(map[string]interface{}),
	}

	// Extract timestamp
	if ts, exists := logEntry["timestamp"]; exists {
		if timestamp, ok := ts.(time.Time); ok {
			entry.Timestamp = timestamp
		} else if tsStr, ok := ts.(string); ok {
			if parsed, err := time.Parse(time.RFC3339, tsStr); err == nil {
				entry.Timestamp = parsed
			} else {
				// Return error for obviously invalid timestamp strings
				return LogEntry{}, fmt.Errorf("invalid timestamp format: %s", tsStr)
			}
		} else {
			entry.Timestamp = time.Now()
		}
	} else {
		entry.Timestamp = time.Now()
	}

	// Extract standard fields with validation
	if level, exists := logEntry["level"]; exists {
		// Validate level is a proper type (string or nil)
		if level != nil {
			if _, ok := level.(string); !ok {
				return LogEntry{}, fmt.Errorf("invalid level type: expected string, got %T", level)
			}
		}
		entry.Level = sp.toString(level)
	}

	if message, exists := logEntry["message"]; exists {
		entry.Message = sp.toString(message)
	}

	if source, exists := logEntry["source"]; exists {
		entry.Source = sp.toString(source)
	}

	// A payload "tenant_id" is deliberately ignored: ProcessLogEntry stamps the
	// caller's authenticated tenant.

	// Copy all other fields
	for k, v := range logEntry {
		if k != "timestamp" && k != "level" && k != "message" && k != "source" && k != "tenant_id" {
			if k == "fields" {
				// Special handling for nested fields
				if fieldsMap, ok := v.(map[string]interface{}); ok {
					for fieldKey, fieldValue := range fieldsMap {
						entry.Fields[fieldKey] = fieldValue
					}
				}
			} else {
				entry.Fields[k] = v
			}
		}
	}

	return entry, nil
}

// GetSIEMStatistics returns statistics for all SIEM triggers (for monitoring)
func (sp *SIEMProcessor) GetSIEMStatistics() map[string]*AggregationData {
	sp.mutex.RLock()
	defer sp.mutex.RUnlock()

	result := make(map[string]*AggregationData)
	for id, data := range sp.aggregationData {
		// Create a copy to avoid concurrent modification
		dataCopy := *data
		dataCopy.Entries = make([]LogEntry, len(data.Entries))
		copy(dataCopy.Entries, data.Entries)

		groupedCountsCopy := make(map[string]int)
		for k, v := range data.GroupedCounts {
			groupedCountsCopy[k] = v
		}
		dataCopy.GroupedCounts = groupedCountsCopy

		sumCopy := make(map[string]float64)
		for k, v := range data.Sum {
			sumCopy[k] = v
		}
		dataCopy.Sum = sumCopy

		avgCopy := make(map[string]float64)
		for k, v := range data.Average {
			avgCopy[k] = v
		}
		dataCopy.Average = avgCopy

		result[id] = &dataCopy
	}

	return result
}

// GetRegisteredSIEMTriggers returns all registered SIEM triggers (for monitoring)
func (sp *SIEMProcessor) GetRegisteredSIEMTriggers() map[string]*Trigger {
	sp.mutex.RLock()
	defer sp.mutex.RUnlock()

	result := make(map[string]*Trigger)
	for id, trigger := range sp.siemTriggers {
		result[id] = trigger
	}

	return result
}
