// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package logging - Global logging provider manager for CFGMS time-series logging
package logging

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	eventbusInterfaces "github.com/cfgis/cfgms/pkg/eventbus/interfaces"
	channelBus "github.com/cfgis/cfgms/pkg/eventbus/providers/channel"
	"github.com/cfgis/cfgms/pkg/logging/interfaces"
	"github.com/cfgis/cfgms/pkg/logging/subscribers/syslog"
	"github.com/cfgis/cfgms/pkg/logging/subscribers/systemlog"
)

// LoggingManager manages the global logging provider and subscribers
// for all CFGMS components to write structured logs
type LoggingManager struct {
	provider     interfaces.LoggingProvider
	config       *LoggingConfig
	batchBuffer  []interfaces.LogEntry
	batchMutex   sync.Mutex
	stopBatching chan struct{}
	batchingWg   sync.WaitGroup // tracks the batchingRoutine goroutine lifetime

	// eventBus fans out log entries to subscribers asynchronously.
	eventBus eventbusInterfaces.EventBus

	// lifecycle guards initialized and the provider/event bus lifetime: every
	// public operation holds RLock for the whole call, Close holds Lock, so a
	// call that passed the initialized check never uses a closed provider.
	// Close-internal paths (flushBatch, batchingRoutine) must not take it.
	lifecycle     sync.RWMutex
	initialized   bool
	defaultFields map[string]interface{}
}

// LoggingConfig holds configuration for the logging system
type LoggingConfig struct {
	// Provider selection
	Provider string                 `yaml:"provider" json:"provider"` // Provider name (e.g., "file", "timescale")
	Config   map[string]interface{} `yaml:"config" json:"config"`     // Provider-specific configuration

	// Global logging settings
	Level       string `yaml:"level" json:"level"`               // Minimum log level (DEBUG, INFO, WARN, ERROR, FATAL)
	ServiceName string `yaml:"service_name" json:"service_name"` // Service identifier
	Component   string `yaml:"component" json:"component"`       // Component identifier

	// Performance settings
	BatchSize     int           `yaml:"batch_size" json:"batch_size"`         // Batch size for bulk writes
	FlushInterval time.Duration `yaml:"flush_interval" json:"flush_interval"` // Auto-flush interval
	AsyncWrites   bool          `yaml:"async_writes" json:"async_writes"`     // Enable asynchronous writes
	BufferSize    int           `yaml:"buffer_size" json:"buffer_size"`       // Internal buffer size

	// Retention settings (provider-dependent)
	RetentionDays int  `yaml:"retention_days" json:"retention_days"` // Log retention period
	CompressLogs  bool `yaml:"compress_logs" json:"compress_logs"`   // Enable log compression

	// Multi-tenant settings
	TenantIsolation bool `yaml:"tenant_isolation" json:"tenant_isolation"` // Enable tenant isolation in logs

	// Enhanced correlation tracking
	EnableCorrelation bool `yaml:"enable_correlation" json:"enable_correlation"` // Enable automatic correlation IDs
	EnableTracing     bool `yaml:"enable_tracing" json:"enable_tracing"`         // Enable OpenTelemetry integration

	// Event subscriber configuration (optional)
	Subscribers []SubscriberConfig `yaml:"subscribers" json:"subscribers"` // Event subscribers for real-time forwarding
}

// SubscriberConfig holds configuration for event subscribers
type SubscriberConfig struct {
	Type    string                 `yaml:"type" json:"type"`       // Subscriber type (e.g., "syslog", "webhook")
	Config  map[string]interface{} `yaml:"config" json:"config"`   // Subscriber-specific configuration
	Enabled bool                   `yaml:"enabled" json:"enabled"` // Enable/disable subscriber
}

// DefaultLoggingConfig returns a sensible default configuration
func DefaultLoggingConfig(serviceName, component string) *LoggingConfig {
	return &LoggingConfig{
		Provider:          "file", // Default to file-based logging
		Config:            make(map[string]interface{}),
		Level:             "INFO",
		ServiceName:       serviceName,
		Component:         component,
		BatchSize:         100,
		FlushInterval:     5 * time.Second,
		AsyncWrites:       true,
		BufferSize:        1000,
		RetentionDays:     30,
		CompressLogs:      true,
		TenantIsolation:   true,
		EnableCorrelation: true,
		EnableTracing:     true,
	}
}

// GlobalLoggingManager is the singleton instance for global logging
var (
	globalManager *LoggingManager
	managerMutex  sync.RWMutex
)

// InitializeGlobalLogging initializes the global logging provider system
func InitializeGlobalLogging(config *LoggingConfig) error {
	managerMutex.Lock()
	defer managerMutex.Unlock()

	if globalManager != nil && globalManager.isInitialized() {
		// Close existing provider before initializing new one
		if err := globalManager.Close(); err != nil {
			fmt.Printf("Warning: failed to close existing logging provider: %v\n", err)
		}
	}

	manager, err := NewLoggingManager(config)
	if err != nil {
		return fmt.Errorf("failed to create logging manager: %w", err)
	}

	globalManager = manager
	return nil
}

// GetGlobalLoggingManager returns the global logging manager
func GetGlobalLoggingManager() *LoggingManager {
	managerMutex.RLock()
	defer managerMutex.RUnlock()
	return globalManager
}

// NewLoggingManager creates a new logging manager with the specified configuration
func NewLoggingManager(config *LoggingConfig) (*LoggingManager, error) {
	if config == nil {
		config = DefaultLoggingConfig("cfgms", "unknown")
	}

	// Create the logging provider
	provider, err := interfaces.CreateLoggingProviderFromConfig(config.Provider, config.Config)
	if err != nil {
		return nil, fmt.Errorf("failed to create logging provider: %w", err)
	}

	bufSize := config.BufferSize
	if bufSize <= 0 {
		bufSize = 1000
	}

	// Create manager
	manager := &LoggingManager{
		provider:      provider,
		config:        config,
		batchBuffer:   make([]interfaces.LogEntry, 0, config.BatchSize),
		stopBatching:  make(chan struct{}),
		defaultFields: make(map[string]interface{}),
		eventBus:      channelBus.New(bufSize),
	}

	// Set default fields
	manager.defaultFields["service_name"] = config.ServiceName
	manager.defaultFields["component"] = config.Component

	// Register config-declared subscribers (e.g. syslog) with the bus.
	if err := manager.initializeSubscribers(); err != nil {
		_ = provider.Close()
		_ = manager.eventBus.Close()
		return nil, fmt.Errorf("failed to initialize subscribers: %w", err)
	}

	// Start batching routine if async writes are enabled
	if config.AsyncWrites && config.BatchSize > 1 {
		manager.batchingWg.Add(1)
		go func() {
			defer manager.batchingWg.Done()
			manager.batchingRoutine()
		}()
	}

	manager.initialized = true
	return manager, nil
}

// isInitialized reports whether the manager is open for use.
func (m *LoggingManager) isInitialized() bool {
	m.lifecycle.RLock()
	defer m.lifecycle.RUnlock()
	return m.initialized
}

// WriteEntry writes a single log entry using the global provider
func (m *LoggingManager) WriteEntry(ctx context.Context, entry interfaces.LogEntry) error {
	m.lifecycle.RLock()
	defer m.lifecycle.RUnlock()

	if !m.initialized {
		return fmt.Errorf("logging manager not initialized")
	}

	// Enhance entry with default fields
	m.enhanceLogEntry(&entry, ctx)

	// Check log level filtering
	if !m.shouldLog(entry.Level) {
		return nil
	}

	var err error

	// Use batching for async writes
	if m.config.AsyncWrites && m.config.BatchSize > 1 {
		err = m.addToBatch(entry)
	} else {
		// Direct write for synchronous mode
		err = m.provider.WriteEntry(ctx, entry)
	}

	// If primary storage succeeded, fan out to subscribers via the bus (best effort).
	if err == nil {
		m.eventBus.Publish(entry)
	}

	return err
}

// WriteBatch writes multiple log entries efficiently
func (m *LoggingManager) WriteBatch(ctx context.Context, entries []interfaces.LogEntry) error {
	m.lifecycle.RLock()
	defer m.lifecycle.RUnlock()

	if !m.initialized {
		return fmt.Errorf("logging manager not initialized")
	}

	// Enhance all entries
	filteredEntries := make([]interfaces.LogEntry, 0, len(entries))
	for _, entry := range entries {
		m.enhanceLogEntry(&entry, ctx)
		if m.shouldLog(entry.Level) {
			filteredEntries = append(filteredEntries, entry)
		}
	}

	if len(filteredEntries) == 0 {
		return nil
	}

	return m.provider.WriteBatch(ctx, filteredEntries)
}

// QueryTimeRange queries log entries within a time range
func (m *LoggingManager) QueryTimeRange(ctx context.Context, query interfaces.TimeRangeQuery) ([]interfaces.LogEntry, error) {
	m.lifecycle.RLock()
	defer m.lifecycle.RUnlock()

	if !m.initialized {
		return nil, fmt.Errorf("logging manager not initialized")
	}

	return m.provider.QueryTimeRange(ctx, query)
}

// QueryCount returns count of log entries matching criteria
func (m *LoggingManager) QueryCount(ctx context.Context, query interfaces.CountQuery) (int64, error) {
	m.lifecycle.RLock()
	defer m.lifecycle.RUnlock()

	if !m.initialized {
		return 0, fmt.Errorf("logging manager not initialized")
	}

	return m.provider.QueryCount(ctx, query)
}

// GetStats returns operational statistics
func (m *LoggingManager) GetStats(ctx context.Context) (interfaces.ProviderStats, error) {
	m.lifecycle.RLock()
	defer m.lifecycle.RUnlock()

	if !m.initialized {
		return interfaces.ProviderStats{}, fmt.Errorf("logging manager not initialized")
	}

	return m.provider.GetStats(ctx)
}

// Flush forces all pending writes to be committed
func (m *LoggingManager) Flush(ctx context.Context) error {
	m.lifecycle.RLock()
	defer m.lifecycle.RUnlock()

	if !m.initialized {
		return fmt.Errorf("logging manager not initialized")
	}

	// Flush any pending batch
	if err := m.flushBatch(ctx); err != nil {
		return err
	}

	return m.provider.Flush(ctx)
}

// FlushFailures counts the flushes that may have lost entries (see
// interfaces.FlushFailureCounter). It is zero for a provider that has no count.
func (m *LoggingManager) FlushFailures() uint64 {
	if counter, ok := m.provider.(interfaces.FlushFailureCounter); ok {
		return counter.FlushFailures()
	}
	return 0
}

// HeldSince is the time before which entries may have been deleted, or zero
// when the provider does not say (see interfaces.HeldSinceReporter).
func (m *LoggingManager) HeldSince() (time.Time, error) {
	if reporter, ok := m.provider.(interfaces.HeldSinceReporter); ok {
		return reporter.HeldSince()
	}
	return time.Time{}, nil
}

// Close shuts down the logging manager
func (m *LoggingManager) Close() error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()

	if !m.initialized {
		return nil
	}

	// Signal and wait for the batching goroutine to drain its final flush and
	// exit before closing shared resources (provider, event bus). Without the
	// Wait(), Close() can call provider.Close() while batchingRoutine is still
	// in its final flushBatch → provider.WriteBatch, causing a data race.
	if m.stopBatching != nil {
		close(m.stopBatching)
	}
	m.batchingWg.Wait()

	// Close the event bus (also closes all subscribers).
	if m.eventBus != nil {
		if err := m.eventBus.Close(); err != nil {
			fmt.Printf("Warning: failed to close event bus: %v\n", err)
		}
	}

	// Flush any remaining entries. In the async path this is a no-op because
	// batchingRoutine already performed a final flush before exiting (signaled
	// above). In the sync path (AsyncWrites=false) there is no goroutine so the
	// batchMutex guard is needed to drain any pending entries.
	if err := m.flushBatch(context.Background()); err != nil {
		fmt.Printf("Warning: failed to flush batch during shutdown: %v\n", err)
	}

	// Close provider
	if err := m.provider.Close(); err != nil {
		return fmt.Errorf("failed to close logging provider: %w", err)
	}

	m.initialized = false
	return nil
}

// GetProvider returns the underlying logging provider
func (m *LoggingManager) GetProvider() interfaces.LoggingProvider {
	return m.provider
}

// GetConfig returns the logging configuration
func (m *LoggingManager) GetConfig() *LoggingConfig {
	return m.config
}

// SetDefaultField sets a default field that will be added to all log entries
func (m *LoggingManager) SetDefaultField(key string, value interface{}) {
	m.defaultFields[key] = value
}

// enhanceLogEntry adds default fields and correlation information to log entries
func (m *LoggingManager) enhanceLogEntry(entry *interfaces.LogEntry, ctx context.Context) {
	// Set timestamp if not already set
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}

	// Add default fields
	if entry.Fields == nil {
		entry.Fields = make(map[string]interface{})
	}

	// Add service and component if not already set
	if entry.ServiceName == "" {
		entry.ServiceName = m.config.ServiceName
	}

	if entry.Component == "" {
		entry.Component = m.config.Component
	}

	// Add correlation information if enabled and context is available
	if m.config.EnableCorrelation && ctx != nil {
		if entry.CorrelationID == "" {
			entry.CorrelationID = extractCorrelationID(ctx)
		}

		if m.config.EnableTracing {
			if entry.TraceID == "" || entry.SpanID == "" {
				traceID, spanID := extractTraceInfo(ctx)
				if entry.TraceID == "" {
					entry.TraceID = traceID
				}
				if entry.SpanID == "" {
					entry.SpanID = spanID
				}
			}
		}
	}

	// Add tenant isolation if enabled
	if m.config.TenantIsolation && entry.TenantID == "" {
		// Try to extract tenant ID from context
		if tenantID := extractTenantID(ctx); tenantID != "" {
			entry.TenantID = tenantID
		}
	}

	// Extract session ID from context if not already set
	if entry.SessionID == "" && ctx != nil {
		if sessionID := extractSessionID(ctx); sessionID != "" {
			entry.SessionID = sessionID
		}
	}

	// Extract operation from context and add to fields if not present
	if ctx != nil {
		if operation := extractOperationFromContext(ctx); operation != "" {
			if _, exists := entry.Fields["operation"]; !exists {
				entry.Fields["operation"] = operation
			}
		}
	}

	// Merge default fields (don't override existing fields)
	for key, value := range m.defaultFields {
		if _, exists := entry.Fields[key]; !exists {
			entry.Fields[key] = value
		}
	}
}

// shouldLog checks if the entry should be logged based on configured level
func (m *LoggingManager) shouldLog(level string) bool {
	levelPriority := map[string]int{
		"DEBUG": 0,
		"INFO":  1,
		"WARN":  2,
		"ERROR": 3,
		"FATAL": 4,
	}

	configuredLevel := levelPriority[m.config.Level]
	entryLevel := levelPriority[level]

	return entryLevel >= configuredLevel
}

// addToBatch adds an entry to the batch buffer
func (m *LoggingManager) addToBatch(entry interfaces.LogEntry) error {
	m.batchMutex.Lock()
	defer m.batchMutex.Unlock()

	m.batchBuffer = append(m.batchBuffer, entry)

	// Trigger immediate flush if batch is full
	if len(m.batchBuffer) >= m.config.BatchSize {
		return m.flushBatchLocked(context.Background())
	}

	return nil
}

// flushBatch flushes the current batch
func (m *LoggingManager) flushBatch(ctx context.Context) error {
	m.batchMutex.Lock()
	defer m.batchMutex.Unlock()

	return m.flushBatchLocked(ctx)
}

// flushBatchLocked flushes the current batch (must be called with lock held)
func (m *LoggingManager) flushBatchLocked(ctx context.Context) error {
	if len(m.batchBuffer) == 0 {
		return nil
	}

	// Create copy of batch to avoid holding lock during I/O
	batch := make([]interfaces.LogEntry, len(m.batchBuffer))
	copy(batch, m.batchBuffer)

	// Clear buffer
	m.batchBuffer = m.batchBuffer[:0]

	// Write batch (release lock during I/O)
	m.batchMutex.Unlock()
	err := m.provider.WriteBatch(ctx, batch)
	m.batchMutex.Lock()

	return err
}

// batchingRoutine runs the periodic batch flushing
func (m *LoggingManager) batchingRoutine() {
	ticker := time.NewTicker(m.config.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := m.flushBatch(context.Background()); err != nil {
				fmt.Printf("Warning: failed to flush batch: %v\n", err)
			}
		case <-m.stopBatching:
			// Final flush before stopping
			if err := m.flushBatch(context.Background()); err != nil {
				fmt.Printf("Warning: failed to flush batch during shutdown: %v\n", err)
			}
			return
		}
	}
}

// extractTenantID reads the tenant ID from ctxkeys.TenantID, the single
// canonical context key the authentication middleware sets (Issue #4326).
// This is a logging convenience only — the returned value tags log lines and
// must never be used for an authorization decision. A caller making an
// authorization decision must read ctxkeys.TenantID directly and fail closed
// when it is absent; make check-architecture's TestNoLoggingTenantForAuthorization
// fails the build if an authorization-shaped call site reads the tenant from
// logging.ExtractTenantFromContext instead.
func extractTenantID(ctx context.Context) string {
	if tenantID, ok := ctx.Value(ctxkeys.TenantID).(string); ok {
		return tenantID
	}
	return ""
}

// Global convenience functions that use the global manager

// WriteLog writes a log entry using the global logging manager
func WriteLog(ctx context.Context, level, message string, fields map[string]interface{}) error {
	manager := GetGlobalLoggingManager()
	if manager == nil {
		// Fallback to standard logging if global manager is not initialized
		fmt.Printf("[%s] %s %v\n", level, message, fields)
		return nil
	}

	entry := interfaces.LogEntry{
		Level:   level,
		Message: message,
		Fields:  fields,
	}

	return manager.WriteEntry(ctx, entry)
}

// Debug writes a debug log entry
func Debug(ctx context.Context, message string, fields map[string]interface{}) error {
	return WriteLog(ctx, "DEBUG", message, fields)
}

// Info writes an info log entry
func Info(ctx context.Context, message string, fields map[string]interface{}) error {
	return WriteLog(ctx, "INFO", message, fields)
}

// Warn writes a warning log entry
func Warn(ctx context.Context, message string, fields map[string]interface{}) error {
	return WriteLog(ctx, "WARN", message, fields)
}

// Error writes an error log entry
func Error(ctx context.Context, message string, fields map[string]interface{}) error {
	return WriteLog(ctx, "ERROR", message, fields)
}

// Fatal writes a fatal log entry
func Fatal(ctx context.Context, message string, fields map[string]interface{}) error {
	return WriteLog(ctx, "FATAL", message, fields)
}

// initializeSubscribers creates and registers config-declared subscribers with the event bus.
func (m *LoggingManager) initializeSubscribers() error {
	for i, subscriberConfig := range m.config.Subscribers {
		if !subscriberConfig.Enabled {
			continue
		}

		subscriber, err := m.createSubscriber(subscriberConfig.Type)
		if err != nil {
			return fmt.Errorf("failed to create subscriber %d (%s): %w", i, subscriberConfig.Type, err)
		}

		if err := subscriber.Initialize(subscriberConfig.Config); err != nil {
			return fmt.Errorf("failed to initialize subscriber %d (%s): %w", i, subscriberConfig.Type, err)
		}

		m.eventBus.Subscribe(subscriber)
		fmt.Printf("Initialized logging subscriber: %s - %s\n", subscriber.Name(), subscriber.Description())
	}

	return nil
}

// AddSubscriber registers a subscriber at runtime, delegating to the event bus.
// The subscriber receives entries published after this call returns.
func (m *LoggingManager) AddSubscriber(sub interfaces.LoggingSubscriber) {
	m.eventBus.Subscribe(sub)
}

// createSubscriber creates a subscriber instance by type.
func (m *LoggingManager) createSubscriber(subscriberType string) (interfaces.LoggingSubscriber, error) {
	switch subscriberType {
	case "syslog":
		return syslog.NewSyslogSubscriber(), nil
	case "systemlog":
		return systemlog.NewSubscriber(), nil
	default:
		return nil, fmt.Errorf("unknown subscriber type: %s", subscriberType)
	}
}

// extractSessionID attempts to extract session ID from context
func extractSessionID(ctx context.Context) string {
	if value := ctx.Value(sessionIDKey{}); value != nil {
		if sessionID, ok := value.(string); ok {
			return sessionID
		}
	}

	// Alternative context keys for backward compatibility
	for _, key := range []interface{}{
		"session_id",
		"cfgms_session_id",
	} {
		if value := ctx.Value(key); value != nil {
			if sessionID, ok := value.(string); ok {
				return sessionID
			}
		}
	}

	return ""
}

// extractOperationFromContext attempts to extract operation from context
func extractOperationFromContext(ctx context.Context) string {
	if value := ctx.Value(operationKey{}); value != nil {
		if operation, ok := value.(string); ok {
			return operation
		}
	}

	// Alternative context keys for backward compatibility
	for _, key := range []interface{}{
		"operation",
		"cfgms_operation",
	} {
		if value := ctx.Value(key); value != nil {
			if operation, ok := value.(string); ok {
				return operation
			}
		}
	}

	return ""
}
