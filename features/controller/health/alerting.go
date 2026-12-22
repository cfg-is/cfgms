// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package health

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/pkg/logging"
	notifif "github.com/cfgis/cfgms/pkg/notification/interfaces"
)

// alertEmailTimeout bounds one alert email delivery, dial plus conversation.
const alertEmailTimeout = 30 * time.Second

// AlertManager manages threshold-based alerting and notifications
type AlertManager interface {
	// Start begins alert monitoring
	Start(ctx context.Context) error

	// Stop halts alert monitoring
	Stop() error

	// EvaluateMetrics checks metrics against thresholds and generates alerts
	EvaluateMetrics(metrics *ControllerMetrics) error

	// GetActiveAlerts returns all active alerts
	GetActiveAlerts() []Alert

	// GetAlertHistory returns alerts within the specified time range
	GetAlertHistory(start, end time.Time) []Alert

	// AddThreshold adds a new threshold configuration
	AddThreshold(threshold Threshold) error

	// RemoveThreshold removes a threshold configuration
	RemoveThreshold(metricName string) error
}

// SMTPConfig defines SMTP server configuration for email alerts
type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	To       []string
	UseTLS   bool
}

// DefaultAlertManager implements AlertManager
type DefaultAlertManager struct {
	mu sync.RWMutex

	// Thresholds configuration
	thresholds map[string]Threshold // key: metric name

	// Alert state
	activeAlerts   map[string]*Alert // key: alert ID
	alertHistory   []Alert
	breachTracking map[string]time.Time // key: metric name, value: first breach time

	// Rate limiting
	lastNotification map[string]time.Time // key: metric name, value: last notification time
	rateLimitPeriod  time.Duration        // minimum time between notifications for same issue

	// Email configuration
	smtpConfig SMTPConfig

	// Control
	ctx        context.Context
	cancelFunc context.CancelFunc
	wg         sync.WaitGroup
	started    bool
}

// NewAlertManager creates a new alert manager
func NewAlertManager(thresholds []Threshold, smtpConfig SMTPConfig) *DefaultAlertManager {
	thresholdMap := make(map[string]Threshold)
	for _, t := range thresholds {
		thresholdMap[t.MetricName] = t
	}

	return &DefaultAlertManager{
		thresholds:       thresholdMap,
		activeAlerts:     make(map[string]*Alert),
		alertHistory:     make([]Alert, 0),
		breachTracking:   make(map[string]time.Time),
		lastNotification: make(map[string]time.Time),
		rateLimitPeriod:  15 * time.Minute, // 1 alert per 15 minutes per issue
		smtpConfig:       smtpConfig,
	}
}

// Start begins alert monitoring
func (m *DefaultAlertManager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.started {
		return fmt.Errorf("alert manager already started")
	}

	m.ctx, m.cancelFunc = context.WithCancel(ctx)
	m.started = true

	return nil
}

// Stop halts alert monitoring
func (m *DefaultAlertManager) Stop() error {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return fmt.Errorf("alert manager not started")
	}

	m.cancelFunc()
	m.started = false
	m.mu.Unlock()

	m.wg.Wait()
	return nil
}

// EvaluateMetrics checks metrics against thresholds and generates alerts
func (m *DefaultAlertManager) EvaluateMetrics(metrics *ControllerMetrics) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()

	// Evaluate each threshold
	for metricName, threshold := range m.thresholds {
		// Extract metric value
		value, metricType, err := m.extractMetricValue(metrics, metricName)
		if err != nil {
			continue // Skip if metric not found
		}

		// Check if threshold is breached
		breached := m.evaluateThreshold(value, threshold)

		if breached {
			// Track breach time
			if _, exists := m.breachTracking[metricName]; !exists {
				m.breachTracking[metricName] = now
			}

			firstBreachTime := m.breachTracking[metricName]
			breachDuration := now.Sub(firstBreachTime)

			// Only alert if breach duration exceeds threshold duration
			if breachDuration >= threshold.Duration {
				// Check if this is a CRITICAL severity threshold
				if threshold.Severity == SeverityCritical {
					// Check rate limiting
					if lastNotif, exists := m.lastNotification[metricName]; exists {
						if now.Sub(lastNotif) < m.rateLimitPeriod {
							continue // Rate limited
						}
					}

					// Create or update alert
					m.createOrUpdateAlert(metricName, metricType, threshold, value, firstBreachTime, now)

					// Send notification
					if err := m.sendEmailNotification(metricName, metricType, threshold, value); err != nil {
						// Log error but don't fail; the text can carry SMTP server replies
						logging.ForModule("controller.health").Warn("Failed to send alert email",
							"error", logging.SanitizeLogValue(err.Error()))
					}

					// Update last notification time
					m.lastNotification[metricName] = now
				}
			}
		} else {
			// Threshold not breached - resolve any active alerts
			m.resolveAlert(metricName, now)
			delete(m.breachTracking, metricName)
		}
	}

	return nil
}

// extractMetricValue extracts a specific metric value from ControllerMetrics
func (m *DefaultAlertManager) extractMetricValue(metrics *ControllerMetrics, metricName string) (float64, MetricType, error) {
	// Transport metrics
	if metrics.Transport != nil {
		switch metricName {
		case "transport_connected_stewards":
			return float64(metrics.Transport.ConnectedStewards), MetricTypeTransport, nil
		case "transport_stream_errors":
			return float64(metrics.Transport.StreamErrors), MetricTypeTransport, nil
		case "transport_messages_sent":
			return float64(metrics.Transport.MessagesSent), MetricTypeTransport, nil
		case "transport_messages_received":
			return float64(metrics.Transport.MessagesReceived), MetricTypeTransport, nil
		case "transport_reconnection_attempts":
			return float64(metrics.Transport.ReconnectionAttempts), MetricTypeTransport, nil
		}
	}

	// Storage metrics
	if metrics.Storage != nil {
		switch metricName {
		case "storage_pool_utilization":
			return metrics.Storage.PoolUtilization, MetricTypeStorage, nil
		case "storage_avg_latency_ms":
			return metrics.Storage.AvgQueryLatencyMs, MetricTypeStorage, nil
		case "storage_p95_latency_ms":
			return metrics.Storage.P95QueryLatencyMs, MetricTypeStorage, nil
		case "storage_slow_queries":
			return float64(metrics.Storage.SlowQueryCount), MetricTypeStorage, nil
		case "storage_query_errors":
			return float64(metrics.Storage.QueryErrors), MetricTypeStorage, nil
		}
	}

	// Application metrics
	if metrics.Application != nil {
		switch metricName {
		case "workflow_queue_depth":
			return float64(metrics.Application.WorkflowQueueDepth), MetricTypeApplication, nil
		case "workflow_max_wait_time":
			return metrics.Application.WorkflowMaxWaitTime, MetricTypeApplication, nil
		case "script_queue_depth":
			return float64(metrics.Application.ScriptQueueDepth), MetricTypeApplication, nil
		case "script_max_wait_time":
			return metrics.Application.ScriptMaxWaitTime, MetricTypeApplication, nil
		case "config_queue_depth":
			return float64(metrics.Application.ConfigQueueDepth), MetricTypeApplication, nil
		}
	}

	// System metrics
	if metrics.System != nil {
		return systemMetricValue(metrics.System, metricName)
	}

	return 0, "", fmt.Errorf("metric not found: %s", metricName)
}

// systemMetricValue extracts a system-section metric. Host memory statistics
// that could not be read are not a measurement, so memory_percent then returns
// an error and no threshold is evaluated against its 0 placeholder.
func systemMetricValue(s *SystemMetrics, metricName string) (float64, MetricType, error) {
	switch metricName {
	case "cpu_percent":
		return s.CPUPercent, MetricTypeSystem, nil
	case "memory_percent":
		if s.MemoryUnavailable {
			return 0, "", fmt.Errorf("metric unavailable: %s", metricName)
		}
		return s.MemoryPercent, MetricTypeSystem, nil
	case "goroutine_count":
		return float64(s.GoroutineCount), MetricTypeSystem, nil
	case "heap_bytes":
		return float64(s.HeapBytes), MetricTypeSystem, nil
	}

	return 0, "", fmt.Errorf("metric not found: %s", metricName)
}

// evaluateThreshold checks if a value breaches the threshold
func (m *DefaultAlertManager) evaluateThreshold(value float64, threshold Threshold) bool {
	switch threshold.Operator {
	case ">":
		return value > threshold.Value
	case ">=":
		return value >= threshold.Value
	case "<":
		return value < threshold.Value
	case "<=":
		return value <= threshold.Value
	case "==":
		return value == threshold.Value
	default:
		return false
	}
}

// createOrUpdateAlert creates a new alert or updates an existing one
func (m *DefaultAlertManager) createOrUpdateAlert(
	metricName string,
	metricType MetricType,
	threshold Threshold,
	currentValue float64,
	firstBreachTime, lastBreachTime time.Time,
) {
	// Check if alert already exists
	var alert *Alert
	for _, a := range m.activeAlerts {
		if a.MetricName == metricName && a.Status == "active" {
			alert = a
			break
		}
	}

	if alert == nil {
		// Create new alert
		alert = &Alert{
			ID:              uuid.New().String(),
			Timestamp:       firstBreachTime,
			Severity:        threshold.Severity,
			Title:           fmt.Sprintf("%s threshold breached", metricName),
			Description:     fmt.Sprintf("%s is %s %.2f (threshold: %.2f)", metricName, threshold.Operator, currentValue, threshold.Value),
			MetricType:      metricType,
			MetricName:      metricName,
			CurrentValue:    currentValue,
			ThresholdValue:  threshold.Value,
			Status:          "active",
			FirstBreachTime: firstBreachTime,
			LastBreachTime:  lastBreachTime,
		}
		m.activeAlerts[alert.ID] = alert
		m.alertHistory = append(m.alertHistory, *alert)
	} else {
		// Update existing alert
		alert.LastBreachTime = lastBreachTime
		alert.CurrentValue = currentValue
		alert.Description = fmt.Sprintf("%s is %s %.2f (threshold: %.2f)", metricName, threshold.Operator, currentValue, threshold.Value)
	}
}

// resolveAlert resolves an active alert
func (m *DefaultAlertManager) resolveAlert(metricName string, resolvedAt time.Time) {
	for _, alert := range m.activeAlerts {
		if alert.MetricName == metricName && alert.Status == "active" {
			alert.Status = "resolved"
			alert.ResolvedAt = &resolvedAt
			delete(m.activeAlerts, alert.ID)
		}
	}
}

// sendEmailNotification sends an email alert notification
func (m *DefaultAlertManager) sendEmailNotification(
	metricName string,
	metricType MetricType,
	threshold Threshold,
	currentValue float64,
) error {
	if m.smtpConfig.Host == "" {
		return nil // Email not configured
	}

	// Build email message
	subject := fmt.Sprintf("[CRITICAL] CFGMS Controller Alert: %s", metricName)
	body := fmt.Sprintf(`CFGMS Controller Health Alert

Severity: CRITICAL
Metric Type: %s
Metric Name: %s
Current Value: %.2f
Threshold: %s %.2f
Time: %s

This alert indicates that the controller metric has exceeded its configured threshold.
Please investigate the controller health and take appropriate action.

---
This is an automated alert from CFGMS Controller Health Monitoring.
`, metricType, metricName, currentValue, threshold.Operator, threshold.Value, time.Now().Format(time.RFC3339))

	notifier, err := notifif.CreateNotifierFromConfig("smtp", m.alertEmailProviderConfig())
	if err != nil {
		return fmt.Errorf("failed to create alert email notifier: %w", err)
	}

	base := m.ctx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithTimeout(base, alertEmailTimeout)
	defer cancel()

	result, err := notifier.Send(ctx, notifif.Message{
		To:      m.smtpConfig.To,
		Subject: subject,
		Body:    body,
	})
	if err != nil {
		return fmt.Errorf("failed to send alert email: %w", err)
	}
	if failed := result.Failed(); len(failed) > 0 {
		return fmt.Errorf("alert email not accepted for %d of %d recipients", len(failed), len(result.Recipients))
	}
	return nil
}

// alertEmailProviderConfig maps SMTPConfig onto the smtp notification
// provider's configuration keys. TLS is mandatory in the provider: UseTLS
// selects implicit TLS, otherwise the connection is upgraded with STARTTLS.
func (m *DefaultAlertManager) alertEmailProviderConfig() map[string]interface{} {
	security := "starttls"
	if m.smtpConfig.UseTLS {
		security = "implicit_tls"
	}
	cfg := map[string]interface{}{
		"host":     m.smtpConfig.Host,
		"security": security,
		"from":     m.smtpConfig.From,
	}
	if m.smtpConfig.Port != 0 {
		cfg["port"] = m.smtpConfig.Port
	}
	if m.smtpConfig.Username != "" {
		cfg["username"] = m.smtpConfig.Username
	}
	if m.smtpConfig.Password != "" {
		cfg["password"] = m.smtpConfig.Password
	}
	return cfg
}

// GetActiveAlerts returns all active alerts
func (m *DefaultAlertManager) GetActiveAlerts() []Alert {
	m.mu.RLock()
	defer m.mu.RUnlock()

	alerts := make([]Alert, 0, len(m.activeAlerts))
	for _, alert := range m.activeAlerts {
		alerts = append(alerts, *alert)
	}

	return alerts
}

// GetAlertHistory returns alerts within the specified time range
func (m *DefaultAlertManager) GetAlertHistory(start, end time.Time) []Alert {
	m.mu.RLock()
	defer m.mu.RUnlock()

	alerts := make([]Alert, 0)
	for _, alert := range m.alertHistory {
		if alert.Timestamp.After(start) && alert.Timestamp.Before(end) {
			alerts = append(alerts, alert)
		}
	}

	return alerts
}

// AddThreshold adds a new threshold configuration
func (m *DefaultAlertManager) AddThreshold(threshold Threshold) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.thresholds[threshold.MetricName] = threshold
	return nil
}

// RemoveThreshold removes a threshold configuration
func (m *DefaultAlertManager) RemoveThreshold(metricName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.thresholds, metricName)
	return nil
}

// DefaultThresholds returns the default threshold configurations
func DefaultThresholds() []Threshold {
	return []Threshold{
		{
			MetricName: "transport_stream_errors",
			Value:      100,
			Operator:   ">",
			Severity:   SeverityCritical,
			Duration:   5 * time.Minute,
		},
		{
			MetricName: "workflow_queue_depth",
			Value:      500,
			Operator:   ">",
			Severity:   SeverityCritical,
			Duration:   5 * time.Minute,
		},
		{
			MetricName: "script_queue_depth",
			Value:      500,
			Operator:   ">",
			Severity:   SeverityCritical,
			Duration:   5 * time.Minute,
		},
		{
			MetricName: "storage_p95_latency_ms",
			Value:      1000,
			Operator:   ">",
			Severity:   SeverityCritical,
			Duration:   5 * time.Minute,
		},
		{
			MetricName: "cpu_percent",
			Value:      90,
			Operator:   ">",
			Severity:   SeverityCritical,
			Duration:   10 * time.Minute,
		},
		{
			MetricName: "memory_percent",
			Value:      90,
			Operator:   ">",
			Severity:   SeverityCritical,
			Duration:   10 * time.Minute,
		},
	}
}
