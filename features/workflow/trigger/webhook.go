// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/unicode/norm"

	"golang.org/x/time/rate"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// errBearerAuthRateLimited is returned when the bearer token auth failure rate limit is exceeded.
var errBearerAuthRateLimited = errors.New("bearer auth rate limit exceeded")

// errBasicAuthUnauthorized is returned when Basic auth credentials are missing or invalid.
var errBasicAuthUnauthorized = errors.New("basic auth unauthorized")

// errPayloadValidationFailed is returned when a webhook payload fails schema or structural validation.
var errPayloadValidationFailed = errors.New("payload validation failed")

// errWebhookProcessorNotRunning is returned when a payload is delivered to a
// processor that has not been started or has been stopped: it fires nothing.
var errWebhookProcessorNotRunning = errors.New("webhook trigger processor is not running")

// HTTPWebhookHandler is the in-process webhook trigger processor. It keeps the
// registered webhook triggers, validates a delivered payload, checks it against
// the trigger's configured authentication (a trigger with none configured is not
// authenticated), maps it to workflow variables and fires the workflow through
// WorkflowTrigger.TriggerWorkflow, the fire-time authorization point.
//
// It opens no network listener and serves no HTTP route: the controller has no
// inbound event route. Callers hand it a payload through HandleWebhook. The type
// name is historical.
type HTTPWebhookHandler struct {
	logger              *logging.ModuleLogger
	triggerManager      TriggerManager
	workflowTrigger     WorkflowTrigger
	webhooks            map[string]*Trigger
	authFailureLimiters map[string]*rate.Limiter
	mutex               sync.RWMutex
	running             bool
	workflowWg          sync.WaitGroup // tracks asynchronous workflow goroutines
}

// NewHTTPWebhookHandler creates the in-process webhook trigger processor. It
// opens no socket.
func NewHTTPWebhookHandler(triggerManager TriggerManager, workflowTrigger WorkflowTrigger) *HTTPWebhookHandler {
	return &HTTPWebhookHandler{
		logger:              logging.ForModule("workflow.trigger.webhook").WithField("component", "webhook_processor"),
		triggerManager:      triggerManager,
		workflowTrigger:     workflowTrigger,
		webhooks:            make(map[string]*Trigger),
		authFailureLimiters: make(map[string]*rate.Limiter),
	}
}

// Start marks the processor running. It opens no listener.
func (wh *HTTPWebhookHandler) Start(ctx context.Context) error {
	wh.mutex.Lock()
	defer wh.mutex.Unlock()

	if wh.running {
		return fmt.Errorf("webhook handler is already running")
	}

	wh.running = true

	wh.logger.WithTenant(logging.SanitizeLogValue(extractTenantFromContext(ctx))).InfoCtx(ctx, "Webhook trigger processor started")

	return nil
}

// Stop marks the processor stopped and waits for in-flight workflow goroutines.
// HandleWebhook adds to workflowWg only while holding wh.mutex and seeing
// running set, so once stop has cleared running no new run can start and the
// Wait below covers every run that did.
func (wh *HTTPWebhookHandler) Stop(ctx context.Context) error {
	err := wh.stop(ctx)
	// Wait outside wh.mutex: the workflow goroutines take it to update statistics.
	wh.workflowWg.Wait()
	return err
}

func (wh *HTTPWebhookHandler) stop(ctx context.Context) error {
	wh.mutex.Lock()
	defer wh.mutex.Unlock()

	if !wh.running {
		return fmt.Errorf("webhook handler is not running")
	}

	wh.running = false

	wh.logger.WithTenant(logging.SanitizeLogValue(extractTenantFromContext(ctx))).InfoCtx(ctx, "Webhook trigger processor stopped")

	return nil
}

// RegisterWebhook registers a webhook endpoint for a trigger
func (wh *HTTPWebhookHandler) RegisterWebhook(ctx context.Context, trigger *Trigger) error {
	wh.mutex.Lock()
	defer wh.mutex.Unlock()

	if trigger.Type != TriggerTypeWebhook || trigger.Webhook == nil {
		return fmt.Errorf("trigger %s is not a webhook trigger", trigger.ID)
	}

	tenantID := extractTenantFromContext(ctx)
	logger := wh.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Registering webhook endpoint",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"path", logging.SanitizeLogValue(trigger.Webhook.Path),
		"methods", logging.SanitizeLogValue(strings.Join(trigger.Webhook.Method, ",")))

	// Store webhook configuration
	// Keep a private copy so Status is not read racily against the manager's
	// trigger; status changes take effect through re-registration.
	registered := *trigger
	trigger = &registered
	wh.webhooks[trigger.ID] = trigger

	logger.InfoCtx(ctx, "Webhook trigger registered successfully",
		"trigger_id", logging.SanitizeLogValue(trigger.ID),
		"path", logging.SanitizeLogValue(trigger.Webhook.Path))

	return nil
}

// UnregisterWebhook removes a webhook endpoint
func (wh *HTTPWebhookHandler) UnregisterWebhook(ctx context.Context, triggerID string) error {
	wh.mutex.Lock()
	defer wh.mutex.Unlock()

	tenantID := extractTenantFromContext(ctx)
	logger := wh.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	trigger, exists := wh.webhooks[triggerID]
	if !exists {
		logger.WarnCtx(ctx, "Attempted to unregister non-existent webhook",
			"trigger_id", logging.SanitizeLogValue(triggerID))
		return fmt.Errorf("webhook trigger %s is not registered", triggerID)
	}

	delete(wh.webhooks, triggerID)
	delete(wh.authFailureLimiters, triggerID)

	logger.InfoCtx(ctx, "Webhook trigger unregistered successfully",
		"trigger_id", logging.SanitizeLogValue(triggerID),
		"path", logging.SanitizeLogValue(trigger.Webhook.Path))

	return nil
}

// HandleWebhook processes a webhook delivery in-process: it validates the
// payload, checks it against the trigger's configured authentication, maps it
// to variables and fires the workflow. A trigger with no authentication
// configured does not authenticate the payload at all. A processor that is not
// running refuses the delivery and fires nothing.
func (wh *HTTPWebhookHandler) HandleWebhook(ctx context.Context, triggerID string, payload []byte, headers map[string]string) (*TriggerExecution, error) {
	trigger, err := wh.deliverableTrigger(triggerID)
	if err != nil {
		return nil, err
	}

	tenantID := extractTenantFromContext(ctx)
	logger := wh.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Processing webhook request",
		"trigger_id", logging.SanitizeLogValue(triggerID),
		"payload_size", len(payload))

	// Create trigger execution record — store only sanitized headers to prevent
	// bearer tokens and credentials from leaking into persisted execution records.
	execution := &TriggerExecution{
		ID:        generateExecutionID(),
		TriggerID: triggerID,
		Status:    TriggerExecutionStatusPending,
		StartTime: time.Now(),
		TriggerData: map[string]interface{}{
			"trigger_type": "webhook",
			"trigger_id":   triggerID,
			"headers":      sanitizeHeaders(headers),
			"payload_size": len(payload),
		},
	}

	// Validate payload
	if err := wh.validatePayload(trigger.Webhook, payload); err != nil {
		execution.Status = TriggerExecutionStatusFailed
		execution.Error = fmt.Sprintf("payload validation failed: %v", err)
		endTime := time.Now()
		execution.EndTime = &endTime
		execution.Duration = execution.EndTime.Sub(execution.StartTime)

		logger.ErrorCtx(ctx, "Webhook payload validation failed",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"error", logging.SanitizeLogValue(err.Error()))

		return execution, fmt.Errorf("%w: %v", errPayloadValidationFailed, err)
	}

	// Authenticate request
	if err := wh.authenticateRequest(trigger.Webhook, payload, headers, triggerID); err != nil {
		execution.Status = TriggerExecutionStatusFailed
		execution.Error = fmt.Sprintf("authentication failed: %v", err)
		endTime := time.Now()
		execution.EndTime = &endTime
		execution.Duration = execution.EndTime.Sub(execution.StartTime)

		logger.ErrorCtx(ctx, "Webhook authentication failed",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"error", logging.SanitizeLogValue(err.Error()))

		return execution, err
	}

	// Parse payload and map to workflow variables
	workflowVariables, err := wh.mapPayloadToVariables(trigger, payload, headers)
	if err != nil {
		execution.Status = TriggerExecutionStatusFailed
		execution.Error = fmt.Sprintf("payload mapping failed: %v", err)
		endTime := time.Now()
		execution.EndTime = &endTime
		execution.Duration = execution.EndTime.Sub(execution.StartTime)

		logger.ErrorCtx(ctx, "Webhook payload mapping failed",
			"trigger_id", logging.SanitizeLogValue(triggerID),
			"error", logging.SanitizeLogValue(err.Error()))

		return execution, err
	}

	// Add trigger data to variables — sanitize headers to prevent auth credentials
	// from reaching workflow steps via the webhook_headers variable.
	triggerData := map[string]interface{}{
		"trigger_type":    "webhook",
		"trigger_id":      triggerID,
		"webhook_headers": sanitizeHeaders(headers),
		"execution_id":    execution.ID,
	}

	// Merge variables
	for k, v := range triggerData {
		workflowVariables[k] = v
	}

	if err := wh.beginRun(); err != nil {
		return nil, err
	}

	// Execute workflow asynchronously
	execution.Status = TriggerExecutionStatusRunning

	// #nosec G118 -- the accepted webhook returns an execution handle while the
	// workflow continues; the configured trigger timeout bounds it when present.
	go func() {
		defer wh.workflowWg.Done()
		// The triggered execution belongs to the trigger's own tenant, not whatever
		// (usually absent) tenant the inbound webhook request carried — the caller
		// who owns this trigger is who debug_engine.StartDebugSession must match
		// against later (Issue #4326).
		execCtx := context.WithValue(context.Background(), ctxkeys.TenantID, trigger.TenantID)
		// trigger.Timeout is applied by the WorkflowTrigger as the execution's own
		// timeout: a context timeout here, cancelled when this goroutine returns,
		// ended the asynchronous execution almost as soon as it started (Issue #4658).

		workflowExecution, err := wh.workflowTrigger.TriggerWorkflow(execCtx, trigger, workflowVariables)

		endTime := time.Now()
		execution.EndTime = &endTime
		execution.Duration = execution.EndTime.Sub(execution.StartTime)

		if err != nil {
			execution.Status = TriggerExecutionStatusFailed
			execution.Error = err.Error()

			logger.ErrorCtx(execCtx, "Failed to trigger workflow from webhook",
				"trigger_id", logging.SanitizeLogValue(triggerID),
				"execution_id", logging.SanitizeLogValue(execution.ID),
				"error", logging.SanitizeLogValue(err.Error()))
		} else {
			execution.Status = TriggerExecutionStatusSuccess
			execution.WorkflowExecutionID = workflowExecution.ID

			logger.InfoCtx(execCtx, "Workflow triggered successfully from webhook",
				"trigger_id", logging.SanitizeLogValue(triggerID),
				"execution_id", logging.SanitizeLogValue(execution.ID),
				"workflow_execution_id", logging.SanitizeLogValue(workflowExecution.ID))
		}

		// Update webhook statistics
		wh.updateWebhookStatistics(triggerID, execution.Status == TriggerExecutionStatusSuccess, execution.Duration)
	}()

	logger.InfoCtx(ctx, "Webhook request accepted for processing",
		"trigger_id", logging.SanitizeLogValue(triggerID),
		"execution_id", logging.SanitizeLogValue(execution.ID))

	return execution, nil
}

// deliverableTrigger returns the registered trigger a delivery may fire. It
// refuses when the processor is not running, the trigger is not registered, or
// the trigger is inactive or its webhook disabled.
func (wh *HTTPWebhookHandler) deliverableTrigger(triggerID string) (*Trigger, error) {
	wh.mutex.RLock()
	running := wh.running
	trigger, exists := wh.webhooks[triggerID]
	wh.mutex.RUnlock()

	if !running {
		return nil, errWebhookProcessorNotRunning
	}
	if !exists {
		return nil, fmt.Errorf("webhook trigger %s not found", triggerID)
	}
	// An inactive trigger or a disabled webhook starts nothing.
	if trigger.Status != TriggerStatusActive || trigger.Webhook == nil || !trigger.Webhook.Enabled {
		return nil, fmt.Errorf("webhook trigger %s is disabled", triggerID)
	}
	return trigger, nil
}

// beginRun counts one workflow run on workflowWg under the lock stop takes to
// clear running. A processor stopped since deliverableTrigger checked starts
// nothing, and Stop's Wait cannot miss a run that was counted. The caller must
// call workflowWg.Done when the run ends.
func (wh *HTTPWebhookHandler) beginRun() error {
	wh.mutex.Lock()
	defer wh.mutex.Unlock()
	if !wh.running {
		return errWebhookProcessorNotRunning
	}
	wh.workflowWg.Add(1)
	return nil
}

// validatePayload validates the webhook payload
func (wh *HTTPWebhookHandler) validatePayload(webhook *WebhookConfig, payload []byte) error {
	if webhook.PayloadValidation == nil {
		return nil
	}

	validation := webhook.PayloadValidation

	// Check payload size
	if validation.MaxSize > 0 && int64(len(payload)) > validation.MaxSize {
		return fmt.Errorf("payload size %d exceeds maximum allowed size %d", len(payload), validation.MaxSize)
	}

	// Validate JSON structure if JSON schema is provided
	if validation.JSONSchema != "" {
		if err := validateJSONSchema(payload, validation.JSONSchema); err != nil {
			return err
		}
	}

	// Check required fields
	if len(validation.RequiredFields) > 0 {
		var jsonData map[string]interface{}
		if err := json.Unmarshal(payload, &jsonData); err != nil {
			return fmt.Errorf("cannot validate required fields: payload is not valid JSON: %w", err)
		}

		for _, field := range validation.RequiredFields {
			if _, exists := jsonData[field]; !exists {
				return fmt.Errorf("required field %s is missing from payload", field)
			}
		}
	}

	return nil
}

// authenticateRequest authenticates the webhook request
func (wh *HTTPWebhookHandler) authenticateRequest(webhook *WebhookConfig, payload []byte, headers map[string]string, triggerID string) error {
	if webhook.Authentication == nil || webhook.Authentication.Type == WebhookAuthNone {
		return nil
	}

	auth := webhook.Authentication

	switch auth.Type {
	case WebhookAuthHMAC:
		return wh.validateHMACSignature(auth, payload, headers)

	case WebhookAuthAPIKey:
		return wh.validateAPIKey(auth, headers)

	case WebhookAuthBearer:
		return wh.validateBearerToken(auth, headers, triggerID)

	case WebhookAuthBasic:
		return wh.validateBasicAuth(auth, headers)

	default:
		return fmt.Errorf("unsupported authentication type: %s", auth.Type)
	}
}

// validateHMACSignature validates HMAC signature
func (wh *HTTPWebhookHandler) validateHMACSignature(auth *WebhookAuth, payload []byte, headers map[string]string) error {
	if auth.Secret == "" {
		return fmt.Errorf("HMAC secret is required")
	}

	signatureHeader := auth.SignatureHeader
	if signatureHeader == "" {
		signatureHeader = "X-Signature-256"
	}

	signature, exists := headers[signatureHeader]
	if !exists {
		return fmt.Errorf("signature header %s not found", signatureHeader)
	}

	// Remove "sha256=" prefix if present
	signature = strings.TrimPrefix(signature, "sha256=")

	// Calculate expected signature
	mac := hmac.New(sha256.New, []byte(auth.Secret))
	mac.Write(payload)
	expectedSignature := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(signature), []byte(expectedSignature)) {
		return fmt.Errorf("HMAC signature validation failed")
	}

	return nil
}

// validateAPIKey validates API key
func (wh *HTTPWebhookHandler) validateAPIKey(auth *WebhookAuth, headers map[string]string) error {
	if auth.APIKey == "" {
		return fmt.Errorf("API key is required")
	}

	keyHeader := auth.APIKeyHeader
	if keyHeader == "" {
		keyHeader = "X-API-Key"
	}

	// Try both the original header name and the canonical form
	providedKey, exists := headers[keyHeader]
	if !exists {
		// Try canonical header form (Go's http.Header canonicalizes headers)
		canonicalHeader := http.CanonicalHeaderKey(keyHeader)
		providedKey, exists = headers[canonicalHeader]
	}

	if !exists {
		return fmt.Errorf("API key header %s not found", keyHeader)
	}

	// Normalize both keys to prevent Unicode normalization attacks
	normalizedProvided := norm.NFC.String(providedKey)
	normalizedExpected := norm.NFC.String(auth.APIKey)

	// Use constant time comparison to prevent timing attacks
	if subtle.ConstantTimeCompare([]byte(normalizedProvided), []byte(normalizedExpected)) != 1 {
		return fmt.Errorf("invalid API key")
	}

	return nil
}

// getOrCreateAuthFailureLimiter lazily initializes and returns the auth failure limiter for a trigger.
func (wh *HTTPWebhookHandler) getOrCreateAuthFailureLimiter(triggerID string) *rate.Limiter {
	if wh.authFailureLimiters == nil {
		return nil
	}
	wh.mutex.RLock()
	limiter, exists := wh.authFailureLimiters[triggerID]
	wh.mutex.RUnlock()
	if exists {
		return limiter
	}
	wh.mutex.Lock()
	defer wh.mutex.Unlock()
	if limiter, exists = wh.authFailureLimiters[triggerID]; exists {
		return limiter
	}
	limiter = rate.NewLimiter(rate.Limit(10.0/60.0), 10)
	wh.authFailureLimiters[triggerID] = limiter
	return limiter
}

// validateBearerToken validates Bearer token using constant-time NFC-normalized comparison.
func (wh *HTTPWebhookHandler) validateBearerToken(auth *WebhookAuth, headers map[string]string, triggerID string) error {
	// Fail-closed: missing config rejects all requests without leaking config state.
	if auth.BearerToken == "" {
		return errors.New("invalid Bearer token")
	}

	authHeader, exists := headers["Authorization"]
	if !exists {
		return wh.bearerAuthFailure(triggerID)
	}

	// NFC-normalize both sides before comparison to prevent Unicode normalization attacks.
	// Keep "Bearer " prefix on both sides — equal padding is acceptable.
	normalizedReceived := norm.NFC.String(authHeader)
	normalizedExpected := norm.NFC.String("Bearer " + auth.BearerToken)

	if subtle.ConstantTimeCompare([]byte(normalizedReceived), []byte(normalizedExpected)) != 1 {
		return wh.bearerAuthFailure(triggerID)
	}

	return nil
}

// bearerAuthFailure records an auth failure and returns errBearerAuthRateLimited if exhausted.
func (wh *HTTPWebhookHandler) bearerAuthFailure(triggerID string) error {
	limiter := wh.getOrCreateAuthFailureLimiter(triggerID)
	if limiter != nil && !limiter.Allow() {
		return errBearerAuthRateLimited
	}
	return errors.New("invalid Bearer token")
}

// validateBasicAuth validates HTTP Basic authentication
func (wh *HTTPWebhookHandler) validateBasicAuth(auth *WebhookAuth, headers map[string]string) error {
	if auth.BasicAuth == nil {
		return fmt.Errorf("basic auth configuration is required")
	}

	authHeader, exists := headers["Authorization"]
	if !exists {
		return errBasicAuthUnauthorized
	}

	const prefix = "Basic "
	if !strings.HasPrefix(authHeader, prefix) {
		return errBasicAuthUnauthorized
	}

	decoded, err := base64.StdEncoding.DecodeString(authHeader[len(prefix):])
	if err != nil {
		return errBasicAuthUnauthorized
	}

	// Split on the first colon only — passwords may contain colons (RFC 7617).
	colonIdx := strings.IndexByte(string(decoded), ':')
	if colonIdx < 0 {
		return errBasicAuthUnauthorized
	}

	username := string(decoded[:colonIdx])
	password := string(decoded[colonIdx+1:])

	usernameMatch := subtle.ConstantTimeCompare([]byte(username), []byte(auth.BasicAuth.Username))
	passwordMatch := subtle.ConstantTimeCompare([]byte(password), []byte(auth.BasicAuth.Password))

	// AND the results to prevent short-circuit timing differences.
	if usernameMatch&passwordMatch != 1 {
		return errBasicAuthUnauthorized
	}

	return nil
}

// blockedWebhookHeaders is the set of header names (lowercased) that must never appear
// in execution records or workflow variables to prevent credential leaks.
var blockedWebhookHeaders = map[string]struct{}{
	"authorization": {}, "cookie": {}, "x-api-key": {}, "x-auth-token": {},
}

// sanitizeHeaders returns a copy of headers with auth-related entries removed.
func sanitizeHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if _, blocked := blockedWebhookHeaders[strings.ToLower(k)]; !blocked {
			out[k] = v
		}
	}
	return out
}

// validateJSONSchema validates a JSON payload against a JSON schema using basic structural
// validation (type, required, properties). Supports a subset of JSON Schema draft-07.
func validateJSONSchema(payload []byte, schema string) error {
	var payloadDoc interface{}
	if err := json.Unmarshal(payload, &payloadDoc); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}

	var schemaDoc map[string]interface{}
	if err := json.Unmarshal([]byte(schema), &schemaDoc); err != nil {
		return fmt.Errorf("invalid JSON schema: %w", err)
	}

	if err := applySchemaRules(payloadDoc, schemaDoc); err != nil {
		return fmt.Errorf("payload does not match JSON schema: %w", err)
	}
	return nil
}

// applySchemaRules recursively applies JSON schema rules (type, required, properties).
func applySchemaRules(value interface{}, schema map[string]interface{}) error {
	if schemaType, ok := schema["type"]; ok {
		typeName, ok := schemaType.(string)
		if !ok {
			return fmt.Errorf("schema 'type' must be a string")
		}
		if err := checkJSONType(value, typeName); err != nil {
			return err
		}
	}

	obj, isObj := value.(map[string]interface{})

	if required, ok := schema["required"]; ok {
		requiredFields, ok := required.([]interface{})
		if !ok {
			return fmt.Errorf("schema 'required' must be an array")
		}
		if !isObj {
			return fmt.Errorf("payload must be an object to validate required fields")
		}
		for _, f := range requiredFields {
			field, _ := f.(string)
			if _, exists := obj[field]; !exists {
				return fmt.Errorf("required field %q is missing", field)
			}
		}
	}

	if properties, ok := schema["properties"]; ok && isObj {
		propsMap, ok := properties.(map[string]interface{})
		if !ok {
			return fmt.Errorf("schema 'properties' must be an object")
		}
		for fieldName, fieldSchema := range propsMap {
			if fieldValue, exists := obj[fieldName]; exists {
				fieldSchemaMap, ok := fieldSchema.(map[string]interface{})
				if !ok {
					continue
				}
				if err := applySchemaRules(fieldValue, fieldSchemaMap); err != nil {
					return fmt.Errorf("field %q: %w", fieldName, err)
				}
			}
		}
	}

	return nil
}

// checkJSONType verifies that a JSON value matches the declared schema type.
func checkJSONType(value interface{}, schemaType string) error {
	switch schemaType {
	case "object":
		if _, ok := value.(map[string]interface{}); !ok {
			return fmt.Errorf("expected type object, got %T", value)
		}
	case "array":
		if _, ok := value.([]interface{}); !ok {
			return fmt.Errorf("expected type array, got %T", value)
		}
	case "string":
		if _, ok := value.(string); !ok {
			return fmt.Errorf("expected type string, got %T", value)
		}
	case "number":
		if _, ok := value.(float64); !ok {
			return fmt.Errorf("expected type number, got %T", value)
		}
	case "integer":
		return checkJSONInteger(value)
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("expected type boolean, got %T", value)
		}
	case "null":
		if value != nil {
			return fmt.Errorf("expected null, got %T", value)
		}
	}
	return nil
}

// checkJSONInteger verifies that a JSON value is a whole number. The error does not name
// the value.
func checkJSONInteger(value interface{}) error {
	f, ok := value.(float64)
	if !ok {
		return fmt.Errorf("expected type integer, got %T", value)
	}
	if f != float64(int64(f)) {
		return errors.New("expected type integer, got a number that is none")
	}
	return nil
}

// mapPayloadToVariables maps webhook payload to workflow variables
func (wh *HTTPWebhookHandler) mapPayloadToVariables(trigger *Trigger, payload []byte, headers map[string]string) (map[string]interface{}, error) {
	variables := make(map[string]interface{})

	// Start with trigger's default variables
	for k, v := range trigger.Variables {
		variables[k] = v
	}

	// Parse JSON payload
	var payloadData map[string]interface{}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &payloadData); err != nil {
			// If not JSON, store as raw string
			variables["webhook_payload"] = string(payload)
		} else {
			// Apply payload mapping if configured
			if trigger.Webhook.PayloadMapping != nil {
				for workflowVar, payloadPath := range trigger.Webhook.PayloadMapping {
					if value, exists := payloadData[payloadPath]; exists {
						variables[workflowVar] = value
					}
				}
			} else {
				// If no mapping, include all payload data with "webhook_" prefix
				for k, v := range payloadData {
					variables["webhook_"+k] = v
				}
			}
		}
	}

	// Add headers as variables with "header_" prefix, excluding auth-related headers.
	for k, v := range headers {
		lk := strings.ToLower(k)
		if _, blocked := blockedWebhookHeaders[lk]; !blocked {
			variables["header_"+lk] = v
		}
	}

	return variables, nil
}

// updateWebhookStatistics updates statistics for a webhook
func (wh *HTTPWebhookHandler) updateWebhookStatistics(triggerID string, success bool, duration time.Duration) {
	wh.mutex.Lock()
	defer wh.mutex.Unlock()

	trigger, exists := wh.webhooks[triggerID]
	if !exists {
		return
	}

	if trigger.Webhook.Statistics == nil {
		trigger.Webhook.Statistics = &WebhookStatistics{}
	}

	stats := trigger.Webhook.Statistics
	stats.TotalCalls++

	if success {
		stats.SuccessfulCalls++
	} else {
		stats.FailedCalls++
	}

	now := time.Now()
	stats.LastCall = &now

	// Update average response time (simple moving average)
	if stats.AverageResponseTime == 0 {
		stats.AverageResponseTime = duration
	} else {
		stats.AverageResponseTime = (stats.AverageResponseTime + duration) / 2
	}
}

// generateExecutionID generates a unique execution ID using cryptographically secure random
func generateExecutionID() string {
	// Generate cryptographically secure random bytes
	randBytes := make([]byte, 8)
	if _, err := rand.Read(randBytes); err != nil {
		// Fallback to timestamp only if crypto/rand fails
		return fmt.Sprintf("exec_%d", time.Now().UnixNano())
	}

	// Convert to uint64 for consistent formatting
	randValue := uint64(randBytes[0])<<56 | uint64(randBytes[1])<<48 |
		uint64(randBytes[2])<<40 | uint64(randBytes[3])<<32 |
		uint64(randBytes[4])<<24 | uint64(randBytes[5])<<16 |
		uint64(randBytes[6])<<8 | uint64(randBytes[7])

	return fmt.Sprintf("exec_%d_%d", time.Now().UnixNano(), randValue)
}

// GetRegisteredWebhooks returns all registered webhooks (for monitoring)
func (wh *HTTPWebhookHandler) GetRegisteredWebhooks() map[string]*Trigger {
	wh.mutex.RLock()
	defer wh.mutex.RUnlock()

	result := make(map[string]*Trigger)
	for id, trigger := range wh.webhooks {
		result[id] = trigger
	}

	return result
}
