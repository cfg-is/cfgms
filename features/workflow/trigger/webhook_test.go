// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
)

func TestHTTPWebhookHandler_NewHTTPWebhookHandler(t *testing.T) {
	mockTriggerManager := &MockTriggerManager{}
	mockWorkflowTrigger := &MockWorkflowTrigger{}

	handler := NewHTTPWebhookHandler(mockTriggerManager, mockWorkflowTrigger)

	assert.NotNil(t, handler)
	assert.NotNil(t, handler.webhooks)
	assert.False(t, handler.running)
}

func TestHTTPWebhookHandler_RegisterWebhook(t *testing.T) {
	mockTriggerManager := &MockTriggerManager{}
	mockWorkflowTrigger := &MockWorkflowTrigger{}
	handler := NewHTTPWebhookHandler(mockTriggerManager, mockWorkflowTrigger)

	tests := []struct {
		name        string
		trigger     *Trigger
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid webhook trigger",
			trigger: &Trigger{
				ID:     "webhook-1",
				Type:   TriggerTypeWebhook,
				Status: TriggerStatusActive,
				Webhook: &WebhookConfig{
					Path:    "/webhook/test",
					Method:  []string{"POST"},
					Enabled: true,
				},
			},
			expectError: false,
		},
		{
			name: "webhook trigger with rate limit",
			trigger: &Trigger{
				ID:     "webhook-2",
				Type:   TriggerTypeWebhook,
				Status: TriggerStatusActive,
				Webhook: &WebhookConfig{
					Path:    "/webhook/ratelimited",
					Method:  []string{"POST"},
					Enabled: true,
					RateLimit: &WebhookRateLimit{
						RequestsPerMinute: 60,
						BurstSize:         10,
					},
				},
			},
			expectError: false,
		},
		{
			name: "non-webhook trigger",
			trigger: &Trigger{
				ID:   "schedule-1",
				Type: TriggerTypeSchedule,
			},
			expectError: true,
			errorMsg:    "trigger schedule-1 is not a webhook trigger",
		},
		{
			name: "webhook trigger without config",
			trigger: &Trigger{
				ID:      "webhook-3",
				Type:    TriggerTypeWebhook,
				Status:  TriggerStatusActive,
				Webhook: nil,
			},
			expectError: true,
			errorMsg:    "trigger webhook-3 is not a webhook trigger",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			err := handler.RegisterWebhook(ctx, tt.trigger)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
				assert.Contains(t, handler.webhooks, tt.trigger.ID)
			}
		})
	}
}

func TestHTTPWebhookHandler_UnregisterWebhook(t *testing.T) {
	mockTriggerManager := &MockTriggerManager{}
	mockWorkflowTrigger := &MockWorkflowTrigger{}
	handler := NewHTTPWebhookHandler(mockTriggerManager, mockWorkflowTrigger)

	// Register a webhook first
	trigger := &Trigger{
		ID:     "webhook-1",
		Type:   TriggerTypeWebhook,
		Status: TriggerStatusActive,
		Webhook: &WebhookConfig{
			Path:    "/webhook/test",
			Enabled: true,
		},
	}
	ctx := context.Background()
	err := handler.RegisterWebhook(ctx, trigger)
	require.NoError(t, err)

	tests := []struct {
		name        string
		triggerID   string
		expectError bool
		errorMsg    string
	}{
		{
			name:        "unregister existing webhook",
			triggerID:   "webhook-1",
			expectError: false,
		},
		{
			name:        "unregister non-existent webhook",
			triggerID:   "webhook-999",
			expectError: true,
			errorMsg:    "webhook trigger webhook-999 is not registered",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.UnregisterWebhook(ctx, tt.triggerID)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
				assert.NotContains(t, handler.webhooks, tt.triggerID)
			}
		})
	}
}

func TestHTTPWebhookHandler_AuthenticateRequest(t *testing.T) {
	handler := &HTTPWebhookHandler{}

	tests := []struct {
		name        string
		webhook     *WebhookConfig
		payload     []byte
		headers     map[string]string
		expectError bool
		errorMsg    string
	}{
		{
			name: "no authentication",
			webhook: &WebhookConfig{
				Authentication: nil,
			},
			expectError: false,
		},
		{
			name: "none authentication",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type: WebhookAuthNone,
				},
			},
			expectError: false,
		},
		{
			name: "valid HMAC authentication",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type:            WebhookAuthHMAC,
					Secret:          "secret-key",
					SignatureHeader: "X-Signature-256",
				},
			},
			payload: []byte(`{"test": "data"}`),
			headers: map[string]string{
				"X-Signature-256": generateHMACSignature("secret-key", []byte(`{"test": "data"}`)),
			},
			expectError: false,
		},
		{
			name: "invalid HMAC signature",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type:            WebhookAuthHMAC,
					Secret:          "secret-key",
					SignatureHeader: "X-Signature-256",
				},
			},
			payload: []byte(`{"test": "data"}`),
			headers: map[string]string{
				"X-Signature-256": "invalid-signature",
			},
			expectError: true,
			errorMsg:    "HMAC signature validation failed",
		},
		{
			name: "missing HMAC signature header",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type:            WebhookAuthHMAC,
					Secret:          "secret-key",
					SignatureHeader: "X-Signature-256",
				},
			},
			payload:     []byte(`{"test": "data"}`),
			headers:     map[string]string{},
			expectError: true,
			errorMsg:    "signature header X-Signature-256 not found",
		},
		{
			name: "valid API key authentication",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type:         WebhookAuthAPIKey,
					APIKey:       "valid-api-key",
					APIKeyHeader: "X-API-Key",
				},
			},
			headers: map[string]string{
				"X-API-Key": "valid-api-key",
			},
			expectError: false,
		},
		{
			name: "invalid API key",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type:         WebhookAuthAPIKey,
					APIKey:       "valid-api-key",
					APIKeyHeader: "X-API-Key",
				},
			},
			headers: map[string]string{
				"X-API-Key": "invalid-api-key",
			},
			expectError: true,
			errorMsg:    "invalid API key",
		},
		{
			name: "valid Bearer token authentication",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type:        WebhookAuthBearer,
					BearerToken: "valid-bearer-token",
				},
			},
			headers: map[string]string{
				"Authorization": "Bearer valid-bearer-token",
			},
			expectError: false,
		},
		{
			name: "invalid Bearer token",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type:        WebhookAuthBearer,
					BearerToken: "valid-bearer-token",
				},
			},
			headers: map[string]string{
				"Authorization": "Bearer invalid-bearer-token",
			},
			expectError: true,
			errorMsg:    "invalid Bearer token",
		},
		{
			name: "unsupported authentication type",
			webhook: &WebhookConfig{
				Authentication: &WebhookAuth{
					Type: WebhookAuthType("unsupported"),
				},
			},
			expectError: true,
			errorMsg:    "unsupported authentication type: unsupported",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.authenticateRequest(tt.webhook, tt.payload, tt.headers, "test-trigger-id")

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestHTTPWebhookHandler_ValidatePayload(t *testing.T) {
	handler := &HTTPWebhookHandler{}

	tests := []struct {
		name        string
		webhook     *WebhookConfig
		payload     []byte
		expectError bool
		errorMsg    string
	}{
		{
			name: "no validation config",
			webhook: &WebhookConfig{
				PayloadValidation: nil,
			},
			payload:     []byte(`{"test": "data"}`),
			expectError: false,
		},
		{
			name: "valid payload size",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					MaxSize: 1024,
				},
			},
			payload:     []byte(`{"test": "data"}`),
			expectError: false,
		},
		{
			name: "payload too large",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					MaxSize: 10,
				},
			},
			payload:     []byte(`{"test": "data with more content"}`),
			expectError: true,
			errorMsg:    "payload size",
		},
		{
			name: "valid JSON with required fields",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					RequiredFields: []string{"id", "type"},
				},
			},
			payload:     []byte(`{"id": "123", "type": "event", "data": "test"}`),
			expectError: false,
		},
		{
			name: "missing required field",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					RequiredFields: []string{"id", "type"},
				},
			},
			payload:     []byte(`{"id": "123", "data": "test"}`),
			expectError: true,
			errorMsg:    "required field type is missing",
		},
		{
			name: "invalid JSON payload",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					RequiredFields: []string{"id"},
				},
			},
			payload:     []byte(`{"invalid": json}`),
			expectError: true,
			errorMsg:    "cannot validate required fields: payload is not valid JSON",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.validatePayload(tt.webhook, tt.payload)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestHTTPWebhookHandler_MapPayloadToVariables(t *testing.T) {
	handler := &HTTPWebhookHandler{}

	tests := []struct {
		name         string
		trigger      *Trigger
		payload      []byte
		headers      map[string]string
		expectedVars map[string]interface{}
		expectError  bool
	}{
		{
			name: "JSON payload with mapping",
			trigger: &Trigger{
				Variables: map[string]interface{}{
					"default_var": "default_value",
				},
				Webhook: &WebhookConfig{
					PayloadMapping: map[string]string{
						"event_id":   "id",
						"event_type": "type",
					},
				},
			},
			payload: []byte(`{"id": "evt_123", "type": "user.created", "timestamp": "2023-01-01T00:00:00Z"}`),
			headers: map[string]string{
				"Content-Type": "application/json",
				"X-Source":     "webhook",
			},
			expectedVars: map[string]interface{}{
				"default_var":         "default_value",
				"event_id":            "evt_123",
				"event_type":          "user.created",
				"header_content-type": "application/json",
				"header_x-source":     "webhook",
			},
			expectError: false,
		},
		{
			name: "JSON payload without mapping",
			trigger: &Trigger{
				Webhook: &WebhookConfig{},
			},
			payload: []byte(`{"id": "evt_123", "type": "user.created"}`),
			headers: map[string]string{},
			expectedVars: map[string]interface{}{
				"webhook_id":   "evt_123",
				"webhook_type": "user.created",
			},
			expectError: false,
		},
		{
			name: "non-JSON payload",
			trigger: &Trigger{
				Webhook: &WebhookConfig{},
			},
			payload: []byte("plain text payload"),
			headers: map[string]string{},
			expectedVars: map[string]interface{}{
				"webhook_payload": "plain text payload",
			},
			expectError: false,
		},
		{
			name: "empty payload",
			trigger: &Trigger{
				Variables: map[string]interface{}{
					"default_var": "default_value",
				},
				Webhook: &WebhookConfig{},
			},
			payload: []byte{},
			headers: map[string]string{
				"X-Event": "test",
			},
			expectedVars: map[string]interface{}{
				"default_var":    "default_value",
				"header_x-event": "test",
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			variables, err := handler.mapPayloadToVariables(tt.trigger, tt.payload, tt.headers)

			if tt.expectError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				for key, expectedValue := range tt.expectedVars {
					assert.Equal(t, expectedValue, variables[key], "Variable %s should equal %v", key, expectedValue)
				}
			}
		})
	}
}

// startWebhookProcessor starts handler and stops it when the test ends, so no
// workflow goroutine it started outlives the test.
func startWebhookProcessor(t *testing.T, handler *HTTPWebhookHandler) {
	t.Helper()
	require.NoError(t, handler.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, handler.Stop(context.Background())) })
}

// startedWebhookHandler builds a webhook processor and starts it for the test.
func startedWebhookHandler(t *testing.T, triggerManager TriggerManager, workflowTrigger WorkflowTrigger) *HTTPWebhookHandler {
	t.Helper()
	handler := NewHTTPWebhookHandler(triggerManager, workflowTrigger)
	startWebhookProcessor(t, handler)
	return handler
}

// TestHTTPWebhookHandler_HandleWebhookInProcess delivers payloads in-process and
// proves an accepted delivery fires the trigger's workflow with the variables its
// payload mapping produced, while a refused delivery fires nothing.
func TestHTTPWebhookHandler_HandleWebhookInProcess(t *testing.T) {
	workflowTrigger := NewTestWorkflowTrigger()
	handler := startedWebhookHandler(t, nil, workflowTrigger)

	trigger := &Trigger{
		ID:           "webhook-1",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "test-workflow",
		Variables:    map[string]interface{}{"environment": "staging"},
		Webhook: &WebhookConfig{
			Path:    "/webhook/test",
			Method:  []string{"POST"},
			Enabled: true,
			Authentication: &WebhookAuth{
				Type:   WebhookAuthAPIKey,
				APIKey: "test-api-key",
			},
			PayloadMapping: map[string]string{"event_name": "event", "event_data": "data"},
		},
	}

	ctx := context.Background()
	require.NoError(t, handler.RegisterWebhook(ctx, trigger))

	refused := []struct {
		name          string
		triggerID     string
		headers       map[string]string
		body          string
		expectedError string
	}{
		{
			name:          "webhook not found",
			triggerID:     "non-existent",
			headers:       map[string]string{},
			expectedError: "not found",
		},
		{
			name:          "authentication failed",
			triggerID:     "webhook-1",
			headers:       map[string]string{"Content-Type": "application/json", "X-API-Key": "wrong-api-key"},
			body:          `{"event": "test"}`,
			expectedError: "invalid API key",
		},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			_, err := handler.HandleWebhook(ctx, tt.triggerID, []byte(tt.body), tt.headers)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.expectedError)
		})
	}
	assert.Empty(t, workflowTrigger.GetExecutions(), "a refused delivery must fire nothing")

	execution, err := handler.HandleWebhook(ctx, "webhook-1", []byte(`{"event": "test", "data": "payload"}`),
		map[string]string{"Content-Type": "application/json", "X-API-Key": "test-api-key"})
	require.NoError(t, err)
	require.NotNil(t, execution)
	assert.Equal(t, "webhook-1", execution.TriggerID)

	require.Eventually(t, func() bool { return len(workflowTrigger.GetFiredData()) == 1 },
		5*time.Second, 10*time.Millisecond, "the accepted delivery must fire the workflow")
	executions := workflowTrigger.GetExecutions()
	require.Len(t, executions, 1)
	assert.Equal(t, "test-workflow", executions[0].WorkflowName)

	fired := workflowTrigger.GetFiredData()[0]
	assert.Equal(t, "test", fired["event_name"], "payload field event is mapped to event_name")
	assert.Equal(t, "payload", fired["event_data"], "payload field data is mapped to event_data")
	assert.Equal(t, "staging", fired["environment"], "the trigger's own variables are carried")
	assert.Equal(t, "webhook", fired["trigger_type"])
	assert.Equal(t, "webhook-1", fired["trigger_id"])
	assert.NotContains(t, fired, "header_x-api-key", "the credential header must not reach the workflow")
}

// TestValidateBearerTokenConstantTimeCompare verifies that validateBearerToken uses
// subtle.ConstantTimeCompare and NFC normalization. Wall-clock timing is statistically
// unreliable on shared CI runners at sub-microsecond resolution, so we use a structural
// source inspection check (same pattern as TestWebhookHandlerUsesHmacEqual in security_test.go).
func TestValidateBearerTokenConstantTimeCompare(t *testing.T) {
	source, err := os.ReadFile("webhook.go")
	require.NoError(t, err, "failed to read webhook.go")
	assert.True(t, strings.Contains(string(source), "subtle.ConstantTimeCompare("),
		"webhook.go must use subtle.ConstantTimeCompare() in validateBearerToken to prevent timing attacks")
	assert.True(t, strings.Contains(string(source), "norm.NFC.String("),
		"webhook.go must apply NFC normalization before bearer token comparison to prevent Unicode normalization attacks")
}

// TestValidateBearerTokenFailClosed asserts that an empty BearerToken config rejects all requests.
func TestValidateBearerTokenFailClosed(t *testing.T) {
	handler := &HTTPWebhookHandler{}
	auth := &WebhookAuth{
		BearerToken: "",
	}

	headers := map[string]string{
		"Authorization": "Bearer anything",
	}

	err := handler.validateBearerToken(auth, headers, "test-trigger")
	require.Error(t, err)
	assert.Equal(t, "invalid Bearer token", err.Error())
	assert.NotContains(t, err.Error(), "anything")
}

// TestAuthFailureRateLimit asserts that 11 consecutive bearer auth failures for the same
// trigger ID are refused with the rate-limit error on the 11th attempt.
func TestAuthFailureRateLimit(t *testing.T) {
	mockTriggerManager := &MockTriggerManager{}
	mockWorkflowTrigger := &MockWorkflowTrigger{}
	handler := startedWebhookHandler(t, mockTriggerManager, mockWorkflowTrigger)

	trigger := &Trigger{
		ID:     "rate-limit-trigger",
		Type:   TriggerTypeWebhook,
		Status: TriggerStatusActive,
		Webhook: &WebhookConfig{
			Path:    "/webhook/rate-limit-trigger",
			Method:  []string{"POST"},
			Enabled: true,
			Authentication: &WebhookAuth{
				Type:        WebhookAuthBearer,
				BearerToken: "correct-token",
			},
		},
	}

	ctx := context.Background()
	err := handler.RegisterWebhook(ctx, trigger)
	require.NoError(t, err)

	deliver := func() error {
		_, err := handler.HandleWebhook(ctx, "rate-limit-trigger", []byte(`{"test": "data"}`),
			map[string]string{"Authorization": "Bearer wrong-token"})
		return err
	}

	// First 10 failures are plain auth errors (limiter not yet exhausted)
	for i := 0; i < 10; i++ {
		err := deliver()
		require.Error(t, err, "request %d must fail", i+1)
		assert.NotErrorIs(t, err, errBearerAuthRateLimited, "request %d must be an auth error", i+1)
	}

	// 11th failure is refused by the rate limit
	assert.ErrorIs(t, deliver(), errBearerAuthRateLimited,
		"11th consecutive auth failure must be rate limited")
}

// TestMapPayloadToVariablesHeaderSanitization asserts that auth-related headers are stripped
// from the workflow variable bag to prevent credential leaks into execution records.
func TestMapPayloadToVariablesHeaderSanitization(t *testing.T) {
	handler := &HTTPWebhookHandler{}

	trigger := &Trigger{
		Webhook: &WebhookConfig{},
	}
	payload := []byte(`{"event": "test"}`)
	headers := map[string]string{
		"Authorization":   "Bearer super-secret-token",
		"Cookie":          "session=abc123",
		"X-Api-Key":       "api-key-value",
		"X-Auth-Token":    "auth-token-value",
		"Content-Type":    "application/json",
		"X-Custom-Header": "allowed-value",
	}

	variables, err := handler.mapPayloadToVariables(trigger, payload, headers)
	require.NoError(t, err)

	// Blocked headers must not appear in any form
	for key, val := range variables {
		assert.NotContains(t, key, "authorization", "authorization header must be stripped from variable bag")
		assert.NotContains(t, key, "cookie", "cookie header must be stripped from variable bag")
		assert.NotContains(t, key, "x-api-key", "x-api-key header must be stripped from variable bag")
		assert.NotContains(t, key, "x-auth-token", "x-auth-token header must be stripped from variable bag")
		// Token values must not appear in any variable value
		assert.NotContains(t, fmt.Sprintf("%v", val), "super-secret-token")
		assert.NotContains(t, fmt.Sprintf("%v", val), "session=abc123")
		assert.NotContains(t, fmt.Sprintf("%v", val), "api-key-value")
		assert.NotContains(t, fmt.Sprintf("%v", val), "auth-token-value")
	}

	// Allowed headers must still be present
	assert.Equal(t, "application/json", variables["header_content-type"])
	assert.Equal(t, "allowed-value", variables["header_x-custom-header"])
}

// TestHandleWebhookNoAuthHeadersInWorkflowVariables asserts that auth-related headers
// never reach TriggerWorkflow via webhook_headers or any other path in HandleWebhook.
func TestHandleWebhookNoAuthHeadersInWorkflowVariables(t *testing.T) {
	mockTriggerManager := &MockTriggerManager{}
	mockWorkflowTrigger := &MockWorkflowTrigger{}
	handler := startedWebhookHandler(t, mockTriggerManager, mockWorkflowTrigger)

	trigger := &Trigger{
		ID:           "sanitize-e2e",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "test-workflow",
		Webhook: &WebhookConfig{
			Path:    "/webhook/sanitize-e2e",
			Method:  []string{"POST"},
			Enabled: true,
			Authentication: &WebhookAuth{
				Type:        WebhookAuthBearer,
				BearerToken: "correct-token",
			},
		},
	}

	ctx := context.Background()
	err := handler.RegisterWebhook(ctx, trigger)
	require.NoError(t, err)

	// Use a channel to synchronize with the async goroutine in HandleWebhook.
	// The channel send happens-before the receive, ensuring capturedVariables is
	// visible to the test goroutine without a data race.
	triggerCalled := make(chan struct{}, 1)
	var capturedVariables map[string]interface{}
	mockWorkflowTrigger.On("TriggerWorkflow", mock.Anything, mock.Anything, mock.MatchedBy(func(vars map[string]interface{}) bool {
		capturedVariables = vars
		select {
		case triggerCalled <- struct{}{}:
		default:
		}
		return true
	})).Return(
		&workflow.WorkflowExecution{ID: "exec-sanitize", WorkflowName: "test-workflow", Status: workflow.StatusRunning, StartTime: time.Now()},
		nil,
	)

	headers := map[string]string{
		"Authorization":   "Bearer correct-token",
		"Cookie":          "session=secret123",
		"X-Api-Key":       "api-key-secret",
		"X-Auth-Token":    "auth-secret",
		"Content-Type":    "application/json",
		"X-Custom-Header": "safe-value",
	}

	payload := []byte(`{"event": "test"}`)
	_, err = handler.HandleWebhook(ctx, "sanitize-e2e", payload, headers)
	require.NoError(t, err)

	// Wait for the async goroutine to invoke TriggerWorkflow.
	select {
	case <-triggerCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("TriggerWorkflow was not called within 2 seconds")
	}

	require.NotNil(t, capturedVariables, "TriggerWorkflow must have been called with variables")

	// Stringify all variable values and assert no auth credentials appear.
	combined := fmt.Sprintf("%v", capturedVariables)
	assert.NotContains(t, combined, "correct-token", "bearer token must not reach workflow variables")
	assert.NotContains(t, combined, "secret123", "cookie value must not reach workflow variables")
	assert.NotContains(t, combined, "api-key-secret", "x-api-key value must not reach workflow variables")
	assert.NotContains(t, combined, "auth-secret", "x-auth-token value must not reach workflow variables")

	// Auth header keys must not appear either.
	assert.NotContains(t, combined, "authorization", "authorization key must not appear in workflow variables")
	assert.NotContains(t, combined, "cookie", "cookie key must not appear in workflow variables")

	// Safe headers must still be present.
	assert.Contains(t, combined, "safe-value", "non-auth headers must still be present")
}

// TestWebhookPayloadSchemaValidation covers valid payload, invalid payload, and no-schema cases.
func TestWebhookPayloadSchemaValidation(t *testing.T) {
	handler := &HTTPWebhookHandler{}

	tests := []struct {
		name          string
		webhook       *WebhookConfig
		payload       []byte
		expectError   bool
		errorContains string
	}{
		{
			name: "no schema configured accepts any payload",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					JSONSchema: "",
				},
			},
			payload:     []byte(`{"anything": "accepted"}`),
			expectError: false,
		},
		{
			name: "valid payload matching schema",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					JSONSchema: `{"type": "object", "required": ["id", "name"], "properties": {"id": {"type": "string"}, "name": {"type": "string"}}}`,
				},
			},
			payload:     []byte(`{"id": "123", "name": "test", "extra": "ignored"}`),
			expectError: false,
		},
		{
			name: "payload missing required field rejected with schema error",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					JSONSchema: `{"type": "object", "required": ["id", "name"]}`,
				},
			},
			payload:       []byte(`{"id": "123"}`),
			expectError:   true,
			errorContains: "payload does not match JSON schema",
		},
		{
			name: "payload wrong root type rejected",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					JSONSchema: `{"type": "object"}`,
				},
			},
			payload:       []byte(`["not", "an", "object"]`),
			expectError:   true,
			errorContains: "payload does not match JSON schema",
		},
		{
			name: "property type mismatch rejected",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					JSONSchema: `{"type": "object", "properties": {"count": {"type": "integer"}}}`,
				},
			},
			payload:       []byte(`{"count": "not-a-number"}`),
			expectError:   true,
			errorContains: "payload does not match JSON schema",
		},
		{
			name: "integer mismatch names no value",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					JSONSchema: `{"type": "object", "properties": {"count": {"type": "integer"}}}`,
				},
			},
			payload:       []byte(`{"count": 4821.5}`),
			expectError:   true,
			errorContains: "expected type integer, got a number that is none",
		},
		{
			name: "invalid JSON schema config returns error",
			webhook: &WebhookConfig{
				PayloadValidation: &PayloadValidation{
					JSONSchema: `{invalid json`,
				},
			},
			payload:       []byte(`{"id": "123"}`),
			expectError:   true,
			errorContains: "invalid JSON schema",
		},
		{
			name: "no validation config accepts payload",
			webhook: &WebhookConfig{
				PayloadValidation: nil,
			},
			payload:     []byte(`{"anything": "accepted"}`),
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.validatePayload(tt.webhook, tt.payload)
			if tt.expectError {
				require.Error(t, err)
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestWebhookBasicAuth covers correct credentials, wrong password, and missing header cases.
func TestWebhookBasicAuth(t *testing.T) {
	handler := &HTTPWebhookHandler{}

	auth := &WebhookAuth{
		BasicAuth: &BasicAuth{
			Username: "admin",
			Password: "s3cr3t!",
		},
	}

	basicHeader := func(username, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	}

	tests := []struct {
		name        string
		headers     map[string]string
		expectError bool
		errorIs     error
	}{
		{
			name:        "correct credentials accepted",
			headers:     map[string]string{"Authorization": basicHeader("admin", "s3cr3t!")},
			expectError: false,
		},
		{
			name:        "wrong password rejected",
			headers:     map[string]string{"Authorization": basicHeader("admin", "wrong")},
			expectError: true,
			errorIs:     errBasicAuthUnauthorized,
		},
		{
			name:        "wrong username rejected",
			headers:     map[string]string{"Authorization": basicHeader("other", "s3cr3t!")},
			expectError: true,
			errorIs:     errBasicAuthUnauthorized,
		},
		{
			name:        "missing Authorization header rejected",
			headers:     map[string]string{},
			expectError: true,
			errorIs:     errBasicAuthUnauthorized,
		},
		{
			name:        "malformed base64 rejected",
			headers:     map[string]string{"Authorization": "Basic not-valid-base64!!!"},
			expectError: true,
			errorIs:     errBasicAuthUnauthorized,
		},
		{
			name:        "non-Basic scheme rejected",
			headers:     map[string]string{"Authorization": "Bearer some-token"},
			expectError: true,
			errorIs:     errBasicAuthUnauthorized,
		},
		{
			name:        "password mismatch confirms split on first colon only",
			headers:     map[string]string{"Authorization": basicHeader("admin", "s3cr3t!:extra")},
			expectError: true, // "s3cr3t!:extra" != "s3cr3t!" — correct first-colon split, wrong password
			errorIs:     errBasicAuthUnauthorized,
		},
	}

	// Nil BasicAuth config tested separately since it requires a different auth struct.
	t.Run("nil BasicAuth config returns configuration error", func(t *testing.T) {
		err := handler.validateBasicAuth(&WebhookAuth{BasicAuth: nil}, map[string]string{
			"Authorization": basicHeader("admin", "s3cr3t!"),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "basic auth configuration is required")
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.validateBasicAuth(auth, tt.headers)
			if tt.expectError {
				require.Error(t, err)
				if tt.errorIs != nil {
					assert.ErrorIs(t, err, tt.errorIs)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestWebhookBasicAuthDelivery(t *testing.T) {
	mockTriggerManager := &MockTriggerManager{}
	mockWorkflowTrigger := &MockWorkflowTrigger{}
	handler := startedWebhookHandler(t, mockTriggerManager, mockWorkflowTrigger)

	trigger := &Trigger{
		ID:           "webhook-basic",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "test-workflow",
		Webhook: &WebhookConfig{
			Path:    "/webhook/basic-auth-test",
			Method:  []string{"POST"},
			Enabled: true,
			Authentication: &WebhookAuth{
				Type: WebhookAuthBasic,
				BasicAuth: &BasicAuth{
					Username: "user",
					Password: "pass",
				},
			},
		},
	}

	ctx := context.Background()
	require.NoError(t, handler.RegisterWebhook(ctx, trigger))

	mockWorkflowTrigger.On("TriggerWorkflow", mock.Anything, mock.Anything, mock.Anything).Return(
		&workflow.WorkflowExecution{
			ID:           "exec-basic",
			WorkflowName: "test-workflow",
			Status:       workflow.StatusRunning,
			StartTime:    time.Now(),
		}, nil)

	basicHeader := func(username, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	}

	tests := []struct {
		name       string
		authHeader string
		expectErr  bool
	}{
		{name: "missing Authorization header is refused", authHeader: "", expectErr: true},
		{name: "wrong password is refused", authHeader: basicHeader("user", "wrong"), expectErr: true},
		{name: "correct credentials are accepted", authHeader: basicHeader("user", "pass")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := map[string]string{"Content-Type": "application/json"}
			if tt.authHeader != "" {
				headers["Authorization"] = tt.authHeader
			}
			_, err := handler.HandleWebhook(ctx, "webhook-basic", []byte(`{"event": "test"}`), headers)
			if tt.expectErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, errBasicAuthUnauthorized)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestWebhookPayloadSchemaValidationDelivery(t *testing.T) {
	mockTriggerManager := &MockTriggerManager{}
	mockWorkflowTrigger := &MockWorkflowTrigger{}
	handler := startedWebhookHandler(t, mockTriggerManager, mockWorkflowTrigger)

	trigger := &Trigger{
		ID:           "webhook-schema",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusActive,
		WorkflowName: "test-workflow",
		Webhook: &WebhookConfig{
			Path:    "/webhook/schema-test",
			Method:  []string{"POST"},
			Enabled: true,
			PayloadValidation: &PayloadValidation{
				JSONSchema: `{"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}`,
			},
		},
	}

	ctx := context.Background()
	require.NoError(t, handler.RegisterWebhook(ctx, trigger))

	mockWorkflowTrigger.On("TriggerWorkflow", mock.Anything, mock.Anything, mock.Anything).Return(
		&workflow.WorkflowExecution{
			ID:           "exec-schema",
			WorkflowName: "test-workflow",
			Status:       workflow.StatusRunning,
			StartTime:    time.Now(),
		}, nil)

	tests := []struct {
		name      string
		payload   string
		expectErr bool
	}{
		{name: "schema-invalid payload is refused", payload: `{"name": "missing-id-field"}`, expectErr: true},
		{name: "wrong root type is refused", payload: `["not", "an", "object"]`, expectErr: true},
		{name: "valid payload is accepted", payload: `{"id": "abc123"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := handler.HandleWebhook(ctx, "webhook-schema", []byte(tt.payload),
				map[string]string{"Content-Type": "application/json"})
			if tt.expectErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, errPayloadValidationFailed)
				return
			}
			assert.NoError(t, err)
		})
	}
}

// Helper function to generate HMAC signature for tests
func generateHMACSignature(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestHTTPWebhookHandler_InactiveStatusRefusesDelivery(t *testing.T) {
	h := newTriggerHarness(t)
	workflowTrigger := h.workflowTrigger
	handler := h.webhookHandler
	startWebhookProcessor(t, handler)

	trigger := &Trigger{
		ID:           "webhook-inactive",
		Type:         TriggerTypeWebhook,
		Status:       TriggerStatusInactive,
		WorkflowName: "inactive-workflow",
		Webhook: &WebhookConfig{
			Path:    "/webhook/inactive",
			Method:  []string{"POST"},
			Enabled: true,
		},
	}
	require.NoError(t, handler.RegisterWebhook(context.Background(), trigger))

	_, err := handler.HandleWebhook(context.Background(), "webhook-inactive", []byte(`{}`), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disabled")
	assert.Empty(t, workflowTrigger.GetExecutions())
}
